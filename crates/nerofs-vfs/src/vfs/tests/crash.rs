// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Crash tests (`WP-1.5.md` §8.3): one per state transition, plus a randomized sweep.
//!
//! The three simulators sit behind wrappers sharing one [`Countdown`]. Armed with `n`, the
//! `n`-th mutating I/O call from then on (journal write, truncate, fsync, directory operation;
//! engine commit; data-plane mutation or sync) fails without reaching the simulator, and so does
//! every later call: the process "died" just before that call. The simulators then apply their
//! power-loss or process-kill model, the stack is reopened (optionally crashing again during
//! recovery) and checked against the model: the recovered journal end `R` covers every
//! `local-durable` acknowledgement, the visible state equals the model after the last operation
//! whose record LSN is at most `R`, the engine holds no orphan inode or entry, and the data
//! plane holds exactly the live files.

use std::ops::Bound;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nerofs_core::durability::Durability;
use nerofs_core::format::FormatStamp;
use nerofs_core::id::{DomainId, InodeId, Lsn};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::space::HostRoom;
use nerofs_core::time::ManualClock;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_journal::dir::{JournalDir, JournalFile, SyncHandle};
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir, SimFileHandle};
use nerofs_metadata::engine::{Commit, Entry, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::mem::{MemEngine, MemRead, MemWrite};
use nerofs_metadata::schema::{
    SemanticProfile, alloc_key, checkpoint_key, decode_data_lsn, decode_limit,
};

use super::{
    State, VARIANTS, acks_durably, clock, dyn_clock, engine_counts, env_count, id, manual_options,
    model_state, root, run_vfs, variant_of, vfs_state,
};
use crate::data::{ApplyMode, CrashMode as DataCrash, DataSpace, DataStore, SimData};
use crate::model::{self, Call, Model, Op, Outcome};
use crate::vfs::{Vfs, VfsOptions};

/// Which component an I/O call belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Io {
    Journal,
    Engine,
    Data,
    Keys,
    /// Local pack files of the object data plane (`object_crash`).
    Pack,
    /// Mutating requests to the remote object store (`object_crash`).
    Remote,
}

#[derive(Debug, Default)]
struct CdState {
    left: Option<u64>,
    only: Option<Io>,
    fired: bool,
    /// Name of the call that fired.
    fired_at: Option<&'static str>,
    fired_io: Option<Io>,
    calls: u64,
}

/// The shared I/O countdown.
#[derive(Debug, Default)]
pub(crate) struct Countdown {
    state: Mutex<CdState>,
    /// Name of the thread of every data-plane sync (Minor-6: the applier thread).
    pub(crate) sync_threads: Mutex<Vec<String>>,
    /// Makes every read of the data plane take two steps, with a call in between.
    pub(crate) amid_reads: Mutex<Option<AmidRead>>,
}

/// See [`Countdown::amid_reads`].
#[derive(Clone)]
pub(crate) struct AmidRead(pub(crate) Arc<dyn Fn() + Send + Sync>);

impl std::fmt::Debug for AmidRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AmidRead")
    }
}

fn crashed() -> Error {
    Error::new(ErrorKind::Io, "simulated crash")
}

impl Countdown {
    pub(crate) fn tick(&self, io: Io) -> Result<()> {
        self.tick_as(io, "")
    }

    /// As `tick`, naming the call so that a sweep can prove where its crashes landed.
    pub(crate) fn tick_as(&self, io: Io, what: &'static str) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if s.fired {
            return Err(crashed());
        }
        s.calls += 1;
        if s.only.is_some_and(|o| o != io) {
            return Ok(());
        }
        if let Some(n) = s.left.as_mut() {
            *n -= 1;
            if *n == 0 {
                s.fired = true;
                s.fired_at = Some(what);
                s.fired_io = Some(io);
                s.left = None;
                return Err(crashed());
            }
        }
        Ok(())
    }

    /// The `n`-th (n ≥ 1) matching call from now fails, and every call after it.
    pub(crate) fn arm(&self, n: u64, only: Option<Io>) {
        let mut s = self.state.lock().unwrap();
        s.left = Some(n.max(1));
        s.only = only;
        s.fired = false;
        s.fired_at = None;
        s.fired_io = None;
    }

    pub(crate) fn disarm(&self) {
        let mut s = self.state.lock().unwrap();
        *s = CdState {
            calls: s.calls,
            ..CdState::default()
        };
    }

    pub(crate) fn fired(&self) -> bool {
        self.state.lock().unwrap().fired
    }

    /// The name given to the call that fired, if one did since `arm`.
    pub(crate) fn fired_at(&self) -> Option<&'static str> {
        self.state.lock().unwrap().fired_at
    }

    /// The kind of the call that fired, if one did since `arm`.
    pub(super) fn fired_io(&self) -> Option<Io> {
        self.state.lock().unwrap().fired_io
    }

    pub(crate) fn calls(&self) -> u64 {
        self.state.lock().unwrap().calls
    }
}

/// `SimDir` behind the countdown.
#[derive(Debug, Clone)]
pub(crate) struct CrashDir {
    pub(crate) inner: SimDir,
    pub(crate) cd: Arc<Countdown>,
    pub(crate) disk: Option<(u64, SimData)>,
}

impl CrashDir {
    pub(super) fn new(inner: SimDir, cd: Arc<Countdown>) -> Self {
        Self {
            inner,
            cd,
            disk: None,
        }
    }
}

pub(crate) struct CrashFile {
    inner: SimFileHandle,
    cd: Arc<Countdown>,
}

struct CrashSync {
    inner: Box<dyn SyncHandle>,
    cd: Arc<Countdown>,
}

impl SyncHandle for CrashSync {
    fn sync_data(&self) -> Result<()> {
        self.cd.tick_as(Io::Journal, "journal_sync")?;
        self.inner.sync_data()
    }
}

impl JournalFile for CrashFile {
    fn len(&self) -> Result<u64> {
        self.inner.len()
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        self.inner.read_all()
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.cd.tick_as(Io::Journal, "journal_write")?;
        self.inner.write_at(offset, data)
    }

    fn truncate(&mut self, len: u64) -> Result<()> {
        self.cd.tick_as(Io::Journal, "journal_truncate")?;
        self.inner.truncate(len)
    }

    fn sync_data(&mut self) -> Result<()> {
        self.cd.tick_as(Io::Journal, "journal_sync")?;
        self.inner.sync_data()
    }

    fn sync_handle(&self) -> Result<Box<dyn SyncHandle>> {
        Ok(Box::new(CrashSync {
            inner: self.inner.sync_handle()?,
            cd: Arc::clone(&self.cd),
        }))
    }
}

impl JournalDir for CrashDir {
    type File = CrashFile;

    fn host_room(&self) -> Result<Option<HostRoom>> {
        let disk = self.disk.as_ref();
        disk.map(|(size, data)| one_disk(*size, &self.inner, data))
            .transpose()
    }

    fn list(&self) -> Result<Vec<String>> {
        self.inner.list()
    }

    fn create_new(&self, name: &str) -> Result<CrashFile> {
        self.cd.tick_as(Io::Journal, "journal_create")?;
        Ok(CrashFile {
            inner: self.inner.create_new(name)?,
            cd: Arc::clone(&self.cd),
        })
    }

    fn open(&self, name: &str) -> Result<CrashFile> {
        Ok(CrashFile {
            inner: self.inner.open(name)?,
            cd: Arc::clone(&self.cd),
        })
    }

    fn remove(&self, name: &str) -> Result<()> {
        self.cd.tick_as(Io::Journal, "journal_remove")?;
        self.inner.remove(name)
    }

    fn sync_dir(&self) -> Result<()> {
        self.cd.tick_as(Io::Journal, "journal_dir_sync")?;
        self.inner.sync_dir()
    }
}

/// `MemEngine` behind the countdown, with a one-shot commit failure for fault injection.
#[derive(Debug)]
pub(crate) struct CrashEngine {
    pub(crate) inner: MemEngine,
    pub(crate) cd: Arc<Countdown>,
    pub(crate) fail_next_commit: AtomicBool,
    /// One-shot panic inside the next commit (R-1.5-23 injection).
    pub(crate) panic_next_commit: AtomicBool,
}

impl CrashEngine {
    pub(crate) fn new(inner: MemEngine, cd: Arc<Countdown>) -> Self {
        Self {
            inner,
            cd,
            fail_next_commit: AtomicBool::new(false),
            panic_next_commit: AtomicBool::new(false),
        }
    }
}

pub(crate) struct CrashWrite<'a> {
    w: MemWrite<'a>,
    engine: &'a CrashEngine,
}

impl ReadTxn for CrashWrite<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.w.get(key)
    }

    fn range(&self, start: Bound<&[u8]>, end: Bound<&[u8]>, limit: usize) -> Result<Vec<Entry>> {
        self.w.range(start, end, limit)
    }

    fn applied_lsn(&self) -> Result<Lsn> {
        self.w.applied_lsn()
    }
}

impl WriteTxn for CrashWrite<'_> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.w.put(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.w.delete(key)
    }

    fn set_applied_lsn(&mut self, lsn: Lsn) -> Result<()> {
        self.w.set_applied_lsn(lsn)
    }

    fn commit(self, mode: Commit) -> Result<()> {
        self.engine.cd.tick_as(Io::Engine, "engine_commit")?;
        if self.engine.fail_next_commit.swap(false, Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::Io, "injected engine commit failure"));
        }
        if self.engine.panic_next_commit.swap(false, Ordering::SeqCst) {
            panic!("injected panic inside an engine commit");
        }
        self.w.commit(mode)
    }
}

impl MetadataEngine for CrashEngine {
    type Read<'a> = MemRead;
    type Write<'a> = CrashWrite<'a>;

    fn read(&self) -> Result<MemRead> {
        self.inner.read()
    }

    fn write(&self) -> Result<CrashWrite<'_>> {
        Ok(CrashWrite {
            w: self.inner.write()?,
            engine: self,
        })
    }

    fn format(&self) -> FormatStamp {
        self.inner.format()
    }

    fn write_copy(
        &self,
        from: MemRead,
        dir: &std::path::Path,
        go_on: &dyn Fn() -> Result<()>,
    ) -> Result<u64> {
        self.inner.write_copy(from, dir, go_on)
    }
}

/// `SimData` behind the countdown.
#[derive(Debug)]
pub(crate) struct CrashData {
    inner: SimData,
    cd: Arc<Countdown>,
    /// A lower limit than `SimData`'s, to model a host that takes less than before.
    limit: Option<u64>,
    disk: Option<(u64, SimDir)>,
}

impl DataStore for CrashData {
    fn matches_crypto(&self, _crypto: Option<&Arc<crate::DatasetCrypto>>) -> bool {
        // A model of the calls; nothing is stored.
        true
    }

    fn host_room(&self) -> Result<Option<HostRoom>> {
        let disk = self.disk.as_ref();
        disk.map(|(size, dir)| one_disk(*size, dir, &self.inner))
            .transpose()
    }

    fn max_file_size(&self) -> u64 {
        self.limit.unwrap_or_else(|| self.inner.max_file_size())
    }

    fn create_empty(&self, id: InodeId, domain: DomainId) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.create_empty(id, domain)
    }

    fn write_at(&self, id: InodeId, off: u64, bytes: &[u8], mode: ApplyMode) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.write_at(id, off, bytes, mode)
    }

    fn truncate(&self, id: InodeId, size: u64, mode: ApplyMode) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.truncate(id, size, mode)
    }

    fn remove(&self, id: InodeId, mode: ApplyMode) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.remove(id, mode)
    }

    fn read_at(&self, id: InodeId, off: u64, len: usize) -> Result<Vec<u8>> {
        let amid = self.cd.amid_reads.lock().unwrap().clone();
        let Some(AmidRead(call)) = amid else {
            return self.inner.read_at(id, off, len);
        };
        let first = self.inner.read_at(id, off, len / 2);
        call();
        let mut bytes = first?;
        // The host gives what is there: a file that was cut meanwhile ends sooner.
        if bytes.len() == len / 2 {
            bytes.extend(
                self.inner
                    .read_at(id, off + len as u64 / 2, len - len / 2)?,
            );
        }
        Ok(bytes)
    }

    fn size(&self, id: InodeId) -> Result<Option<u64>> {
        self.inner.size(id)
    }

    fn space(&self) -> Result<DataSpace> {
        self.inner.space()
    }

    fn exposed_block(&self) -> Option<u64> {
        self.inner.exposed_block()
    }

    fn has_data(&self, id: InodeId, off: u64, len: u64) -> Result<bool> {
        self.inner.has_data(id, off, len)
    }

    fn settle_end(&self, id: InodeId, size: u64) -> Result<()> {
        self.cd.tick(Io::Data)?;
        self.inner.settle_end(id, size)
    }

    fn sync_dirty(&self) -> Result<()> {
        self.cd.tick(Io::Data)?;
        let name = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_owned();
        self.cd.sync_threads.lock().unwrap().push(name);
        self.inner.sync_dirty()
    }
}

pub(crate) type TVfs = Vfs<CrashEngine, CrashDir, CrashData>;

/// The three simulators, a countdown and a clock: one dataset across crashes.
pub(crate) struct Stack {
    pub(crate) dir: SimDir,
    pub(crate) data: SimData,
    pub(crate) engine: Arc<CrashEngine>,
    pub(crate) cd: Arc<Countdown>,
    pub(crate) clock: Arc<ManualClock>,
    /// Journal and data are on one host file system of this size.
    pub(crate) disk: Option<u64>,
}

/// Room on the one file system of `size` bytes that holds both stores; an overrun is a failure of
/// space admission.
fn one_disk(size: u64, dir: &SimDir, data: &SimData) -> Result<HostRoom> {
    let mut used = {
        let s = data.space()?;
        s.total_bytes - s.free_bytes
    };
    for name in dir.list()? {
        used += dir.open(&name)?.len()?;
    }
    let avail_bytes = size
        .checked_sub(used)
        .unwrap_or_else(|| panic!("{used} bytes on a disk of {size}"));
    Ok(HostRoom {
        total_bytes: size,
        avail_bytes,
        block_bytes: 1,
        total_files: u64::MAX,
        avail_files: u64::MAX,
        device: 1,
    })
}

impl Stack {
    pub(crate) fn room(&self) -> HostRoom {
        one_disk(self.disk.unwrap(), &self.dir, &self.data).unwrap()
    }

    pub(crate) fn new() -> Self {
        let cd = Arc::new(Countdown::default());
        let data = SimData::new();
        data.expose_old_blocks().unwrap();
        Self {
            dir: SimDir::new(),
            data,
            engine: Arc::new(CrashEngine::new(MemEngine::new(), Arc::clone(&cd))),
            cd,
            clock: clock(),
            disk: None,
        }
    }

    pub(crate) fn open(&self, options: VfsOptions) -> Result<TVfs> {
        self.open_limited(options, None)
    }

    /// As `open`, over a data plane whose maximum file size is `limit` (R-1.8-6, M-1).
    pub(crate) fn open_limited(&self, options: VfsOptions, limit: Option<u64>) -> Result<TVfs> {
        Vfs::open(
            Arc::clone(&self.engine),
            CrashDir {
                inner: self.dir.clone(),
                cd: Arc::clone(&self.cd),
                disk: self.disk.map(|size| (size, self.data.clone())),
            },
            Arc::new(CrashData {
                inner: self.data.clone(),
                limit,
                disk: self.disk.map(|size| (size, self.dir.clone())),
                cd: Arc::clone(&self.cd),
            }),
            super::DATASET,
            dyn_clock(&self.clock),
            options,
        )
    }

    /// Power loss (`true`) or process kill of all three components. The engine always keeps
    /// one commit at or after its last checkpoint (its crash contract covers both cases).
    pub(crate) fn crash(&mut self, power: bool, rng: &mut SeededRng) {
        let engine = self.engine.inner.crash(rng).unwrap();
        self.crash_keep_engine(power, power, rng);
        self.engine = Arc::new(CrashEngine::new(engine, Arc::clone(&self.cd)));
    }

    /// Crashes the journal and the data plane; the engine keeps its newest commit (a kept lazy
    /// commit).
    pub(crate) fn crash_keep_engine(
        &mut self,
        dir_power: bool,
        data_power: bool,
        rng: &mut SeededRng,
    ) {
        self.cd.disarm();
        let dm = if dir_power {
            DirCrash::PowerLoss
        } else {
            DirCrash::ProcessKill
        };
        self.dir.crash(dm, rng).unwrap();
        let sm = if data_power {
            DataCrash::PowerLoss
        } else {
            DataCrash::ProcessKill
        };
        self.data.crash(sm, rng).unwrap();
    }
}

/// What the recovered state must match.
pub(crate) struct Trace {
    /// `(LSN of the operation's last record, model after it)`, the open state first.
    pub(crate) snaps: Vec<(Lsn, Model)>,
    /// An operation interrupted by the crash after it logged something: `(last LSN before it,
    /// model after it)`.
    pub(crate) inflight: Option<(Lsn, Model)>,
    /// Every record up to here was acknowledged `local-durable`.
    pub(crate) acked: Lsn,
    /// Every inode id below this was visible to readers at some point (I-2): none of them may be
    /// handed out again after a crash.
    pub(crate) visible_next: u64,
    /// The journal record variant the crash fired in, when it fired inside an operation that the
    /// model accepts (R-MB3-26, see [`variant_of`]).
    pub(crate) fired: Option<&'static str>,
}

impl Trace {
    pub(crate) fn new(v: &TVfs, m: &Model) -> Self {
        Self {
            snaps: vec![(v.last_lsn(), m.clone())],
            inflight: None,
            acked: v.last_lsn(),
            visible_next: model_next(m),
            fired: None,
        }
    }

    /// Records that the newest id the model handed out is visible, if a reader can see it.
    pub(crate) fn probe(&mut self, v: &TVfs, m: &Model) {
        let next = model_next(m);
        if next > self.visible_next
            && let Some(newest) = InodeId::new(next - 1)
            && v.getattr(newest).is_ok()
        {
            self.visible_next = next;
        }
    }
}

/// The model's next id as a number.
pub(crate) fn model_next(m: &Model) -> u64 {
    m.next_inode().map_or(u64::MAX, InodeId::get)
}

/// How a workload mixes operations and applier work.
#[derive(Clone, Copy)]
pub(crate) struct Mix {
    pub(crate) ops: usize,
    pub(crate) keep: fn(&Call) -> bool,
    /// Percent of steps followed by `apply_pending`.
    pub(crate) apply: u64,
    /// Percent of steps followed by an explicit checkpoint.
    pub(crate) checkpoint: u64,
    /// A record variant to aim at: most steps come from [`targeted`] (R-MB3-26).
    pub(crate) want: Option<&'static str>,
    /// Percent of steps that come from [`targeted`] when `want` is set.
    pub(crate) aim: u64,
}

fn any_op(_: &Call) -> bool {
    true
}

fn data_heavy(call: &Call) -> bool {
    matches!(
        call.op,
        Op::Create { .. }
            | Op::Write { .. }
            | Op::Setattr { .. }
            | Op::Read { .. }
            | Op::Unlink { .. }
    )
}

fn namespace_heavy(call: &Call) -> bool {
    matches!(
        call.op,
        Op::Create { .. }
            | Op::Mkdir { .. }
            | Op::Rename { .. }
            | Op::Rmdir { .. }
            | Op::Unlink { .. }
            | Op::Write { .. }
    )
}

/// Root only, namespace operations that make and break names: most of them succeed, so the
/// crash lands inside a LINK or SYMLINK record often enough to count (R-MB3 acceptance).
fn links_root(call: &Call) -> bool {
    call.who.is_root()
        && matches!(
            call.op,
            Op::Symlink { .. }
                | Op::Link { .. }
                | Op::Unlink { .. }
                | Op::Rename { .. }
                | Op::Create { .. }
        )
}

fn links_heavy(call: &Call) -> bool {
    matches!(
        call.op,
        Op::Symlink { .. }
            | Op::Link { .. }
            | Op::Unlink { .. }
            | Op::Rename { .. }
            | Op::Create { .. }
            | Op::CreateExcl { .. }
            | Op::Mkdir { .. }
            | Op::Rmdir { .. }
            | Op::Setattr { .. }
    )
}

fn below(rng: &mut SeededRng, n: u64) -> u64 {
    rng.next_u64().unwrap() % n.max(1)
}

/// A root call that produces the record variant `want` on the current model, or, when the model
/// lacks what the variant needs (an empty directory, a file with two names, ...), the root call
/// that makes it. This is how the sweep reaches the rare variants (R-MB3-26): random draws
/// almost never rename over an empty directory or over a hard link.
fn targeted(rng: &mut SeededRng, m: &Model, want: &str) -> Call {
    let attrs = m.all_attrs();
    let by_id: std::collections::BTreeMap<InodeId, &model::Attr> =
        attrs.iter().map(|a| (a.ino, a)).collect();
    // Every `(directory, name, child)`.
    let mut entries = Vec::new();
    for a in &attrs {
        if let Some(list) = m.dir_entries(a.ino) {
            for (name, child) in list {
                entries.push((a.ino, name, child));
            }
        }
    }
    let is_dir = |i: InodeId| {
        by_id
            .get(&i)
            .is_some_and(|a| a.file_type == model::FileType::Directory)
    };
    let nlink = |i: InodeId| by_id.get(&i).map_or(0, |a| a.nlink);
    let under = |mut d: InodeId, anc: InodeId| {
        for _ in 0..64 {
            if d == anc {
                return true;
            }
            if d == InodeId::ROOT {
                return false;
            }
            match by_id.get(&d).and_then(|a| a.parent) {
                Some(p) => d = p,
                None => return false,
            }
        }
        true
    };
    let nondirs: Vec<_> = entries.iter().filter(|(_, _, c)| !is_dir(*c)).collect();
    let dirs: Vec<InodeId> = attrs
        .iter()
        .filter(|a| a.file_type == model::FileType::Directory)
        .map(|a| a.ino)
        .collect();
    let pick = |rng: &mut SeededRng, n: usize| usize::try_from(below(rng, n as u64)).unwrap_or(0);
    let fresh = |rng: &mut SeededRng| format!("t{}", below(rng, 100_000)).into_bytes();
    let any_dir = |rng: &mut SeededRng| dirs[pick(rng, dirs.len())];
    let make_file = |rng: &mut SeededRng| {
        rc(Op::Create {
            dir: any_dir(rng),
            name: fresh(rng),
            mode: 0o644,
        })
    };
    let make_dir = |rng: &mut SeededRng| {
        rc(Op::Mkdir {
            dir: any_dir(rng),
            name: fresh(rng),
            mode: 0o755,
        })
    };
    let rename = |sdir, sname: &[u8], ddir, dname: &[u8]| {
        rc(Op::Rename {
            sdir,
            sname: sname.to_vec(),
            ddir,
            dname: dname.to_vec(),
        })
    };
    match want {
        "rmdir" => {
            let empty: Vec<_> = entries
                .iter()
                .filter(|(_, _, c)| is_dir(*c) && m.dir_entries(*c).is_some_and(|e| e.is_empty()))
                .collect();
            if empty.is_empty() {
                return make_dir(rng);
            }
            let (dir, name, _) = empty[pick(rng, empty.len())];
            rc(Op::Rmdir {
                dir: *dir,
                name: name.clone(),
            })
        }
        "rename_plain" => {
            if entries.is_empty() {
                return make_file(rng);
            }
            let (sdir, sname, moved) = &entries[pick(rng, entries.len())];
            let ddirs: Vec<InodeId> = dirs
                .iter()
                .copied()
                .filter(|d| !under(*d, *moved))
                .collect();
            if ddirs.is_empty() {
                return make_file(rng);
            }
            rename(*sdir, sname, ddirs[pick(rng, ddirs.len())], &fresh(rng))
        }
        "rename_over_file" | "rename_over_link" => {
            let over_link = want == "rename_over_link";
            let targets: Vec<_> = nondirs
                .iter()
                .filter(|(_, _, c)| (nlink(*c) > 1) == over_link)
                .collect();
            let movers: Vec<_> = nondirs.iter().collect();
            if !targets.is_empty() {
                let (ddir, dname, victim) = targets[pick(rng, targets.len())];
                let others: Vec<_> = movers.iter().filter(|(_, _, c)| c != victim).collect();
                if others.is_empty() {
                    // Only one inode has names: make a second one to move.
                    return make_file(rng);
                }
                let (sdir, sname, _) = others[pick(rng, others.len())];
                return rename(*sdir, sname, *ddir, dname);
            }
            if over_link && !nondirs.is_empty() {
                // Give a file a second name.
                let (_, _, c) = nondirs[pick(rng, nondirs.len())];
                return rc(Op::Link {
                    ino: *c,
                    dir: any_dir(rng),
                    name: fresh(rng),
                });
            }
            make_file(rng)
        }
        "rename_over_dir" => {
            let empties: Vec<_> = entries
                .iter()
                .filter(|(_, _, c)| is_dir(*c) && m.dir_entries(*c).is_some_and(|e| e.is_empty()))
                .collect();
            let subdirs: Vec<_> = entries.iter().filter(|(_, _, c)| is_dir(*c)).collect();
            if empties.is_empty() || subdirs.len() < 2 {
                return make_dir(rng);
            }
            let (ddir, dname, victim) = empties[pick(rng, empties.len())];
            let movers: Vec<_> = subdirs
                .iter()
                .filter(|(_, _, c)| c != victim && !under(*ddir, *c))
                .collect();
            if movers.is_empty() {
                return make_dir(rng);
            }
            let (sdir, sname, _) = movers[pick(rng, movers.len())];
            rename(*sdir, sname, *ddir, dname)
        }
        "create_excl" => rc(Op::CreateExcl {
            dir: any_dir(rng),
            name: fresh(rng),
            mode: 0o600,
            verifier: [1 + u8::try_from(below(rng, 200)).unwrap_or(0); 8],
        }),
        _ => {
            // "unlink_survivor": a name of a file that has another.
            let multi: Vec<_> = nondirs.iter().filter(|(_, _, c)| nlink(*c) > 1).collect();
            if !multi.is_empty() {
                let (dir, name, _) = multi[pick(rng, multi.len())];
                return rc(Op::Unlink {
                    dir: *dir,
                    name: name.clone(),
                });
            }
            if nondirs.is_empty() {
                return make_file(rng);
            }
            let (_, _, c) = nondirs[pick(rng, nondirs.len())];
            rc(Op::Link {
                ino: *c,
                dir: any_dir(rng),
                name: fresh(rng),
            })
        }
    }
}

fn generate(rng: &mut SeededRng, m: &Model, keep: fn(&Call) -> bool) -> Call {
    let mut op = model::generate_call(rng, m);
    for _ in 0..50 {
        if keep(&op) {
            break;
        }
        op = model::generate_call(rng, m);
    }
    op
}

/// Crash points of the sweep by the record variant they fired in (the lab and nightly runs assert
/// a floor per variant, R-MB3-26).
static INFLIGHT: std::sync::Mutex<std::collections::BTreeMap<&'static str, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn tally_inflight(t: &Trace) {
    if let Some(variant) = t.fired
        && let Ok(mut m) = INFLIGHT.lock()
    {
        *m.entry(variant).or_default() += 1;
    }
}

/// Runs one operation on both sides and records it in the trace; `true` if the crash fired.
pub(crate) fn step(s: &Stack, v: &TVfs, m: &mut Model, op: &Call, t: &mut Trace) -> bool {
    let before = v.last_lsn();
    let variant = variant_of(m, op);
    let want = model::apply(m, op, &*s.clock);
    assert_ne!(
        want,
        Outcome::ModelLimit,
        "the generator hit the model limit"
    );
    let got = run_vfs(v, op);
    let after = v.last_lsn();
    t.probe(v, m);
    if s.cd.fired() {
        if !matches!(want, Outcome::Err(_)) {
            t.fired = variant;
        }
        if got == want {
            // Completed although the crash fired meanwhile (I-4): a durable success is an
            // acknowledgement like any other.
            if after > before {
                t.snaps.push((after, m.clone()));
            }
            if acks_durably(op, &got) {
                t.acked = after;
            }
        } else {
            // A result that differs from the model is acceptable only as the failure the crash
            // caused; a wrong success must not pass as the interrupted operation.
            assert!(
                matches!(got, Outcome::Err(_)),
                "crash fired but {op:?} returned {got:?}, the model says {want:?}"
            );
            if after > before {
                t.inflight = Some((before, m.clone()));
            }
        }
        return true;
    }
    assert_eq!(got, want, "outcome differs for {op:?}");
    if after > before {
        t.snaps.push((after, m.clone()));
    }
    if acks_durably(op, &got) {
        t.acked = after;
    }
    false
}

/// A random workload; `true` if the crash fired.
fn drive(
    s: &Stack,
    v: &TVfs,
    m: &mut Model,
    rng: &mut SeededRng,
    mix: &Mix,
    t: &mut Trace,
) -> bool {
    for _ in 0..mix.ops {
        let op = match mix.want {
            Some(want) if below(rng, 100) < mix.aim => targeted(rng, m, want),
            _ => generate(rng, m, mix.keep),
        };
        if step(s, v, m, &op, t) {
            return true;
        }
        s.clock
            .advance(std::time::Duration::from_millis(below(rng, 700)));
        let roll = below(rng, 100);
        if roll < mix.apply {
            let _ = v.apply_pending();
        } else if roll < mix.apply + mix.checkpoint {
            let _ = v.checkpoint();
        }
        if s.cd.fired() {
            return true;
        }
    }
    false
}

/// Checks a recovered dataset against the trace (module docs).
pub(crate) fn check_recovered(s: &Stack, v: &TVfs, t: &Trace, ctx: &str) {
    let r = v.last_lsn();
    assert!(
        r >= t.acked,
        "{ctx}: acknowledged up to {} but the journal ends at {r}",
        t.acked
    );
    let i = t
        .snaps
        .iter()
        .rposition(|(l, _)| *l <= r)
        .unwrap_or_else(|| panic!("{ctx}: journal end {r} is before the open state"));
    let got = vfs_state(v).unwrap_or_else(|e| panic!("{ctx}: state unreadable: {e}"));
    let mut expected = &t.snaps[i].1;
    if model_state(expected) != got {
        match &t.inflight {
            Some((before, after)) if i + 1 == t.snaps.len() && r > *before => {
                assert_eq!(
                    model_state(after),
                    got,
                    "{ctx}: neither before nor after the interrupted operation (end {r})"
                );
                expected = after;
            }
            _ => {
                assert_eq!(
                    model_state(expected),
                    got,
                    "{ctx}: recovered state is not the model after LSN {} (journal end {r})",
                    t.snaps[i].0
                );
            }
        }
    }
    expected.check_invariants().unwrap();
    let state: State = model_state(expected);
    let (inodes, dirents, cookies) = engine_counts(&s.engine.inner);
    let entries: usize = state.dirs.values().map(Vec::len).sum();
    assert_eq!(
        inodes,
        state.attrs.len(),
        "{ctx}: orphan or missing inode keys"
    );
    assert_eq!(dirents, entries, "{ctx}: orphan or missing dirent keys");
    assert_eq!(
        cookies, entries,
        "{ctx}: cookie index differs from the dirents"
    );
    let files: Vec<InodeId> = state.files.keys().copied().collect();
    assert_eq!(
        s.data.files().unwrap(),
        files,
        "{ctx}: data plane files differ"
    );
    // I-1: the host files themselves (the API stops at the inode size, so a stale tail would
    // stay hidden until an extend exposes it).
    for (&ino, bytes) in &state.files {
        assert_eq!(
            s.data.size(ino).unwrap(),
            Some(bytes.len() as u64),
            "{ctx}: host size of {ino}"
        );
        assert_eq!(
            &host_bytes(&s.data, ino, bytes.len()),
            bytes,
            "{ctx}: host bytes of {ino}"
        );
    }
    // M-1: recovery ends fully applied and checkpointed, with the limit at or above the next id.
    assert_eq!(v.applied_lsn().unwrap(), r, "{ctx}: not fully applied");
    let engine = s.engine.inner.read().unwrap();
    let k = decode_data_lsn(&engine.get(&checkpoint_key()).unwrap().unwrap()).unwrap();
    assert_eq!(k, r, "{ctx}: K is not the journal end");
    let limit = decode_limit(&engine.get(&alloc_key()).unwrap().unwrap()).unwrap();
    drop(engine);
    let next = v.next_inode_id().unwrap();
    assert!(
        limit >= next,
        "{ctx}: limit {limit} below the next id {next}"
    );
    // I-2: no id a reader saw is handed out again.
    assert!(
        next >= t.visible_next,
        "{ctx}: next id {next} would reuse ids below {}",
        t.visible_next
    );
    // I-1: extending every file exposes no stale host bytes, through the API and on the host.
    let mut m = expected.clone();
    for (&ino, bytes) in &state.files {
        let grown = bytes.len() + 5000;
        let ops = [
            rc(Op::Setattr {
                ino,
                set: model::SetAttr {
                    size: Some(grown as u64),
                    ..model::SetAttr::default()
                },
            }),
            rc(Op::Read {
                ino,
                offset: 0,
                len: u32::try_from(grown).unwrap(),
            }),
        ];
        for op in ops {
            assert_eq!(
                run_vfs(v, &op),
                model::apply(&mut m, &op, &*s.clock),
                "{ctx}: {op:?} after recovery"
            );
        }
    }
    v.apply_pending().unwrap();
    for &ino in state.files.keys() {
        let want = m.file_bytes(ino).unwrap();
        assert_eq!(
            host_bytes(&s.data, ino, want.len()),
            want,
            "{ctx}: host bytes of {ino} after the extend"
        );
    }
    // I-2: a create after recovery gets a fresh id.
    let fresh = v
        .create(&root(), InodeId::ROOT, b"fresh-after-recovery", 0o644)
        .unwrap_or_else(|e| panic!("{ctx}: create after recovery: {e}"))
        .ino;
    assert!(
        fresh.get() >= t.visible_next && !state.attrs.iter().any(|a| a.ino == fresh),
        "{ctx}: id {fresh} handed out again"
    );
}

/// The whole host file, up to `len` bytes (small test files).
fn host_bytes(data: &SimData, ino: InodeId, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < len {
        let want = (len - out.len()).min(crate::data::MAX_IO);
        let chunk = data.read_at(ino, out.len() as u64, want).unwrap();
        if chunk.is_empty() {
            break;
        }
        out.extend_from_slice(&chunk);
    }
    out
}

/// Opens after a crash, optionally crashing again during recovery first.
pub(crate) fn reopen(s: &mut Stack, rng: &mut SeededRng, options: VfsOptions, again: bool) -> TVfs {
    if again {
        s.cd.arm(1 + below(rng, 40), None);
        let first = s.open(options.clone());
        let power = below(rng, 2) == 0;
        drop(first);
        s.crash(power, rng);
    }
    s.cd.disarm();
    s.open(options).expect("recovery after a crash")
}

pub(super) fn sweep_options() -> VfsOptions {
    VfsOptions {
        checkpoint_bytes: 3000,
        ..manual_options()
    }
}

/// One point of the sweep: a dry run counts the I/O calls of the workload, the real run crashes
/// before a random one of them (or after the end).
pub(super) fn sweep_point_with_options(seed: u64, mix: &Mix, options: VfsOptions) {
    sweep_point_with(seed, mix, options, |_| (), |_, _| ());
}

/// As above, with `setup` on the new dataset and `check` on the recovered one, before and after
/// [`check_recovered`] uses it.
pub(super) fn sweep_point_with(
    seed: u64,
    mix: &Mix,
    options: VfsOptions,
    setup: fn(&TVfs),
    check: fn(&TVfs, &str),
) -> Option<&'static str> {
    let total = {
        let s = Stack::new();
        let v = s.open(options.clone()).unwrap();
        setup(&v);
        let start = s.cd.calls();
        let mut m = Model::new(&*s.clock);
        let mut t = Trace::new(&v, &m);
        let mut rng = SeededRng::new(seed);
        assert!(!drive(&s, &v, &mut m, &mut rng, mix, &mut t));
        s.cd.calls() - start
    };
    let mut pick = SeededRng::new(seed ^ 0x9e37_79b9_7f4a_7c15);
    let point = 1 + below(&mut pick, total + 1);
    let mut s = Stack::new();
    let v = s.open(options.clone()).unwrap();
    setup(&v);
    let mut m = Model::new(&*s.clock);
    let mut t = Trace::new(&v, &m);
    s.cd.arm(point, None);
    let mut rng = SeededRng::new(seed);
    drive(&s, &v, &mut m, &mut rng, mix, &mut t);
    tally_inflight(&t);
    drop(v);
    let power = below(&mut pick, 2) == 0;
    s.crash(power, &mut pick);
    let again = below(&mut pick, 4) == 0;
    let v = reopen(&mut s, &mut pick, options, again);
    let ctx = format!("seed {seed} point {point}/{total} power {power} again {again}");
    check(&v, &ctx);
    check_recovered(&s, &v, &t, &ctx);
    check(&v, &ctx);
    t.fired
}

fn sweep_point(seed: u64, mix: &Mix) {
    let mut options = sweep_options();
    if seed.is_multiple_of(5) {
        // Checkpoints by the number of records, and writers that wait.
        options.checkpoint_records = 8;
        options.max_pending_records = 10;
    }
    sweep_point_with_options(seed, mix, options);
}

pub(super) const MIXES: [Mix; 12] = [
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 5,
        want: None,
        aim: 0,
    },
    Mix {
        ops: 40,
        keep: data_heavy,
        apply: 25,
        checkpoint: 5,
        want: None,
        aim: 0,
    },
    Mix {
        ops: 40,
        keep: namespace_heavy,
        apply: 30,
        checkpoint: 8,
        want: None,
        aim: 0,
    },
    Mix {
        ops: 40,
        keep: links_heavy,
        apply: 30,
        checkpoint: 6,
        want: None,
        aim: 0,
    },
    Mix {
        ops: 40,
        keep: links_root,
        apply: 30,
        checkpoint: 6,
        want: None,
        aim: 0,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("rmdir"),
        aim: 67,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("rename_plain"),
        aim: 67,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("rename_over_file"),
        aim: 67,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("rename_over_link"),
        aim: 90,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("create_excl"),
        aim: 67,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("rename_over_dir"),
        aim: 67,
    },
    Mix {
        ops: 40,
        keep: any_op,
        apply: 30,
        checkpoint: 6,
        want: Some("unlink_survivor"),
        aim: 67,
    },
];

/// §8.3 "CREATE, MKDIR, UNLINK, RMDIR, SETATTR, WRITE (volatile and durable)" and the G4 sweep:
/// `NEROFS_VFS_CRASH_POINTS` points (CI default 300; the lab run uses ≥ 10 000).
#[test]
fn crash_random_workload() {
    let points = env_count("NEROFS_VFS_CRASH_POINTS", 300);
    let base = env_count("NEROFS_VFS_CRASH_SEED", 0x00c0_ffee);
    for p in 0..points {
        // The mix follows from the seed, so NEROFS_VFS_CRASH_SEED=<seed> with one point
        // reproduces any failure (M-3).
        let seed = base.wrapping_add(p);
        sweep_point(seed, &MIXES[(seed % MIXES.len() as u64) as usize]);
    }
    println!("crash sweep: {points} crash points passed");
    let tally = INFLIGHT.lock().unwrap().clone();
    println!(
        "crash sweep: seeds {base:#x}..+{points}, crash points fired inside a record variant: {tally:?}"
    );
    let floor = env_count("NEROFS_VFS_CRASH_MIN_PER_KIND", 0);
    for variant in VARIANTS {
        let n = tally.get(variant).copied().unwrap_or(0);
        assert!(
            n >= floor,
            "only {n} crash points fired inside a {variant} record (floor {floor}, tally {tally:?})"
        );
    }
}

/// Runs `setup` (durable, applied), then crashes before every I/O call of `action` in turn
/// (both crash modes) and checks the recovered state.
fn every_point(
    name: &str,
    setup: &[Call],
    action: impl Fn(&Stack, &TVfs, &mut Model, &mut Trace) -> bool,
) {
    let options = manual_options();
    let prepare = || {
        let s = Stack::new();
        let v = s.open(options.clone()).unwrap();
        let mut m = Model::new(&*s.clock);
        let mut t = Trace::new(&v, &m);
        for op in setup {
            assert!(!step(&s, &v, &mut m, op, &mut t), "{name}: setup crashed");
        }
        v.apply_pending().unwrap();
        (s, v, m, t)
    };
    let total = {
        let (s, v, mut m, mut t) = prepare();
        let start = s.cd.calls();
        assert!(!action(&s, &v, &mut m, &mut t), "{name}: dry run crashed");
        s.cd.calls() - start
    };
    assert!(total > 0, "{name}: the action does no I/O");
    for point in 1..=total {
        for power in [false, true] {
            let (mut s, v, mut m, mut t) = prepare();
            s.cd.arm(point, None);
            action(&s, &v, &mut m, &mut t);
            drop(v);
            let mut rng = SeededRng::new(point * 2 + u64::from(power));
            s.crash(power, &mut rng);
            let v = reopen(&mut s, &mut rng, options.clone(), false);
            check_recovered(
                &s,
                &v,
                &t,
                &format!("{name}: point {point}/{total} power {power}"),
            );
        }
    }
}

fn rc(op: Op) -> Call {
    Call { who: root(), op }
}

fn create(dir: u64, name: &[u8]) -> Call {
    rc(Op::Create {
        dir: id(dir),
        name: name.to_vec(),
        mode: 0o644,
    })
}

fn mkdir(dir: u64, name: &[u8]) -> Call {
    rc(Op::Mkdir {
        dir: id(dir),
        name: name.to_vec(),
        mode: 0o755,
    })
}

fn write(ino: u64, offset: u64, data: &[u8], class: Durability) -> Call {
    rc(Op::Write {
        ino: id(ino),
        offset,
        data: data.to_vec(),
        class,
    })
}

fn rename(sdir: u64, sname: &[u8], ddir: u64, dname: &[u8]) -> Call {
    rc(Op::Rename {
        sdir: id(sdir),
        sname: sname.to_vec(),
        ddir: id(ddir),
        dname: dname.to_vec(),
    })
}

/// Root (1) holds d1 (2) and d2 (3); d1 holds f (4, 9000 bytes) and sub (6); d2 holds g (5) and
/// the empty directory e (7).
fn tree() -> Vec<Call> {
    vec![
        mkdir(1, b"d1"),
        mkdir(1, b"d2"),
        create(2, b"f"),
        write(4, 0, &[7u8; 9000], Durability::LocalDurable),
        create(3, b"g"),
        write(5, 100, b"gg", Durability::Volatile),
        mkdir(2, b"sub"),
        mkdir(3, b"e"),
        rc(Op::Sync),
    ]
}

/// One operation, then apply and checkpoint: every I/O call of the whole transition.
fn op_then_apply(op: Call) -> impl Fn(&Stack, &TVfs, &mut Model, &mut Trace) -> bool {
    move |s, v, m, t| {
        if step(s, v, m, &op, t) {
            return true;
        }
        let _ = v.apply_pending();
        let _ = v.checkpoint();
        s.cd.fired()
    }
}

/// §8.3 INIT, first open.
#[test]
fn crash_during_init() {
    let total = {
        let s = Stack::new();
        let _v = s.open(manual_options()).unwrap();
        s.cd.calls()
    };
    assert!(total >= 3, "first open does {total} I/O calls");
    for point in 1..=total {
        for power in [false, true] {
            let mut s = Stack::new();
            s.cd.arm(point, None);
            assert!(s.open(manual_options()).is_err(), "point {point}");
            let mut rng = SeededRng::new(point);
            s.crash(power, &mut rng);
            let v = s.open(manual_options()).unwrap();
            let m = Model::new(&*s.clock);
            let t = Trace {
                snaps: vec![(Lsn::new(1), m)],
                inflight: None,
                acked: Lsn::ZERO,
                visible_next: 2,
                fired: None,
            };
            check_recovered(&s, &v, &t, &format!("init point {point} power {power}"));
        }
    }
}

fn with_profile(profile: SemanticProfile) -> VfsOptions {
    VfsOptions {
        profile,
        ..manual_options()
    }
}

/// INIT and the profile are two records: a first open stopped anywhere, also between them, must
/// leave a dataset that opens with the configured profile, and only with that one.
#[test]
fn crash_during_init_keeps_the_configured_profile() {
    for profile in [SemanticProfile::Mixed, SemanticProfile::Windows] {
        let total = {
            let s = Stack::new();
            let _v = s.open(with_profile(profile)).unwrap();
            s.cd.calls()
        };
        for point in 1..=total {
            for power in [false, true] {
                let ctx = format!("{profile:?} point {point} power {power}");
                let mut s = Stack::new();
                s.cd.arm(point, None);
                assert!(s.open(with_profile(profile)).is_err(), "{ctx}");
                s.crash(power, &mut SeededRng::new(point));
                let v = s.open(with_profile(profile)).expect(&ctx);
                assert_eq!(v.profile(), profile, "{ctx}");
                v.create(&root(), InodeId::ROOT, b"Report", 0o644).unwrap();
                let e = v
                    .create(&root(), InodeId::ROOT, b"report", 0o644)
                    .unwrap_err();
                assert_eq!(e.kind(), ErrorKind::AlreadyExists, "{ctx}");
                v.close().unwrap();
                s.open(with_profile(profile)).expect(&ctx);
                let e = s.open(manual_options()).map(|_| ()).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{ctx}");
            }
        }
    }
}

/// Only an unfinished first open takes the profile from the configuration. An empty dataset that
/// has been open once keeps its own.
#[test]
fn an_empty_posix_dataset_is_not_switched_by_the_configuration() {
    let s = Stack::new();
    s.open(manual_options()).unwrap().close().unwrap();
    let e = s
        .open(with_profile(SemanticProfile::Windows))
        .map(|_| ())
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidConfig);
    s.open(manual_options()).unwrap();
}

/// A profile switch stopped anywhere has happened or has not. The dataset opens with that profile
/// in the configuration, and refuses the other one.
#[test]
fn crash_during_switch_profile_is_atomic() {
    let to = SemanticProfile::Mixed;
    let prepare = || {
        let s = Stack::new();
        let v = s.open(manual_options()).unwrap();
        v.create(&root(), InodeId::ROOT, b"Report", 0o644).unwrap();
        (s, v)
    };
    let total = {
        let (s, v) = prepare();
        let before = s.cd.calls();
        v.switch_profile(to).unwrap();
        s.cd.calls() - before
    };
    let (mut old, mut new) = (0, 0);
    for point in 1..=total {
        for power in [false, true] {
            let ctx = format!("point {point} power {power}");
            let (mut s, v) = prepare();
            s.cd.arm(point, None);
            let _ = v.switch_profile(to);
            drop(v);
            s.crash(power, &mut SeededRng::new(point));
            let posix = s.open(manual_options()).map(|v| v.profile());
            let mixed = s.open(with_profile(to)).map(|v| {
                assert!(v.lookup(&root(), InodeId::ROOT, b"rEPORT").is_ok(), "{ctx}");
                v.profile()
            });
            match (posix, mixed) {
                (Ok(p), Err(e)) => {
                    assert_eq!(p, SemanticProfile::Posix, "{ctx}");
                    assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{ctx}");
                    old += 1;
                }
                (Err(e), Ok(p)) => {
                    assert_eq!(p, to, "{ctx}");
                    assert_eq!(e.kind(), ErrorKind::InvalidConfig, "{ctx}");
                    new += 1;
                }
                (p, m) => panic!("{ctx}: posix {p:?}, mixed {m:?}"),
            }
        }
    }
    assert!(old > 0 && new > 0, "{old} not switched, {new} switched");
}

/// §8.3 ALLOC + CREATE/MKDIR: a handle to a lost create never resolves to a new inode.
#[test]
fn crash_ids_never_reused() {
    let options = manual_options();
    let total = {
        let s = Stack::new();
        let v = s.open(options.clone()).unwrap();
        v.create(&root(), InodeId::ROOT, b"a", 0o644).unwrap();
        let start = s.cd.calls();
        v.create(&root(), InodeId::ROOT, b"b", 0o644).unwrap();
        s.cd.calls() - start
    };
    let mut unnoticed = 0;
    for point in 1..=total {
        for power in [false, true] {
            let mut s = Stack::new();
            let v = s.open(options.clone()).unwrap();
            let a = v.create(&root(), InodeId::ROOT, b"a", 0o644).unwrap().ino;
            s.cd.arm(point, None);
            let b = v.create(&root(), InodeId::ROOT, b"b", 0o644);
            // Only the durable mark can fail without failing the create.
            unnoticed += u32::from(b.is_ok());
            // The id the lost create took (readers could have seen it).
            let seen = v.next_inode_id().unwrap() - 1;
            drop(v);
            let mut rng = SeededRng::new(point);
            s.crash(power, &mut rng);
            let v = s.open(options.clone()).unwrap();
            assert_eq!(v.getattr(a).unwrap().ino, a);
            match v.lookup(&root(), InodeId::ROOT, b"b") {
                Ok(attr) => assert_eq!(attr.ino.get(), seen),
                Err(e) => {
                    assert!(b.is_err(), "point {point}");
                    assert_eq!(e.kind(), ErrorKind::NotFound);
                    assert_eq!(kind_of(v.getattr(id(seen))), ErrorKind::Stale);
                }
            }
            let c = v.create(&root(), InodeId::ROOT, b"c", 0o644).unwrap().ino;
            assert!(c.get() > seen, "id {c} reissued (seen {seen})");
            assert!(c.get() >= crate::vfs::INIT_LIMIT + crate::vfs::ID_BLOCK);
        }
    }
    assert_eq!(unnoticed, 2, "one write, with and without a power loss");
}

fn kind_of<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.unwrap_err().kind()
}

/// §8.3 RENAME: same dir, cross dir, replace file, replace empty dir, directory move.
#[test]
fn crash_rename_is_atomic() {
    let cases = [
        ("same dir", rename(2, b"f", 2, b"f2")),
        ("cross dir", rename(2, b"f", 3, b"f")),
        ("replace file", rename(2, b"f", 3, b"g")),
        ("replace empty dir", rename(2, b"sub", 3, b"e")),
        ("directory move", rename(2, b"sub", 3, b"sub")),
    ];
    for (name, op) in cases {
        every_point(name, &tree(), op_then_apply(op));
    }
}

/// §8.3 applier batch: the data effects are on the host, the engine commit is lost.
#[test]
fn crash_between_data_and_engine_apply() {
    for power in [false, true] {
        let s = Stack::new();
        let v = s.open(manual_options()).unwrap();
        let mut m = Model::new(&*s.clock);
        let mut t = Trace::new(&v, &m);
        for op in tree() {
            assert!(!step(&s, &v, &mut m, &op, &mut t));
        }
        let applied_before = v.applied_lsn().unwrap();
        s.cd.arm(1, Some(super::crash::Io::Engine));
        assert!(v.apply_pending().is_err());
        assert!(s.cd.fired());
        // Data effects of the batch reached the host before the failed commit.
        assert!(!s.data.files().unwrap().is_empty());
        assert_eq!(
            s.engine.inner.read().unwrap().applied_lsn().unwrap(),
            applied_before
        );
        drop(v);
        let mut s = s;
        let mut rng = SeededRng::new(17 + u64::from(power));
        s.crash(power, &mut rng);
        let v = reopen(&mut s, &mut rng, manual_options(), false);
        check_recovered(&s, &v, &t, &format!("data then engine, power {power}"));
    }
}

/// §8.3 lazy commit kept, host data lost (R-1.5-5): data replay starts at K + 1, not L + 1.
#[test]
fn crash_engine_ahead_of_data() {
    for seed in 0..40u64 {
        let mut s = Stack::new();
        let v = s.open(manual_options()).unwrap();
        let mut m = Model::new(&*s.clock);
        let mut t = Trace::new(&v, &m);
        for op in tree() {
            assert!(!step(&s, &v, &mut m, &op, &mut t));
        }
        assert!(!step(
            &s,
            &v,
            &mut m,
            &write(4, 4000, &[9u8; 5000], Durability::LocalDurable),
            &mut t
        ));
        v.apply_pending().unwrap();
        let last = v.last_lsn();
        drop(v);
        let mut rng = SeededRng::new(seed);
        s.crash_keep_engine(seed % 2 == 0, true, &mut rng);
        let r = s.engine.inner.read().unwrap();
        let l = r.applied_lsn().unwrap();
        let k = r
            .get(&nerofs_metadata::schema::checkpoint_key())
            .unwrap()
            .map(|b| nerofs_metadata::schema::decode_data_lsn(&b).unwrap())
            .unwrap();
        drop(r);
        assert_eq!(l, last, "the lazy commit is kept");
        assert!(k < l, "K {k} must be behind L {l}");
        let v = s.open(manual_options()).unwrap();
        check_recovered(&s, &v, &t, &format!("engine ahead, seed {seed}"));
    }
}

/// §8.3 checkpoint steps 1, 2, 3 (data sync, engine checkpoint commit, retirement).
#[test]
fn crash_during_checkpoint() {
    let mut setup = tree();
    for i in 0..6u64 {
        setup.push(write(4, i * 3000, &[i as u8; 3000], Durability::Volatile));
    }
    setup.push(rc(Op::Sync));
    every_point("checkpoint", &setup, |s, v, _m, _t| {
        let _ = v.checkpoint();
        s.cd.fired()
    });
}

/// §8.3 recovery replay and recovery checkpoint: a second crash at every I/O call of recovery.
#[test]
fn crash_during_recovery() {
    let options = manual_options();
    for seed in 0..3u64 {
        for power in [false, true] {
            let build = || {
                let mut s = Stack::new();
                let v = s.open(options.clone()).unwrap();
                let mut m = Model::new(&*s.clock);
                let mut t = Trace::new(&v, &m);
                let mut rng = SeededRng::new(seed);
                let mix = Mix {
                    ops: 30,
                    keep: any_op,
                    apply: 20,
                    checkpoint: 3,
                    want: None,
                    aim: 0,
                };
                assert!(!drive(&s, &v, &mut m, &mut rng, &mix, &mut t));
                drop(v);
                let mut crash_rng = SeededRng::new(seed + 100);
                s.crash(power, &mut crash_rng);
                (s, t)
            };
            let total = {
                let (s, _t) = build();
                let start = s.cd.calls();
                drop(s.open(options.clone()).unwrap());
                s.cd.calls() - start
            };
            for point in 1..=total {
                let (mut s, t) = build();
                s.cd.arm(point, None);
                assert!(s.open(options.clone()).is_err(), "recovery point {point}");
                let mut rng = SeededRng::new(point);
                let second_power = point % 2 == 0;
                s.crash(second_power, &mut rng);
                let v = s.open(options.clone()).unwrap();
                check_recovered(
                    &s,
                    &v,
                    &t,
                    &format!("seed {seed} power {power} recovery point {point}/{total}"),
                );
            }
        }
    }
}

/// §8.3 journal failure state (A5): the failing and every later mutation is `ReadOnly`; reads
/// are served; reopening loses no acknowledged record.
#[test]
fn fail_then_reopen_journal() {
    let mut s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let mut m = Model::new(&*s.clock);
    let mut t = Trace::new(&v, &m);
    for op in tree() {
        assert!(!step(&s, &v, &mut m, &op, &mut t));
    }
    s.dir.fail_sync_in(0).unwrap();
    let before = v.last_lsn();
    let e = v
        .write(&root(), id(4), 0, b"lost?", Durability::LocalDurable)
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ReadOnly);
    model::apply(
        &mut m,
        &write(4, 0, b"lost?", Durability::LocalDurable),
        &*s.clock,
    );
    t.inflight = Some((before, m.clone()));
    assert_eq!(v.failures(), vec![crate::vfs::FailureCause::Journal]);
    assert_eq!(
        kind_of(v.create(&root(), InodeId::ROOT, b"z", 0o644)),
        ErrorKind::ReadOnly
    );
    assert_eq!(kind_of(v.sync()), ErrorKind::ReadOnly);
    // Metadata and data reads are still served after a journal-only failure.
    assert_eq!(v.getattr(id(4)).unwrap().size, 9000);
    assert_eq!(v.read(&root(), id(4), 0, 5).unwrap(), b"lost?");
    // The applier still applies what is durable, and no checkpoint runs.
    v.apply_pending().unwrap();
    assert_eq!(kind_of(v.checkpoint()), ErrorKind::ReadOnly);
    drop(v);
    let mut rng = SeededRng::new(5);
    s.crash(true, &mut rng);
    let v = s.open(manual_options()).unwrap();
    check_recovered(&s, &v, &t, "journal failure");
}

/// A5 with concurrent waiters: every writer waiting in a group commit when the fsync fails gets
/// `ReadOnly`, and every acknowledged write survives the reopen.
#[test]
fn fail_then_reopen_journal_concurrent_waiters() {
    let mut s = Stack::new();
    let options = VfsOptions {
        applier: crate::vfs::ApplierMode::Thread,
        ..manual_options()
    };
    let v = Arc::new(s.open(options.clone()).unwrap());
    let files: Vec<InodeId> = (0..6u8)
        .map(|i| {
            v.create(&root(), InodeId::ROOT, &[b'f', b'0' + i], 0o644)
                .unwrap()
                .ino
        })
        .collect();
    s.dir
        .set_sync_delay(std::time::Duration::from_millis(2))
        .unwrap();
    let acked: Vec<Arc<Mutex<u64>>> = files.iter().map(|_| Arc::new(Mutex::new(0))).collect();
    let threads: Vec<_> = files
        .iter()
        .zip(&acked)
        .map(|(&f, ack)| {
            let v = Arc::clone(&v);
            let ack = Arc::clone(ack);
            std::thread::spawn(move || {
                for n in 0u64.. {
                    match v.write(
                        &root(),
                        f,
                        n * 8,
                        &n.to_be_bytes(),
                        Durability::LocalDurable,
                    ) {
                        Ok(_) => *ack.lock().unwrap() = n + 1,
                        Err(e) => {
                            assert_eq!(e.kind(), ErrorKind::ReadOnly);
                            return;
                        }
                    }
                }
            })
        })
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(50));
    s.dir.fail_sync_in(0).unwrap();
    for th in threads {
        th.join().unwrap();
    }
    assert!(v.failures().contains(&crate::vfs::FailureCause::Journal));
    let v = Arc::try_unwrap(v).unwrap();
    drop(v);
    let mut rng = SeededRng::new(9);
    s.crash(true, &mut rng);
    let v = s.open(manual_options()).unwrap();
    for (f, ack) in files.iter().zip(&acked) {
        let n = *ack.lock().unwrap();
        assert!(n > 0, "a writer never got an acknowledgement");
        let bytes = v.read(&root(), *f, 0, (n * 8) as u32).unwrap();
        for i in 0..n {
            let at = (i * 8) as usize;
            assert_eq!(
                &bytes[at..at + 8],
                &i.to_be_bytes(),
                "acknowledged write {i} of {f} lost"
            );
        }
    }
}

/// §8.3 data-plane failure state: write failure during apply, and fsync failure at checkpoint.
#[test]
fn fail_then_reopen_data() {
    for sync_failure in [false, true] {
        let mut s = Stack::new();
        let v = s.open(manual_options()).unwrap();
        let mut m = Model::new(&*s.clock);
        let mut t = Trace::new(&v, &m);
        for op in tree() {
            assert!(!step(&s, &v, &mut m, &op, &mut t));
        }
        if sync_failure {
            v.apply_pending().unwrap();
            s.data.fail_sync_in(0).unwrap();
            assert!(v.checkpoint().is_err());
        } else {
            s.data.fail_write_in(0).unwrap();
            assert!(v.apply_pending().is_err());
        }
        assert!(v.failures().contains(&crate::vfs::FailureCause::DataPlane));
        assert_eq!(
            kind_of(v.create(&root(), InodeId::ROOT, b"z", 0o644)),
            ErrorKind::ReadOnly
        );
        assert_eq!(v.getattr(id(4)).unwrap().size, 9000);
        assert_eq!(kind_of(v.read(&root(), id(4), 0, 5)), ErrorKind::Io);
        drop(v);
        let mut rng = SeededRng::new(3);
        s.crash(sync_failure, &mut rng);
        let v = s.open(manual_options()).unwrap();
        check_recovered(&s, &v, &t, &format!("data failure, sync {sync_failure}"));
    }
}

/// §8.3 engine failure state: a failed commit fails the dataset until reopened.
#[test]
fn fail_then_reopen_engine() {
    let mut s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let mut m = Model::new(&*s.clock);
    let mut t = Trace::new(&v, &m);
    for op in tree() {
        assert!(!step(&s, &v, &mut m, &op, &mut t));
    }
    s.engine.fail_next_commit.store(true, Ordering::SeqCst);
    assert!(v.apply_pending().is_err());
    assert_eq!(v.failures(), vec![crate::vfs::FailureCause::Engine]);
    assert_eq!(
        kind_of(v.mkdir(&root(), InodeId::ROOT, b"z", 0o755)),
        ErrorKind::ReadOnly
    );
    assert_eq!(v.lookup(&root(), InodeId::ROOT, b"d1").unwrap().ino, id(2));
    assert_eq!(kind_of(v.read(&root(), id(4), 0, 5)), ErrorKind::Io);
    drop(v);
    let mut rng = SeededRng::new(4);
    s.crash(false, &mut rng);
    let v = s.open(manual_options()).unwrap();
    check_recovered(&s, &v, &t, "engine failure");
}

/// I-2: as `crash_ids_never_reused`, with the armed region spanning a block refill (the
/// allocator sits one id below its limit, so the second create appends and syncs an ALLOC).
#[test]
fn crash_ids_never_reused_across_a_block_refill() {
    let options = manual_options();
    let prepare = || {
        let s = Stack::new();
        let v = s.open(options.clone()).unwrap();
        let mut m = Model::new(&*s.clock);
        let mut t = Trace::new(&v, &m);
        assert!(!step(&s, &v, &mut m, &create(1, b"a"), &mut t));
        v.apply_pending().unwrap();
        let limit = {
            let mut a = v.lock_mutation().unwrap();
            a.next = a.limit - 1;
            a.limit
        };
        assert!(m.set_next_inode(id(limit - 1)));
        (s, v, m, t, limit)
    };
    let action = |s: &Stack, v: &TVfs, m: &mut Model, t: &mut Trace| {
        for op in [create(1, b"b"), create(1, b"c"), mkdir(1, b"d")] {
            if step(s, v, m, &op, t) {
                return true;
            }
        }
        let _ = v.apply_pending();
        s.cd.fired()
    };
    let total = {
        let (s, v, mut m, mut t, limit) = prepare();
        let start = s.cd.calls();
        assert!(!action(&s, &v, &mut m, &mut t));
        assert_eq!(
            v.lookup(&root(), InodeId::ROOT, b"c").unwrap().ino.get(),
            limit,
            "refill"
        );
        s.cd.calls() - start
    };
    for point in 1..=total {
        for power in [false, true] {
            let (mut s, v, mut m, mut t, _) = prepare();
            s.cd.arm(point, None);
            action(&s, &v, &mut m, &mut t);
            drop(v);
            let mut rng = SeededRng::new(point * 3 + u64::from(power));
            s.crash(power, &mut rng);
            let v = reopen(&mut s, &mut rng, options.clone(), false);
            check_recovered(
                &s,
                &v,
                &t,
                &format!("refill point {point}/{total} power {power}"),
            );
        }
    }
}

/// I-5: `known_durable`. A damaged record that the engine already applied must not be cut off
/// as a torn tail: the open is refused.
#[test]
fn a_damaged_applied_record_is_corrupt_not_truncated() {
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let f = v.create(&root(), InodeId::ROOT, b"f", 0o644).unwrap().ino;
    v.write(
        &root(),
        f,
        0,
        b"durable and applied",
        Durability::LocalDurable,
    )
    .unwrap();
    v.apply_pending().unwrap();
    assert_eq!(v.applied_lsn().unwrap(), v.last_lsn());
    drop(v);
    let last = super::segment_files(&s.dir).into_iter().max().unwrap();
    let mut bytes = s.dir.durable_bytes(&last).unwrap().unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 0xff;
    s.dir.put_durable(&last, bytes).unwrap();
    assert_eq!(kind_of(s.open(manual_options())), ErrorKind::Corrupt);
}

/// R-1.5-23: a panic in the applier thread fails the dataset; mutators waiting for room and
/// later ones get `ReadOnly` instead of hanging.
#[test]
fn an_applier_panic_fails_the_dataset_and_wakes_waiters() {
    let mut s = Stack::new();
    let options = VfsOptions {
        applier: crate::vfs::ApplierMode::Thread,
        max_pending_bytes: 3000,
        ..manual_options()
    };
    let v = Arc::new(s.open(options.clone()).unwrap());
    let f = v.create(&root(), InodeId::ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"before", Durability::LocalDurable)
        .unwrap();
    for _ in 0..500 {
        if v.applied_lsn().unwrap() == v.last_lsn() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    s.engine.panic_next_commit.store(true, Ordering::SeqCst);
    let writers: Vec<_> = (0..3u64)
        .map(|w| {
            let v = Arc::clone(&v);
            std::thread::spawn(move || {
                for n in 0u64.. {
                    if let Err(e) = v.write(
                        &root(),
                        f,
                        (w * 1000 + n + 1) * 100,
                        &[7; 100],
                        Durability::Volatile,
                    ) {
                        return e.kind();
                    }
                }
                ErrorKind::Io
            })
        })
        .collect();
    for w in writers {
        assert_eq!(w.join().unwrap(), ErrorKind::ReadOnly);
    }
    assert!(v.failures().contains(&crate::vfs::FailureCause::Engine));
    assert_eq!(
        kind_of(v.create(&root(), InodeId::ROOT, b"g", 0o644)),
        ErrorKind::ReadOnly
    );
    assert_eq!(kind_of(v.checkpoint()), ErrorKind::ReadOnly);
    assert_eq!(v.getattr(f).unwrap().ino, f);
    assert_eq!(kind_of(v.read(&root(), f, 0, 6)), ErrorKind::Io);
    drop(Arc::try_unwrap(v).unwrap());
    let mut rng = SeededRng::new(11);
    s.crash(false, &mut rng);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.read(&root(), f, 0, 6).unwrap(), b"before");
}

/// Minor-6: with the applier thread, `checkpoint` and `close` sync the data plane on that
/// thread, never on the caller's.
#[test]
fn thread_mode_checkpoint_and_close_run_on_the_applier_thread() {
    let s = Stack::new();
    let options = VfsOptions {
        applier: crate::vfs::ApplierMode::Thread,
        ..manual_options()
    };
    let v = s.open(options.clone()).unwrap();
    s.cd.sync_threads.lock().unwrap().clear();
    let f = v.create(&root(), InodeId::ROOT, b"f", 0o644).unwrap().ino;
    v.write(&root(), f, 0, b"one", Durability::Volatile)
        .unwrap();
    v.checkpoint().unwrap();
    assert_eq!(v.stats().checkpoints, 1);
    v.write(&root(), f, 3, b"two", Durability::Volatile)
        .unwrap();
    v.close().unwrap();
    let threads = s.cd.sync_threads.lock().unwrap().clone();
    assert_eq!(threads.len(), 2, "{threads:?}");
    assert!(
        threads.iter().all(|t| t == "nerofs-vfs-applier"),
        "{threads:?}"
    );
    let r = s.engine.inner.read().unwrap();
    let k = decode_data_lsn(&r.get(&checkpoint_key()).unwrap().unwrap()).unwrap();
    assert_eq!(k, r.applied_lsn().unwrap());
    drop(r);
    let v = s.open(manual_options()).unwrap();
    assert_eq!(v.read(&root(), f, 0, 10).unwrap(), b"onetwo");
}

/// The applier thread syncs the durable mark once the journal is quiet. What the mark is for is
/// tested in `nerofs-journal`.
#[test]
fn a_quiet_journal_gets_a_durable_mark() {
    use std::time::Duration;

    let s = Stack::new();
    let options = VfsOptions {
        applier: crate::vfs::ApplierMode::Thread,
        ..manual_options()
    };
    let v = s.open(options).unwrap();
    v.create(&root(), InodeId::ROOT, b"f", 0o644).unwrap();
    let last = v.inner.journal.durable_lsn().get().to_be_bytes();
    let marked = |s: &Stack| {
        let mark = s.dir.durable_bytes("durable-mark").unwrap().unwrap();
        [0, 4096].iter().any(|at| mark[at + 28..at + 36] == last)
    };
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        !marked(&s),
        "this clock stands still, so the journal is not quiet yet"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !marked(&s) {
        assert!(
            std::time::Instant::now() < deadline,
            "the mark was never synced"
        );
        s.clock.advance(Duration::from_millis(60));
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------------------------
// MB-3: symlinks, hard links, cookies, epoch
// ---------------------------------------------------------------------------------------------

/// A sequence of calls, each followed by apply and checkpoint: every I/O call of all of them.
fn ops_then_apply(calls: Vec<Call>) -> impl Fn(&Stack, &TVfs, &mut Model, &mut Trace) -> bool {
    move |s, v, m, t| {
        for call in &calls {
            if step(s, v, m, call, t) {
                return true;
            }
            let _ = v.apply_pending();
            let _ = v.checkpoint();
        }
        s.cd.fired()
    }
}

fn link_call(ino: u64, dir: u64, name: &[u8]) -> Call {
    rc(Op::Link {
        ino: id(ino),
        dir: id(dir),
        name: name.to_vec(),
    })
}

fn unlink_call(dir: u64, name: &[u8]) -> Call {
    rc(Op::Unlink {
        dir: id(dir),
        name: name.to_vec(),
    })
}

fn symlink_call(dir: u64, name: &[u8], target: &[u8]) -> Call {
    rc(Op::Symlink {
        dir: id(dir),
        name: name.to_vec(),
        target: target.to_vec(),
    })
}

/// A SYMLINK record is one atomic step: the inode with its target, the dirent, the cookie key
/// and the parent image all appear or none does (every I/O point, both crash modes).
#[test]
fn crash_symlink_is_atomic() {
    every_point(
        "symlink",
        &tree(),
        ops_then_apply(vec![
            symlink_call(2, b"l", b"some/target"),
            symlink_call(3, b"m", &vec![b'x'; 4096]),
            unlink_call(2, b"l"),
        ]),
    );
}

/// LINK, UNLINK of a name with other names left (survivor image), and the last UNLINK.
#[test]
fn crash_link_and_unlink_survivor_is_atomic() {
    every_point(
        "link then unlink survivor",
        &tree(),
        ops_then_apply(vec![
            link_call(4, 3, b"h"),
            link_call(4, 2, b"k"),
            unlink_call(2, b"f"),
            unlink_call(3, b"h"),
            unlink_call(2, b"k"),
        ]),
    );
    // A rename over one of two names keeps the other (survivor of a replaced entry).
    let mut setup = tree();
    setup.push(link_call(4, 3, b"h"));
    every_point(
        "rename over link",
        &setup,
        ops_then_apply(vec![rename(3, b"g", 3, b"h"), rename(2, b"f", 2, b"f")]),
    );
}

/// The cookie index `R` and the dirents `D` stay in step across every transition
/// (`check_recovered` compares the key counts and the listing by cookie).
#[test]
fn crash_cookie_index_matches_dirents() {
    every_point(
        "cookies",
        &tree(),
        ops_then_apply(vec![
            create(3, b"a"),
            create(3, b"b"),
            unlink_call(3, b"a"),
            rename(3, b"b", 2, b"b"),
            rename(2, b"b", 3, b"g"),
            rc(Op::Rmdir {
                dir: id(3),
                name: b"e".to_vec(),
            }),
            symlink_call(3, b"s", b"t"),
            rename(3, b"s", 3, b"g"),
        ]),
    );
}

/// The epoch bump at open is a checkpoint commit: a crash at any I/O call of an open leaves
/// the dataset recoverable, and the next successful open reports a larger boot counter.
#[test]
fn crash_during_epoch_bump() {
    let options = manual_options();
    for power in [false, true] {
        let build = || {
            let mut s = Stack::new();
            let v = s.open(options.clone()).unwrap();
            let mut m = Model::new(&*s.clock);
            let mut t = Trace::new(&v, &m);
            for op in tree() {
                assert!(!step(&s, &v, &mut m, &op, &mut t));
            }
            let first = v.epoch();
            v.close().unwrap();
            let mut rng = SeededRng::new(11);
            s.crash(power, &mut rng);
            (s, t, first)
        };
        let total = {
            let (s, _t, _e) = build();
            let start = s.cd.calls();
            drop(s.open(options.clone()).unwrap());
            s.cd.calls() - start
        };
        for point in 1..=total {
            let (mut s, t, first) = build();
            s.cd.arm(point, None);
            let _ = s.open(options.clone());
            let mut rng = SeededRng::new(point);
            s.crash(point % 2 == 0, &mut rng);
            let v = s.open(options.clone()).unwrap();
            assert!(
                v.epoch() >> 8 > first >> 8,
                "point {point}/{total}: boot {:#x} after {first:#x}",
                v.epoch()
            );
            check_recovered(
                &s,
                &v,
                &t,
                &format!("epoch power {power} point {point}/{total}"),
            );
        }
    }
}
