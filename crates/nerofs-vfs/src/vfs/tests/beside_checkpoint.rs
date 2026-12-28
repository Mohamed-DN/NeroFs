// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What goes on beside a checkpoint that takes long because it reads old chunks from a slow disk.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use nerofs_core::Result;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::SimDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_metadata::mem::MemEngine;
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject};

use super::image::{Place, assert_files, make};
use super::object::{ObjStack, make_crypto};
use super::{DATASET, dyn_clock, manual_options, root};
use crate::data::DataStore;
use crate::data_object::ObjectData;
use crate::vfs::{Vfs, VfsOptions};

const KIB: u64 = 1 << 10;
/// More than is asked for at a time.
const FILE: u64 = 40 << 20;
/// The read of an old chunk at which the checkpoint is held.
const HELD_AT: usize = 20;

const PATIENCE: Duration = Duration::from_secs(60);

#[derive(Debug, Default)]
struct Seen {
    /// Ranges that were announced and not read yet, by pack.
    announced: BTreeMap<u64, Vec<(u64, u64)>>,
    calls: usize,
    reads: usize,
}

/// Packs on a disk that stops at one read of the thread `checkpoint` until it is told to go on.
#[derive(Clone)]
struct SlowPacks {
    inner: SimObject,
    seen: Arc<Mutex<Seen>>,
    /// Tells that it stopped, and waits for the word to go on.
    gate: Arc<Mutex<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

impl PackBackend for SlowPacks {
    fn list_packs(&self) -> Result<Vec<u64>> {
        self.inner.list_packs()
    }
    fn write_pack(&self, id: u64, bytes: &[u8]) -> Result<()> {
        self.inner.write_pack(id, bytes)
    }
    fn read_pack(&self, id: u64) -> Result<Vec<u8>> {
        self.inner.read_pack(id)
    }
    fn read_pack_range(&self, id: u64, at: u64, len: usize) -> Result<Vec<u8>> {
        if thread::current().name() == Some("checkpoint") {
            let reads = {
                let mut seen = self.seen.lock().unwrap();
                let ranges = seen.announced.get(&id).cloned().unwrap_or_default();
                let end = at + len as u64;
                assert!(
                    ranges.iter().any(|(o, l)| *o <= at && end <= o + l),
                    "read without a word before"
                );
                seen.reads += 1;
                seen.reads
            };
            if reads == HELD_AT {
                let gate = self.gate.lock().unwrap();
                gate.0.send(()).unwrap();
                gate.1.recv_timeout(PATIENCE).unwrap();
            }
        }
        self.inner.read_pack_range(id, at, len)
    }
    fn will_need(&self, id: u64, ranges: &[(u64, u64)]) {
        let mut seen = self.seen.lock().unwrap();
        seen.calls += ranges.len();
        seen.announced.entry(id).or_default().extend(ranges);
    }
    fn remove_pack(&self, id: u64) -> Result<()> {
        self.inner.remove_pack(id)
    }
    fn sync_pack(&self, id: u64) -> Result<()> {
        self.inner.sync_pack(id)
    }
    fn sync_dir(&self) -> Result<()> {
        self.inner.sync_dir()
    }
    fn link_pack(&self, id: u64, to: &Path) -> Result<u64> {
        self.inner.link_pack(id, to)
    }
}

/// A dataset whose next checkpoint has much to read, on [`SlowPacks`].
struct Bench {
    s: ObjStack,
    v: Vfs<MemEngine, SimDir, ObjectData<SlowPacks>>,
    packs: SlowPacks,
    ino: InodeId,
    /// What the file holds.
    want: Vec<u8>,
    is_stopped: mpsc::Receiver<()>,
    go_on: mpsc::Sender<()>,
}

impl Bench {
    fn write(&mut self, at: u64, bytes: &[u8]) {
        self.v
            .write(&root(), self.ino, at, bytes, Durability::Volatile)
            .unwrap();
        self.want[at as usize..][..bytes.len()].copy_from_slice(bytes);
    }
}

fn bench() -> Bench {
    let s = ObjStack::new(1 << 40, ChunkPolicy::DefaultFastCdc);
    let (stopped, is_stopped) = mpsc::channel();
    let (go_on, may_go_on) = mpsc::channel();
    let packs = SlowPacks {
        inner: SimObject::new(),
        seen: Arc::default(),
        gate: Arc::new(Mutex::new((stopped, may_go_on))),
    };
    let crypto = Some(make_crypto(7));
    let options = VfsOptions {
        crypto: crypto.clone(),
        ..manual_options()
    };
    let tier = LocalTier::open(packs.clone(), DATASET, 1 << 40, 16 << 20).unwrap();
    let data = ObjectData::new(tier, DATASET, crypto, ChunkPolicy::DefaultFastCdc, 1 << 40);
    let (engine, dir) = (Arc::clone(&s.engine), s.dir.clone());
    let clock = dyn_clock(&s.clock);
    let v = Vfs::open(engine, dir, Arc::new(data), DATASET, clock, options).unwrap();

    let mut rng = SeededRng::new(3);
    let mut want = vec![0u8; FILE as usize];
    rng.fill_bytes(&mut want).unwrap();
    let ino = v
        .create(&root(), InodeId::ROOT, b"disk", 0o600)
        .unwrap()
        .ino;
    for (i, part) in want.chunks(1 << 20).enumerate() {
        v.write(&root(), ino, (i as u64) << 20, part, Durability::Volatile)
            .unwrap();
    }
    v.sync().unwrap();
    v.checkpoint().unwrap();
    let mut b = Bench {
        s,
        v,
        packs,
        ino,
        want,
        is_stopped,
        go_on,
    };

    // One small write in every second block: each needs the old chunks around it.
    for at in (0..FILE).step_by(128 << 10) {
        b.write(at + 5, b"new");
    }
    b.v.sync().unwrap();
    b
}

fn assert_holds<E, D, S>(v: &Vfs<E, D, S>, ino: InodeId, want: &[u8])
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    for (i, part) in want.chunks(1 << 20).enumerate() {
        assert!(v.read(&root(), ino, (i as u64) << 20, 1 << 20).unwrap() == part);
    }
}

#[test]
fn writers_go_on_slowly_and_their_changes_reach_the_disk_in_time() {
    let Bench {
        s,
        v,
        packs,
        ino,
        mut want,
        is_stopped,
        go_on,
    } = bench();
    let max = v.inner.options.max_pending_records as u64;
    thread::scope(|scope| {
        let checkpoint = thread::Builder::new()
            .name("checkpoint".to_owned())
            .spawn_scoped(scope, || v.checkpoint())
            .unwrap();
        is_stopped.recv_timeout(PATIENCE).unwrap();
        // A part of the room is open, neither nothing nor all.
        let open = v.inner.pace.records(max);
        assert!(open > max / 4 && open < max, "{open} of {max}");
        // A change that is not on the disk yet gets there although the checkpoint goes on.
        v.write(&root(), ino, 9 * KIB, b"beside", Durability::Volatile)
            .unwrap();
        want[9 * KIB as usize..][..6].copy_from_slice(b"beside");
        let logged = v.inner.last_lsn.load(std::sync::atomic::Ordering::SeqCst);
        assert!(v.inner.journal.durable_lsn().get() < logged);
        assert_eq!(v.read(&root(), ino, 9 * KIB, 6).unwrap(), b"beside");
        s.clock
            .advance(v.inner.options.flush_interval + Duration::from_millis(1));
        go_on.send(()).unwrap();
        checkpoint.join().unwrap().unwrap();
        assert!(v.inner.journal.durable_lsn().get() >= logged);
    });
    assert_eq!(v.inner.pace.records(max), max);
    {
        let seen = packs.seen.lock().unwrap();
        assert!(seen.reads > HELD_AT);
        // Neighbours are asked for in one go.
        assert!(seen.calls * 4 < seen.reads, "{} {}", seen.calls, seen.reads);
    }
    v.sync().unwrap();
    v.checkpoint().unwrap();
    assert_holds(&v, ino, &want);
}

/// An image that is asked for in the middle of a long checkpoint waits for it, not the writers, who go on
/// with the part of the room that is open. The image has what they wrote until its moment.
#[test]
fn an_image_waits_for_the_checkpoint_and_writers_do_not_wait_for_it() {
    let Bench {
        v,
        ino,
        mut want,
        is_stopped,
        go_on,
        ..
    } = bench();
    let max = v.inner.options.max_pending_records as u64;
    let to = Place::new();
    let made = thread::scope(|scope| {
        let checkpoint = thread::Builder::new()
            .name("checkpoint".to_owned())
            .spawn_scoped(scope, || v.checkpoint())
            .unwrap();
        is_stopped.recv_timeout(PATIENCE).unwrap();
        let image = scope.spawn(|| make(&v, &to, &|| Ok(())));
        // It holds the lock that keeps the packs, and then waits.
        while !v.inner.drain_lock.is_held() {
            thread::yield_now();
        }
        for i in 0..50 {
            let at = 9 * KIB + i * 6;
            v.write(&root(), ino, at, b"beside", Durability::Volatile)
                .unwrap();
            want[at as usize..][..6].copy_from_slice(b"beside");
            thread::sleep(Duration::from_millis(1));
        }
        assert!(v.inner.pace.records(max) < max);
        assert!(!image.is_finished() && !checkpoint.is_finished());
        go_on.send(()).unwrap();
        checkpoint.join().unwrap().unwrap();
        image.join().unwrap().unwrap()
    });
    assert_eq!(v.inner.pace.records(max), max);
    assert_files(&to, &made);
    assert_eq!(made.lsn, v.last_lsn().get());
    // What comes later is not in it.
    v.write(&root(), ino, 0, b"later", Durability::Volatile)
        .unwrap();
    v.checkpoint().unwrap();
    let copy = to.open(VfsOptions {
        crypto: Some(make_crypto(7)),
        ..manual_options()
    });
    assert_holds(&copy, ino, &want);
    copy.close().unwrap();
}
