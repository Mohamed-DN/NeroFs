// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What goes on beside a checkpoint that takes long because it reads old chunks from a slow disk.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use nerofs_core::Result;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, PackBackend, SimObject};

use super::object::{ObjStack, make_crypto};
use super::{DATASET, dyn_clock, manual_options, root};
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
}

#[test]
fn writers_go_on_slowly_and_their_changes_reach_the_disk_in_time() {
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
    let max = options.max_pending_records as u64;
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
    let write = |at: u64, bytes: &[u8]| {
        v.write(&root(), ino, at, bytes, Durability::Volatile)
            .unwrap();
    };
    for (i, part) in want.chunks(1 << 20).enumerate() {
        write((i as u64) << 20, part);
    }
    v.sync().unwrap();
    v.checkpoint().unwrap();

    // One small write in every second block: each needs the old chunks around it.
    for at in (0..FILE).step_by(128 << 10) {
        write(at + 5, b"new");
        want[at as usize + 5..][..3].copy_from_slice(b"new");
    }
    v.sync().unwrap();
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
        write(9 * KIB, b"beside");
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
    for (i, part) in want.chunks(1 << 20).enumerate() {
        assert!(v.read(&root(), ino, (i as u64) << 20, 1 << 20).unwrap() == part);
    }
}
