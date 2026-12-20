// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `UringBackend` (WP-1.7b): the paths through the ring that the shared suite (run with
//! `NEROFS_TEST_BACKEND=uring`) does not reach, because its fault-injecting host files have no
//! descriptor and so run inline: real-file transfers, many requests in flight, the non-blocking
//! sync barrier, a failing ring sync, errno mapping, back-pressure, and the drain on drop.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::num::{NonZeroU32, NonZeroUsize};
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use nerofs_core::ErrorKind;

use super::{ctx, kind};
use crate::testing::FaultyFile;
use crate::{IoBackend, IoFile, Pending, SyncKind, UringBackend, UringConfig};

fn ring(entries: u32, depth: usize) -> UringBackend {
    UringBackend::new(UringConfig {
        entries: NonZeroU32::new(entries).unwrap(),
        queue_depth: NonZeroUsize::new(depth).unwrap(),
    })
    .unwrap()
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt))
        .collect()
}

/// The file's bytes as the host sees them, through a separate descriptor.
fn host_bytes(f: &File) -> Vec<u8> {
    let mut f = f.try_clone().unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    let mut out = Vec::new();
    f.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn data_round_trip_through_the_ring() {
    let b = ring(8, 16);
    let host = tempfile::tempfile().unwrap();
    let file = IoFile::new(host.try_clone().unwrap());
    let big = pattern(3 * 1024 * 1024 + 17, 5);
    b.write_at(ctx(), &file, 0, big.clone())
        .unwrap()
        .wait()
        .unwrap();
    b.write_at(ctx(), &file, 4093, b"unaligned".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    b.write_at(ctx(), &file, 10, Vec::new())
        .unwrap()
        .wait()
        .unwrap();
    b.sync(ctx(), &file, SyncKind::Data)
        .unwrap()
        .wait()
        .unwrap();
    let mut want = big;
    want[4093..4102].copy_from_slice(b"unaligned");
    assert_eq!(host_bytes(&host), want);
    let all = b
        .read_at(ctx(), &file, 0, want.len())
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(all, want);
    // Short at the end of the file, empty past it and for a zero length.
    let tail = b
        .read_at(ctx(), &file, want.len() as u64 - 5, 4096)
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(tail, want[want.len() - 5..]);
    assert!(
        b.read_at(ctx(), &file, want.len() as u64 + 9, 10)
            .unwrap()
            .wait()
            .unwrap()
            .is_empty()
    );
    assert!(
        b.read_at(ctx(), &file, 0, 0)
            .unwrap()
            .wait()
            .unwrap()
            .is_empty()
    );
    b.sync(ctx(), &file, SyncKind::All).unwrap().wait().unwrap();
    b.truncate(ctx(), &file, 100).unwrap().wait().unwrap();
    b.allocate(ctx(), &file, 0, 1 << 20)
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(host_bytes(&host), want[..100]);
}

#[test]
fn many_requests_in_flight_complete_with_their_own_bytes() {
    // A ring of 8 entries and 4 000 requests: the ring thread keeps at most 7 in flight and
    // queues the rest; every request completes with its own data.
    let b = ring(8, 64);
    let host = tempfile::tempfile().unwrap();
    let file = IoFile::new(host.try_clone().unwrap());
    let n = 2000usize;
    let writes: Vec<_> = (0..n)
        .map(|i| {
            b.write_at(ctx(), &file, (i * 4096) as u64, pattern(4096, i as u8))
                .unwrap()
        })
        .collect();
    let sync = b.sync(ctx(), &file, SyncKind::Data).unwrap();
    for w in writes {
        w.wait().unwrap();
    }
    sync.wait().unwrap();
    let reads: Vec<_> = (0..n)
        .map(|i| b.read_at(ctx(), &file, (i * 4096) as u64, 4096).unwrap())
        .collect();
    for (i, r) in reads.into_iter().enumerate() {
        assert_eq!(r.wait().unwrap(), pattern(4096, i as u8), "block {i}");
    }
}

#[test]
fn a_sync_waits_for_every_mutation_registered_before_it() {
    let b = Arc::new(ring(8, 16));
    let file = IoFile::new(tempfile::tempfile().unwrap());
    // A mutation registered by someone else (another backend, say) and still running.
    let guard = file.begin_mutation();
    let (tx, rx) = mpsc::channel();
    let waiter = {
        let b = Arc::clone(&b);
        let file = file.clone();
        std::thread::spawn(move || {
            let r = b.sync(ctx(), &file, SyncKind::Data).unwrap().wait();
            tx.send(()).unwrap();
            r
        })
    };
    assert_eq!(
        rx.recv_timeout(Duration::from_millis(200)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "the sync ran before an earlier mutation finished"
    );
    // Other requests are not held up by the waiting sync.
    b.write_at(ctx(), &file, 0, b"later".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    drop(guard);
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    waiter.join().unwrap().unwrap();
}

#[test]
fn a_failed_ring_sync_fails_the_file_once_and_for_good() {
    // fsync of a pipe fails with EINVAL inside the kernel: the error path of a ring sync.
    let b = ring(8, 16);
    let (_reader, writer) = std::io::pipe().unwrap();
    let file = IoFile::new(File::from(OwnedFd::from(writer)));
    let err = b
        .sync(ctx(), &file, SyncKind::Data)
        .unwrap()
        .wait()
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidArgument, "EINVAL: {err}");
    assert!(file.is_failed());
    for kind_ in [SyncKind::Data, SyncKind::All] {
        assert_eq!(
            kind(b.sync(ctx(), &file, kind_).unwrap().wait()),
            ErrorKind::ReadOnly
        );
    }
    assert_eq!(
        kind(b.write_at(ctx(), &file, 0, vec![1]).unwrap().wait()),
        ErrorKind::ReadOnly
    );
}

#[test]
fn a_ring_write_error_reaches_its_waiter_and_does_not_fail_the_file() {
    let b = ring(8, 16);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ro");
    std::fs::write(&path, b"x").unwrap();
    let file = IoFile::new(File::open(&path).unwrap());
    let err = b
        .write_at(ctx(), &file, 0, b"no".to_vec())
        .unwrap()
        .wait()
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Io, "EBADF: {err}");
    assert!(!file.is_failed(), "only a sync failure fails a file");
    assert_eq!(b.read_at(ctx(), &file, 0, 8).unwrap().wait().unwrap(), b"x");
}

#[test]
fn concurrent_submitters_keep_their_bytes() {
    let b = Arc::new(ring(16, 32));
    let host = tempfile::tempfile().unwrap();
    let file = IoFile::new(host.try_clone().unwrap());
    let threads = 8usize;
    let per = 200usize;
    let start = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let (b, file, start) = (Arc::clone(&b), file.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                for i in 0..per {
                    let at = ((t * per + i) * 512) as u64;
                    b.write_at(ctx(), &file, at, pattern(512, (t * 7 + i) as u8))
                        .unwrap()
                        .wait()
                        .unwrap();
                    if i % 50 == 0 {
                        b.sync(ctx(), &file, SyncKind::Data)
                            .unwrap()
                            .wait()
                            .unwrap();
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let bytes = host_bytes(&host);
    for t in 0..threads {
        for i in 0..per {
            let at = (t * per + i) * 512;
            assert_eq!(bytes[at..at + 512], pattern(512, (t * 7 + i) as u8));
        }
    }
}

#[test]
fn a_full_inbox_blocks_submit_until_the_ring_takes_a_request() {
    // A file without a descriptor runs inline on the ring thread; holding its sync blocks the
    // thread, so the inbox (depth 2) fills and the next submit blocks.
    let b = Arc::new(ring(8, 2));
    let (host, control) = FaultyFile::new(tempfile::tempfile().unwrap());
    let file = IoFile::new(host);
    let gate = control.hold_syncs();
    let first = b.sync(ctx(), &file, SyncKind::Data).unwrap();
    for _ in 0..5000 {
        if control.sync_calls() == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(control.sync_calls(), 1);
    let second = b.sync(ctx(), &file, SyncKind::Data).unwrap();
    let third = b.sync(ctx(), &file, SyncKind::Data).unwrap();
    assert_eq!(b.queued(), 2);
    let (tx, rx) = mpsc::channel();
    let submitter = {
        let (b, file) = (Arc::clone(&b), file.clone());
        std::thread::spawn(move || {
            let pending = b.sync(ctx(), &file, SyncKind::Data);
            tx.send(()).unwrap();
            pending.unwrap().wait()
        })
    };
    assert_eq!(
        rx.recv_timeout(Duration::from_millis(300)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "submit returned while the inbox was full"
    );
    drop(gate);
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    first.wait().unwrap();
    second.wait().unwrap();
    third.wait().unwrap();
    submitter.join().unwrap().unwrap();
    assert_eq!(control.sync_calls(), 4);
}

#[test]
fn dropping_the_backend_completes_every_queued_request() {
    let b = ring(8, 1024);
    let host = tempfile::tempfile().unwrap();
    let file = IoFile::new(host.try_clone().unwrap());
    let pendings: Vec<_> = (0..500u64)
        .map(|i| {
            b.write_at(ctx(), &file, i * 64, pattern(64, i as u8))
                .unwrap()
        })
        .collect();
    let sync = b.sync(ctx(), &file, SyncKind::Data).unwrap();
    drop(b);
    for p in pendings {
        p.wait().unwrap();
    }
    sync.wait().unwrap();
    let bytes = host_bytes(&host);
    for i in 0..500usize {
        assert_eq!(bytes[i * 64..i * 64 + 64], pattern(64, i as u8));
    }
}

#[test]
fn invalid_ranges_are_refused_before_queueing() {
    let b = ring(8, 16);
    let file = IoFile::new(tempfile::tempfile().unwrap());
    assert_eq!(
        kind(b.read_at(ctx(), &file, u64::MAX, 2)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(b.read_at(ctx(), &file, 0, crate::backend::MAX_READ_BYTES + 1)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(b.write_at(ctx(), &file, u64::MAX, vec![1, 2])),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(b.allocate(ctx(), &file, 0, 0)),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn files_opened_by_the_native_plane_have_blocking_descriptors() {
    // I-4: a reopened file must not keep the O_NONBLOCK of its open, or io_uring could answer
    // EAGAIN forever on a file system without FMODE_NOWAIT.
    let b: Arc<dyn IoBackend> = Arc::new(ring(8, 16));
    let sb = super::Sandbox::new();
    let plane = sb.plane(crate::ResolvePolicy::Auto, Arc::clone(&b));
    let path = crate::RelPath::try_from("f").unwrap();
    plane.create(&path, 0o600).unwrap();
    for access in [crate::Access::Read, crate::Access::ReadWrite] {
        let f = plane.open_file(&path, access).unwrap();
        let fd = f.io().raw_fd().unwrap();
        // The descriptor's flags as the kernel reports them in /proc.
        let flags = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let octal = flags
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .unwrap()
            .trim();
        let bits = u32::from_str_radix(octal, 8).unwrap();
        assert_eq!(
            bits & rustix::fs::OFlags::NONBLOCK.bits(),
            0,
            "{access:?} descriptor is O_NONBLOCK ({octal})"
        );
    }
    let f = plane.open_file(&path, crate::Access::ReadWrite).unwrap();
    b.write_at(ctx(), f.io(), 0, b"blocking".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(
        b.read_at(ctx(), f.io(), 0, 8).unwrap().wait().unwrap(),
        b"blocking"
    );
}

fn pipe_file() -> (std::io::PipeReader, IoFile) {
    let (reader, writer) = std::io::pipe().unwrap();
    (reader, IoFile::new(File::from(OwnedFd::from(writer))))
}

#[test]
fn concurrent_ring_syncs_report_the_error_exactly_once() {
    // The ring version of the fsync suite's test: 64 syncs of one file that fails its first
    // sync; exactly one waiter sees the error, every other one ReadOnly (never success).
    let b = Arc::new(ring(16, 128));
    let (_reader, file) = pipe_file();
    let start = Arc::new(Barrier::new(64));
    let handles: Vec<_> = (0..64)
        .map(|_| {
            let (b, file, start) = (Arc::clone(&b), file.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                b.sync(ctx(), &file, SyncKind::Data).unwrap().wait()
            })
        })
        .collect();
    let kinds: Vec<ErrorKind> = handles
        .into_iter()
        .map(|h| h.join().unwrap().unwrap_err().kind())
        .collect();
    let first = kinds.iter().filter(|k| **k != ErrorKind::ReadOnly).count();
    assert_eq!(first, 1, "{kinds:?}");
    assert!(kinds.contains(&ErrorKind::InvalidArgument), "{kinds:?}");
}

#[test]
fn ring_and_pool_syncs_of_one_file_are_serialised() {
    // I-3: the sync slot is shared by the backends, so of two syncs that race on a failing file,
    // one reports the error and the other ReadOnly, whichever backend each ran on.
    for _ in 0..20 {
        let ring_b = Arc::new(ring(8, 16));
        let pool_b = super::pool();
        let (_reader, file) = pipe_file();
        let start = Arc::new(Barrier::new(2));
        let backends: [Arc<dyn IoBackend>; 2] = [ring_b, pool_b];
        let handles: Vec<_> = backends
            .into_iter()
            .map(|b| {
                let (file, start) = (file.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    start.wait();
                    b.sync(ctx(), &file, SyncKind::Data).unwrap().wait()
                })
            })
            .collect();
        let kinds: Vec<ErrorKind> = handles
            .into_iter()
            .map(|h| h.join().unwrap().unwrap_err().kind())
            .collect();
        assert_eq!(
            kinds.iter().filter(|k| **k == ErrorKind::ReadOnly).count(),
            1,
            "{kinds:?}"
        );
    }
}

#[derive(Debug)]
struct Unwinding;

impl crate::HostFile for Unwinding {
    fn read_at(&self, _buf: &mut [u8], _offset: u64) -> std::io::Result<usize> {
        Ok(0)
    }
    fn write_at(&self, buf: &[u8], _offset: u64) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    #[allow(clippy::panic, reason = "simulates a host call that unwinds")]
    fn sync_data(&self) -> std::io::Result<()> {
        panic!("host sync unwinds");
    }
    fn sync_all(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn set_len(&self, _len: u64) -> std::io::Result<()> {
        Ok(())
    }
    fn allocate(&self, _offset: u64, _len: u64) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_sync_that_unwinds_on_the_ring_thread_is_an_error_and_fails_the_file() {
    let b = ring(8, 16);
    let file = IoFile::new(Unwinding);
    let e = b
        .sync(ctx(), &file, SyncKind::Data)
        .unwrap()
        .wait()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io);
    assert!(file.is_failed());
    assert_eq!(
        kind(b.sync(ctx(), &file, SyncKind::All).unwrap().wait()),
        ErrorKind::ReadOnly
    );
    // The ring thread survived and serves other files.
    let other = IoFile::new(tempfile::tempfile().unwrap());
    b.sync(ctx(), &other, SyncKind::All)
        .unwrap()
        .wait()
        .unwrap();
}

#[test]
fn dropping_the_backend_runs_inline_requests_queued_behind_a_full_ring() {
    // I-1: a ring of 4 entries (3 in flight), a burst of writes followed by many truncates and
    // syncs, then a drop. Every request must run; nothing fails and the shared latch stays clean.
    for _ in 0..20 {
        let b = ring(4, 16);
        let latch = crate::FailLatch::new();
        let host = tempfile::tempfile().unwrap();
        let file = IoFile::with_latch(host.try_clone().unwrap(), Arc::clone(&latch));
        let mut pendings = Vec::new();
        for i in 0..12u64 {
            pendings.push(
                b.write_at(ctx(), &file, i * 4096, vec![i as u8; 4096])
                    .unwrap(),
            );
        }
        for _ in 0..24 {
            pendings.push(b.truncate(ctx(), &file, 12 * 4096).unwrap());
        }
        let syncs: Vec<_> = (0..8)
            .map(|_| b.sync(ctx(), &file, SyncKind::Data).unwrap())
            .collect();
        drop(b);
        for p in pendings {
            p.wait().unwrap();
        }
        for s in syncs {
            s.wait().unwrap();
        }
        assert!(!latch.is_tripped());
        assert!(!file.is_failed());
        assert_eq!(host_bytes(&host).len(), 12 * 4096);
    }
}

#[test]
fn a_ring_thread_that_dies_leaves_no_waiter_hanging_and_fails_what_it_held() {
    // The abnormal-exit path (R-1.7b-5): the ring thread panics after 3 completions, with
    // requests in flight, started and queued. Every waiter gets an answer, the file is failed
    // (a write or sync outcome is unknown), and later submits are refused.
    let b = UringBackend::with_panic_after(
        UringConfig {
            entries: NonZeroU32::new(4).unwrap(),
            queue_depth: NonZeroUsize::new(64).unwrap(),
        },
        3,
    )
    .unwrap();
    let file = IoFile::new(tempfile::tempfile().unwrap());
    // Once the thread is dying the inbox is closed, so a submit may already be refused.
    let results: Vec<_> = (0..40u64)
        .map(|i| b.write_at(ctx(), &file, i * 512, vec![1; 512]))
        .collect();
    let sync = b.sync(ctx(), &file, SyncKind::Data);
    let mut failures = 0;
    for r in results {
        if r.and_then(Pending::wait).is_err() {
            failures += 1;
        }
    }
    if let Ok(s) = sync {
        assert!(
            s.wait().is_err(),
            "a sync after the thread died cannot succeed"
        );
    }
    assert!(failures > 0);
    assert!(file.is_failed());
    assert!(b.write_at(ctx(), &file, 0, vec![2]).is_err());
}

#[test]
fn allocate_runs_through_the_ring_and_keeps_file_size() {
    let b = ring(8, 16);
    let host = tempfile::tempfile().unwrap();
    let file = IoFile::new(host.try_clone().unwrap());
    b.write_at(ctx(), &file, 0, b"keep-size".to_vec())
        .unwrap()
        .wait()
        .unwrap();
    b.allocate(ctx(), &file, 0, 1 << 20)
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(host_bytes(&host), b"keep-size");
    assert!(
        b.fallocate_ops() > 0,
        "expected IORING_OP_FALLOCATE to be used on this Linux kernel"
    );

    // Failed file rejects allocate with ReadOnly.
    let (_reader, bad) = pipe_file();
    assert_eq!(
        kind(b.sync(ctx(), &bad, SyncKind::Data).unwrap().wait()),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(b.allocate(ctx(), &bad, 0, 4096).unwrap().wait()),
        ErrorKind::ReadOnly
    );
}

#[test]
fn fixed_buffers_round_trip_small_and_fall_back_for_large_and_exhaustion() {
    let b = ring(128, 128);
    let host = tempfile::tempfile().unwrap();
    let file = IoFile::new(host.try_clone().unwrap());

    // Small transfer (<= 64 KiB): exercises registered fixed buffers.
    let small = pattern(64 * 1024, 11);
    b.write_at(ctx(), &file, 0, small.clone())
        .unwrap()
        .wait()
        .unwrap();
    let got_small = b
        .read_at(ctx(), &file, 0, small.len())
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(got_small, small);
    let after_small = b.fixed_ops();
    let has_fixed = b.has_fixed_buffers();
    if has_fixed {
        assert!(
            after_small > 0,
            "expected fixed buffers to be used for <= 64 KiB transfers"
        );
    } else {
        // Under tight RLIMIT_MEMLOCK with many parallel test rings, registration falls back cleanly.
        assert_eq!(after_small, 0);
    }

    // Large transfer (> 64 KiB): falls back cleanly to heap buffers.
    let large = pattern(128 * 1024 + 13, 29);
    b.write_at(ctx(), &file, 64 * 1024, large.clone())
        .unwrap()
        .wait()
        .unwrap();
    let got_large = b
        .read_at(ctx(), &file, 64 * 1024, large.len())
        .unwrap()
        .wait()
        .unwrap();
    assert_eq!(got_large, large);
    assert_eq!(
        b.fixed_ops(),
        after_small,
        "transfers > 64 KiB must fall back to regular buffers"
    );

    // Burst exceeding FIXED_SLOTS (32): mixes fixed slots and heap fallback concurrently.
    let base = 512 * 1024u64;
    let count = 64usize;
    let writes: Vec<_> = (0..count)
        .map(|i| {
            b.write_at(
                ctx(),
                &file,
                base + (i * 4096) as u64,
                pattern(4096, i as u8),
            )
            .unwrap()
        })
        .collect();
    for w in writes {
        w.wait().unwrap();
    }
    let reads: Vec<_> = (0..count)
        .map(|i| {
            b.read_at(ctx(), &file, base + (i * 4096) as u64, 4096)
                .unwrap()
        })
        .collect();
    for (i, r) in reads.into_iter().enumerate() {
        assert_eq!(r.wait().unwrap(), pattern(4096, i as u8), "slot {i}");
    }
    if has_fixed {
        assert!(b.fixed_ops() > after_small);
    } else {
        assert_eq!(b.fixed_ops(), 0);
    }
}
