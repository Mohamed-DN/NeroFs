// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! A read does not make writers wait for the disk, and still gives one state of the file whatever is
//! logged, applied and forgotten while it is under way (`read_visible`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;

use super::crash::{AmidRead, Stack, TVfs};
use super::{kind, manual_options, root};
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::{ApplierMode, SetAttr, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
const LEN: u64 = 8192;

fn put(v: &TVfs, ino: InodeId, offset: u64, value: u8, len: u64) {
    let data = vec![value; len as usize];
    v.write(&root(), ino, offset, &data, Durability::Volatile)
        .unwrap();
}

fn cut(v: &TVfs, ino: InodeId, size: u64) {
    let size = SetAttr {
        size: Some(size),
        ..SetAttr::default()
    };
    v.setattr(&root(), ino, size).unwrap();
}

/// Everything logged so far is in the data store and no longer pending.
fn apply(v: &TVfs) {
    v.sync().unwrap();
    v.checkpoint().unwrap();
    assert_eq!(v.inner.pending_records.load(Ordering::SeqCst), 0);
}

/// The values in `bytes` and how often each is repeated, so that a failed test is short.
fn runs(bytes: &[u8]) -> Vec<(u8, u64)> {
    let runs = bytes.chunk_by(|a, b| a == b);
    runs.map(|run| (run[0], run.len() as u64)).collect()
}

/// A file of `LEN` ones. With `settled`, nothing about it is pending.
fn file(options: VfsOptions, settled: bool) -> (Stack, Arc<TVfs>, InodeId) {
    let s = Stack::new();
    let v = Arc::new(s.open(options).unwrap());
    let ino = v.create(&root(), ROOT, b"f", 0o644).unwrap().ino;
    put(&v, ino, 0, 1, LEN);
    if settled {
        apply(&v);
    }
    (s, v, ino)
}

/// Reads the whole file, with `meanwhile` done between the two halves of the first read of the host.
/// Also gives how often the host was read.
fn read_with(
    s: &Stack,
    v: &Arc<TVfs>,
    ino: InodeId,
    meanwhile: impl Fn(&TVfs) + Send + Sync + 'static,
) -> (nerofs_core::Result<Vec<u8>>, usize) {
    let reads = Arc::new(AtomicUsize::new(0));
    let (other, count) = (Arc::clone(v), Arc::clone(&reads));
    let call = move || {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            meanwhile(&other);
        }
    };
    *s.cd.amid_reads.lock().unwrap() = Some(AmidRead(Arc::new(call)));
    let got = v.read(&root(), ino, 0, LEN as u32);
    *s.cd.amid_reads.lock().unwrap() = None;
    (got, reads.load(Ordering::SeqCst))
}

#[test]
fn a_change_does_not_wait_for_a_read_that_hangs() {
    for settled in [true, false] {
        let (s, v, ino) = file(manual_options(), settled);
        let (reading, begun) = mpsc::channel();
        let (go_on, released) = mpsc::channel::<()>();
        let released = std::sync::Mutex::new(released);
        let call = move || {
            reading.send(()).unwrap();
            released.lock().unwrap().recv().unwrap();
        };
        *s.cd.amid_reads.lock().unwrap() = Some(AmidRead(Arc::new(call)));
        let reader = {
            let v = Arc::clone(&v);
            std::thread::spawn(move || v.read(&root(), ino, 0, LEN as u32).unwrap())
        };
        begun.recv().unwrap();
        *s.cd.amid_reads.lock().unwrap() = None;

        let (done, finished) = mpsc::channel();
        let writer = {
            let v = Arc::clone(&v);
            std::thread::spawn(move || {
                put(&v, ino, 0, 2, LEN);
                v.create(&root(), ROOT, b"other", 0o644).unwrap();
                done.send(()).unwrap();
            })
        };
        let waited = finished.recv_timeout(Duration::from_secs(20));
        go_on.send(()).unwrap();
        writer.join().unwrap();
        assert!(
            waited.is_ok(),
            "settled {settled}: writers waited for the disk"
        );
        assert_eq!(runs(&reader.join().unwrap()), [(2, LEN)]);
    }
}

#[test]
fn a_write_during_a_read_is_seen_whole() {
    for settled in [true, false] {
        for applied in [false, true] {
            let (s, v, ino) = file(manual_options(), settled);
            let (got, reads) = read_with(&s, &v, ino, move |v| {
                put(v, ino, 0, 2, LEN);
                if applied {
                    apply(v);
                }
            });
            let case = format!("settled {settled}, applied {applied}");
            assert_eq!(runs(&got.unwrap()), [(2, LEN)], "{case}");
            // Only what is no longer there to be laid over the bytes makes it read again.
            assert_eq!(reads, if applied { 2 } else { 1 }, "{case}");
        }
    }
}

#[test]
fn an_applied_write_elsewhere_does_not_repeat_a_read() {
    let (s, v, ino) = file(manual_options(), true);
    put(&v, ino, 6 * LEN, 2, LEN);
    apply(&v);
    let (got, reads) = read_with(&s, &v, ino, move |v| {
        put(v, ino, 4 * LEN, 2, LEN);
        let other = v.create(&root(), ROOT, b"other", 0o644).unwrap().ino;
        put(v, other, 0, 3, LEN);
        apply(v);
    });
    assert_eq!((runs(&got.unwrap()), reads), (vec![(1, LEN)], 1));
}

#[test]
fn a_file_cut_during_a_read_gives_its_new_end() {
    for settled in [true, false] {
        for applied in [false, true] {
            for size in [0, 100, LEN / 2, LEN / 2 + 100] {
                let (s, v, ino) = file(manual_options(), settled);
                let (got, _) = read_with(&s, &v, ino, move |v| {
                    cut(v, ino, size);
                    if applied {
                        apply(v);
                    }
                });
                let case = format!("settled {settled}, applied {applied}, size {size}");
                assert_eq!(
                    runs(&got.unwrap()),
                    Vec::from_iter((size > 0).then_some((1, size))),
                    "{case}"
                );
            }
        }
    }
}

#[test]
fn a_file_cut_and_grown_during_a_read_has_zeros() {
    for settled in [true, false] {
        for applied in [false, true] {
            let (s, v, ino) = file(manual_options(), settled);
            let (got, _) = read_with(&s, &v, ino, move |v| {
                cut(v, ino, 100);
                cut(v, ino, LEN);
                if applied {
                    apply(v);
                }
            });
            let want = [(1, 100), (0, LEN - 100)];
            assert_eq!(
                runs(&got.unwrap()),
                want,
                "settled {settled}, applied {applied}"
            );
        }
    }
}

#[test]
fn a_file_removed_during_a_read_is_stale_once_its_bytes_are_gone() {
    for settled in [true, false] {
        for applied in [false, true] {
            let (s, v, ino) = file(manual_options(), settled);
            let (got, _) = read_with(&s, &v, ino, move |v| {
                v.unlink(&root(), ROOT, b"f").unwrap();
                if applied {
                    apply(v);
                }
            });
            assert_eq!(
                kind(got),
                ErrorKind::Stale,
                "settled {settled}, applied {applied}"
            );
            // A read that lost its file is no damage.
            assert!(
                v.failures().is_empty(),
                "settled {settled}, applied {applied}"
            );
        }
    }
}

#[test]
fn a_place_that_always_changes_is_read_in_the_end() {
    let (s, v, ino) = file(manual_options(), true);
    let reads = Arc::new(AtomicUsize::new(0));
    let (other, count) = (Arc::clone(&v), Arc::clone(&reads));
    let locked = Arc::new(AtomicBool::new(false));
    let last = Arc::clone(&locked);
    let call = move || {
        // The last attempt holds the overlay, so a change would wait for ever here.
        if count.fetch_add(1, Ordering::SeqCst) < 8 {
            let value = count.load(Ordering::SeqCst) as u8 + 1;
            put(&other, ino, 0, value, LEN);
            apply(&other);
        } else {
            last.store(true, Ordering::SeqCst);
        }
    };
    *s.cd.amid_reads.lock().unwrap() = Some(AmidRead(Arc::new(call)));
    let got = v.read(&root(), ino, 0, LEN as u32).unwrap();
    assert_eq!(runs(&got), [(9, LEN)]);
    assert!(locked.load(Ordering::SeqCst));
}

#[test]
fn reads_beside_writes_give_one_state_that_is_never_old() {
    let options = VfsOptions {
        applier: ApplierMode::Thread,
        flush_interval: Duration::from_millis(1),
        ..manual_options()
    };
    let (s, v, ino) = file(options, false);
    *s.cd.amid_reads.lock().unwrap() = Some(AmidRead(Arc::new(std::thread::yield_now)));
    // Step `k` writes the value `k` everywhere, or cuts the file in the middle.
    let (begun, done, over) = (AtomicU64::new(1), AtomicU64::new(1), AtomicBool::new(false));
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                while !over.load(Ordering::SeqCst) {
                    let oldest = done.load(Ordering::SeqCst);
                    let got = v.read(&root(), ino, 0, LEN as u32).unwrap();
                    let newest = begun.load(Ordering::SeqCst);
                    let value = got[0];
                    assert!(got.iter().all(|b| *b == value), "a mix of two states");
                    let fits = (oldest..=newest).any(|step| {
                        if step % 3 == 0 {
                            (value, got.len() as u64) == ((step - 1) as u8, LEN / 2)
                        } else {
                            (value, got.len() as u64) == (step as u8, LEN)
                        }
                    });
                    assert!(
                        fits,
                        "{value} times {} in steps {oldest} to {newest}",
                        got.len()
                    );
                }
            });
        }
        for step in 2..=3000 {
            begun.store(step, Ordering::SeqCst);
            if step % 3 == 0 {
                cut(&v, ino, LEN / 2);
            } else {
                put(&v, ino, 0, step as u8, LEN);
            }
            done.store(step, Ordering::SeqCst);
        }
        over.store(true, Ordering::SeqCst);
    });
}

/// Who may read the file no more gets nothing that was written since.
#[test]
fn what_comes_after_a_loss_of_access_is_not_read() {
    let other = Principal::new(1000, 1000, &[]).unwrap();
    let shut: [fn(&TVfs, InodeId); 2] = [
        |v, ino| {
            let mode = SetAttr {
                mode: Some(0o600),
                ..SetAttr::default()
            };
            v.setattr(&root(), ino, mode).unwrap();
        },
        |v, ino| {
            let owner = LockOwner::new(ProtocolKind::Smb, b"h".to_vec());
            let mode = ShareMode::WRITE;
            let open = v.state().open_file(ino, owner, ShareAccess::WRITE, mode);
            open.unwrap();
        },
    ];
    for (i, shut) in shut.into_iter().enumerate() {
        for settled in [true, false] {
            for (written, applied) in [(false, false), (true, false), (true, true)] {
                let (s, v, ino) = file(manual_options(), settled);
                let ran = Arc::new(AtomicBool::new(false));
                let (writer, seen) = (Arc::clone(&v), Arc::clone(&ran));
                let call = move || {
                    if seen.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    shut(&writer, ino);
                    if written {
                        put(&writer, ino, 0, 2, LEN);
                    }
                    if applied {
                        apply(&writer);
                    }
                };
                *s.cd.amid_reads.lock().unwrap() = Some(AmidRead(Arc::new(call)));
                let got = v.read(&other, ino, 0, LEN as u32);
                let case = format!("way {i}, settled {settled}, written {written} {applied}");
                assert!(ran.load(Ordering::SeqCst));
                // Not finding the file in the data store yet also makes a read look again.
                if written || !settled {
                    assert_eq!(kind(got), ErrorKind::PermissionDenied, "{case}");
                } else {
                    // As if it had come first.
                    assert_eq!(runs(&got.unwrap()), [(1, LEN)], "{case}");
                }
            }
        }
    }
}
