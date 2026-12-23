// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Conformance suite every [`MetadataEngine`] must pass (WP-1.3a, criterion 2; feature
//! `test-util`).
//!
//! [`run`] executes every check on a fresh engine from `fresh` and returns the first failure as
//! text. Crash consistency needs a way to crash the engine and is checked by each engine's own
//! crash test (the in-memory engine, the disk engines with a killed child process).

use std::ops::Bound;

use nerofs_core::ErrorKind;
use nerofs_core::id::Lsn;

use crate::engine::{Commit, MAX_KEY, MetadataEngine, ReadTxn, WriteTxn};

/// Result of one check.
pub type Check = std::result::Result<(), String>;

/// One named check run against an engine.
type NamedCheck<E> = (&'static str, fn(&E) -> Check);

fn ensure(cond: bool, what: impl FnOnce() -> String) -> Check {
    if cond { Ok(()) } else { Err(what()) }
}

fn ok<T>(r: nerofs_core::Result<T>, what: &str) -> std::result::Result<T, String> {
    r.map_err(|e| format!("{what}: {e}"))
}

fn kv(k: &[u8], v: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (k.to_vec(), v.to_vec())
}

/// Runs every check, each on a fresh engine.
///
/// # Errors
///
/// The name and description of the first failed check.
pub fn run<E: MetadataEngine>(fresh: &mut dyn FnMut() -> E) -> Check {
    let checks: [NamedCheck<E>; 14] = [
        ("empty", empty::<E>),
        ("visibility", visibility::<E>),
        ("rollback", rollback::<E>),
        ("range", range::<E>),
        ("snapshot isolation", snapshot_isolation::<E>),
        ("applied lsn", applied_lsn::<E>),
        ("limits", limits::<E>),
        ("binary keys", binary_keys::<E>),
        ("paging", paging::<E>),
        (
            "snapshot across checkpoint",
            snapshot_across_checkpoint::<E>,
        ),
        ("same key twice in one txn", same_key_twice::<E>),
        ("writer range under limit pressure", writer_range_limit::<E>),
        ("value limits and huge range limit", value_limits::<E>),
        ("single writer", single_writer::<E>),
    ];
    for (name, check) in checks {
        let engine = fresh();
        check(&engine).map_err(|e| format!("conformance check '{name}' failed: {e}"))?;
    }
    Ok(())
}

/// Persistence checks across a **clean** reopen (the engine is dropped normally) for engines
/// that store data: `open` must reopen the same storage each time it is called (G2 finding 1).
/// Crash consistency is the engines' crash tests' job.
///
/// - a checkpoint survives a reopen, with its applied LSN;
/// - after a lazy commit and a reopen, the state is either the checkpoint or the lazy commit,
///   never a mix (data and applied LSN are atomic);
/// - the format stamp is the same after a reopen.
///
/// # Errors
///
/// The first failed check.
pub fn run_reopen<E: MetadataEngine>(open: &mut dyn FnMut() -> E) -> Check {
    let format = {
        let e = open();
        let mut w = ok(e.write(), "write")?;
        ok(w.put(b"base", b"1"), "put")?;
        ok(w.set_applied_lsn(Lsn::new(5)), "lsn")?;
        ok(w.commit(Commit::Checkpoint), "checkpoint")?;
        e.format()
    };
    {
        let e = open();
        ensure(e.format() == format, || {
            "format stamp changed across reopen".into()
        })?;
        let r = ok(e.read(), "read")?;
        ensure(ok(r.applied_lsn(), "lsn")? == Lsn::new(5), || {
            "checkpointed LSN lost across reopen".into()
        })?;
        ensure(ok(r.get(b"base"), "get")? == Some(b"1".to_vec()), || {
            "checkpointed data lost across reopen".into()
        })?;
        drop(r);
        let mut w = ok(e.write(), "write")?;
        ok(w.put(b"lazy", b"2"), "put")?;
        ok(w.delete(b"base"), "delete")?;
        ok(w.set_applied_lsn(Lsn::new(6)), "lsn")?;
        ok(w.commit(Commit::Lazy), "lazy commit")?;
    }
    let e = open();
    let r = ok(e.read(), "read")?;
    let lsn = ok(r.applied_lsn(), "lsn")?;
    let base = ok(r.get(b"base"), "get")?;
    let lazy = ok(r.get(b"lazy"), "get")?;
    let at_checkpoint = lsn == Lsn::new(5) && base.is_some() && lazy.is_none();
    let at_lazy = lsn == Lsn::new(6) && base.is_none() && lazy == Some(b"2".to_vec());
    ensure(at_checkpoint || at_lazy, || {
        format!("state after reopen mixes commits: lsn {lsn}, base {base:?}, lazy {lazy:?}")
    })
}

fn empty<E: MetadataEngine>(e: &E) -> Check {
    let r = ok(e.read(), "read")?;
    ensure(ok(r.get(b"x"), "get")?.is_none(), || {
        "empty engine has a key".into()
    })?;
    ensure(ok(r.applied_lsn(), "lsn")? == Lsn::ZERO, || {
        "applied LSN not 0".into()
    })?;
    ensure(
        ok(r.range(Bound::Unbounded, Bound::Unbounded, 10), "range")?.is_empty(),
        || "empty engine has entries".into(),
    )
}

fn visibility<E: MetadataEngine>(e: &E) -> Check {
    let before = ok(e.read(), "read")?;
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"a", b"1"), "put")?;
    ensure(ok(w.get(b"a"), "get")? == Some(b"1".to_vec()), || {
        "writer does not see its own put".into()
    })?;
    {
        let r = ok(e.read(), "read")?;
        ensure(ok(r.get(b"a"), "get")?.is_none(), || {
            "uncommitted write visible to a reader".into()
        })?;
    }
    ok(w.commit(Commit::Lazy), "commit")?;
    let after = ok(e.read(), "read")?;
    ensure(ok(after.get(b"a"), "get")? == Some(b"1".to_vec()), || {
        "committed write not visible".into()
    })?;
    ensure(ok(before.get(b"a"), "get")?.is_none(), || {
        "old snapshot changed".into()
    })?;
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"a", b"2"), "overwrite")?;
    ok(w.delete(b"missing"), "delete absent")?;
    ok(w.commit(Commit::Checkpoint), "checkpoint")?;
    let mut w = ok(e.write(), "write")?;
    ok(w.delete(b"a"), "delete")?;
    ensure(ok(w.get(b"a"), "get")?.is_none(), || {
        "writer sees its deleted key".into()
    })?;
    ok(w.commit(Commit::Lazy), "commit")?;
    ensure(
        ok(ok(e.read(), "read")?.get(b"a"), "get")?.is_none(),
        || "deleted key still visible".into(),
    )
}

fn rollback<E: MetadataEngine>(e: &E) -> Check {
    {
        let mut w = ok(e.write(), "write")?;
        ok(w.put(b"keep", b"1"), "put")?;
        ok(w.commit(Commit::Lazy), "commit")?;
    }
    {
        let mut w = ok(e.write(), "write")?;
        ok(w.put(b"drop", b"1"), "put")?;
        ok(w.delete(b"keep"), "delete")?;
        ok(w.set_applied_lsn(Lsn::new(9)), "lsn")?;
        // dropped without commit
    }
    let r = ok(e.read(), "read")?;
    ensure(ok(r.get(b"drop"), "get")?.is_none(), || {
        "rolled-back put visible".into()
    })?;
    ensure(ok(r.get(b"keep"), "get")?.is_some(), || {
        "rolled-back delete applied".into()
    })?;
    ensure(ok(r.applied_lsn(), "lsn")? == Lsn::ZERO, || {
        "rolled-back LSN applied".into()
    })
}

fn range<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    for k in [&b"b"[..], b"d", b"a", b"c", b"e"] {
        ok(w.put(k, k), "put")?;
    }
    ok(w.commit(Commit::Lazy), "commit")?;
    let r = ok(e.read(), "read")?;
    let all = ok(r.range(Bound::Unbounded, Bound::Unbounded, 100), "range")?;
    let keys: Vec<Vec<u8>> = all.iter().map(|(k, _)| k.clone()).collect();
    ensure(
        keys == [b"a", b"b", b"c", b"d", b"e"].map(|k| k.to_vec()),
        || format!("not ascending: {keys:?}"),
    )?;
    let mid = ok(
        r.range(Bound::Excluded(b"a"), Bound::Included(b"d"), 100),
        "range",
    )?;
    ensure(
        mid == vec![kv(b"b", b"b"), kv(b"c", b"c"), kv(b"d", b"d")],
        || format!("(a, d] wrong: {mid:?}"),
    )?;
    let half = ok(
        r.range(Bound::Included(b"b"), Bound::Excluded(b"d"), 100),
        "range",
    )?;
    ensure(half == vec![kv(b"b", b"b"), kv(b"c", b"c")], || {
        format!("[b, d) wrong: {half:?}")
    })?;
    let limited = ok(r.range(Bound::Unbounded, Bound::Unbounded, 2), "range")?;
    ensure(limited.len() == 2, || "limit ignored".into())?;
    let none = ok(r.range(Bound::Unbounded, Bound::Unbounded, 0), "range")?;
    ensure(none.is_empty(), || "limit 0 returned entries".into())?;
    let inverted = ok(
        r.range(Bound::Included(b"d"), Bound::Included(b"b"), 10),
        "range",
    )?;
    ensure(inverted.is_empty(), || {
        "inverted bounds returned entries".into()
    })?;
    let point = ok(
        r.range(Bound::Excluded(b"c"), Bound::Excluded(b"c"), 10),
        "range",
    )?;
    ensure(point.is_empty(), || "(c, c) returned entries".into())?;
    // the writer's view merges its own changes
    let mut w = ok(e.write(), "write")?;
    ok(w.delete(b"b"), "delete")?;
    ok(w.put(b"bb", b"new"), "put")?;
    let view = ok(
        w.range(Bound::Included(b"a"), Bound::Included(b"c"), 10),
        "range",
    )?;
    ensure(
        view == vec![kv(b"a", b"a"), kv(b"bb", b"new"), kv(b"c", b"c")],
        || format!("writer range does not merge its changes: {view:?}"),
    )
}

fn snapshot_isolation<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"x", b"old"), "put")?;
    ok(w.set_applied_lsn(Lsn::new(1)), "lsn")?;
    ok(w.commit(Commit::Lazy), "commit")?;
    let snap = ok(e.read(), "read")?;
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"x", b"new"), "put")?;
    ok(w.put(b"y", b"new"), "put")?;
    ok(w.set_applied_lsn(Lsn::new(2)), "lsn")?;
    ok(w.commit(Commit::Lazy), "commit")?;
    ensure(ok(snap.get(b"x"), "get")? == Some(b"old".to_vec()), || {
        "snapshot saw a later commit".into()
    })?;
    ensure(ok(snap.get(b"y"), "get")?.is_none(), || {
        "snapshot saw a later key".into()
    })?;
    ensure(ok(snap.applied_lsn(), "lsn")? == Lsn::new(1), || {
        "snapshot saw a later LSN".into()
    })?;
    let n = ok(snap.range(Bound::Unbounded, Bound::Unbounded, 10), "range")?.len();
    ensure(n == 1, || format!("snapshot range saw {n} entries"))
}

fn applied_lsn<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    ok(w.set_applied_lsn(Lsn::new(5)), "lsn")?;
    ensure(ok(w.applied_lsn(), "lsn")? == Lsn::new(5), || {
        "writer LSN".into()
    })?;
    ok(w.commit(Commit::Checkpoint), "commit")?;
    ensure(
        ok(ok(e.read(), "read")?.applied_lsn(), "lsn")? == Lsn::new(5),
        || "committed LSN".into(),
    )?;
    let mut w = ok(e.write(), "write")?;
    let back = w.set_applied_lsn(Lsn::new(4));
    ensure(
        back.as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidArgument),
        || format!("LSN moved back: {back:?}"),
    )?;
    ok(w.set_applied_lsn(Lsn::new(5)), "same LSN")?;
    ok(w.commit(Commit::Lazy), "commit")
}

fn limits<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    let empty = w.put(b"", b"v");
    ensure(
        empty
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidArgument),
        || format!("empty key accepted: {empty:?}"),
    )?;
    let long = vec![b'k'; MAX_KEY + 1];
    let r = w.put(&long, b"v");
    ensure(
        r.as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidArgument),
        || format!("oversized key accepted: {r:?}"),
    )?;
    let max = vec![b'k'; MAX_KEY];
    ok(w.put(&max, &[0u8; 4096]), "largest key")?;
    ok(w.put(b"empty-value", b""), "empty value")?;
    ok(w.commit(Commit::Lazy), "commit")?;
    let r = ok(e.read(), "read")?;
    ensure(
        ok(r.get(b"empty-value"), "get")? == Some(Vec::new()),
        || "empty value lost".into(),
    )?;
    ensure(
        ok(r.get(&max), "get")?.map(|v| v.len()) == Some(4096),
        || "largest key lost".into(),
    )
}

fn binary_keys<E: MetadataEngine>(e: &E) -> Check {
    let keys: [&[u8]; 6] = [
        &[0x00],
        &[0x00, 0x00],
        &[0x00, 0xff],
        &[0x7f],
        &[0xff],
        &[0xff, 0x00],
    ];
    let mut w = ok(e.write(), "write")?;
    for k in keys.iter().rev() {
        ok(w.put(k, k), "put")?;
    }
    ok(w.commit(Commit::Lazy), "commit")?;
    let got: Vec<Vec<u8>> = ok(
        ok(e.read(), "read")?.range(Bound::Unbounded, Bound::Unbounded, 100),
        "range",
    )?
    .into_iter()
    .map(|(k, _)| k)
    .collect();
    let want: Vec<Vec<u8>> = keys.iter().map(|k| k.to_vec()).collect();
    ensure(got == want, || format!("byte order wrong: {got:?}"))
}

fn snapshot_across_checkpoint<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"k", b"old"), "put")?;
    ok(w.commit(Commit::Lazy), "commit")?;
    let snap = ok(e.read(), "read")?;
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"k", b"new"), "put")?;
    ok(w.set_applied_lsn(Lsn::new(3)), "lsn")?;
    ok(w.commit(Commit::Checkpoint), "checkpoint")?;
    ensure(ok(snap.get(b"k"), "get")? == Some(b"old".to_vec()), || {
        "snapshot saw a later checkpoint".into()
    })?;
    ensure(ok(snap.applied_lsn(), "lsn")? == Lsn::ZERO, || {
        "snapshot saw a later checkpoint LSN".into()
    })
}

fn same_key_twice<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    ok(w.put(b"base", b"1"), "put")?;
    ok(w.commit(Commit::Lazy), "commit")?;
    let mut w = ok(e.write(), "write")?;
    ok(w.delete(b"a"), "delete absent")?;
    ok(w.put(b"a", b"after-delete"), "put")?;
    ok(w.put(b"base", b"2"), "put")?;
    ok(w.delete(b"base"), "delete")?;
    ensure(ok(w.get(b"base"), "get")?.is_none(), || {
        "put-then-delete visible".into()
    })?;
    ok(w.commit(Commit::Lazy), "commit")?;
    let r = ok(e.read(), "read")?;
    ensure(
        ok(r.get(b"a"), "get")? == Some(b"after-delete".to_vec()),
        || "delete-then-put lost the put".into(),
    )?;
    ensure(ok(r.get(b"base"), "get")?.is_none(), || {
        "put-then-delete kept the key".into()
    })
}

fn writer_range_limit<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    for k in [&b"a"[..], b"b", b"c", b"d", b"e", b"f", b"g"] {
        ok(w.put(k, k), "put")?;
    }
    ok(w.commit(Commit::Lazy), "commit")?;
    let mut w = ok(e.write(), "write")?;
    for k in [&b"b"[..], b"c", b"d"] {
        ok(w.delete(k), "delete")?;
    }
    ok(w.put(b"ee", b"new"), "put")?;
    let page = ok(w.range(Bound::Unbounded, Bound::Unbounded, 3), "range")?;
    let keys: Vec<Vec<u8>> = page.into_iter().map(|(k, _)| k).collect();
    ensure(
        keys == [b"a".to_vec(), b"e".to_vec(), b"ee".to_vec()],
        || format!("writer range under deletes wrong: {keys:?}"),
    )
}

fn value_limits<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    let max = vec![7u8; crate::engine::MAX_VALUE];
    ok(w.put(b"big", &max), "largest value")?;
    let over = w.put(b"bigger", &vec![7u8; crate::engine::MAX_VALUE + 1]);
    ensure(
        over.as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidArgument),
        || "oversized value accepted".into(),
    )?;
    let del_empty = w.delete(b"");
    ensure(
        del_empty
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidArgument),
        || "delete with an empty key accepted".into(),
    )?;
    let del_long = w.delete(&vec![b'k'; MAX_KEY + 1]);
    ensure(
        del_long
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidArgument),
        || "delete with an oversized key accepted".into(),
    )?;
    ok(w.commit(Commit::Lazy), "commit")?;
    let r = ok(e.read(), "read")?;
    ensure(
        ok(r.get(b"big"), "get")?.is_some_and(|v| v.len() == crate::engine::MAX_VALUE),
        || "largest value lost".into(),
    )?;
    let all = ok(
        r.range(Bound::Unbounded, Bound::Unbounded, usize::MAX),
        "range",
    )?;
    ensure(all.len() == 1, || {
        format!("huge limit returned {}", all.len())
    })?;
    let w = ok(e.write(), "write")?;
    let all = ok(
        w.range(Bound::Unbounded, Bound::Unbounded, usize::MAX),
        "writer range",
    )?;
    ensure(all.len() == 1, || {
        format!("writer huge limit returned {}", all.len())
    })
}

/// How long the second writer is watched while the first is open.
const BLOCKED_FOR: std::time::Duration = std::time::Duration::from_millis(200);
/// Upper bound for the second writer to continue; only a failing engine waits this long.
const RELEASED_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// The second writer says that it is about to call `write` and, right after the call returned,
/// that it holds the transaction. The first message must arrive and the second must not until the
/// first writer commits (B-P2-11).
fn single_writer<E: MetadataEngine>(e: &E) -> Check {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    let first = ok(e.write(), "write")?;
    let (calling, called) = channel();
    let (holding, held) = channel();
    std::thread::scope(|s| -> Check {
        // Dropped before the scope joins the second writer, also when a check below fails.
        let mut first = first;
        let second = s.spawn(move || -> Check {
            let _ = calling.send(());
            let mut w = ok(e.write(), "second write")?;
            let _ = holding.send(());
            ensure(ok(w.get(b"first"), "get")?.is_some(), || {
                "second writer does not see the first commit".into()
            })?;
            ok(w.put(b"second", b"1"), "put")?;
            ok(w.commit(Commit::Lazy), "commit")
        });
        called
            .recv()
            .map_err(|_| "second writer thread never started".to_owned())?;
        match held.recv_timeout(BLOCKED_FOR) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(()) => return Err("a second writer started while the first was open".into()),
            Err(RecvTimeoutError::Disconnected) => {
                return Err("the second writer failed instead of waiting".into());
            }
        }
        ok(first.put(b"first", b"1"), "put")?;
        ensure(held.try_recv().is_err(), || {
            "a second writer started while the first was writing".into()
        })?;
        ok(first.commit(Commit::Lazy), "commit")?;
        held.recv_timeout(RELEASED_WITHIN)
            .map_err(|_| "the second writer did not continue after the commit".to_owned())?;
        second
            .join()
            .map_err(|_| "second writer thread failed".to_owned())?
    })?;
    ensure(
        ok(ok(e.read(), "read")?.get(b"second"), "get")?.is_some(),
        || "the second writer's commit is missing".into(),
    )
}

fn paging<E: MetadataEngine>(e: &E) -> Check {
    let mut w = ok(e.write(), "write")?;
    for i in 0..1000u32 {
        ok(w.put(&i.to_be_bytes(), &i.to_le_bytes()), "put")?;
    }
    ok(w.commit(Commit::Lazy), "commit")?;
    let r = ok(e.read(), "read")?;
    let mut cursor: Option<Vec<u8>> = None;
    let mut seen = 0u32;
    loop {
        let start = cursor.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
        let page = ok(r.range(start, Bound::Unbounded, 128), "range")?;
        if page.is_empty() {
            break;
        }
        for (k, v) in &page {
            ensure(k == &seen.to_be_bytes() && v == &seen.to_le_bytes(), || {
                format!("entry {seen} out of order")
            })?;
            seen += 1;
        }
        cursor = page.last().map(|(k, _)| k.clone());
    }
    ensure(seen == 1000, || format!("paging saw {seen} of 1000"))
}
