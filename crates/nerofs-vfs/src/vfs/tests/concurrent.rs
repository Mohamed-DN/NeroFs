// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! T-P2: several clients at once, every history checked for linearizability (`B-P2-09`).
//!
//! Four threads call the production VFS, a fifth one applies records and makes checkpoints. Each call
//! is noted with its result and the moments before and after it. The checker then looks for an order
//! of all calls that the reference model agrees with, in which no call comes before one that had ended
//! when it began (the search of Wing and Gong, with the states already refused remembered). The last
//! state of the dataset is part of the history, and it is the same after a close and an open.
//!
//! In another test the machine stops in the middle. What is found afterwards must be the state at some
//! point of such an order, after every call that was answered as durable. The call that each client
//! was waiting for may have happened or not.
//!
//! The clock stands still during a history: times say nothing about the order, the change counters,
//! the inode ids and the cookies do.
//!
//! `NEROFS_VFS_LINEAR_CASES` sets the number of histories (default 1 000), `NEROFS_VFS_LINEAR_OPS` the
//! calls of each client (default: 50 in every tenth history, 12 in the others).

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use nerofs_core::durability::Durability;
use nerofs_core::error::ErrorKind;
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::{Clock, ManualClock};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;
use nerofs_storage::object::cdc::ChunkPolicy;

use super::crash::{Stack, reopen};
use super::object::{ObjStack, make_crypto};
use super::{
    State, acks_durably, env_count, manual_options, model_state, real, run_vfs, vfs_state,
};
use crate::data::DataStore;
use crate::model::{self, Call, Model, Op, Outcome};
use crate::vfs::{Vfs, VfsOptions};

const CLIENTS: usize = 4;

/// A call as the client saw it.
struct Event {
    call: Call,
    outcome: Outcome,
    begin: u64,
    end: u64,
}

impl Event {
    /// The machine stopped during this call: it may have happened, at any later moment, or not.
    const fn is_cut(&self) -> bool {
        self.end == u64::MAX
    }
}

/// What the state found at the end must be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    /// The state after all calls.
    AtTheEnd,
    /// The state at a point after every call that was answered as durable.
    AfterACrash,
}

/// Whether an order of `history` (one list for each client) explains every result and has the
/// state that `is_found` recognizes at the place that `found` tells. `start` is the state before it.
fn linearizable(
    start: &Model,
    history: &[Vec<Event>],
    clock: &dyn Clock,
    found: Found,
    is_found: impl Fn(&Model) -> bool,
) -> bool {
    struct Node {
        model: Model,
        done: Vec<usize>,
        /// The state that was found lies on the way to here.
        passed: bool,
        /// The clients whose next call may come next, not tried yet.
        open: Vec<usize>,
    }
    let durable = |e: &Event| !e.is_cut() && acks_durably(&e.call, &e.outcome);
    // For each client the number of calls up to the last durable one.
    let durable = |h: &Vec<Event>| h.iter().rposition(durable).map_or(0, |i| i + 1);
    let durable: Vec<usize> = history.iter().map(durable).collect();
    let all = |done: &[usize]| {
        let cut = |h: &[Event]| usize::from(h.last().is_some_and(Event::is_cut));
        (done.iter().zip(history)).all(|(&d, h)| d + cut(h) >= h.len())
    };
    let node = |model: Model, done: Vec<usize>, passed: bool| {
        let next = |c: usize| history[c].get(done[c]);
        let first_end = (0..history.len())
            .filter_map(next)
            .map(|e| e.end)
            .min()
            .unwrap_or(0);
        let mut open: Vec<usize> = (0..history.len())
            .filter(|&c| next(c).is_some_and(|e| e.begin <= first_end))
            .collect();
        // The one that ended first is tried first: it is popped from the end.
        open.sort_by_key(|&c| std::cmp::Reverse(next(c).map(|e| e.end)));
        let here = match found {
            Found::AtTheEnd => all(&done),
            Found::AfterACrash => done.iter().zip(&durable).all(|(d, least)| d >= least),
        };
        let passed = passed || here && is_found(&model);
        Node {
            model,
            done,
            passed,
            open,
        }
    };
    let mut refused = HashSet::new();
    let mut path = vec![node(start.clone(), vec![0; history.len()], false)];
    while let Some(top) = path.last_mut() {
        if top.passed && all(&top.done) {
            return true;
        }
        let Some(client) = top.open.pop() else {
            path.pop();
            continue;
        };
        let event = &history[client][top.done[client]];
        let mut model = top.model.clone();
        let outcome = model::apply(&mut model, &event.call, clock);
        if !event.is_cut() && outcome != event.outcome {
            continue;
        }
        let mut done = top.done.clone();
        done[client] += 1;
        let mut state = DefaultHasher::new();
        format!("{model:?}").hash(&mut state);
        let next = node(model, done, top.passed);
        if refused.insert((next.done.clone(), next.passed, state.finish())) {
            path.push(next);
        }
    }
    false
}

/// What the histories were made of.
#[derive(Default, Debug)]
struct Seen {
    calls: u64,
    succeeded: u64,
    /// Calls that ran at the same time as a call of another client.
    overlapping: u64,
}

fn options(seed: u64) -> VfsOptions {
    VfsOptions {
        checkpoint_bytes: if seed.is_multiple_of(3) {
            2000
        } else {
            u64::MAX
        },
        batch_records: 1 + (seed % 5) as usize,
        ..manual_options()
    }
}

/// Some calls on the new dataset `v`, then the calls of the clients at once. Returns the state before
/// those and what the clients saw.
fn play<E, D, S>(
    seed: u64,
    ops: u64,
    clock: &ManualClock,
    v: &Vfs<E, D, S>,
    start_crash: impl FnOnce(&mut SeededRng),
    seen: &mut Seen,
) -> (Model, Vec<Vec<Event>>)
where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let mut start = Model::new(clock);
    let mut rng = SeededRng::new(seed);
    for _ in 0..20 {
        let call = model::generate_call(&mut rng, &start);
        let want = model::apply(&mut start, &call, clock);
        assert_eq!(run_vfs(v, &call), want, "seed {seed}: {call:?}");
    }
    // The calls are drawn along one order that could happen, so that most of them find their files.
    let mut guess = start.clone();
    let mut calls = vec![Vec::new(); CLIENTS];
    for _ in 0..ops {
        for list in &mut calls {
            // Most calls of the generator fail; a failed one is drawn again, three times at most.
            for draw in 0.. {
                let call = model::generate_call(&mut rng, &guess);
                let mut next = guess.clone();
                let outcome = model::apply(&mut next, &call, clock);
                if draw == 3 || !matches!(outcome, Outcome::Err(_)) {
                    guess = next;
                    list.push(call);
                    break;
                }
            }
        }
    }
    assert_eq!(guess.model_limit_hits(), 0);
    v.sync().unwrap();
    start_crash(&mut rng);

    let (moment, over) = (AtomicU64::new(0), AtomicBool::new(false));
    let ready = Barrier::new(CLIENTS + 1);
    let events: Vec<Vec<Event>> = std::thread::scope(|scope| {
        let clients: Vec<_> = calls
            .into_iter()
            .map(|calls| {
                let (moment, ready) = (&moment, &ready);
                scope.spawn(move || {
                    ready.wait();
                    let one = |call: Call| {
                        let begin = moment.fetch_add(1, Ordering::SeqCst);
                        let outcome = run_vfs(v, &call);
                        let mut end = moment.fetch_add(1, Ordering::SeqCst);
                        if let Outcome::Err(ErrorKind::ReadOnly | ErrorKind::Io) = outcome {
                            end = u64::MAX;
                        }
                        Event {
                            call,
                            outcome,
                            begin,
                            end,
                        }
                    };
                    let mut list = Vec::new();
                    for call in calls {
                        list.push(one(call));
                        if list.last().is_some_and(Event::is_cut) {
                            break;
                        }
                    }
                    list
                })
            })
            .collect();
        let applier = scope.spawn(|| {
            ready.wait();
            let mut turn = seed;
            while !over.load(Ordering::SeqCst) {
                turn += 1;
                let result = if turn.is_multiple_of(7) {
                    v.checkpoint().map(|_| ())
                } else {
                    v.apply_pending().map(|_| ())
                };
                if result.is_err() {
                    break;
                }
                std::thread::yield_now();
            }
        });
        let events = clients.into_iter().map(|c| c.join());
        let events: Vec<_> = events.collect();
        over.store(true, Ordering::SeqCst);
        applier.join().unwrap();
        events.into_iter().map(Result::unwrap).collect()
    });

    for (c, list) in events.iter().enumerate() {
        for e in list {
            let beside = |o: &Event| o.begin < e.end && e.begin < o.end;
            let others = events.iter().enumerate().filter(|(o, _)| *o != c);
            seen.calls += 1;
            seen.succeeded += u64::from(!matches!(e.outcome, Outcome::Err(_)));
            seen.overlapping += u64::from(others.flat_map(|(_, l)| l).any(beside));
        }
    }
    (start, events)
}

/// One history on a new dataset, which `open` opens twice.
fn history<E, D, S>(
    seed: u64,
    ops: u64,
    clock: &ManualClock,
    open: impl Fn() -> Vfs<E, D, S>,
    seen: &mut Seen,
) where
    E: MetadataEngine + 'static,
    D: JournalDir + 'static,
    S: DataStore + 'static,
{
    let v = open();
    let (start, events) = play(seed, ops, clock, &v, |_| (), seen);
    assert!(!events.iter().flatten().any(Event::is_cut), "seed {seed}");
    let last = vfs_state(&v).unwrap();
    explain(seed, &start, &events, clock, Found::AtTheEnd, &last);
    v.close().unwrap();
    let v = open();
    assert!(vfs_state(&v).unwrap() == last, "seed {seed} after reopen");
}

/// Fails with the whole history if no order explains it.
fn explain(
    seed: u64,
    start: &Model,
    events: &[Vec<Event>],
    clock: &dyn Clock,
    found: Found,
    state: &State,
) {
    if !linearizable(start, events, clock, found, |m| {
        m.check_invariants().is_ok() && model_state(m) == *state
    }) {
        let mut all: Vec<_> = (events.iter().enumerate())
            .flat_map(|(c, l)| l.iter().map(move |e| (e.begin, e.end, c, e)))
            .collect();
        all.sort_by_key(|(begin, ..)| *begin);
        for (begin, end, c, e) in all {
            println!(
                "{begin:4} to {end:4} client {c}: {:?} -> {:?}",
                e.call, e.outcome
            );
        }
        panic!("seed {seed}: no order of these calls explains their results");
    }
}

/// Runs `one` for every seed, with the number of calls of each client.
fn histories(what: &str, share: u64, one: impl Fn(u64, u64, &mut Seen)) {
    let cases = env_count("NEROFS_VFS_LINEAR_CASES", 1000) / share;
    let ops = env_count("NEROFS_VFS_LINEAR_OPS", 0);
    let base = env_count("NEROFS_VFS_LINEAR_SEED", 0x11ea_0000);
    let mut seen = Seen::default();
    for c in 0..cases {
        let length = match ops {
            0 if c % 10 == 0 => 50,
            0 => 12,
            ops => ops,
        };
        one(base.wrapping_add(c), length, &mut seen);
    }
    println!("{what}: {cases} histories of {CLIENTS} clients are linearizable: {seen:?}");
    // One after the other would prove nothing. The floor is low because a small machine runs few
    // threads at once.
    if cases >= 100 {
        assert!(seen.overlapping * 20 > seen.calls, "{seen:?}");
        assert!(seen.succeeded * 4 > seen.calls, "{seen:?}");
    }
}

#[test]
fn every_concurrent_history_has_an_order() {
    histories("native files", 1, |seed, ops, seen| {
        let s = Stack::new();
        let open = || s.open(options(seed)).unwrap();
        history(seed, ops, &s.clock, open, seen);
    });
}

/// The same on the object store, plain and encrypted in turn.
#[test]
fn every_concurrent_history_on_objects_has_an_order() {
    histories("objects", 1, |seed, ops, seen| {
        let s = ObjStack::new(64 << 20, ChunkPolicy::TestSmallFastCdc);
        let crypto = seed.is_multiple_of(2).then(|| make_crypto(seed));
        let options = || VfsOptions {
            crypto: crypto.clone(),
            ..options(seed)
        };
        let open = || s.open_with(options()).unwrap().0;
        history(seed, ops, &s.clock, open, seen);
    });
}

/// The same with the stores of production, whose metadata snapshots several readers share.
#[test]
fn every_concurrent_history_on_real_files_has_an_order() {
    histories("real files", 10, |seed, ops, seen| {
        let d = tempfile::tempdir().unwrap();
        let clock = super::clock();
        let open = || real::open_at(d.path(), super::dyn_clock(&clock), options(seed));
        history(seed, ops, &clock, open, seen);
    });
}

/// The machine stops while the clients work, by a power cut or a kill, and sometimes again while the
/// dataset is opened.
#[test]
fn what_a_crash_leaves_of_a_concurrent_history_has_an_order() {
    let (crashes, in_calls) = (AtomicU64::new(0), AtomicU64::new(0));
    histories("crashes", 1, |seed, ops, seen| {
        let mut s = Stack::new();
        let v = s.open(options(seed)).unwrap();
        let (clock, cd) = (Arc::clone(&s.clock), Arc::clone(&s.cd));
        let arm = |rng: &mut SeededRng| cd.arm(1 + rng.next_u64().unwrap() % (ops * 4), None);
        let (start, events) = play(seed, ops, &clock, &v, arm, seen);
        crashes.fetch_add(u64::from(s.cd.fired()), Ordering::Relaxed);
        let cut = events.iter().flatten().any(Event::is_cut);
        in_calls.fetch_add(u64::from(cut), Ordering::Relaxed);
        drop(v);
        let mut rng = SeededRng::new(!seed);
        let mut one_in = |n| rng.next_u64().unwrap().is_multiple_of(n);
        let (power, again) = (one_in(2), one_in(4));
        s.crash(power, &mut rng);
        let v = reopen(&mut s, &mut rng, options(seed), again);
        let state = vfs_state(&v).unwrap();
        explain(seed, &start, &events, &*clock, Found::AfterACrash, &state);
    });
    println!("{crashes:?} stopped before the end, {in_calls:?} of them in a call");
    if env_count("NEROFS_VFS_LINEAR_CASES", 1000) >= 1000 {
        assert!(in_calls.into_inner() >= 200);
    }
}

/// The checker refuses what it must: a read that misses a write which had ended, a result that no order
/// gives, and a last state that the calls do not lead to. It accepts the same read beside the write.
#[test]
fn the_checker_tells_right_from_wrong() {
    let clock = ManualClock::new(1_700_000_000_000_000_000);
    let who = model::principal_pool().remove(0);
    let mut start = Model::new(&clock);
    let call = |op| Call {
        who: who.clone(),
        op,
    };
    let create = call(Op::Create {
        dir: nerofs_core::id::InodeId::ROOT,
        name: b"f".to_vec(),
        mode: 0o666,
    });
    let Outcome::Attr(file) = model::apply(&mut start, &create, &clock) else {
        panic!("not created");
    };
    let write = call(Op::Write {
        ino: file.ino,
        offset: 0,
        data: b"new".to_vec(),
        class: Durability::LocalDurable,
    });
    let read = call(Op::Read {
        ino: file.ino,
        offset: 0,
        len: 10,
    });
    let check = |read_begins, data: &[u8], want_last: bool| {
        let history = [
            vec![Event {
                call: write.clone(),
                outcome: Outcome::Written(3),
                begin: 0,
                end: 2,
            }],
            vec![Event {
                call: read.clone(),
                outcome: Outcome::Data(data.to_vec()),
                begin: read_begins,
                end: 4,
            }],
        ];
        linearizable(&start, &history, &clock, Found::AtTheEnd, |_| want_last)
    };
    assert!(check(3, b"new", true));
    assert!(!check(3, b"", true), "the write had ended");
    assert!(check(1, b"", true), "the read may come first");
    assert!(check(1, b"new", true));
    assert!(!check(1, b"ne", true), "never half of a write");
    assert!(!check(1, b"new", false));

    // After a crash: a durable write is there, a volatile one may be lost, one that was cut may be there.
    let after_crash = |class, end, size: u64| {
        let Op::Write { ino, data, .. } = &write.op else {
            unreachable!()
        };
        let op = Op::Write {
            ino: *ino,
            offset: 0,
            data: data.clone(),
            class,
        };
        let history = [vec![Event {
            call: call(op),
            outcome: Outcome::Written(3),
            begin: 0,
            end,
        }]];
        linearizable(&start, &history, &clock, Found::AfterACrash, |m| {
            m.getattr(file.ino).is_ok_and(|a| a.size == size)
        })
    };
    let (durable, volatile) = (Durability::LocalDurable, Durability::Volatile);
    assert!(after_crash(durable, 1, 3));
    assert!(!after_crash(durable, 1, 0), "a durable write was lost");
    assert!(after_crash(volatile, 1, 3) && after_crash(volatile, 1, 0));
    assert!(after_crash(durable, u64::MAX, 3) && after_crash(durable, u64::MAX, 0));
    assert!(!after_crash(volatile, 1, 2), "half a write");
}
