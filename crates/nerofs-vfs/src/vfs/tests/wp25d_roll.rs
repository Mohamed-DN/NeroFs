// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5d tests: the roll of the wrapping key after an erase, its retries, and the receipt
//! (brief §5.2, §5.6).

use std::time::Duration;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::id::{DomainId, InodeId, Lsn, WekEpoch};
use nerofs_core::rand::SeededRng;
use nerofs_metadata::erase::{EraseJob, EraseState};
use nerofs_metadata::schema::DomainState;

use super::object::ObjVfs;
use super::sim_keys::{Fault, Holder, MAX_INTERRUPTED};
use super::wp25d_domains::{Setup, admin, kind, mkdir, put_file};
use crate::vfs::{EraseGap, EraseOptions, EraseProgress};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);

fn setup(seed: u64, window: Duration) -> Setup {
    Setup {
        window,
        ..Setup::new(seed)
    }
}

/// A new protected directory whose erase is requested without delay.
fn erased(v: &ObjVfs, name: &[u8]) -> (DomainId, Lsn) {
    let dir = mkdir(v, InodeId::ROOT, name);
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(v, dir, b"f", b"secret");
    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    (domain, v.request_erase(&admin(), domain, now).unwrap().id)
}

fn job(v: &ObjVfs, id: Lsn) -> EraseJob {
    let all = v.list_erases().unwrap();
    all.into_iter().find(|j| j.id == id).unwrap()
}

fn gaps(v: &ObjVfs, id: Lsn) -> Vec<EraseGap> {
    v.erase_receipt(id).unwrap().gaps
}

fn epochs(job: &EraseJob) -> (u64, u64) {
    (job.old_wek.get(), job.new_wek.get())
}

/// Without a window everything happens in one call, and the result survives a crash.
#[test]
fn an_erase_ends_with_the_old_wrapping_key() {
    for power in [false, true] {
        let mut s = setup(0x25D_0401, Duration::ZERO);
        let v = s.open();
        let (domain, id) = erased(&v, b"d");
        let progress = v.advance_erases().unwrap();
        assert_eq!((progress.failed.len(), progress.next_at_ns), (0, None));
        assert_eq!(progress.moved, [job(&v, id)]);
        let done = &progress.moved[0];
        assert_eq!(done.state, EraseState::Destroyed);
        assert_eq!(epochs(done), (1, 2));
        assert_eq!(
            (done.holder_kind.as_str(), done.holder_detail.as_str()),
            ("sim", "destroyed")
        );
        assert!(done.destroyed_at_ns >= done.keys_deleted_at_ns);
        assert_eq!(gaps(&v, id), [EraseGap::NotPurged]);
        drop(v);
        s.s.crash(power, &mut SeededRng::new(1));

        let v = s.open();
        assert_eq!(v.list_erases().unwrap(), progress.moved);
        let info = v.list_domains().unwrap();
        let info = info.iter().find(|d| d.id == domain).unwrap();
        assert_eq!(info.state, DomainState::Destroyed);
        // Nothing is left to do, and no roll is wasted.
        assert!(v.advance_erases().unwrap().moved.is_empty());
        assert_eq!(s.keys.rolls(), 1);
        v.close().unwrap();
    }
}

/// The first erase of a window decides when the roll is due, and it serves all of them.
#[test]
fn one_roll_serves_every_erase_of_the_window() {
    let s = setup(0x25D_0402, 2 * HOUR);
    let v = s.open();
    let (_, first) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    let due = job(&v, first).keys_deleted_at_ns + 2 * 3_600_000_000_000;
    assert_eq!(progress.next_at_ns, Some(due));
    assert_eq!(progress.moved[0].state, EraseState::KeysDeleted);
    assert_eq!(gaps(&v, first)[0], EraseGap::WrappingKeyInUse);

    s.s.clock.advance(HOUR);
    let (_, second) = erased(&v, b"b");
    assert_eq!(v.advance_erases().unwrap().next_at_ns, Some(due));
    assert_eq!(s.keys.rolls(), 0);

    s.s.clock.advance(HOUR);
    let progress = v.advance_erases().unwrap();
    assert_eq!((progress.moved.len(), progress.next_at_ns), (2, None));
    assert_eq!(s.keys.rolls(), 1);
    for id in [first, second] {
        assert_eq!(job(&v, id).state, EraseState::Destroyed);
        assert_eq!(epochs(&job(&v, id)), (1, 2));
    }
    v.close().unwrap();
}

/// Longer windows than the format of the receipt promises are cut.
#[test]
fn the_window_is_a_day_at_most() {
    let s = setup(0x25D_0403, 100 * HOUR);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    let due = job(&v, id).keys_deleted_at_ns + 24 * 3_600_000_000_000;
    assert_eq!(progress.next_at_ns, Some(due));
    v.close().unwrap();
}

/// A crash after the roll and before its record: the next call records it and does not roll again.
#[test]
fn a_roll_without_a_record_is_found() {
    let mut s = setup(0x25D_0404, 24 * HOUR);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    s.keys.clone().roll().unwrap();
    drop(v);
    s.s.crash(true, &mut SeededRng::new(2));

    let v = s.open();
    assert_eq!(job(&v, id).state, EraseState::KeysDeleted);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.moved.len(), 1);
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    assert_eq!(epochs(&job(&v, id)), (1, 2));
    assert_eq!(s.keys.rolls(), 1);
    v.close().unwrap();
}

/// The roll counts, but as long as the holder keeps the old key nothing is claimed. The question is
/// asked again less and less often, without another roll.
#[test]
fn an_unconfirmed_destruction_is_asked_again() {
    let s = setup(0x25D_0405, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::KeepsOldKeys);
    let (_, id) = erased(&v, b"a");
    let mut pause = MINUTE;
    for round in 0..14 {
        let progress = v.advance_erases().unwrap();
        assert_eq!(progress.failed.len(), 1, "round {round}");
        assert_eq!(progress.failed[0].id, id);
        assert_eq!(progress.failed[0].kind, ErrorKind::Unavailable);
        assert_eq!(progress.failed[0].message, "holder keeps old keys");
        assert_eq!(progress.moved.len(), usize::from(round == 0));
        assert_eq!(job(&v, id).state, EraseState::KeysDeleted);
        // Nothing the holder did not say is on record.
        assert_eq!(epochs(&job(&v, id)), (0, 0));
        assert_eq!(
            gaps(&v, id),
            [EraseGap::NotConfirmed, EraseGap::NotPurged],
            "round {round}"
        );
        let next = progress.next_at_ns.unwrap();
        // Too early: nobody is asked, and the time of the next try stays.
        s.s.clock
            .advance(pause.checked_sub(Duration::from_nanos(1)).unwrap());
        let early = v.advance_erases().unwrap();
        assert_eq!((early.moved.len(), early.failed.len()), (0, 0));
        assert_eq!(early.next_at_ns, Some(next), "round {round}");
        s.s.clock.advance(Duration::from_nanos(1));
        pause = (2 * pause).min(24 * HOUR);
    }
    assert_eq!(pause, 24 * HOUR);
    assert_eq!(s.keys.rolls(), 1);

    s.keys.set_holder(Holder::Confirms);
    let progress = v.advance_erases().unwrap();
    assert_eq!((progress.failed.len(), progress.next_at_ns), (0, None));
    let done = job(&v, id);
    assert_eq!(done.state, EraseState::Destroyed);
    assert_eq!(done.holder_detail, "destroyed");
    assert_eq!(epochs(&done), (1, 2));
    // A later failure starts with a short pause again.
    s.keys.set_holder(Holder::KeepsOldKeys);
    erased(&v, b"b");
    let failed_at = v.advance_erases().unwrap().next_at_ns.unwrap();
    s.s.clock.advance(MINUTE);
    assert_eq!(failed_at, s.now_ns());
    v.close().unwrap();
}

/// Rolls that ended half way leave epochs that only the administrator can clear.
#[test]
fn interrupted_rolls_wait_for_the_administrator() {
    let s = setup(0x25D_0406, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::Down);
    let (_, id) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed[0].message, "holder is down");
    assert_eq!(progress.moved[0].state, EraseState::KeysDeleted);
    assert_eq!(epochs(&job(&v, id)), (0, 0));
    assert_eq!(gaps(&v, id)[0], EraseGap::WrappingKeyInUse);

    // The next roll may still work without anybody.
    assert_eq!(gaps(&v, id)[1], EraseGap::NotConfirmed);

    let open = EraseGap::InterruptedRolls(vec![WekEpoch::new(2)]);
    // The holder is back, but its answer is not enough.
    s.keys.set_holder(Holder::Confirms);
    s.s.clock.advance(MINUTE);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed.len(), 1);
    assert_eq!(epochs(&job(&v, id)), (1, 3));
    assert_eq!(job(&v, id).state, EraseState::KeysDeleted);
    assert_eq!(gaps(&v, id)[0], open);

    // An answer that is not enough counts as a failure: the pause grows.
    let start = s.now_ns();
    assert_eq!(progress.next_at_ns, Some(start + 60_000_000_000));
    s.s.clock.advance(MINUTE);
    let next = v.advance_erases().unwrap().next_at_ns;
    assert_eq!(next, Some(start + 180_000_000_000));

    // The administrator doesn't have to wait for the pause.
    let progress = v.confirm_live_key_store(&admin()).unwrap();
    assert_eq!((progress.moved.len(), progress.failed.len()), (1, 0));
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    assert_eq!(s.keys.rolls(), 2);
    v.close().unwrap();
}

/// With a holder that can never confirm, the erase ends after the roll and says so.
#[test]
fn a_holder_that_cannot_confirm_ends_the_erase_unproven() {
    let s = setup(0x25D_0407, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::CannotConfirm);
    s.keys.save_no_copies();
    let (_, id) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    assert_eq!((progress.failed.len(), progress.next_at_ns), (0, None));
    assert_eq!(job(&v, id).state, EraseState::KeysDeleted);
    assert_eq!(
        gaps(&v, id),
        [
            EraseGap::HolderCannotConfirm,
            EraseGap::NotPurged,
            EraseGap::KeyStoreNotCopied
        ]
    );
    let again = v.advance_erases().unwrap();
    assert!(again.moved.is_empty() && again.failed.is_empty());
    assert_eq!((s.keys.rolls(), s.keys.asked()), (1, 1));
    v.close().unwrap();
}

/// Keys that came back with an older key store are deleted under the epoch of that store, so the roll
/// of the first deletion proves nothing about them.
#[test]
fn a_key_deleted_again_needs_another_roll() {
    for holder in [Holder::Confirms, Holder::CannotConfirm] {
        let mut s = setup(0x25D_0408, Duration::ZERO);
        let v = s.open();
        s.keys.set_holder(Holder::CannotConfirm);
        let (domain, id) = erased(&v, b"a");
        let (_, other) = erased(&v, b"b");
        v.advance_erases().unwrap();
        v.close().unwrap();
        s.keys.undo_delete(domain);
        s.restored = true;
        s.keys.set_holder(holder);

        let v = s.open();
        assert_eq!(gaps(&v, id)[0], EraseGap::WrappingKeyInUse);
        assert_ne!(gaps(&v, other)[0], EraseGap::WrappingKeyInUse);
        let next = match holder {
            Holder::Confirms => EraseGap::NotConfirmed,
            _ => EraseGap::HolderCannotConfirm,
        };
        assert_eq!(gaps(&v, id)[1], next);
        assert!(v.advance_erases().unwrap().failed.is_empty());
        assert_eq!(s.keys.rolls(), 2);
        assert_eq!(epochs(&job(&v, id)), (2, 3));
        assert_eq!(epochs(&job(&v, other)), (1, 2));
        assert_ne!(gaps(&v, id)[0], EraseGap::WrappingKeyInUse);
        let end = match holder {
            Holder::Confirms => EraseState::Destroyed,
            _ => EraseState::KeysDeleted,
        };
        assert_eq!([job(&v, id).state, job(&v, other).state], [end; 2]);
        v.close().unwrap();
    }
}

/// If only a nested domain came back, the erase is served when the last of its keys is, and the record
/// starts at the first.
#[test]
fn the_last_deleted_key_decides_whether_a_roll_is_due() {
    let mut s = setup(0x25D_040A, 24 * HOUR);
    let v = s.open();
    let dir = mkdir(&v, InodeId::ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    let inner = mkdir(&v, dir, b"inner");
    let nested = v.set_directory_domain(&admin(), inner).unwrap();
    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    let id = v.request_erase(&admin(), domain, now).unwrap().id;
    v.advance_erases().unwrap();
    v.close().unwrap();
    s.keys.clone().roll().unwrap();
    s.keys.undo_delete(nested);
    s.restored = true;

    let v = s.open();
    assert_eq!(gaps(&v, id)[0], EraseGap::WrappingKeyInUse);
    s.s.clock.advance(24 * HOUR);
    v.advance_erases().unwrap();
    assert_eq!(s.keys.rolls(), 2);
    assert_eq!(epochs(&job(&v, id)), (1, 3));
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    v.close().unwrap();
}

/// A key store in doubt is reopened before the roll.
#[test]
fn a_roll_reopens_a_key_store_in_doubt() {
    let s = setup(0x25D_040B, HOUR);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    s.keys.doubt();
    s.s.clock.advance(HOUR);
    assert_eq!(v.advance_erases().unwrap().failed, []);
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    v.close().unwrap();
}

/// The receipt leads with what is missing, at every step, and holds the whole table of what stays.
#[test]
fn the_receipt_never_claims_too_much() {
    let s = setup(0x25D_0409, 24 * HOUR);
    let v = s.open();
    assert_eq!(kind(v.erase_receipt(Lsn::new(999))), ErrorKind::NotFound);
    let (domain, id) = erased(&v, b"very private name");
    assert_eq!(gaps(&v, id), [EraseGap::NotSealed]);
    v.seal_erase(id).unwrap().unwrap();
    assert_eq!(gaps(&v, id), [EraseGap::KeysNotDeleted]);
    v.advance_erases().unwrap();
    let use_ = [
        EraseGap::WrappingKeyInUse,
        EraseGap::NotConfirmed,
        EraseGap::NotPurged,
    ];
    assert_eq!(gaps(&v, id), use_);
    let text = v.erase_receipt(id).unwrap().to_string();
    let at = |what: &str| text.find(what).unwrap();
    assert!(at("KeysDeleted") < at("Open: older copies"));
    assert!(at("Open: older copies") < at("Time requested"));
    assert!(at("Time keys deleted") < at("Never removed (table 1)"));
    assert!(text.contains(&domain.to_string()));
    assert!((1..=12).all(|n| text.contains(&format!("\n{n}. "))));
    assert!(!text.contains("Time destroyed") && !text.contains("private"));
    s.s.clock.advance(24 * HOUR);
    v.advance_erases().unwrap();
    let text = v.erase_receipt(id).unwrap().to_string();
    assert!(text.contains("Time destroyed") && text.contains("epoch 1 to 2"));

    let (_, gone) = erased(&v, b"b");
    v.cancel_erase(&admin(), gone).unwrap();
    assert_eq!(gaps(&v, gone), [EraseGap::Cancelled]);
    v.close().unwrap();
}

/// A holder that can never confirm still has to do its work: while it fails, the erase does not end.
#[test]
fn an_unconfirming_holder_that_fails_is_asked_again() {
    let s = setup(0x25D_040C, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::CannotConfirmNorAnswer);
    let (_, id) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed.len(), 1);
    assert_eq!(progress.next_at_ns, Some(s.now_ns() + 60_000_000_000));
    assert_eq!(
        gaps(&v, id)[..2],
        [
            EraseGap::WrappingKeyNotDestroyed,
            EraseGap::HolderCannotConfirm
        ]
    );
    s.s.clock.advance(MINUTE);
    s.keys.set_holder(Holder::CannotConfirm);
    let progress = v.advance_erases().unwrap();
    assert_eq!((progress.failed.len(), progress.next_at_ns), (0, None));
    assert_eq!(gaps(&v, id)[0], EraseGap::HolderCannotConfirm);
    assert_eq!(epochs(&job(&v, id)), (1, 2));
    assert_eq!((s.keys.rolls(), s.keys.asked()), (1, 2));
    v.close().unwrap();
}

/// A key deletion that seems to lie in the future does not hold up the roll.
#[test]
fn a_corrected_clock_does_not_delay_the_roll() {
    for window in [Duration::ZERO, HOUR] {
        let s = setup(0x25D_040D, window);
        let v = s.open();
        s.keys.set_holder(Holder::Down);
        let (_, id) = erased(&v, b"a");
        v.advance_erases().unwrap();
        let wrong = i64::try_from(s.now_ns()).unwrap();
        s.s.clock.set_wall(wrong - 86_400_000_000_000 * 1000);
        s.s.clock.advance(MINUTE);
        s.keys.set_holder(Holder::Confirms);
        v.advance_erases().unwrap();
        assert_eq!(epochs(&job(&v, id)).0, 1);
        v.close().unwrap();
    }
}

/// An erase that waits for the administrator does not hold up the roll of a new one. After a roll that
/// failed, a new erase has to wait too, but nobody else does.
#[test]
fn a_new_erase_does_not_wait_for_an_old_one() {
    let s = setup(0x25D_040E, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::KeepsOldKeys);
    let (_, old) = erased(&v, b"a");
    for _ in 0..12 {
        v.advance_erases().unwrap();
        s.s.clock.advance(24 * HOUR);
    }
    v.advance_erases().unwrap();
    let (_, new) = erased(&v, b"b");
    v.advance_erases().unwrap();
    assert_eq!(s.keys.rolls(), 2);
    assert_ne!(gaps(&v, new)[0], EraseGap::WrappingKeyInUse);
    // Nor for what the holder says to that roll.
    s.keys.set_holder(Holder::Confirms);
    let (_, late) = erased(&v, b"late");
    v.advance_erases().unwrap();
    for id in [old, new, late] {
        assert_eq!(job(&v, id).state, EraseState::Destroyed);
    }
    s.keys.set_holder(Holder::KeepsOldKeys);
    let (_, old) = erased(&v, b"old");
    v.advance_erases().unwrap();
    s.s.clock.advance(24 * HOUR);
    s.keys.set_holder(Holder::Down);
    erased(&v, b"c");
    let asked = s.keys.asked();
    let progress = v.advance_erases().unwrap();
    assert_eq!((s.keys.rolls(), s.keys.asked()), (5, asked + 1));
    assert_eq!(progress.failed.len(), 2);
    // The interrupted roll does not concern the older erase.
    assert_eq!(gaps(&v, old)[0], EraseGap::NotConfirmed);
    erased(&v, b"d");
    v.advance_erases().unwrap();
    assert_eq!(s.keys.rolls(), 5);
    s.s.clock.advance(MINUTE);
    v.advance_erases().unwrap();
    assert_eq!(s.keys.rolls(), 6);

    // A roll that worked ends the growing of its pause.
    s.keys.set_holder(Holder::KeepsOldKeys);
    s.s.clock.advance(HOUR);
    v.advance_erases().unwrap();
    assert_eq!(s.keys.rolls(), 7);
    s.keys.set_holder(Holder::Down);
    erased(&v, b"e");
    v.advance_erases().unwrap();
    s.s.clock.advance(MINUTE);
    v.advance_erases().unwrap();
    assert_eq!(s.keys.rolls(), 9);
    v.close().unwrap();
}

/// A roll whose commit was in doubt is found when the store is reopened, and not done twice.
#[test]
fn a_roll_in_doubt_is_not_repeated() {
    let s = setup(0x25D_040F, HOUR);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    s.keys.clone().roll().unwrap();
    s.keys.hide_last_roll();
    s.s.clock.advance(HOUR);
    assert_eq!(v.advance_erases().unwrap().failed, []);
    assert_eq!(epochs(&job(&v, id)), (1, 2));
    assert_eq!(s.keys.rolls(), 1);
    // The administrator's call reopens it too.
    s.keys.doubt();
    v.confirm_live_key_store(&admin()).unwrap();
    v.close().unwrap();
}

/// Times are taken after the holder answered: the receipt is never too early, and a pause starts when
/// the failure is known.
#[test]
fn a_slow_holder_does_not_shift_the_times() {
    let s = setup(0x25D_0410, Duration::ZERO);
    let v = s.open();
    let clock = std::sync::Arc::clone(&s.s.clock);
    s.keys.on_ask(move || clock.advance(HOUR));
    s.keys.set_holder(Holder::KeepsOldKeys);
    let (_, id) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.next_at_ns, Some(s.now_ns() + 60_000_000_000));
    assert!(v.advance_erases().unwrap().failed.is_empty(), "no pause");
    s.s.clock.advance(MINUTE);
    s.keys.set_holder(Holder::Confirms);
    v.advance_erases().unwrap();
    assert_eq!(job(&v, id).destroyed_at_ns, s.now_ns());
    v.close().unwrap();
}

/// After a restart the server makes sure that there is a copy of the rolled key store.
#[test]
fn a_missing_copy_is_made_up_for() {
    let s = setup(0x25D_0411, Duration::ZERO);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    s.keys.forget_copy(true);
    v.advance_erases().unwrap();
    assert_eq!(gaps(&v, id).last(), Some(&EraseGap::KeyStoreNotCopied));
    let early = v.advance_erases().unwrap();
    assert_eq!(early.failed, []);
    assert_eq!(early.next_at_ns, Some(s.now_ns() + 60_000_000_000));
    s.s.clock.advance(MINUTE);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed[0].kind, ErrorKind::NoSpace);
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    s.keys.forget_copy(false);
    s.s.clock.advance(2 * MINUTE);
    assert_eq!(v.advance_erases().unwrap(), EraseProgress::default());
    assert_eq!(gaps(&v, id), [EraseGap::NotPurged]);
    s.keys.forget_copy(true);
    let next = v.advance_erases().unwrap().next_at_ns;
    assert_eq!(next, Some(s.now_ns() + 60_000_000_000));
    v.close().unwrap();
}

/// The caller is told when to come back after any failure.
#[test]
fn a_failed_deletion_is_planned_again() {
    let s = setup(0x25D_0412, Duration::ZERO);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    s.keys.fail_next_delete(Fault::Refused);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed.len(), 1);
    assert_eq!(progress.next_at_ns, Some(s.now_ns() + 60_000_000_000));
    s.s.clock.advance(MINUTE);
    v.advance_erases().unwrap();
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    v.close().unwrap();
}

/// The receipt of an erase that was found in the key store does not invent a request.
#[test]
fn a_rebuilt_receipt_says_so() {
    let mut s = setup(0x25D_0413, HOUR);
    let v = s.open();
    let dir = mkdir(&v, InodeId::ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    v.close().unwrap();
    let lsn = Lsn::new(1000);
    s.keys
        .clone()
        .delete_domain_keys(&[domain], lsn, 77)
        .unwrap();
    s.restored = true;
    let v = s.open();
    let rebuilt = v.list_erases().unwrap().remove(0);
    let text = v.erase_receipt(rebuilt.id).unwrap().to_string();
    assert!(text.contains("the original request is unknown"));
    assert!(text.contains("Time keys first deleted: 77 ns"));
    assert!(!text.contains("requested"));
    v.close().unwrap();
}

/// Too many interrupted rolls stop the next one, and the receipt says who can help.
#[test]
fn the_receipt_names_the_rolls_that_block_another() {
    let s = setup(0x25D_0414, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::Down);
    let (_, id) = erased(&v, b"a");
    for _ in 0..=MAX_INTERRUPTED {
        assert!(!matches!(
            gaps(&v, id).get(1),
            Some(EraseGap::InterruptedRolls(_))
        ));
        let progress = v.advance_erases().unwrap();
        assert_eq!(progress.failed.len(), 1);
        s.s.clock.advance(24 * HOUR);
        if s.keys.refuses_rolls() {
            break;
        }
    }
    let all = (2..).take(MAX_INTERRUPTED).map(WekEpoch::new).collect();
    assert_eq!(gaps(&v, id)[1], EraseGap::InterruptedRolls(all));
    s.keys.set_holder(Holder::Confirms);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed[0].kind, ErrorKind::NotPermitted);
    v.confirm_live_key_store(&admin()).unwrap();
    assert_eq!(job(&v, id).state, EraseState::Destroyed);
    v.close().unwrap();
}

/// What the holder said before the key store and the holder were restored together proves nothing about
/// the roll after that.
#[test]
fn an_old_answer_does_not_stand_for_a_new_one() {
    let mut s = setup(0x25D_0415, Duration::ZERO);
    let v = s.open();
    s.keys.set_holder(Holder::CannotConfirm);
    let (domain, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    assert_eq!(epochs(&job(&v, id)), (1, 2));
    v.close().unwrap();
    s.keys.restore_first_epoch();
    s.keys.undo_delete(domain);
    s.restored = true;

    let v = s.open();
    s.keys.set_holder(Holder::CannotConfirmNorAnswer);
    assert_eq!(v.advance_erases().unwrap().failed.len(), 1);
    assert_eq!(gaps(&v, id)[0], EraseGap::WrappingKeyNotDestroyed);
    s.s.clock.advance(MINUTE);
    s.keys.set_holder(Holder::CannotConfirm);
    let asked = s.keys.asked();
    assert!(v.advance_erases().unwrap().failed.is_empty());
    assert_eq!(s.keys.asked(), asked + 1);
    assert_eq!(gaps(&v, id)[0], EraseGap::HolderCannotConfirm);

    // The same after a confirmation that failed half way.
    s.keys.set_holder(Holder::CannotConfirmNorAnswer);
    assert!(v.confirm_live_key_store(&admin()).is_err());
    assert_eq!(gaps(&v, id)[0], EraseGap::WrappingKeyNotDestroyed);
    s.keys.set_holder(Holder::CannotConfirm);
    v.advance_erases().unwrap();
    assert_eq!(gaps(&v, id)[0], EraseGap::HolderCannotConfirm);
    assert!(v.advance_erases().unwrap().moved.is_empty());
    assert_eq!(s.keys.asked(), asked + 3);
    v.close().unwrap();
}

/// A copy that fails is tried once in a call, and only the erase that needs it is held up.
#[test]
fn a_failed_copy_is_reported_once() {
    let s = setup(0x25D_0416, Duration::ZERO);
    let v = s.open();
    erased(&v, b"done");
    v.advance_erases().unwrap();
    let tried = s.keys.copies_tried();
    s.keys.forget_copy(true);
    let (_, id) = erased(&v, b"a");
    let progress = v.advance_erases().unwrap();
    let failed: Vec<_> = progress.failed.iter().map(|f| (f.id, f.kind)).collect();
    assert_eq!(failed, [(id, ErrorKind::NoSpace)]);
    assert_eq!(s.keys.copies_tried(), tried + 1);
    assert_eq!(gaps(&v, id)[0], EraseGap::NotConfirmed);
    v.close().unwrap();
}

/// A dataset that runs from the copy that a roll saved gets rid of the old epoch and gets a new copy,
/// although every erase is over.
#[test]
fn a_restored_copy_is_brought_up_to_date() {
    let s = setup(0x25D_0417, Duration::ZERO);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    s.keys.restore_saved_copy();
    s.keys.set_holder(Holder::KeepsOldKeys);
    let asked = s.keys.asked();
    let progress = v.advance_erases().unwrap();
    assert_eq!((progress.failed.len(), progress.failed[0].id), (1, id));
    assert_eq!(progress.next_at_ns, Some(s.now_ns() + 60_000_000_000));
    assert!(v.advance_erases().unwrap().failed.is_empty());
    assert_eq!(s.keys.asked(), asked + 1);

    s.s.clock.advance(MINUTE);
    s.keys.set_holder(Holder::Confirms);
    assert_eq!(v.advance_erases().unwrap(), EraseProgress::default());
    assert!(!s.keys.destruction_pending() && s.keys.copy_saved());
    assert_eq!(v.advance_erases().unwrap(), EraseProgress::default());
    assert_eq!((s.keys.asked(), s.keys.rolls()), (asked + 2, 1));
    v.close().unwrap();
}

/// The same when the store cannot be read either: the caller hears of it.
#[test]
fn a_failed_reopen_is_reported_without_a_waiting_erase() {
    let s = setup(0x25D_0419, Duration::ZERO);
    let v = s.open();
    let (_, id) = erased(&v, b"a");
    v.advance_erases().unwrap();
    s.keys.restore_saved_copy();
    s.keys.doubt();
    s.keys.fail_reopen(true);
    let progress = v.advance_erases().unwrap();
    let failed: Vec<_> = progress.failed.iter().map(|f| (f.id, f.kind)).collect();
    assert_eq!(failed, [(id, ErrorKind::Io)]);
    assert_eq!(progress.next_at_ns, Some(s.now_ns() + 60_000_000_000));

    s.s.clock.advance(MINUTE);
    s.keys.fail_reopen(false);
    assert_eq!(v.advance_erases().unwrap(), EraseProgress::default());
    assert!(!s.keys.destruction_pending());
    assert_eq!(gaps(&v, id), [EraseGap::NotPurged]);
    v.close().unwrap();
}

/// An erase that still waits for its roll already names what that roll cannot solve.
#[test]
fn a_new_erase_names_an_older_interrupted_roll() {
    let s = setup(0x25D_0418, HOUR);
    let v = s.open();
    s.keys.set_holder(Holder::Down);
    erased(&v, b"a");
    v.advance_erases().unwrap();
    s.s.clock.advance(HOUR);
    v.advance_erases().unwrap();
    s.keys.set_holder(Holder::Confirms);
    s.s.clock.advance(MINUTE);
    v.advance_erases().unwrap();
    let (_, new) = erased(&v, b"b");
    v.advance_erases().unwrap();
    assert_eq!(
        gaps(&v, new)[..2],
        [
            EraseGap::WrappingKeyInUse,
            EraseGap::InterruptedRolls(vec![WekEpoch::new(2)])
        ]
    );
    v.close().unwrap();
}
