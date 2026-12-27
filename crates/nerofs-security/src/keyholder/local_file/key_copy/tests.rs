// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nerofs_core::crypto::{DomainKeyStore, SecretKey};
use nerofs_core::id::{DatasetId, DomainId, Lsn};
use nerofs_core::rand::SeededRng;
use nerofs_core::{Error, ErrorKind, Result};

use super::{
    Fit, KeyCopies, KeyCopy, KeyCopyNote, KeyCopyPlace, KeyCopyPlan, KeyStoreFingerprint, NoCopies,
    Step, create_private, fault,
};
use crate::keyholder::local_file::fault::fail_dir_sync_after;
use crate::keyholder::{KeyHolder, LocalSealedKeyHolder};
use crate::{FlatKeyStore, HeldKeyStore};

const DS: DatasetId = DatasetId::from_bytes([0x07; 16]);
const OTHER: DatasetId = DatasetId::from_bytes([0x08; 16]);
const ROOT: DomainId = DomainId::from_bytes([0x01; 16]);
const CASE: DomainId = DomainId::from_bytes([0xa1; 16]);
const LATE: DomainId = DomainId::from_bytes([0xb2; 16]);

fn any() -> Fit {
    Arc::new(|_: &Path| Ok(()))
}

fn kek() -> SecretKey {
    SecretKey::from_bytes([0x3c; 32])
}

struct Lab {
    tmp: tempfile::TempDir,
    holder: Arc<LocalSealedKeyHolder>,
}

impl Lab {
    /// A holder with a prepared place.
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let lab = Self {
            holder: Arc::new(
                LocalSealedKeyHolder::open(private_dir(tmp.path(), "holder"), kek()).unwrap(),
            ),
            tmp,
        };
        private_dir(lab.tmp.path(), "place");
        lab.holder
            .prepare_place(&lab.place(), false, &mut SeededRng::new(9))
            .unwrap();
        lab
    }

    fn dir(&self) -> PathBuf {
        self.tmp.path().join("place")
    }

    fn place(&self) -> KeyCopyPlace {
        KeyCopyPlace::new(self.dir())
    }

    fn plan(&self, dataset: DatasetId) -> KeyCopyPlan {
        KeyCopies::plan(&self.holder, dataset, ROOT, Some(&self.dir()), &any()).unwrap()
    }

    fn copies(&self, dataset: DatasetId) -> KeyCopies {
        match self.plan(dataset) {
            KeyCopyPlan::Copies(c) => c,
            other => panic_text(&format!("{other:?}")),
        }
    }

    /// A new dataset with the root domain and `CASE`, whose changes are copied.
    fn dataset(&self, dataset: DatasetId) -> HeldKeyStore {
        let dir = private_dir(self.tmp.path(), &format!("keys-{dataset}"));
        let mut rng = SeededRng::new(u64::from(dataset.to_bytes()[0]));
        let mut store = FlatKeyStore::init(dataset, &*self.holder, dir, &mut rng).unwrap();
        for domain in [ROOT, CASE] {
            store
                .create_domain(domain, &*self.holder, &mut rng)
                .unwrap();
        }
        let copies = self.copies(dataset);
        let mut own = SeededRng::new(77);
        HeldKeyStore::new(store, Arc::clone(&self.holder) as _, Box::new(rng))
            .with_copies(Box::new(move |contents| copies.save(contents, &mut own)))
    }

    fn newest(&self, dataset: DatasetId) -> Result<KeyCopy> {
        self.place().newest(dataset, &kek())
    }
}

#[allow(clippy::panic, reason = "a test says so")]
fn panic_text<T>(text: &str) -> T {
    panic!("{text}")
}

fn private_dir(parent: &Path, name: &str) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn erase(keys: &mut HeldKeyStore, domain: DomainId) {
    keys.delete_domain_keys(&[domain], Lsn::new(5), 5).unwrap();
}

/// Everything that must open with a copy, in a new place with a new holder.
fn opens(copy: &KeyCopy, live: &[DomainId], gone: &[DomainId]) {
    let tmp = tempfile::tempdir().unwrap();
    let dataset = copy.fingerprint().dataset;
    let holder = LocalSealedKeyHolder::open(private_dir(tmp.path(), "h"), kek()).unwrap();
    holder.add_from_copy(copy, &mut SeededRng::new(5)).unwrap();
    let dir = private_dir(tmp.path(), "k");
    copy.write_key_store(&dir).unwrap();
    let store = FlatKeyStore::open(dataset, &dir, &holder).unwrap();
    for d in live {
        store.unwrap_domain_key(*d, &holder).unwrap();
    }
    for d in gone {
        assert!(store.unwrap_domain_key(*d, &holder).is_err());
    }
}

#[test]
fn a_copy_and_the_root_key_open_everything_that_is_not_erased() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    keys.save_copy().unwrap();
    assert!(keys.copy_saved());
    opens(&lab.newest(DS).unwrap(), &[ROOT, CASE], &[]);

    // A new domain has to be in the copy, an erased one must not be.
    keys.create_domain(LATE).unwrap();
    assert!(!keys.copy_saved());
    keys.save_copy().unwrap();
    opens(&lab.newest(DS).unwrap(), &[ROOT, CASE, LATE], &[]);
    erase(&mut keys, CASE);
    assert!(!keys.copy_saved());
    keys.roll().unwrap().answer.unwrap();
    let copy = lab.newest(DS).unwrap();
    opens(&copy, &[ROOT, LATE], &[CASE]);
    assert_eq!(copy.fingerprint().epoch, keys.current_epoch());
    assert_eq!(copy.root_domain(), ROOT);
    assert_eq!(lab.place().files_of(DS).unwrap().len(), 1);
}

/// Another key, another file, a changed byte.
#[test]
fn a_copy_opens_with_its_root_key_only_and_unchanged() {
    let lab = Lab::new();
    lab.dataset(DS).save_copy().unwrap();
    let path = lab.place().files_of(DS).unwrap().remove(0);
    let good = fs::read(&path).unwrap();
    let kind = |bytes: &[u8], key: &SecretKey| KeyCopy::open(bytes, key).unwrap_err().kind();
    assert_eq!(
        kind(&good, &SecretKey::from_bytes([0x3d; 32])),
        ErrorKind::Corrupt
    );
    for at in (0..good.len()).step_by(7) {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert!(KeyCopy::open(&bad, &kek()).is_err(), "byte {at}");
        assert!(KeyCopy::open(&good[..at], &kek()).is_err(), "cut at {at}");
    }
    // Neither can take the place of the other.
    let sealed = lab.holder.dir.join("weks.sealed");
    let weks = fs::read(&sealed).unwrap();
    assert_eq!(kind(&weks, &kek()), ErrorKind::Corrupt);
    let other = tempfile::tempdir().unwrap();
    let dir = private_dir(other.path(), "h");
    fs::copy(&path, dir.join("weks.sealed")).unwrap();
    assert!(LocalSealedKeyHolder::open(dir, kek()).is_err());
    // Under the name of another dataset.
    let name = path.file_name().unwrap().to_str().unwrap();
    let renamed = name.replacen(&DS.to_string(), &OTHER.to_string(), 1);
    fs::copy(&path, lab.dir().join(renamed)).unwrap();
    assert_eq!(lab.newest(OTHER).unwrap_err().kind(), ErrorKind::Corrupt);
}

/// An older copy that opens does not hide that there is a newer one.
#[test]
fn a_newer_copy_that_does_not_open_is_named() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    keys.save_copy().unwrap();
    let older = lab.place().files_of(DS).unwrap().remove(0);
    let good = fs::read(&older).unwrap();
    assert!(lab.newest(DS).unwrap().passed_over().is_empty());
    erase(&mut keys, CASE);
    keys.roll().unwrap().answer.unwrap();
    let newer = lab.place().files_of(DS).unwrap().remove(0);
    assert_ne!(older, newer);
    let put = |path: &Path, bytes: &[u8]| {
        let _ = fs::remove_file(path);
        create_private(path).unwrap().write_all(bytes).unwrap();
    };
    // The older one is damaged: nobody needs it.
    put(&older, &good[..20]);
    assert!(lab.newest(DS).unwrap().passed_over().is_empty());
    // The newer one is.
    let bytes = fs::read(&newer).unwrap();
    put(&older, &good);
    put(&newer, &bytes[..bytes.len() - 1]);
    let copy = lab.newest(DS).unwrap();
    opens(&copy, &[ROOT, CASE], &[]);
    let [passed] = copy.passed_over() else {
        unreachable!("{:?}", copy.passed_over())
    };
    assert_eq!(passed.path, newer);
    assert!(!passed.why.is_empty());
}

#[test]
fn no_key_is_in_the_clear() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    keys.save_copy().unwrap();
    let copy = lab.newest(DS).unwrap();
    let dataset_key = keys.dataset_key().unwrap();
    let domain_key = keys.domain_key(CASE).unwrap();
    let secrets = [
        kek().as_bytes().to_vec(),
        copy.wek.secret().as_bytes().to_vec(),
        dataset_key.secret().as_bytes().to_vec(),
        domain_key.secret().as_bytes().to_vec(),
    ];
    for entry in fs::read_dir(lab.dir()).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        for secret in &secrets {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
    }
}

/// The machine stops at any step: a copy that opens is always there, and the next save ends the work.
#[test]
fn a_replacement_can_stop_anywhere() {
    for step in [Step::Written, Step::Synced, Step::Proven, Step::Removed] {
        let lab = Lab::new();
        let mut keys = lab.dataset(DS);
        keys.save_copy().unwrap();
        let before = keys.current_epoch();
        erase(&mut keys, CASE);
        fault::crash_at(step);
        let roll = keys.roll().unwrap();
        assert_eq!(roll.answer.unwrap_err().message(), "injected crash");
        assert!(!keys.copy_saved(), "{step:?}");
        // The old wrapping key is needed as long as only the old copy is sure.
        assert!(lab.holder.wek_exists(DS, before).unwrap(), "{step:?}");
        let copy = lab.newest(DS).unwrap();
        opens(&copy, &[ROOT], &[]);
        let files = lab.place().files_of(DS).unwrap().len();
        assert_eq!(files, if step == Step::Removed { 1 } else { 2 }, "{step:?}");

        keys.retry_destroy().unwrap();
        assert!(!lab.holder.wek_exists(DS, before).unwrap());
        assert_eq!(lab.place().files_of(DS).unwrap().len(), 1);
        opens(&lab.newest(DS).unwrap(), &[ROOT], &[CASE]);
    }
}

/// An error in any part keeps the old wrapping key, also one while the older copy is removed.
#[test]
fn an_error_while_saving_keeps_the_old_wrapping_key() {
    // The first sync is that of the new copy, the second that after the removal of the older ones.
    for ok in [0, 1] {
        let lab = Lab::new();
        let mut keys = lab.dataset(DS);
        keys.save_copy().unwrap();
        let old = keys.current_epoch();
        fault::crash_at(Step::Written);
        erase(&mut keys, CASE);
        assert!(keys.roll().unwrap().answer.is_err());
        fail_dir_sync_after(ok);
        assert!(keys.retry_destroy().is_err(), "sync {ok}");
        assert!(lab.holder.wek_exists(DS, old).unwrap(), "sync {ok}");
        opens(&lab.newest(DS).unwrap(), &[ROOT], &[]);
        keys.retry_destroy().unwrap();
        assert!(!lab.holder.wek_exists(DS, old).unwrap());
    }
}

/// The disk is not mounted, or it is another one.
#[test]
fn nothing_is_made_where_the_marker_is_missing() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    keys.save_copy().unwrap();
    let old = keys.current_epoch();
    let away = lab.tmp.path().join("away");
    fs::rename(lab.dir(), &away).unwrap();
    erase(&mut keys, CASE);
    let err = keys.roll().unwrap().answer.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unavailable);
    assert!(!lab.dir().exists());

    // An empty mount point, then a disk that was prepared for something else.
    let empty = private_dir(lab.tmp.path(), "place");
    assert!(keys.retry_destroy().is_err());
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
    lab.place().prepare(None, &mut SeededRng::new(1)).unwrap();
    assert!(keys.retry_destroy().is_err());
    assert!(lab.place().files_of(DS).unwrap().is_empty());
    assert!(lab.holder.wek_exists(DS, old).unwrap());

    fs::remove_dir_all(&empty).unwrap();
    fs::rename(&away, lab.dir()).unwrap();
    keys.retry_destroy().unwrap();
    assert!(!lab.holder.wek_exists(DS, old).unwrap());
}

/// Without the line in the configuration, or with a place that is not prepared, the wrapping key stays.
#[test]
fn only_giving_up_ends_the_copies() {
    let lab = Lab::new();
    let mut store = lab.dataset(DS);
    store.save_copy().unwrap();
    let contents = store.store().encode_snapshot().unwrap();
    let save = |plan: KeyCopyPlan| match plan {
        KeyCopyPlan::Copies(c) => c.save(&contents, &mut SeededRng::new(3)),
        other => panic_text(&format!("{other:?}")),
    };
    let without = KeyCopies::plan(&lab.holder, DS, ROOT, None, &any()).unwrap();
    assert!(save(without).unwrap_err().message().contains("copy_dir"));
    let unfit: Fit =
        Arc::new(|_: &Path| Err(Error::new(ErrorKind::InvalidConfig, "on the system disk")));
    let bad = KeyCopies::plan(&lab.holder, DS, ROOT, Some(&lab.dir()), &unfit).unwrap();
    assert_eq!(save(bad).unwrap_err().message(), "on the system disk");

    // A restored one waits for a word, and its keys stay meanwhile.
    lab.holder
        .note_no_key_copies(DS, NoCopies::Restored)
        .unwrap();
    let why = save(lab.plan(DS)).unwrap_err();
    assert!(why.message().contains("--take-over"), "{why}");

    // One dataset without copies changes nothing for the other, nor for the copy that is there.
    lab.holder
        .note_no_key_copies(DS, NoCopies::GivenUp)
        .unwrap();
    assert!(matches!(lab.plan(DS), KeyCopyPlan::GivenUp));
    assert!(matches!(lab.plan(OTHER), KeyCopyPlan::Copies(_)));
    lab.newest(DS).unwrap();

    // A new place is for all again. The one in use is not taken by accident.
    let place = lab.place();
    let rng = &mut SeededRng::new(4);
    assert_eq!(
        place.prepare(None, rng).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    let wrong = SecretKey::from_bytes([1; 32]);
    assert!(place.prepare(Some(&wrong), rng).is_err());
    let before = lab.plan(OTHER);
    lab.holder.prepare_place(&place, true, rng).unwrap();
    assert!(save(before).is_err(), "the marker is a new one");
    save(lab.plan(DS)).unwrap();

    // A holder without a place has no copies, and one with a place in the configuration alone fails.
    let fresh = private_dir(lab.tmp.path(), "fresh");
    let fresh = Arc::new(LocalSealedKeyHolder::open(fresh, kek()).unwrap());
    let plan = |dir| KeyCopies::plan(&fresh, DS, ROOT, dir, &any()).unwrap();
    assert!(matches!(plan(None), KeyCopyPlan::NoPlace));
    let why = save(plan(Some(&lab.dir()))).unwrap_err();
    assert!(why.message().contains("prepare"), "{why}");
}

/// The copy is looked at each time, never remembered.
#[test]
fn a_copy_that_went_missing_or_bad_is_made_again() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    keys.save_copy().unwrap();
    let file = || lab.place().files_of(DS).unwrap().remove(0);
    let first = file();
    keys.renew_copy().unwrap();
    assert_eq!(file(), first, "a good one stays as it is");
    fs::remove_file(&first).unwrap();
    keys.renew_copy().unwrap();
    let mut bytes = fs::read(file()).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(file(), bytes).unwrap();
    assert!(lab.newest(DS).is_err());
    keys.renew_copy().unwrap();
    opens(&lab.newest(DS).unwrap(), &[ROOT, CASE], &[]);
    assert_eq!(lab.place().files_of(DS).unwrap().len(), 1);
}

/// An old key store must not put its copy over that of the one that went on.
#[test]
fn an_older_key_store_does_not_replace_the_copy_of_a_newer_one() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    let old = keys.store().encode_snapshot().unwrap();
    erase(&mut keys, CASE);
    keys.save_copy().unwrap();
    let err = lab
        .copies(DS)
        .save(&old, &mut SeededRng::new(3))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    opens(&lab.newest(DS).unwrap(), &[ROOT], &[CASE]);
}

/// The epoch alone does not say which of two stores is the later one.
#[test]
fn a_fingerprint_covers_what_is_older_only() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    let print =
        |k: &HeldKeyStore| KeyStoreFingerprint::of(&k.store().encode_snapshot().unwrap()).unwrap();
    let first = print(&keys);
    keys.create_domain(LATE).unwrap();
    let second = print(&keys);
    erase(&mut keys, CASE);
    let third = print(&keys);
    assert_eq!(first.epoch, third.epoch);
    keys.roll().unwrap();
    let fourth = print(&keys);
    let all = [first, second, third, fourth];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            assert_eq!(a.covers(b).is_ok(), i >= j, "{i} covers {j}");
        }
    }
    let mut foreign = all[0].clone();
    foreign.dataset = OTHER;
    assert!(all[3].covers(&foreign).is_err());
}

/// Restoring one dataset adds one key, and never another one in its place.
#[test]
fn a_restore_adds_one_key_and_leaves_the_others() {
    let lab = Lab::new();
    let (mut a, mut b) = (lab.dataset(DS), lab.dataset(OTHER));
    a.save_copy().unwrap();
    b.save_copy().unwrap();
    let copy = lab.newest(DS).unwrap();
    let rng = &mut SeededRng::new(6);
    lab.holder.add_from_copy(&copy, rng).unwrap();
    lab.holder
        .destroy_wek(DS, copy.fingerprint().epoch)
        .unwrap();
    lab.holder.add_from_copy(&copy, rng).unwrap();
    a.dataset_key().unwrap();
    b.dataset_key().unwrap();

    lab.holder
        .destroy_wek(DS, copy.fingerprint().epoch)
        .unwrap();
    lab.holder
        .create_wek(DS, copy.fingerprint().epoch, rng)
        .unwrap();
    let err = lab.holder.add_from_copy(&copy, rng).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    b.dataset_key().unwrap();
}

/// What the design says about the limits of a local key holder: a copy that somebody kept opens what was
/// erased since.
#[test]
fn a_kept_old_copy_still_opens_what_was_erased() {
    let lab = Lab::new();
    let mut keys = lab.dataset(DS);
    keys.save_copy().unwrap();
    let kept = lab.newest(DS).unwrap();
    erase(&mut keys, CASE);
    keys.roll().unwrap().answer.unwrap();
    opens(&kept, &[ROOT, CASE], &[]);
    opens(&lab.newest(DS).unwrap(), &[ROOT], &[CASE]);
}

#[test]
fn the_note_of_the_holder_is_read_back() {
    let mut note = KeyCopyNote {
        place: Some("0123456789abcdef0123456789abcdef".to_owned()),
        ..KeyCopyNote::default()
    };
    note.without.insert(DS, NoCopies::GivenUp);
    note.without.insert(OTHER, NoCopies::Restored);
    assert_eq!(KeyCopyNote::parse(&note.encode()), Some(note));
    for bad in ["place x\n", "without y given-up\n", "else\n"] {
        assert_eq!(KeyCopyNote::parse(bad), None, "{bad}");
    }
    let lab = Lab::new();
    let place = lab.place();
    assert_eq!(place.root_key_checked(&kek()), None);
    let at = 1_700_000_000;
    place
        .note_root_key_checked(at, &kek(), &mut SeededRng::new(4))
        .unwrap();
    assert_eq!(place.root_key_checked(&kek()), Some(at));
    // It says nothing about another root key.
    let other = SecretKey::from_bytes([0x5a; 32]);
    assert_eq!(place.root_key_checked(&other), None);
}
