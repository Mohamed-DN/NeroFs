// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.5d tests: directories with an erase domain of their own (brief §5.1) and the journal
//! records of an erase (§4).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nerofs_core::crypto::DomainKeyStore;
use nerofs_core::durability::Durability;
use nerofs_core::format::FormatSupport;
use nerofs_core::id::{DomainId, InodeId, KeyEpoch, Lsn};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::Clock;
use nerofs_core::{ErrorKind, Result};
use nerofs_metadata::cow::{CowTxn, SnapshotSet};
use nerofs_metadata::engine::{Commit, MetadataEngine, ReadTxn, WriteTxn};
use nerofs_metadata::erase::{EraseJob, MAX_ERASE_DOMAINS};
use nerofs_metadata::schema::{
    DomainKind, DomainRecord, DomainState, FileType, FormatRecord, INCOMPAT_ERASE_DOMAINS,
    SCHEMA_FORMAT, SemanticProfile, XattrNamespace, format_key,
};
use nerofs_storage::object::cdc::ChunkPolicy;

use super::manual_options;
use super::object::{ObjStack, ObjVfs};
use super::sim_keys::{DEFAULT, SimKeys};
use super::wp25d::{journal_keys, pack_keys};
use crate::crypto::DatasetCrypto;
use crate::data::DataStore;
use crate::record::{
    EngineEffect, EraseSeal, EraseStep, Record, Removal, Rename, Replaced, SetDomain,
};
use crate::state::{LockOwner, ProtocolKind, ShareAccess, ShareMode};
use crate::vfs::apply::{apply_engine, apply_kvs, check_preconditions};
use crate::vfs::ops::touch_dir;
use crate::vfs::overlay::{effect_kvs, find_entry_of, get_dirent, get_domain, get_inode};
use crate::vfs::{DomainInfo, EraseCapability, SetXattrFlags, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;

pub(super) fn root() -> Principal {
    Principal::root()
}

pub(super) fn admin() -> EraseCapability {
    EraseCapability::for_administrator(&root()).unwrap()
}

pub(super) fn kind<T: std::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.unwrap_err().kind()
}

/// A dataset with a key store, as an administrator would open it.
pub(super) struct Setup {
    pub(super) s: ObjStack,
    pub(super) keys: SimKeys,
    pub(super) profile: SemanticProfile,
    /// Opens with `accept_restored_backup`.
    pub(super) restored: bool,
    /// How long a roll of the wrapping key may wait.
    pub(super) window: Duration,
}

impl Setup {
    pub(super) fn new(seed: u64) -> Self {
        Self {
            s: ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc),
            keys: SimKeys::new(seed),
            profile: SemanticProfile::Posix,
            restored: false,
            window: Duration::from_secs(24 * 3600),
        }
    }

    pub(super) fn open(&self) -> ObjVfs {
        self.try_open().unwrap()
    }

    pub(super) fn try_open(&self) -> Result<ObjVfs> {
        let options = VfsOptions {
            crypto: Some(self.keys.crypto()),
            key_store: Some(self.keys.handle()),
            checkpoint_bytes: u64::MAX,
            profile: self.profile,
            accept_restored_backup: self.restored,
            key_roll_window: self.window,
            ..manual_options()
        };
        self.s.open_with(options).map(|(v, _)| v)
    }

    pub(super) fn now_ns(&self) -> u64 {
        u64::try_from(self.s.clock.now().as_unix_nanos()).unwrap()
    }

    pub(super) fn format(&self) -> FormatRecord {
        let raw = self.s.engine.read().unwrap().get(&format_key()).unwrap();
        FormatRecord::decode(&raw.unwrap()).unwrap()
    }
}

pub(super) fn mkdir(v: &ObjVfs, parent: InodeId, name: &[u8]) -> InodeId {
    v.mkdir(&root(), parent, name, 0o700).unwrap().ino
}

pub(super) fn put_file(v: &ObjVfs, dir: InodeId, name: &[u8], body: &[u8]) -> InodeId {
    let f = v.create(&root(), dir, name, 0o600).unwrap().ino;
    v.write(&root(), f, 0, body, Durability::LocalDurable)
        .unwrap();
    f
}

#[test]
fn only_the_administrator_gets_the_capability() {
    let user = Principal::new(1000, 1000, &[0]).unwrap();
    assert_eq!(
        kind(EraseCapability::for_administrator(&user)),
        ErrorKind::NotPermitted
    );
}

/// The domain takes effect at once and survives a restart, a kill and a power loss, whether its
/// record was applied or not.
#[test]
fn a_directory_gets_its_own_domain() {
    for crash in [None, Some(false), Some(true)] {
        for applied in [false, true] {
            let mut t = Setup::new(0x25D_0101);
            let mut rng = SeededRng::new(0x25D_0102);
            let mut v = t.open();
            let dir = mkdir(&v, ROOT, b"secret");
            let before = v.getattr(dir).unwrap();
            let domain = v.set_directory_domain(&admin(), dir).unwrap();
            let after = v.getattr(dir).unwrap();
            assert_eq!(after.change, before.change + 1);
            assert_eq!(
                (after.mode, after.nlink, after.parent),
                (before.mode, before.nlink, before.parent)
            );
            let sub = mkdir(&v, dir, b"sub");
            let f = put_file(&v, sub, b"f", b"the secret");
            let g = put_file(&v, ROOT, b"g", b"public");
            if applied {
                v.checkpoint().unwrap();
            }
            match crash {
                None => v.close().unwrap(),
                Some(power) => {
                    drop(v);
                    t.s.crash(power, &mut rng);
                }
            }

            v = t.open();
            let expected = |id, kind, parent, root| DomainInfo {
                id,
                kind,
                state: DomainState::Active,
                parent,
                root,
            };
            let mut all = vec![
                expected(DEFAULT, DomainKind::Dataset, None, None),
                expected(domain, DomainKind::Directory, Some(DEFAULT), Some(dir)),
            ];
            all.sort_by_key(|d| d.id);
            assert_eq!(v.list_domains().unwrap(), all, "{crash:?} {applied}");
            assert_eq!(v.lookup(&root(), sub, b"f").unwrap().ino, f);
            assert_eq!(v.read(&root(), f, 0, 100).unwrap(), b"the secret");
            assert_eq!(v.read(&root(), g, 0, 100).unwrap(), b"public");
            v.checkpoint().unwrap();
            let epoch = KeyEpoch::INITIAL;
            let used = BTreeSet::from([(domain, epoch), (DEFAULT, epoch)]);
            assert_eq!(pack_keys(&t.s), used, "{crash:?} {applied}");

            // Without its key the tree below is gone, and only that.
            let crypto = v.inner.crypto.clone().unwrap();
            crypto.erase_domain_keys(&[domain]).unwrap();
            for gone in [
                v.lookup(&root(), dir, b"sub").map(drop),
                v.lookup(&root(), sub, b"f").map(drop),
                v.read(&root(), f, 0, 1).map(drop),
            ] {
                assert_eq!(kind(gone), ErrorKind::Stale);
            }
            // An erase removes this entry before the key goes: one that still names it is damage.
            let named = v.lookup(&root(), ROOT, b"secret");
            assert_eq!(kind(named), ErrorKind::Corrupt);
            assert_eq!(v.read(&root(), g, 0, 100).unwrap(), b"public");
        }
    }
}

/// A binary that does not know erase domains must refuse the dataset from the first one on.
#[test]
fn the_first_domain_marks_the_format() {
    let t = Setup::new(0x25D_0110);
    let old = FormatSupport {
        known_incompat: SCHEMA_FORMAT.known_incompat & !INCOMPAT_ERASE_DOMAINS,
        ..SCHEMA_FORMAT
    };
    let old_binary = || t.format().stamp.check(old).map(drop);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"d");
    v.checkpoint().unwrap();
    old_binary().unwrap();
    v.set_directory_domain(&admin(), dir).unwrap();
    v.checkpoint().unwrap();
    assert_eq!(kind(old_binary()), ErrorKind::UnsupportedFormat);
    v.switch_profile(SemanticProfile::Mixed).unwrap();
    assert_eq!(kind(old_binary()), ErrorKind::UnsupportedFormat);

    // The same when the record reaches the engine by replay.
    let t = Setup::new(0x25D_0111);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"d");
    v.set_directory_domain(&admin(), dir).unwrap();
    let marked = || t.format().stamp.incompat & INCOMPAT_ERASE_DOMAINS != 0;
    assert!(!marked());
    drop(v);
    t.open().close().unwrap();
    assert!(marked());
}

#[test]
fn a_domain_needs_an_empty_directory() {
    let t = Setup::new(0x25D_0120);
    let v = t.open();
    let set = |ino| v.set_directory_domain(&admin(), ino);
    let full = mkdir(&v, ROOT, b"full");
    let f = put_file(&v, full, b"f", b"x");
    let tagged = mkdir(&v, ROOT, b"tagged");
    let (ns, flags) = (XattrNamespace::User, SetXattrFlags::default());
    v.setxattr(&root(), tagged, ns, b"a", b"b", flags).unwrap();
    let missing = InodeId::new(999_999).unwrap();
    let keys = || t.keys.live_domains().len();
    let before = (v.last_lsn(), keys());
    assert_eq!(kind(set(ROOT)), ErrorKind::NotPermitted);
    assert_eq!(kind(set(missing)), ErrorKind::Stale);
    assert_eq!(kind(set(f)), ErrorKind::NotADirectory);
    assert_eq!(kind(set(full)), ErrorKind::DirectoryNotEmpty);
    assert_eq!(kind(set(tagged)), ErrorKind::NotPermitted);
    assert_eq!((v.last_lsn(), keys()), before, "nothing may change");

    // Clients cannot open a directory yet. When a protocol can, its handle counts.
    let dir = mkdir(&v, ROOT, b"d");
    let owner = LockOwner::new(ProtocolKind::Smb, b"h".to_vec());
    let state = v.state();
    let open = state.open_file(dir, owner, ShareAccess::READ, ShareMode::ALL);
    assert_eq!(kind(set(dir)), ErrorKind::NotPermitted);
    state.close_open(open.unwrap()).unwrap();
    let outer = set(dir).unwrap();
    assert_eq!(kind(set(dir)), ErrorKind::AlreadyExists);
    // Domains nest.
    let sub = mkdir(&v, dir, b"sub");
    let inner = set(sub).unwrap();
    let info = v.list_domains().unwrap();
    let info = info.iter().find(|d| d.id == inner).unwrap();
    assert_eq!((info.parent, info.root), (Some(outer), Some(sub)));
    // A former file or subdirectory does not matter.
    v.unlink(&root(), full, b"f").unwrap();
    set(full).unwrap();
    v.close().unwrap();
}

/// The key store may take its time, so the directory is checked once more before the record is logged.
#[test]
fn a_directory_that_fills_meanwhile_gets_no_domain() {
    let t = Setup::new(0x25D_0121);
    let v = Arc::new(t.open());
    let dir = mkdir(&v, ROOT, b"d");
    let other = Arc::clone(&v);
    t.keys.on_create(move || {
        mkdir(&other, dir, b"sub");
    });
    let refused = v.set_directory_domain(&admin(), dir);
    assert_eq!(kind(refused), ErrorKind::DirectoryNotEmpty);
    assert_eq!(v.list_domains().unwrap().len(), 1);

    // Its key is one of those that nothing uses.
    let unused = v.unused_keys().unwrap();
    assert_eq!(unused.len(), 1);
    v.delete_unused_key(&admin(), unused[0]).unwrap();
    assert_eq!(v.unused_keys().unwrap(), []);
    assert_eq!(t.keys.live_domains().len(), 1);
    // Neither one that was never there nor one in use.
    let used = mkdir(&v, ROOT, b"used");
    let used = v.set_directory_domain(&admin(), used).unwrap();
    for domain in [unused[0], used, DEFAULT] {
        let refused = v.delete_unused_key(&admin(), domain);
        assert_eq!(kind(refused), ErrorKind::NotPermitted);
    }
    assert_eq!(t.keys.live_domains().len(), 2);
    Arc::into_inner(v).unwrap().close().unwrap();
    t.open().close().unwrap();
}

#[test]
fn the_number_of_live_domains_is_limited() {
    let t = Setup::new(0x25D_0122);
    t.open().close().unwrap();
    let crypto = t.keys.crypto();
    let row = |n: usize, state| {
        let mut id = [0x55; 16];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let row = DomainRecord {
            kind: DomainKind::Directory,
            state,
            key_epoch: KeyEpoch::INITIAL,
            parent_domain: Some(DEFAULT),
            create_lsn: Lsn::new(1),
            erase_lsn: Lsn::ZERO,
        };
        let domain = DomainId::from_bytes(id);
        t.keys.clone().create_domain(domain).unwrap();
        EngineEffect::PutDomain(domain, row.encode().to_vec())
    };
    let mut w = CowTxn::new(t.s.engine.write().unwrap(), SnapshotSet::default());
    // One is left. A sealed domain does not count.
    for n in 0..MAX_ERASE_DOMAINS - 2 {
        let kvs = effect_kvs(&row(n, DomainState::Active), Some(&crypto), false).unwrap();
        apply_kvs(&mut w, &kvs).unwrap();
    }
    let sealed = row(MAX_ERASE_DOMAINS, DomainState::Sealed);
    apply_kvs(&mut w, &effect_kvs(&sealed, Some(&crypto), false).unwrap()).unwrap();
    w.commit(Commit::Checkpoint).unwrap();
    let v = t.open();
    let [last, more] = [&b"last"[..], b"more"].map(|name| mkdir(&v, ROOT, name));
    v.set_directory_domain(&admin(), last).unwrap();
    let refused = v.set_directory_domain(&admin(), more);
    assert_eq!(kind(refused), ErrorKind::NoSpace);
    v.close().unwrap();
}

/// Two copies of the keys, or one from before the last change, would leave a sealed domain open in
/// one place, or a live one closed.
#[test]
fn everything_shares_one_current_key_context() {
    let t = Setup::new(0x25D_0131);
    let old = t.keys.crypto();
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"d");
    v.set_directory_domain(&admin(), dir).unwrap();
    v.checkpoint().unwrap();
    v.close().unwrap();
    let open = |vfs, data| {
        let data = Arc::new(t.s.data(data)?);
        let options = VfsOptions {
            crypto: vfs,
            key_store: Some(t.keys.handle()),
            ..manual_options()
        };
        t.s.open_on(data, options)
    };
    let new = t.keys.crypto();
    for (vfs, data) in [
        (Some(Arc::clone(&new)), Some(t.keys.crypto())),
        (Some(Arc::clone(&new)), None),
        (Some(Arc::clone(&old)), Some(old)),
    ] {
        let refused = open(vfs, data).map(drop);
        assert_eq!(kind(refused), ErrorKind::InvalidConfig);
    }
    let v = open(Some(Arc::clone(&new)), Some(new)).unwrap();
    v.close().unwrap();
}

#[test]
fn a_domain_needs_encryption_object_mode_and_a_key_store() {
    let t = Setup::new(0x25D_0130);
    let open = |s: &ObjStack, crypto, store| s.open_with_keys(crypto, store, u64::MAX);
    let (v, _) = open(&t.s, Some(t.keys.crypto()), None).unwrap();
    let dir = mkdir(&v, ROOT, b"d");
    let refused = v.set_directory_domain(&admin(), dir);
    assert_eq!(kind(refused), ErrorKind::Unsupported);
    v.close().unwrap();

    let plain = ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc);
    let mixed = open(&plain, None, Some(t.keys.handle()));
    assert_eq!(kind(mixed.map(drop)), ErrorKind::InvalidConfig);
}

/// A crash after the key was created and before the record is durable leaves an unused key and an
/// ordinary directory that can still get a domain.
#[test]
fn a_key_without_its_record_is_harmless() {
    let mut t = Setup::new(0x25D_0140);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"d");
    v.checkpoint().unwrap();
    drop(v);
    let unused = DomainId::from_bytes([0x99; 16]);
    t.keys.create_domain(unused).unwrap();
    t.s.crash(true, &mut SeededRng::new(3));
    let v = t.open();
    assert_eq!(v.list_domains().unwrap().len(), 1);
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    assert_ne!(domain, unused);
    v.close().unwrap();
}

/// Brief F8: a domain root moves like any directory inside the domain that holds its entry, with
/// its content, and nothing else crosses a domain border.
#[test]
fn a_domain_root_moves_only_within_the_domain_around_it() {
    let t = Setup::new(0x25D_0150);
    let v = t.open();
    let r = root();
    let secret = mkdir(&v, ROOT, b"secret");
    let domain = v.set_directory_domain(&admin(), secret).unwrap();
    let f = put_file(&v, secret, b"f", b"in secret");
    let other = mkdir(&v, ROOT, b"other");
    v.set_directory_domain(&admin(), other).unwrap();
    let plain = mkdir(&v, ROOT, b"plain");
    let g = put_file(&v, plain, b"g", b"in the open");

    v.rename(&r, ROOT, b"secret", ROOT, b"renamed").unwrap();
    v.rename(&r, ROOT, b"renamed", plain, b"moved").unwrap();
    assert_eq!(v.getattr(secret).unwrap().parent, Some(plain));
    // A plain directory takes the domain roots below it along.
    v.rename(&r, ROOT, b"plain", ROOT, b"plain2").unwrap();
    let crossings: [(InodeId, &[u8], InodeId, &[u8]); 5] = [
        (plain, b"moved", other, b"x"),
        (secret, b"f", ROOT, b"f"),
        (secret, b"f", other, b"f"),
        (plain, b"g", secret, b"g"),
        (ROOT, b"other", secret, b"o"),
    ];
    for (from, name, to, new) in crossings {
        let crossed = v.rename(&r, from, name, to, new);
        assert_eq!(kind(crossed), ErrorKind::CrossDevice, "{name:?}");
    }
    let linked = v.link(&r, f, ROOT, b"hard").map(drop);
    assert_eq!(kind(linked), ErrorKind::CrossDevice);
    let inside = v.rename(&r, plain, b"moved", secret, b"self");
    assert!(inside.is_err(), "into itself");

    v.checkpoint().unwrap();
    v.close().unwrap();
    let v = t.open();
    assert_eq!(v.lookup(&r, plain, b"moved").unwrap().ino, secret);
    assert_eq!(v.read(&r, f, 0, 100).unwrap(), b"in secret");
    assert_eq!(v.read(&r, g, 0, 100).unwrap(), b"in the open");
    let info = v.list_domains().unwrap();
    let info = info.iter().find(|d| d.id == domain).unwrap();
    assert_eq!(info.root, Some(secret));
    v.close().unwrap();
}

/// Removing a directory never ends its domain, by `rmdir` or by a rename over it.
#[test]
fn a_domain_root_is_not_removed_or_replaced() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Mixed] {
        let t = Setup::new(0x25D_0160);
        let v = t.open();
        let r = root();
        v.switch_profile(profile).unwrap();
        let secret = mkdir(&v, ROOT, b"secret");
        v.set_directory_domain(&admin(), secret).unwrap();
        put_file(&v, secret, b"f", b"x");
        let plain = mkdir(&v, ROOT, b"plain");
        assert_eq!(
            kind(v.rmdir(&r, ROOT, b"secret")),
            ErrorKind::DirectoryNotEmpty
        );
        v.unlink(&r, secret, b"f").unwrap();
        assert_eq!(kind(v.rmdir(&r, ROOT, b"secret")), ErrorKind::NotPermitted);
        let mut names = vec![b"secret".to_vec()];
        if profile.uses_casefold() {
            names.push(b"SECRET".to_vec());
        }
        for name in names {
            let replaced = v.rename(&r, ROOT, b"plain", ROOT, &name);
            assert_eq!(kind(replaced), ErrorKind::NotPermitted);
        }
        // The domain root itself may replace an ordinary empty directory.
        v.rename(&r, ROOT, b"secret", ROOT, b"plain").unwrap();
        assert_eq!(kind(v.getattr(plain)), ErrorKind::Stale);
        assert_eq!(v.lookup(&r, ROOT, b"plain").unwrap().ino, secret);
        // Subdirectories inside come and go as usual.
        mkdir(&v, secret, b"sub");
        v.rmdir(&r, secret, b"sub").unwrap();
        v.checkpoint().unwrap();
    }
}

/// The preconditions of `rec` against the engine, then its effects if they hold.
struct Bench {
    t: Setup,
    crypto: Arc<DatasetCrypto>,
}

impl Bench {
    /// `secret` holds the domain root `inner`; `other` is a third domain. All in the engine.
    fn new() -> (Self, [(InodeId, DomainId); 3], InodeId) {
        Self::with_profile(SemanticProfile::Posix)
    }

    fn with_profile(profile: SemanticProfile) -> (Self, [(InodeId, DomainId); 3], InodeId) {
        let mut t = Setup::new(0x25D_0170);
        t.profile = profile;
        let v = t.open();
        let secret = mkdir(&v, ROOT, b"secret");
        let d1 = v.set_directory_domain(&admin(), secret).unwrap();
        let inner = mkdir(&v, secret, b"inner");
        let d2 = v.set_directory_domain(&admin(), inner).unwrap();
        let other = mkdir(&v, ROOT, b"other");
        let d3 = v.set_directory_domain(&admin(), other).unwrap();
        let plain = mkdir(&v, ROOT, b"plain");
        v.close().unwrap();
        let crypto = t.keys.crypto();
        let domains = [(secret, d1), (inner, d2), (other, d3)];
        (Self { t, crypto }, domains, plain)
    }

    fn check(&self, rec: &Record, lsn: Lsn) -> Result<()> {
        let snap = self.t.s.engine.read().unwrap();
        check_preconditions(&snap, rec, lsn, Some(&self.crypto))
    }

    fn refuse(&self, rec: &Record, lsn: Lsn, what: &str) {
        assert_eq!(kind(self.check(rec, lsn)), ErrorKind::Corrupt, "{what}");
    }

    fn apply(&self, rec: &Record, lsn: Lsn) {
        self.check(rec, lsn).unwrap();
        let mut w = CowTxn::new(self.t.s.engine.write().unwrap(), SnapshotSet::default());
        apply_engine(&mut w, rec, Some(&self.crypto)).unwrap();
        w.commit(Commit::Checkpoint).unwrap();
    }

    fn row(&self, domain: DomainId) -> DomainRecord {
        let snap = self.t.s.engine.read().unwrap();
        get_domain(&snap, domain, Some(&self.crypto))
            .unwrap()
            .unwrap()
    }

    fn step(&self, job: &EraseJob) -> EraseStep {
        let rows = job.covered_domains().iter().map(|d| DomainRecord {
            state: job.domain_state(),
            erase_lsn: job.seal_lsn,
            ..self.row(*d)
        });
        EraseStep {
            rows: rows.collect(),
            job: job.clone(),
        }
    }

    /// The removal of the entry `name` of `parent`.
    fn entry(&self, parent: InodeId, name: &[u8]) -> Removal {
        let snap = self.t.s.engine.read().unwrap();
        let crypto = Some(&*self.crypto);
        let mut parent_inode = get_inode(&snap, parent, crypto).unwrap().unwrap();
        let (domain, epoch) = (parent_inode.domain_id, parent_inode.key_epoch);
        let e = get_dirent(&snap, parent, domain, epoch, name, crypto)
            .unwrap()
            .unwrap();
        let now = parent_inode.mtime;
        touch_dir(&mut parent_inode, now, -1, -1).unwrap();
        Removal {
            parent,
            name: name.to_vec(),
            victim: e.child,
            cookie: e.cookie,
            parent_inode,
        }
    }
}

#[test]
fn set_domain_preconditions() {
    let (b, [(secret, d1), ..], plain) = Bench::new();
    let lsn = Lsn::new(1_000);
    let new = DomainId::from_bytes([0x42; 16]);
    let record = |dir, domain: DomainId| {
        let snap = b.t.s.engine.read().unwrap();
        let mut inode = get_inode(&snap, dir, Some(&b.crypto)).unwrap().unwrap();
        let row = DomainRecord {
            kind: DomainKind::Directory,
            state: DomainState::Active,
            key_epoch: KeyEpoch::INITIAL,
            parent_domain: Some(inode.domain_id),
            create_lsn: lsn,
            erase_lsn: Lsn::ZERO,
        };
        inode.domain_id = domain;
        SetDomain { dir, inode, row }
    };
    let good = record(plain, new);
    b.check(&Record::SetDomain(good.clone()), lsn).unwrap();
    b.refuse(&Record::SetDomain(good.clone()), Lsn::new(1_001), "LSN");
    b.refuse(&Record::SetDomain(record(plain, d1)), lsn, "a used id");
    b.refuse(&Record::SetDomain(record(secret, new)), lsn, "a root");
    b.refuse(&Record::SetDomain(record(ROOT, new)), lsn, "a full dir");
    let mut wrong = good.clone();
    wrong.row.parent_domain = Some(d1);
    b.refuse(&Record::SetDomain(wrong), lsn, "another parent domain");
    let mut wrong = good.clone();
    wrong.inode.parent = Some(secret);
    b.refuse(&Record::SetDomain(wrong), lsn, "another parent");
    let mut wrong = good.clone();
    wrong.dir = InodeId::new(999_999).unwrap();
    b.refuse(&Record::SetDomain(wrong), lsn, "a missing directory");

    // RMDIR takes an ordinary directory, never a domain root.
    let rmdir = |name| Record::Rmdir(b.entry(ROOT, name));
    b.check(&rmdir(b"plain"), lsn).unwrap();
    b.refuse(&rmdir(b"other"), lsn, "RMDIR of a domain root");

    // Not inside a domain whose erase was requested.
    let job = EraseJob::request(Lsn::new(900), DEFAULT, 1, 0).unwrap();
    b.apply(&Record::EraseRequest(b.step(&job)), Lsn::new(900));
    b.refuse(&Record::SetDomain(good), lsn, "a domain being erased");
}

/// A rename that a damaged or forged journal aims at a domain root.
#[test]
fn a_replayed_rename_never_replaces_a_domain_root() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Mixed] {
        let (b, [_, _, (other, _)], plain) = Bench::with_profile(profile);
        let target = replacement(&b, plain, other);
        let to = Lsn::new(1_000);
        b.refuse(&Record::Rename(target.clone()), to, "a domain root");
        if profile.uses_casefold() {
            let record = Record::CasefoldRename {
                rename: Rename {
                    dst_name: b"OTHER".to_vec(),
                    ..target
                },
                replaced_name: b"other".to_vec(),
            };
            b.refuse(&record, to, "a domain root of another spelling");
        }
        // Everything else about these records is right.
        let snap = b.t.s.engine.read().unwrap();
        let rename = replacement(&b, other, plain);
        check_preconditions(&snap, &Record::Rename(rename), to, Some(&b.crypto)).unwrap();
    }
}

/// `moved` takes the place of `replaced`, both directories in the root directory.
fn replacement(b: &Bench, moved: InodeId, replaced: InodeId) -> Rename {
    let snap = b.t.s.engine.read().unwrap();
    let crypto = Some(&*b.crypto);
    let entry = |id| {
        find_entry_of(&snap, ROOT, DEFAULT, id, crypto)
            .unwrap()
            .unwrap()
    };
    let inode = |id| get_inode(&snap, id, crypto).unwrap().unwrap();
    let ((src_name, src_cookie), (dst_name, cookie)) = (entry(moved), entry(replaced));
    let mut dir = inode(ROOT);
    let dst_cookie = dir.change + 2;
    let now = dir.mtime;
    touch_dir(&mut dir, now, -1, -1).unwrap();
    Rename {
        src_dir: ROOT,
        src_name,
        src_cookie,
        dst_dir: ROOT,
        dst_name,
        dst_cookie,
        moved,
        moved_inode: inode(moved),
        src_dir_inode: dir,
        dst_dir_inode: None,
        replaced: Some(Replaced {
            id: replaced,
            cookie,
            file_type: FileType::Directory,
            survivor: None,
        }),
        entry_type: FileType::Directory,
    }
}

/// Every record of an erase fits only where the state machine is, and the seal takes the whole
/// tree of domains.
#[test]
fn erase_record_preconditions() {
    let (b, [(secret, d1), (inner, d2), (_, d3)], _) = Bench::new();
    let at = Lsn::new;
    let request = EraseJob::request(at(100), d1, 1_000, 0).unwrap();
    let sealed = request.seal(at(110), 1_000, vec![d1, d2]).unwrap();
    let seal = |job: &EraseJob, entry| {
        let step = b.step(job);
        Record::Erase(EraseSeal { step, entry })
    };
    let entry = || Some(b.entry(ROOT, b"secret"));

    // The request.
    let good = Record::EraseRequest(b.step(&request));
    b.refuse(&good, at(101), "an id that is not its LSN");
    b.refuse(&seal(&sealed, entry()), at(110), "a seal without request");
    let mut wrong = b.step(&request);
    wrong.rows[0].create_lsn = at(1);
    b.refuse(&Record::EraseRequest(wrong), at(100), "an edited domain");
    b.apply(&good, at(100));
    b.refuse(&good, at(100), "the same request again");
    let twice = EraseJob::request(at(101), d1, 1_000, 0).unwrap();
    let twice = Record::EraseRequest(b.step(&twice));
    b.refuse(&twice, at(101), "a second request for the domain");

    // Cancel, and request once more.
    let cancelled = request.cancel(1_001).unwrap();
    b.apply(&Record::EraseCancel(b.step(&cancelled)), at(102));
    assert_eq!(b.row(d1).state, DomainState::Active);
    b.refuse(&seal(&sealed, entry()), at(110), "a cancelled request");
    let request = EraseJob::request(at(105), d1, 1_000, 0).unwrap();
    b.apply(&Record::EraseRequest(b.step(&request)), at(105));

    // The seal.
    let with = |domains| request.seal(at(110), 1_000, domains).unwrap();
    let sealed = with(vec![d1, d2]);
    b.refuse(&seal(&sealed, entry()), at(111), "another seal LSN");
    b.refuse(&seal(&with(vec![d1]), entry()), at(110), "a nested domain");
    let more = with(vec![d1, d2, d3]);
    b.refuse(&seal(&more, entry()), at(110), "a foreign domain");
    b.refuse(&seal(&sealed, None), at(110), "the entry left behind");
    let foreign = Some(b.entry(ROOT, b"other"));
    b.refuse(&seal(&sealed, foreign), at(110), "a foreign entry");
    let mut wrong = b.entry(ROOT, b"secret");
    wrong.cookie += 1;
    b.refuse(&seal(&sealed, Some(wrong)), at(110), "another cookie");
    b.apply(&seal(&sealed, entry()), at(110));
    {
        let snap = b.t.s.engine.read().unwrap();
        let crypto = Some(&*b.crypto);
        let top = get_inode(&snap, ROOT, crypto).unwrap().unwrap();
        let e = get_dirent(&snap, ROOT, DEFAULT, top.key_epoch, b"secret", crypto);
        assert!(e.unwrap().is_none(), "the entry is gone");
        for dir in [secret, inner] {
            let row = get_inode(&snap, dir, crypto).unwrap().unwrap();
            assert_eq!(
                row.file_type,
                FileType::Directory,
                "rows wait for the purge"
            );
        }
    }
    let rows = |state| {
        for d in [d1, d2] {
            assert_eq!((b.row(d).state, b.row(d).erase_lsn), (state, at(110)));
        }
        for d in [d3, DEFAULT] {
            assert_eq!(b.row(d).state, DomainState::Active);
        }
    };
    rows(DomainState::Sealed);

    // Progress, one step at a time.
    let (w1, w2) = (
        nerofs_core::id::WekEpoch::new(1),
        nerofs_core::id::WekEpoch::new(2),
    );
    let deleted = sealed.keys_deleted(2_000).unwrap();
    let rolled = deleted
        .rolled(3_000, w1, w2, true, "sim", "destroyed")
        .unwrap();
    let purged = rolled.purged(4_000).unwrap();
    let progress = |job| Record::EraseProgress(b.step(job));
    b.refuse(&progress(&rolled), at(111), "a skipped step");
    let states = [
        (&deleted, DomainState::KeysDeleted),
        (&rolled, DomainState::Destroyed),
        (&purged, DomainState::Purged),
    ];
    for (n, (job, state)) in states.into_iter().enumerate() {
        b.apply(&progress(job), at(111 + n as u64));
        rows(state);
        b.refuse(&progress(job), at(120), "the same step again");
    }
    b.refuse(&progress(&deleted), at(120), "a step back");
}

/// The erase of the whole dataset takes every domain and has no entry to remove. A job rebuilt from
/// the key store needs no request.
#[test]
fn dataset_and_recovered_erase_preconditions() {
    let (b, [(_, d1), (_, d2), (_, d3)], _) = Bench::new();
    let at = Lsn::new;
    let seal = |job: &EraseJob, entry| {
        let step = b.step(job);
        Record::Erase(EraseSeal { step, entry })
    };
    let nested = EraseJob::recovered(at(100), d2, 1, 2, vec![d2]).unwrap();
    // The parent directory may be erased itself after a restore, so the entry may be missing.
    b.check(&seal(&nested, None), at(100)).unwrap();
    b.refuse(&seal(&nested, None), at(101), "an id that is not its LSN");

    let request = EraseJob::request(at(100), DEFAULT, 1_000, 0).unwrap();
    b.apply(&Record::EraseRequest(b.step(&request)), at(100));
    let with = |domains| request.seal(at(110), 1_000, domains).unwrap();
    let missing = with(vec![DEFAULT, d1, d2]);
    b.refuse(&seal(&missing, None), at(110), "a domain left out");
    b.apply(&seal(&with(vec![DEFAULT, d1, d2, d3]), None), at(110));
    for d in [DEFAULT, d1, d2, d3] {
        assert_eq!(b.row(d).state, DomainState::Sealed);
    }
}

/// The records reach the journal in the order the design needs: data below the directory never
/// comes before the record that names its domain.
#[test]
fn nothing_below_the_directory_uses_the_outer_key() {
    let t = Setup::new(0x25D_0180);
    let v = t.open();
    let dir = mkdir(&v, ROOT, b"d");
    let domain = v.set_directory_domain(&admin(), dir).unwrap();
    put_file(&v, dir, b"f", &[7; 9_000]);
    let only = BTreeSet::from([(domain, KeyEpoch::INITIAL)]);
    assert_eq!(journal_keys(&t.s), only);
    v.checkpoint().unwrap();
    assert_eq!(pack_keys(&t.s), only);
    assert!(v.inner.data.uses_carve_cursor());
    v.close().unwrap();
}
