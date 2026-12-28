// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! An erase from the request to the receipt, on real files and with the real key store (WP-2.5d). The
//! opponent holds a complete copy of the dataset from before the erase, key store included, and may ask
//! the key holder. This crate is the lowest one that sees both the file system and the key store.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::crypto::{
    DomainKeyStore, DomainSubkeys, HEADER_LEN, SecretKey, open_chunk, parse_header, unkeyed_tag,
};
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId, KeyEpoch, Lsn, WekEpoch};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::{Clock, ManualClock};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_journal::journal::{Journal, JournalOptions};
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::erase::EraseState;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_metadata::schema::{
    EncryptedCookieEntry, EncryptedDirent, InodeRecord, NameBinding, XattrNamespace,
    open_domain_name, open_domain_symlink, open_domain_xattr, open_meta_value, parse_casefold_key,
    parse_cookie_key, parse_encrypted_dirent_key, parse_inode_key, parse_xattr_key,
};
use nerofs_metadata::snapshot::{PREFIX_PRESERVED, decode_preserved, parse_preserved_key};
use nerofs_security::keyholder::openbao::{LabHttpTransport, OpenBaoToken};
use nerofs_security::{
    FlatKeyStore, HeldKeyStore, KeyCopies, KeyCopyPlace, KeyCopyPlan, KeyHolder,
    LocalSealedKeyHolder, MemoryKeyHolder, OpenBaoConfig, OpenBaoTransitKeyHolder,
    OpenBaoTransport,
};
use nerofs_storage::object::{ChunkPolicy, FsPackBackend, LocalTier};
use nerofs_vfs::data_object::ObjectData;
use nerofs_vfs::vfs::{
    EraseCapability, EraseGap, EraseOptions, ImageDirs, KeyStoreHandle, RestoreOptions,
    SemanticProfile, SetXattrFlags,
};
use nerofs_vfs::{ApplierMode, DatasetCrypto, Vfs, VfsOptions};

type FileVfs = Vfs<BatchEngine<RedbBackend>, FsDir, ObjectData<FsPackBackend>>;

const DATASET: DatasetId = DatasetId::from_bytes([7; 16]);
const DEFAULT: DomainId = DomainId::from_bytes([0x21; 16]);
const DAY: Duration = Duration::from_secs(24 * 3600);
const PARTS: [&str; 4] = ["keys", "metadata", "journal", "packs"];
const KEY_STORE: &str = "keys/keystore.nfks";

struct Site {
    tmp: tempfile::TempDir,
    /// Outside the server, like a key management service.
    holder: Arc<dyn KeyHolder>,
    clock: Arc<ManualClock>,
    /// The copies of the key store that the server saved.
    saved: Arc<Mutex<Vec<Vec<u8>>>>,
    profile: SemanticProfile,
    /// Where key copies go, if the holder is one that makes them.
    copies: Option<KeyCopies>,
}

fn private_dir(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

impl Site {
    fn new(holder: Arc<dyn KeyHolder>) -> Self {
        let site = Self {
            tmp: tempfile::tempdir().unwrap(),
            holder,
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            saved: Arc::default(),
            profile: SemanticProfile::Posix,
            copies: None,
        };
        let root = site.root("live");
        PARTS.iter().for_each(|part| private_dir(&root.join(part)));
        let mut rng = SeededRng::new(1);
        let mut store =
            FlatKeyStore::init(DATASET, &*site.holder, root.join("keys"), &mut rng).unwrap();
        store
            .create_domain(DEFAULT, &*site.holder, &mut rng)
            .unwrap();
        site
    }

    fn root(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Copies the closed dataset.
    fn back_up(&self, name: &str) {
        for part in PARTS {
            let to = self.root(name).join(part);
            private_dir(&to);
            for entry in std::fs::read_dir(self.root("live").join(part)).unwrap() {
                let entry = entry.unwrap();
                std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
            }
        }
    }

    fn open(&self, name: &str, restored: bool) -> Result<FileVfs> {
        self.open_with(name, restored, &self.holder, self.copies.clone())
    }

    fn open_with(
        &self,
        name: &str,
        restored: bool,
        holder: &Arc<dyn KeyHolder>,
        copies: Option<KeyCopies>,
    ) -> Result<FileVfs> {
        let root = self.root(name);
        let store = FlatKeyStore::open(DATASET, root.join("keys"), &**holder)?;
        let saved = Arc::clone(&self.saved);
        let holder = Arc::clone(holder);
        let store = HeldKeyStore::new(store, holder, Box::new(SeededRng::new(2))).with_copies(
            Box::new(move |copy| {
                saved.lock().unwrap().push(copy.to_vec());
                let mut rng = SeededRng::new(saved.lock().unwrap().len() as u64);
                copies.as_ref().map_or(Ok(()), |c| c.save(copy, &mut rng))
            }),
        );
        let rng = Box::new(SeededRng::new(3));
        let crypto = Arc::new(DatasetCrypto::from_key_store(&store, DEFAULT, rng)?);
        let tier = LocalTier::open(
            FsPackBackend::open(root.join("packs"))?,
            DATASET,
            16 << 20,
            64 << 10,
        )?;
        let data = ObjectData::new(
            tier,
            DATASET,
            Some(Arc::clone(&crypto)),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        );
        let options = VfsOptions {
            crypto: Some(crypto),
            key_store: Some(KeyStoreHandle::new(store)),
            key_roll_window: DAY,
            accept_restored_backup: restored,
            applier: ApplierMode::Manual,
            profile: self.profile,
            ..VfsOptions::default()
        };
        Vfs::open(
            Arc::new(redb_engine::open(&root.join("metadata"))?),
            FsDir::create(root.join("journal"))?,
            Arc::new(data),
            DATASET,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            options,
        )
    }
}

fn read(v: &FileVfs, path: &[&[u8]]) -> Result<Vec<u8>> {
    let mut ino = InodeId::ROOT;
    for name in path {
        ino = v.lookup(&Principal::root(), ino, name)?.ino;
    }
    v.read(&Principal::root(), ino, 0, 1 << 20)
        .map(|body| body.to_vec())
}

fn write(v: &FileVfs, dir: InodeId, name: &[u8], body: &[u8]) {
    let p = Principal::root();
    let f = v.create(&p, dir, name, 0o600).unwrap().ino;
    v.write(&p, f, 0, body, Durability::LocalDurable).unwrap();
}

#[test]
fn an_old_copy_of_everything_does_not_open_erased_data() {
    let site = Site::new(Arc::new(MemoryKeyHolder::new()));
    let admin = EraseCapability::for_administrator(&Principal::root()).unwrap();
    let secret: &[&[u8]] = &[b"case", b"file"];
    let v = site.open("live", false).unwrap();
    let dir = v
        .mkdir(&Principal::root(), InodeId::ROOT, b"case", 0o700)
        .unwrap()
        .ino;
    let domain = v.set_directory_domain(&admin, dir).unwrap();
    write(&v, dir, b"file", b"the secret");
    write(&v, InodeId::ROOT, b"open", b"public");
    v.close().unwrap();
    site.back_up("copy");

    // The keys are gone from the live dataset, but the copy still has them: the receipt must say so.
    let v = site.open("live", false).unwrap();
    assert_eq!(read(&v, secret).unwrap(), b"the secret");
    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    let id = v.request_erase(&admin, domain, now).unwrap().id;
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed, []);
    let receipt = v.erase_receipt(id).unwrap();
    assert_eq!(receipt.job.state, EraseState::KeysDeleted);
    assert_eq!(receipt.gaps[0], EraseGap::WrappingKeyInUse);
    let old = site.open("copy", false).unwrap();
    assert_eq!(read(&old, secret).unwrap(), b"the secret");
    old.close().unwrap();

    // After the roll it says something else, and it is true.
    site.clock.advance(DAY);
    let progress = v.advance_erases().unwrap();
    assert_eq!((progress.failed.len(), progress.next_at_ns), (0, None));
    let receipt = v.erase_receipt(id).unwrap();
    assert_eq!(receipt.job.state, EraseState::Destroyed);
    assert_eq!(receipt.gaps, []);
    assert!(!receipt.job.holder_kind.is_empty());
    let refused = site.open("copy", true).map(drop).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::NotFound, "{refused}");
    v.close().unwrap();

    // The dataset itself goes on, and so does the old copy with the key store that was saved during the
    // roll. That one has everything but the erased data.
    let v = site.open("live", false).unwrap();
    assert_eq!(read(&v, &[b"open"]).unwrap(), b"public");
    assert_eq!(read(&v, secret).unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(v.erase_receipt(id).unwrap().job, receipt.job);
    v.close().unwrap();
    let saved = site.saved.lock().unwrap().clone();
    assert_eq!(saved.len(), 1);
    std::fs::write(site.root("copy").join(KEY_STORE), &saved[0]).unwrap();
    let old = site.open("copy", true).unwrap();
    assert_eq!(read(&old, &[b"open"]).unwrap(), b"public");
    let gone = read(&old, secret).unwrap_err().kind();
    assert!(matches!(gone, ErrorKind::NotFound | ErrorKind::Stale));
    old.close().unwrap();
}

/// Text that is in every secret, in the content, the names, the link target and the attribute.
const SECRET: &[u8] = b"erase-me-9f27c1";
/// The same for the data that stays.
const PUBLIC: &[u8] = b"keep-me-51b0de";

/// What an opponent makes readable, by where it was found.
#[derive(Debug, Default, PartialEq, Eq)]
struct Loot {
    /// Chunks in packs and in the journal.
    chunks: usize,
    /// Records of the journal.
    records: usize,
    /// Values of the metadata by the kind of row, preserved rows with those of the live dataset.
    rows: BTreeMap<char, usize>,
}

fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let entries = std::fs::read_dir(dir).unwrap();
    let paths = entries.map(|e| e.unwrap().path());
    paths
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect()
}

/// Someone with every copy of the dataset and of the key store that ever existed, and with access to
/// the key holder.
struct Opponent {
    /// The names of the copies.
    images: Vec<String>,
    /// The keys of every key store that still opens.
    keys: Vec<DatasetCrypto>,
    /// Every key of a domain in them, whatever domain it is for.
    domain_keys: Vec<Arc<DomainSubkeys>>,
    /// Every domain that there ever was. Values are bound to these numbers, which are no secret.
    domains: Vec<DomainId>,
}

impl Opponent {
    fn new(site: &Site, images: &[String], domains: &[DomainId]) -> Self {
        let mut stores: Vec<Vec<u8>> = images
            .iter()
            .map(|image| std::fs::read(site.root(image).join(KEY_STORE)).unwrap())
            .collect();
        stores.extend(site.saved.lock().unwrap().iter().cloned());
        let mut found = Self {
            images: images.to_vec(),
            keys: Vec::new(),
            domain_keys: Vec::new(),
            domains: domains.to_vec(),
        };
        for bytes in stores {
            let dir = tempfile::tempdir().unwrap();
            private_dir(dir.path());
            let file = dir.path().join("keystore.nfks");
            std::fs::write(&file, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let store = match FlatKeyStore::open(DATASET, dir.path(), &*site.holder) {
                Ok(store) => store,
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
                    continue;
                }
            };
            let rng = Box::new(SeededRng::new(4));
            let store = HeldKeyStore::new(store, Arc::clone(&site.holder), rng);
            let rng = Box::new(SeededRng::new(5));
            let crypto = DatasetCrypto::from_key_store(&store, DEFAULT, rng).unwrap();
            for (domain, epoch) in store.live_domains() {
                let key = crypto.domain_subkeys(domain, epoch).unwrap();
                found.domain_keys.push(key);
            }
            found.keys.push(crypto);
        }
        found
    }

    /// Tries every key on every chunk, record, name, link target and attribute of every copy, and
    /// counts those that show `marker`.
    fn loot(&self, site: &Site, marker: &[u8]) -> Loot {
        let mut loot = Loot::default();
        for image in &self.images {
            let root = site.root(image);
            for part in ["packs", "journal"] {
                for (_, raw) in files(&root.join(part)) {
                    loot.chunks += self.chunks(&raw, marker);
                }
            }
            loot.records += self.records(&root.join("journal"), marker);
            self.rows(&root.join("metadata"), marker, &mut loot.rows);
        }
        loot
    }

    fn chunks(&self, raw: &[u8], marker: &[u8]) -> usize {
        let mut count = 0;
        for at in raw.windows(4).enumerate().filter(|(_, w)| w == b"NFCE") {
            let len = &raw[at.0 + HEADER_LEN - 4..at.0 + HEADER_LEN];
            let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
            let envelope = &raw[at.0..at.0 + HEADER_LEN + len];
            let domain = parse_header(envelope).unwrap().domain_id;
            count += usize::from(self.domain_keys.iter().any(|key| {
                open_chunk(envelope, DATASET, domain, None, None, Some(key))
                    .is_ok_and(|chunk| has(&chunk.plaintext, marker))
            }));
        }
        count
    }

    fn records(&self, dir: &Path, marker: &[u8]) -> usize {
        let copy = tempfile::tempdir().unwrap();
        for (path, raw) in files(dir) {
            std::fs::write(copy.path().join(path.file_name().unwrap()), raw).unwrap();
        }
        let dir = FsDir::create(copy.path().to_path_buf()).unwrap();
        let options = JournalOptions::default();
        let (journal, _) = Journal::open(dir, DATASET, options, Lsn::ZERO).unwrap();
        // The records print names and content as lists of numbers.
        let marker = format!("{marker:?}");
        let marker = marker.trim_matches(['[', ']']);
        let records = journal.replay_all(journal.first_lsn()).unwrap();
        let shown = |r: &&nerofs_journal::journal::Record| {
            self.keys.iter().any(|crypto| {
                nerofs_vfs::record::decode(r.kind, &r.payload, r.lsn, Some(crypto))
                    .is_ok_and(|record| format!("{record:?}").contains(marker))
            })
        };
        records.iter().filter(shown).count()
    }

    fn rows(&self, dir: &Path, marker: &[u8], out: &mut BTreeMap<char, usize>) {
        let copy = tempfile::tempdir().unwrap();
        for (path, raw) in files(dir) {
            std::fs::write(copy.path().join(path.file_name().unwrap()), raw).unwrap();
        }
        let engine = redb_engine::open(copy.path()).unwrap();
        let all = engine.read().unwrap();
        let all = all.range(Bound::Unbounded, Bound::Unbounded, usize::MAX);
        for (key, value) in all.unwrap() {
            let (key, value) = if key.first() == Some(&PREFIX_PRESERVED) {
                let (_, original) = parse_preserved_key(&key).unwrap();
                match decode_preserved(&value).unwrap() {
                    Some(value) => (original.to_vec(), value.to_vec()),
                    None => continue,
                }
            } else {
                (key, value)
            };
            if self.row_shows(&key, &value, marker) {
                *out.entry(char::from(key[0])).or_default() += 1;
            }
        }
    }

    /// What `open` returns for the first key and domain that fit.
    fn any(
        &self,
        open: impl Fn(&DomainSubkeys, DomainId) -> Option<(KeyEpoch, Vec<u8>)>,
    ) -> Option<Vec<u8>> {
        let mut pairs = self
            .domain_keys
            .iter()
            .flat_map(|key| self.domains.iter().map(move |domain| (key, *domain)));
        pairs.find_map(|(key, domain)| open(key, domain).map(|(_, plain)| plain))
    }

    /// Whether some keys open the row and show `marker` in it.
    fn row_shows(&self, key: &[u8], value: &[u8], marker: &[u8]) -> bool {
        let plain = self
            .keys
            .iter()
            .find_map(|crypto| open_meta_value(crypto.dataset_subkeys(), DATASET, key, value).ok());
        // Entries, their cookie rows and folded names are stored as they are.
        let plain = plain.as_deref().unwrap_or(value);
        if has(plain, marker) {
            return true;
        }
        let name = |binding: NameBinding<'_>, sealed: &[u8]| {
            self.any(|key, domain| open_domain_name(key, DATASET, domain, binding, sealed).ok())
        };
        let opened = match key[0] {
            b'D' => {
                let (parent, _) = parse_encrypted_dirent_key(key).unwrap();
                let Ok(row) = EncryptedDirent::decode(plain) else {
                    return false;
                };
                let binding = NameBinding::Entry {
                    parent,
                    child: row.child,
                    file_type: row.file_type,
                    cookie: row.cookie,
                };
                name(binding, &row.enc_name)
            }
            b'R' => {
                let (parent, cookie) = parse_cookie_key(key).unwrap();
                let Ok(row) = EncryptedCookieEntry::decode(plain) else {
                    return false;
                };
                let binding = NameBinding::Entry {
                    parent,
                    child: row.child,
                    file_type: row.file_type,
                    cookie,
                };
                name(binding, &row.enc_name)
            }
            b'C' => {
                parse_casefold_key(key).unwrap();
                name(NameBinding::Casefold { row_key: key }, plain)
            }
            b'I' => {
                let ino = parse_inode_key(key).unwrap();
                let Some(target) = InodeRecord::decode(plain).ok().and_then(|i| i.target) else {
                    return false;
                };
                self.any(|key, domain| {
                    open_domain_symlink(&key.data, DATASET, domain, ino, &target).ok()
                })
            }
            b'X' => {
                let (ino, ns, _) = parse_xattr_key(key).unwrap();
                self.any(|key, domain| {
                    open_domain_xattr(&key.data, DATASET, domain, ino, ns, plain).ok()
                })
            }
            _ => return false,
        };
        opened.iter().any(|plain| has(plain, marker))
    }
}

/// Text of `len` bytes that repeats `marker`.
fn repeat(marker: &[u8], len: usize) -> Vec<u8> {
    marker.iter().copied().cycle().take(len).collect()
}

/// Fills `dir` with everything that keeps a name or a value: files small and large, a link, an attribute.
fn fill(v: &FileVfs, dir: InodeId, marker: &[u8], tag: &str) {
    let p = Principal::root();
    let name = |what: &str| [marker, what.as_bytes(), tag.as_bytes()].concat();
    write(v, dir, &name("small"), marker);
    write(v, dir, &name("large"), &repeat(marker, 90_000));
    let target = name("target");
    let link = v.symlink(&p, dir, &name("link"), &target).unwrap().ino;
    assert_eq!(v.readlink(link).unwrap(), target);
    let file = v.lookup(&p, dir, &name("small")).unwrap().ino;
    let (ns, how) = (XattrNamespace::User, SetXattrFlags::Default);
    v.setxattr(&p, file, ns, &name("attr"), marker, how)
        .unwrap();
}

/// Backup images at every state of an erase, made before, during and after each step, and opened as a restore does
/// it: on another machine, with the root key and the key copy that is in its place then.
#[test]
fn no_image_opens_erased_data_with_the_key_copy() {
    let kek = || SecretKey::from_bytes([9; 32]);
    let keys = tempfile::tempdir().unwrap();
    let at = |name: &str| {
        let dir = keys.path().join(name);
        private_dir(&dir);
        dir
    };
    let holder = Arc::new(LocalSealedKeyHolder::open(at("holder"), kek()).unwrap());
    let place = KeyCopyPlace::new(at("place"));
    let mut rng = SeededRng::new(6);
    holder.prepare_place(&place, false, &mut rng).unwrap();
    let mut site = Site::new(Arc::clone(&holder) as _);
    let fit = Arc::new(|_: &Path| Ok(())) as _;
    let plan = KeyCopies::plan(&holder, DATASET, DEFAULT, Some(&at("place")), &fit).unwrap();
    site.copies = match plan {
        KeyCopyPlan::Copies(copies) => Some(copies),
        _ => None,
    };
    let site = site;

    let p = Principal::root();
    let admin = EraseCapability::for_administrator(&p).unwrap();
    let v = site.open("live", false).unwrap();
    let mkdir = |name: &[u8]| v.mkdir(&p, InodeId::ROOT, name, 0o700).unwrap().ino;
    let (case, other) = (mkdir(b"case"), mkdir(b"other"));
    let domain = v.set_directory_domain(&admin, case).unwrap();
    fill(&v, case, SECRET, "-a");
    fill(&v, other, PUBLIC, "-a");
    v.create_snapshot("before").unwrap();
    // One part in the journal, one in packs.
    v.checkpoint().unwrap();
    fill(&v, case, SECRET, "-b");
    fill(&v, other, PUBLIC, "-b");
    let small = |marker: &[u8]| [marker, b"small-a"].concat();
    let secret = |v: &FileVfs| read(v, &[b"case", &small(SECRET)]);
    let public = |v: &FileVfs| read(v, &[b"other", &small(PUBLIC)]).unwrap() == PUBLIC;

    // The image, and the keys that a restore of it gets now.
    let image = |name: &str, during: &dyn Fn()| {
        let dirs = ["metadata", "journal", "packs", "keys"].map(|part| {
            let dir = site.root(name).join(part);
            private_dir(&dir);
            dir
        });
        let to = ImageDirs {
            metadata: &dirs[0],
            journal: &dirs[1],
            packs: &dirs[2],
        };
        let asked = Cell::new(0);
        v.make_image(&to, &|| {
            asked.set(asked.get() + 1);
            // The image has its moment, and no links yet.
            if asked.get() == 3 {
                during();
            }
            Ok(())
        })
        .unwrap();
        assert!(asked.get() > 3);
        v.renew_key_copy().unwrap();
    };
    let restore = |name: &str| -> Arc<dyn KeyHolder> {
        let copy = place.newest(DATASET, &kek()).unwrap();
        let new = LocalSealedKeyHolder::open(at(&format!("holder-{name}")), kek()).unwrap();
        new.add_from_copy(&copy, &mut SeededRng::new(8)).unwrap();
        copy.write_key_store(&site.root(name).join("keys")).unwrap();
        Arc::new(new)
    };
    let opened = |name: &str| {
        let v = site.open_with(name, true, &restore(name), None).unwrap();
        assert!(public(&v), "{name}");
        v
    };
    // As it is for a restore at once: with a copy of the image, because the open goes on with the erase.
    let restored_now = |name: &str| {
        let now = format!("{name}-now");
        for part in ["metadata", "journal", "packs", "keys"] {
            private_dir(&site.root(&now).join(part));
            for (path, content) in files(&site.root(name).join(part)) {
                let to = site.root(&now).join(part).join(path.file_name().unwrap());
                std::fs::write(to, content).unwrap();
            }
        }
        let v = opened(&now);
        let found = secret(&v);
        v.close().unwrap();
        found.map_err(|e| e.kind())
    };
    let gone = |found: Result<Vec<u8>, ErrorKind>| {
        matches!(found, Err(ErrorKind::NotFound | ErrorKind::Stale))
    };

    let id = Cell::new(Lsn::ZERO);
    let state = || v.erase_receipt(id.get()).unwrap().job.state;
    let hour = Duration::from_secs(3600);
    let blocked = site.root("live").join("keys/keystore.nfks.tmp");
    let request = || {
        let later = EraseOptions { delay: hour };
        id.set(v.request_erase(&admin, domain, later).unwrap().id);
    };
    let seal = || {
        // The key store cannot be written, so it stops after the seal.
        std::fs::create_dir(&blocked).unwrap();
        site.clock.advance(hour);
        assert_eq!(v.advance_erases().unwrap().failed.len(), 1);
        std::fs::remove_dir(&blocked).unwrap();
    };
    let go_on = |after: Duration| {
        site.clock.advance(after);
        assert_eq!(v.advance_erases().unwrap().failed, []);
    };
    image("before", &|| ());
    assert_eq!(restored_now("before").unwrap(), SECRET);
    let steps: [(&str, EraseState, &dyn Fn()); 4] = [
        ("request", EraseState::Requested, &request),
        ("seal", EraseState::Sealed, &seal),
        ("keys", EraseState::KeysDeleted, &|| go_on(hour)),
        // A holder in a file confirms nothing, so this is the end.
        ("roll", EraseState::KeysDeleted, &|| go_on(DAY)),
    ];
    let mut names = vec!["before".to_owned()];
    for (name, reached, step) in steps {
        let [during, after] = ["during", "after"].map(|when| format!("{when}-{name}"));
        image(&during, step);
        assert_eq!(state(), reached);
        image(&after, &|| ());
        // The control: it is there as long as its keys are, and not a moment longer.
        let there = |name| !gone(restored_now(name));
        assert_eq!(there(&during), reached <= EraseState::Sealed);
        assert_eq!(there(&after), reached == EraseState::Requested);
        // So for the older ones too, from the moment the key copy was replaced.
        if name == "keys" {
            for old in &names {
                let _ = std::fs::remove_dir_all(site.root(&format!("{old}-now")));
                let _ = std::fs::remove_dir_all(keys.path().join(format!("holder-{old}-now")));
                assert!(gone(restored_now(old)), "{old}");
            }
        }
        names.extend([during, after]);
    }
    let gaps = v.erase_receipt(id.get()).unwrap().gaps;
    assert_eq!(gaps, [EraseGap::HolderCannotConfirm]);
    v.close().unwrap();

    // All that anybody finds in the images with the keys of now.
    for name in &names {
        let store = std::fs::read(site.root("live").join(KEY_STORE)).unwrap();
        std::fs::write(site.root(name).join(KEY_STORE), store).unwrap();
    }
    let opponent = Opponent::new(&site, &names, &[DEFAULT, domain]);
    assert!(opponent.keys.len() >= names.len());
    assert_eq!(opponent.loot(&site, SECRET), Loot::default());
    let loot = opponent.loot(&site, PUBLIC);
    assert!(loot.chunks > 0 && loot.rows.len() >= 4, "{loot:?}");
    for name in &names {
        std::fs::remove_file(site.root(name).join(KEY_STORE)).unwrap();
        let v = opened(name);
        for _ in 0..3 {
            assert!(gone(secret(&v).map_err(|e| e.kind())), "{name}");
            assert!(public(&v), "{name}");
            v.advance_erases().unwrap();
        }
        v.close().unwrap();
    }
}

/// `erase_key_reachability`, `erase_marker_scan` and `erase_survivors_verify` of ADR-0014. The dataset
/// is copied after every step, as a backup, a storage with old object versions or a stolen disk would
/// have it. It has snapshots of the erased directory, and goes back to one of them at the end.
#[test]
fn erase_key_reachability() {
    for profile in [SemanticProfile::Posix, SemanticProfile::Windows] {
        nothing_erased_opens(profile);
    }
}

fn nothing_erased_opens(profile: SemanticProfile) {
    let mut site = Site::new(Arc::new(MemoryKeyHolder::new()));
    site.profile = profile;
    let site = site;
    let p = Principal::root();
    let admin = EraseCapability::for_administrator(&p).unwrap();
    let mut images: Vec<String> = Vec::new();
    // Half of the copies are of a server that was killed, with work left in the journal.
    let mut copy = |v: FileVfs, close: bool| {
        if close {
            v.close().unwrap();
        } else {
            drop(v);
        }
        images.push(format!("copy{}", images.len()));
        site.back_up(&images[images.len() - 1]);
        (site.open("live", false).unwrap(), images.clone())
    };

    let v = site.open("live", false).unwrap();
    let mkdir = |v: &FileVfs, parent, name: &[u8]| v.mkdir(&p, parent, name, 0o700).unwrap().ino;
    let dir = mkdir(&v, InodeId::ROOT, b"case");
    let domain = v.set_directory_domain(&admin, dir).unwrap();
    let sub = mkdir(&v, dir, &[SECRET, b"dir"].concat());
    let nested = v.set_directory_domain(&admin, sub).unwrap();
    let other = mkdir(&v, InodeId::ROOT, b"other");
    let kept = v.set_directory_domain(&admin, other).unwrap();
    let domains = [DEFAULT, domain, nested, kept];
    for (dir, marker) in [
        (dir, SECRET),
        (sub, SECRET),
        (other, PUBLIC),
        (InodeId::ROOT, PUBLIC),
    ] {
        fill(&v, dir, marker, "-a");
    }
    let snapshot = v.create_snapshot("before").unwrap().snapshot_id;
    let (v, _) = copy(v, false);
    v.checkpoint().unwrap();
    // From now on only the snapshot has this file, and the old content of the other.
    let small = [SECRET, b"small-a"].concat();
    v.unlink(&p, sub, &small).unwrap();
    let file = v.lookup(&p, dir, &small).unwrap().ino;
    let again = [SECRET, b" again"].concat();
    v.write(&p, file, 0, &again, Durability::LocalDurable)
        .unwrap();
    let (v, _) = copy(v, true);
    fill(&v, dir, SECRET, "-b");
    fill(&v, other, PUBLIC, "-b");
    v.create_snapshot("between").unwrap();
    let (v, _) = copy(v, false);

    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    let id = v.request_erase(&admin, domain, now).unwrap().id;
    assert_eq!(v.advance_erases().unwrap().failed, []);
    let state = |v: &FileVfs| v.erase_receipt(id).unwrap().job.state;
    assert_eq!(state(&v), EraseState::KeysDeleted);
    let (v, so_far) = copy(v, false);

    // The control: before the roll the old copies open, so this search does find what is there.
    let opponent = Opponent::new(&site, &so_far, &domains);
    assert_eq!(opponent.keys.len(), so_far.len());
    let loot = opponent.loot(&site, SECRET);
    let mut kinds = vec!['C', 'D', 'I', 'R', 'X'];
    if profile == SemanticProfile::Posix {
        kinds.remove(0);
    }
    assert!(loot.chunks > 0 && loot.records > 0, "{loot:?}");
    assert_eq!(loot.rows.keys().copied().collect::<Vec<_>>(), kinds);
    // The purge emptied the dataset itself already.
    let live = Opponent::new(&site, &so_far, &domains);
    let live = Opponent {
        images: so_far[so_far.len() - 1..].to_vec(),
        ..live
    };
    assert_eq!(live.loot(&site, SECRET).rows, BTreeMap::new());

    site.clock.advance(DAY);
    assert_eq!(v.advance_erases().unwrap().failed, []);
    assert_eq!(state(&v), EraseState::Destroyed);
    let (v, _) = copy(v, true);
    let options = RestoreOptions::default();
    let report = v.restore_snapshot(snapshot, options).unwrap();
    assert_eq!(report.erased, [dir]);
    let v = site.open("live", false).unwrap();
    v.checkpoint().unwrap();
    let (v, all) = copy(v, true);
    v.close().unwrap();

    // Now every copy that ever existed gives up everything but the erased data.
    let opponent = Opponent::new(&site, &all, &domains);
    assert!(!opponent.keys.is_empty() && opponent.keys.len() < all.len() + 1);
    assert_eq!(opponent.loot(&site, SECRET), Loot::default());
    let loot = opponent.loot(&site, PUBLIC);
    assert!(loot.chunks > 0 && loot.records > 0, "{loot:?}");
    assert_eq!(loot.rows.keys().copied().collect::<Vec<_>>(), kinds);

    // No copy has a marker or its plain hash in the open.
    let hash = |marker: &[u8]| unkeyed_tag(marker).to_bytes().to_vec();
    for marker in [SECRET, PUBLIC] {
        let folded = marker.to_ascii_uppercase();
        for needle in [
            marker.to_vec(),
            folded,
            hash(marker),
            hash(&repeat(marker, 90_000)),
        ] {
            for (image, part) in all.iter().flat_map(|i| PARTS.map(|part| (i, part))) {
                for (path, raw) in files(&site.root(image).join(part)) {
                    assert!(!has(&raw, &needle), "{}", path.display());
                }
            }
        }
    }

    // The others read back, live and in the oldest copy with the key store of the last one.
    let survivors = |v: &FileVfs| {
        for dir in [&b"other"[..], b""] {
            let path = |name: &'static [u8]| {
                let name = [PUBLIC, name].concat();
                let parts = [dir.to_vec(), name];
                let parts: Vec<_> = parts.into_iter().filter(|part| !part.is_empty()).collect();
                let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                read(v, &parts).unwrap()
            };
            assert_eq!(path(b"small-a"), PUBLIC);
            assert_eq!(path(b"large-a"), repeat(PUBLIC, 90_000));
        }
        let gone = read(v, &[b"case", &small]).unwrap_err().kind();
        assert!(matches!(gone, ErrorKind::NotFound | ErrorKind::Stale));
    };
    let v = site.open("live", false).unwrap();
    survivors(&v);
    v.close().unwrap();
    let newest = site.root(&all[all.len() - 1]).join(KEY_STORE);
    std::fs::copy(newest, site.root(&all[0]).join(KEY_STORE)).unwrap();
    let v = site.open(&all[0], true).unwrap();
    survivors(&v);
    v.close().unwrap();
}

fn lab(name: &str) -> String {
    let name = format!("NEROFS_LAB_OPENBAO_{name}");
    std::env::var(&name).expect("set by scripts/openbao-lab.sh")
}

/// Runs `query` in the database that the OpenBao server keeps its keys in.
fn sql(query: &str) -> String {
    let script = lab("SCRIPT");
    let done = std::process::Command::new(script)
        .args(["sql", query])
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    String::from_utf8(done.stdout).unwrap().trim().to_owned()
}

/// The stored entries of the wrapping key `epoch`, as `policy` or `archive` and a hash of the content.
fn stored(epoch: u64) -> Vec<(String, String)> {
    let rows = sql(&format!(
        "select split_part(path, '/', 4), md5(value) from openbao_kv_store \
         where key = 'nerofs-wek-{DATASET}-{epoch}' order by 1"
    ));
    rows.lines()
        .map(|row| row.split_once('|').unwrap())
        .map(|(kind, hash)| (kind.to_owned(), hash.to_owned()))
        .collect()
}

/// Criterion 6 of the brief, against a real OpenBao server that fails half way through the deletion of
/// the old wrapping key. The key then looks absent, but its bytes are still stored.
#[test]
#[ignore = "needs a real OpenBao server: scripts/openbao-lab.sh"]
fn erase_key_holder_destroy_confirmed() {
    let (url, token) = (lab("ADDR"), lab("TOKEN"));
    let transport = Arc::new(LabHttpTransport::new(&url, true).unwrap());
    let config = OpenBaoConfig {
        base_url: url,
        mount: "transit".to_owned(),
        token: OpenBaoToken::new(token.clone()),
        allow_insecure_http_lab: true,
    };
    let holder = OpenBaoTransitKeyHolder::with_transport(config, Arc::clone(&transport) as _);
    let site = Site::new(Arc::new(holder.unwrap()));
    let admin = EraseCapability::for_administrator(&Principal::root()).unwrap();
    let v = site.open("live", false).unwrap();
    let dir = v
        .mkdir(&Principal::root(), InodeId::ROOT, b"case", 0o700)
        .unwrap()
        .ino;
    let domain = v.set_directory_domain(&admin, dir).unwrap();
    write(&v, dir, b"file", b"the secret");
    write(&v, InodeId::ROOT, b"open", b"public");
    v.close().unwrap();
    site.back_up("copy");
    let before = stored(1);
    assert_eq!(before.len(), 2, "{before:?}");

    let v = site.open("live", false).unwrap();
    let now = EraseOptions {
        delay: Duration::ZERO,
    };
    let id = v.request_erase(&admin, domain, now).unwrap().id;
    assert_eq!(v.advance_erases().unwrap().failed, []);
    let old = site.open("copy", false).unwrap();
    assert_eq!(read(&old, &[b"case", b"file"]).unwrap(), b"the secret");
    old.close().unwrap();

    // The roll itself works. The old key loses its policy and keeps its bytes.
    sql(
        "create function fail() returns trigger language plpgsql as \
         $$ begin raise exception 'injected failure'; end $$; \
         create trigger fail before delete on openbao_kv_store for each row \
         when (old.path like '%/archive/') execute function fail()",
    );
    site.clock.advance(DAY);
    let progress = v.advance_erases().unwrap();
    assert_eq!(progress.failed.len(), 1, "{progress:?}");
    let old_epoch = WekEpoch::INITIAL;
    assert!(!site.holder.wek_exists(DATASET, old_epoch).unwrap());
    // The server encrypts what it stores anew at each write, so the hash says nothing here.
    let kinds = || stored(1).into_iter().map(|(kind, _)| kind);
    assert_eq!(before[0].0, "archive");
    assert!(
        kinds().eq(["archive".to_owned()]),
        "only the key bytes are left"
    );
    let unproven = |v: &FileVfs| {
        let receipt = v.erase_receipt(id).unwrap();
        assert_eq!(receipt.job.state, EraseState::KeysDeleted);
        assert_eq!(receipt.gaps[0], EraseGap::NotConfirmed);
    };
    unproven(&v);

    // A restart does not mistake the absent key for a destroyed one, nor does a second failure.
    v.close().unwrap();
    let v = site.open("live", false).unwrap();
    unproven(&v);
    assert_eq!(v.advance_erases().unwrap().failed.len(), 1);
    unproven(&v);
    assert!(kinds().eq(["archive".to_owned()]));

    // Once the server works again nothing of the key is left, and only then is it confirmed.
    sql("drop trigger fail on openbao_kv_store");
    site.clock.advance(DAY);
    assert_eq!(v.advance_erases().unwrap().failed, []);
    let receipt = v.erase_receipt(id).unwrap();
    assert_eq!(receipt.job.state, EraseState::Destroyed);
    assert_eq!(receipt.gaps, []);
    assert_eq!(receipt.job.holder_kind, "openbao-transit");
    assert_eq!(stored(1), []);
    assert_eq!(read(&v, &[b"open"]).unwrap(), b"public");
    v.close().unwrap();
    let refused = site.open("copy", true).map(drop).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::NotFound, "{refused}");

    // The policy of the lab script does not let `encrypt` create the missing key again.
    let path = format!("/v1/transit/encrypt/nerofs-wek-{DATASET}-1");
    let body = r#"{"plaintext":"AAAA","context":"AAAA"}"#;
    let answer = transport.request("POST", &path, &token, Some(body));
    assert_eq!(answer.unwrap().status, 403);
    assert_eq!(stored(1), []);
}
