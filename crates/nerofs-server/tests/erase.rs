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

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, DomainId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::rand::SeededRng;
use nerofs_core::time::{Clock, ManualClock};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::erase::EraseState;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_security::{FlatKeyStore, HeldKeyStore, KeyHolder, MemoryKeyHolder};
use nerofs_storage::object::{ChunkPolicy, FsPackBackend, LocalTier};
use nerofs_vfs::data_object::ObjectData;
use nerofs_vfs::vfs::{EraseCapability, EraseGap, EraseOptions, KeyStoreHandle};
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
    holder: Arc<MemoryKeyHolder>,
    clock: Arc<ManualClock>,
    /// The copies of the key store that the server saved.
    saved: Arc<Mutex<Vec<Vec<u8>>>>,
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
    fn new() -> Self {
        let site = Self {
            tmp: tempfile::tempdir().unwrap(),
            holder: Arc::new(MemoryKeyHolder::new()),
            clock: Arc::new(ManualClock::new(1_700_000_000_000_000_000)),
            saved: Arc::default(),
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
        let root = self.root(name);
        let store = FlatKeyStore::open(DATASET, root.join("keys"), &*self.holder)?;
        let saved = Arc::clone(&self.saved);
        let holder = Arc::clone(&self.holder) as Arc<dyn KeyHolder>;
        let store = HeldKeyStore::new(store, holder, Box::new(SeededRng::new(2))).with_copies(
            Box::new(move |copy| {
                saved.lock().unwrap().push(copy.to_vec());
                Ok(())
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
    let site = Site::new();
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
    assert_eq!(receipt.gaps, [EraseGap::NotPurged]);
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
