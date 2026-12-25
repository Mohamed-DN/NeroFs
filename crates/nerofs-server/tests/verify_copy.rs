// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs-server verify-copy` on a real dataset: intact, with one data file missing, one cut short, an
//! empty data directory, without its metadata file, never created, and in a live configuration.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use nerofs_core::config::Config;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_metadata::engine::{Commit, MetadataEngine, WriteTxn};
use nerofs_metadata::redb_engine;
use nerofs_metadata::schema::{CookieEntry, cookie_key};
use nerofs_server::{OpenDataset, StorageServices, verify_copies};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use nerofs_vfs::FileType;

fn config_text(root: &Path) -> String {
    let r = root.display();
    format!(
        "config_version = 2\n[[dataset]]\nname = \"main\"\njournal_dir = \"{r}/j\"\n\
         metadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n"
    )
}

fn config(root: &Path) -> Config {
    Config::from_toml_bytes(config_text(root).as_bytes()).expect("config")
}

/// A closed dataset with 600 small files in one directory (more than one page), an empty file and
/// a symlink.
fn dataset(root: &Path) -> Config {
    let config = config(root);
    let backend: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let services = StorageServices::open(&config).unwrap();
    let d = OpenDataset::open(&config.datasets[0], &backend, &services, 64).unwrap();
    let vfs = d.vfs().unwrap();
    let p = Principal::root();
    let dir = vfs.mkdir(&p, InodeId::ROOT, b"dir", 0o755).unwrap().ino;
    for i in 0..600 {
        let name = format!("file{i}");
        let f = vfs.create(&p, dir, name.as_bytes(), 0o644).unwrap();
        vfs.write(&p, f.ino, 0, b"content", Durability::Volatile)
            .unwrap();
    }
    vfs.create(&p, dir, b"empty", 0o644).unwrap();
    vfs.symlink(&p, dir, b"link", b"nowhere").unwrap();
    d.close().unwrap();
    config
}

fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.metadata().unwrap().is_dir() {
            out.extend(all_files(&entry.path()));
        } else {
            out.push(entry.path());
        }
    }
    out
}

/// Every file with content below the data directory.
fn data_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = all_files(dir);
    files.retain(|p| std::fs::metadata(p).unwrap().len() == 7);
    files
}

fn run(root: &Path) -> Output {
    let file = root.join("nerofs.toml");
    std::fs::write(&file, config_text(root)).unwrap();
    Command::new(env!("CARGO_BIN_EXE_nerofs-server"))
        .args(["verify-copy", "--config"])
        .arg(file)
        .output()
        .unwrap()
}

#[test]
fn an_intact_dataset_passes() {
    let t = tempfile::tempdir().unwrap();
    let reports = verify_copies(&dataset(t.path())).unwrap();
    assert_eq!(reports[0].files, 601);
    assert_eq!(reports[0].damaged, 0, "{:?}", reports[0].listed);
    let out = run(t.path());
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn missing_and_short_data_files_are_named() {
    let t = tempfile::tempdir().unwrap();
    let config = dataset(t.path());
    let files = data_files(&t.path().join("d"));
    assert_eq!(files.len(), 600);
    std::fs::remove_file(&files[0]).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&files[1])
        .unwrap()
        .set_len(3)
        .unwrap();
    let reports = verify_copies(&config).unwrap();
    assert_eq!(reports[0].damaged, 2, "{:?}", reports[0].listed);
    assert!(reports[0].listed.iter().all(|l| l.contains("/dir/file")));
    let out = run(t.path());
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

/// Damage in the metadata: `dir/sub` is empty, then it gets an entry for the root, for `dir` and for
/// itself, and the root one for `dir/sub`.
#[test]
fn a_directory_inside_itself_or_with_two_entries_is_damage_and_the_check_ends() {
    let t = tempfile::tempdir().unwrap();
    let config = dataset(t.path());
    let backend: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let services = StorageServices::open(&config).unwrap();
    let d = OpenDataset::open(&config.datasets[0], &backend, &services, 64).unwrap();
    let p = Principal::root();
    let dir = d
        .vfs()
        .unwrap()
        .lookup(&p, InodeId::ROOT, b"dir")
        .unwrap()
        .ino;
    let sub = d.vfs().unwrap().mkdir(&p, dir, b"sub", 0o755).unwrap().ino;
    let last = d
        .vfs()
        .unwrap()
        .mkdir(&p, dir, b"visited", 0o755)
        .unwrap()
        .ino;
    d.vfs().unwrap().create(&p, last, b"file", 0o644).unwrap();
    d.close().unwrap();
    let engine = redb_engine::open(&t.path().join("m")).unwrap();
    let mut w = engine.write().unwrap();
    for (parent, child, cookie, name) in [
        (sub, InodeId::ROOT, 1000, "root"),
        (sub, dir, 1001, "up"),
        (sub, sub, 1002, "self"),
        (InodeId::ROOT, sub, 1003, "twice"),
    ] {
        let entry = CookieEntry {
            child,
            file_type: FileType::Directory,
            name: name.as_bytes().to_vec(),
        };
        w.put(&cookie_key(parent, cookie), &entry.encode()).unwrap();
    }
    w.commit(Commit::Checkpoint).unwrap();
    drop(engine);

    let report = verify_copies(&config).unwrap().remove(0);
    assert_eq!(report.damaged, 4, "{:?}", report.listed);
    assert!(report.listed.iter().all(|l| l.contains("inside itself")));
    assert_eq!(report.files, 602, "everything else is still checked");
}

#[test]
fn an_empty_data_directory_is_all_damage() {
    let t = tempfile::tempdir().unwrap();
    let config = dataset(t.path());
    let owner = t.path().join("d/.nerofs-dataset");
    for entry in std::fs::read_dir(t.path().join("d")).unwrap() {
        let path = entry.unwrap().path();
        if path != owner {
            std::fs::remove_dir_all(path).unwrap();
        }
    }
    let reports = verify_copies(&config).unwrap();
    assert_eq!(reports[0].damaged, 600);
    assert_eq!(reports[0].listed.len(), 20);
    // Without its owner file it is not the data directory of this dataset at all.
    std::fs::remove_file(owner).unwrap();
    assert!(verify_copies(&config).is_err());
}

#[test]
fn a_dataset_that_does_not_exist_is_not_created() {
    let t = tempfile::tempdir().unwrap();
    assert!(verify_copies(&config(t.path())).is_err());
    assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 0);
}

#[test]
fn a_dataset_without_its_metadata_file_is_not_created_anew() {
    let t = tempfile::tempdir().unwrap();
    let config = dataset(t.path());
    std::fs::remove_file(t.path().join("m/metadata.redb")).unwrap();
    for segment in std::fs::read_dir(t.path().join("j")).unwrap() {
        std::fs::remove_file(segment.unwrap().path()).unwrap();
    }
    assert!(verify_copies(&config).is_err());
    assert!(!t.path().join("m/metadata.redb").exists());
}

#[test]
fn a_live_configuration_is_refused() {
    let t = tempfile::tempdir().unwrap();
    dataset(t.path());
    let text = format!(
        "{}[[zone]]\nname = \"lan\"\ntrusted = true\ncidrs = [\"127.0.0.0/8\"]\n\
         [[listener]]\nname = \"nfs\"\nprotocol = \"nfs\"\naddress = \"127.0.0.1\"\nport = 0\n\
         zones = [\"lan\"]\n",
        config_text(t.path())
    );
    let live = Config::from_toml_bytes(text.as_bytes()).unwrap();
    let e = verify_copies(&live).unwrap_err();
    assert!(e.to_string().contains("only for restored copies"), "{e}");
}

/// In object mode the pieces of a file are in packs, and files share them.
#[test]
fn an_object_dataset_is_read_whole() {
    let t = tempfile::tempdir().unwrap();
    let text =
        config_text(t.path()) + "mode = \"object\"\nencryption = false\nlocal_capacity_gib = 1\n";
    let config = Config::from_toml_bytes(text.as_bytes()).unwrap();
    let backend: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let services = StorageServices::open(&config).unwrap();
    let d = OpenDataset::open(&config.datasets[0], &backend, &services, 64).unwrap();
    let vfs = d.object_vfs().unwrap();
    let p = Principal::root();
    for (name, len) in [("large", 3 << 20), ("small", 100)] {
        let f = vfs
            .create(&p, InodeId::ROOT, name.as_bytes(), 0o644)
            .unwrap();
        let body: Vec<u8> = (0..len as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        for (i, part) in body.chunks(1 << 20).enumerate() {
            vfs.write(&p, f.ino, (i as u64) << 20, part, Durability::Volatile)
                .unwrap();
        }
        // One pack for each file.
        vfs.checkpoint().unwrap();
    }
    d.close().unwrap();
    let reports = verify_copies(&config).unwrap();
    assert_eq!((reports[0].files, reports[0].damaged), (2, 0));

    // One byte in the first half of the largest pack: not at the end of the file.
    let mut packs = all_files(&t.path().join("d"));
    packs.sort_by_key(|p| std::fs::metadata(p).unwrap().len());
    let largest = packs.last().unwrap();
    let mut bytes = std::fs::read(largest).unwrap();
    assert!(bytes.len() > 1 << 20);
    let at = bytes.len() / 3;
    bytes[at] ^= 1;
    std::fs::write(largest, bytes).unwrap();
    let reports = verify_copies(&config).unwrap();
    assert_eq!(reports[0].damaged, 1, "{:?}", reports[0].listed);
    assert!(reports[0].listed[0].contains("/large"));
}

/// A file that only a snapshot has is part of a backup too.
#[test]
fn old_versions_are_read_too() {
    let t = tempfile::tempdir().unwrap();
    let text =
        config_text(t.path()) + "mode = \"object\"\nencryption = false\nlocal_capacity_gib = 1\n";
    let config = Config::from_toml_bytes(text.as_bytes()).unwrap();
    let backend: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let services = StorageServices::open(&config).unwrap();
    let d = OpenDataset::open(&config.datasets[0], &backend, &services, 64).unwrap();
    let vfs = d.object_vfs().unwrap();
    let p = Principal::root();
    let f = vfs.create(&p, InodeId::ROOT, b"plan", 0o644).unwrap().ino;
    let write = |seed: u32| {
        let body: Vec<u8> = (0..1_u32 << 20)
            .map(|i| (i.wrapping_mul(2_654_435_761 + seed) >> 24) as u8)
            .collect();
        vfs.write(&p, f, 0, &body, Durability::LocalDurable)
            .unwrap();
        // One pack for each version.
        vfs.checkpoint().unwrap();
    };
    write(0);
    let old_pack = all_files(&t.path().join("d"))
        .into_iter()
        .max_by_key(|p| std::fs::metadata(p).unwrap().len())
        .unwrap();
    vfs.create_snapshot("first").unwrap();
    vfs.create_snapshot("second").unwrap();
    write(2);
    vfs.create_snapshot("third").unwrap();
    d.close().unwrap();
    let reports = verify_copies(&config).unwrap();
    let r = &reports[0];
    assert_eq!((r.files, r.snapshots, r.damaged), (1, 3, 0));

    let mut bytes = std::fs::read(&old_pack).unwrap();
    let at = bytes.len() / 3;
    bytes[at] ^= 1;
    std::fs::write(&old_pack, bytes).unwrap();
    let reports = verify_copies(&config).unwrap();
    let r = &reports[0];
    // Read once, although two snapshots have it.
    assert_eq!(
        (r.files, r.snapshots, r.damaged),
        (1, 3, 1),
        "{:?}",
        r.listed
    );
    assert!(r.listed[0].contains("snapshot second"), "{:?}", r.listed);
}
