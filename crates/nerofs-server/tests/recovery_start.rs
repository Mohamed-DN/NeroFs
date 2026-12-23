// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Starting after a failure: the server never creates an empty dataset beside existing data.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers; a failure is a failed test"
)]

use std::path::{Path, PathBuf};

use nerofs_core::config::Config;
use nerofs_core::durability::Durability;
use nerofs_core::id::InodeId;
use nerofs_core::principal::Principal;
use nerofs_server::NfsStack;

const OLD: &[u8] = b"old content";

/// One dataset, `main`, below `root`.
fn config(root: &Path) -> Config {
    let r = root.display();
    let text = format!(
        "config_version = 2\n[[dataset]]\nname = \"main\"\njournal_dir = \"{r}/j\"\n\
         metadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n"
    );
    Config::from_toml_bytes(text.as_bytes()).expect("config")
}

/// Writes one durable file in the root directory of the dataset.
fn put(stack: &NfsStack, name: &[u8], content: &[u8]) {
    let vfs = stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native");
    let p = Principal::root();
    let f = vfs.create(&p, InodeId::ROOT, name, 0o644).unwrap();
    vfs.write(&p, f.ino, 0, content, Durability::LocalDurable)
        .unwrap();
}

/// Creates the dataset with one file and closes it cleanly.
fn fill(config: &Config) {
    let stack = NfsStack::open(config).expect("first open");
    put(&stack, b"old", OLD);
    stack.close().expect("close");
}

/// Every regular file below `dir`.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// Whether a file with the old content is still below `dir`.
fn old_content_is_there(dir: &Path) -> bool {
    files(dir)
        .iter()
        .any(|f| std::fs::read(f).is_ok_and(|c| c == OLD))
}

/// The durable mark of the journal in `dir`. It is not a segment.
fn mark(dir: &Path) -> PathBuf {
    dir.join("durable-mark")
}

/// Every segment of the journal in `dir`, without its durable mark.
fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut out = files(dir);
    out.retain(|f| *f != mark(dir));
    assert!(!out.is_empty(), "a journal has a segment");
    out
}

/// Overwrites the first bytes of every journal segment.
fn damage_journal(dir: &Path) {
    for segment in segments(dir) {
        let mut bytes = std::fs::read(&segment).unwrap();
        let n = bytes.len().min(64);
        bytes[..n].fill(0xA5);
        std::fs::write(&segment, bytes).unwrap();
    }
}

#[test]
fn a_refused_start_does_not_let_the_next_one_begin_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    fill(&config);
    let at = |p: &str| dir.path().join(p);
    assert!(old_content_is_there(&at("d")));

    std::fs::remove_file(at("m/metadata.redb")).unwrap();
    damage_journal(&at("j"));
    NfsStack::open(&config).expect_err("a damaged journal without metadata is refused");

    // What an operator may well do next: move the damaged journal away.
    std::fs::rename(at("j"), at("j-damaged")).unwrap();
    let reopened = NfsStack::open(&config);
    let started = reopened.is_ok();
    if let Ok(stack) = reopened {
        put(&stack, b"new", b"new content");
        stack.close().expect("close");
    }
    assert!(
        old_content_is_there(&at("d")),
        "a new file replaced the old one"
    );
    assert!(!started, "started empty beside existing data");
}

/// What a start with a lost metadata file and `journal` must do: refuse, twice, and keep the data.
fn refused_twice(journal: impl Fn(&Path)) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    fill(&config);
    let at = |p: &str| dir.path().join(p);
    std::fs::remove_file(at("m/metadata.redb")).unwrap();
    journal(&at("j"));
    for _ in 0..2 {
        NfsStack::open(&config).expect_err("no dataset may be created here");
        assert!(old_content_is_there(&at("d")));
    }
}

#[test]
fn a_journal_that_lost_every_record_does_not_begin_empty() {
    refused_twice(|j| {
        for segment in files(j) {
            std::fs::write(segment, b"").unwrap();
        }
    });
    refused_twice(|j| {
        for segment in files(j) {
            std::fs::remove_file(segment).unwrap();
        }
    });
}

#[test]
fn an_empty_metadata_file_and_no_journal_is_refused_with_the_way_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    fill(&config);
    let at = |p: &str| dir.path().join(p);
    // A file of length 0 is a new database for redb.
    std::fs::write(at("m/metadata.redb"), b"").unwrap();
    std::fs::remove_dir_all(at("j")).unwrap();
    let e = NfsStack::open(&config).unwrap_err().to_string();
    assert!(e.contains("no new dataset was created"), "{e}");
    assert!(e.contains("restore a backup"), "{e}");

    // Starting empty on purpose: all three directories go away together.
    std::fs::create_dir(at("away")).unwrap();
    for part in ["j", "m", "d"] {
        std::fs::rename(at(part), at("away").join(part)).unwrap();
    }
    let stack = NfsStack::open(&config).expect("empty start");
    put(&stack, b"new", b"new content");
    stack.close().expect("close");
    assert!(old_content_is_there(&at("away/d")));
}

#[test]
fn a_dataset_without_files_is_not_replaced_either() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    NfsStack::open(&config).unwrap().close().unwrap();
    std::fs::write(dir.path().join("m/metadata.redb"), b"").unwrap();
    std::fs::remove_dir_all(dir.path().join("j")).unwrap();
    NfsStack::open(&config).expect_err("its directories and links would be gone silently");
}

#[test]
fn a_complete_journal_still_rebuilds_a_lost_metadata_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    fill(&config);
    std::fs::remove_file(dir.path().join("m/metadata.redb")).unwrap();
    let stack = NfsStack::open(&config).expect("rebuilt from the journal");
    let vfs = stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native");
    let old = vfs
        .lookup(&Principal::root(), InodeId::ROOT, b"old")
        .unwrap();
    assert_eq!(old.size, OLD.len() as u64);
    stack.close().expect("close");
}

/// Keeps the first `n` bytes of every segment and cuts the rest, or fills it with zeros.
///
/// The durable mark goes away, as in a journal of an older version: it would refuse the start
/// before the check of the data directory, which these tests are about.
fn cut(journal: &Path, n: usize, zero: bool) {
    std::fs::remove_file(mark(journal)).unwrap();
    cut_segments(journal, n, zero);
}

/// `cut` with the durable mark left in place.
fn cut_segments(journal: &Path, n: usize, zero: bool) {
    for segment in segments(journal) {
        let mut bytes = std::fs::read(&segment).unwrap();
        if zero {
            bytes[n..].fill(0);
        } else {
            bytes.truncate(n);
        }
        std::fs::write(&segment, bytes).unwrap();
    }
}

/// Copies the directory tree `from` to the new directory `to`, with its permissions.
///
/// It must not start a process such as `cp`: between fork and exec the child holds a copy of every
/// descriptor, so also the lock of a dataset that another test closes at that moment.
fn copy(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Opens the dataset. If that works, creates files past one block of inode ids, then closes it.
/// Whatever happened, the old content must still be on disk. Returns whether the dataset, once
/// open, still has the old file.
fn never_replaces(config: &Config, data: &Path) -> Result<bool, String> {
    let result = NfsStack::open(config)
        .map_err(|e| e.to_string())
        .map(|stack| {
            let vfs = stack
                .dataset("main")
                .expect("dataset")
                .vfs()
                .expect("native");
            let p = Principal::root();
            let old = vfs.lookup(&p, InodeId::ROOT, b"old");
            let known = old.is_ok_and(|a| a.size == OLD.len() as u64);
            for i in 0..1100 {
                let name = format!("new{i}");
                if vfs
                    .create(&p, InodeId::ROOT, name.as_bytes(), 0o644)
                    .is_err()
                {
                    break;
                }
            }
            stack.close().expect("close");
            known
        });
    assert!(
        old_content_is_there(data),
        "an old file was replaced: {result:?}"
    );
    result
}

#[test]
fn a_journal_cut_anywhere_without_metadata_never_loses_an_old_file() {
    let source = tempfile::tempdir().expect("tempdir");
    fill(&config(source.path()));
    std::fs::remove_file(source.path().join("m/metadata.redb")).unwrap();
    let segment = segments(&source.path().join("j")).remove(0);
    let len = std::fs::read(segment).unwrap().len();
    let mut refused = 0;
    for zero in [false, true] {
        for n in (0..len).step_by(29) {
            let dir = tempfile::tempdir().expect("tempdir");
            for part in ["j", "m", "d"] {
                copy(&source.path().join(part), &dir.path().join(part));
            }
            cut(&dir.path().join("j"), n, zero);
            let result = never_replaces(&config(dir.path()), &dir.path().join("d"));
            refused += usize::from(result.is_err());
            assert_ne!(
                result,
                Ok(false),
                "started without the old file, cut at {n}"
            );
        }
    }
    assert!(refused > 0);
}

#[test]
fn a_cut_journal_with_its_durable_mark_is_refused_without_metadata() {
    let source = tempfile::tempdir().expect("tempdir");
    fill(&config(source.path()));
    std::fs::remove_file(source.path().join("m/metadata.redb")).unwrap();
    let segment = segments(&source.path().join("j")).remove(0);
    let len = std::fs::read(segment).unwrap().len();
    for zero in [false, true] {
        for n in (0..len).step_by(29) {
            let dir = tempfile::tempdir().expect("tempdir");
            for part in ["j", "m", "d"] {
                copy(&source.path().join(part), &dir.path().join(part));
            }
            cut_segments(&dir.path().join("j"), n, zero);
            never_replaces(&config(dir.path()), &dir.path().join("d"))
                .expect_err("the mark names records that are gone");
        }
    }
}

#[test]
fn metadata_and_journal_older_than_the_data_are_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    let at = |p: &str| dir.path().join(p);
    NfsStack::open(&config).unwrap().close().unwrap();
    for part in ["j", "m"] {
        copy(&at(part), &at(&format!("{part}-old")));
    }
    fill(&config);
    for part in ["j", "m"] {
        std::fs::rename(at(part), at(&format!("{part}-new"))).unwrap();
        std::fs::rename(at(&format!("{part}-old")), at(part)).unwrap();
    }
    let e = never_replaces(&config, &at("d")).unwrap_err();
    assert!(e.contains("older than it"), "{e}");
}

#[test]
fn a_cut_journal_does_not_empty_files_created_since_the_checkpoint() {
    let live = tempfile::tempdir().expect("tempdir");
    let stack = NfsStack::open(&config(live.path())).unwrap();
    put(&stack, b"old", OLD);
    stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native")
        .sync()
        .unwrap();
    while !old_content_is_there(&live.path().join("d")) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let segment = segments(&live.path().join("j")).remove(0);
    let len = std::fs::read(&segment).unwrap().len();
    // The metadata file stays, as old as its last durable commit.
    for n in (0..len).step_by(29) {
        let dir = tempfile::tempdir().expect("tempdir");
        for part in ["j", "m", "d"] {
            copy(&live.path().join(part), &dir.path().join(part));
        }
        cut(&dir.path().join("j"), n, false);
        let result = never_replaces(&config(dir.path()), &dir.path().join("d"));
        assert_ne!(
            result,
            Ok(false),
            "started without the old file, cut at {n}"
        );
    }
    stack.close().unwrap();
}

#[test]
fn an_old_file_far_above_the_reserved_ids_stops_new_files_not_the_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    let at = |p: &str| dir.path().join(p);
    NfsStack::open(&config).unwrap().close().unwrap();
    for part in ["j", "m"] {
        copy(&at(part), &at(&format!("{part}-old")));
    }
    let stack = NfsStack::open(&config).unwrap();
    let vfs = stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native");
    let p = Principal::root();
    // Directories take inode ids but have no data file.
    for i in 0..1040 {
        vfs.mkdir(&p, InodeId::ROOT, format!("d{i}").as_bytes(), 0o755)
            .unwrap();
    }
    put(&stack, b"old", OLD);
    stack.close().unwrap();
    for part in ["j", "m"] {
        std::fs::rename(at(part), at(&format!("{part}-new"))).unwrap();
        std::fs::rename(at(&format!("{part}-old")), at(part)).unwrap();
    }
    let again = tempfile::tempdir().expect("tempdir");
    for part in ["j", "m", "d"] {
        copy(&at(part), &again.path().join(part));
    }
    let known = never_replaces(&config, &at("d")).expect("nothing in the next block of ids");
    assert!(!known);

    // `/readyz` and the metrics learn of it at the first refusal.
    let config = self::config(again.path());
    let stack = NfsStack::open(&config).unwrap();
    let vfs = stack.dataset("main").expect("dataset").vfs().unwrap();
    let create = |n: u32| vfs.create(&p, InodeId::ROOT, format!("n{n}").as_bytes(), 0o644);
    let mut n = 0;
    while create(n).is_ok() {
        assert!(!vfs.refuses_new_files());
        n += 1;
    }
    create(n).unwrap_err();
    assert!(vfs.refuses_new_files() && vfs.failures().is_empty());
    let sample = stack.health_sources()[0].sample().expect("open");
    assert!(sample.refuses_new_files);
    stack.close().unwrap();
    NfsStack::open(&config).expect_err("found by the next start");
}

/// The lost records created files with ids that were reserved before the last checkpoint.
#[test]
fn files_newer_than_the_checkpoint_are_found_in_its_block_of_ids() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    let at = |p: &str| dir.path().join(p);
    let stack = NfsStack::open(&config).unwrap();
    put(&stack, b"first", b"before the checkpoint");
    let vfs = stack.dataset("main").expect("dataset").vfs().unwrap();
    let p = Principal::root();
    vfs.create(&p, InodeId::ROOT, b"gone", 0o644).unwrap();
    vfs.unlink(&p, InodeId::ROOT, b"gone").unwrap();
    vfs.checkpoint().unwrap();
    for part in ["j", "m"] {
        copy(&at(part), &at(&format!("{part}-old")));
    }
    put(&stack, b"old", OLD);
    stack.close().unwrap();
    for part in ["j", "m"] {
        std::fs::rename(at(part), at(&format!("{part}-new"))).unwrap();
        std::fs::rename(at(&format!("{part}-old")), at(part)).unwrap();
    }
    let e = never_replaces(&config, &at("d")).unwrap_err();
    assert!(e.contains("older than it"), "{e}");
    // Without the file the same state opens.
    for f in files(&at("d")) {
        if std::fs::read(&f).unwrap() == OLD {
            std::fs::remove_file(f).unwrap();
        }
    }
    NfsStack::open(&config).unwrap().close().unwrap();
}

#[test]
fn an_old_file_far_above_the_reserved_ids_is_found_when_the_metadata_is_lost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = config(dir.path());
    let stack = NfsStack::open(&config).unwrap();
    let vfs = stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native");
    for i in 0..1040 {
        let name = format!("d{i}");
        vfs.mkdir(&Principal::root(), InodeId::ROOT, name.as_bytes(), 0o755)
            .unwrap();
    }
    put(&stack, b"old", OLD);
    stack.close().unwrap();
    std::fs::remove_file(dir.path().join("m/metadata.redb")).unwrap();
    cut(&dir.path().join("j"), 4096, false);
    let e = never_replaces(&config, &dir.path().join("d")).unwrap_err();
    assert!(e.contains("does not know data file"), "{e}");
}

#[test]
fn a_crash_before_the_metadata_is_durable_still_recovers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let live = config(dir.path());
    let stack = NfsStack::open(&live).unwrap();
    let vfs = stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native");
    let p = Principal::root();
    for i in 0..60 {
        put(&stack, format!("f{i}").as_bytes(), b"kept");
    }
    for i in 0..30 {
        vfs.unlink(&p, InodeId::ROOT, format!("f{i}").as_bytes())
            .unwrap();
    }
    vfs.sync().unwrap();
    // What a crash leaves: the state of a running server, here also without its metadata file.
    let crashed = tempfile::tempdir().expect("tempdir");
    for part in ["j", "m", "d"] {
        copy(&dir.path().join(part), &crashed.path().join(part));
    }
    stack.close().unwrap();
    std::fs::remove_file(crashed.path().join("m/metadata.redb")).unwrap();
    let stack = NfsStack::open(&config(crashed.path())).expect("recovers");
    let vfs = stack
        .dataset("main")
        .expect("dataset")
        .vfs()
        .expect("native");
    assert!(vfs.lookup(&p, InodeId::ROOT, b"f0").is_err());
    assert_eq!(vfs.lookup(&p, InodeId::ROOT, b"f59").unwrap().size, 4);
    stack.close().unwrap();
}
