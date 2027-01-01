// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Copies of the keys (docs/OPERATIONS.md, section 6.2): what an administrator does, and what
//! `nerofs-backup` does with `key-copy save` and `key-copy restore`.
//!
//! A place for key copies must be on another file system, so here it is in `/dev/shm`.

use std::fs::File;

use super::*;

/// How `nerofs status` starts the alert `key-copy-failed`.
const ALERT: &str = "Warning: there is no good copy of its keys";
const SEALED_OBJECT: [&str; 3] = [OBJECT, SEALED, NO_GC];

/// A directory on another file system than the temporary directory.
struct Place(tempfile::TempDir);

impl Place {
    fn new() -> Self {
        let mut b = tempfile::Builder::new();
        b.permissions(PermissionsExt::from_mode(0o700));
        Self(b.tempdir_in("/dev/shm").unwrap())
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    /// `DISK` with this directory.
    fn holder(&self) -> String {
        format!("{DISK}copy_dir = {:?}\n", self.path())
    }

    /// The copies, and what they hold.
    fn copies(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for e in std::fs::read_dir(self.path()).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            if name.ends_with(".nfkc") {
                out.insert(name, std::fs::read(e.path()).unwrap());
            }
        }
        out
    }
}

impl Lab {
    fn key_copy(&self, config: &Path, args: &[&str]) -> (Option<i32>, String) {
        let config = config.to_str().unwrap();
        self.run(&[&["key-copy", args[0], "--config", config], &args[1..]].concat())
    }

    /// It ends well. Returns what it printed.
    fn key_copy_ok(&self, config: &Path, args: &[&str]) -> String {
        let (code, text) = self.key_copy(config, args);
        assert_eq!(code, Some(0), "{args:?}: {text}");
        text
    }

    /// It is refused with a text that has `why` in it.
    fn key_copy_refused(&self, config: &Path, args: &[&str], why: &str) {
        let (code, text) = self.key_copy(config, args);
        assert_eq!(code, Some(1), "{args:?}: {text}");
        assert!(text.contains(why), "{args:?}: wanted `{why}`: {text}");
    }

    /// `nerofs status` says `needle`, soon.
    fn status_says(&self, needle: &str) {
        let mut last = String::new();
        let deadline = Instant::now() + SOON;
        while !last.contains(needle) {
            assert!(Instant::now() < deadline, "wanted `{needle}`: {last}");
            std::thread::sleep(Duration::from_millis(50));
            last = self.nerofs("status").1;
        }
    }

    /// What `nerofs-backup` does with the stopped dataset `tank`. Returns the keys that it needs.
    fn back_up(&self, config: &Path, name: &str) -> String {
        let report = self.key_copy_ok(config, &["save", "--dataset", "tank"]);
        let line = report.lines().find(|l| l.starts_with("{\"keys\":"));
        let line = line.unwrap_or_else(|| panic!("no report in {report}"));
        let (keys, _) = line[8..].split_once(",\"root_key_checked\":").unwrap();
        std::fs::create_dir(self.path(name)).unwrap();
        for d in ["j", "m", "d"] {
            copy_dir(&self.path(d), &self.path(&format!("{name}/{d}")));
        }
        std::fs::remove_dir_all(self.path(&format!("{name}/m/keystore"))).unwrap();
        keys.to_owned()
    }

    /// What `nerofs-backup restore` does before the keys.
    fn unpack(&self, name: &str, keys: &str) {
        for d in ["j", "m", "d"] {
            let _ = std::fs::remove_dir_all(self.path(d));
            copy_dir(&self.path(&format!("{name}/{d}")), &self.path(d));
        }
        write_private(&self.path("m/restore-unfinished"), keys);
    }

    /// The key holder of another machine, on which the root key was put back.
    fn new_machine(&self) {
        std::fs::remove_dir_all(self.path("holder")).unwrap();
    }
}

fn write_private(path: &Path, text: &str) {
    let mut options = File::options();
    let mut f = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

const RESTORE: [&str; 3] = ["restore", "--dataset", "tank"];

#[test]
fn a_place_for_key_copies_is_prepared_used_and_tried_with_the_root_key() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();

    // Without one the dataset works, and says what is missing.
    let config = lab.config("", &SEALED_OBJECT.concat(), &[DISK, ADMIN].concat());
    let (code, text) = lab.run(&["check", "--config", config.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("copy_dir"), "{text}");
    let s = lab.start(&config);
    lab.status_says("there is no copy of its keys");
    s.term();
    lab.key_copy_refused(&config, &["prepare"], "has no copy_dir");
    lab.key_copy_refused(&config, &["save", "--dataset", "tank"], "copy_dir");

    // The same file system as the dataset.
    let near = format!("{DISK}copy_dir = \"@/near\"\n");
    let near = lab.config("", &SEALED_OBJECT.concat(), &near);
    lab.key_copy_refused(&near, &["prepare"], "is not there");
    let mut dir = std::fs::DirBuilder::new();
    dir.mode(0o700).create(lab.path("near")).unwrap();
    lab.key_copy_refused(&near, &["prepare"], "on the same file system as");

    let tables = [&place.holder(), ADMIN].concat();
    let config = lab.config("", &SEALED_OBJECT.concat(), &tables);
    // Not prepared: it may be the empty directory of a disk that is not mounted.
    let (_, text) = lab.run(&["check", "--config", config.to_str().unwrap()]);
    assert!(text.contains("is not prepared"), "{text}");
    let s = lab.start(&config);
    lab.status_says(ALERT);
    lab.status_says("is not prepared yet");
    lab.key_copy_refused(&config, &["prepare"], "Stop the server first");
    s.term();
    assert!(place.copies().is_empty());

    lab.key_copy_ok(&config, &["prepare"]);
    lab.key_copy_refused(&config, &["prepare"], "--take-over");
    let s = lab.start(&config);
    lab.status_says("nobody has shown that a copy of the root key exists elsewhere");
    assert_eq!(place.copies().len(), 1);
    assert!(!lab.nerofs("status").1.contains(ALERT));

    // Only a root key from elsewhere shows something. The server runs.
    let kek = lab.path("kek");
    let check = |file: &Path| ["check", "--kek", file.to_str().unwrap()].map(str::to_owned);
    let refused = |file: &Path, why: &str| {
        let args = check(file);
        lab.key_copy_refused(&config, &args.each_ref().map(String::as_str), why);
    };
    refused(&kek, "the file that the server uses");
    std::fs::hard_link(&kek, lab.path("link")).unwrap();
    std::os::unix::fs::symlink(&kek, lab.path("symlink")).unwrap();
    refused(&lab.path("link"), "the file that the server uses");
    refused(&lab.path("symlink"), "the file that the server uses");
    std::fs::remove_file(lab.path("link")).unwrap();
    lab.keygen("another");
    refused(&lab.path("another"), "does not open the key copy");
    assert!(!place.path().join("root-key-checked").exists());

    let elsewhere = lab.path("elsewhere");
    std::fs::copy(&kek, &elsewhere).unwrap();
    // An older root key would open an older copy: one that may be newer must open too.
    let (name, bytes) = place.copies().pop_first().unwrap();
    let mut parts: Vec<_> = name.split('-').collect();
    parts[1] = "00000000000000000099";
    let newer = place.path().join(parts.join("-"));
    std::fs::copy(place.path().join(&name), &newer).unwrap();
    File::options()
        .write(true)
        .open(&newer)
        .unwrap()
        .set_len(u64::try_from(bytes.len()).unwrap() - 1)
        .unwrap();
    refused(&elsewhere, "not one that may be newer");
    assert!(!place.path().join("root-key-checked").exists());
    std::fs::remove_file(&newer).unwrap();

    let from_input = |input: Stdio| {
        let config = config.to_str().unwrap();
        let out = command(&["key-copy", "check", "--config", config, "--kek", "-"])
            .stdin(input)
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        lab.check_output(&text);
        (out.status.code(), text)
    };
    let (code, text) = from_input(Stdio::null());
    assert!(
        code == Some(1) && text.contains("give the file itself"),
        "{text}"
    );
    let (code, text) = from_input(File::open(&kek).unwrap().into());
    assert!(
        code == Some(1) && text.contains("the file that the server uses"),
        "{text}"
    );
    let (code, text) = from_input(File::open(&elsewhere).unwrap().into());
    assert_eq!(code, Some(0), "{text}");
    assert!(place.path().join("root-key-checked").exists());
    let args = check(&elsewhere);
    lab.key_copy_ok(&config, &args.each_ref().map(String::as_str));
    s.term();
    let s = lab.start(&config);
    lab.status_says("the root key kept elsewhere opens them");
    s.term();

    // No key is readable in the place, and the dataset names nothing of it.
    let key = std::fs::read_to_string(&kek).unwrap();
    let key = key.trim_end();
    let raw: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    for data in place.copies().values() {
        let has = |k: &[u8]| data.windows(k.len()).any(|w| w == k);
        assert!(!has(&raw) && !has(key.as_bytes()));
        // Not even the key store, whose keys are wrapped.
        let store = std::fs::read(lab.path("m/keystore/keystore.nfks")).unwrap();
        assert!(!has(&store[store.len() - 32..]));
    }
}

/// The disk of the copies is away: files are served, the alert says it, and it ends by itself.
#[test]
fn without_its_disk_the_server_serves_files_and_warns() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();
    let tables = [&place.holder(), ADMIN].concat();
    let config = lab.config("", &SEALED_OBJECT.concat(), &tables);
    lab.start(&config).term();
    lab.key_copy_ok(&config, &["prepare"]);
    let mut tree = Tree::new();
    let s = lab.start(&config);
    lab.status_says("its keys are copied");
    small_work(&mut s.client(), &mut tree);
    s.term();
    let before = place.copies();

    let away = Place::new();
    let away = away.path().join("away");
    std::fs::rename(place.path(), &away).unwrap();
    let s = lab.start(&config);
    lab.status_says(ALERT);
    lab.status_says("is its disk mounted?");
    verify(&mut s.client(), &tree);
    s.term();
    // The line is gone from the configuration: that does not end the copies either.
    let without = lab.config("", &SEALED_OBJECT.concat(), &[DISK, ADMIN].concat());
    let s = lab.start(&without);
    lab.status_says(ALERT);
    s.term();
    lab.key_copy_refused(&without, &["save", "--dataset", "tank"], "copy_dir");

    std::fs::rename(&away, place.path()).unwrap();
    let s = lab.start(&config);
    lab.status_says("its keys are copied");
    assert!(!lab.nerofs("status").1.contains(ALERT));
    s.term();
    // Nothing changed in the keys, so the file was not written again.
    assert!(place.copies() == before);
}

#[test]
fn a_backup_and_a_key_copy_open_on_a_new_machine() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();
    let tables = [&place.holder(), ADMIN].concat();
    let config = lab.config("", &SEALED_OBJECT.concat(), &tables);
    let mut tree = Tree::new();
    let s = lab.start(&config);
    work(&mut s.client(), &mut tree, 1);
    s.term();
    lab.key_copy_ok(&config, &["prepare"]);
    lab.key_copy_refused(&config, &RESTORE, "its keys were not touched");
    let keys = lab.back_up(&config, "backup");
    let copies = place.copies();

    lab.new_machine();
    lab.unpack("backup", &keys);
    // Neither the server nor another offline command opens it, or makes new keys for it.
    lab.refused(&config, "nerofs-server key-copy restore");
    lab.key_copy_refused(&config, &["save", "--dataset", "tank"], "key-copy restore");
    assert!(!lab.path("m/keystore").exists());

    // Without the copy, and with another root key.
    let empty = Place::new();
    let from = empty.path().to_str().unwrap();
    let from_empty = [&RESTORE[..], &["--from", from]].concat();
    lab.key_copy_refused(&config, &from_empty, "has no key copy");
    lab.keygen("another");
    std::fs::rename(lab.path("kek"), lab.path("right")).unwrap();
    std::fs::rename(lab.path("another"), lab.path("kek")).unwrap();
    lab.key_copy_refused(&config, &RESTORE, "does not open the key copy");
    std::fs::rename(lab.path("right"), lab.path("kek")).unwrap();
    let _ = std::fs::remove_dir_all(lab.path("holder"));
    lab.refused(&config, "nerofs-server key-copy restore");

    let report = lab.key_copy_ok(&config, &RESTORE);
    assert!(report.contains(&keys), "{report}");
    assert!(!lab.path("m/restore-unfinished").exists());
    lab.key_copy_refused(&config, &RESTORE, "its keys were not touched");

    // The original may still be in use somewhere, so its copy is left alone until somebody says so.
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    small_work(&mut s.client(), &mut tree);
    lab.status_says(ALERT);
    s.term();
    assert!(place.copies() == copies);
    lab.key_copy_refused(&config, &["prepare"], "--take-over");
    lab.key_copy_ok(&config, &["prepare", "--take-over"]);
    let s = lab.start(&config);
    lab.status_says("its keys are copied");
    verify(&mut s.client(), &tree);
    s.term();
    assert_no_plaintext(&lab);
}

/// Whatever moment it is stopped at, the next start refuses the dataset, and the same command ends it.
#[test]
fn an_interrupted_restore_of_the_keys_is_repeated() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();
    let config = lab.config("", &SEALED_OBJECT.concat(), &place.holder());
    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    // What is in the journal only is replayed by the restore.
    s.kill();
    lab.key_copy_ok(&config, &["prepare"]);
    let keys = lab.back_up(&config, "backup");
    let note = lab.path("m/restore-unfinished");
    let path = config.to_str().unwrap();
    let mut killed = 0;
    let mut wait = Duration::ZERO;
    'machines: loop {
        lab.new_machine();
        lab.unpack("backup", &keys);
        // Several times on the same machine, so that one meets what the other left.
        for _ in 0..3 {
            let mut child =
                command(&["key-copy", "restore", "--config", path, "--dataset", "tank"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
            std::thread::sleep(wait);
            let _ = child.kill();
            let ended = child.wait().unwrap();
            if ended.success() {
                assert!(!note.exists());
                break 'machines;
            }
            assert_eq!(ended.code(), None, "it failed after {wait:?}");
            killed += 1;
            wait += Duration::from_millis(2);
            if !note.exists() {
                // It was done and only had to end; once more, it would rightly be refused.
                break;
            }
            lab.refused(&config, "nerofs-server key-copy restore");
        }
        if note.exists() {
            lab.key_copy_ok(&config, &RESTORE);
        }
        let s = lab.start(&config);
        verify(&mut s.client(), &tree);
        s.term();
        assert!(wait < SOON, "it never ends");
    }
    eprintln!("killed {killed} times");
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

#[test]
fn giving_up_ends_the_copies_of_one_dataset() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();
    let second = "[[dataset]]\nname = \"two\"\njournal_dir = \"@/2j\"\nmetadata_dir = \"@/2m\"\ndata_dir = \"@/2d\"\n";
    let second = [&[second], &SEALED_OBJECT[..]].concat().concat();
    let tables = [&second, &place.holder(), ADMIN].concat();
    let config = lab.config("", &SEALED_OBJECT.concat(), &tables);
    lab.start(&config).term();
    lab.key_copy_ok(&config, &["prepare"]);
    let s = lab.start(&config);
    wait_until("both copies", || place.copies().len() == 2);
    s.term();

    let id = std::fs::read_to_string(lab.path("m/dataset-id")).unwrap();
    let other = std::fs::read_to_string(lab.path("2m/dataset-id")).unwrap();
    let give_up = |id| ["give-up", "--dataset", "tank", "--id", id];
    lab.key_copy_refused(&config, &give_up(other.trim()), "nothing was changed");
    let text = lab.key_copy_ok(&config, &give_up(id.trim()));
    assert!(text.contains("a key copy that you still have"), "{text}");
    for name in place.copies().keys() {
        std::fs::remove_file(place.path().join(name)).unwrap();
    }
    let s = lab.start(&config);
    lab.status_says("the copies of its keys were given up");
    wait_until("the copy of the other", || !place.copies().is_empty());
    s.term();
    let copies = place.copies();
    assert!(copies.len() == 1 && copies.keys().all(|n| n.starts_with(other.trim())));
    lab.key_copy_refused(&config, &["save", "--dataset", "tank"], "were given up");
    lab.key_copy_ok(&config, &["save", "--dataset", "two"]);

    // One dataset comes back from a backup. The keys of the other are not touched.
    lab.key_copy_ok(&config, &["prepare", "--take-over"]);
    let keys = lab.back_up(&config, "backup");
    lab.unpack("backup", &keys);
    lab.key_copy_ok(&config, &RESTORE);
    let s = lab.start(&config);
    lab.status_says(ALERT);
    lab.status_says("its keys are copied");
    let (_, text) = lab.nerofs("status");
    assert_eq!(text.matches("its keys are copied").count(), 1, "{text}");
    s.term();
}

/// A dataset from an older backup meets objects in the store that it made after that backup. It must
/// neither take them for its own nor leave them in the way of what it writes now.
#[test]
fn a_restored_dataset_meets_its_own_newer_objects_in_the_store() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();
    let s3 = S3::start();
    let tables = place.holder() + &s3.table(&lab, "vault");
    let far = "s3 = \"far\"\ndrain_interval_secs = 1\n";
    let config = lab.config("", &[OBJECT, SEALED, far, NO_GC].concat(), &tables);
    let uploaded = "S3 copy is up to date";
    let mut tree = Tree::new();
    let mut s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.wait_for(uploaded);
    s.term();
    lab.key_copy_ok(&config, &["prepare"]);
    let keys = lab.back_up(&config, "backup");
    let old = tree.clone();

    // Other data after the backup, in packs with the numbers that the restored dataset will use too.
    let mut s = lab.start(&config);
    let bytes = s3.bucket.bytes();
    work(&mut s.client(), &mut tree, 1);
    s.wait_for(uploaded);
    wait_until("the newer objects", || s3.bucket.bytes() > bytes + 5 * MIB);
    s.term();
    let newer = s3.bucket.count();

    lab.new_machine();
    lab.unpack("backup", &keys);
    lab.key_copy_ok(&config, &RESTORE);
    let mut tree = old;
    let mut s = lab.start(&config);
    let mut c = s.client();
    verify(&mut c, &tree);
    work(&mut c, &mut tree, 2);
    s.wait_for(uploaded);
    wait_until("the new uploads", || s3.bucket.count() > newer);
    verify(&mut c, &tree);
    s.term();
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();

    // The store alone has every file as it is now.
    for pack in lab.dataset_files("").keys() {
        if pack.starts_with(lab.path("d")) && pack.extension().is_some_and(|e| e == "nfpk") {
            std::fs::remove_file(pack).unwrap();
        }
    }
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    s.term();
}

/// Every file below `dir`.
fn files_below(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                out.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

/// The real tool and the real server: backup, drill beside the running server, and a new machine.
#[test]
fn the_backup_tool_saves_proves_and_restores_an_encrypted_dataset() {
    if rustix::process::geteuid().is_root() {
        eprintln!("SKIPPED: the drill wants another user for the server than root");
        return;
    }
    let lab = Lab::new();
    lab.keygen("kek");
    let place = Place::new();
    let tables = [&place.holder(), ADMIN].concat();
    let config = lab.config("", &SEALED_OBJECT.concat(), &tables);
    let path = config.to_str().unwrap();
    let server = env!("CARGO_BIN_EXE_nerofs-server");
    let work = lab.dir.path().to_str().unwrap();
    let to = lab.path("backups");
    std::fs::create_dir(&to).unwrap();
    let to = to.to_str().unwrap();
    let create = [
        "create",
        "--to",
        to,
        "--config",
        path,
        "--server",
        server,
        "--workdir",
        work,
    ];

    let mut tree = Tree::new();
    let s = lab.start(&config);
    small_work(&mut s.client(), &mut tree);
    s.term();
    // No place yet, so there is no backup, not even a part of one.
    let (code, text) = backup_tool(&create);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("there is no good copy of its keys"), "{text}");
    let left = std::fs::read_dir(to).unwrap();
    let left: Vec<_> = left.map(|e| e.unwrap().file_name()).collect();
    // The lock stays for the next one who asks.
    assert_eq!(left, [".nerofs-lock"]);
    lab.key_copy_ok(&config, &["prepare"]);
    let (code, text) = backup_tool(&create);
    assert_eq!(code, Some(0), "{text}");
    let mut backups = std::fs::read_dir(to).unwrap().map(|e| e.unwrap().path());
    let backup = backups.find(|p| !p.ends_with(".nerofs-lock")).unwrap();
    let from = backup.to_str().unwrap();

    // The server runs, and its key holder is not touched by a drill.
    let s = lab.start(&config);
    lab.status_says("its keys are copied");
    let before = (files_below(&lab.path("holder")), place.copies());
    let drill = [
        "drill",
        "--from",
        from,
        "--server",
        server,
        "--workdir",
        work,
    ];
    let (code, text) = backup_tool(&drill);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("it does not count yet"), "{text}");
    std::fs::copy(lab.path("kek"), lab.path("elsewhere")).unwrap();
    let elsewhere = lab.path("elsewhere");
    lab.key_copy_ok(&config, &["check", "--kek", elsewhere.to_str().unwrap()]);
    let (code, text) = backup_tool(&drill);
    assert_eq!(code, Some(0), "{text}");
    assert!((files_below(&lab.path("holder")), place.copies()) == before);
    s.term();

    // Neither disk has anything readable, nor the root key.
    let key = std::fs::read_to_string(lab.path("kek")).unwrap();
    let stored = files_below(&backup)
        .into_iter()
        .chain(files_below(place.path()));
    for (file, data) in stored {
        for mark in [NAME_MARK, DATA_MARK, key.trim_end()] {
            let has = data.windows(mark.len()).any(|w| w == mark.as_bytes());
            assert!(!has, "{} is readable", file.display());
        }
    }

    // The machine is gone. A drill works without its key holder, and so does a restore.
    lab.new_machine();
    empty_dirs(&lab);
    let (code, text) = backup_tool(&drill);
    assert_eq!(code, Some(0), "{text}");
    let restore = [
        "restore", "--from", from, "--config", path, "--server", server,
    ];
    let (code, text) = backup_tool(&restore);
    assert_eq!(code, Some(1), "{text}");
    let (code, text) = backup_tool(&[&restore[..], &["--original-is-gone"]].concat());
    assert_eq!(code, Some(0), "{text}");
    lab.key_copy_ok(&config, &["prepare", "--take-over"]);
    let s = lab.start(&config);
    verify(&mut s.client(), &tree);
    lab.status_says("its keys are copied");
    s.term();
}
