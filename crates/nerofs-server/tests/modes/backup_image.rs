// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Images of a running dataset for a backup (`plan/phase-3/WP-3-LIVE-BACKUP.md`), made by the real
//! server and opened as datasets of their own.

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;

use super::*;

/// A directory for key copies on another file system than the temporary directory.
fn copy_place() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(PermissionsExt::from_mode(0o700))
        .tempdir_in("/dev/shm")
        .unwrap()
}

fn nerofs(lab: &Lab, line: &str) -> String {
    let (code, text) = lab.nerofs(line);
    assert_eq!(code, Some(0), "{line}: {text}");
    text
}

/// Makes an image and returns what the server says about it.
fn make(lab: &Lab) -> Value {
    let text = nerofs(lab, "backup-image make tank --output json");
    let job: Value = serde_json::from_str(&text).unwrap();
    job["result"]["image"].clone()
}

fn text<'a>(image: &'a Value, key: &str) -> &'a str {
    image[key].as_str().unwrap()
}

/// Puts the three directories of the image where the dataset `tag` of a configuration has its own.
fn take_out(lab: &Lab, image: &Value, tag: &str) {
    for (part, d) in [
        ("journal_dir", "j"),
        ("metadata_dir", "m"),
        ("data_dir", "d"),
    ] {
        copy_dir(
            Path::new(text(image, part)),
            &lab.path(&format!("{tag}{d}")),
        );
    }
}

/// `verify-copy` on the dataset `tag`, as a backup drill does it.
fn verify_copy(lab: &Lab, config: &Path) {
    let all = std::fs::read_to_string(config).unwrap();
    let from = all.find("[[export]]").unwrap();
    let to = all[from..]
        .find("[[key_holder]]")
        .map_or(all.len(), |at| from + at);
    let offline = lab.path("offline.toml");
    std::fs::write(&offline, [&all[..from], &all[to..]].concat()).unwrap();
    let (code, out) = lab.run(&["verify-copy", "--config", offline.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains(" 0 damaged"), "{out}");
}

/// Changes and deletes what the image has.
fn change_everything(c: &mut Client, tree: &Tree) {
    for (path, content) in tree {
        if content.is_some() {
            c.remove(path);
        }
    }
    let fh = c.create("later");
    c.write(&fh, 0, &noise(99, MIB), true);
}

#[test]
fn an_image_opens_with_what_was_there_when_it_was_made() {
    let lab = Lab::new();
    let dataset = [OBJECT, PLAIN].concat();
    let config = lab.config("", &dataset, ADMIN);
    let mut tree = Tree::new();
    let s = lab.start(&config);
    let mut c = s.client();
    small_work(&mut c, &mut tree);
    let first = make(&lab);
    let image = make(&lab);
    assert!(
        !Path::new(text(&first, "data_dir")).exists(),
        "one image per dataset"
    );
    let id = text(&image, "id");
    assert_eq!(id.len(), 32);
    assert_eq!(image.get("keys"), None);
    assert!(image["packs"].as_u64().unwrap() > 0);
    change_everything(&mut c, &tree);
    nerofs(&lab, "snapshot create tank after");
    take_out(&lab, &image, "img");

    let other = "0".repeat(32);
    let (code, out) = lab.nerofs(&format!("backup-image release tank {other}"));
    assert_eq!(code, Some(1), "{out}");
    nerofs(&lab, &format!("backup-image release tank {id}"));
    assert!(!Path::new(text(&image, "data_dir")).exists());
    nerofs(&lab, &format!("backup-image release tank {id}"));
    // The next start removes what nobody released.
    let left = make(&lab);
    drop(c);
    s.term();
    let s = lab.start(&config);
    assert!(!Path::new(text(&left, "data_dir")).exists());
    assert!(!Path::new(text(&left, "metadata_dir")).exists());
    s.term();

    let copy = lab.config("img", &dataset, "");
    verify_copy(&lab, &copy);
    let s = lab.start(&copy);
    verify(&mut s.client(), &tree);
    s.term();
}

/// An image that a killed server or a copy of the whole directories has left is no damage and no other dataset.
#[test]
fn an_image_that_was_left_troubles_no_command() {
    let lab = Lab::new();
    let dataset = [OBJECT, PLAIN].concat();
    let config = lab.config("", &dataset, ADMIN);
    let mut tree = Tree::new();
    let s = lab.start(&config);
    let mut c = s.client();
    small_work(&mut c, &mut tree);
    let image = make(&lab);
    let check = |config: &Path| {
        let (code, out) = lab.run(&["check", "--config", config.to_str().unwrap()]);
        assert_eq!(code, Some(0), "{out}");
        out.contains("a backup image is there")
    };
    assert!(check(&config), "beside the running server");
    drop(c);
    s.kill();
    for dir in ["j", "m", "d"] {
        copy_dir(&lab.path(dir), &lab.path(&format!("all{dir}")));
    }
    assert!(check(&config));
    // Whoever copied the three directories as they are has the image in them.
    let copy = lab.config("all", &dataset, "");
    assert!(check(&copy));
    verify_copy(&lab, &copy);
    assert!(lab.path("alld/.backup-image").exists(), "it only reads");
    let s = lab.start(&copy);
    assert!(!lab.path("alld/.backup-image").exists() && !lab.path("allm/backup-image").exists());
    verify(&mut s.client(), &tree);
    s.term();
    assert!(!check(&copy));
    assert!(Path::new(text(&image, "data_dir")).exists());
}

#[test]
fn an_image_of_an_encrypted_dataset_opens_with_the_key_copy() {
    let lab = Lab::new();
    lab.keygen("kek");
    let place = copy_place();
    let holder = format!("{DISK}copy_dir = {:?}\n", place.path());
    let dataset = [OBJECT, SEALED].concat();
    let config = lab.config("", &dataset, &[&holder, ADMIN].concat());
    let (code, out) = lab.run(&["key-copy", "prepare", "--config", config.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{out}");
    let mut tree = Tree::new();
    let s = lab.start(&config);
    let mut c = s.client();
    small_work(&mut c, &mut tree);
    let image = make(&lab);
    let keys = &image["keys"];
    for key in ["dataset_id", "epoch", "hash", "live", "erased"] {
        assert!(!keys[key].is_null(), "{image}");
    }
    assert_eq!(image.get("root_key_checked"), Some(&Value::Null));
    assert!(
        !Path::new(text(&image, "metadata_dir"))
            .join("keystore")
            .exists()
    );
    assert!(
        !Path::new(text(&image, "metadata_dir"))
            .join("nfs-handle-keys")
            .exists()
    );
    change_everything(&mut c, &tree);
    take_out(&lab, &image, "img");
    drop(c);
    s.term();

    // As a restore does it, on a machine whose key holder is new.
    let holder = holder.replace("@/holder", "@/holder2");
    let copy = lab.config("img", &dataset, &holder);
    let note = lab.path("imgm/restore-unfinished");
    let mut options = std::fs::File::options();
    let mut f = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(note)
        .unwrap();
    f.write_all(keys.to_string().as_bytes()).unwrap();
    drop(f);
    let at = copy.to_str().unwrap();
    let (code, out) = lab.run(&["key-copy", "restore", "--config", at, "--dataset", "tank"]);
    assert_eq!(code, Some(0), "{out}");
    verify_copy(&lab, &copy);
    let s = lab.start(&copy);
    verify(&mut s.client(), &tree);
    s.term();
}

#[test]
fn without_a_place_for_key_copies_there_is_no_image() {
    let lab = Lab::new();
    lab.keygen("kek");
    let config = lab.config("", &[OBJECT, SEALED].concat(), &[DISK, ADMIN].concat());
    let s = lab.start(&config);
    let (code, out) = lab.nerofs("backup-image make tank");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("there is no copy of its keys"), "{out}");
    assert!(!lab.path("d/.backup-image").exists());
    s.term();
}

/// Every image leaves a line for its start and its end, and so does each release.
#[test]
fn images_leave_their_lines_in_the_audit_log() {
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN].concat(), ADMIN);
    let mut s = lab.start(&config);
    small_work(&mut s.client(), &mut Tree::new());
    let image = make(&lab);
    let id = text(&image, "id");
    nerofs(&lab, &format!("backup-image release tank {id}"));
    for action in ["backup_image", "backup_image_release"] {
        for event in ["admin_started", "admin_done"] {
            let line = s.wait_for(event);
            let whole = |w: &str| w.trim_matches(['"', ',']) == format!("action={action}");
            assert!(
                line.split(' ').any(whole) || line.contains(&format!("action=\"{action}\"")),
                "{line}"
            );
        }
    }
    s.term();
}

/// The packs of a dataset, by age.
fn packs_of(lab: &Lab) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(lab.path("d")).unwrap();
    let mut packs: Vec<_> = entries.map(|e| e.unwrap().path()).collect();
    packs.retain(|p| p.extension().is_some_and(|e| e == "nfpk"));
    packs.sort();
    packs
}

/// A pack that is gone, and one that is damaged: a dataset that cannot be copied as a whole says so and goes on, one
/// with damage has its backup, and that says so too.
#[test]
fn an_image_is_whole_or_says_what_it_lacks() {
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN].concat(), ADMIN);
    for n in 0..3 {
        // Each start and stop closes a pack.
        let s = lab.start(&config);
        let mut c = s.client();
        let fh = c.create(&format!("f{n}"));
        c.write(&fh, 0, &noise(n, 200_000), true);
        drop(c);
        s.term();
    }
    let packs = packs_of(&lab);
    assert!(packs.len() >= 3, "{packs:?}");
    let pack = &packs[0];
    let content = std::fs::read(pack).unwrap();

    std::fs::remove_file(pack).unwrap();
    let s = lab.start(&config);
    let (code, out) = lab.nerofs("backup-image make tank");
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("is missing") && out.contains("out of its share"),
        "{out}"
    );
    assert!(!lab.path("d/.backup-image").exists());
    let mut c = s.client();
    let fh = c.create("after");
    c.write(&fh, 0, b"after", true);
    drop(c);
    s.term();

    let mut damaged = content;
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    std::fs::write(pack, damaged).unwrap();
    let mut s = lab.start(&config);
    nerofs(&lab, "scrub start tank");
    s.wait_for("scrub finding");
    let image = make(&lab);
    assert!(image["damaged_chunks"].as_u64().unwrap() > 0, "{image}");
    let out = nerofs(&lab, "backup-image make tank");
    assert!(out.contains("Keep the older backups"), "{out}");
    s.term();
}

/// A dataset with everything on one small disk, and an image that holds what was deleted: it goes, and nobody who writes
/// is refused before.
#[test]
#[ignore = "needs root, to mount a small file system"]
fn on_a_full_disk_the_image_goes_before_a_write_is_refused() {
    let lab = Lab::new();
    let disk = SmallDisk::mount(lab.path("small"), "400m");
    let gc = "gc_interval_secs = 1\ngc_grace_secs = 0\n";
    let config = lab.config("", &[OBJECT, PLAIN, gc].concat(), ADMIN);
    let mut text = std::fs::read_to_string(&config).unwrap();
    for (key, d) in [
        ("journal_dir", "j"),
        ("metadata_dir", "m"),
        ("data_dir", "d"),
    ] {
        let line = |at: &Path| format!("{key} = \"{}/{d}\"", at.display());
        let (from, to) = (line(lab.dir.path()), line(&disk.0));
        assert!(text.contains(&from), "{text}");
        text = text.replace(&from, &to);
    }
    std::fs::write(&config, text).unwrap();
    let s = lab.start(&config);
    let mut c = s.client();
    let old = c.create("old");
    c.write(&old, 0, &noise(1, 120 * MIB), true);
    let image = make(&lab);
    c.remove("old");
    let new = c.create("new");
    let there = || Path::new(self::text(&image, "data_dir")).exists();
    let (mut n, mut after) = (0_u64, 0);
    // Some more when it has gone, which its room allows.
    while after < 20 {
        let status = c.try_write(&new, n << 20, &noise(100 + n, MIB), true);
        assert_eq!(status, OK, "after {n} MiB, the image is there: {}", there());
        n += 1;
        after += u64::from(!there());
        assert!(n < 400, "the image was never in the way");
    }
    assert!(n > 100, "it went after {n} MiB");
    assert!(s.output().contains("backup image removed"));
    drop(c);
    s.term();
}

/// The files that a client was told about. What it was doing when the server went is in neither.
#[derive(Default)]
struct Told {
    there: Tree,
    gone: Vec<String>,
}

/// SIGKILL again and again while images are made in a loop and two clients write and delete.
#[test]
fn no_kill_while_images_are_made_costs_anything() {
    let lab = Lab::new();
    let dataset = [OBJECT, PLAIN].concat();
    let config = lab.config("", &dataset, ADMIN);
    let told = [Mutex::new(Told::default()), Mutex::new(Told::default())];
    let (mut unfinished, mut made) = (0, 0);
    for round in 0..10_u64 {
        let s = lab.start(&config);
        for base in ["m/backup-image", "d/.backup-image"] {
            let left = std::fs::read_dir(lab.path(base)).map(|d| d.flatten().collect::<Vec<_>>());
            assert!(left.is_err(), "{base} in round {round}: {left:?}");
        }
        let mut c = s.client();
        for told in &told {
            let told = lock(told);
            for (path, want) in &told.there {
                let fh = c.find(path).unwrap_or_default();
                assert!(Some(c.read_all(&fh)) == *want, "{path} in round {round}");
            }
            for path in &told.gone {
                assert!(c.find(path).is_none(), "{path} came back");
            }
        }
        drop(c);
        let killed = AtomicBool::new(false);
        let mut clients = [s.client(), s.client()];
        std::thread::scope(|scope| {
            let writers: Vec<_> = clients
                .iter_mut()
                .zip(&told)
                .enumerate()
                .map(|(who, (c, told))| {
                    scope.spawn(move || {
                        // Ends with the connection.
                        for n in 0..u64::MAX {
                            let path = format!("w{who}-{round}-{n}");
                            let data = noise(round * 1000 + n, 70_000);
                            let fh = c.create(&path);
                            c.write(&fh, 0, &data, true);
                            let mut now = lock(told);
                            now.there.insert(path, Some(data));
                            if n % 3 != 2 {
                                continue;
                            }
                            let (old, _) = now.there.pop_first().unwrap();
                            drop(now);
                            c.remove(&old);
                            lock(told).gone.push(old);
                        }
                    })
                })
                .collect();
            let maker = scope.spawn(|| {
                let mut made = 0;
                while !killed.load(Ordering::SeqCst) {
                    made += usize::from(lab.nerofs("backup-image make tank").0 == Some(0));
                }
                made
            });
            std::thread::sleep(Duration::from_millis(150 + round * 40));
            // In the middle of one, at another place each time.
            let journals = || {
                let images = std::fs::read_dir(lab.path("m/backup-image")).ok()?;
                let dir = images.flatten().next()?.path().join("journal");
                Some(std::fs::read_dir(dir).ok()?.count())
            };
            let until = Instant::now() + Duration::from_secs(5);
            while journals() != Some(0) && Instant::now() < until {
                std::thread::yield_now();
            }
            std::thread::sleep(Duration::from_micros(round * 300));
            for writer in &writers {
                assert!(!writer.is_finished(), "a client ended before the kill");
            }
            killed.store(true, Ordering::SeqCst);
            s.kill();
            unfinished += usize::from(journals() == Some(0));
            for writer in writers {
                assert!(writer.join().is_err(), "it ends only with the server");
            }
            made += maker.join().unwrap();
        });
    }
    let files: usize = told.iter().map(|t| lock(t).there.len()).sum();
    println!("{unfinished} of 10 kills in the middle of an image, {made} images, {files} files");
    assert!(unfinished >= 2 && made >= 2 && files >= 40);

    // And the image after all that opens too.
    let s = lab.start(&config);
    take_out(&lab, &make(&lab), "img");
    s.term();
    let copy = lab.config("img", &dataset, "");
    verify_copy(&lab, &copy);
}
