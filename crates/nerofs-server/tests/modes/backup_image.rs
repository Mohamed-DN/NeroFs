// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Images of a running dataset for a backup (`plan/phase-3/WP-3-LIVE-BACKUP.md`), made by the real
//! server and opened as datasets of their own.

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
