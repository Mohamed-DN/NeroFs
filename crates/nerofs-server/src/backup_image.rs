// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The directories of backup images (`plan/phase-3/WP-3-LIVE-BACKUP.md` §2): where they are, the small
//! files in them, the room they need and when they go. What is inside comes from [`nerofs_vfs::vfs`].
//!
//! All that is ever removed lies in `metadata_dir/backup-image/<id>` and `data_dir/.backup-image/<id>`,
//! and no link is followed on the way.

use std::collections::BTreeSet;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nerofs_core::config::DatasetConfig;
use nerofs_core::rand::{OsRng, Rng as _};
use nerofs_core::space::HostRoom;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_metadata::redb_engine;
use nerofs_nfs::secure_file::{create_private_file, read_private_file};

use crate::datasets::{DATA_MARKED_FILE, DATA_OWNER_FILE, DATASET_ID_FILE};
use crate::storage::{self, exists, io, sync_directory};

/// In `metadata_dir`.
pub(crate) const METADATA_BASE: &str = "backup-image";
/// In `data_dir`.
pub(crate) const DATA_BASE: &str = ".backup-image";
/// After so long nobody is still reading one.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// The small files have one line or two.
const MAX_SMALL: u64 = 4096;

/// Where the parts of one image are.
#[derive(Debug, Clone)]
pub(crate) struct Dirs {
    pub(crate) metadata: PathBuf,
    pub(crate) journal: PathBuf,
    pub(crate) data: PathBuf,
}

/// The room on the file system of a path.
type Look = fn(&Path) -> Result<HostRoom>;

fn host_room(dir: &Path) -> Result<HostRoom> {
    let fs = rustix::fs::statvfs(dir).map_err(|e| io("cannot inspect", dir, e.into()))?;
    Ok(HostRoom {
        total_bytes: fs.f_blocks.saturating_mul(fs.f_frsize),
        avail_bytes: fs.f_bavail.saturating_mul(fs.f_frsize),
        block_bytes: fs.f_frsize,
        total_files: u64::MAX,
        avail_files: u64::MAX,
        device: 0,
    })
}

/// Less than this free and no image stays: a little more than the reserve, so that it goes before people are
/// refused.
fn floor(room: &HostRoom) -> u64 {
    room.reserve_bytes() + room.reserve_bytes() / 4
}

#[derive(Debug, Default)]
struct State {
    /// The one that is being made: nothing but its maker removes it.
    making: Option<String>,
    /// The finished one, and since when.
    made: Option<(String, Instant)>,
}

/// The images of one dataset. There is at most one.
#[derive(Debug)]
pub(crate) struct Images {
    dataset: String,
    metadata_dir: PathBuf,
    data_dir: PathBuf,
    state: Mutex<State>,
    look: Look,
    keep: Duration,
}

/// What [`Images::release`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Released {
    Removed,
    /// There is none.
    Gone,
    /// There is one with another id.
    Other,
}

/// An image that is being made. Unless it is [`Making::finish`]ed, it is removed when this is dropped.
#[derive(Debug)]
pub(crate) struct Making<'a> {
    images: &'a Images,
    pub(crate) id: String,
    pub(crate) dirs: Dirs,
    finished: bool,
}

fn is_id(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `base` is there. A link or a file in its place is refused: nothing is done through it.
fn base_there(base: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(base) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(Error::new(
            ErrorKind::InvalidConfig,
            format!(
                "{} is not a directory: move it away, NeroFS keeps backup images there",
                base.display()
            ),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io("cannot inspect", base, e)),
    }
}

/// The images in `base`. Whatever else is there is not ours to remove.
fn ids_in(base: &Path) -> Result<Vec<String>> {
    if !base_there(base)? {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(base).map_err(|e| io("cannot list", base, e))? {
        let entry = entry.map_err(|e| io("cannot list", base, e))?;
        match entry.file_name().into_string() {
            Ok(name) if is_id(&name) => ids.push(name),
            _ => tracing::warn!(
                path = %entry.path().display(),
                "does not belong to a backup image and is left alone"
            ),
        }
    }
    Ok(ids)
}

/// Removes image `id` from `base`, and then the base if that was the last thing in it.
fn remove_in(base: &Path, id: &str) -> Result<()> {
    if !base_there(base)? {
        return Ok(());
    }
    let path = base.join(id);
    let gone = match std::fs::symlink_metadata(&path) {
        // It follows no link, also not one that takes the place of a directory meanwhile.
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(&path),
        Ok(_) => std::fs::remove_file(&path),
        Err(e) => Err(e),
    };
    match gone {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io("cannot remove", &path, e)),
    }
    sync_directory(base)?;
    remove_base(base)
}

/// Removes `base` if there is nothing in it.
fn remove_base(base: &Path) -> Result<()> {
    // Removes no link and no file, and fails while something is in it.
    if std::fs::remove_dir(base).is_ok()
        && let Some(parent) = base.parent()
    {
        sync_directory(parent)?;
    }
    Ok(())
}

fn make_dir(dir: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| io("cannot create directory", dir, e))
}

fn make_base(base: &Path) -> Result<()> {
    if !base_there(base)? {
        make_dir(base)?;
        if let Some(parent) = base.parent() {
            sync_directory(parent)?;
        }
    }
    Ok(())
}

/// Copies `name` from `from` to `to`, if it is there or has to be.
fn copy_small(from: &Path, to: &Path, name: &str, needed: bool) -> Result<()> {
    let path = from.join(name);
    if !needed && !exists(&path)? {
        return Ok(());
    }
    let text = read_private_file(&path, MAX_SMALL)?;
    // The one who makes the image may have put it there already.
    create_private_file(&to.join(name), text.as_bytes())?;
    Ok(())
}

impl Images {
    pub(crate) fn new(cfg: &DatasetConfig) -> Self {
        Self {
            dataset: cfg.name.clone(),
            metadata_dir: cfg.metadata_dir.clone(),
            data_dir: cfg.data_dir.clone(),
            state: Mutex::default(),
            look: host_room,
            keep: KEEP,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bases(&self) -> [PathBuf; 2] {
        [
            self.metadata_dir.join(METADATA_BASE),
            self.data_dir.join(DATA_BASE),
        ]
    }

    fn dirs(&self, id: &str) -> Dirs {
        let [metadata, data] = self.bases();
        Dirs {
            metadata: metadata.join(id).join("metadata"),
            journal: metadata.join(id).join("journal"),
            data: data.join(id),
        }
    }

    /// The images of which something is on a disk.
    fn on_disk(&self) -> Result<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        for base in self.bases() {
            ids.extend(ids_in(&base)?);
        }
        Ok(ids)
    }

    /// What `nerofs-server check` says about it, also beside a running server.
    pub(crate) fn note(&self) -> Option<String> {
        let said = match self.on_disk() {
            Ok(ids) if ids.is_empty() => return None,
            Ok(_) => format!(
                "a backup image is there, in {} and {}. The backup removes it, or else the next start of the server",
                self.bases()[0].display(),
                self.bases()[1].display()
            ),
            Err(e) => e.message().to_owned(),
        };
        Some(format!("dataset \"{}\": {said}", self.dataset))
    }

    /// Removes what there is of image `id`. After an error or a cut the rest is found again.
    fn remove(&self, id: &str) -> Result<()> {
        let [metadata, data] = self.bases();
        let first = remove_in(&data, id);
        remove_in(&metadata, id).and(first)
    }

    fn clear_locked(&self, state: &mut State) -> Result<()> {
        for id in self.on_disk()? {
            self.remove(&id)?;
            tracing::info!(dataset = %self.dataset, id, "backup image removed");
        }
        // A cut may have left them empty.
        for base in self.bases() {
            remove_base(&base)?;
        }
        state.made = None;
        Ok(())
    }

    /// Removes every image: at a start, before the dataset is served.
    pub(crate) fn clear(&self) -> Result<()> {
        self.clear_locked(&mut self.state())
    }

    /// Removes the old image and makes the empty directories of a new one.
    pub(crate) fn begin(&self) -> Result<Making<'_>> {
        let mut state = self.state();
        if state.making.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "another backup image of this dataset is being made",
            ));
        }
        self.clear_locked(&mut state)?;
        let id = format!("{:016x}{:016x}", OsRng.next_u64()?, OsRng.next_u64()?);
        let dirs = self.dirs(&id);
        state.making = Some(id.clone());
        let making = Making {
            images: self,
            id,
            dirs,
            finished: false,
        };
        drop(state);
        let [metadata, data] = self.bases();
        make_base(&metadata)?;
        make_base(&data)?;
        make_dir(&metadata.join(&making.id))?;
        for dir in [
            &making.dirs.metadata,
            &making.dirs.journal,
            &making.dirs.data,
        ] {
            make_dir(dir)?;
        }
        Ok(making)
    }

    /// Removes image `id` for whoever asked for it.
    pub(crate) fn release(&self, id: &str) -> Result<Released> {
        if !is_id(id) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the id of a backup image is 32 hex digits",
            ));
        }
        let mut state = self.state();
        let there = self.on_disk()?;
        if there.contains(id) && state.making.as_deref() != Some(id) {
            self.remove(id)?;
            state.made.take_if(|(made, _)| made == id);
            tracing::info!(dataset = %self.dataset, id, "backup image released");
            return Ok(Released::Removed);
        }
        Ok(if state.made.is_some() {
            Released::Other
        } else {
            Released::Gone
        })
    }

    /// Why the finished image should go now, if there is one and it should.
    fn why_it_goes(&self, state: &State) -> Option<&'static str> {
        let (_, since) = state.made.as_ref()?;
        if since.elapsed() >= self.keep {
            return Some("it is 24 hours old");
        }
        let short = |dir: &Path| (self.look)(dir).is_ok_and(|r| r.avail_bytes < floor(&r));
        if short(&self.metadata_dir) {
            Some("the metadata disk is short of room")
        } else if short(&self.data_dir) {
            Some("the data disk is short of room")
        } else {
            None
        }
    }

    /// Whether [`Self::tend`] would remove something.
    pub(crate) fn due(&self) -> bool {
        self.why_it_goes(&self.state()).is_some()
    }

    /// Removes the image if it is old, or a disk is short of room. What fails is tried again next time.
    pub(crate) fn tend(&self) {
        let mut state = self.state();
        let Some(why) = self.why_it_goes(&state) else {
            return;
        };
        let Some((id, _)) = state.made.clone() else {
            return;
        };
        match self.remove(&id) {
            Ok(()) => {
                state.made = None;
                tracing::warn!(dataset = %self.dataset, id, why, "backup image removed; a backup that reads it fails");
            }
            Err(e) => {
                tracing::warn!(dataset = %self.dataset, id, why, error = %e, "cannot remove the backup image");
            }
        }
    }

    /// Before an image: the metadata disk takes the file twice beside the reserve, and the data disk is not
    /// short.
    pub(crate) fn room_to_begin(&self) -> Result<()> {
        let file = self.metadata_dir.join(redb_engine::FILE_NAME);
        let size = std::fs::metadata(&file)
            .map_err(|e| io("cannot inspect", &file, e))?
            .len();
        let room = (self.look)(&self.metadata_dir)?;
        let wanted = floor(&room).max(room.reserve_bytes().saturating_add(size.saturating_mul(2)));
        if room.avail_bytes < wanted {
            return Err(Error::new(
                ErrorKind::NoSpace,
                format!(
                    "the metadata disk has too little room for a backup image: {} bytes are free and {wanted} are \
                     needed (twice metadata.redb beside the reserve), so {} are missing",
                    room.avail_bytes,
                    wanted - room.avail_bytes
                ),
            ));
        }
        self.room_left()
    }

    /// While an image is made.
    pub(crate) fn room_left(&self) -> Result<()> {
        for (what, dir) in [("metadata", &self.metadata_dir), ("data", &self.data_dir)] {
            let room = (self.look)(dir)?;
            if room.avail_bytes < floor(&room) {
                return Err(Error::new(
                    ErrorKind::NoSpace,
                    format!(
                        "the {what} disk is short of room: {} bytes are free and {} must stay free, so {} are missing",
                        room.avail_bytes,
                        floor(&room),
                        floor(&room) - room.avail_bytes
                    ),
                ));
            }
        }
        Ok(())
    }
}

impl Making<'_> {
    /// Puts the small files beside what is in the directories: those that the next open reads. Never
    /// `keystore`, `nfs-handle-keys` or `restore-unfinished`.
    pub(crate) fn add_small_files(&self) -> Result<()> {
        let (metadata, data) = (&self.images.metadata_dir, &self.images.data_dir);
        for (name, needed) in [
            (DATASET_ID_FILE, true),
            (storage::DATA_PLANE_FILE, true),
            (storage::REMOTE_TARGET_FILE, false),
            (DATA_MARKED_FILE, false),
        ] {
            copy_small(metadata, &self.dirs.metadata, name, needed)?;
        }
        copy_small(data, &self.dirs.data, DATA_OWNER_FILE, true)
    }

    /// Makes the image durable and keeps it.
    pub(crate) fn finish(mut self) -> Result<()> {
        let [metadata, data] = self.images.bases();
        for dir in [
            &self.dirs.metadata,
            &self.dirs.journal,
            &self.dirs.data,
            &metadata.join(&self.id),
            &metadata,
            &data,
            &self.images.metadata_dir,
            &self.images.data_dir,
        ] {
            sync_directory(dir)?;
        }
        let mut state = self.images.state();
        state.making = None;
        state.made = Some((self.id.clone(), Instant::now()));
        self.finished = true;
        Ok(())
    }
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut state = self.images.state();
        if let Err(e) = self.images.remove(&self.id) {
            tracing::warn!(
                dataset = %self.images.dataset, id = %self.id, error = %e,
                "cannot remove the unfinished backup image; the next start does"
            );
        }
        state.making = None;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    struct Lab {
        root: tempfile::TempDir,
        images: Images,
    }

    fn plenty(_: &Path) -> Result<HostRoom> {
        Ok(HostRoom {
            total_bytes: 1 << 40,
            avail_bytes: 1 << 39,
            block_bytes: 4096,
            total_files: u64::MAX,
            avail_files: u64::MAX,
            device: 0,
        })
    }

    /// Of 1 TiB the reserve is 64 MiB, so the floor is 80 MiB.
    fn tight(dir: &Path) -> Result<HostRoom> {
        Ok(HostRoom {
            avail_bytes: 79 << 20,
            ..plenty(dir)?
        })
    }

    fn some(dir: &Path) -> Result<HostRoom> {
        Ok(HostRoom {
            avail_bytes: 100 << 20,
            ..plenty(dir)?
        })
    }

    impl Lab {
        fn new() -> Self {
            let root = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let at = |n: &str| root.path().join(n);
            for d in ["j", "m", "d"] {
                make_dir(&at(d)).unwrap();
            }
            let images = Images {
                dataset: "tank".to_owned(),
                metadata_dir: at("m"),
                data_dir: at("d"),
                state: Mutex::default(),
                look: plenty,
                keep: KEEP,
            };
            Self { root, images }
        }

        fn at(&self, name: &str) -> PathBuf {
            self.root.path().join(name)
        }

        fn made(&self) -> (String, Dirs) {
            let making = self.images.begin().unwrap();
            let out = (making.id.clone(), making.dirs.clone());
            std::fs::write(out.1.data.join("0000000000000001.nfpk"), b"pack").unwrap();
            making.finish().unwrap();
            out
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn an_image_has_its_place_and_a_new_one_takes_it() {
        let lab = Lab::new();
        let (id, dirs) = lab.made();
        assert!(is_id(&id));
        assert_eq!(
            dirs.metadata,
            lab.at(&format!("m/backup-image/{id}/metadata"))
        );
        assert_eq!(
            dirs.journal,
            lab.at(&format!("m/backup-image/{id}/journal"))
        );
        assert_eq!(dirs.data, lab.at(&format!("d/.backup-image/{id}")));
        for dir in [&dirs.metadata, &dirs.journal, &dirs.data] {
            assert_eq!(mode(dir), 0o700);
        }
        let (second, _) = lab.made();
        assert_ne!(id, second);
        assert!(!dirs.data.exists() && !dirs.metadata.exists());
        assert_eq!(lab.images.release(&id).unwrap(), Released::Other);
        assert_eq!(lab.images.release(&second).unwrap(), Released::Removed);
        assert_eq!(lab.images.release(&second).unwrap(), Released::Gone);
        assert!(!lab.at("m/backup-image").exists() && !lab.at("d/.backup-image").exists());
        lab.images.release("../x").unwrap_err();
    }

    #[test]
    fn an_unfinished_one_is_removed_and_nobody_else_removes_it() {
        let lab = Lab::new();
        let making = lab.images.begin().unwrap();
        lab.images.begin().unwrap_err();
        assert_eq!(lab.images.release(&making.id).unwrap(), Released::Gone);
        lab.images.tend();
        assert!(making.dirs.data.exists());
        drop(making);
        assert!(!lab.at("m/backup-image").exists() && !lab.at("d/.backup-image").exists());
    }

    #[test]
    fn what_a_cut_left_is_removed_by_the_next() {
        let lab = Lab::new();
        let (id, dirs) = lab.made();
        std::fs::remove_dir_all(dirs.data).unwrap();
        std::fs::create_dir_all(lab.at(&format!("d/.backup-image/{ID}"))).unwrap();
        lab.images.clear().unwrap();
        assert!(!lab.at(&format!("m/backup-image/{id}")).exists());
        assert!(!lab.at("d/.backup-image").exists());
        lab.images.clear().unwrap();
        // Before the first directory of an image, or after its last.
        for base in ["m/backup-image", "d/.backup-image"] {
            std::fs::create_dir(lab.at(base)).unwrap();
            lab.images.clear().unwrap();
            assert!(!lab.at(base).exists());
        }
    }

    #[test]
    fn no_link_is_followed_and_foreign_files_stay() {
        let lab = Lab::new();
        let outside = lab.at("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"x").unwrap();
        let (_, dirs) = lab.made();
        symlink(&outside, dirs.data.join("dir")).unwrap();
        symlink(outside.join("kept"), dirs.metadata.join("file")).unwrap();
        symlink(&outside, lab.at(&format!("d/.backup-image/{ID}"))).unwrap();
        std::fs::write(lab.at("d/.backup-image/mine"), b"x").unwrap();
        lab.images.clear().unwrap();
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"x");
        let left: Vec<_> = std::fs::read_dir(lab.at("d/.backup-image"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["mine"]);

        // A base that is a link: nothing is done through it.
        std::fs::create_dir(outside.join(ID)).unwrap();
        symlink(&outside, lab.at("m/backup-image")).unwrap();
        lab.images.clear().unwrap_err();
        lab.images.release(ID).unwrap_err();
        lab.images.begin().unwrap_err();
        assert!(outside.join(ID).exists());
    }

    #[test]
    fn it_goes_after_a_day_and_when_a_disk_is_short() {
        let mut lab = Lab::new();
        let (_, dirs) = lab.made();
        lab.images.look = some;
        lab.images.tend();
        assert!(dirs.data.exists() && !lab.images.due());
        lab.images.look = tight;
        assert!(lab.images.due());
        lab.images.tend();
        assert!(!dirs.data.exists() && !lab.images.due());

        lab.images.look = plenty;
        let (_, dirs) = lab.made();
        lab.images.keep = Duration::ZERO;
        lab.images.tend();
        assert!(!dirs.data.exists());
    }

    #[test]
    fn room_is_asked_before_and_during() {
        let mut lab = Lab::new();
        std::fs::File::create(lab.at("m").join(redb_engine::FILE_NAME))
            .unwrap()
            .set_len(20 << 20)
            .unwrap();
        lab.images.room_to_begin().unwrap();
        // 64 MiB of reserve and twice 20 MiB are 104 MiB.
        lab.images.look = some;
        let e = lab.images.room_to_begin().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NoSpace);
        assert!(e.message().contains("4194304 are missing"), "{e}");
        lab.images.room_left().unwrap();
        lab.images.look = tight;
        assert_eq!(
            lab.images.room_left().unwrap_err().kind(),
            ErrorKind::NoSpace
        );
    }

    #[test]
    fn the_small_files_are_those_that_an_open_reads() {
        let lab = Lab::new();
        for (name, text) in [
            ("m/dataset-id", "id\n"),
            ("m/data-plane", "object\n"),
            ("m/data-dir-marked", "id\nobject\n"),
            ("m/nfs-handle-keys", "secret"),
            ("m/restore-unfinished", "x"),
            ("d/.nerofs-dataset", "id\nobject\n"),
        ] {
            create_private_file(&lab.at(name), text.as_bytes()).unwrap();
        }
        make_dir(&lab.at("m/keystore")).unwrap();
        let making = lab.images.begin().unwrap();
        making.add_small_files().unwrap();
        let names = |dir: &Path| -> BTreeSet<String> {
            std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        let metadata = ["data-dir-marked", "data-plane", "dataset-id"];
        assert!(names(&making.dirs.metadata).iter().eq(metadata));
        assert!(names(&making.dirs.data).iter().eq([".nerofs-dataset"]));
        assert_eq!(mode(&making.dirs.data.join(".nerofs-dataset")), 0o600);
        std::fs::remove_file(lab.at("d/.nerofs-dataset")).unwrap();
        making.add_small_files().unwrap_err();
    }
}
