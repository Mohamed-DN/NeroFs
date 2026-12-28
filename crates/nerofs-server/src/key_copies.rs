// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Copies of the keys of encrypted datasets: what the server says about them, and `nerofs-server
//! key-copy` (docs/OPERATIONS.md, section 6).
//!
//! A backup holds no keys, so three things open one: the backup, the key copy in `copy_dir`, and the root
//! key, which NeroFS never copies. The commands here work on files, and all but `check` need the server
//! to be stopped: the lock of the key holder says so.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use nerofs_core::config::{Config, DatasetConfig, KeyHolderBackend, KeyHolderConfig};
use nerofs_core::crypto::SecretKey;
use nerofs_core::id::{DatasetId, DomainId, WekEpoch};
use nerofs_core::rand::OsRng;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::secure_file::{Created, create_private_file, read_private_file};
use nerofs_security::{
    FlatKeyStore, KeyCopies, KeyCopy, KeyCopyPlace, KeyCopyPlan, KeyHolder as _,
    KeyStoreFingerprint, LocalSealedKeyHolder, NoCopies, PassedOver, SaveCopy,
};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use self::worker::{Answer, Job};
use crate::alerts::unix_time;
use crate::datasets::{DATASET_ID_FILE, OpenDataset, private_dir, read_dataset_id};
use crate::hardening::dirty_files_per_dataset;
use crate::storage::{
    self, KEYSTORE_DIR, ROOT_DOMAIN_FILE, StorageServices, exists, invalid, io, remove_durably,
};

pub(crate) mod worker;

/// In `metadata_dir` of a dataset that `nerofs-backup restore` unpacked: which keys it needs. As long as
/// it is there, the dataset does not open.
pub(crate) const RESTORING_FILE: &str = "restore-unfinished";
/// Room for the ids of every domain that a key store can have.
const MAX_PRINT_BYTES: u64 = 64 * 1024 * 1024;
/// After so long an administrator should try the root key kept elsewhere again.
const CHECK_AGAIN: i64 = 183 * 86_400;

/// So long a key copy may take. It is small, but a stick can be slow.
const DISK_PATIENCE: Duration = Duration::from_secs(60);
/// So long a start waits for that disk.
const START_PATIENCE: Duration = Duration::from_secs(10);

/// Where a restore of the keys can be interrupted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Noted,
    Added,
    Written,
    Opened,
}

#[cfg(not(test))]
#[allow(clippy::unnecessary_wraps, reason = "in tests it can fail")]
const fn reach(_: Step) -> Result<()> {
    Ok(())
}

#[cfg(test)]
use tests::reach;

/// How the copy of the keys of a dataset is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyCopyState {
    /// `copy_dir` is not configured.
    NoPlace,
    /// An administrator gave it up.
    GivenUp,
    /// The server has not looked yet.
    Waiting,
    /// It opened when the server last looked.
    Good,
    /// Why there is none that is sure to open.
    Failing(Arc<str>),
}

/// [`KeyCopyState`] with what is known about the root key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCopySample {
    /// How it is doing.
    pub state: KeyCopyState,
    /// When a root key from elsewhere last opened the copies, in seconds since 1970.
    pub root_key_checked: Option<i64>,
}

impl KeyCopySample {
    /// For the status: the name of the state, what it means, and what to do if there is something to do.
    pub(crate) fn told(&self, now: i64) -> nerofs_api::KeyCopy {
        let (state, message, next_step) = match &self.state {
            KeyCopyState::NoPlace => (
                "none",
                "there is no copy of its keys, so nerofs-backup cannot save it".to_owned(),
                "Name a copy_dir on another disk: docs/OPERATIONS.md, section 6.2",
            ),
            KeyCopyState::GivenUp => (
                "given-up",
                "the copies of its keys were given up, so nerofs-backup cannot save it".to_owned(),
                "Prepare a new place for them: docs/OPERATIONS.md, section 6.2",
            ),
            KeyCopyState::Waiting => ("waiting", "the copy of its keys is being checked".to_owned(), ""),
            KeyCopyState::Failing(why) => (
                "failing",
                format!("there is no good copy of its keys: {why}"),
                "See the alert.",
            ),
            KeyCopyState::Good => match self.root_key_checked {
                None => (
                    "good",
                    "its keys are copied, but nobody has shown that a copy of the root key exists elsewhere"
                        .to_owned(),
                    "Without the root key no backup opens. Try the one you keep elsewhere: nerofs-server \
                     key-copy check (docs/OPERATIONS.md, section 6.2). The answer shows here within a day",
                ),
                Some(at) if now.saturating_sub(at) > CHECK_AGAIN => (
                    "good",
                    "its keys are copied; the root key kept elsewhere was last tried more than six months ago"
                        .to_owned(),
                    "Try it again: nerofs-server key-copy check (docs/OPERATIONS.md, section 6.2)",
                ),
                Some(_) => ("good", "its keys are copied, and the root key kept elsewhere opens them".to_owned(), ""),
            },
        };
        nerofs_api::KeyCopy {
            state: state.to_owned(),
            message,
            next_step: next_step.to_owned(),
            root_key_checked_at: self.root_key_checked,
        }
    }
}

/// Where the last result is left. Whoever reads it waits for no disk.
#[derive(Debug, Clone)]
pub(crate) struct KeyCopyShown(
    Arc<Mutex<KeyCopySample>>,
    /// What the last copy that was saved holds.
    Arc<Mutex<Option<KeysPrint>>>,
);

impl KeyCopyShown {
    fn new(state: KeyCopyState) -> Self {
        Self(
            Arc::new(Mutex::new(KeyCopySample {
                state,
                root_key_checked: None,
            })),
            Arc::default(),
        )
    }

    /// What the file of the copy held when it was last made sure of. `None` if that failed.
    pub(crate) fn saved(&self) -> Option<KeysPrint> {
        self.1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn get(&self) -> KeyCopySample {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, sample: KeyCopySample) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = sample;
    }

    /// Whether the server has to make copies.
    pub(crate) fn wanted(&self) -> bool {
        !matches!(
            self.get().state,
            KeyCopyState::NoPlace | KeyCopyState::GivenUp
        )
    }
}

/// A `local-file` key holder with the place for its copies.
#[derive(Debug, Clone)]
pub(crate) struct LocalHolder {
    pub(crate) holder: Arc<LocalSealedKeyHolder>,
    pub(crate) copy_dir: Option<PathBuf>,
    /// Paths on whose file systems a copy must not be, each with its name.
    pub(crate) others: Arc<[(String, PathBuf)]>,
}

impl LocalHolder {
    /// How the server copies the keys of `dataset`, and where it says how that goes.
    pub(crate) fn copies(
        &self,
        dataset: DatasetId,
        root_domain: DomainId,
    ) -> Result<(Option<SaveCopy>, KeyCopyShown)> {
        let others = Arc::clone(&self.others);
        let plan = KeyCopies::plan(
            &self.holder,
            dataset,
            root_domain,
            self.copy_dir.as_deref(),
            &(Arc::new(move |dir: &Path| fit(dir, &others)) as _),
        )?;
        let copies = match plan {
            KeyCopyPlan::NoPlace => return Ok((None, KeyCopyShown::new(KeyCopyState::NoPlace))),
            KeyCopyPlan::GivenUp => return Ok((None, KeyCopyShown::new(KeyCopyState::GivenUp))),
            KeyCopyPlan::Copies(copies) => copies,
        };
        let shown = KeyCopyShown::new(KeyCopyState::Waiting);
        let theirs = shown.clone();
        let others = self.others.to_vec();
        let save = move |contents: &[u8]| {
            let saved = copies.prepare(contents).and_then(|pending| {
                let job = Job::Write {
                    marker: pending.marker().to_owned(),
                    others: others.clone(),
                };
                let secret = pending.to_secret(&mut OsRng)?;
                match worker::do_it(pending.dir(), &job, secret, DISK_PATIENCE)? {
                    Answer::Written {
                        keys,
                        root_key_checked,
                    } => Ok((keys, root_key_checked)),
                    _ => Err(worker::defect()),
                }
            });
            theirs.set(match &saved {
                Ok((_, root_key_checked)) => KeyCopySample {
                    state: KeyCopyState::Good,
                    root_key_checked: *root_key_checked,
                },
                Err(e) => KeyCopySample {
                    state: KeyCopyState::Failing(e.message().into()),
                    ..theirs.get()
                },
            });
            // Without a copy that is certain, no older print is handed out either.
            let (print, done) = match saved {
                Ok((keys, _)) => (Some(keys), Ok(())),
                Err(e) => (None, Err(e)),
            };
            *theirs.1.lock().unwrap_or_else(PoisonError::into_inner) = print;
            done
        };
        Ok((Some(Box::new(save)), shown))
    }
}

/// Where `copy_dir` leads, or its own path if that cannot be found out, also because its disk hangs.
pub(crate) fn real_place(dir: &Path) -> PathBuf {
    match worker::do_it(dir, &Job::RealPath, Zeroizing::default(), START_PATIENCE) {
        Ok(Answer::Path(real)) => real,
        _ => dir.to_owned(),
    }
}

/// Every place that a copy of the keys must not share a disk with: whoever loses or steals the one would
/// have the other too.
pub(crate) fn others(config: &Config, holder: &KeyHolderConfig) -> Arc<[(String, PathBuf)]> {
    let mut out = vec![("the system".to_owned(), PathBuf::from("/"))];
    for d in &config.datasets {
        for dir in [&d.journal_dir, &d.metadata_dir, &d.data_dir] {
            out.push((format!("dataset \"{}\"", d.name), dir.clone()));
        }
    }
    if let Ok(KeyHolderBackend::LocalFile { dir, kek_file, .. }) = holder.backend() {
        out.push(("the key holder".to_owned(), dir.to_owned()));
        out.push(("the root key".to_owned(), kek_file.to_owned()));
    }
    out.into()
}

/// The block device under an existing path, by the list of mounts.
fn disk_of(path: &Path, mounts: &str) -> Option<String> {
    let path = std::fs::canonicalize(path).ok()?;
    // Lines: id, parent, major:minor, root, mount point, options, ..., "-", type, source, ...
    let mounted = |line: &str| {
        let (left, right) = line.split_once(" - ")?;
        let point = left.split(' ').nth(4)?;
        let point = point
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        let source = right.split(' ').nth(1)?.to_owned();
        path.starts_with(&point).then_some((point.len(), source))
    };
    // Of two mounts on one directory the later one is seen.
    let (_, source) = mounts.lines().filter_map(mounted).max_by_key(|m| m.0)?;
    source.starts_with("/dev/").then_some(source)
}

/// Refuses a directory for key copies on the file system of one of `others` or on another machine. One
/// that is not there is for the caller to refuse.
fn fit(dir: &Path, others: &[(String, PathBuf)]) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(own) = std::fs::metadata(dir) else {
        return Ok(());
    };
    // Subvolumes of btrfs have numbers of their own, but the same disk.
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let own_disk = disk_of(dir, &mounts);
    for (what, path) in others {
        // The directory that will hold it, if it is not there yet.
        let there = path
            .ancestors()
            .find_map(|p| std::fs::metadata(p).ok().map(|m| (p, m)));
        let same = there.is_some_and(|(p, m)| {
            m.dev() == own.dev() || own_disk.is_some() && disk_of(p, &mounts) == own_disk
        });
        if same {
            return Err(invalid(format!(
                "copy_dir {} is on the same file system as {what}: key copies belong on another disk. Is it mounted?",
                dir.display()
            )));
        }
    }
    #[cfg(target_os = "linux")]
    {
        // NFS, SMB (three versions), Ceph, AFS, 9P and FUSE, as sshfs.
        const REMOTE: [i64; 8] = [
            0x6969,
            0x517b,
            0xff53_4d42,
            0xfe53_4d42,
            0x00c3_6400,
            0x5346_414f,
            0x0102_1997,
            0x6573_5546,
        ];
        let kind = rustix::fs::statfs(dir).map_err(|e| io("cannot inspect", dir, e.into()))?;
        // The type is signed on some machines and 32 bits wide on others.
        #[allow(clippy::unnecessary_cast, clippy::cast_lossless, reason = "it differs")]
        let kind = (kind.f_type as i64) & 0xffff_ffff;
        if REMOTE.contains(&kind) {
            return Err(invalid(format!(
                "copy_dir {} is on a network disk or behind FUSE; when that hangs, the server would hang too",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// What an administrator should know about the key copies of `cfg` before the server starts.
pub(crate) fn note(config: &Config, cfg: &DatasetConfig) -> Option<String> {
    let holder = holder_of(config, cfg).ok()?;
    let why = match copy_dir(holder) {
        Err(_) => format!(
            "key_holder \"{}\" has no copy_dir, so nerofs-backup cannot save this dataset",
            holder.name
        ),
        Ok(dir) => {
            let others = others(config, holder).to_vec();
            match worker::do_it(
                dir,
                &Job::Look { others },
                Zeroizing::default(),
                START_PATIENCE,
            ) {
                Ok(Answer::Prepared(true)) => return None,
                Ok(_) => format!("copy_dir {} is not prepared, or not mounted", dir.display()),
                Err(e) => e.message().to_owned(),
            }
        }
    };
    Some(format!(
        "dataset \"{}\": {why} (docs/OPERATIONS.md, section 6.2)",
        cfg.name
    ))
}

/// Refuses a dataset whose restore has not ended.
pub(crate) fn refuse_unfinished_restore(cfg: &DatasetConfig) -> Result<()> {
    if exists(&cfg.metadata_dir.join(RESTORING_FILE))? {
        return Err(invalid(format!(
            "this dataset was restored from a backup and has no keys yet; end that with: nerofs-server key-copy restore \
             --config <PATH> --dataset {}",
            cfg.name
        )));
    }
    Ok(())
}

/// The keys that a backup needs, as the backup tool keeps them and `key-copy` prints them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysPrint {
    /// The id of the dataset.
    pub dataset_id: String,
    /// The wrapping epoch.
    pub epoch: u64,
    /// Hash of the key store.
    pub hash: String,
    /// Domains with a key.
    pub live: Vec<String>,
    /// Domains whose key was deleted.
    pub erased: Vec<String>,
}

impl KeysPrint {
    fn of(f: &KeyStoreFingerprint) -> Self {
        let ids = |set: &BTreeSet<DomainId>| set.iter().map(ToString::to_string).collect();
        Self {
            dataset_id: f.dataset.to_string(),
            epoch: f.epoch.get(),
            hash: f.hash.clone(),
            live: ids(&f.live),
            erased: ids(&f.erased),
        }
    }

    /// The same for the admin channel.
    pub(crate) fn into_api(self) -> nerofs_api::ImageKeys {
        nerofs_api::ImageKeys {
            dataset_id: self.dataset_id,
            epoch: self.epoch,
            hash: self.hash,
            live: self.live,
            erased: self.erased,
        }
    }

    fn fingerprint(&self) -> Result<KeyStoreFingerprint> {
        let ids = |list: &[String]| -> Result<BTreeSet<DomainId>> {
            list.iter().map(|d| DomainId::from_str(d)).collect()
        };
        Ok(KeyStoreFingerprint {
            dataset: DatasetId::from_str(&self.dataset_id)?,
            epoch: WekEpoch::new(self.epoch),
            hash: self.hash.clone(),
            live: ids(&self.live)?,
            erased: ids(&self.erased)?,
        })
    }
}

/// What `key-copy save` and `key-copy restore` print, for the backup tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyCopyReport {
    /// The keys in the copy.
    pub keys: KeysPrint,
    /// When a root key from elsewhere last opened the copies, in seconds since 1970.
    pub root_key_checked: Option<i64>,
    /// Files beside the copy that may hold newer keys and do not open, each with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passed_over: Vec<String>,
}

/// What [`KeyCopy::passed_over`] says, for a person.
fn passed_over(copy: &KeyCopy) -> Vec<String> {
    let line = |p: &PassedOver| format!("{}: {}", p.path.display(), p.why);
    copy.passed_over().iter().map(line).collect()
}

fn dataset<'a>(config: &'a Config, name: &str) -> Result<&'a DatasetConfig> {
    config
        .datasets
        .iter()
        .find(|d| d.name == name)
        .ok_or_else(|| invalid(format!("no dataset \"{name}\" in the configuration")))
}

/// The id of a dataset that exists.
fn id_of(cfg: &DatasetConfig) -> Result<DatasetId> {
    let path = cfg.metadata_dir.join(DATASET_ID_FILE);
    read_dataset_id(&path)?.ok_or_else(|| {
        Error::new(
            ErrorKind::NotFound,
            format!("dataset \"{}\": {} is missing", cfg.name, path.display()),
        )
    })
}

/// The key holder of an encrypted dataset, or why it has no copies.
fn holder_of<'a>(config: &'a Config, cfg: &DatasetConfig) -> Result<&'a KeyHolderConfig> {
    let name = cfg.key_holder.as_ref().filter(|_| cfg.encrypted());
    let holder = name.and_then(|n| config.key_holders.iter().find(|h| &h.name == n));
    let Some(holder) = holder else {
        return Err(invalid(format!(
            "dataset \"{}\" is not encrypted, so it has no keys to copy",
            cfg.name
        )));
    };
    match holder.backend()? {
        KeyHolderBackend::LocalFile { .. } => Ok(holder),
        _ => Err(other_key_service(&cfg.name)),
    }
}

pub(crate) fn other_key_service(dataset: &str) -> Error {
    invalid(format!(
        "the keys of dataset \"{dataset}\" are in another key service, which has backups of its own; key copies are \
         for kind = \"local-file\""
    ))
}

/// The holder `name`, or the only one that can have copies.
fn choose_holder<'a>(config: &'a Config, name: Option<&str>) -> Result<&'a KeyHolderConfig> {
    let mut local = config
        .key_holders
        .iter()
        .filter(|h| matches!(h.backend(), Ok(KeyHolderBackend::LocalFile { .. })))
        .filter(|h| name.is_none_or(|n| h.name == n));
    match (local.next(), local.next(), name) {
        (Some(only), None, _) => Ok(only),
        (Some(_), Some(_), _) => Err(invalid("name the key holder with --holder".to_owned())),
        (None, _, Some(n)) => Err(invalid(format!(
            "no key_holder \"{n}\" of kind = \"local-file\" in the configuration"
        ))),
        (None, _, None) => Err(invalid(
            "no key_holder of kind = \"local-file\" in the configuration".to_owned(),
        )),
    }
}

fn copy_dir(holder: &KeyHolderConfig) -> Result<&Path> {
    match holder.backend()? {
        KeyHolderBackend::LocalFile {
            copy_dir: Some(dir),
            ..
        } => Ok(dir),
        _ => Err(invalid(format!(
            "key_holder \"{}\" has no copy_dir in the configuration",
            holder.name
        ))),
    }
}

fn is_not_there(dir: &Path) -> Error {
    Error::new(
        ErrorKind::NotFound,
        format!(
            "{} is not there. Mount its disk, or make the directory for the server's user alone (mode 0700)",
            dir.display()
        ),
    )
}

/// `key-copy prepare`: makes `copy_dir` the place for the copies of a holder. Returns that directory.
///
/// # Errors
///
/// `Unavailable` while the server runs; `InvalidConfig` for a directory on a disk that holds something else
/// of the datasets; `AlreadyExists` if it was prepared before, without `take_over`.
pub fn prepare_key_copies(
    config: &Config,
    holder: Option<&str>,
    take_over: bool,
) -> Result<PathBuf> {
    let cfg = choose_holder(config, holder)?;
    let dir = copy_dir(cfg)?;
    if !dir.is_dir() {
        return Err(is_not_there(dir));
    }
    fit(dir, &others(config, cfg))?;
    let local = storage::open_local_holder(config, cfg, true)?;
    let place = KeyCopyPlace::new(dir);
    local
        .holder
        .prepare_place(&place, take_over, &mut OsRng)
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => Error::new(
                e.kind(),
                format!(
                    "{}. If its copies belong to datasets of this server whose original is not in use anywhere else, say \
                     --take-over",
                    e.message()
                ),
            ),
            _ => e,
        })?;
    Ok(dir.to_owned())
}

/// `key-copy save`: makes sure that `copy_dir` has a good copy of the keys of a closed dataset.
///
/// # Errors
///
/// `Unavailable` while the server runs; `InvalidConfig` without a place for copies; errors while saving.
pub fn save_key_copy(config: &Config, name: &str) -> Result<KeyCopyReport> {
    let cfg = dataset(config, name)?;
    let holder = holder_of(config, cfg)?;
    refuse_unfinished_restore(cfg)?;
    let id = id_of(cfg)?;
    let local = storage::open_local_holder(config, holder, false)?;
    let dir = cfg.metadata_dir.join(KEYSTORE_DIR);
    let store = FlatKeyStore::open(id, &dir, &*local.holder)?;
    let contents = store.encode_snapshot()?;
    let (save, shown) = local.copies(id, storage::root_domain(&dir, false)?)?;
    let Some(mut save) = save else {
        let told = shown.get().told(0);
        return Err(invalid(format!(
            "dataset \"{name}\": {}. {}",
            told.message, told.next_step
        )));
    };
    save(&contents)?;
    Ok(KeyCopyReport {
        keys: shown.saved().ok_or_else(worker::defect)?,
        root_key_checked: shown.get().root_key_checked,
        passed_over: Vec::new(),
    })
}

/// Where a root key to try comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootKeySource {
    /// This file.
    File(PathBuf),
    /// A file that is the standard input.
    Stdin,
}

/// Reads the root key to try. The one that the server uses proves nothing.
fn outside_key(source: &RootKeySource, used: &Path) -> Result<SecretKey> {
    use std::os::unix::fs::MetadataExt as _;

    let used = std::fs::metadata(used).map_err(|e| io("cannot inspect", used, e))?;
    let same = |dev: u64, ino: u64| {
        if (dev, ino) == (used.dev(), used.ino()) {
            return Err(invalid(
                "this is the file that the server uses. Give the copy of the root key that you keep elsewhere"
                    .to_owned(),
            ));
        }
        Ok(())
    };
    match source {
        RootKeySource::File(path) => {
            let there = std::fs::metadata(path).map_err(|e| io("cannot inspect", path, e))?;
            same(there.dev(), there.ino())?;
            storage::parse_kek(path)
        }
        RootKeySource::Stdin => {
            let stdin = std::io::stdin();
            let there = rustix::fs::fstat(&stdin)
                .map_err(|e| io("cannot inspect", Path::new("the standard input"), e.into()))?;
            if rustix::fs::FileType::from_raw_mode(there.st_mode)
                != rustix::fs::FileType::RegularFile
            {
                return Err(invalid(
                    "give the file itself as the standard input: --kek - < FILE".to_owned(),
                ));
            }
            #[allow(clippy::useless_conversion, reason = "its width differs")]
            same(there.st_dev.into(), there.st_ino.into())?;
            let mut text = Zeroizing::new(String::with_capacity(4097));
            stdin
                .lock()
                .take(4096)
                .read_to_string(&mut text)
                .map_err(|e| io("cannot read", Path::new("the standard input"), e))?;
            storage::parse_kek_text(&text, Path::new("the standard input"))
        }
    }
}

/// `key-copy check`: tries a root key that is kept elsewhere on the copies of every dataset of a holder, and
/// notes the date beside them. The server may run. Returns the names of the datasets.
///
/// # Errors
///
/// `InvalidConfig` for the file that the server uses; `Corrupt` if the key does not open a copy, or not one that may
/// be newer; `NotFound` if a dataset has none.
pub fn check_root_key(
    config: &Config,
    holder: Option<&str>,
    source: &RootKeySource,
) -> Result<Vec<String>> {
    let cfg = choose_holder(config, holder)?;
    let dir = copy_dir(cfg)?;
    let KeyHolderBackend::LocalFile { kek_file, .. } = cfg.backend()? else {
        return Err(invalid("no root key".to_owned()));
    };
    if !dir.is_dir() {
        return Err(is_not_there(dir));
    }
    let place = KeyCopyPlace::new(dir);
    if !place.is_prepared()? {
        return Err(invalid(format!(
            "{} is not the prepared place for key copies; is its disk mounted?",
            dir.display()
        )));
    }
    let key = outside_key(source, kek_file)?;
    let mut opened = Vec::new();
    for d in &config.datasets {
        if d.encrypted() && d.key_holder.as_ref() == Some(&cfg.name) {
            let id = id_of(d)?;
            let look = || {
                place.newest(id, &key).map_err(|e| {
                    Error::new(e.kind(), format!("dataset \"{}\": {}", d.name, e.message()))
                })
            };
            let mut copy = look()?;
            // The server may be writing it at this moment.
            for _ in 0..3 {
                if copy.passed_over().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
                copy = look()?;
            }
            // An older root key opens an older copy too, and would seem to be the right one.
            if !copy.passed_over().is_empty() {
                return Err(Error::new(
                    ErrorKind::Corrupt,
                    format!(
                        "dataset \"{}\": this root key opens a copy of its keys, but not one that may be newer: {}. \
                         Nothing was noted. Is it the root key in use now? The server replaces a damaged copy when it starts",
                        d.name,
                        passed_over(&copy).join("; ")
                    ),
                ));
            }
            opened.push(d.name.clone());
        }
    }
    if opened.is_empty() {
        return Err(invalid("no dataset uses this key holder".to_owned()));
    }
    place.note_root_key_checked(unix_time(SystemTime::now()), &key, &mut OsRng)?;
    Ok(opened)
}

/// `key-copy give-up`: from now on the keys of a dataset have no copy, and old wrapping keys that waited for
/// one are destroyed. The copies of other datasets go on.
///
/// # Errors
///
/// `Unavailable` while the server runs; `InvalidConfig` if `id` is not that of the dataset, or if it never had
/// a place for copies; key holder and I/O errors.
pub fn give_up_key_copies(config: &Config, name: &str, id: &str) -> Result<()> {
    let cfg = dataset(config, name)?;
    let holder = holder_of(config, cfg)?;
    refuse_unfinished_restore(cfg)?;
    let own = id_of(cfg)?;
    if own.to_string() != id {
        return Err(invalid(format!(
            "dataset \"{name}\" has another id than the one you gave; nothing was changed"
        )));
    }
    let local = storage::open_local_holder(config, holder, false)?;
    if local.holder.key_copy_note()?.place.is_none() && local.copy_dir.is_none() {
        return Err(invalid(format!(
            "dataset \"{name}\" has no key copies to give up"
        )));
    }
    let mut store = FlatKeyStore::open(own, cfg.metadata_dir.join(KEYSTORE_DIR), &*local.holder)?;
    local.holder.note_no_key_copies(own, NoCopies::GivenUp)?;
    store.destroy_retired_weks(&*local.holder)?;
    Ok(())
}

/// `key-copy restore`: gives a dataset that `nerofs-backup restore` unpacked its keys, from the copy in `from` or
/// else `copy_dir`, and opens it once. What was erased since the backup is erased again.
///
/// It can be repeated after any interruption, and until it has ended the dataset does not open.
///
/// A key holder that already knows newer keys of the dataset shows that the copy is an old one: with
/// `accept_older_keys` those are destroyed at the end.
///
/// # Errors
///
/// `NotFound` without a copy; `InvalidArgument` if the copy is older than the backup; `Corrupt` if the root key
/// does not open it; `AlreadyExists` if the key holder has another key in its place; errors of opening.
pub fn restore_keys(
    config: &Config,
    name: &str,
    from: Option<&Path>,
    accept_older_keys: bool,
) -> Result<KeyCopyReport> {
    let cfg = dataset(config, name)?;
    let holder = holder_of(config, cfg)?;
    let note = cfg.metadata_dir.join(RESTORING_FILE);
    if !exists(&note)? {
        return Err(invalid(format!(
            "dataset \"{name}\" is not one that `nerofs-backup restore` has just unpacked, so its keys were not touched"
        )));
    }
    let needed: KeysPrint = serde_json::from_str(&read_private_file(&note, MAX_PRINT_BYTES)?)
        .map_err(|e| {
            Error::new(
                ErrorKind::Corrupt,
                format!("{} is damaged; restore the backup again", note.display()),
            )
            .with_source(e)
        })?;
    let needed = needed.fingerprint()?;
    let id = id_of(cfg)?;
    let services = StorageServices::open_for_restore(config, cfg)?;
    let local = services.local_holder(cfg)?;
    if needed.dataset != id {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "the backup names the keys of another dataset",
        ));
    }
    let from = from.map_or_else(|| copy_dir(holder), Ok)?;
    let (holder, place) = (Arc::clone(&local.holder), KeyCopyPlace::new(from));
    let looked_in = place.clone();
    let look = move || holder.newest_copy(&looked_in, id);
    let copy = worker::in_a_thread(from, DISK_PATIENCE, look)?;
    copy.fingerprint().covers(&needed).map_err(|e| {
        Error::new(
            e.kind(),
            format!(
                "this key copy does not fit the backup: {}. Use the newest key copy{}",
                e.message(),
                match passed_over(&copy).as_slice() {
                    [] => String::new(),
                    files => format!(". These may be newer and do not open: {}", files.join("; ")),
                }
            ),
        )
    })?;
    let newer = local.holder.epochs_after(&copy)?;
    if !newer.is_empty() && !accept_older_keys {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "the key holder on this machine has newer keys of this dataset than this copy: something was erased for good after the \
             copy was made, and it would come back. Use a newer key copy. If there is none, add --accept-older-keys: that \
             destroys the newer keys, and an old directory of this dataset that you kept never opens again",
        ));
    }
    // Before the key, so that there is no moment in which the original's copy could be replaced.
    if local.holder.key_copy_note()?.place.is_some() {
        local.holder.note_no_key_copies(id, NoCopies::Restored)?;
    }
    reach(Step::Noted)?;
    local.holder.add_from_copy(&copy, &mut OsRng)?;
    reach(Step::Added)?;
    let dir = cfg.metadata_dir.join(KEYSTORE_DIR);
    if exists(&dir)? {
        // From an earlier attempt: the archive has none, and the note is still there.
        std::fs::remove_dir_all(&dir).map_err(|e| io("cannot remove", &dir, e))?;
    }
    private_dir(&dir)?;
    copy.write_key_store(&dir)?;
    let root = dir.join(ROOT_DOMAIN_FILE);
    if create_private_file(&root, format!("{}\n", copy.root_domain()).as_bytes())? != Created::Yes {
        return Err(Error::new(
            ErrorKind::AlreadyExists,
            format!("{}: made by someone else just now", root.display()),
        ));
    }
    storage::sync_directory(&cfg.metadata_dir)?;
    reach(Step::Written)?;
    let backend: Arc<dyn IoBackend> = Arc::new(BlockingPool::new(BlockingPoolConfig::default())?);
    OpenDataset::open_restored(cfg, &backend, &services, dirty_files_per_dataset(config))?
        .close()?;
    reach(Step::Opened)?;
    // The key store in use does not know them, and could never destroy a key again.
    for epoch in newer {
        local.holder.destroy_wek(id, epoch)?;
    }
    remove_durably(&note)?;
    Ok(KeyCopyReport {
        keys: KeysPrint::of(copy.fingerprint()),
        root_key_checked: local.holder.root_key_checked(&place),
        passed_over: passed_over(&copy),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::mpsc;

    use nerofs_core::Result;
    use nerofs_core::config::Config;

    use super::*;
    use crate::storage::generate_kek_file;

    thread_local! {
        static STOP_AT: Cell<Option<Step>> = const { Cell::new(None) };
    }

    /// Fails where [`STOP_AT`] says, as if the process had ended there.
    pub(super) fn reach(step: Step) -> Result<()> {
        if STOP_AT.get() == Some(step) {
            return Err(Error::new(ErrorKind::Io, "stopped here"));
        }
        Ok(())
    }

    fn tempdir_in(parent: &str) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::Permissions::from_mode(0o700);
        tempfile::Builder::new()
            .permissions(mode)
            .tempdir_in(parent)
            .unwrap()
    }

    fn open(config: &Config) -> Result<()> {
        let services = StorageServices::open(config)?;
        let backend: Arc<dyn IoBackend> =
            Arc::new(BlockingPool::new(BlockingPoolConfig::default())?);
        let cfg = &config.datasets[0];
        OpenDataset::open(cfg, &backend, &services, dirty_files_per_dataset(config))?.close()
    }

    /// The next start refuses the dataset and names the command, and that goes through every step again.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_restore_of_the_keys_can_stop_at_every_step() {
        let (root, place) = (tempdir_in("/tmp"), tempdir_in("/dev/shm"));
        let at = |name: &str| root.path().join(name);
        let config = Config::from_toml_str(&format!(
            "config_version = 2\n[[dataset]]\nname = \"tank\"\nmode = \"object\"\nlocal_capacity_gib = 1\n\
             key_holder = \"disk\"\njournal_dir = {:?}\nmetadata_dir = {:?}\ndata_dir = {:?}\n\
             [[key_holder]]\nname = \"disk\"\nkind = \"local-file\"\ndir = {:?}\nkek_file = {:?}\ncopy_dir = {:?}\n",
            at("j"),
            at("m"),
            at("d"),
            at("holder"),
            at("kek"),
            place.path(),
        ))
        .unwrap();
        generate_kek_file(&at("kek")).unwrap();
        open(&config).unwrap();
        prepare_key_copies(&config, None, false).unwrap();
        let keys = save_key_copy(&config, "tank").unwrap().keys;
        let keys = serde_json::to_string(&keys).unwrap();
        let keystore = at("m").join(KEYSTORE_DIR);
        let note = at("m").join(RESTORING_FILE);
        for new_machine in [true, false] {
            std::fs::remove_dir_all(&keystore).unwrap();
            create_private_file(&note, keys.as_bytes()).unwrap();
            if new_machine {
                std::fs::remove_dir_all(at("holder")).unwrap();
            }
            for step in [
                Step::Noted,
                Step::Added,
                Step::Written,
                Step::Opened,
                Step::Opened,
                Step::Noted,
            ] {
                STOP_AT.set(Some(step));
                let e = restore_keys(&config, "tank", None, false).unwrap_err();
                assert_eq!(e.message(), "stopped here", "{step:?}");
                let e = open(&config).unwrap_err();
                assert!(e.message().contains("key-copy restore"), "{step:?}: {e}");
                save_key_copy(&config, "tank").unwrap_err();
            }
            STOP_AT.set(None);
            restore_keys(&config, "tank", None, false).unwrap();
            assert!(!note.exists());
            open(&config).unwrap();
        }

        // The holder knows newer keys: an erase came after the copy.
        std::fs::remove_dir_all(&keystore).unwrap();
        create_private_file(&note, keys.as_bytes()).unwrap();
        let id = id_of(&config.datasets[0]).unwrap();
        let holder = || storage::open_local_holder(&config, &config.key_holders[0], false).unwrap();
        let newer = WekEpoch::INITIAL.checked_next().unwrap();
        holder().holder.create_wek(id, newer, &mut OsRng).unwrap();
        let e = restore_keys(&config, "tank", None, false).unwrap_err();
        assert!(e.message().contains("--accept-older-keys"), "{e}");
        assert!(note.exists() && !keystore.exists());
        restore_keys(&config, "tank", None, true).unwrap();
        assert!(!holder().holder.wek_exists(id, newer).unwrap());
        open(&config).unwrap();
        // The holder that had a place noted takes no copy from the original.
        assert!(save_key_copy(&config, "tank").is_err());
    }

    /// The print is that of the file, made sure of by the same call. Without one there is no print, not even an older.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_print_is_read_back_from_the_copy() {
        let (root, place) = (tempdir_in("/tmp"), tempdir_in("/dev/shm"));
        let dir = |name: &str| {
            let dir = root.path().join(name);
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, mode).unwrap();
            dir
        };
        let kek = || SecretKey::from_bytes([7; 32]);
        let holder = Arc::new(LocalSealedKeyHolder::open(dir("holder"), kek()).unwrap());
        let copy_dir = KeyCopyPlace::new(place.path());
        holder.prepare_place(&copy_dir, false, &mut OsRng).unwrap();
        let (id, domain) = (
            DatasetId::from_bytes([1; 16]),
            DomainId::from_bytes([2; 16]),
        );
        let mut store = FlatKeyStore::init(id, &*holder, dir("keys"), &mut OsRng).unwrap();
        store.create_domain(domain, &*holder, &mut OsRng).unwrap();
        let local = LocalHolder {
            holder,
            copy_dir: Some(place.path().to_owned()),
            others: Arc::new([]),
        };
        let (save, shown) = local.copies(id, domain).unwrap();
        let mut save = save.unwrap();
        let contents = store.encode_snapshot().unwrap();
        let of_file = || KeysPrint::of(copy_dir.newest(id, &kek()).unwrap().fingerprint());
        let file = || {
            let mut files = std::fs::read_dir(place.path()).unwrap().flatten();
            files
                .find(|f| f.path().extension().is_some_and(|e| e == "nfkc"))
                .unwrap()
                .path()
        };
        assert_eq!(shown.saved(), None);
        save(&contents).unwrap();
        assert_eq!(shown.saved(), Some(of_file()));
        // Damaged meanwhile: it is made again, and that is what counts.
        std::fs::write(file(), b"damaged").unwrap();
        save(&contents).unwrap();
        assert_eq!(shown.saved(), Some(of_file()));
        // The disk is not there any more.
        std::fs::remove_file(place.path().join("nerofs-key-copies")).unwrap();
        save(&contents).unwrap_err();
        assert_eq!(shown.saved(), None);
    }

    #[test]
    fn a_disk_that_hangs_is_left_alone() {
        let soon = Duration::from_millis(50);
        let (hung, other) = (Path::new("/hung"), Path::new("/other"));
        let (go, wait) = mpsc::channel::<()>();
        let first = worker::in_a_thread(hung, soon, move || {
            let _ = wait.recv();
            Ok(1)
        });
        assert!(first.unwrap_err().message().contains("does not answer"));
        let next = |dir| worker::in_a_thread(dir, Duration::from_secs(60), || Ok(2));
        next(hung).unwrap_err();
        assert_eq!(next(other).unwrap(), 2);
        go.send(()).unwrap();
        while next(hung).is_err() {
            std::thread::sleep(soon);
        }
        // One right after the other is not taken for a hung one.
        for _ in 0..100 {
            assert_eq!(next(hung).unwrap(), 2);
        }
    }

    #[test]
    fn a_worker_answers_one_job_and_takes_nothing_else() {
        let dir = tempdir_in("/tmp");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let ask = |head: &[u8], secret: &[u8]| {
            let length = |part: &[u8]| u32::try_from(part.len()).unwrap().to_be_bytes();
            let input = [&length(head)[..], head, &length(secret), secret].concat();
            let mut out = Vec::new();
            worker::run_worker(&input[..], &mut out).map(|()| serde_json::from_slice(&out).unwrap())
        };
        let job = |job: Job| serde_json::to_vec(&(&link, job)).unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(ask(&job(Job::RealPath), b"").unwrap(), Answer::Path(real));
        let others = vec![("the system".to_owned(), PathBuf::from("/tmp"))];
        let write = Job::Write {
            marker: "00".repeat(16),
            others,
        };
        for secret in [&b"short"[..], &[7; 500]] {
            let answer = ask(&job(write.clone()), secret).unwrap();
            let is_refused = matches!(&answer, Answer::Failed { kind, .. } if kind == "corrupt");
            assert!(is_refused, "this is no key copy: {answer:?}");
        }
        for bad in [&b"{}"[..], b""] {
            assert!(ask(bad, b"").is_err());
        }
        assert!(worker::run_worker(&[255; 9][..], Vec::new()).is_err());
    }

    #[test]
    fn the_disk_of_a_path_is_that_of_the_nearest_mount() {
        let mounts = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
                      23 22 0:40 / /proc rw shared:1 - proc proc rw\n\
                      24 22 0:41 /@a /usr rw - btrfs /dev/sdb1 rw\n";
        let disk = |path: &str| disk_of(Path::new(path), mounts);
        assert_eq!(disk("/"), Some("/dev/sda1".to_owned()));
        assert_eq!(disk("/usr/bin"), Some("/dev/sdb1".to_owned()));
        assert_eq!(disk("/proc"), None);
    }

    #[test]
    fn what_a_backup_needs_survives_its_text() {
        let print = KeysPrint {
            dataset_id: DatasetId::random(&mut OsRng).unwrap().to_string(),
            epoch: 7,
            hash: "ab".to_owned(),
            live: vec![DomainId::random(&mut OsRng).unwrap().to_string()],
            erased: Vec::new(),
        };
        let text = serde_json::to_string(&print).unwrap();
        let back: KeysPrint = serde_json::from_str(&text).unwrap();
        assert_eq!(KeysPrint::of(&back.fingerprint().unwrap()), print);
        for (from, to) in [("\"epoch\"", "\"epohc\""), ("live\":[\"", "live\":[\"x")] {
            let bad = text.replacen(from, to, 1);
            let back = serde_json::from_str::<KeysPrint>(&bad);
            assert!(
                back.is_err() || back.unwrap().fingerprint().is_err(),
                "{bad}"
            );
        }
    }
}
