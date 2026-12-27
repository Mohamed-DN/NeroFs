// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What object-mode datasets need besides the VFS: secret files, key holders, the keys of an
//! encrypted dataset, S3 stores, and small files that pin the choices made at creation.
//!
//! Secrets are read from files named in the configuration, never from the configuration, and no
//! message repeats a secret. A dataset's own files are in its `metadata_dir`:
//!
//! - `data-plane`: exists only for object mode, so a dataset is never opened with the wrong data
//!   plane (the format record does not say which one wrote the data);
//! - `remote-target`: the bucket that holds the copies, so a changed `[[s3]]` table cannot make
//!   the catalog vouch for objects that are not there;
//! - `keystore/`: the wrapped keys and the id of the root erase domain.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nerofs_core::config::{
    Config, DatasetConfig, KeyHolderBackend, KeyHolderConfig, S3RemoteConfig,
};
use nerofs_core::crypto::SecretKey;
use nerofs_core::crypto::keys::KEY_LEN;
use nerofs_core::id::{DatasetId, DomainId, WekEpoch};
use nerofs_core::rand::{OsRng, Rng};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::secure_file::{Created, create_private_file, read_private_file};
use nerofs_security::keyholder::openbao::OpenBaoToken;
use nerofs_security::keyholder::{LabHttpTransport, TlsHttpTransport};
use nerofs_security::{
    FlatKeyStore, HeldKeyStore, KeyHolder, LocalSealedKeyHolder, OpenBaoConfig,
    OpenBaoTransitKeyHolder, OpenBaoTransport,
};
use nerofs_storage::object::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteStore,
};
use nerofs_storage::object::remote_tier::RemoteTurns;
use nerofs_vfs::DatasetCrypto;
use nerofs_vfs::vfs::KeyStoreHandle;
use zeroize::Zeroizing;

use crate::datasets::private_dir;
use crate::key_copies::{self, KeyCopyShown, LocalHolder};
use crate::store_answers::{Asked, StoreAnswers};
use crate::verify_copy::require_existing;

/// Marks an object-mode dataset inside `metadata_dir`.
pub(crate) const DATA_PLANE_FILE: &str = "data-plane";
/// Names the S3 store of a dataset inside `metadata_dir`.
pub(crate) const REMOTE_TARGET_FILE: &str = "remote-target";
/// Directory of the wrapped keys inside `metadata_dir`.
pub(crate) const KEYSTORE_DIR: &str = "keystore";
const KEYSTORE_FILE: &str = "keystore.nfks";
/// The keys of a `local-file` holder, in its `dir`.
const SEALED_KEYS_FILE: &str = "weks.sealed";
const KEYSTORE_LOCK_FILE: &str = "keystore.lock";
/// In `metadata_dir`: names the dataset id whose first start has begun and has not ended (see
/// [`begin_first_start`]).
const FIRST_START_FILE: &str = "first-start";
pub(crate) const ROOT_DOMAIN_FILE: &str = "root-domain-id";
const OBJECT_MARK: &str = "object\n";

const MAX_SECRET_BYTES: u64 = 16 * 1024;
const MAX_CA_BYTES: u64 = 1024 * 1024;

pub(crate) fn invalid(message: String) -> Error {
    Error::new(ErrorKind::InvalidConfig, message)
}

pub(crate) fn io(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} {}", path.display())).with_source(e)
}

pub(crate) fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io("cannot inspect", path, e)),
    }
}

/// Prefixes `e` with `who`, keeping its kind.
fn context(who: &str, e: Error) -> Error {
    Error::new(e.kind(), format!("{who}: {}", e.message())).with_source(e)
}

/// Checks the directories above `path`, a secret or a CA file: whoever can write to one of them can put
/// another file in its place. A directory such as `/tmp`, where only the owner of an entry can
/// replace it (sticky bit), may be further up.
fn check_secret_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let euid = rustix::process::geteuid().as_raw();
    let dir = match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Path::new("."),
        Some(p) => p,
        None => Path::new("/"),
    };
    let real = dir
        .canonicalize()
        .map_err(|e| io("cannot inspect", dir, e))?;
    for (i, d) in real.ancestors().enumerate() {
        let md = std::fs::metadata(d).map_err(|e| io("cannot inspect", d, e))?;
        let sticky = i > 0 && md.mode() & 0o1000 != 0;
        if (md.uid() != 0 && md.uid() != euid) || (md.mode() & 0o022 != 0 && !sticky) {
            return Err(invalid(format!(
                "{}: the directory of a secret or CA file, here {}, must belong to root or the server's user and not be writable by group or others",
                path.display(),
                d.display()
            )));
        }
    }
    Ok(())
}

/// Reads a secret file. It must be a regular file (not a symlink) that only the server's user or
/// root can have written and that others cannot read: owned by the server's user with no group or
/// other permissions, or owned by root and at most readable by a group (`root:nerofs 0640`). Its
/// directories must pass [`check_secret_dir`].
pub(crate) fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let refuse = |why: &str| Err(invalid(format!("{}: {why}", path.display())));
    let euid = rustix::process::geteuid().as_raw();
    check_secret_dir(path)?;
    // NONBLOCK: opening a named pipe must fail the check below, not wait for a writer.
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .map_err(|e| io("cannot open (it must be a file, not a symlink)", path, e))?;
    let md = file.metadata().map_err(|e| io("cannot inspect", path, e))?;
    if !md.is_file() {
        return refuse("a secret must be a regular file");
    }
    if md.nlink() > 1 {
        return refuse("a secret must not have a second name (hard link): remove the other one");
    }
    let allowed = if md.uid() == 0 {
        0o740
    } else if md.uid() == euid {
        0o700
    } else {
        return refuse("a secret must belong to root or the server's user");
    };
    if md.mode() & 0o777 & !allowed != 0 {
        return refuse(
            "a secret must not be open to others (chmod 600, or 640 when root owns it for the server's group)",
        );
    }
    let mut text = Zeroizing::new(String::with_capacity(
        usize::try_from(MAX_SECRET_BYTES).unwrap_or(0) + 1,
    ));
    file.take(MAX_SECRET_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| io("cannot read", path, e))?;
    if text.len() as u64 > MAX_SECRET_BYTES {
        return refuse("the file is too long to be a secret");
    }
    Ok(text)
}

/// Creates a new root key file for a `local-file` key holder: 64 hex digits, mode 0600. An
/// existing file is never replaced.
///
/// # Errors
///
/// `InvalidConfig` if others can write to its directory; `AlreadyExists` if the file exists; `Io`
/// if it cannot be written.
pub fn generate_kek_file(path: &Path) -> Result<()> {
    check_secret_dir(path)?;
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut raw[..])?;
    let mut text = Zeroizing::new(String::with_capacity(2 * KEY_LEN + 1));
    for b in raw.iter() {
        for nibble in [b >> 4, b & 0x0f] {
            text.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    text.push('\n');
    match create_private_file(path, text.as_bytes())? {
        Created::Yes => Ok(()),
        Created::AlreadyExisted => Err(Error::new(
            ErrorKind::AlreadyExists,
            format!("{}: exists and was not changed", path.display()),
        )),
    }
}

/// The root key in a file that keeps the rules for secrets.
pub(crate) fn parse_kek(path: &Path) -> Result<SecretKey> {
    parse_kek_text(&read_secret_file(path)?, path)
}

/// The root key in `text`, which came from `path`.
pub(crate) fn parse_kek_text(text: &str, path: &Path) -> Result<SecretKey> {
    let hex = text.trim_end().as_bytes();
    let bad = || {
        invalid(format!(
            "{}: not a root key (64 hex digits; create one with `nerofs-server keygen --out <PATH>`)",
            path.display()
        ))
    };
    if hex.len() != 2 * KEY_LEN {
        return Err(bad());
    }
    let digit = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut raw = Zeroizing::new([0u8; KEY_LEN]);
    for (out, pair) in raw.iter_mut().zip(hex.as_chunks::<2>().0) {
        let (Some(hi), Some(lo)) = (digit(pair[0]), digit(pair[1])) else {
            return Err(bad());
        };
        *out = hi << 4 | lo;
    }
    Ok(SecretKey::from_bytes(*raw))
}

/// Reads a file of CA certificates. It is not secret, but whoever can change it chooses which
/// server is trusted with the token or the data.
pub(crate) fn read_ca(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // Of the name that is configured, and of the file if that is a link.
    check_secret_dir(path)?;
    let real = path
        .canonicalize()
        .map_err(|e| io("cannot open", path, e))?;
    check_secret_dir(&real)?;
    // NONBLOCK: as for a secret file.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .map_err(|e| io("cannot open", path, e))?;
    let md = file.metadata().map_err(|e| io("cannot inspect", path, e))?;
    if !md.is_file() || md.len() > MAX_CA_BYTES {
        return Err(invalid(format!(
            "{}: a CA file must be a regular file of at most 1 MiB",
            path.display()
        )));
    }
    let euid = rustix::process::geteuid().as_raw();
    if md.mode() & 0o022 != 0 || (md.uid() != 0 && md.uid() != euid) {
        return Err(invalid(format!(
            "{}: a CA file must belong to root or the server's user, and nobody else may write to it (chmod go-w)",
            path.display()
        )));
    }
    let mut pem = Vec::new();
    file.take(MAX_CA_BYTES)
        .read_to_end(&mut pem)
        .map_err(|e| io("cannot read", path, e))?;
    Ok(pem)
}

fn openbao_holder(
    url: &str,
    mount: &str,
    token_file: &Path,
    ca_file: Option<&Path>,
    lab: bool,
) -> Result<OpenBaoTransitKeyHolder> {
    let token = read_secret_file(token_file)?;
    if token.trim().is_empty() {
        return Err(invalid(format!(
            "{}: the token is empty",
            token_file.display()
        )));
    }
    let transport: Arc<dyn OpenBaoTransport> = if url.starts_with("http://") {
        tracing::warn!("OpenBao is reached over plain http: keys cross the network in clear");
        Arc::new(LabHttpTransport::new(url, lab)?)
    } else {
        let ca = ca_file.map(read_ca).transpose()?;
        Arc::new(TlsHttpTransport::new(url, ca.as_deref())?)
    };
    OpenBaoTransitKeyHolder::with_transport(
        OpenBaoConfig {
            base_url: url.to_owned(),
            mount: mount.to_owned(),
            token: OpenBaoToken::new(token.trim()),
            allow_insecure_http_lab: lab,
        },
        transport,
    )
}

/// An S3 store shared by the datasets that name it, with the turns that keep their uploads and
/// garbage collections apart.
#[derive(Clone)]
pub(crate) struct SharedRemote {
    pub(crate) store: Arc<dyn RemoteStore>,
    pub(crate) turns: Arc<RemoteTurns>,
    /// Content of [`REMOTE_TARGET_FILE`].
    pub(crate) target: String,
}

/// The key holders and S3 stores the configured datasets use. One that is refused concerns the
/// datasets that name it: they get the reason when they are opened, and the others open.
#[derive(Default)]
pub struct StorageServices {
    holders: HashMap<String, Opened<OpenHolder>>,
    remotes: HashMap<String, Opened<SharedRemote>>,
}

/// An open key holder. A `local-file` one can be copied.
#[derive(Clone)]
pub(crate) enum OpenHolder {
    Local(LocalHolder),
    Other(Arc<dyn KeyHolder>),
}

impl OpenHolder {
    fn keys(&self) -> Arc<dyn KeyHolder> {
        match self {
            Self::Local(local) => Arc::clone(&local.holder) as _,
            Self::Other(holder) => Arc::clone(holder),
        }
    }
}

/// A service, or why it did not open.
type Opened<T> = std::result::Result<T, (ErrorKind, String)>;

/// `opened` with the table it belongs to in the message of its error.
fn remember<T>(opened: Result<T>, who: &str) -> Opened<T> {
    opened.map_err(|e| {
        let e = context(who, e);
        (e.kind(), e.to_string())
    })
}

fn recall<T: Clone>(opened: &Opened<T>) -> Result<T> {
    opened
        .clone()
        .map_err(|(kind, message)| Error::new(kind, message))
}

impl std::fmt::Debug for StorageServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageServices")
            .field("key_holders", &self.holders.keys())
            .field("s3", &self.remotes.keys())
            .finish_non_exhaustive()
    }
}

/// `path` with the symlinks of the part that exists resolved.
pub(crate) fn real_path(path: &Path) -> Result<PathBuf> {
    for known in path.ancestors() {
        match known.canonicalize() {
            Ok(real) => {
                return Ok(match path.strip_prefix(known) {
                    Ok(rest) if rest.as_os_str().is_empty() => real,
                    Ok(rest) => real.join(rest),
                    Err(_) => path.to_owned(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io("cannot resolve", known, e)),
        }
    }
    Ok(path.to_owned())
}

/// Refuses a secret inside a directory whose copies would then carry it: the directories of any
/// dataset, and the sealed keys of any holder. The configuration check compares the paths as they
/// are written; this one follows symlinks. A path that cannot be resolved is taken as it is written: it
/// cannot be used either, and that is an error of the datasets that need it, not of the others.
fn check_secret_places(config: &Config) -> Result<()> {
    let real_path = |path: &Path| real_path(path).unwrap_or_else(|_| path.to_owned());
    let mut dirs = Vec::new();
    for d in &config.datasets {
        for dir in [&d.journal_dir, &d.metadata_dir, &d.data_dir] {
            dirs.push((format!("dataset \"{}\"", d.name), real_path(dir)));
        }
    }
    let mut secrets: Vec<(String, &Path)> = Vec::new();
    let mut holders = Vec::new();
    for h in &config.key_holders {
        let owner = format!("key_holder \"{}\"", h.name);
        match h.backend()? {
            KeyHolderBackend::LocalFile {
                dir,
                kek_file,
                copy_dir,
            } => {
                let dir = real_path(dir);
                if let Some((other, _)) = dirs
                    .iter()
                    .find(|(_, d)| dir.starts_with(d) || d.starts_with(&dir))
                {
                    return Err(invalid(format!(
                        "{owner}: dir overlaps a directory of {other} (after following symlinks)"
                    )));
                }
                if let Some(copies) = copy_dir.map(key_copies::real_place) {
                    let mut all = dirs.iter().chain(&holders);
                    let near = |d: &Path| copies.starts_with(d) || d.starts_with(&copies);
                    let other = all.find(|(_, d)| near(d)).map(|(name, _)| name);
                    if let Some(other) = other.or(near(&dir).then_some(&owner)) {
                        return Err(invalid(format!(
                            "{owner}: copy_dir overlaps a directory of {other} (after following symlinks)"
                        )));
                    }
                    holders.push((format!("{owner}, its copy_dir"), copies));
                }
                holders.push((owner.clone(), dir));
                secrets.push((format!("{owner}: kek_file"), kek_file));
            }
            KeyHolderBackend::OpenBao { token_file, .. } => {
                secrets.push((format!("{owner}: token_file"), token_file));
            }
            _ => {}
        }
    }
    for r in &config.s3 {
        secrets.push((
            format!("s3 \"{}\": credentials_file", r.name),
            &r.credentials_file,
        ));
    }
    dirs.append(&mut holders);
    for (what, path) in secrets {
        let path = real_path(path);
        if let Some((owner, _)) = dirs.iter().find(|(_, d)| path.starts_with(d)) {
            return Err(invalid(format!(
                "{what} is inside a directory of {owner} (after following symlinks): a copy of it would carry the secret"
            )));
        }
    }
    Ok(())
}

impl StorageServices {
    /// Opens every holder and store that a dataset names. No S3 request is made: a store that is
    /// down must not keep local data from being served.
    ///
    /// # Errors
    ///
    /// `InvalidConfig` for a secret in a place whose copies would carry it. A secret file, holder or
    /// store that is refused is the error of the datasets that name it.
    pub fn open(config: &Config) -> Result<Self> {
        Self::open_with(config, &config.datasets, true, s3::open)
    }

    /// As [`StorageServices::open`] for an offline command on one dataset, which must exist. No new
    /// key file is started.
    ///
    /// # Errors
    ///
    /// As [`StorageServices::open`]; `NotFound` if there is no such dataset yet.
    pub fn open_offline(config: &Config, dataset: &DatasetConfig) -> Result<Self> {
        require_existing(dataset)?;
        Self::open_with(config, std::slice::from_ref(dataset), false, s3::open)
    }

    /// As [`StorageServices::open`] for work on a copy of the datasets: every S3 store is
    /// unreachable. Its credentials are not read and nothing is sent, so the copy cannot change what
    /// belongs to the original, and data that only the store has is missed. All datasets must exist,
    /// and no new key file is started.
    ///
    /// # Errors
    ///
    /// As [`StorageServices::open`]; `NotFound` if a dataset does not exist.
    pub fn open_without_stores(config: &Config) -> Result<Self> {
        config.datasets.iter().try_for_each(require_existing)?;
        Self::open_with(config, &config.datasets, false, unreachable_store)
    }

    /// As [`StorageServices::open_without_stores`] for the one `dataset` that comes back from a backup. The
    /// key holder may be new too.
    pub(crate) fn open_for_restore(config: &Config, dataset: &DatasetConfig) -> Result<Self> {
        require_existing(dataset)?;
        Self::open_with(
            config,
            std::slice::from_ref(dataset),
            true,
            unreachable_store,
        )
    }

    /// `create`: a `local-file` holder without a key file starts one.
    fn open_with(
        config: &Config,
        datasets: &[DatasetConfig],
        create: bool,
        open_store: impl Fn(&S3RemoteConfig) -> Result<SharedRemote>,
    ) -> Result<Self> {
        check_secret_places(config)?;
        let mut out = Self::default();
        for d in datasets {
            if let Some(name) = d.key_holder.as_ref().filter(|_| d.encrypted())
                && !out.holders.contains_key(name)
                && let Some(cfg) = config.key_holders.iter().find(|h| &h.name == name)
            {
                let holder = open_holder(config, cfg, create);
                let holder = remember(holder, &format!("key_holder \"{name}\""));
                out.holders.insert(name.clone(), holder);
            }
            if let Some(name) = &d.s3
                && !out.remotes.contains_key(name)
                && let Some(cfg) = config.s3.iter().find(|r| &r.name == name)
            {
                let remote = remember(open_store(cfg), &format!("s3 \"{name}\""));
                out.remotes.insert(name.clone(), remote);
            }
        }
        Ok(out)
    }

    /// Whether what `cfg` names did open.
    pub(crate) fn check(&self, cfg: &DatasetConfig) -> Result<()> {
        if cfg.encrypted() {
            self.holder(cfg)?;
        }
        self.remote(cfg).map(drop)
    }

    /// As [`Self::holder`], for a dataset whose keys can be copied.
    pub(crate) fn local_holder(&self, cfg: &DatasetConfig) -> Result<LocalHolder> {
        match self.holder(cfg)? {
            OpenHolder::Local(local) => Ok(local),
            OpenHolder::Other(_) => Err(invalid(
                "the keys of this dataset are not in a local file".to_owned(),
            )),
        }
    }

    pub(crate) fn holder(&self, cfg: &DatasetConfig) -> Result<OpenHolder> {
        cfg.key_holder
            .as_ref()
            .and_then(|n| self.holders.get(n))
            .ok_or_else(|| invalid("the dataset is encrypted but has no key_holder".to_owned()))
            .and_then(recall)
    }

    pub(crate) fn remote(&self, cfg: &DatasetConfig) -> Result<Option<SharedRemote>> {
        cfg.s3
            .as_ref()
            .map(|n| {
                self.remotes
                    .get(n)
                    .ok_or_else(|| invalid(format!("unknown s3 \"{n}\"")))
                    .and_then(recall)
            })
            .transpose()
    }
}

/// A dataset that has a key in the holder `name`, so the key file of that is not missing for being new.
fn user_of<'a>(config: &'a Config, name: &str) -> Option<&'a str> {
    // All datasets, also those that a command does not open.
    let mut users = config
        .datasets
        .iter()
        .filter(|d| d.encrypted() && d.key_holder.as_deref() == Some(name));
    users.find_map(|d| {
        let store = d.metadata_dir.join(KEYSTORE_DIR).join(KEYSTORE_FILE);
        // One that cannot be looked at may be there. A first start that was cut off is repeated with a
        // new key.
        let unused = matches!(exists(&store), Ok(false))
            || matches!(exists(&d.metadata_dir.join(FIRST_START_FILE)), Ok(true));
        (!unused).then_some(d.name.as_str())
    })
}

/// Opens a `local-file` key holder; with `create`, one without a key file starts one.
pub(crate) fn open_local_holder(
    config: &Config,
    cfg: &KeyHolderConfig,
    create: bool,
) -> Result<LocalHolder> {
    let KeyHolderBackend::LocalFile {
        dir,
        kek_file,
        copy_dir,
    } = cfg.backend()?
    else {
        return Err(invalid(format!(
            "key_holder \"{}\" is not of kind = \"local-file\"",
            cfg.name
        )));
    };
    let kek = parse_kek(kek_file)?;
    let sealed = dir.join(SEALED_KEYS_FILE);
    if !exists(&sealed)? {
        if !create {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("{} is missing", sealed.display()),
            ));
        }
        if let Some(dataset) = user_of(config, &cfg.name) {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!(
                    "{} is missing, but dataset \"{dataset}\" has its keys there. Is the disk mounted?",
                    sealed.display()
                ),
            ));
        }
        tracing::warn!(
            dir = %dir.display(),
            "no sealed keys here: a new key file is started. If the keys should be here already, for example on a disk that is not mounted, stop and check"
        );
    }
    private_dir(dir)?;
    let holder = LocalSealedKeyHolder::open(dir, kek).map_err(|e| {
        if e.kind() == ErrorKind::Corrupt {
            context(
                "kek_file does not open the sealed keys, or they are damaged",
                e,
            )
        } else {
            e
        }
    })?;
    Ok(LocalHolder {
        holder: Arc::new(holder),
        copy_dir: copy_dir.map(Path::to_owned),
        others: key_copies::others(config, cfg),
    })
}

fn open_holder(config: &Config, cfg: &KeyHolderConfig, create: bool) -> Result<OpenHolder> {
    match cfg.backend()? {
        KeyHolderBackend::LocalFile { .. } => {
            open_local_holder(config, cfg, create).map(OpenHolder::Local)
        }
        KeyHolderBackend::OpenBao {
            url,
            mount,
            token_file,
            ca_file,
            allow_insecure_http_lab,
        } => {
            let holder = openbao_holder(url, mount, token_file, ca_file, allow_insecure_http_lab)?;
            Ok(OpenHolder::Other(Arc::new(holder)))
        }
        _ => Err(invalid(
            "this kind is not supported by this build".to_owned(),
        )),
    }
}

/// Checks the secret files and trust settings the datasets name, without creating anything or
/// using the network (`nerofs-server check`).
pub(crate) fn check_services(config: &Config) -> Result<()> {
    check_secret_places(config)?;
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
    for d in &config.datasets {
        if let Some(name) = d.key_holder.as_deref()
            && seen.insert(name, ()).is_none()
            && let Some(cfg) = config.key_holders.iter().find(|h| h.name == name)
        {
            let who = |e| context(&format!("key_holder \"{name}\""), e);
            match cfg.backend()? {
                KeyHolderBackend::LocalFile { kek_file, .. } => {
                    parse_kek(kek_file).map_err(who)?;
                }
                KeyHolderBackend::OpenBao {
                    url,
                    mount,
                    token_file,
                    ca_file,
                    allow_insecure_http_lab,
                } => {
                    openbao_holder(url, mount, token_file, ca_file, allow_insecure_http_lab)
                        .map_err(who)?;
                }
                _ => {}
            }
        }
        if let Some(name) = &d.s3
            && let Some(cfg) = config.s3.iter().find(|r| &r.name == name)
        {
            s3::check(cfg).map_err(|e| context(&format!("s3 \"{name}\""), e))?;
        }
    }
    Ok(())
}

/// Refuses a dataset whose data was written in the other mode, and marks a new object dataset.
/// `fresh` says that the dataset has never held anything.
pub(crate) fn pin_data_plane(metadata_dir: &Path, object: bool, fresh: bool) -> Result<()> {
    let path = metadata_dir.join(DATA_PLANE_FILE);
    let marked = exists(&path)?;
    match (object, marked) {
        (false, false) => Ok(()),
        (false, true) => Err(invalid(
            "the dataset was created with mode = \"object\"; the mode cannot be changed".to_owned(),
        )),
        (true, true) => {
            if read_private_file(&path, 64)? == OBJECT_MARK {
                Ok(())
            } else {
                Err(Error::new(
                    ErrorKind::UnsupportedFormat,
                    format!("{}: unknown data plane", path.display()),
                ))
            }
        }
        (true, false) if fresh => {
            create_private_file(&path, OBJECT_MARK.as_bytes())?;
            Ok(())
        }
        (true, false) => Err(invalid(format!(
            "the dataset was created with mode = \"native\"; the mode cannot be changed, create a new dataset \
                 and copy the files. If it was an object-mode dataset, {} is lost: restore metadata_dir",
            path.display()
        ))),
    }
}

/// Ties the dataset to the bucket that holds its copies.
pub(crate) fn pin_remote_target(metadata_dir: &Path, target: Option<&str>) -> Result<()> {
    let path = metadata_dir.join(REMOTE_TARGET_FILE);
    match (target, exists(&path)?) {
        (None, false) => Ok(()),
        (None, true) => Err(invalid(format!(
            "the dataset has copies in an S3 store (named in {}); keep its `s3` key. An unreachable store does not stop the dataset",
            path.display()
        ))),
        (Some(t), false) => {
            create_private_file(&path, t.as_bytes())?;
            Ok(())
        }
        (Some(t), true) if read_private_file(&path, 4096)? == t => Ok(()),
        (Some(_), true) => Err(invalid(format!(
            "`s3` points to another store than the one that holds the dataset's copies (named in {}). If every object was moved to the new one, delete that file",
            path.display()
        ))),
    }
}

/// Refuses `encryption = false` on a dataset that has keys.
pub(crate) fn refuse_lost_encryption(metadata_dir: &Path) -> Result<()> {
    if exists(&metadata_dir.join(KEYSTORE_DIR))? {
        return Err(invalid(
            "the dataset was created with encryption; encryption = false cannot be set later"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn root_domain(dir: &Path, fresh: bool) -> Result<DomainId> {
    let path = dir.join(ROOT_DOMAIN_FILE);
    if !exists(&path)? {
        if !fresh {
            return Err(lost_keys(&path));
        }
        let id = DomainId::random(&mut OsRng)?;
        create_private_file(&path, format!("{id}\n").as_bytes())?;
    }
    DomainId::from_str(read_private_file(&path, 128)?.trim())
        .map_err(|e| context(&path.display().to_string(), e))
}

fn lost_keys(path: &Path) -> Error {
    invalid(format!(
        "{} is missing: the dataset was created with encryption = false, or its keys are lost (restore metadata_dir from a backup)",
        path.display()
    ))
}

/// Gives a dataset that never held anything its id, and notes that its first start has begun.
/// `found` is the id in `metadata_dir`, if there is one.
///
/// Keys, uploaded objects and backups belong to an id. Metadata that looks new may still be a copy
/// or a part of a dataset in use, so an id that is already there is not used again:
///
/// - Without the note of a first start it belongs to a dataset whose metadata is lost or not
///   restored yet. That is refused.
/// - With the note, that start was interrupted, or this is a copy made during it and the dataset has
///   gone on elsewhere. This one gets a new id, and what the old one had here is set aside.
pub(crate) fn begin_first_start(
    metadata_dir: &Path,
    id_file: &Path,
    found: Option<DatasetId>,
) -> Result<DatasetId> {
    let note = metadata_dir.join(FIRST_START_FILE);
    let keystore = metadata_dir.join(KEYSTORE_DIR);
    let in_use = |path: &Path| {
        invalid(format!(
            "the dataset has neither metadata nor a journal, but {} says that it was in use: restore \
             metadata_dir, journal_dir and data_dir from one backup, or use new directories for a \
             new dataset",
            path.display()
        ))
    };
    if let Some(old) = found {
        if !exists(&note)? || read_private_file(&note, 128)?.trim() != old.to_string() {
            return Err(in_use(id_file));
        }
        if exists(&keystore)? && !exists(&keystore.join(KEYSTORE_FILE))? {
            // The attempt ended before it had a key, as when the key holder does not answer.
            for name in [ROOT_DOMAIN_FILE, KEYSTORE_LOCK_FILE] {
                remove_durably(&keystore.join(name))?;
            }
            let empty = std::fs::remove_dir(&keystore);
            tracing::debug!(removed = empty.is_ok(), "keystore without a key");
        }
        if exists(&keystore)? {
            let aside = metadata_dir.join(format!("{KEYSTORE_DIR}.unused-{old}"));
            std::fs::rename(&keystore, &aside).map_err(|e| io("cannot rename", &keystore, e))?;
        }
        remove_durably(id_file)?;
        tracing::warn!(
            old_id = %old,
            "an interrupted first start is repeated with a new dataset id; keys made for the old one were not deleted"
        );
    } else if exists(&keystore)? {
        return Err(in_use(&keystore));
    }
    let id = DatasetId::random(&mut OsRng)?;
    remove_durably(&note)?;
    for path in [&note, id_file] {
        if create_private_file(path, format!("{id}\n").as_bytes())? != Created::Yes {
            return Err(Error::new(
                ErrorKind::Io,
                format!("{}: created by someone else just now", path.display()),
            ));
        }
    }
    Ok(id)
}

/// The dataset is open: from now on its id is in use.
pub(crate) fn end_first_start(metadata_dir: &Path) -> Result<()> {
    remove_durably(&metadata_dir.join(FIRST_START_FILE))
}

/// Refuses `mode = "native"` when a file is there that only object-mode datasets have.
pub(crate) fn refuse_object_files(metadata_dir: &Path) -> Result<()> {
    for name in [KEYSTORE_DIR, REMOTE_TARGET_FILE, FIRST_START_FILE] {
        let path = metadata_dir.join(name);
        if exists(&path)? {
            return Err(invalid(format!(
                "{} shows that the dataset was created with mode = \"object\"; the mode cannot be changed",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Removes a file, if it is there, durably.
pub(crate) fn remove_durably(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io("cannot remove", path, e)),
    }
    sync_directory(path.parent().unwrap_or_else(|| Path::new("/")))
}

/// Makes the names in a directory durable.
pub(crate) fn sync_directory(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io("cannot sync", dir, e))
}

/// Loads the keys of an encrypted dataset; for a `fresh` one, creates them first. For a dataset that
/// has data, a missing key is an error and nothing is created.
///
/// A fresh dataset has an id that nothing used before ([`begin_first_start`]), so its keys cannot be in the
/// way of others. The only key that is ever deleted here is one made by this very call, if nothing
/// could be stored with it.
///
/// The key store stays open, and locked against other processes, for as long as the handle lives.
pub(crate) fn open_crypto(
    metadata_dir: &Path,
    id: DatasetId,
    opened: &OpenHolder,
    fresh: bool,
) -> Result<(Arc<DatasetCrypto>, KeyStoreHandle, Option<KeyCopyShown>)> {
    let holder = &opened.keys();
    let dir = metadata_dir.join(KEYSTORE_DIR);
    let file = dir.join(KEYSTORE_FILE);
    if !fresh && !exists(&file)? {
        return Err(lost_keys(&file));
    }
    private_dir(&dir)?;
    let domain = root_domain(&dir, fresh)?;
    let store = if fresh {
        if holder.wek_exists(id, WekEpoch::INITIAL)? {
            return Err(invalid(format!(
                "the key holder already has a key for the new dataset {id}; the key was not touched"
            )));
        }
        let mut store = FlatKeyStore::init(id, &**holder, &dir, &mut OsRng)?;
        store.create_domain(domain, &**holder, &mut OsRng)?;
        store
    } else {
        FlatKeyStore::open(id, &dir, &**holder)?
    };
    let mut store = HeldKeyStore::new(store, Arc::clone(holder), Box::new(OsRng));
    let mut shown = None;
    if let OpenHolder::Local(local) = opened {
        let (save, says) = local.copies(id, domain)?;
        if let Some(save) = save {
            store = store.with_copies(save);
        }
        shown = Some(says);
    }
    let crypto = DatasetCrypto::from_key_store(&store, domain, Box::new(OsRng))?;
    Ok((Arc::new(crypto), KeyStoreHandle::new(store), shown))
}

/// A [`RemoteStore`] that refuses requests once `stopping` is set, so that a shutdown waits for
/// at most one request and not for a whole upload queue.
pub(crate) struct StoppableRemote {
    pub(crate) inner: Arc<dyn RemoteStore>,
    pub(crate) stopping: Arc<AtomicBool>,
    pub(crate) answers: Arc<StoreAnswers>,
}

impl StoppableRemote {
    fn get(&self) -> Result<&dyn RemoteStore> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(Error::new(
                ErrorKind::Unavailable,
                "the server is shutting down",
            ));
        }
        Ok(&*self.inner)
    }
}

impl RemoteStore for StoppableRemote {
    fn caps(&self) -> RemoteCaps {
        self.inner.caps()
    }

    fn put_object(&self, key: &str, body: &[u8], opts: PutOpts) -> Result<PutReceipt> {
        let done = self.get()?.put_object(key, body, opts);
        self.answers.note(Asked::Store, done)
    }

    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        let done = self.get()?.get_range(key, start, len);
        self.answers.note(Asked::Read, done)
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let done = self.get()?.get_object(key);
        self.answers.note(Asked::Read, done)
    }

    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        let done = self.get()?.head_object(key);
        self.answers.note(Asked::Read, done)
    }

    fn delete_object(&self, key: &str) -> Result<()> {
        self.get()?.delete_object(key)
    }

    fn list_objects(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ObjectMeta>> {
        let done = self.get()?.list_objects(prefix, after, limit);
        self.answers.note(Asked::Read, done)
    }

    fn health(&self) -> RemoteHealth {
        self.inner.health()
    }
}

/// Content of [`REMOTE_TARGET_FILE`] for a store.
fn remote_target(cfg: &S3RemoteConfig) -> String {
    format!(
        "endpoint = {}\nbucket = {}\nprefix = {}\n",
        cfg.endpoint.trim_end_matches('/'),
        cfg.bucket,
        cfg.prefix.trim_matches('/')
    )
}

/// Stands in for the store `cfg` names.
#[expect(clippy::unnecessary_wraps, reason = "it takes the place of `s3::open`")]
fn unreachable_store(cfg: &S3RemoteConfig) -> Result<SharedRemote> {
    Ok(SharedRemote {
        store: Arc::new(NoStore),
        turns: Arc::default(),
        target: remote_target(cfg),
    })
}

/// The store of [`StorageServices::open_without_stores`].
struct NoStore;

fn no_store<T>() -> Result<T> {
    Err(Error::new(
        ErrorKind::Unavailable,
        "data_dir has no readable copy of this data, and the S3 store is not used here",
    ))
}

impl RemoteStore for NoStore {
    fn caps(&self) -> RemoteCaps {
        RemoteCaps {
            ranged_reads: true,
            conditional_put: true,
            versioning: false,
        }
    }

    fn put_object(&self, _: &str, _: &[u8], _: PutOpts) -> Result<PutReceipt> {
        no_store()
    }

    fn get_range(&self, _: &str, _: u64, _: usize) -> Result<Vec<u8>> {
        no_store()
    }

    fn get_object(&self, _: &str) -> Result<Vec<u8>> {
        no_store()
    }

    fn head_object(&self, _: &str) -> Result<ObjectMeta> {
        no_store()
    }

    fn delete_object(&self, _: &str) -> Result<()> {
        no_store()
    }

    fn list_objects(&self, _: &str, _: Option<&str>, _: usize) -> Result<Vec<ObjectMeta>> {
        no_store()
    }

    fn health(&self) -> RemoteHealth {
        RemoteHealth::Unavailable
    }
}

#[cfg(feature = "s3")]
mod s3 {
    use std::sync::Arc;
    use std::time::Duration;

    use nerofs_core::Result;
    use nerofs_core::config::S3RemoteConfig;
    use nerofs_storage::object::remote::{RemoteSecret, S3Config};
    use nerofs_storage::object::s3::S3RemoteStore;

    use super::{SharedRemote, invalid, read_ca, read_secret_file, remote_target};

    /// Reads `name = value` lines; `#` starts a comment line.
    fn load(cfg: &S3RemoteConfig) -> Result<S3Config> {
        let path = &cfg.credentials_file;
        let text = read_secret_file(path)?;
        let (mut id, mut secret, mut session) = (None, None, None);
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // The message names the line, not its text: that may be the secret.
            let bad = |why: &str| invalid(format!("{}: line {}: {why}", path.display(), n + 1));
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| bad("expected `name = value`"))?;
            let slot = match name.trim() {
                "access_key_id" => &mut id,
                "secret_access_key" => &mut secret,
                "session_token" => &mut session,
                _ => {
                    return Err(bad(
                        "the name must be access_key_id, secret_access_key or session_token",
                    ));
                }
            };
            if slot.replace(RemoteSecret::new(value.trim())).is_some() {
                return Err(bad("the name is used twice"));
            }
        }
        let missing = |what: &str| invalid(format!("{}: {what} is missing", path.display()));
        let out = S3Config {
            endpoint: cfg.endpoint.clone(),
            bucket: cfg.bucket.clone(),
            region: cfg.region.clone(),
            prefix: cfg.prefix.clone(),
            access_key_id: id.ok_or_else(|| missing("access_key_id"))?,
            secret_access_key: secret.ok_or_else(|| missing("secret_access_key"))?,
            session_token: session,
            allow_insecure_http_lab: cfg.allow_insecure_http_lab,
            force_path_style: cfg.path_style,
            request_timeout: Duration::from_secs(u64::from(cfg.request_timeout_secs)),
            ca_pem: cfg.ca_file.as_deref().map(read_ca).transpose()?,
        };
        out.validate()?;
        Ok(out)
    }

    pub(super) fn check(cfg: &S3RemoteConfig) -> Result<()> {
        load(cfg).map(drop)
    }

    pub(super) fn open(cfg: &S3RemoteConfig) -> Result<SharedRemote> {
        if cfg.endpoint.starts_with("http://") {
            tracing::warn!(s3 = %cfg.name, "the S3 store is reached over plain http");
        }
        Ok(SharedRemote {
            store: Arc::new(S3RemoteStore::open(&load(cfg)?)?),
            turns: Arc::default(),
            target: remote_target(cfg),
        })
    }
}

#[cfg(not(feature = "s3"))]
mod s3 {
    use nerofs_core::config::S3RemoteConfig;
    use nerofs_core::{Error, ErrorKind, Result};

    use super::SharedRemote;

    pub(super) fn check(_cfg: &S3RemoteConfig) -> Result<()> {
        Err(Error::new(
            ErrorKind::Unsupported,
            "this build has no S3 support (feature `s3`)",
        ))
    }

    pub(super) fn open(cfg: &S3RemoteConfig) -> Result<SharedRemote> {
        check(cfg)?;
        Err(Error::new(ErrorKind::Unsupported, "no S3 support"))
    }
}

#[cfg(test)]
mod tests {
    use nerofs_security::{DestroyReceipt, KeyHolderCaps};

    use super::*;

    /// Only its owner can write to it, whatever the umask: secrets in other directories are refused.
    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    struct Dirs {
        root: tempfile::TempDir,
        holder: OpenHolder,
    }

    impl Dirs {
        fn new() -> Self {
            let root = private_tempdir();
            let keys = root.path().join("keys");
            for dir in [&keys, &root.path().join("m")] {
                private_dir(dir).unwrap();
            }
            let holder =
                LocalSealedKeyHolder::open(&keys, SecretKey::from_bytes([1; KEY_LEN])).unwrap();
            Self {
                root,
                holder: OpenHolder::Local(LocalHolder {
                    holder: Arc::new(holder),
                    copy_dir: None,
                    others: Arc::new([]),
                }),
            }
        }

        fn metadata(&self) -> PathBuf {
            self.root.path().join("m")
        }
    }

    /// A key holder that answers and refuses to make keys.
    struct NoKeys;

    fn refused<T>() -> Result<T> {
        Err(Error::new(ErrorKind::Unavailable, "sealed"))
    }

    impl KeyHolder for NoKeys {
        fn capabilities(&self) -> KeyHolderCaps {
            KeyHolderCaps {
                kind: "test",
                can_confirm_destroy: false,
            }
        }
        fn create_wek(&self, _: DatasetId, _: WekEpoch, _: &mut dyn Rng) -> Result<()> {
            refused()
        }
        fn wek_exists(&self, _: DatasetId, _: WekEpoch) -> Result<bool> {
            Ok(false)
        }
        fn wrap(
            &self,
            _: DatasetId,
            _: WekEpoch,
            _: &[u8],
            _: &[u8],
            _: &mut dyn Rng,
        ) -> Result<Vec<u8>> {
            refused()
        }
        fn unwrap(&self, _: DatasetId, _: WekEpoch, _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
            refused()
        }
        fn destroy_wek(&self, _: DatasetId, _: WekEpoch) -> Result<DestroyReceipt> {
            refused()
        }
    }

    #[test]
    fn an_interrupted_first_start_is_repeated_with_a_new_id() {
        let d = Dirs::new();
        let id_file = d.metadata().join("dataset-id");
        let begin = |found| begin_first_start(&d.metadata(), &id_file, found);
        let mut ids = vec![begin(None).unwrap()];
        for with_keys in [false, true, true] {
            let old = *ids.last().unwrap();
            if with_keys {
                open_crypto(&d.metadata(), old, &d.holder, true).unwrap();
            }
            let new = begin(Some(old)).unwrap();
            assert!(!ids.contains(&new));
            assert!(!exists(&d.metadata().join(KEYSTORE_DIR)).unwrap());
            let aside = d.metadata().join(format!("{KEYSTORE_DIR}.unused-{old}"));
            assert_eq!(exists(&aside.join(KEYSTORE_FILE)).unwrap(), with_keys);
            // A copy of the interrupted attempt may be in use somewhere.
            assert_eq!(
                d.holder.keys().wek_exists(old, WekEpoch::INITIAL).unwrap(),
                with_keys
            );
            ids.push(new);
        }
        let last = *ids.last().unwrap();
        assert_eq!(
            read_private_file(&id_file, 128).unwrap().trim(),
            last.to_string()
        );
        open_crypto(&d.metadata(), last, &d.holder, true).unwrap();
        // Another id than the one that was started, a finished start, and keys without an id.
        begin(Some(ids[0])).unwrap_err();
        end_first_start(&d.metadata()).unwrap();
        begin(Some(last)).unwrap_err();
        begin(None).unwrap_err();
        open_crypto(&d.metadata(), last, &d.holder, false).unwrap();
    }

    /// A key holder that is down must not leave another directory with each attempt.
    #[test]
    fn an_attempt_that_got_no_key_leaves_nothing() {
        let d = Dirs::new();
        let id_file = d.metadata().join("dataset-id");
        let mut id = begin_first_start(&d.metadata(), &id_file, None).unwrap();
        for _ in 0..3 {
            let keystore = d.metadata().join(KEYSTORE_DIR);
            // The holder refuses to make a key: the store has taken its lock by then.
            let down = OpenHolder::Other(Arc::new(NoKeys));
            let e = open_crypto(&d.metadata(), id, &down, true).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unavailable);
            assert!(exists(&keystore).unwrap());
            id = begin_first_start(&d.metadata(), &id_file, Some(id)).unwrap();
        }
        let mut names: Vec<_> = std::fs::read_dir(d.metadata())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["dataset-id", FIRST_START_FILE]);
    }

    /// A key that is already there may protect something, whatever this directory looks like.
    #[test]
    fn a_new_dataset_does_not_take_a_key_that_exists() {
        let d = Dirs::new();
        let id = DatasetId::random(&mut OsRng).unwrap();
        let other = d.root.path().join("other");
        private_dir(&other).unwrap();
        open_crypto(&other, id, &d.holder, true).unwrap();
        open_crypto(&d.metadata(), id, &d.holder, true).unwrap_err();
        assert!(!exists(&d.metadata().join(KEYSTORE_DIR).join(KEYSTORE_FILE)).unwrap());
        open_crypto(&other, id, &d.holder, false).unwrap();
    }

    #[test]
    fn a_keystore_without_an_id_is_not_taken_for_a_new_dataset() {
        let d = Dirs::new();
        let id_file = d.metadata().join("dataset-id");
        let id = begin_first_start(&d.metadata(), &id_file, None).unwrap();
        open_crypto(&d.metadata(), id, &d.holder, true).unwrap();
        for file in [id_file.clone(), d.metadata().join(FIRST_START_FILE)] {
            std::fs::remove_file(file).unwrap();
        }
        let e = begin_first_start(&d.metadata(), &id_file, None).unwrap_err();
        assert!(e.message().contains("restore"), "{e}");
        assert!(!exists(&id_file).unwrap());
        open_crypto(&d.metadata(), id, &d.holder, false).unwrap();
    }

    #[test]
    fn a_secret_of_another_user_is_refused() {
        if !rustix::process::geteuid().is_root() {
            // Only root can give a file away.
            return;
        }
        let root = private_tempdir();
        let kek = root.path().join("kek");
        generate_kek_file(&kek).unwrap();
        parse_kek(&kek).unwrap();
        std::os::unix::fs::chown(&kek, Some(12_345), None).unwrap();
        let e = parse_kek(&kek).unwrap_err();
        assert!(e.message().contains("belong"), "{e}");
    }

    #[test]
    fn only_a_plain_file_in_a_safe_directory_is_read() {
        let root = private_tempdir();
        let p = |n: &str| root.path().join(n);
        generate_kek_file(&p("kek")).unwrap();
        parse_kek(&p("kek")).unwrap();
        std::fs::hard_link(p("kek"), p("twin")).unwrap();
        parse_kek(&p("kek")).unwrap_err();
        std::fs::remove_file(p("twin")).unwrap();
        // Others can replace the directory of the file.
        private_dir(&p("open/closed")).unwrap();
        generate_kek_file(&p("open/closed/kek")).unwrap();
        let mode = |m| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p("open"), std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o777);
        parse_kek(&p("open/closed/kek")).unwrap_err();
        generate_kek_file(&p("open/kek")).unwrap_err();
        mode(0o1777);
        parse_kek(&p("open/closed/kek")).unwrap();
        // A named pipe has no end.
        let pipe = p("ca.pem");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &pipe,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR,
            0,
        )
        .unwrap();
        read_ca(&pipe).unwrap_err();
        // Whoever can write to it chooses the server that gets the token.
        let ca = p("own.pem");
        std::fs::write(&ca, "x").unwrap();
        for (mode, good) in [(0o644, true), (0o664, false), (0o646, false)] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(read_ca(&ca).is_ok(), good, "{mode:o}");
            std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        // So does whoever can replace it, or the link to it.
        std::fs::write(p("open/ca.pem"), "x").unwrap();
        std::os::unix::fs::symlink(p("open/ca.pem"), p("link.pem")).unwrap();
        std::os::unix::fs::symlink(&ca, p("open/link.pem")).unwrap();
        std::os::unix::fs::symlink(&ca, p("good.pem")).unwrap();
        for open in ["open/ca.pem", "link.pem", "open/link.pem"] {
            read_ca(&p(open)).unwrap_err();
        }
        read_ca(&p("good.pem")).unwrap();
    }

    /// Members of the group could put another file in the place of the secret.
    #[test]
    fn a_secret_in_a_directory_that_the_group_may_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let root = private_tempdir();
        let kek = root.path().join("kek");
        generate_kek_file(&kek).unwrap();
        for (mode, good) in [(0o750, true), (0o770, false), (0o700, true)] {
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(parse_kek(&kek).is_ok(), good, "{mode:o}");
        }
    }

    #[test]
    fn a_store_takes_no_more_requests_once_the_server_stops() {
        let stopping = Arc::new(AtomicBool::new(false));
        let store = StoppableRemote {
            inner: Arc::new(NoStore),
            stopping: Arc::clone(&stopping),
            answers: Arc::new(StoreAnswers::new(std::time::Instant::now())),
        };
        let e = store.get_object("k").unwrap_err();
        assert!(!e.message().contains("shutting down"), "{e}");
        assert!(store.answers.sample().failing.is_some());
        stopping.store(true, Ordering::Release);
        for refused in [
            store.put_object("l", b"v", PutOpts::default()).map(drop),
            store.get_object("k").map(drop),
            store.get_range("k", 0, 1).map(drop),
            store.head_object("k").map(drop),
            store.delete_object("k"),
            store.list_objects("", None, 1).map(drop),
        ] {
            let e = refused.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Unavailable);
            assert!(e.message().contains("shutting down"), "{e}");
        }
    }

    #[test]
    fn a_secret_behind_a_symlink_into_a_dataset_is_refused() {
        let root = private_tempdir();
        let p = |n: &str| root.path().join(n);
        std::fs::create_dir(p("m")).unwrap();
        std::fs::create_dir(p("elsewhere")).unwrap();
        std::os::unix::fs::symlink(p("m"), p("link")).unwrap();
        let check = |kek: PathBuf, dir: PathBuf| {
            let text = format!(
                "config_version = 2\n[[dataset]]\nname = \"tank\"\nmode = \"object\"\nencryption = true\nkey_holder = \"k\"\n\
                 local_capacity_gib = 1\njournal_dir = {:?}\nmetadata_dir = {:?}\ndata_dir = {:?}\n\
                 [[key_holder]]\nname = \"k\"\nkind = \"local-file\"\ndir = {dir:?}\nkek_file = {kek:?}\n",
                p("j"),
                p("m"),
                p("d"),
            );
            let config = Config::from_toml_str(&text).unwrap();
            // Both users of the check ask before they read a secret or create anything.
            for refused in [
                StorageServices::open(&config)
                    .and_then(|s| s.holder(&config.datasets[0]).map(drop)),
                check_services(&config),
            ] {
                let e = refused.unwrap_err();
                assert_eq!(
                    e.message().contains("after following symlinks"),
                    check_secret_places(&config).is_err(),
                    "{e}"
                );
            }
            check_secret_places(&config)
        };
        check(p("elsewhere/kek"), p("keys")).unwrap();
        check(p("link/kek"), p("keys")).unwrap_err();
        check(p("elsewhere/kek"), p("link/keys")).unwrap_err();
        std::os::unix::fs::symlink(p("elsewhere"), p("keys2")).unwrap();
        check(p("elsewhere/kek"), p("keys2")).unwrap_err();
    }

    /// A key holder or store that is refused is the error of the datasets that name it.
    #[test]
    fn a_refused_service_concerns_only_its_datasets() {
        let root = private_tempdir();
        let p = |n: &str| root.path().join(n);
        generate_kek_file(&p("kek")).unwrap();
        let mut text = String::from("config_version = 2\n");
        for (name, holder, store) in [
            ("a", "good", ""),
            ("b", "bad", ""),
            ("c", "good", "s3 = \"x\"\n"),
        ] {
            text += &format!(
                "[[dataset]]\nname = \"{name}\"\nmode = \"object\"\nencryption = true\n\
                 key_holder = \"{holder}\"\nlocal_capacity_gib = 1\n{store}\
                 journal_dir = {:?}\nmetadata_dir = {:?}\ndata_dir = {:?}\n",
                p(&format!("{name}/j")),
                p(&format!("{name}/m")),
                p(&format!("{name}/d")),
            );
        }
        for (name, kek) in [("good", "kek"), ("bad", "none")] {
            text += &format!(
                "[[key_holder]]\nname = \"{name}\"\nkind = \"local-file\"\ndir = {:?}\nkek_file = {:?}\n",
                p(name),
                p(kek),
            );
        }
        text += &format!(
            "[[s3]]\nname = \"x\"\nendpoint = \"https://s3.example\"\nbucket = \"x\"\ncredentials_file = {:?}\n",
            p("none")
        );
        let config = Config::from_toml_str(&text).unwrap();
        // Offline commands start neither a dataset nor a key file.
        for refused in [
            StorageServices::open_without_stores(&config),
            StorageServices::open_offline(&config, &config.datasets[0]),
        ] {
            assert_eq!(refused.unwrap_err().kind(), ErrorKind::NotFound);
        }
        assert!(!p("good").exists() && !p("a").exists());
        let one = std::slice::from_ref(&config.datasets[0]);
        let services = StorageServices::open_with(&config, one, false, s3::open).unwrap();
        let e = services.holder(&config.datasets[0]).err().unwrap();
        assert!(e.message().contains("weks.sealed is missing"), "{e}");
        assert!(!p("good").exists());

        let services = StorageServices::open(&config).unwrap();
        let [a, b, c] = &config.datasets[..] else {
            unreachable!()
        };
        services.holder(a).unwrap();
        services.holder(c).unwrap();
        drop(services);
        // The disk of the key holder is not mounted. A dataset with a key there shows that.
        std::fs::remove_dir_all(p("good")).unwrap();
        std::fs::create_dir_all(p("c/m").join(KEYSTORE_DIR)).unwrap();
        std::fs::write(p("c/m").join(KEYSTORE_DIR).join(KEYSTORE_FILE), b"x").unwrap();
        let services = StorageServices::open(&config).unwrap();
        for d in [a, c] {
            let e = services.holder(d).err().unwrap();
            assert!(e.message().contains("\"c\" has its keys there"), "{e}");
        }
        assert!(!p("good").exists());
        // Its first start was cut off, so the key was never used.
        std::fs::write(p("c/m").join(FIRST_START_FILE), b"").unwrap();
        let services = StorageServices::open(&config).unwrap();
        services.holder(a).unwrap();
        let e = services.holder(b).err().unwrap();
        assert!(e.message().contains("key_holder \"bad\""), "{e}");
        assert!(services.remote(a).unwrap().is_none());
        let e = services.remote(c).err().unwrap();
        assert!(e.message().contains("s3 \"x\""), "{e}");
    }

    /// Datasets with one store must take turns: a collection lists what an upload adds.
    #[test]
    fn datasets_with_the_same_store_share_its_lock() {
        let mut text = String::from("config_version = 2\n");
        for (name, store) in [("a", "one"), ("b", "one"), ("c", "two")] {
            text += &format!(
                "[[dataset]]\nname = \"{name}\"\nmode = \"object\"\nencryption = false\n\
                 allow_unencrypted_s3 = true\ns3 = \"{store}\"\nlocal_capacity_gib = 1\n\
                 journal_dir = \"/x/{name}j\"\nmetadata_dir = \"/x/{name}m\"\ndata_dir = \"/x/{name}d\"\n"
            );
        }
        for store in ["one", "two"] {
            text += &format!(
                "[[s3]]\nname = \"{store}\"\nendpoint = \"https://s3.example\"\nbucket = \"{store}\"\n\
                 credentials_file = \"/x/cred\"\n"
            );
        }
        let config = Config::from_toml_str(&text).unwrap();
        let services =
            StorageServices::open_with(&config, &config.datasets, false, unreachable_store)
                .unwrap();
        let turns: Vec<_> = config
            .datasets
            .iter()
            .map(|d| services.remote(d).unwrap().unwrap().turns)
            .collect();
        assert!(Arc::ptr_eq(&turns[0], &turns[1]));
        assert!(!Arc::ptr_eq(&turns[0], &turns[2]));
    }
}
