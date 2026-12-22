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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nerofs_core::config::{Config, DatasetConfig, KeyHolderBackend, KeyHolderConfig};
use nerofs_core::crypto::SecretKey;
use nerofs_core::crypto::keys::KEY_LEN;
use nerofs_core::id::{DatasetId, DomainId, WekEpoch};
use nerofs_core::rand::{OsRng, Rng};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::secure_file::{Created, create_private_file, read_private_file};
use nerofs_security::keyholder::openbao::OpenBaoToken;
use nerofs_security::keyholder::{LabHttpTransport, TlsHttpTransport};
use nerofs_security::{
    FlatKeyStore, KeyHolder, LocalSealedKeyHolder, OpenBaoConfig, OpenBaoTransitKeyHolder,
    OpenBaoTransport,
};
use nerofs_storage::object::remote::{
    ObjectMeta, PutOpts, PutReceipt, RemoteCaps, RemoteHealth, RemoteStore,
};
use nerofs_vfs::DatasetCrypto;
use zeroize::Zeroizing;

use crate::datasets::private_dir;

/// Marks an object-mode dataset inside `metadata_dir`.
pub(crate) const DATA_PLANE_FILE: &str = "data-plane";
/// Names the S3 store of a dataset inside `metadata_dir`.
pub(crate) const REMOTE_TARGET_FILE: &str = "remote-target";
/// Directory of the wrapped keys inside `metadata_dir`.
pub(crate) const KEYSTORE_DIR: &str = "keystore";
const KEYSTORE_FILE: &str = "keystore.nfks";
/// In `metadata_dir` while the first keys of the dataset it names are being created. Only then may a
/// wrapping key be destroyed: it was made by that attempt and protects nothing.
const CREATING_KEYS_FILE: &str = "creating-keys";
const ROOT_DOMAIN_FILE: &str = "root-domain-id";
const OBJECT_MARK: &str = "object\n";

const MAX_SECRET_BYTES: u64 = 16 * 1024;
const MAX_CA_BYTES: u64 = 1024 * 1024;

fn invalid(message: String) -> Error {
    Error::new(ErrorKind::InvalidConfig, message)
}

fn io(what: &str, path: &Path, e: std::io::Error) -> Error {
    Error::new(ErrorKind::Io, format!("{what} {}", path.display())).with_source(e)
}

fn exists(path: &Path) -> Result<bool> {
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

/// Reads a secret file. It must be a regular file (not a symlink) that only the server's user or
/// root can have written and that others cannot read: owned by the server's user with no group or
/// other permissions, or owned by root and at most readable by a group (`root:nerofs 0640`). Its
/// directory must not be writable by group or others.
pub(crate) fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let refuse = |why: &str| Err(invalid(format!("{}: {why}", path.display())));
    let euid = rustix::process::geteuid().as_raw();
    let dir = path.parent().unwrap_or_else(|| Path::new("/"));
    let dir_md = std::fs::metadata(dir).map_err(|e| io("cannot inspect", dir, e))?;
    if (dir_md.uid() != 0 && dir_md.uid() != euid) || dir_md.mode() & 0o022 != 0 {
        return refuse(
            "the directory of a secret must belong to root or the server's user and not be writable by group or others",
        );
    }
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
/// `AlreadyExists` if the file exists; `Io` if it cannot be written.
pub fn generate_kek_file(path: &Path) -> Result<()> {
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

fn parse_kek(path: &Path) -> Result<SecretKey> {
    let text = read_secret_file(path)?;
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

/// Reads a file of CA certificates. It is not secret, so only its size is limited.
fn read_ca(path: &Path) -> Result<Vec<u8>> {
    let mut pem = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_CA_BYTES).read_to_end(&mut pem))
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

/// An S3 store shared by the datasets that name it, with the lock that keeps their uploads and
/// garbage collections apart.
#[derive(Clone)]
pub(crate) struct SharedRemote {
    pub(crate) store: Arc<dyn RemoteStore>,
    pub(crate) lock: Arc<Mutex<()>>,
    /// Content of [`REMOTE_TARGET_FILE`].
    pub(crate) target: String,
}

/// The key holders and S3 stores the configured datasets use.
#[derive(Default)]
pub struct StorageServices {
    holders: HashMap<String, Arc<dyn KeyHolder>>,
    remotes: HashMap<String, SharedRemote>,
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
fn real_path(path: &Path) -> Result<PathBuf> {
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
/// are written; this one follows symlinks.
fn check_secret_places(config: &Config) -> Result<()> {
    let mut dirs = Vec::new();
    for d in &config.datasets {
        for dir in [&d.journal_dir, &d.metadata_dir, &d.data_dir] {
            dirs.push((format!("dataset \"{}\"", d.name), real_path(dir)?));
        }
    }
    let mut secrets: Vec<(String, &Path)> = Vec::new();
    let mut holders = Vec::new();
    for h in &config.key_holders {
        let owner = format!("key_holder \"{}\"", h.name);
        match h.backend()? {
            KeyHolderBackend::LocalFile { dir, kek_file } => {
                let dir = real_path(dir)?;
                if let Some((other, _)) = dirs
                    .iter()
                    .find(|(_, d)| dir.starts_with(d) || d.starts_with(&dir))
                {
                    return Err(invalid(format!(
                        "{owner}: dir overlaps a directory of {other} (after following symlinks)"
                    )));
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
        let path = real_path(path)?;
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
    /// A secret file, holder or store that is refused, with its table named.
    pub fn open(config: &Config) -> Result<Self> {
        check_secret_places(config)?;
        let mut out = Self::default();
        for d in &config.datasets {
            if let Some(name) = d.key_holder.as_ref().filter(|_| d.encrypted())
                && !out.holders.contains_key(name)
                && let Some(cfg) = config.key_holders.iter().find(|h| &h.name == name)
            {
                let holder = Self::open_holder(cfg)
                    .map_err(|e| context(&format!("key_holder \"{name}\""), e))?;
                out.holders.insert(name.clone(), holder);
            }
            if let Some(name) = &d.s3
                && !out.remotes.contains_key(name)
                && let Some(cfg) = config.s3.iter().find(|r| &r.name == name)
            {
                let remote = s3::open(cfg).map_err(|e| context(&format!("s3 \"{name}\""), e))?;
                out.remotes.insert(name.clone(), remote);
            }
        }
        Ok(out)
    }

    fn open_holder(cfg: &KeyHolderConfig) -> Result<Arc<dyn KeyHolder>> {
        match cfg.backend()? {
            KeyHolderBackend::LocalFile { dir, kek_file } => {
                let kek = parse_kek(kek_file)?;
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
                Ok(Arc::new(holder))
            }
            KeyHolderBackend::OpenBao {
                url,
                mount,
                token_file,
                ca_file,
                allow_insecure_http_lab,
            } => Ok(Arc::new(openbao_holder(
                url,
                mount,
                token_file,
                ca_file,
                allow_insecure_http_lab,
            )?)),
            _ => Err(invalid(
                "this kind is not supported by this build".to_owned(),
            )),
        }
    }

    pub(crate) fn holder(&self, cfg: &DatasetConfig) -> Result<Arc<dyn KeyHolder>> {
        cfg.key_holder
            .as_ref()
            .and_then(|n| self.holders.get(n))
            .cloned()
            .ok_or_else(|| invalid("the dataset is encrypted but has no key_holder".to_owned()))
    }

    pub(crate) fn remote(&self, cfg: &DatasetConfig) -> Result<Option<SharedRemote>> {
        cfg.s3
            .as_ref()
            .map(|n| {
                self.remotes
                    .get(n)
                    .cloned()
                    .ok_or_else(|| invalid(format!("unknown s3 \"{n}\"")))
            })
            .transpose()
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
        (true, false) => Err(invalid(
            "the dataset was created with mode = \"native\"; the mode cannot be changed, create a new dataset and copy the files"
                .to_owned(),
        )),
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

fn root_domain(dir: &Path, fresh: bool) -> Result<DomainId> {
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

/// Prepares the holder for the first keys of dataset `id`, and notes that they are being created.
fn begin_keys(creating: &Path, id: DatasetId, holder: &dyn KeyHolder) -> Result<()> {
    let mark = format!("{id}\n");
    let ours = exists(creating)? && read_private_file(creating, 128)? == mark;
    let there = holder.wek_exists(id, WekEpoch::INITIAL)?;
    if ours {
        if there {
            holder.destroy_wek(id, WekEpoch::INITIAL)?;
        }
        return Ok(());
    }
    if there {
        return Err(invalid(format!(
            "the key holder already has a key for dataset {id}, but the dataset has no metadata and no keystore. If it is being restored, restore all of its directories first; the key was not touched. For a new, empty dataset delete the file dataset-id in metadata_dir"
        )));
    }
    remove_mark(creating)?;
    create_private_file(creating, mark.as_bytes())?;
    Ok(())
}

/// Removes a marker file durably.
fn remove_mark(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io("cannot remove", path, e)),
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("/"));
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io("cannot sync", dir, e))
}

/// Loads the keys of an encrypted dataset; for a `fresh` one, creates them first.
///
/// Every step can be repeated after a crash, because nothing is encrypted before all of them are
/// done. For a dataset that has data, a missing key is an error and nothing is created. A dataset
/// can also look new because only part of it was restored; a wrapping key that this function did
/// not make itself is therefore never replaced.
pub(crate) fn open_crypto(
    metadata_dir: &Path,
    id: DatasetId,
    holder: &dyn KeyHolder,
    fresh: bool,
) -> Result<Arc<DatasetCrypto>> {
    let dir = metadata_dir.join(KEYSTORE_DIR);
    let file = dir.join(KEYSTORE_FILE);
    if !exists(&file)? && !fresh {
        return Err(lost_keys(&file));
    }
    let creating = metadata_dir.join(CREATING_KEYS_FILE);
    private_dir(&dir)?;
    let domain = root_domain(&dir, fresh)?;
    let mut store = if exists(&file)? {
        FlatKeyStore::open(id, &dir, holder)?
    } else {
        begin_keys(&creating, id, holder)?;
        FlatKeyStore::init(id, holder, &dir, &mut OsRng)?
    };
    if fresh && !store.has_live_domain(domain) {
        store.create_domain(domain, holder, &mut OsRng)?;
    }
    remove_mark(&creating)?;
    let dataset_key = store.unwrap_dataset_key(holder)?;
    let domain_key = store.unwrap_domain_key(domain, holder)?;
    Ok(Arc::new(DatasetCrypto::new_single_domain(
        id,
        domain,
        &dataset_key,
        &domain_key,
        Box::new(OsRng),
    )?))
}

/// A [`RemoteStore`] that refuses requests once `stopping` is set, so that a shutdown waits for
/// at most one request and not for a whole upload queue.
pub(crate) struct StoppableRemote {
    pub(crate) inner: Arc<dyn RemoteStore>,
    pub(crate) stopping: Arc<AtomicBool>,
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
        self.get()?.put_object(key, body, opts)
    }

    fn get_range(&self, key: &str, start: u64, len: usize) -> Result<Vec<u8>> {
        self.get()?.get_range(key, start, len)
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        self.get()?.get_object(key)
    }

    fn head_object(&self, key: &str) -> Result<ObjectMeta> {
        self.get()?.head_object(key)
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
        self.get()?.list_objects(prefix, after, limit)
    }

    fn health(&self) -> RemoteHealth {
        self.inner.health()
    }
}

#[cfg(feature = "s3")]
mod s3 {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use nerofs_core::Result;
    use nerofs_core::config::S3RemoteConfig;
    use nerofs_storage::object::remote::{RemoteSecret, S3Config};
    use nerofs_storage::object::s3::S3RemoteStore;

    use super::{SharedRemote, invalid, read_ca, read_secret_file};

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
            lock: Arc::new(Mutex::new(())),
            target: format!(
                "endpoint = {}\nbucket = {}\nprefix = {}\n",
                cfg.endpoint.trim_end_matches('/'),
                cfg.bucket,
                cfg.prefix.trim_matches('/')
            ),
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
    use super::*;

    const ID: DatasetId = DatasetId::from_bytes([7; 16]);

    struct Dirs {
        root: tempfile::TempDir,
        holder: LocalSealedKeyHolder,
    }

    impl Dirs {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let keys = root.path().join("keys");
            for dir in [&keys, &root.path().join("m")] {
                private_dir(dir).unwrap();
            }
            let holder =
                LocalSealedKeyHolder::open(&keys, SecretKey::from_bytes([1; KEY_LEN])).unwrap();
            Self { root, holder }
        }

        fn metadata(&self) -> PathBuf {
            self.root.path().join("m")
        }

        fn open(&self, fresh: bool) -> Result<Arc<DatasetCrypto>> {
            open_crypto(&self.metadata(), ID, &self.holder, fresh)
        }
    }

    #[test]
    fn a_first_start_that_was_interrupted_is_repeated() {
        let mark = format!("{ID}\n");
        // Interrupted before and after the holder made the wrapping key.
        for made in [false, true] {
            let d = Dirs::new();
            create_private_file(&d.metadata().join(CREATING_KEYS_FILE), mark.as_bytes()).unwrap();
            if made {
                d.holder
                    .create_wek(ID, WekEpoch::INITIAL, &mut OsRng)
                    .unwrap();
            }
            d.open(true).unwrap();
            assert!(!exists(&d.metadata().join(CREATING_KEYS_FILE)).unwrap());
            // Interrupted after the store was complete, and a normal start.
            create_private_file(&d.metadata().join(CREATING_KEYS_FILE), mark.as_bytes()).unwrap();
            d.open(true).unwrap();
            d.open(false).unwrap();
        }
    }

    #[test]
    fn a_wrapping_key_of_another_attempt_is_never_replaced() {
        let d = Dirs::new();
        d.open(true).unwrap();
        let keystore = d.metadata().join(KEYSTORE_DIR);
        let saved = d.root.path().join("saved");
        std::fs::rename(&keystore, &saved).unwrap();
        // The marker of another dataset does not count either.
        for foreign_mark in [false, true] {
            if foreign_mark {
                let other = format!("{}\n", DatasetId::from_bytes([8; 16]));
                create_private_file(&d.metadata().join(CREATING_KEYS_FILE), other.as_bytes())
                    .unwrap();
            }
            for _ in 0..2 {
                assert_eq!(d.open(true).unwrap_err().kind(), ErrorKind::InvalidConfig);
            }
        }
        std::fs::remove_dir_all(&keystore).unwrap();
        std::fs::rename(&saved, &keystore).unwrap();
        d.open(false).unwrap();
    }

    #[test]
    fn a_secret_behind_a_symlink_into_a_dataset_is_refused() {
        let root = tempfile::tempdir().unwrap();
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
            check_secret_places(&Config::from_toml_str(&text).unwrap())
        };
        check(p("elsewhere/kek"), p("keys")).unwrap();
        check(p("link/kek"), p("keys")).unwrap_err();
        check(p("elsewhere/kek"), p("link/keys")).unwrap_err();
        std::os::unix::fs::symlink(p("elsewhere"), p("keys2")).unwrap();
        check(p("elsewhere/kek"), p("keys2")).unwrap_err();
    }
}
