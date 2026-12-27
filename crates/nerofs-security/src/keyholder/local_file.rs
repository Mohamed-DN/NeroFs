// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Local sealed-file [`KeyHolder`] (ADR-0014 D7, Q2-06).
//!
//! Because flash storage and host backups cannot prove physical deletion of a previous file
//! version, [`LocalSealedKeyHolder::capabilities`] ALWAYS reports `can_confirm_destroy = false`
//! and [`LocalSealedKeyHolder::destroy_wek`] returns `DestroyReceipt { confirmed: false, .. }`.
//! Erase receipts using this holder are therefore capped at `KeysDeleted`.

mod key_copy;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nerofs_core::crypto::{SecretKey, Wek, aead_open, aead_seal, derive_labeled_aead};
use nerofs_core::format::{Access, FormatStamp, FormatSupport};
use nerofs_core::id::{DatasetId, WekEpoch};
use nerofs_core::rand::Rng;
use nerofs_core::{Error, ErrorKind, Result};
use zeroize::{Zeroize, Zeroizing};

use super::{
    DestroyReceipt, KeyHolder, KeyHolderCaps, WRAP_SALT_LEN, unwrap_with_wek, wrap_with_wek,
};

pub use key_copy::{
    Fit, KeyCopies, KeyCopy, KeyCopyNote, KeyCopyPlace, KeyCopyPlan, KeyStoreFingerprint, NoCopies,
    PassedOver, PendingKeyCopy,
};

const FILE_MAGIC: [u8; 4] = *b"NFKH";
const FILE_VERSION: u16 = 1;
const FILE_NAME: &str = "weks.sealed";
const TMP_NAME: &str = "weks.sealed.tmp";
const LOCK_NAME: &str = "weks.lock";

const STAMP_SUPPORT: FormatSupport = FormatSupport {
    min_version: FILE_VERSION,
    max_version: FILE_VERSION,
    known_ro_compat: 0,
    known_incompat: 0,
};

/// Largest key file that is read, and therefore the largest that is written.
pub(crate) const MAX_KEY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// File-backed key holder sealing all `WEK_n` entries under a root `KEK`.
///
/// Every change rewrites the whole file from memory, so an open holder locks its directory: a second
/// instance could drop keys that the first one created, or bring destroyed ones back.
#[derive(Debug)]
pub struct LocalSealedKeyHolder {
    dir: PathBuf,
    kek: SecretKey,
    state: Mutex<BTreeMap<(DatasetId, WekEpoch), Wek>>,
    _lock: File,
}

impl LocalSealedKeyHolder {
    /// Opens or creates a sealed key-holder file inside `dir`.
    ///
    /// On Linux, `dir` must be an existing directory owned by the effective uid with no group or
    /// other permissions (`mode & 0o077 == 0`) and must not be a symlink.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::PermissionDenied`] on unsafe directory permissions/owner,
    /// [`ErrorKind::UnsupportedFormat`] on unknown file version, [`ErrorKind::Corrupt`] on
    /// authentication failure, [`ErrorKind::Unavailable`] if another instance has it open, or
    /// [`ErrorKind::Io`] on filesystem error.
    pub fn open(dir: impl Into<PathBuf>, kek: SecretKey) -> Result<Self> {
        let dir = dir.into();
        check_private_dir(&dir)?;
        let lock = lock_private_dir(&dir, LOCK_NAME)?;
        let path = dir.join(FILE_NAME);
        let state = match fs::symlink_metadata(&path) {
            Ok(_) => {
                let bytes = read_regular_private(&path)?;
                decode_state(&bytes, &kek)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(Error::from(e)),
        };
        Ok(Self {
            dir,
            kek,
            state: Mutex::new(state),
            _lock: lock,
        })
    }

    fn persist(&self, map: &BTreeMap<(DatasetId, WekEpoch), Wek>, rng: &mut dyn Rng) -> Result<()> {
        let encoded = encode_state(map, &self.kek, rng)?;
        atomic_write_private(&self.dir, FILE_NAME, TMP_NAME, &encoded)
    }

    /// After a write that failed: the new file may be in place although it is not sure to survive a
    /// power cut. What the next start would read is used from now on, so that no key works that is gone
    /// then. A file that cannot be read changes nothing.
    fn reload(&self, map: &mut BTreeMap<(DatasetId, WekEpoch), Wek>) {
        let read = read_regular_private(&self.dir.join(FILE_NAME));
        if let Ok(stored) = read.and_then(|bytes| decode_state(&bytes, &self.kek)) {
            *map = stored;
        }
    }

    fn persist_with_fresh_salt(&self, map: &BTreeMap<(DatasetId, WekEpoch), Wek>) -> Result<()> {
        let mut rng = nerofs_core::rand::OsRng;
        self.persist(map, &mut rng)
    }
}

impl KeyHolder for LocalSealedKeyHolder {
    fn capabilities(&self) -> KeyHolderCaps {
        KeyHolderCaps {
            kind: "local-sealed-file",
            // Flash / host backups cannot prove deletion of superseded file blocks (ADR-0014 D7).
            can_confirm_destroy: false,
        }
    }

    fn create_wek(&self, dataset_id: DatasetId, epoch: WekEpoch, rng: &mut dyn Rng) -> Result<()> {
        let mut map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let key = (dataset_id, epoch);
        if map.contains_key(&key) {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                format!("WEK {dataset_id}:{epoch} already exists"),
            ));
        }
        let wek = Wek::from_secret(SecretKey::random(rng)?);
        map.insert(key, wek);
        if let Err(e) = self.persist(&map, rng) {
            map.remove(&key);
            self.reload(&mut map);
            return Err(e);
        }
        Ok(())
    }

    fn wek_exists(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<bool> {
        let map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        Ok(map.contains_key(&(dataset_id, epoch)))
    }

    fn wrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>> {
        let map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let wek = map.get(&(dataset_id, epoch)).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("WEK {dataset_id}:{epoch} not found"),
            )
        })?;
        wrap_with_wek(wek, aad, plaintext, rng)
    }

    fn unwrap(
        &self,
        dataset_id: DatasetId,
        epoch: WekEpoch,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<Vec<u8>> {
        let map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let wek = map.get(&(dataset_id, epoch)).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("WEK {dataset_id}:{epoch} not found"),
            )
        })?;
        unwrap_with_wek(wek, aad, wrapped)
    }

    fn destroy_wek(&self, dataset_id: DatasetId, epoch: WekEpoch) -> Result<DestroyReceipt> {
        let mut map = self
            .state
            .lock()
            .map_err(|_| Error::new(ErrorKind::Io, "local key holder lock poisoned"))?;
        let removed = map.remove(&(dataset_id, epoch));
        if removed.is_some()
            && let Err(e) = self.persist_with_fresh_salt(&map)
        {
            if let Some(wek) = removed {
                map.insert((dataset_id, epoch), wek);
            }
            self.reload(&mut map);
            return Err(e);
        }
        if removed.is_none() {
            // An earlier try may have written the file and then failed to sync its name.
            sync_dir(&self.dir)?;
        }
        Ok(DestroyReceipt {
            confirmed: false,
            holder_kind: "local-sealed-file".to_owned(),
            detail: "removed from live sealed file; physical erasure on storage/backups is unconfirmed (receipt capped at KeysDeleted)".to_owned(),
        })
    }
}

fn encode_state(
    map: &BTreeMap<(DatasetId, WekEpoch), Wek>,
    kek: &SecretKey,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>> {
    let count = u32::try_from(map.len())
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "too many WEKs"))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(4 + map.len() * (16 + 8 + 32)));
    plain.extend_from_slice(&count.to_be_bytes());
    for ((ds, epoch), wek) in map {
        plain.extend_from_slice(&ds.to_bytes());
        plain.extend_from_slice(&epoch.to_be_bytes());
        plain.extend_from_slice(wek.secret().as_bytes());
    }

    let stamp = FormatStamp::current(STAMP_SUPPORT).encode();
    let mut salt = [0u8; WRAP_SALT_LEN];
    rng.fill_bytes(&mut salt)?;
    let mut aad = Vec::with_capacity(4 + FormatStamp::ENCODED_LEN + WRAP_SALT_LEN);
    aad.extend_from_slice(&FILE_MAGIC);
    aad.extend_from_slice(&stamp);
    aad.extend_from_slice(&salt);

    let (key, nonce) = derive_labeled_aead(kek, &salt, b"nerofs local-kh v1")?;
    let ct = aead_seal(&key, &nonce, &aad, &plain)?;

    let mut out = Vec::with_capacity(aad.len() + ct.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decode_state(bytes: &[u8], kek: &SecretKey) -> Result<BTreeMap<(DatasetId, WekEpoch), Wek>> {
    const HDR: usize = 4 + FormatStamp::ENCODED_LEN + WRAP_SALT_LEN;
    if bytes.len() < HDR + 16 {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "local sealed key holder file truncated",
        ));
    }
    if bytes[0..4] != FILE_MAGIC {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "local sealed key holder magic mismatch",
        ));
    }
    let stamp = FormatStamp::decode(&bytes[4..4 + FormatStamp::ENCODED_LEN])?;
    // Every change writes the file anew, without the feature that this build does not know.
    if stamp.check(STAMP_SUPPORT)? != Access::ReadWrite {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "a newer version of NeroFS has changed the key file; upgrade NeroFS",
        ));
    }
    let mut salt = [0u8; WRAP_SALT_LEN];
    salt.copy_from_slice(&bytes[4 + FormatStamp::ENCODED_LEN..HDR]);
    let (key, nonce) = derive_labeled_aead(kek, &salt, b"nerofs local-kh v1")?;
    let plain = Zeroizing::new(aead_open(&key, &nonce, &bytes[..HDR], &bytes[HDR..])?);
    if plain.len() < 4 {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "local sealed key holder body truncated",
        ));
    }
    let count = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
    let entry_len = 16usize + 8 + 32;
    let expected = count
        .checked_mul(entry_len)
        .and_then(|n| 4usize.checked_add(n))
        .ok_or_else(|| Error::new(ErrorKind::Corrupt, "WEK count overflow"))?;
    if plain.len() != expected {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "local sealed key holder entry count mismatch",
        ));
    }
    let mut map = BTreeMap::new();
    let mut pos = 4;
    for _ in 0..count {
        let mut ds = [0u8; 16];
        ds.copy_from_slice(&plain[pos..pos + 16]);
        pos += 16;
        let epoch = WekEpoch::from_be_bytes([
            plain[pos],
            plain[pos + 1],
            plain[pos + 2],
            plain[pos + 3],
            plain[pos + 4],
            plain[pos + 5],
            plain[pos + 6],
            plain[pos + 7],
        ]);
        pos += 8;
        let mut raw_key = [0u8; 32];
        raw_key.copy_from_slice(&plain[pos..pos + 32]);
        pos += 32;
        let k = (DatasetId::from_bytes(ds), epoch);
        if map.contains_key(&k) {
            raw_key.zeroize();
            return Err(Error::new(
                ErrorKind::Corrupt,
                "duplicate WEK entry in local sealed key holder",
            ));
        }
        map.insert(k, Wek::from_secret(SecretKey::from_bytes(raw_key)));
        raw_key.zeroize();
    }
    Ok(map)
}

#[cfg(target_os = "linux")]
pub(crate) fn check_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("cannot inspect key directory {}: {e}", dir.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "key directory {} must be a real directory (not a symlink)",
                dir.display()
            ),
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "key directory {} must be owned by effective uid {euid}",
                dir.display()
            ),
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "key directory {} must have no group/other permissions (mode {:o})",
                dir.display(),
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn check_private_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("cannot inspect key directory {}: {e}", dir.display()),
        )
    })?;
    if !meta.is_dir() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("key directory {} must be a directory", dir.display()),
        ));
    }
    Ok(())
}

pub(crate) fn read_regular_private(path: &Path) -> Result<Vec<u8>> {
    read_private_up_to(path, MAX_KEY_FILE_BYTES)
}

#[cfg(target_os = "linux")]
fn read_private_up_to(path: &Path, most: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("cannot open key file {}: {e}", path.display()),
        )
    })?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("key file {} must be a regular file", path.display()),
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid || (meta.mode() & 0o077 != 0) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("key file {} must be private to uid {euid}", path.display()),
        ));
    }
    if meta.len() > most {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "key file exceeds maximum allowed size",
        ));
    }
    let mut out = Vec::new();
    file.take(most + 1).read_to_end(&mut out)?;
    if out.len() as u64 > most {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "key file grew past maximum allowed size",
        ));
    }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn read_private_up_to(path: &Path, _: u64) -> Result<Vec<u8>> {
    fs::read(path).map_err(Error::from)
}

/// Takes an exclusive lock on `dir` through the file `lock_name`, held until the result is dropped.
///
/// The lock file stays behind: removing it would let two owners lock different files.
pub(crate) fn lock_private_dir(dir: &Path, lock_name: &str) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
    }
    let file = opts.open(dir.join(lock_name))?;
    // A child process shares the descriptors of its parent until it runs its own program, so a lock
    // can outlive its owner for a moment.
    let mut tries = 0;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    format!("key directory {} is already in use", dir.display()),
                ));
            }
            Err(TryLockError::Error(e)) => return Err(Error::from(e)),
        }
    }
}

pub(crate) fn atomic_write_private(
    dir: &Path,
    file_name: &str,
    tmp_name: &str,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "key file would exceed the size that can be read back",
        ));
    }
    let tmp_path = dir.join(tmp_name);
    let final_path = dir.join(file_name);
    let _ = fs::remove_file(&tmp_path);

    let mut file = create_private(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, &final_path)?;
    sync_dir(dir)
}

/// A new file that only its owner can read.
fn create_private(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

/// Makes the names in `dir` durable. On systems other than Unix a directory cannot be synced this way,
/// and the call does nothing.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    fault::check_dir_sync()?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Injects a failure of a directory sync, after the rename that it should make durable.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    use nerofs_core::{Error, ErrorKind, Result};

    thread_local! {
        static SYNCS_UNTIL_FAILURE: Cell<Option<u32>> = const { Cell::new(None) };
    }

    /// Lets `ok` directory syncs of this thread succeed and fails the next one.
    pub(crate) fn fail_dir_sync_after(ok: u32) {
        SYNCS_UNTIL_FAILURE.set(Some(ok));
    }

    pub(super) fn check_dir_sync() -> Result<()> {
        match SYNCS_UNTIL_FAILURE.get() {
            Some(0) => {
                SYNCS_UNTIL_FAILURE.set(None);
                Err(Error::new(ErrorKind::Io, "injected directory sync failure"))
            }
            left => {
                SYNCS_UNTIL_FAILURE.set(left.map(|n| n - 1));
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nerofs_core::rand::SeededRng;

    fn private_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[test]
    fn a_holder_has_one_owner_at_a_time() {
        let dir = private_tempdir();
        let kek = || SecretKey::from_bytes([0x11; 32]);
        let first = LocalSealedKeyHolder::open(dir.path(), kek()).unwrap();
        assert_eq!(
            LocalSealedKeyHolder::open(dir.path(), kek())
                .unwrap_err()
                .kind(),
            ErrorKind::Unavailable
        );
        drop(first);
        assert!(LocalSealedKeyHolder::open(dir.path(), kek()).is_ok());
    }

    #[test]
    fn persists_across_reopen_and_caps_destroy_receipt() {
        let dir = private_tempdir();
        let mut rng = SeededRng::new(55);
        let kek = SecretKey::from_bytes([0x5a; 32]);
        let ds = DatasetId::from_bytes([0x10; 16]);
        let ep = WekEpoch::INITIAL;

        let wrapped = {
            let h = LocalSealedKeyHolder::open(dir.path(), kek.clone_secret()).unwrap();
            assert!(!h.capabilities().can_confirm_destroy);
            h.create_wek(ds, ep, &mut rng).unwrap();
            h.wrap(ds, ep, b"ctx", b"domain-key-bytes", &mut rng)
                .unwrap()
        };

        // Reopen with wrong KEK fails closed.
        assert_eq!(
            LocalSealedKeyHolder::open(dir.path(), SecretKey::from_bytes([0x5b; 32]))
                .unwrap_err()
                .kind(),
            ErrorKind::Corrupt
        );

        // Reopen with right KEK restores key.
        let h2 = LocalSealedKeyHolder::open(dir.path(), kek.clone_secret()).unwrap();
        assert_eq!(
            h2.unwrap(ds, ep, b"ctx", &wrapped).unwrap(),
            b"domain-key-bytes"
        );
        let receipt = h2.destroy_wek(ds, ep).unwrap();
        assert!(!receipt.confirmed);
        assert_eq!(
            h2.unwrap(ds, ep, b"ctx", &wrapped).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        drop(h2);

        // After another reopen, destroyed WEK stays gone.
        let h3 = LocalSealedKeyHolder::open(dir.path(), kek).unwrap();
        assert_eq!(
            h3.unwrap(ds, ep, b"ctx", &wrapped).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_non_private_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            LocalSealedKeyHolder::open(dir.path(), SecretKey::from_bytes([1; 32]))
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_failed_destroy_leaves_memory_and_file_equal() {
        let dir = private_tempdir();
        let kek = || SecretKey::from_bytes([0x11; 32]);
        let ds = DatasetId::from_bytes([1; 16]);
        let ep = WekEpoch::INITIAL;
        let h = LocalSealedKeyHolder::open(dir.path(), kek()).unwrap();
        h.create_wek(ds, ep, &mut SeededRng::new(1)).unwrap();
        fault::fail_dir_sync_after(0);
        h.destroy_wek(ds, ep).unwrap_err();
        // Still wraps: whatever is wrapped now is lost at the next start.
        let wraps = h.wrap(ds, ep, b"", b"k", &mut SeededRng::new(2)).is_ok();
        let memory = h.wek_exists(ds, ep).unwrap();
        drop(h);
        let h = LocalSealedKeyHolder::open(dir.path(), kek()).unwrap();
        let file = h.wek_exists(ds, ep).unwrap();
        assert_eq!((memory, wraps), (file, file), "(memory, wraps) vs file");
    }

    /// The key is gone from memory after the first try, but a power cut could still bring it back.
    #[test]
    fn a_repeated_destroy_syncs_what_the_first_one_did_not() {
        let dir = private_tempdir();
        let kek = SecretKey::from_bytes([0x11; 32]);
        let (ds, ep) = (DatasetId::from_bytes([1; 16]), WekEpoch::INITIAL);
        let h = LocalSealedKeyHolder::open(dir.path(), kek).unwrap();
        h.create_wek(ds, ep, &mut SeededRng::new(1)).unwrap();
        for _ in 0..2 {
            fault::fail_dir_sync_after(0);
            h.destroy_wek(ds, ep).unwrap_err();
        }
        h.destroy_wek(ds, ep).unwrap();
        assert!(!h.wek_exists(ds, ep).unwrap());
    }

    #[test]
    fn a_failed_create_leaves_memory_and_file_equal() {
        let dir = private_tempdir();
        let kek = || SecretKey::from_bytes([0x11; 32]);
        let ds = DatasetId::from_bytes([1; 16]);
        let ep = WekEpoch::INITIAL;
        let h = LocalSealedKeyHolder::open(dir.path(), kek()).unwrap();
        fault::fail_dir_sync_after(0);
        h.create_wek(ds, ep, &mut SeededRng::new(1)).unwrap_err();
        let memory = h.wek_exists(ds, ep).unwrap();
        drop(h);
        let h = LocalSealedKeyHolder::open(dir.path(), kek()).unwrap();
        assert_eq!(memory, h.wek_exists(ds, ep).unwrap(), "memory vs file");
    }

    #[test]
    fn a_read_only_key_file_is_not_rewritten() {
        let dir = private_tempdir();
        let kek = SecretKey::from_bytes([0x11; 32]);
        let mut stamp = FormatStamp::current(STAMP_SUPPORT);
        stamp.ro_compat = 1;
        let salt = [9u8; WRAP_SALT_LEN];
        let mut bytes = [&FILE_MAGIC[..], &stamp.encode(), &salt].concat();
        let (key, nonce) = derive_labeled_aead(&kek, &salt, b"nerofs local-kh v1").unwrap();
        let ct = aead_seal(&key, &nonce, &bytes, &0u32.to_be_bytes()).unwrap();
        bytes.extend_from_slice(&ct);
        atomic_write_private(dir.path(), FILE_NAME, TMP_NAME, &bytes).unwrap();
        let e = LocalSealedKeyHolder::open(dir.path(), kek).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat);
    }
}
