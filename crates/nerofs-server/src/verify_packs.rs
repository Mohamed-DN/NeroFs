// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs-server verify-packs`: are these pack files whole?
//!
//! For `nerofs-backup`, which copies packs while the server runs. It needs no configuration and no key: a pack
//! carries the BLAKE3 of everything in it. One pack is in memory at a time.
//!
//! A file that the disk does not give back is damaged, as one with changed bytes. A name that is not there, or a
//! directory that cannot be read, is an error: nothing was judged then.

use std::fs::File;
use std::io::{BufRead, Read};
use std::path::Path;

use nerofs_core::{Error, ErrorKind, Result};
use nerofs_storage::object::tier::PACK_SUFFIX;
use nerofs_storage::object::{read_verified_chunk, verify_pack_bytes};
use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
use rustix::io::Errno;
use serde::Serialize;

/// Larger than any pack that the server writes (64 MiB and one chunk).
const MAX_PACK_BYTES: u64 = 256 << 20;
/// 16 hexadecimal digits and the suffix.
const NAME_LEN: usize = 16 + PACK_SUFFIX.len();

/// What [`verify_packs`] found.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct PacksReport {
    /// Packs looked at, the damaged ones included.
    pub checked: u64,
    /// Those that are not whole.
    pub damaged: Vec<DamagedPack>,
}

/// One pack that is not whole.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct DamagedPack {
    /// Its file name.
    pub name: String,
    /// What is wrong with it.
    pub reason: String,
}

/// Checks the packs in `dir` that `names` lists, one per line.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a line that is not the name of a pack; [`ErrorKind::NotFound`] for a pack that is
/// not there; those of the directory and of `names`.
pub fn verify_packs(dir: &Path, mut names: impl BufRead) -> Result<PacksReport> {
    let held = File::open(dir)?;
    if !held.metadata()?.is_dir() {
        return Err(Error::new(ErrorKind::NotADirectory, "not a directory"));
    }
    let mut report = PacksReport::default();
    let mut line = Vec::with_capacity(NAME_LEN + 1);
    loop {
        line.clear();
        // Never more than one name in memory, whatever comes.
        let read = (&mut names)
            .take(NAME_LEN as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(report);
        }
        let (name, id) = pack_name(line.strip_suffix(b"\n").unwrap_or(&line)).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidArgument,
                format!(
                    "line {} is not the name of a pack",
                    report.checked.saturating_add(1)
                ),
            )
        })?;
        report.checked += 1;
        if let Some(reason) = what_is_wrong(&held, name, id)? {
            report.damaged.push(DamagedPack {
                name: name.to_owned(),
                reason,
            });
        }
    }
}

/// `[0-9a-f]{16}.nfpk`, and the number that it stands for.
fn pack_name(line: &[u8]) -> Option<(&str, u64)> {
    let name = std::str::from_utf8(line).ok()?;
    let digits = name.strip_suffix(PACK_SUFFIX)?;
    let strict = digits.len() == 16
        && digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !strict {
        return None;
    }
    Some((name, u64::from_str_radix(digits, 16).ok()?))
}

/// `None` for a whole pack.
fn what_is_wrong(dir: &File, name: &str, id: u64) -> Result<Option<String>> {
    // A fifo must not hold this up.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let not_a_file = || Ok(Some("not a regular file".to_owned()));
    let file = match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::LOOP | Errno::NXIO) => return not_a_file(),
        Err(Errno::IO) => return Ok(Some("the disk does not give it back".to_owned())),
        Err(Errno::NOENT) => {
            let gone = format!("there is no {name}");
            return Err(Error::new(ErrorKind::NotFound, gone));
        }
        Err(e) => {
            let e = Error::from(std::io::Error::from(e));
            return Err(Error::new(e.kind(), format!("{name}: {}", e.message())));
        }
    };
    let stat = fstat(&file).map_err(std::io::Error::from)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return not_a_file();
    }
    let too_large = || Ok(Some("larger than any pack".to_owned()));
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if size > MAX_PACK_BYTES {
        return too_large();
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0).saturating_add(1));
    if let Err(e) = file.take(MAX_PACK_BYTES + 1).read_to_end(&mut bytes) {
        return Ok(Some(format!("the disk does not give it back: {e}")));
    }
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return too_large();
    }
    Ok(check(&bytes, id).err().map(|e| e.message().to_owned()))
}

fn check(bytes: &[u8], id: u64) -> Result<()> {
    let (header, _, index) = verify_pack_bytes(bytes, None)?;
    if header.pack_id != id {
        return Err(Error::new(
            ErrorKind::Corrupt,
            "the content is that of another pack",
        ));
    }
    for address in index.keys() {
        read_verified_chunk(bytes, &index, *address)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use nerofs_core::id::DatasetId;
    use nerofs_storage::object::PackBuilder;

    use super::*;

    fn name(id: u64) -> String {
        format!("{id:016x}{PACK_SUFFIX}")
    }

    fn pack(id: u64) -> Result<Vec<u8>> {
        let mut pack = PackBuilder::new(DatasetId::from_bytes([7; 16]), id);
        for n in 0..3_u8 {
            pack.push(&[n + 1; 900])?;
        }
        Ok(pack.finish()?.0)
    }

    #[test]
    fn every_changed_byte_is_found() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let whole = pack(1)?;
        let path = dir.path().join(name(1));
        fs::write(&path, &whole)?;
        let look = || verify_packs(dir.path(), format!("{}\n", name(1)).as_bytes());
        let good = look()?;
        assert_eq!((good.checked, good.damaged.len()), (1, 0));
        // The envelopes too, which the header, the index and the footer say nothing about.
        for at in 0..whole.len() {
            let mut bytes = whole.clone();
            if let Some(b) = bytes.get_mut(at) {
                *b ^= 1;
            }
            fs::write(&path, &bytes)?;
            assert_eq!(look()?.damaged.len(), 1, "byte {at}");
        }
        for len in [0, 1, whole.len() / 2, whole.len() - 1] {
            fs::write(&path, whole.get(..len).unwrap_or_default())?;
            assert_eq!(look()?.damaged.len(), 1, "{len} bytes");
        }
        Ok(())
    }

    #[test]
    fn what_is_no_pack_is_damaged_and_the_rest_is_checked() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let at = |id| dir.path().join(name(id));
        fs::write(at(1), pack(1)?)?;
        // Whole, but another one.
        fs::write(at(2), pack(1)?)?;
        symlink(at(1), at(3))?;
        fs::create_dir(at(4))?;
        rustix::fs::mknodat(
            rustix::fs::CWD,
            at(5),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .map_err(std::io::Error::from)?;
        fs::File::create(at(6))?.set_len(MAX_PACK_BYTES + 1)?;
        fs::write(at(0xab), pack(0xab)?)?;
        let names: Vec<_> = [1, 2, 3, 4, 5, 6, 0xab].map(name).to_vec();
        // The last line may have no end.
        let report = verify_packs(dir.path(), names.join("\n").as_bytes())?;
        assert_eq!(report.checked, 7);
        let damaged: Vec<_> = report.damaged.iter().map(|d| d.name.clone()).collect();
        assert_eq!(damaged, [2, 3, 4, 5, 6].map(name));
        Ok(())
    }

    #[test]
    fn what_cannot_be_judged_is_an_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join(name(1)), pack(1)?)?;
        let kind = |names: &str| verify_packs(dir.path(), names.as_bytes()).map_err(|e| e.kind());
        for names in [
            "\n",
            "0000000000000001",
            "../0000000000000001.nfpk\n",
            "000000000000000A.nfpk\n",
            "+000000000000001.nfpk\n",
            "0000000000000001.nfpk\r\n",
            "0000000000000001.nfpk \n",
            "0000000000000001.nfpk\n\n",
            "0000000000000001.nfpk.tmp\n",
            "00000000000000001.nfpk\n",
        ] {
            assert_eq!(kind(names), Err(ErrorKind::InvalidArgument), "{names:?}");
        }
        assert_eq!(kind(&name(9)), Err(ErrorKind::NotFound));
        assert_eq!(kind(""), Ok(PacksReport::default()));
        assert!(verify_packs(&dir.path().join("gone"), &b""[..]).is_err());
        Ok(())
    }
}
