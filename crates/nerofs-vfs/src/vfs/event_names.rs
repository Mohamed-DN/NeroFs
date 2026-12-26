// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Names in the record of who did what (`plan/phase-3/WP-3-AUDIT.md` section 4): in an encrypted dataset they are sealed
//! under the audit key of the erase domain that the name belongs to, and go with it.

use nerofs_core::audit::{EventName, NameContext, shortened};
use nerofs_core::id::{DomainId, InodeId, KeyEpoch};
use nerofs_core::{ErrorKind, Result};
use nerofs_journal::dir::JournalDir;
use nerofs_metadata::engine::MetadataEngine;

use super::Vfs;
use super::ops::dir_inode;
use crate::data::DataStore;

/// Whose key seals the names in a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesOf {
    /// Nobody's: the dataset is not encrypted.
    Plain,
    /// The erase domain of the folder.
    Domain(DomainId, KeyEpoch),
}

impl<E: MetadataEngine, D: JournalDir, S: DataStore> Vfs<E, D, S> {
    /// Whose key seals the names in `folder`.
    ///
    /// # Errors
    ///
    /// `Stale` or `NotADirectory`, if the dataset is encrypted.
    pub fn names_of(&self, folder: InodeId) -> Result<NamesOf> {
        let Some(crypto) = self.inner.crypto.as_deref() else {
            return Ok(NamesOf::Plain);
        };
        let dir = self.with_view(|v| dir_inode(v, folder, Some(crypto)))?;
        Ok(NamesOf::Domain(dir.domain_id, dir.key_epoch))
    }

    /// `name` for the record. `None` if the key is gone: then the name must not be written.
    ///
    /// # Errors
    ///
    /// The cipher or the random source fails.
    pub fn event_name(
        &self,
        name: &[u8],
        of: NamesOf,
        place: &NameContext,
    ) -> Result<Option<EventName>> {
        match (of, self.inner.crypto.as_deref()) {
            (NamesOf::Plain, None) => Ok(Some(EventName::Plain(shortened(name).to_vec()))),
            // Never a plain name in an encrypted dataset.
            (NamesOf::Plain, Some(_)) | (NamesOf::Domain(..), None) => Ok(None),
            (NamesOf::Domain(domain, epoch), Some(crypto)) => {
                let keys = match crypto.domain_subkeys(domain, epoch) {
                    Ok(k) => k,
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => return Ok(None),
                    Err(e) => return Err(e),
                };
                crypto
                    .with_rng(|rng| EventName::seal(name, &keys.audit, domain, epoch, place, rng))
                    .map(Some)
            }
        }
    }

    /// The name back. `None` if the key of its domain is gone.
    ///
    /// # Errors
    ///
    /// `Corrupt` if it is damaged or belongs elsewhere.
    pub fn read_event_name(
        &self,
        name: &EventName,
        place: &NameContext,
    ) -> Result<Option<Vec<u8>>> {
        let keys = match (name, self.inner.crypto.as_deref()) {
            (EventName::Sealed { domain, epoch, .. }, Some(crypto)) => {
                match crypto.domain_subkeys(*domain, *epoch) {
                    Ok(k) => Some(k),
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => None,
                    Err(e) => return Err(e),
                }
            }
            _ => None,
        };
        name.open(place, |_, _| Ok(keys.as_ref().map(|k| &k.audit)))
    }

    /// The erase domains that are closed or erased. Names of them must leave every memory outside of here.
    ///
    /// # Errors
    ///
    /// As [`crate::crypto::DatasetCrypto::barred_domains`].
    pub fn closed_domains(&self) -> Result<Vec<DomainId>> {
        self.inner.crypto.as_deref().map_or(Ok(Vec::new()), |c| {
            c.barred_domains().map(|d| d.into_iter().collect())
        })
    }
}
