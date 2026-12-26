// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Which name leads to which inode, as clients have just seen it: the calls that read and write name only an inode, and
//! a call that deletes names only the folder.

use std::collections::HashMap;
use std::hash::Hash;

use nerofs_core::id::InodeId;

/// A name and the folder it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Name {
    pub(super) folder: InodeId,
    pub(super) name: Box<[u8]>,
}

/// Keeps what was used last: at least `half` entries, at most twice as many.
#[derive(Debug)]
pub(super) struct Recent<K, V> {
    now: HashMap<K, V>,
    before: HashMap<K, V>,
    half: usize,
}

impl<K: Hash + Eq + Copy, V> Recent<K, V> {
    pub(super) fn new(half: usize) -> Self {
        Self {
            now: HashMap::new(),
            before: HashMap::new(),
            half,
        }
    }

    pub(super) fn get(&mut self, key: K) -> Option<&V> {
        if !self.now.contains_key(&key) {
            let value = self.before.remove(&key)?;
            self.insert(key, value);
        }
        self.now.get(&key)
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        if self.now.len() >= self.half && !self.now.contains_key(&key) {
            self.before = std::mem::take(&mut self.now);
        }
        self.before.remove(&key);
        self.now.insert(key, value);
    }

    pub(super) fn clear(&mut self) {
        self.now = HashMap::new();
        self.before = HashMap::new();
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.now.len() + self.before.len()
    }
}

/// Entries of each kind.
const HALF: usize = 32_768;

/// The names that are known.
#[derive(Debug)]
pub(super) struct Known {
    folders: Recent<InodeId, Option<Name>>,
    /// Of their own, so that reading many files does not push out the folders.
    files: Recent<InodeId, Option<Name>>,
}

impl Known {
    pub(super) fn new() -> Self {
        Self {
            folders: Recent::new(HALF),
            files: Recent::new(HALF),
        }
    }

    fn of(&mut self, is_folder: bool) -> &mut Recent<InodeId, Option<Name>> {
        if is_folder {
            &mut self.folders
        } else {
            &mut self.files
        }
    }

    pub(super) fn learn(&mut self, folder: InodeId, name: &[u8], ino: InodeId, is_folder: bool) {
        let map = self.of(is_folder);
        if let Some(Some(old)) = map.get(ino)
            && old.folder == folder
            && *old.name == *name
        {
            return;
        }
        let name = name.into();
        map.insert(ino, Some(Name { folder, name }));
    }

    /// `Some(None)` if it was looked for and not found.
    pub(super) fn folder(&mut self, ino: InodeId) -> Option<Option<Name>> {
        self.folders.get(ino).cloned()
    }

    /// The name of a file, or of a folder that is read.
    pub(super) fn any(&mut self, ino: InodeId) -> Option<Name> {
        match self.files.get(ino) {
            Some(n) => n.clone(),
            None => self.folders.get(ino).cloned().flatten(),
        }
    }

    /// Nobody can say what this folder is called.
    pub(super) fn not_found(&mut self, ino: InodeId) {
        self.folders.insert(ino, None);
    }

    pub(super) fn clear(&mut self) {
        self.folders.clear();
        self.files.clear();
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.folders.len() + self.files.len()
    }
}
