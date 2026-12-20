// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! S-07 erase-domain model (`docs/adr/0014-erase-domains-encryption-and-dedup.md`,
//! `plan/phase-2/reports/s07-erase-domain.md`).
//!
//! This is a **reachability model, not cryptography**. Keys are symbolic ids, "encryption" is a
//! label saying which key a stored value needs, and hashes are FNV-1a stand-ins. The model answers
//! one question per stored copy: after a domain is erased, can an attacker who holds every
//! persisted byte (live files, freed pages, device remnants, old remote versions, all backups)
//! and every key that still exists (the KMS and whatever it unwraps) read the copy, confirm a
//! guessed plaintext against it, or neither?
//!
//! Deleting never makes a copy vanish: a deleted copy moves to a remnant location (freed metadata
//! pages, device remnants, old remote object versions). Only the zeroized in-process cache is
//! really gone. So the erase claim must hold with every remnant present.
//!
//! Four schemes run the same scenario:
//! - `proposed`: ADR-0014.
//! - `proposed-no-roll`: ADR-0014 without the wrapping-epoch roll.
//! - `plain-hash-dataset`: `STORAGE_ENGINE_DESIGN.md` §4 as written before ADR-0014.
//! - `convergent`: convergent encryption with global dedup.
//!
//! Run: `cargo run --release` (prints the tables; exit code 1 if the proposed scheme's claim
//! fails) and `cargo test`.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

/// A symbolic key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct KeyId(u32);

/// An erase domain. Domain 0 is the dataset's default domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DomainId(u32);

const DATASET: DomainId = DomainId(0);

/// How a stored value is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lock {
    /// Plaintext.
    Clear,
    /// Encrypted under this key.
    Key(KeyId),
    /// Convergent encryption: the key is a hash of the plaintext, so whoever guesses the
    /// plaintext derives the key.
    Convergent,
}

/// How an identifier that travels with a chunk (address or dedup tag) is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ident {
    /// Hash of the stored (encrypted) bytes: says nothing about the plaintext.
    OverCiphertext,
    /// Unkeyed hash of the plaintext: anyone with a candidate plaintext can confirm it.
    PlainHash,
    /// Keyed hash of the plaintext under this key.
    Keyed(KeyId),
}

/// Where a copy lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Loc {
    LocalTier,
    RemoteTier,
    Journal,
    MetadataLive,
    KeyStore,
    ProcessCache,
    /// Freed blocks of the local tier or journal device (also flash remapping).
    DeviceRemnant,
    /// Object versions a versioned or object-locked bucket keeps after a delete.
    RemoteOldVersion,
    /// Freed pages of the metadata engine (copy-on-write B-tree pages not yet reused).
    MetadataFreedPages,
    MetadataBackup,
    KeyStoreBackup,
    AuditLog,
    /// Host swap, if unencrypted swap is enabled.
    Swap,
    /// NFS/SMB client caches and copies outside the server.
    ClientCache,
}

impl Loc {
    /// Locations NeroFS deletes from.
    fn is_live(self) -> bool {
        matches!(
            self,
            Loc::LocalTier
                | Loc::RemoteTier
                | Loc::Journal
                | Loc::MetadataLive
                | Loc::KeyStore
                | Loc::ProcessCache
        )
    }

    /// Where a deleted copy remains. `None`: the copy is gone (zeroized memory).
    fn remnant(self) -> Option<Loc> {
        match self {
            Loc::LocalTier | Loc::Journal => Some(Loc::DeviceRemnant),
            Loc::RemoteTier => Some(Loc::RemoteOldVersion),
            Loc::MetadataLive | Loc::KeyStore => Some(Loc::MetadataFreedPages),
            Loc::ProcessCache => None,
            other => Some(other),
        }
    }
}

/// What a copy is.
#[derive(Clone, Debug)]
enum What {
    /// A stored chunk envelope.
    Chunk {
        addr: u64,
        ident: Ident,
        lock: Lock,
        content: u64,
    },
    /// A chunk reference with its dedup tag (manifest row, dedup index row, snapshot row).
    TagRef { ident: Ident },
    /// A name (directory entry, journal intent, audit record). `root`: the name of the domain's
    /// root object, which lives in the parent domain's directory.
    Name { lock: Lock, root: bool },
    /// Size, times, mode, owner of an inode.
    Attrs { lock: Lock },
    /// A wrapped key record.
    Wrapped { wrapping: KeyId, inner: KeyId },
    /// Decrypted bytes.
    Plain,
}

#[derive(Clone, Debug)]
struct Artifact {
    loc: Loc,
    owner: DomainId,
    what: What,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dataset,
    Directory,
    File,
}

#[derive(Clone, Debug)]
struct Domain {
    parent: Option<DomainId>,
    kind: Kind,
    root: KeyId,
    data: KeyId,
    tag: KeyId,
    name: KeyId,
}

#[derive(Clone, Debug)]
struct FileRec {
    name: String,
    domain: DomainId,
    chunks: Vec<(u64, u64)>,
    live: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Proposed,
    ProposedNoRoll,
    PlainHashDataset,
    Convergent,
}

impl Scheme {
    const ALL: [Scheme; 4] = [
        Scheme::Proposed,
        Scheme::ProposedNoRoll,
        Scheme::PlainHashDataset,
        Scheme::Convergent,
    ];

    fn label(self) -> &'static str {
        match self {
            Scheme::Proposed => "proposed",
            Scheme::ProposedNoRoll => "proposed-no-roll",
            Scheme::PlainHashDataset => "plain-hash-dataset",
            Scheme::Convergent => "convergent",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Scheme::Proposed => {
                "ADR-0014: ciphertext-addressed chunks, keyed plaintext tag, dedup per erase \
                 domain, names under the domain key, wrapping-epoch roll on erase"
            }
            Scheme::ProposedNoRoll => {
                "as proposed, without the wrapping-epoch roll: wrapped domain keys in backups and \
                 freed pages stay unwrappable"
            }
            Scheme::PlainHashDataset => {
                "STORAGE_ENGINE_DESIGN.md section 4 before ADR-0014: chunk id = unkeyed hash of \
                 plaintext, dedup per dataset, names under the dataset key (epoch roll kept)"
            }
            Scheme::Convergent => {
                "convergent encryption (key = hash of plaintext), global dedup, names under the \
                 dataset key (epoch roll kept)"
            }
        }
    }

    fn per_domain_dedup(self) -> bool {
        matches!(self, Scheme::Proposed | Scheme::ProposedNoRoll)
    }

    fn names_under_domain_key(self) -> bool {
        matches!(self, Scheme::Proposed | Scheme::ProposedNoRoll)
    }

    fn roll_on_erase(self) -> bool {
        !matches!(self, Scheme::ProposedNoRoll)
    }
}

fn fnv(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in *part {
            h ^= u64::from(*byte);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

struct World {
    scheme: Scheme,
    host_swap: bool,
    next_key: u32,
    next_salt: u64,
    kms_live: BTreeSet<KeyId>,
    wek: KeyId,
    dataset_key: KeyId,
    /// (parent, child): a public KDF relation; whoever has the parent has the child.
    derived: Vec<(KeyId, KeyId)>,
    domains: BTreeMap<DomainId, Domain>,
    files: Vec<FileRec>,
    /// (dedup scope, tag value) -> chunk address.
    dedup: BTreeMap<(u32, u64), u64>,
    /// Domain whose key sealed the stored chunk.
    chunk_owner: BTreeMap<u64, DomainId>,
    artifacts: Vec<Artifact>,
}

impl World {
    fn new(scheme: Scheme, host_swap: bool) -> Self {
        let mut w = World {
            scheme,
            host_swap,
            next_key: 0,
            next_salt: 0,
            kms_live: BTreeSet::new(),
            wek: KeyId(0),
            dataset_key: KeyId(0),
            derived: Vec::new(),
            domains: BTreeMap::new(),
            files: Vec::new(),
            dedup: BTreeMap::new(),
            chunk_owner: BTreeMap::new(),
            artifacts: Vec::new(),
        };
        let wek = w.key();
        w.wek = wek;
        w.kms_live.insert(wek);
        let dataset_key = w.key();
        w.dataset_key = dataset_key;
        w.push(
            Loc::KeyStore,
            DATASET,
            What::Wrapped {
                wrapping: wek,
                inner: dataset_key,
            },
        );
        w.create_domain(None, Kind::Dataset, "");
        w
    }

    fn key(&mut self) -> KeyId {
        self.next_key += 1;
        KeyId(self.next_key)
    }

    fn push(&mut self, loc: Loc, owner: DomainId, what: What) {
        self.artifacts.push(Artifact { loc, owner, what });
    }

    /// Every domain key is wrapped directly under the current wrapping epoch key (flat key
    /// store). Nesting is a policy relation only; erase follows it explicitly.
    fn create_domain(&mut self, parent: Option<DomainId>, kind: Kind, root_name: &str) -> DomainId {
        let id = DomainId(self.domains.len() as u32);
        let root = self.key();
        let data = self.key();
        let tag = self.key();
        let name = self.key();
        self.derived.extend([(root, data), (root, tag), (root, name)]);
        let wek = self.wek;
        self.push(
            Loc::KeyStore,
            id,
            What::Wrapped {
                wrapping: wek,
                inner: root,
            },
        );
        self.domains.insert(
            id,
            Domain {
                parent,
                kind,
                root,
                data,
                tag,
                name,
            },
        );
        if kind == Kind::Directory {
            if let Some(p) = parent {
                let lock = self.name_lock(p);
                self.push_name(id, root_name, lock, true);
            }
        }
        id
    }

    fn name_lock(&self, d: DomainId) -> Lock {
        if self.scheme.names_under_domain_key() {
            match self.domains.get(&d) {
                Some(dom) => Lock::Key(dom.name),
                None => Lock::Clear,
            }
        } else {
            Lock::Key(self.dataset_key)
        }
    }

    fn push_name(&mut self, owner: DomainId, _name: &str, lock: Lock, root: bool) {
        for loc in [Loc::MetadataLive, Loc::Journal, Loc::AuditLog] {
            self.push(loc, owner, What::Name { lock, root });
        }
    }

    /// (dedup scope, tag value, tag identifier) for a chunk written in domain `d`.
    fn tag_for(&self, dom: &Domain, d: DomainId, content: u64) -> (u32, u64, Ident) {
        match self.scheme {
            Scheme::Proposed | Scheme::ProposedNoRoll => (
                d.0,
                fnv(&[&dom.tag.0.to_le_bytes()[..], &content.to_le_bytes()[..]]),
                Ident::Keyed(dom.tag),
            ),
            Scheme::PlainHashDataset => (DATASET.0, content, Ident::PlainHash),
            Scheme::Convergent => (u32::MAX, content, Ident::PlainHash),
        }
    }

    /// Seal a new chunk: (address, address identifier, lock).
    fn seal(&mut self, dom: &Domain, content: u64) -> (u64, Ident, Lock) {
        match self.scheme {
            Scheme::Proposed | Scheme::ProposedNoRoll => {
                // Random per-chunk salt: the address is a hash of the envelope bytes.
                self.next_salt += 1;
                let addr = fnv(&[
                    &dom.data.0.to_le_bytes()[..],
                    &self.next_salt.to_le_bytes()[..],
                    &content.to_le_bytes()[..],
                ]);
                (addr, Ident::OverCiphertext, Lock::Key(dom.data))
            }
            Scheme::PlainHashDataset => (content, Ident::PlainHash, Lock::Key(dom.data)),
            Scheme::Convergent => (content, Ident::PlainHash, Lock::Convergent),
        }
    }

    fn write_file(&mut self, d: DomainId, name: &str, chunks: &[&str]) {
        let Some(dom) = self.domains.get(&d).cloned() else {
            return;
        };
        // A file domain's directory entry lives in its parent's directory.
        let dirent_domain = if dom.kind == Kind::File {
            dom.parent.unwrap_or(d)
        } else {
            d
        };
        let lock = self.name_lock(dirent_domain);
        self.push_name(d, name, lock, dom.kind == Kind::File);
        let attrs = Lock::Key(self.dataset_key);
        self.push(Loc::MetadataLive, d, What::Attrs { lock: attrs });
        self.push(Loc::Journal, d, What::Attrs { lock: attrs });
        let mut refs = Vec::new();
        for text in chunks {
            let content = fnv(&[text.as_bytes()]);
            let (scope, tag_value, tag_ident) = self.tag_for(&dom, d, content);
            let addr = match self.dedup.get(&(scope, tag_value)) {
                Some(a) => *a,
                None => {
                    let (addr, ident, lock) = self.seal(&dom, content);
                    for loc in [Loc::LocalTier, Loc::Journal] {
                        self.push(
                            loc,
                            d,
                            What::Chunk {
                                addr,
                                ident,
                                lock,
                                content,
                            },
                        );
                    }
                    // Dedup index row.
                    self.push(Loc::MetadataLive, d, What::TagRef { ident: tag_ident });
                    self.dedup.insert((scope, tag_value), addr);
                    self.chunk_owner.insert(addr, d);
                    addr
                }
            };
            // Manifest row.
            self.push(Loc::MetadataLive, d, What::TagRef { ident: tag_ident });
            self.push(Loc::ProcessCache, d, What::Plain);
            if self.host_swap {
                self.push(Loc::Swap, d, What::Plain);
            }
            refs.push((addr, content));
        }
        self.files.push(FileRec {
            name: name.to_string(),
            domain: d,
            chunks: refs,
            live: true,
        });
    }

    /// Metadata-level snapshot: copies of manifest rows and names.
    fn snapshot(&mut self) {
        let rows: Vec<Artifact> = self
            .artifacts
            .iter()
            .filter(|a| {
                a.loc == Loc::MetadataLive && matches!(a.what, What::TagRef { .. } | What::Name { .. })
            })
            .cloned()
            .collect();
        self.artifacts.extend(rows);
    }

    /// Drain the local tier to the remote tier.
    fn drain(&mut self) {
        let copies: Vec<Artifact> = self
            .artifacts
            .iter()
            .filter(|a| a.loc == Loc::LocalTier)
            .map(|a| Artifact {
                loc: Loc::RemoteTier,
                ..a.clone()
            })
            .collect();
        self.artifacts.extend(copies);
    }

    /// Metadata backup and key-store backup.
    fn backup(&mut self) {
        let copies: Vec<Artifact> = self
            .artifacts
            .iter()
            .filter_map(|a| match a.loc {
                Loc::KeyStore => Some(Artifact {
                    loc: Loc::KeyStoreBackup,
                    ..a.clone()
                }),
                Loc::MetadataLive => Some(Artifact {
                    loc: Loc::MetadataBackup,
                    ..a.clone()
                }),
                _ => None,
            })
            .collect();
        self.artifacts.extend(copies);
    }

    /// A client reads a file and keeps it in its cache.
    fn client_read(&mut self, name: &str) {
        let found = self
            .files
            .iter()
            .find(|f| f.name == name)
            .map(|f| (f.domain, f.chunks.len()));
        if let Some((domain, n)) = found {
            for _ in 0..n {
                self.push(Loc::ClientCache, domain, What::Plain);
            }
        }
    }

    /// Delete live copies matching `pred`; they move to their remnant location.
    fn delete_where<F: Fn(&Artifact) -> bool>(&mut self, pred: F) {
        let mut kept = Vec::with_capacity(self.artifacts.len());
        for mut a in std::mem::take(&mut self.artifacts) {
            if a.loc.is_live() && pred(&a) {
                if let Some(r) = a.loc.remnant() {
                    a.loc = r;
                    kept.push(a);
                }
            } else {
                kept.push(a);
            }
        }
        self.artifacts = kept;
    }

    /// Erase `target` and every domain nested in it. Returns the erased set.
    fn erase(&mut self, target: DomainId) -> BTreeSet<DomainId> {
        let mut set = BTreeSet::from([target]);
        loop {
            let before = set.len();
            for (id, dom) in &self.domains {
                if let Some(p) = dom.parent {
                    if set.contains(&p) {
                        set.insert(*id);
                    }
                }
            }
            if set.len() == before {
                break;
            }
        }
        let roots: BTreeSet<KeyId> = set
            .iter()
            .filter_map(|d| self.domains.get(d).map(|x| x.root))
            .collect();
        // 1. Remove the wrapped domain keys from the key store.
        self.delete_where(|a| match &a.what {
            What::Wrapped { inner, .. } => a.loc == Loc::KeyStore && roots.contains(inner),
            _ => false,
        });
        // 2. Evict and zeroize cached plaintext; 3. delete the domain's metadata rows (names,
        //    manifests, snapshot rows, dedup index rows, attributes).
        let erased = set.clone();
        self.delete_where(|a| {
            matches!(a.loc, Loc::ProcessCache | Loc::MetadataLive) && erased.contains(&a.owner)
        });
        for f in &mut self.files {
            if set.contains(&f.domain) {
                f.live = false;
            }
        }
        let owners = &self.chunk_owner;
        self.dedup
            .retain(|_, addr| owners.get(addr).is_none_or(|d| !set.contains(d)));
        // 4. Roll the wrapping epoch: rewrap surviving keys, destroy the old epoch key.
        if self.scheme.roll_on_erase() {
            self.roll_wek();
        }
        set
    }

    fn roll_wek(&mut self) {
        let old = self.wek;
        let new = self.key();
        self.kms_live.insert(new);
        let survivors: Vec<(DomainId, KeyId)> = self
            .artifacts
            .iter()
            .filter_map(|a| match &a.what {
                What::Wrapped { wrapping, inner } if a.loc == Loc::KeyStore && *wrapping == old => {
                    Some((a.owner, *inner))
                }
                _ => None,
            })
            .collect();
        self.delete_where(|a| {
            a.loc == Loc::KeyStore
                && matches!(&a.what, What::Wrapped { wrapping, .. } if *wrapping == old)
        });
        for (owner, inner) in survivors {
            self.push(
                Loc::KeyStore,
                owner,
                What::Wrapped {
                    wrapping: new,
                    inner,
                },
            );
        }
        self.kms_live.remove(&old);
        self.wek = new;
    }

    /// Physical purge (GC): unreferenced chunks and the erased domains' journal records.
    fn purge(&mut self, erased: &BTreeSet<DomainId>) {
        let referenced: BTreeSet<u64> = self
            .files
            .iter()
            .filter(|f| f.live)
            .flat_map(|f| f.chunks.iter().map(|c| c.0))
            .collect();
        self.delete_where(|a| match &a.what {
            What::Chunk { addr, .. } => {
                matches!(a.loc, Loc::LocalTier | Loc::RemoteTier | Loc::Journal)
                    && !referenced.contains(addr)
            }
            _ => a.loc == Loc::Journal && erased.contains(&a.owner),
        });
    }

    /// Keys reachable from `start`. `live_key_store_only`: the server's view (live key store);
    /// otherwise the attacker's view (every persisted wrapped-key copy anywhere).
    fn reachable(&self, start: &BTreeSet<KeyId>, live_key_store_only: bool) -> BTreeSet<KeyId> {
        let mut keys = start.clone();
        loop {
            let before = keys.len();
            for (parent, child) in &self.derived {
                if keys.contains(parent) {
                    keys.insert(*child);
                }
            }
            for a in &self.artifacts {
                if live_key_store_only && a.loc != Loc::KeyStore {
                    continue;
                }
                if let What::Wrapped { wrapping, inner } = &a.what {
                    if keys.contains(wrapping) {
                        keys.insert(*inner);
                    }
                }
            }
            if keys.len() == before {
                return keys;
            }
        }
    }
}

/// What an attacker can do with one copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exposure {
    Readable = 0,
    ConfirmableOnly = 1,
    Opaque = 2,
}

fn exposure(what: &What, keys: &BTreeSet<KeyId>) -> Exposure {
    let can_read = |l: Lock| match l {
        Lock::Clear => true,
        Lock::Key(k) => keys.contains(&k),
        Lock::Convergent => false,
    };
    let can_confirm = |i: Ident| match i {
        Ident::OverCiphertext => false,
        Ident::PlainHash => true,
        Ident::Keyed(k) => keys.contains(&k),
    };
    match what {
        What::Chunk { ident, lock, .. } => {
            if can_read(*lock) {
                Exposure::Readable
            } else if can_confirm(*ident) || *lock == Lock::Convergent {
                Exposure::ConfirmableOnly
            } else {
                Exposure::Opaque
            }
        }
        What::TagRef { ident } => {
            if can_confirm(*ident) {
                Exposure::ConfirmableOnly
            } else {
                Exposure::Opaque
            }
        }
        What::Name { lock, .. } | What::Attrs { lock } => {
            if can_read(*lock) {
                Exposure::Readable
            } else {
                Exposure::Opaque
            }
        }
        What::Wrapped { inner, .. } => {
            if keys.contains(inner) {
                Exposure::Readable
            } else {
                Exposure::Opaque
            }
        }
        What::Plain => Exposure::Readable,
    }
}

fn kind(what: &What) -> &'static str {
    match what {
        What::Chunk { .. } => "chunk ciphertext",
        What::TagRef { .. } => "dedup tag / chunk ref",
        What::Name { root: true, .. } => "domain root name",
        What::Name { .. } => "name",
        What::Attrs { .. } => "attributes",
        What::Wrapped { .. } => "wrapped key",
        What::Plain => "plaintext copy",
    }
}

/// Rows ADR-0014 lists as NOT removed by erase.
fn documented_residual(loc: Loc, kind: &str) -> bool {
    matches!(kind, "attributes" | "domain root name") || matches!(loc, Loc::ClientCache | Loc::Swap)
}

struct Report {
    rows: BTreeMap<(Loc, &'static str), [usize; 3]>,
    violations: Vec<String>,
    documented_exposed: usize,
    broken_survivors: Vec<String>,
    cross_domain_chunks: usize,
    chunk_refs: usize,
    stored_chunks: usize,
    scrub_keyless: usize,
    scrub_needs_key: usize,
}

impl Report {
    fn claim_holds(&self) -> bool {
        self.violations.is_empty() && self.broken_survivors.is_empty() && self.cross_domain_chunks == 0
    }
}

fn report(w: &World, erased: &BTreeSet<DomainId>) -> Report {
    let attacker = w.reachable(&w.kms_live, false);
    let server = w.reachable(&w.kms_live, true);

    let mut rows: BTreeMap<(Loc, &'static str), [usize; 3]> = BTreeMap::new();
    for a in w.artifacts.iter().filter(|a| erased.contains(&a.owner)) {
        let e = exposure(&a.what, &attacker);
        rows.entry((a.loc, kind(&a.what))).or_insert([0; 3])[e as usize] += 1;
    }
    let mut violations = Vec::new();
    let mut documented_exposed = 0;
    for ((loc, k), counts) in &rows {
        let exposed = counts[0] + counts[1];
        if exposed == 0 {
            continue;
        }
        if documented_residual(*loc, k) {
            documented_exposed += exposed;
        } else {
            violations.push(format!(
                "{loc:?} / {k}: {} readable, {} confirmable",
                counts[0], counts[1]
            ));
        }
    }

    let mut broken_survivors = Vec::new();
    for f in w.files.iter().filter(|f| f.live) {
        let ok = f.chunks.iter().all(|(addr, content)| {
            w.artifacts.iter().any(|a| {
                matches!(a.loc, Loc::LocalTier | Loc::RemoteTier)
                    && match &a.what {
                        What::Chunk {
                            addr: x,
                            lock,
                            content: c,
                            ..
                        } => {
                            x == addr
                                && c == content
                                && match lock {
                                    Lock::Clear | Lock::Convergent => true,
                                    Lock::Key(k) => server.contains(k),
                                }
                        }
                        _ => false,
                    }
            })
        });
        if !ok {
            broken_survivors.push(f.name.clone());
        }
    }

    let mut domains_per_chunk: BTreeMap<u64, BTreeSet<DomainId>> = BTreeMap::new();
    let mut chunk_refs = 0;
    for f in &w.files {
        for (addr, _) in &f.chunks {
            chunk_refs += 1;
            domains_per_chunk.entry(*addr).or_default().insert(f.domain);
        }
    }
    let cross_domain_chunks = domains_per_chunk.values().filter(|s| s.len() > 1).count();
    let stored_chunks = domains_per_chunk.len();

    let mut scrub_keyless = 0;
    let mut scrub_needs_key = 0;
    for a in &w.artifacts {
        if let (Loc::LocalTier | Loc::RemoteTier, What::Chunk { ident, .. }) = (a.loc, &a.what) {
            if *ident == Ident::OverCiphertext {
                scrub_keyless += 1;
            } else {
                scrub_needs_key += 1;
            }
        }
    }

    Report {
        rows,
        violations,
        documented_exposed,
        broken_survivors,
        cross_domain_chunks,
        chunk_refs,
        stored_chunks,
        scrub_keyless,
        scrub_needs_key,
    }
}

/// The scenario: dataset domain, two directory domains (`hr`, `eng`), one file domain nested in
/// `hr`; shared content inside and across domains; snapshot, drain, backup, a client read; erase
/// `hr` (and so its nested file domain); purge.
fn scenario(scheme: Scheme) -> (World, BTreeSet<DomainId>) {
    let mut w = World::new(scheme, true);
    let hr = w.create_domain(Some(DATASET), Kind::Directory, "hr");
    let eng = w.create_domain(Some(DATASET), Kind::Directory, "eng");
    w.write_file(eng, "template.docx", &["boilerplate", "eng-spec"]);
    w.write_file(hr, "payroll.xlsx", &["boilerplate", "salary-alice", "footer"]);
    w.write_file(hr, "payroll-copy.xlsx", &["boilerplate", "salary-alice", "footer"]);
    let review = w.create_domain(Some(hr), Kind::File, "alice-review.pdf");
    w.write_file(review, "alice-review.pdf", &["review-alice"]);
    w.write_file(DATASET, "readme.txt", &["footer"]);
    w.snapshot();
    w.drain();
    w.backup();
    w.client_read("payroll.xlsx");
    let erased = w.erase(hr);
    w.purge(&erased);
    (w, erased)
}

fn print_report(scheme: Scheme, r: &Report) {
    println!("## {}\n", scheme.label());
    println!("{}\n", scheme.description());
    println!("Copies owned by the erased domains, after erase and purge (attacker holds every");
    println!("persisted byte and every key that still exists):\n");
    println!("| Location | Item | Readable | Confirmable only | Opaque | ADR-0014 row |");
    println!("|---|---|---:|---:|---:|---|");
    for ((loc, k), c) in &r.rows {
        let row = if documented_residual(*loc, k) {
            "not removed (documented)"
        } else {
            "removed by key destruction"
        };
        println!("| {loc:?} | {k} | {} | {} | {} | {row} |", c[0], c[1], c[2]);
    }
    println!();
    println!(
        "- dedup: {} chunk references, {} stored chunks, {} chunks shared across domains",
        r.chunk_refs, r.stored_chunks, r.cross_domain_chunks
    );
    println!(
        "- surviving files the server can no longer read: {:?}",
        r.broken_survivors
    );
    println!(
        "- live chunk copies verifiable without a key: {}; needing a key: {}",
        r.scrub_keyless, r.scrub_needs_key
    );
    println!(
        "- documented residual copies still exposed: {}",
        r.documented_exposed
    );
    if r.claim_holds() {
        println!("- ADR-0014 erase claim: HOLDS\n");
    } else {
        println!("- ADR-0014 erase claim: FAILS");
        for v in &r.violations {
            println!("  - {v}");
        }
        println!();
    }
}

fn main() -> ExitCode {
    println!("# S-07 erase-domain model output\n");
    let mut proposed_ok = false;
    for scheme in Scheme::ALL {
        let (w, erased) = scenario(scheme);
        let r = report(&w, &erased);
        print_report(scheme, &r);
        if scheme == Scheme::Proposed {
            proposed_ok = r.claim_holds() && r.scrub_needs_key == 0;
        }
    }
    if proposed_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(scheme: Scheme) -> Report {
        let (w, erased) = scenario(scheme);
        report(&w, &erased)
    }

    fn count(r: &Report, loc: Loc, k: &'static str, e: Exposure) -> usize {
        r.rows.get(&(loc, k)).map_or(0, |c| c[e as usize])
    }

    #[test]
    fn proposed_claim_holds_and_survivors_stay_readable() {
        let r = run(Scheme::Proposed);
        assert!(r.violations.is_empty(), "{:?}", r.violations);
        assert!(r.broken_survivors.is_empty(), "{:?}", r.broken_survivors);
        assert_eq!(r.cross_domain_chunks, 0);
    }

    #[test]
    fn proposed_dedups_inside_a_domain() {
        let r = run(Scheme::Proposed);
        assert!(r.stored_chunks < r.chunk_refs);
    }

    #[test]
    fn proposed_scrub_needs_no_key() {
        let r = run(Scheme::Proposed);
        assert!(r.scrub_keyless > 0);
        assert_eq!(r.scrub_needs_key, 0);
    }

    #[test]
    fn proposed_backups_and_freed_pages_hold_only_dead_wraps() {
        let r = run(Scheme::Proposed);
        for loc in [Loc::KeyStoreBackup, Loc::MetadataFreedPages] {
            assert_eq!(count(&r, loc, "wrapped key", Exposure::Readable), 0);
            assert!(count(&r, loc, "wrapped key", Exposure::Opaque) > 0);
        }
    }

    #[test]
    fn proposed_documented_residuals_are_really_there() {
        let r = run(Scheme::Proposed);
        assert!(count(&r, Loc::MetadataBackup, "attributes", Exposure::Readable) > 0);
        assert!(count(&r, Loc::MetadataBackup, "domain root name", Exposure::Readable) > 0);
        assert!(count(&r, Loc::ClientCache, "plaintext copy", Exposure::Readable) > 0);
        assert!(count(&r, Loc::Swap, "plaintext copy", Exposure::Readable) > 0);
        assert!(r.documented_exposed > 0);
    }

    #[test]
    fn without_the_roll_a_backup_resurrects_the_domain() {
        let r = run(Scheme::ProposedNoRoll);
        assert!(count(&r, Loc::KeyStoreBackup, "wrapped key", Exposure::Readable) > 0);
        assert!(count(&r, Loc::RemoteOldVersion, "chunk ciphertext", Exposure::Readable) > 0);
        assert!(!r.claim_holds());
    }

    #[test]
    fn dataset_wide_plaintext_hash_breaks_a_survivor_and_links_remnants() {
        let r = run(Scheme::PlainHashDataset);
        assert!(r.broken_survivors.iter().any(|n| n == "readme.txt"));
        assert!(r.cross_domain_chunks > 0);
        assert!(count(&r, Loc::MetadataBackup, "dedup tag / chunk ref", Exposure::ConfirmableOnly) > 0);
        assert!(count(&r, Loc::AuditLog, "name", Exposure::Readable) > 0);
        assert!(r.scrub_needs_key > 0);
        assert!(!r.claim_holds());
    }

    #[test]
    fn convergent_encryption_cannot_erase() {
        let r = run(Scheme::Convergent);
        assert!(count(&r, Loc::RemoteOldVersion, "chunk ciphertext", Exposure::ConfirmableOnly) > 0);
        assert!(r.cross_domain_chunks > 0);
        assert!(!r.claim_holds());
    }

    #[test]
    fn erase_follows_nesting() {
        let (_, erased) = scenario(Scheme::Proposed);
        assert_eq!(erased.len(), 2);
    }
}
