// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `prop_domain_binding` and `prop_dedup_never_crosses_domains` (ADR-0014, brief §7): after random
//! operations everything that is sealed opens with the domain of its inode and with no other, and no
//! two domains share a chunk, not even for the same content.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DomainSubkeys, chunk_address, open_chunk, parse_header};
use nerofs_core::durability::Durability;
use nerofs_core::id::{ChunkAddress, DomainId, InodeId, KeyEpoch};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::manifest::{for_each_manifest, for_each_preserved_manifest};
use nerofs_metadata::schema::{
    EncryptedCookieEntry, EncryptedDirent, InodeRecord, NameBinding, SemanticProfile,
    XattrNamespace, manifest_key, open_domain_name, open_domain_symlink, open_domain_xattr,
    parse_casefold_key, parse_cookie_key, parse_encrypted_dirent_key, parse_inode_key,
    parse_xattr_key,
};
use nerofs_metadata::snapshot::{PREFIX_PRESERVED, decode_preserved, parse_preserved_key};
use nerofs_storage::object::manifest::Manifest;
use nerofs_storage::object::tier::PackBackend;

use super::object::ObjVfs;
use super::sim_keys::DEFAULT;
use super::wp25d::envelopes;
use super::wp25d_domains::{Setup, admin, mkdir, root};
use super::{DATASET, env_count};
use crate::record::{Record, decode};
use crate::vfs::SetXattrFlags;
use crate::vfs::overlay::open_value;

const ROOT: InodeId = InodeId::ROOT;

struct Rand(SeededRng);

impl Rand {
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.0.next_u64().unwrap() % n as u64).unwrap()
    }
}

/// Random operations in several domains, and the domain that everything ever created belongs to.
struct World {
    dirs: Vec<InodeId>,
    /// Directory, name and inode of every file.
    files: Vec<(InodeId, Vec<u8>, InodeId)>,
    domain: BTreeMap<InodeId, DomainId>,
    next: usize,
    refused: usize,
}

impl World {
    fn new(v: &ObjVfs) -> Self {
        let mut world = Self {
            dirs: vec![ROOT],
            files: Vec::new(),
            domain: BTreeMap::from([(ROOT, DEFAULT)]),
            next: 0,
            refused: 0,
        };
        let plain = mkdir(v, ROOT, b"plain");
        world.domain.insert(plain, DEFAULT);
        let mut parent = ROOT;
        for name in [&b"a"[..], b"b", b"nested"] {
            parent = if name == b"nested" { parent } else { ROOT };
            let dir = mkdir(v, parent, name);
            let domain = v.set_directory_domain(&admin(), dir).unwrap();
            world.domain.insert(dir, domain);
            world.dirs.push(dir);
            parent = dir;
        }
        world.dirs.push(plain);
        world
    }

    fn name(&mut self) -> Vec<u8> {
        self.next += 1;
        format!("Name{}", self.next).into_bytes()
    }

    fn step(&mut self, v: &ObjVfs, rng: &mut Rand) {
        let p = root();
        let durable = Durability::LocalDurable;
        let dir = self.dirs[rng.below(self.dirs.len())];
        let domain = self.domain[&dir];
        // A few contents, so the same one is written in several domains.
        let body = vec![u8::try_from(rng.below(3)).unwrap() + 1; [10, 3000, 30_000][rng.below(3)]];
        let at = rng.below(self.files.len().max(1));
        let picked = self.files.get(at).cloned();
        match (rng.below(12), picked) {
            (0..=3, _) | (_, None) => {
                let name = self.name();
                let ino = v.create(&p, dir, &name, 0o600).unwrap().ino;
                v.write(&p, ino, 0, &body, durable).unwrap();
                self.domain.insert(ino, domain);
                self.files.push((dir, name, ino));
            }
            (4, _) => {
                let name = self.name();
                let link = v.symlink(&p, dir, &name, &body[..10]).unwrap().ino;
                self.domain.insert(link, domain);
            }
            (5, _) => {
                let name = self.name();
                let sub = mkdir(v, dir, &name);
                self.domain.insert(sub, domain);
                self.dirs.push(sub);
            }
            (6 | 7, Some((_, _, ino))) => {
                let offset = rng.below(20_000) as u64;
                v.write(&p, ino, offset, &body, durable).unwrap();
            }
            (8, Some((_, _, ino))) => {
                let (ns, how) = (XattrNamespace::User, SetXattrFlags::Default);
                v.setxattr(&p, ino, ns, b"attr", &body[..10], how).unwrap();
            }
            (9, Some((from, name, ino))) => {
                let to = self.name();
                let moved = v.rename(&p, from, &name, dir, &to);
                self.same_domain(moved.map(drop), ino, domain, |files| {
                    files[at] = (dir, to, ino);
                });
            }
            (10, Some((_, _, ino))) => {
                let to = self.name();
                let linked = v.link(&p, ino, dir, &to);
                self.same_domain(linked.map(drop), ino, domain, |files| {
                    files.push((dir, to, ino));
                });
            }
            (_, Some((from, name, _))) => {
                v.unlink(&p, from, &name).unwrap();
                self.files.swap_remove(at);
            }
        }
    }

    /// An entry goes from one directory to another only inside a domain.
    fn same_domain(
        &mut self,
        done: nerofs_core::Result<()>,
        ino: InodeId,
        to: DomainId,
        change: impl FnOnce(&mut Vec<(InodeId, Vec<u8>, InodeId)>),
    ) {
        if self.domain[&ino] == to {
            done.unwrap();
            change(&mut self.files);
        } else {
            assert_eq!(done.unwrap_err().kind(), ErrorKind::CrossDevice);
            self.refused += 1;
        }
    }
}

/// How many values of each kind were checked.
type Seen = BTreeMap<char, usize>;

struct Checker<'a> {
    world: &'a World,
    keys: Vec<(DomainId, std::sync::Arc<DomainSubkeys>)>,
    seen: Seen,
}

impl Checker<'_> {
    /// The value of `what`, which belongs to `ino`, opens with the keys of that domain and no others.
    fn opens(&mut self, what: char, ino: InodeId, open: impl Fn(&DomainSubkeys, DomainId) -> bool) {
        let opened = self.keys.iter().filter(|(domain, key)| open(key, *domain));
        let opened: Vec<DomainId> = opened.map(|(domain, _)| *domain).collect();
        assert_eq!(opened, [self.world.domain[&ino]], "{what} of {ino}");
        *self.seen.entry(what).or_default() += 1;
    }

    fn row(&mut self, key: &[u8], plain: &[u8]) {
        let name = |k: &DomainSubkeys, d, binding: NameBinding<'_>, sealed: &[u8]| {
            open_domain_name(&k.name, DATASET, d, binding, sealed).is_ok()
        };
        match key[0] {
            b'D' => {
                let (parent, _) = parse_encrypted_dirent_key(key).unwrap();
                let row = EncryptedDirent::decode(plain).unwrap();
                let binding = NameBinding::Entry {
                    parent,
                    child: row.child,
                    file_type: row.file_type,
                    cookie: row.cookie,
                };
                self.opens('D', parent, |k, d| name(k, d, binding, &row.enc_name));
            }
            b'R' => {
                let (parent, cookie) = parse_cookie_key(key).unwrap();
                let row = EncryptedCookieEntry::decode(plain).unwrap();
                let binding = NameBinding::Entry {
                    parent,
                    child: row.child,
                    file_type: row.file_type,
                    cookie,
                };
                self.opens('R', parent, |k, d| name(k, d, binding, &row.enc_name));
            }
            b'C' => {
                let (parent, _) = parse_casefold_key(key).unwrap();
                let binding = NameBinding::Casefold { row_key: key };
                self.opens('C', parent, |k, d| name(k, d, binding, plain));
            }
            b'X' => {
                let (ino, ns, _) = parse_xattr_key(key).unwrap();
                self.opens('X', ino, |k, d| {
                    open_domain_xattr(&k.data, DATASET, d, ino, ns, plain).is_ok()
                });
            }
            b'I' => {
                let ino = parse_inode_key(key).unwrap();
                let row = InodeRecord::decode(plain).unwrap();
                assert_eq!(row.domain_id, self.world.domain[&ino]);
                if let Some(target) = row.target {
                    self.opens('L', ino, |k, d| {
                        open_domain_symlink(&k.data, DATASET, d, ino, &target).is_ok()
                    });
                }
            }
            _ => {}
        }
    }
}

fn check(s: &Setup, world: &World) -> Seen {
    let crypto = s.keys.crypto();
    let domains: BTreeSet<DomainId> = world.domain.values().copied().collect();
    let key = |d: &DomainId| (*d, crypto.domain_subkeys(*d, KeyEpoch::INITIAL).unwrap());
    let mut checker = Checker {
        world,
        keys: domains.iter().map(key).collect(),
        seen: Seen::new(),
    };
    let r = s.s.engine.read().unwrap();
    let all = r.range(Bound::Unbounded, Bound::Unbounded, usize::MAX);
    for (key, raw) in all.unwrap() {
        let (key, raw) = if key[0] == PREFIX_PRESERVED {
            let (_, original) = parse_preserved_key(&key).unwrap();
            let Some(value) = decode_preserved(&raw).unwrap() else {
                continue;
            };
            (original.to_vec(), value.to_vec())
        } else {
            (key, raw)
        };
        let plain = match key[0] {
            b'I' => open_value(Some(&crypto), &key, raw).unwrap(),
            _ => raw,
        };
        checker.row(&key, &plain);
    }

    // Every chunk opens with one domain, and only files of that domain name it.
    let mut owner: BTreeMap<ChunkAddress, DomainId> = BTreeMap::new();
    let mut contents: BTreeMap<Vec<u8>, BTreeSet<DomainId>> = BTreeMap::new();
    for pack in s.s.pack_backend.list_packs().unwrap() {
        for envelope in envelopes(&s.s.pack_backend.read_pack(pack).unwrap()) {
            let domain = parse_header(&envelope).unwrap().domain_id;
            let mut opened = Vec::new();
            for (other, key) in &checker.keys {
                let chunk = open_chunk(&envelope, DATASET, domain, None, None, Some(key));
                if let Ok(chunk) = chunk {
                    opened.push(*other);
                    contents.entry(chunk.plaintext).or_default().insert(domain);
                }
            }
            assert_eq!(opened, [domain]);
            let before = owner.insert(chunk_address(&envelope), domain);
            assert!(before.is_none_or(|before| before == domain));
        }
    }
    // Not for lack of an occasion: the same content is there in more than one domain.
    let twice = contents.values().filter(|domains| domains.len() > 1);
    checker.seen.insert('=', twice.count());
    let mut named = 0;
    let mut distinct = BTreeSet::new();
    let mut manifest = |ino: InodeId, raw: &[u8]| {
        let plain = open_value(Some(&crypto), &manifest_key(ino, 0), raw.to_vec()).unwrap();
        let manifest = Manifest::decode(&plain).unwrap();
        assert_eq!(manifest.domain_id, world.domain[&ino]);
        for extent in &manifest.extents {
            if let Some(chunk) = extent.chunk_ref() {
                assert_eq!(owner[&chunk.address], manifest.domain_id);
                named += 1;
                distinct.insert(chunk.address);
            }
        }
        Ok(())
    };
    for_each_manifest(&r, &mut manifest).unwrap();
    for_each_preserved_manifest(&r, |_, ino, row| match (ino, row?) {
        (Some(ino), Some(raw)) => manifest(ino, raw),
        _ => Ok(()),
    })
    .unwrap();
    checker.seen.insert('M', named);
    checker.seen.insert('+', named - distinct.len());
    checker.seen
}

/// The records of writes name the domain of their file, and only its keys open them.
fn check_journal(v: &ObjVfs, s: &Setup, world: &World) -> usize {
    let mut count = 0;
    let records = v
        .inner
        .journal
        .with_journal(|j| j.replay_all(j.first_lsn()));
    let full = s.keys.crypto();
    let domains: BTreeSet<DomainId> = world.domain.values().copied().collect();
    let without = domains.iter().map(|domain| {
        let crypto = s.keys.crypto();
        crypto.erase_domain_keys(&[*domain]).unwrap();
        (*domain, crypto)
    });
    let without: Vec<_> = without.collect();
    for r in records.unwrap() {
        let record = decode(r.kind, &r.payload, r.lsn, Some(&full)).unwrap();
        let Record::Write(write) = &record else {
            continue;
        };
        let domain = world.domain[&write.id];
        assert_eq!(write.inode.domain_id, domain);
        for (lost, crypto) in &without {
            let opened = decode(r.kind, &r.payload, r.lsn, Some(crypto));
            assert_eq!(opened.is_ok_and(|r| r == record), *lost != domain);
        }
        count += 1;
    }
    count
}

#[test]
fn prop_domain_binding() {
    let mut total = Seen::new();
    let mut refused = 0;
    for case in 0..env_count("NEROFS_BINDING_CASES", 24) {
        let mut s = Setup::new(0x25D_B000 + case);
        if case.is_multiple_of(2) {
            s.profile = SemanticProfile::Windows;
        }
        let v = s.open();
        let mut world = World::new(&v);
        let mut rng = Rand(SeededRng::new(case));
        for i in 0..120 {
            world.step(&v, &mut rng);
            if i % 40 == 20 {
                v.create_snapshot(&format!("s{i}")).unwrap();
            }
            if rng.below(15) == 0 {
                v.checkpoint().unwrap();
            }
        }
        v.sync().unwrap();
        *total.entry('J').or_default() += check_journal(&v, &s, &world);
        v.checkpoint().unwrap();
        for (what, count) in check(&s, &world) {
            *total.entry(what).or_default() += count;
        }
        refused += world.refused;
        v.close().unwrap();
    }
    println!("checked {total:?}, refused {refused}");
    for what in ['D', 'R', 'C', 'X', 'L', 'M', 'J', '=', '+'] {
        assert!(total[&what] > 20, "{what}: {total:?}");
    }
    assert!(refused > 20);
}
