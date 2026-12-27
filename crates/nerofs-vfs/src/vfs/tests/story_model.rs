// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The story of a folder against a simple model (`plan/phase-3/WP-3-STORY.md`): a whole copy of the tree for each
//! moment, compared by walking both, over random histories.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nerofs_core::durability::Durability;
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::{ErrorKind, Result};
use nerofs_storage::object::cdc::ChunkPolicy;

use super::my_versions::{ANNA, BRUNO, anna};
use super::object::{ObjStack, ObjVfs};
use super::recover::{ROOT, owned, path};
use super::wp25d_domains::{Setup, admin, root};
use super::wp25d_erase::seal;

use crate::vfs::{FileType, FolderChange, FolderChanges, FolderCompared, Person, RestoreOptions};

type Names = Vec<Vec<u8>>;
/// Folder and name.
type Name = (u64, Vec<u8>);

#[derive(Clone)]
struct Node {
    file_type: FileType,
    uid: u32,
    mode: u32,
    /// Another number for each content.
    content: u64,
    domain: u64,
    names: BTreeSet<Name>,
}

type World = BTreeMap<u64, Node>;

fn child(w: &World, dir: u64, name: &[u8]) -> Option<u64> {
    let key = (dir, name.to_vec());
    w.iter()
        .find(|(_, n)| n.names.contains(&key))
        .map(|(i, _)| *i)
}

fn is_private(name: &[u8]) -> bool {
    name == b".nerosmb-deleted"
}

fn may(node: &Node, want: u32) -> bool {
    let shift = if node.uid == ANNA { 6 } else { 0 };
    (node.mode >> shift) & want == want
}

fn is_listed(node: &Node) -> bool {
    match node.file_type {
        FileType::Directory => may(node, 5),
        FileType::Regular => node.uid == ANNA && may(node, 4),
        _ => node.uid == ANNA,
    }
}

/// Where a thing is at a moment at which the folder does not show it.
#[derive(Clone, PartialEq, Debug)]
enum Fate {
    Nowhere,
    Carried(Option<Names>),
    Elsewhere(Option<Names>),
}

/// Two worlds, today, and who asks for which folder.
struct Case<'m> {
    w: [&'m World; 2],
    today: &'m World,
    is_anna: bool,
    path: &'m [Vec<u8>],
}

/// By inode, the names below the folder with their paths.
type Below = BTreeMap<u64, BTreeMap<Name, Names>>;

/// What an answer says about one thing: the paths then and now, and the files of a whole folder.
type Line = (FolderChange, u64, Option<Names>, Option<Names>, Option<u64>);

impl Case<'_> {
    fn top(&self, w: &World) -> Option<u64> {
        let share = if self.is_anna { "open/anna" } else { "" };
        let mut dir = 1;
        for name in path(share) {
            dir = child(w, dir, &name)?;
        }
        Some(dir)
    }

    fn shown(&self, w: &World, ino: u64) -> bool {
        let Some(node) = w.get(&ino) else {
            return false;
        };
        let today = self.today.get(&ino);
        !self.is_anna || is_listed(node) && today.map_or(node.uid == ANNA, is_listed)
    }

    fn folder(&self, w: &World) -> Option<u64> {
        let mut dir = self.top(w)?;
        if Some(dir) != self.top(self.today) {
            return None;
        }
        for name in self.path {
            let today = self.today.get(&dir);
            let is_passed =
                may(&w[&dir], 1) && today.map_or(w[&dir].uid == ANNA, |node| may(node, 1));
            if self.is_anna && !is_passed {
                return None;
            }
            dir = child(w, dir, name)?;
        }
        let is_folder = w.get(&dir)?.file_type == FileType::Directory;
        (is_folder && self.shown(w, dir)).then_some(dir)
    }

    fn below(&self, w: &World) -> Below {
        let mut all = Below::new();
        let Some(top) = self.folder(w) else {
            return all;
        };
        all.insert(top, [((0, Vec::new()), self.path.to_vec())].into());
        let mut left = vec![(top, self.path.to_vec())];
        while let Some((dir, at)) = left.pop() {
            for (ino, node) in w {
                for name in node.names.iter().filter(|n| n.0 == dir) {
                    if is_private(&name.1) || !self.shown(w, *ino) {
                        continue;
                    }
                    let at = [&at[..], std::slice::from_ref(&name.1)].concat();
                    all.entry(*ino)
                        .or_default()
                        .insert(name.clone(), at.clone());
                    if node.file_type == FileType::Directory {
                        left.push((*ino, at));
                    }
                }
            }
        }
        all
    }

    /// Where a folder is from the top.
    fn way(&self, i: usize, mut dir: u64) -> Fate {
        let (w, mut names, mut is_seen) = (self.w[i], Names::new(), true);
        loop {
            is_seen &= self.shown(w, dir);
            if Some(dir) == self.top(self.today) {
                names.reverse();
                return Fate::Elsewhere(is_seen.then_some(names));
            }
            if dir == 1 {
                return Fate::Elsewhere(None);
            }
            let Some((parent, name)) = w.get(&dir).and_then(|n| n.names.first()) else {
                return Fate::Nowhere;
            };
            if is_private(name) {
                return Fate::Nowhere;
            }
            names.push(name.clone());
            dir = *parent;
        }
    }

    fn fate(&self, i: usize, ino: u64, all: &[Below; 2]) -> Fate {
        if !self.shown(self.w[i], ino) {
            return Fate::Nowhere;
        }
        let there = &all[1 - i][&ino];
        if there.contains_key(&(0, Vec::new())) {
            return self.way(i, ino);
        }
        let (now, then) = (&self.w[i][&ino].names, &self.w[1 - i][&ino].names);
        let mut places = Vec::new();
        for name in there.keys().filter(|n| now.contains(n)) {
            let around = match all[i].get(&name.0) {
                Some(at) => Fate::Elsewhere(at.values().next().cloned()),
                None => self.fate(i, name.0, all),
            };
            if let Fate::Carried(at) | Fate::Elsewhere(at) = around {
                places.push(at.map(|at| [at, vec![name.1.clone()]].concat()));
            }
        }
        if !places.is_empty() {
            return Fate::Carried(places.into_iter().flatten().min());
        }
        for name in now.difference(then).filter(|n| !is_private(&n.1)) {
            if let Fate::Elsewhere(at) = self.way(i, name.0) {
                places.push(at.map(|at| [at, vec![name.1.clone()]].concat()));
            }
        }
        if places.is_empty() {
            return Fate::Nowhere;
        }
        Fate::Elsewhere(places.into_iter().flatten().min())
    }

    fn compare(&self) -> (FolderChanges, Vec<Line>) {
        let all = [self.below(self.w[0]), self.below(self.w[1])];
        let (mut total, mut lines) = (FolderChanges::default(), Vec::new());
        // The folder around each thing that is new or gone, and what of them is a folder.
        let mut whole: [BTreeMap<u64, (u64, bool)>; 2] = Default::default();
        let inos: BTreeSet<u64> = all.iter().flat_map(|a| a.keys().copied()).collect();
        for ino in inos {
            let nodes = [self.w[0].get(&ino), self.w[1].get(&ino)];
            let is_changed = matches!(nodes, [Some(a), Some(b)]
                if a.file_type == FileType::Regular && a.content != b.content);
            let least = |i: usize| all[i].get(&ino).and_then(|n| n.values().min().cloned());
            let (sides, is_moved) = match (least(0), least(1)) {
                (Some(a), Some(b)) => {
                    let (x, y) = (&all[0][&ino], &all[1][&ino]);
                    // The same name at both moments, if there is one.
                    let both = x.iter().filter_map(|(n, at)| Some((at, y.get(n)?)));
                    match both.min() {
                        Some((a, b)) => ([Some(a.clone()), Some(b.clone())], false),
                        None => ([Some(a), Some(b)], true),
                    }
                }
                (Some(a), None) => match self.fate(1, ino, &all) {
                    Fate::Nowhere => ([Some(a), None], false),
                    // It lives on where Anna may not look: she hears nothing of it.
                    Fate::Elsewhere(None) => continue,
                    Fate::Elsewhere(b) => ([Some(a), b], true),
                    Fate::Carried(None) => continue,
                    Fate::Carried(b) => ([Some(a), b], false),
                },
                (None, Some(b)) => match self.fate(0, ino, &all) {
                    Fate::Nowhere | Fate::Elsewhere(None) | Fate::Carried(None) => {
                        ([None, Some(b)], false)
                    }
                    Fate::Elsewhere(a) => ([a, Some(b)], true),
                    Fate::Carried(a) => ([a, Some(b)], false),
                },
                (None, None) => unreachable!(),
            };
            let (change, only) = match &sides {
                [Some(_), Some(_)] if is_changed => (FolderChange::Changed, None),
                [Some(_), _] if is_moved => (FolderChange::Moved, None),
                [Some(_), Some(_)] => continue,
                [Some(_), None] => {
                    if self.is_anna && self.w[0][&ino].uid != ANNA {
                        continue;
                    }
                    (FolderChange::Gone, Some(0))
                }
                _ => (FolderChange::New, Some(1)),
            };
            match change {
                FolderChange::Gone => total.gone += 1,
                FolderChange::Changed => total.changed += 1,
                FolderChange::Moved => total.moved += 1,
                FolderChange::New => total.new += 1,
            }
            if let Some(i) = only {
                let is_folder = self.w[i][&ino].file_type == FileType::Directory;
                let first = all[i][&ino].iter().min_by_key(|(_, at)| *at).unwrap();
                whole[i].insert(ino, (first.0.0, is_folder));
            }
            let [then, now] = sides;
            lines.push((change, ino, then, now, None));
        }
        // A new file in the place of one that is gone: one change.
        let loose = |i: usize, change: FolderChange| -> BTreeMap<Name, u64> {
            let found = lines.iter().filter(|l| l.0 == change);
            let files = found.filter(|l| self.w[i][&l.1].file_type == FileType::Regular);
            let first = |ino: u64| all[i][&ino].iter().min_by_key(|(_, at)| *at).unwrap().0;
            files.map(|l| (first(l.1).clone(), l.1)).collect()
        };
        let [gone, new] = [loose(0, FolderChange::Gone), loose(1, FolderChange::New)];
        for (name, old) in gone {
            let Some(ino) = new.get(&name) else {
                continue;
            };
            let at = lines.iter().position(|l| l.1 == *ino).unwrap();
            let now = lines.remove(at).3;
            let line = lines.iter_mut().find(|l| l.1 == old).unwrap();
            (line.0, line.1, line.3) = (FolderChange::Changed, *ino, now);
            (total.gone, total.new) = (total.gone - 1, total.new - 1);
            total.changed += 1;
            whole[0].remove(&old);
            whole[1].remove(ino);
        }
        let around = |i: usize, ino: u64| {
            let (dir, _) = whole[i].get(&ino)?;
            whole[i].contains_key(dir).then_some(*dir)
        };
        lines.retain_mut(|line| {
            let i = match line.0 {
                FolderChange::Gone => 0,
                FolderChange::New => 1,
                _ => return true,
            };
            if whole[i][&line.1].1 {
                let files = whole[i].iter().filter(|(_, (_, is_folder))| !is_folder);
                let inside = files.filter(|(ino, _)| {
                    let mut at = **ino;
                    while at != line.1
                        && let Some(dir) = around(i, at)
                    {
                        at = dir;
                    }
                    at == line.1
                });
                line.4 = Some(inside.count() as u64);
            }
            around(i, line.1).is_none()
        });
        lines.sort_by(|a, b| {
            let path = |l: &Line| l.2.clone().or(l.3.clone());
            (a.0, path(a)).cmp(&(b.0, path(b)))
        });
        (total, lines)
    }
}

fn told(all: &FolderCompared) -> (FolderChanges, Vec<Line>) {
    assert!(all.complete);
    let lines = all.differences.iter().map(|d| {
        let at = |side: &Option<crate::vfs::FolderSide>| side.as_ref().map(|s| s.path.clone());
        (d.change, d.ino.get(), at(&d.then), at(&d.now), d.files)
    });
    (all.total, lines.collect())
}

enum Disk {
    Sealed(Setup),
    Plain(ObjStack),
}

impl Disk {
    fn open(&self) -> ObjVfs {
        match self {
            Self::Sealed(t) => t.open(),
            Self::Plain(s) => {
                let options = super::manual_options();
                s.open_with_options(16 << 20, options).unwrap()
            }
        }
    }

    fn tick(&self) {
        let (Self::Sealed(Setup { s, .. }) | Self::Plain(s)) = self;
        s.clock.advance(Duration::from_millis(1));
    }
}

struct History {
    disk: Disk,
    v: Option<ObjVfs>,
    rng: SeededRng,
    now: World,
    moments: Vec<(u64, World)>,
    contents: u64,
    domains: Vec<(u64, DomainId)>,
    /// Something was erased and is not purged yet.
    is_sealed: bool,
    /// What was compared, so that a history without any of it is noticed.
    seen: FolderChanges,
}

const NAMES: [&str; 5] = ["a", "b", "c", "d", ".nerosmb-deleted"];

impl History {
    fn new(seed: u64, is_sealed: bool) -> Self {
        let disk = if is_sealed {
            Disk::Sealed(Setup {
                window: Duration::ZERO,
                ..Setup::new(seed)
            })
        } else {
            Disk::Plain(ObjStack::new(16 << 20, ChunkPolicy::TestSmallFastCdc))
        };
        let v = Some(disk.open());
        let top = Node {
            file_type: FileType::Directory,
            uid: 0,
            mode: 0o755,
            content: 0,
            domain: 0,
            names: BTreeSet::new(),
        };
        let mut h = Self {
            disk,
            v,
            rng: SeededRng::new(seed ^ 0x5709),
            now: [(1, top)].into(),
            moments: Vec::new(),
            contents: 0,
            domains: Vec::new(),
            is_sealed: false,
            seen: FolderChanges::default(),
        };
        h.v().setattr(&root(), ROOT, owned(0, 0, 0o755)).unwrap();
        let open = h.make(1, "open", FileType::Directory, 0, 0o755).unwrap();
        let home = h
            .make(open, "anna", FileType::Directory, ANNA, 0o755)
            .unwrap();
        h.make(1, "away", FileType::Directory, 0, 0o700).unwrap();
        for name in ["a", "b", "c", ".nerosmb-deleted"] {
            h.make(home, name, FileType::Directory, ANNA, 0o755)
                .unwrap();
        }
        if is_sealed {
            for name in ["s", "t"] {
                let dir = h
                    .make(home, name, FileType::Directory, ANNA, 0o755)
                    .unwrap();
                let id = h
                    .v()
                    .set_directory_domain(&admin(), InodeId::new(dir).unwrap());
                h.domains.push((dir, id.unwrap()));
                h.now.get_mut(&dir).unwrap().domain = dir;
            }
        }
        h
    }

    fn v(&self) -> &ObjVfs {
        self.v.as_ref().unwrap()
    }

    fn below(&mut self, n: usize) -> usize {
        (self.rng.next_u64().unwrap() % n as u64) as usize
    }

    fn pick(&mut self, is_good: impl Fn(&Node) -> bool) -> Option<u64> {
        let all: Vec<_> = self.now.iter().filter(|(_, n)| is_good(n)).collect();
        let all: Vec<u64> = all.into_iter().map(|(i, _)| *i).collect();
        (!all.is_empty()).then(|| all[self.below(all.len())])
    }

    fn name(&mut self) -> &'static str {
        // The bin is not used as often.
        let n = self.below(4 * NAMES.len() - 3);
        NAMES[n / 4]
    }

    /// Something that can be renamed or removed, with one of its names.
    fn pick_name(&mut self) -> Option<(u64, Name)> {
        let ino = self.pick(|n| n.names.first().is_some_and(|(_, name)| name.len() != 4))?;
        let names: Vec<_> = self.now[&ino].names.iter().cloned().collect();
        let n = self.below(names.len());
        Some((ino, names[n].clone()))
    }

    fn make(
        &mut self,
        dir: u64,
        name: &str,
        file_type: FileType,
        uid: u32,
        mode: u32,
    ) -> Result<u64> {
        let (v, at) = (self.v(), InodeId::new(dir).unwrap());
        let ino = match file_type {
            FileType::Directory => v.mkdir(&root(), at, name.as_bytes(), 0o700)?,
            FileType::Symlink => v.symlink(&root(), at, name.as_bytes(), b"/x")?,
            _ => v.create(&root(), at, name.as_bytes(), 0o600)?,
        }
        .ino;
        let set = owned(uid, uid, mode);
        v.setattr(&root(), ino, set)?;
        let node = Node {
            file_type,
            uid,
            mode,
            content: 0,
            domain: self.now[&dir].domain,
            names: [(dir, name.as_bytes().to_vec())].into(),
        };
        self.now.insert(ino.get(), node);
        if file_type == FileType::Regular {
            self.write(ino.get());
        }
        Ok(ino.get())
    }

    fn write(&mut self, ino: u64) {
        self.contents += 1;
        let long = if self.below(8) == 0 { 40_000 } else { 8 };
        let mut body = self.contents.to_be_bytes().to_vec();
        body.resize(long, 7);
        let (v, at) = (self.v(), InodeId::new(ino).unwrap());
        v.write(&root(), at, 0, &body, Durability::LocalDurable)
            .unwrap();
        self.now.get_mut(&ino).unwrap().content = self.contents;
    }

    fn forget(now: &mut World, ino: u64, name: &Name) {
        let node = now.get_mut(&ino).unwrap();
        node.names.remove(name);
        if node.names.is_empty() {
            now.remove(&ino);
        }
    }

    fn rename(&mut self) {
        let Some((ino, from)) = self.pick_name() else {
            return;
        };
        let Some(dir) = self.pick(|n| n.file_type == FileType::Directory) else {
            return;
        };
        let to = (dir, self.name().as_bytes().to_vec());
        let [a, b] = [from.0, to.0].map(|d| InodeId::new(d).unwrap());
        if self.v().rename(&root(), a, &from.1, b, &to.1).is_err() {
            return;
        }
        let old = child(&self.now, to.0, &to.1);
        if old == Some(ino) {
            return;
        }
        if let Some(old) = old {
            Self::forget(&mut self.now, old, &to);
        }
        let names = &mut self.now.get_mut(&ino).unwrap().names;
        names.remove(&from);
        names.insert(to);
    }

    fn step(&mut self) {
        self.disk.tick();
        let uid = [ANNA, ANNA, ANNA, BRUNO][self.below(4)];
        let is_folder = |n: &Node| n.file_type == FileType::Directory;
        match self.below(40) {
            0..=9 => {
                let (dir, name) = (self.pick(is_folder).unwrap(), self.name());
                let kinds = [FileType::Regular, FileType::Directory, FileType::Symlink];
                let file_type = kinds[[0, 0, 0, 1, 1, 2][self.below(6)]];
                // The name can be taken.
                let _ = self.make(dir, name, file_type, uid, 0o755);
            }
            10..=14 => {
                if let Some(ino) = self.pick(|n| n.file_type == FileType::Regular) {
                    self.write(ino);
                }
            }
            15..=23 => self.rename(),
            24..=26 => {
                let file = self.pick(|n| n.file_type == FileType::Regular);
                let (dir, name) = (self.pick(is_folder).unwrap(), self.name());
                let Some(file) = file else { return };
                let [a, b] = [file, dir].map(|d| InodeId::new(d).unwrap());
                if self.v().link(&root(), a, b, name.as_bytes()).is_ok() {
                    let names = &mut self.now.get_mut(&file).unwrap().names;
                    names.insert((dir, name.as_bytes().to_vec()));
                }
            }
            27..=30 => {
                let Some((ino, name)) = self.pick_name() else {
                    return;
                };
                let dir = InodeId::new(name.0).unwrap();
                let done = if is_folder(&self.now[&ino]) {
                    self.v().rmdir(&root(), dir, &name.1)
                } else {
                    self.v().unlink(&root(), dir, &name.1)
                };
                if done.is_ok() {
                    Self::forget(&mut self.now, ino, &name);
                }
            }
            31..=33 => {
                let mode = [0o755, 0o700, 0o000, 0o711, 0o777][self.below(5)];
                if let Some((ino, _)) = self.pick_name() {
                    let at = InodeId::new(ino).unwrap();
                    self.v()
                        .setattr(&root(), at, owned(uid, uid, mode))
                        .unwrap();
                    let node = self.now.get_mut(&ino).unwrap();
                    (node.uid, node.mode) = (uid, mode);
                }
            }
            34 => {
                self.v().sync().unwrap();
            }
            35 => self.v().checkpoint().unwrap(),
            36 | 37 if self.moments.len() < 6 => {
                let name = format!("{}", self.contents);
                self.contents += 1;
                // None is taken while something is being erased.
                match self.v().create_snapshot(&name) {
                    Ok(snapshot) => self.moments.push((snapshot.snapshot_id, self.now.clone())),
                    Err(e) => assert_eq!(e.kind(), ErrorKind::Unsupported),
                }
            }
            38 if self.moments.len() > 2 && self.below(3) == 0 => {
                let n = self.below(self.moments.len());
                let (id, _) = self.moments.remove(n);
                self.v().delete_snapshot(id).unwrap();
            }
            39 if !self.moments.is_empty() && self.below(3) == 0 => self.restore(),
            39 if !self.domains.is_empty() && self.below(12) == 0 => self.erase(),
            _ => {}
        }
    }

    fn restore(&mut self) {
        if std::mem::take(&mut self.is_sealed) {
            // It waits until what was erased is purged.
            assert_eq!(self.v().advance_erases().unwrap().failed, []);
        }
        let n = self.below(self.moments.len());
        let id = self.moments[n].0;
        let v = self.v.take().unwrap();
        let done = v.restore_snapshot(id, RestoreOptions::default());
        assert!(done.is_ok());
        drop(done);
        self.v = Some(self.disk.open());
        // What is there now is kept in one more snapshot.
        let last = self
            .v()
            .list_snapshots()
            .unwrap()
            .last()
            .unwrap()
            .snapshot_id;
        assert!(self.moments.iter().all(|(id, _)| *id != last));
        let before = std::mem::replace(&mut self.now, self.moments[n].1.clone());
        self.moments.push((last, before));
    }

    fn erase(&mut self) {
        let (dir, id) = self.domains.pop().unwrap();
        if self.now.contains_key(&dir) {
            seal(self.v(), id);
            self.is_sealed = true;
            let worlds = self.moments.iter_mut().map(|(_, w)| w);
            for w in worlds.chain([&mut self.now]) {
                w.retain(|_, n| n.domain != dir);
            }
        }
    }

    fn check(&mut self, person: Option<&Person>, at: &str, what: &str) {
        let v = self.v.as_ref().unwrap();
        let path = path(at);
        let case = |a, b| Case {
            w: [a, b],
            today: &self.now,
            is_anna: person.is_some(),
            path: &path,
        };
        let what = format!("{what}, {at:?}, {}", person.is_some());
        let one = case(&self.now, &self.now);
        let shown: Vec<_> = self
            .moments
            .iter()
            .filter(|(_, w)| one.folder(w).is_some())
            .collect();
        let story = v.folder_story(person, &path, &|| false);
        if shown.is_empty() && one.folder(&self.now).is_none() {
            assert_eq!(story.unwrap_err().kind(), ErrorKind::NotFound, "{what}");
        } else {
            let story = story.unwrap();
            assert_eq!(story.there_today, one.folder(&self.now).is_some(), "{what}");
            let found: Vec<_> = story
                .moments
                .iter()
                .map(|(r, c)| (r.snapshot_id, *c))
                .collect();
            let mut want = Vec::new();
            for (n, (id, w)) in shown.iter().enumerate() {
                let before = n.checked_sub(1).map(|n| &shown[n].1);
                want.push((*id, before.map(|a| case(a, w).compare().0)));
            }
            assert_eq!(found, want, "{what}");
            let today = shown.last().map(|(_, w)| case(w, &self.now).compare().0);
            assert_eq!(story.today, today, "{what}");
            // Once more, with what is remembered.
            let again = v.folder_story(person, &path, &|| false).unwrap();
            assert_eq!(again, story, "{what}");
        }
        for (id, w) in &self.moments {
            let answer = v.folder_changes(person, &path, *id, &|| false);
            if one.folder(w).is_none() {
                assert_eq!(answer.unwrap_err().kind(), ErrorKind::NotFound, "{what}");
                continue;
            }
            let want = case(w, &self.now).compare();
            assert_eq!(told(&answer.unwrap()), want, "{what}, snapshot {id}");
            self.seen.new += want.0.new;
            self.seen.changed += want.0.changed;
            self.seen.moved += want.0.moved;
            self.seen.gone += want.0.gone;
        }
    }
}

fn runs(seeds: std::ops::Range<u64>, is_sealed: bool) {
    let mut seen = FolderChanges::default();
    for seed in seeds {
        let mut h = History::new(seed, is_sealed);
        for step in 0..240 {
            h.step();
            if step % 24 != 23 {
                continue;
            }
            let what = format!("seed {seed}, step {step}");
            for at in ["", "open/anna", "open/anna/a", "open/anna/a/b", "away"] {
                h.check(None, at, &what);
            }
            for at in ["", "a", "b", "a/b", "s", "c/a", "away"] {
                h.check(Some(&anna()), at, &what);
            }
        }
        seen.new += h.seen.new;
        seen.changed += h.seen.changed;
        seen.moved += h.seen.moved;
        seen.gone += h.seen.gone;
    }
    assert!(seen.new.min(seen.changed).min(seen.moved).min(seen.gone) > 30);
}

#[test]
fn story_is_that_of_the_model() {
    runs(0..12, false);
}

#[test]
fn story_is_that_of_the_model_with_encryption_and_erase() {
    runs(100..112, true);
}
