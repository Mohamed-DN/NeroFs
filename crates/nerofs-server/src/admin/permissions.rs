// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Who may open a file or folder over NFS, and what stops the others. Every answer is the decision of the file
//! system for the user that a client would be, so it cannot differ from what the client gets once its computer is let
//! in; whether a listener asks that computer for TLS or a certificate is not looked at. It names files, so it stands
//! beside the record of who changed what: the same socket, the same pages in an hour, and a note in the record.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::Instant;

use hyper::StatusCode;
use nerofs_api::path;
use nerofs_api::permissions::{
    Known, MAX_DEPTH, MAX_FOLDERS, MAX_USERS, May, Permissions, SharePermissions, Step, Thing,
    UserPermissions,
};
use nerofs_core::audit::EventKind;
use nerofs_core::config::{Config, PersonConfig, Protocol};
use nerofs_core::id::InodeId;
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::{ErrorKind, Result};
use nerofs_nfs::SharedExports;
use nerofs_vfs::{Attr, FileType};

use super::audit::has_record;
use super::{Answer, Caller, Door, Slot, State, audit, recover};
use crate::datasets::AdminDataset;
use crate::logging::AUDIT_TARGET;

/// No client is this user or in this group: the protocol turns the number into the anonymous one. A file can have it.
const NOBODY: u32 = u32::MAX;

/// The bit of a folder in which everybody may only remove what is theirs.
const STICKY: u32 = 0o1000;

/// Names of a folder that are looked at for the folders in it.
const NAMES: u32 = 8192;

/// Looks at a path that changes meanwhile.
const TRIES: usize = 3;

/// What clients can mount, and whom NeroNet can name.
pub(super) struct Offered {
    exports: Weak<SharedExports>,
    /// The zones in which NFS is served.
    served: BTreeSet<String>,
    /// The zone of NeroNet, and its people.
    neronet: Option<(String, Vec<PersonConfig>)>,
}

impl Offered {
    pub(super) fn new(config: &Config, exports: Weak<SharedExports>) -> Self {
        let nfs = |l: &&nerofs_core::config::ListenerConfig| l.protocol == Protocol::Nfs;
        let served = config.listeners.iter().filter(nfs);
        let neronet = config.neronet.as_ref();
        Self {
            exports,
            served: served.flat_map(|l| l.zones.iter().cloned()).collect(),
            neronet: neronet.map(|n| (n.zone.clone(), n.people.clone())),
        }
    }
}

/// The parameters of a question.
pub(super) struct Asked {
    path: Vec<Vec<u8>>,
    uids: BTreeSet<u32>,
    by: Option<String>,
}

/// `path`, `uids` and for the web console `by`, each at most once.
pub(super) fn question(caller: &Caller, query: Option<&str>) -> Answer<Asked> {
    let bad = |why: &str| caller.bad_request(why);
    let (mut wanted, mut uids, mut by) = (None, None, None);
    let pairs = query.unwrap_or_default().split('&');
    for pair in pairs.filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("path", v)) if wanted.is_none() => wanted = Some(recover::names(caller, v)?),
            Some(("uids", v)) if uids.is_none() => {
                let all = v.split(',').filter(|n| !n.is_empty()).map(str::parse);
                let all: BTreeSet<u32> = all
                    .collect::<Result<_, _>>()
                    .map_err(|_| bad("uids are numbers with commas between them"))?;
                if all.len() > MAX_USERS {
                    return Err(bad("at most 100 uids are answered at once"));
                }
                uids = Some(all);
            }
            Some(("by", v)) if by.is_none() && caller.door == Door::Audit => {
                by = Some(audit::asker(caller, v)?);
            }
            _ => return Err(bad("the parameters are path, uids and by")),
        }
    }
    if caller.door == Door::Audit && by.is_none() {
        return Err(bad(
            "the parameter by is missing: who asks is in the record",
        ));
    }
    let path = wanted.ok_or_else(|| bad("the parameter path is missing"))?;
    if path.len() >= MAX_DEPTH {
        return Err(bad("the path is too deep for this question"));
    }
    Ok(Asked {
        path,
        uids: uids.unwrap_or_default(),
        by,
    })
}

/// A user as the file system would see them.
struct User {
    uid: u32,
    known: Known,
    /// Exactly this one, or with the groups left open.
    exact: Option<Principal>,
}

impl User {
    fn exactly(uid: u32, gid: u32, groups: &[u32], known: Known) -> Result<Self> {
        let exact = Some(Principal::new(uid, gid, groups)?);
        Ok(Self { uid, known, exact })
    }

    const fn claimed(uid: u32, known: Known) -> Self {
        Self {
            uid,
            known,
            exact: None,
        }
    }

    /// The answers for each of `wanted` on `it`. `root_squash`: nobody can be in group 0.
    fn may<const N: usize>(
        &self,
        dataset: &dyn AdminDataset,
        it: &Attr,
        root_squash: bool,
        wanted: [AccessMask; N],
    ) -> Result<[May; N]> {
        let all = wanted.iter().fold(AccessMask::NONE, |a, b| a.union(*b));
        let asked = |p: &Principal| -> Result<[bool; N]> {
            // As the requests READ and WRITE of NFS are decided, which allow more than its request ACCESS says.
            let given = dataset.access_with(p, it.ino, all, AccessFlags::OWNER_OVERRIDE)?;
            Ok(wanted.map(|w| !given.intersection(w).is_empty()))
        };
        if let Some(p) = &self.exact {
            let sure = |yes| if yes { May::Yes } else { May::No };
            return Ok(asked(p)?.map(sure));
        }
        // A group that is not the one of the file.
        let none = NOBODY - u32::from(it.gid == NOBODY);
        let alone = asked(&Principal::new(self.uid, none, &[])?.with_incomplete_groups())?;
        let member = if it.gid == NOBODY || (it.gid == 0 && root_squash) {
            alone
        } else {
            asked(&Principal::new(self.uid, none, &[it.gid])?.with_incomplete_groups())?
        };
        Ok(std::array::from_fn(|i| {
            match (alone.get(i), member.get(i)) {
                (Some(true), Some(true)) => May::Yes,
                (Some(false), Some(true)) => May::InGroup,
                (Some(true), Some(false)) => May::OutOfGroup,
                _ => May::No,
            }
        }))
    }

    /// What they may do at the end of `way`, for which they go through everything before it.
    fn on(
        &self,
        dataset: &dyn AdminDataset,
        (from, way): (usize, &[Attr]),
        root_squash: bool,
    ) -> Result<UserPermissions> {
        let mut found = UserPermissions {
            uid: self.uid,
            known: self.known,
            reach: May::Yes,
            read: May::No,
            change: May::No,
            enter: May::No,
            stopped_at: None,
            groups: Vec::new(),
            remove: May::No,
        };
        let Some((end, before)) = way.split_last() else {
            return Ok(found);
        };
        for (i, folder) in before.iter().enumerate().skip(from) {
            let [through] = self.may(dataset, folder, root_squash, [AccessMask::LOOKUP])?;
            found.reach = match (found.reach, through) {
                (so_far, May::Yes) => so_far,
                (_, May::No) => May::No,
                (May::Yes, through) => through,
                _ if found.groups.iter().any(|g| *g != folder.gid) => May::ByGroups,
                (so_far, through) if so_far == through => so_far,
                // One folder wants the group, the other one refuses it.
                _ => May::No,
            };
            if found.reach == May::No {
                found.stopped_at = Some(i);
                found.groups.clear();
                break;
            }
            if through != May::Yes && !found.groups.contains(&folder.gid) {
                found.groups.push(folder.gid);
            }
        }
        let folder = end.file_type == FileType::Directory;
        let wanted = if folder {
            [AccessMask::READ, AccessMask::EXTEND, AccessMask::LOOKUP]
        } else {
            // Whoever may run a file gets its content.
            let read = AccessMask::READ.union(AccessMask::EXECUTE);
            [read, AccessMask::MODIFY, AccessMask::NONE]
        };
        [found.read, found.change, found.enter] = self.may(dataset, end, root_squash, wanted)?;
        if end.file_type == FileType::Regular && self.uid == end.uid {
            // Whatever the mode says.
            found.read = May::Yes;
        }
        if let Some(parent) = before.get(from..).and_then(<[Attr]>::last) {
            let theirs = self.uid == parent.uid || self.uid == end.uid;
            if found.reach != May::No && (theirs || parent.mode & STICKY == 0) {
                [found.remove] = self.may(dataset, parent, root_squash, [AccessMask::DELETE])?;
            }
        }
        let decides = |m: May| matches!(m, May::InGroup | May::OutOfGroup);
        if found.reach != May::No
            && [found.read, found.change, found.enter]
                .into_iter()
                .any(decides)
            && !found.groups.contains(&end.gid)
        {
            found.groups.push(end.gid);
        }
        Ok(found)
    }
}

const fn thing(t: FileType) -> Thing {
    match t {
        FileType::Directory => Thing::Folder,
        FileType::Regular => Thing::File,
        FileType::Symlink => Thing::Link,
        _ => Thing::Other,
    }
}

/// The users of a share, and how many are left out. `squashed`: the one that everybody is. `claims`: whether some come
/// who say by themselves who they are. `way`: from its beginning on.
fn who(
    squashed: Option<(u32, u32)>,
    people: &[PersonConfig],
    claims: bool,
    asked: &BTreeSet<u32>,
    way: Option<&[Attr]>,
) -> Result<(Vec<User>, usize)> {
    if let Some((uid, gid)) = squashed {
        let all = User::exactly(uid, gid, &[], Known::Everybody)?;
        return Ok((vec![all], 0));
    }
    let all = people.len();
    // Whoever was asked for is not left out.
    let (first, then): (Vec<_>, Vec<_>) = people.iter().partition(|p| asked.contains(&p.uid));
    let people = first.into_iter().chain(then).take(MAX_USERS);
    let mut users = people
        .map(|p| User::exactly(p.uid, p.gid, &p.groups, Known::NeroNet))
        .collect::<Result<Vec<_>>>()?;
    if claims {
        let mut uids = asked.clone();
        uids.extend(way.unwrap_or_default().iter().map(|a| a.uid));
        let other = (0..NOBODY).rev().find(|u| !uids.contains(u));
        let claimed = uids.iter().filter(|u| **u != NOBODY && **u != 0);
        users.extend(claimed.map(|u| User::claimed(*u, Known::Claimed)));
        users.extend(other.map(|u| User::claimed(u, Known::Others)));
    }
    Ok((users, all.saturating_sub(MAX_USERS)))
}

/// Every share that leads to the end of `way`.
fn shares(
    dataset: &dyn AdminDataset,
    offered: &Offered,
    way: &[Attr],
    uids: &BTreeSet<u32>,
) -> Result<Vec<SharePermissions>> {
    let Some(exports) = offered.exports.upgrade() else {
        return Ok(Vec::new());
    };
    let table = exports.load();
    let mut found = Vec::new();
    // Many shares can be the same one under other names.
    let mut known = HashMap::new();
    for e in table.exports() {
        if e.dataset.id() != dataset.id() {
            continue;
        }
        let top: InodeId = match e.dataset.resolve(&e.components) {
            Ok(top) if top.is_dir => top.node.ino,
            // Nobody can mount it.
            Ok(_) => continue,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                continue;
            }
            Err(e) => return Err(e),
        };
        let Some(from) = way.iter().position(|a| a.ino == top) else {
            continue;
        };
        let zones = e.zones.iter().filter(|z| offered.served.contains(*z));
        let zones: Vec<String> = zones.cloned().collect();
        let neronet = offered.neronet.as_ref();
        let neronet = neronet.filter(|(zone, _)| zones.contains(zone));
        let squashed = (e.policy.anon_uid, e.policy.anon_gid);
        let squashed = e.policy.all_squash.then_some(squashed);
        let claims = zones.len() > usize::from(neronet.is_some());
        let same = (
            from,
            squashed,
            neronet.is_some(),
            claims,
            e.policy.root_squash,
        );
        let (users, more_users) = match known.entry(same) {
            Entry::Occupied(done) => done.into_mut(),
            Entry::Vacant(new) => {
                let people = neronet.map_or(&[][..], |(_, people)| people);
                let (users, more) = who(squashed, people, claims, uids, way.get(from..))?;
                let on = |u: &User| u.on(dataset, (from, way), e.policy.root_squash);
                new.insert((users.iter().map(on).collect::<Result<Vec<_>>>()?, more))
            }
        }
        .clone();
        found.push(SharePermissions {
            name: e.name.clone(),
            from,
            root: !e.policy.root_squash && squashed.is_none() && claims,
            users,
            more_users,
            zones,
        });
    }
    Ok(found)
}

/// What decides about permissions.
fn rights(way: &[Attr]) -> Vec<(InodeId, u32, u32, u32)> {
    let of = |a: &Attr| (a.ino, a.uid, a.gid, a.mode);
    way.iter().map(of).collect()
}

/// `None` if the path changed at every look.
fn look(
    dataset: &dyn AdminDataset,
    offered: &Offered,
    path: &[Vec<u8>],
    uids: &BTreeSet<u32>,
) -> Result<Option<Permissions>> {
    for _ in 0..TRIES {
        let way = dataset.way(path)?;
        let Some(end) = way.last() else {
            return Ok(None);
        };
        let shares = match shares(dataset, offered, &way, uids) {
            // Somebody took it away meanwhile.
            Err(e) if e.kind() == ErrorKind::Stale => continue,
            shares => shares?,
        };
        let folders = if end.file_type == FileType::Directory {
            dataset.folders(end.ino, NAMES)?
        } else {
            (Vec::new(), false)
        };
        if rights(&dataset.way(path)?) != rights(&way) {
            continue;
        }
        let names = std::iter::once(String::new()).chain(path.iter().map(|n| path::encode_name(n)));
        let steps = way.iter().zip(names).map(|(a, name)| Step {
            name,
            uid: a.uid,
            gid: a.gid,
            mode: a.mode,
        });
        return Ok(Some(Permissions {
            thing: thing(end.file_type),
            steps: steps.collect(),
            shares,
            more_folders: folders.1 || folders.0.len() > MAX_FOLDERS,
            folders: folders
                .0
                .iter()
                .take(MAX_FOLDERS)
                .map(|n| path::encode_name(n))
                .collect(),
        }));
    }
    Ok(None)
}

impl State {
    pub(super) async fn permissions(
        self: &Arc<Self>,
        caller: &Caller,
        slot: &Arc<Slot>,
        asked: Asked,
    ) -> Answer<Permissions> {
        if self.offered.get().is_none() {
            return Err(caller.refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "starting",
                "the server does not know its shares yet",
                "Try again in a moment.",
            ));
        }
        if caller.door == Door::Audit {
            // Whoever comes in here is written down.
            has_record(caller, slot)?;
            self.take_page(caller, Instant::now())?;
        }
        // Without the path: names of files are sealed in an encrypted dataset, texts are not.
        tracing::info!(
            target: AUDIT_TARGET, event = "permissions_read", request_id = %caller.request_id, uid = caller.uid,
            pid = caller.pid, dataset = slot.dataset.name(), by = asked.by.as_deref().unwrap_or_default(),
            "somebody looked who may open a path"
        );
        let state = Arc::clone(self);
        // A person of the console is no user of the file server.
        let uid = asked.by.is_none().then_some(caller.uid);
        let found = self.read(caller, slot, move |dataset| {
            if let Some(record) = dataset.recorder() {
                let text = "permissions path=...".to_owned();
                record.note(EventKind::RecordRead, uid, asked.by, text);
            }
            let Some(offered) = state.offered.get() else {
                return Ok(Ok(None));
            };
            match look(dataset, offered, &asked.path, &asked.uids) {
                // No fault of the dataset.
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::NameTooLong
                    ) =>
                {
                    Ok(Err(e))
                }
                other => other.map(Ok),
            }
        });
        match found.await? {
            Ok(Some(found)) => Ok(found),
            Ok(None) => Err(caller.refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "the path changed while the server looked at it",
                "Try again in a moment.",
            )),
            Err(_) => Err(caller.refuse(
                StatusCode::NOT_FOUND,
                "no_such_path",
                "there is nothing at that path",
                "Check the path: capital letters count, and it begins at the top of the dataset.",
            )),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use nerofs_core::durability::Durability;
    use nerofs_nfs::Dataset;
    use nerofs_vfs::SetAttr;
    use serde_json::{Value, json};

    use super::super::AdminChannel;
    use super::super::my::tests::call;
    use super::*;
    use crate::NfsStack;

    fn private() -> tempfile::TempDir {
        let mode = std::fs::Permissions::from_mode(0o700);
        let dir = tempfile::Builder::new().permissions(mode).tempdir();
        dir.unwrap()
    }

    fn config(dir: &Path, more: &str) -> Config {
        let r = dir.display();
        let text = format!(
            "config_version = 2\n[admin]\nsocket = \"{r}/admin.sock\"\n\
             [[listener]]\nname = \"nfs\"\nzones = [\"here\"]\naddress = \"127.0.0.1\"\nprotocol = \"nfs\"\nport = 2049\n\
             [[zone]]\nname = \"here\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n\
             [[zone]]\nname = \"away\"\ntrusted = true\ncidrs = [\"10.9.0.0/16\"]\n\
             [[dataset]]\nname = \"main\"\njournal_dir = \"{r}/j\"\nmetadata_dir = \"{r}/m\"\ndata_dir = \"{r}/d\"\n{more}"
        );
        Config::from_toml_str(&text).unwrap()
    }

    fn set(ds: &dyn Dataset, ino: InodeId, (uid, gid, mode): (u32, u32, u32)) {
        let set = SetAttr {
            uid: Some(uid),
            gid: Some(gid),
            ..SetAttr::default()
        };
        let root = Principal::root();
        ds.setattr(&root, ino, set, AccessFlags::NONE).unwrap();
        // Of its own: a new owner takes bits away.
        let set = SetAttr {
            mode: Some(mode),
            ..SetAttr::default()
        };
        ds.setattr(&root, ino, set, AccessFlags::NONE).unwrap();
    }

    /// Whether a client that is `p` really reads, writes and removes the file `x`, which is also `y`.
    fn tries(ds: &dyn Dataset, p: &Principal, folder: InodeId) -> (bool, bool, bool) {
        let owner = AccessFlags::OWNER_OVERRIDE;
        let Ok(it) = ds.lookup(p, folder, b"x") else {
            assert!(ds.unlink(p, folder, b"y").is_err());
            return (false, false, false);
        };
        let reads = ds.read(p, it.ino, 0, 1, owner).is_ok();
        let writes = ds.write(p, it.ino, 0, b"1", Durability::Volatile, owner);
        let removes = ds.unlink(p, folder, b"y").is_ok();
        if removes {
            ds.link(&Principal::root(), it.ino, folder, b"y").unwrap();
        }
        (reads, writes.is_ok(), removes)
    }

    #[test]
    fn whoever_was_asked_for_is_not_left_out_of_many_people() {
        let mut more = "[[zone]]\nname = \"mesh\"\ntrusted = true\ncidrs = [\"100.64.0.0/10\"]\n\
             [neronet]\nsocket = \"/run/none.sock\"\nzone = \"mesh\"\ninterface = \"nero0\"\n"
            .to_owned();
        for i in 1..=150 {
            more += &format!("[[neronet.person]]\nid = \"usr-{i}\"\nuid = {i}\ngid = {i}\n");
        }
        let people = config(Path::new("/srv"), &more).neronet.unwrap().people;
        let (users, more) = who(None, &people, false, &BTreeSet::from([149]), None).unwrap();
        assert_eq!((users.len(), more), (MAX_USERS, 50));
        assert_eq!(users.first().unwrap().uid, 149);
    }

    /// What an answer means for somebody who is, or is not, in the group that decides there.
    fn holds(said: May, member: bool) -> bool {
        match said {
            May::Yes => true,
            May::InGroup => member,
            May::OutOfGroup => !member,
            other => {
                assert_eq!(other, May::No, "one group decides about one folder");
                false
            }
        }
    }

    /// Every combination of a folder and a file in it, for users of every kind and in every group: what is said for
    /// sure is what a client gets.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_answer_is_what_a_client_gets() {
        let dir = private();
        let share = "[[export]]\nname = \"all\"\ndataset = \"main\"\nzones = [\"here\"]\n";
        let config = config(dir.path(), share);
        let stack = NfsStack::open(&config).unwrap();
        let ds = stack.dataset("main").unwrap().dataset();
        let admin = stack.admin_datasets().remove(0);
        let offered = Offered::new(&config, stack.exports());
        let root = Principal::root();
        let folder = ds.mkdir(&root, InodeId::ROOT, b"f", 0o755).unwrap().ino;
        let file = ds.create(&root, folder, b"x", 0o644).unwrap().ino;
        set(ds.as_ref(), InodeId::ROOT, (0, 0, 0o755));
        let path = [b"f".to_vec(), b"x".to_vec()];
        let uids = BTreeSet::from([1000, 1001, 1002]);
        let (mut sure, mut open) = (0, 0);
        ds.link(&root, file, folder, b"y").unwrap();
        let through = (0..8_u32).map(|n| 0o444 | (n >> 2 & 1) << 6 | (n >> 1 & 1) << 3 | n & 1);
        let write = [0o755, 0o775, 0o757, 0o1777, 0o1775, 0o777];
        for folder_mode in through.chain(write) {
            set(ds.as_ref(), folder, (1000, 50, folder_mode));
            for (gid, mode) in [50, 60].into_iter().flat_map(|gid| {
                let modes = [
                    0o600, 0o640, 0o604, 0o466, 0o660, 0o066, 0o064, 0o624, 0o000, 0o777, 0o711,
                    0o710, 0o701,
                ];
                modes.map(|mode| (gid, mode))
            }) {
                set(ds.as_ref(), file, (1001, gid, mode));
                let found = look(admin.as_ref(), &offered, &path, &uids)
                    .unwrap()
                    .unwrap();
                assert_eq!(found.shares.len(), 1);
                for u in &found.shares[0].users {
                    let uid = if u.known == Known::Others {
                        4242
                    } else {
                        u.uid
                    };
                    let depends = [u.reach, u.read, u.change];
                    let depends = depends.iter().any(|m| !matches!(m, May::Yes | May::No));
                    assert!(u.reach == May::No || depends != u.groups.is_empty());
                    *(if depends { &mut open } else { &mut sure }) += 1;
                    for groups in [&[][..], &[50], &[60], &[50, 60], &[7]] {
                        let p = Principal::new(uid, 99, groups).unwrap();
                        let got = tries(ds.as_ref(), &p, folder);
                        let there = holds(u.reach, groups.contains(&50));
                        let of_file = groups.contains(&gid);
                        let said = (
                            there && holds(u.read, of_file),
                            there && holds(u.change, of_file),
                            there && holds(u.remove, groups.contains(&50)),
                        );
                        assert_eq!(said, got, "{folder_mode:o} {gid} {mode:o} {uid} {groups:?}");
                    }
                }
            }
        }
        assert!(sure > 100 && open > 100, "{sure} {open}");
        drop((ds, admin));
        stack.close().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_share_that_leads_there_is_told_with_its_own_users() {
        let dir = private();
        let export = |name: &str, more: &str| {
            format!("[[export]]\nname = \"{name}\"\ndataset = \"main\"\n{more}\n")
        };
        let more = [
            "[[zone]]\nname = \"mesh\"\ntrusted = true\ncidrs = [\"100.64.0.0/10\"]\n\
             [[listener]]\nname = \"mesh\"\nzones = [\"mesh\"]\naddress = \"127.0.0.1\"\nprotocol = \"nfs\"\nport = 2050\n",
            "[neronet]\nsocket = \"/run/none.sock\"\nzone = \"mesh\"\ninterface = \"nero0\"\n\
             [[neronet.person]]\nid = \"usr-1\"\nuid = 1000\ngid = 1000\ngroups = [50]\n",
            &export("all", "zones = [\"here\", \"mesh\"]"),
            &export("root", "zones = [\"here\"]\nroot_squash = false"),
            &export("nas", "path = \"/f/in\"\nzones = [\"away\"]\nall_squash = true\nanon_uid = 1000\nanon_gid = 1000"),
            &export("other", "path = \"/g\"\nzones = [\"here\"]"),
            &export("file", "path = \"/f/file\"\nzones = [\"here\"]"),
            &export("gone", "path = \"/nothing\"\nzones = [\"here\"]"),
        ]
        .concat();
        let config = config(dir.path(), &more);
        let stack = NfsStack::open(&config).unwrap();
        let ds = stack.dataset("main").unwrap().dataset();
        let root = Principal::root();
        let folder = ds.mkdir(&root, InodeId::ROOT, b"f", 0o755).unwrap().ino;
        let inside = ds.mkdir(&root, folder, b"in", 0o755).unwrap().ino;
        let many = ds.mkdir(&root, InodeId::ROOT, b"g", 0o755).unwrap().ino;
        ds.symlink(&root, inside, "è <b>".as_bytes(), b"/f")
            .unwrap();
        set(ds.as_ref(), InodeId::ROOT, (0, 0, 0o755));
        set(ds.as_ref(), folder, (0, 50, 0o750));
        set(ds.as_ref(), inside, (1000, 1000, 0o700));

        ds.create(&root, folder, b"file", 0o644).unwrap();

        let mut channel = AdminChannel::start(
            &dir.path().join("admin.sock"),
            stack.admin_datasets(),
            stack.failed(),
        )
        .unwrap();
        let socket = dir.path().join("admin.sock");
        let ask = |query: &str| {
            let (socket, path) = (
                socket.clone(),
                format!("/v1/datasets/main/permissions?{query}"),
            );
            async move { call(&socket, "GET", &path, "").await }
        };
        assert_eq!(
            ask("path=/").await.0,
            503,
            "it does not know the shares yet"
        );
        channel.publish_exports(&config, stack.exports());
        let (status, found) = ask("path=/f/in&uids=1000,1001,0").await;
        assert_eq!(status, 200, "{found}");
        assert_eq!(found["thing"], "folder");
        assert_eq!(
            found["steps"],
            json!([
                {"name": "", "uid": 0, "gid": 0, "mode": 0o755},
                {"name": "f", "uid": 0, "gid": 50, "mode": 0o750},
                {"name": "in", "uid": 1000, "gid": 1000, "mode": 0o700},
            ])
        );
        let short = |share: &Value| -> Vec<String> {
            let users = share["users"].as_array().unwrap().iter();
            let word = |u: &Value, k: &str| u[k].as_str().unwrap().to_owned();
            users
                .map(|u| {
                    let keys = ["known", "reach", "read", "change", "enter"];
                    let words = keys.map(|k| word(u, k)).join(" ");
                    let uid = if u["known"] == "others" {
                        0
                    } else {
                        u["uid"].as_u64().unwrap()
                    };
                    format!("{uid} {words} {} {}", u["stopped_at"], u["groups"])
                })
                .collect()
        };
        let claimed = [
            "1000 claimed in_group yes yes yes null [50]",
            "1001 claimed in_group no no no null [50]",
            "0 others in_group no no no null [50]",
        ];
        let shares = found["shares"].as_array().unwrap();
        let names: Vec<&str> = shares.iter().map(|s| s["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["all", "nas", "root"]);
        assert_eq!(shares[0]["zones"], json!(["here", "mesh"]));
        let all = short(&shares[0]);
        assert_eq!(all[0], "1000 nero_net yes yes yes yes null []");
        assert_eq!(all[1..], claimed);
        assert_eq!(
            (&shares[0]["root"], &shares[2]["root"]),
            (&json!(false), &json!(true))
        );
        // What stands before its top does not stop anybody, and nobody reaches it from a zone without a listener.
        assert_eq!(
            (&shares[1]["from"], &shares[1]["zones"]),
            (&json!(2), &json!([]))
        );
        assert_eq!(
            short(&shares[1]),
            ["1000 everybody yes yes yes yes null []"]
        );

        assert_eq!(
            (&found["folders"], &found["more_folders"]),
            (&json!([]), &json!(false))
        );
        let (_, top) = ask("path=/").await;
        assert_eq!(top["folders"], json!(["f", "g"]));
        // A folder behind more names than one look at a directory gives.
        for i in 0..nerofs_vfs::vfs::MAX_READDIR {
            let name = format!("n{i}");
            ds.symlink(&root, many, name.as_bytes(), b"/f").unwrap();
        }
        ds.mkdir(&root, many, b"last", 0o755).unwrap();
        let (_, long) = ask("path=/g").await;
        assert_eq!(
            (&long["folders"], &long["more_folders"]),
            (&json!(["last"]), &json!(false))
        );

        // Two folders on the way: of two groups, of one, and one that wants the group where the other refuses it.
        for ((gid, mode), said) in [
            ((60, 0o750), "by_groups yes no yes null [50,60]"),
            ((50, 0o750), "in_group yes no yes null [50]"),
            ((50, 0o705), "no yes no yes 2 []"),
            ((60, 0o700), "no yes no yes 2 []"),
        ] {
            set(ds.as_ref(), inside, (1000, gid, mode));
            let deep = ds.mkdir(&root, inside, b"deep", 0o755);
            let deep = deep.or_else(|_| ds.lookup(&root, inside, b"deep"));
            set(ds.as_ref(), deep.unwrap().ino, (0, 0, 0o755));
            let (_, found) = ask("path=/f/in/deep&uids=1001").await;
            let users = short(&found["shares"][0]);
            let said = format!("1001 claimed {said}");
            assert!(users.contains(&said), "{gid} {mode:o} {users:?}");
        }
        set(ds.as_ref(), inside, (1000, 1000, 0o700));

        // Whoever owns a folder on the way gets through, also if nobody asked for them.
        set(ds.as_ref(), inside, (77, 1000, 0o700));
        let (_, found) = ask("path=/f/in/deep").await;
        let users = short(&found["shares"][0]);
        let them = "77 claimed in_group yes no yes null [50]".to_owned();
        assert!(users.contains(&them), "{users:?}");
        set(ds.as_ref(), inside, (1000, 1000, 0o700));

        // A file can belong to the number that no client is, and to the group in which none is.
        for owner in [(u32::MAX, 50, 0o600), (0, u32::MAX, 0o640)] {
            set(ds.as_ref(), many, owner);
            let (_, found) = ask("path=/g&uids=7").await;
            let users = short(&found["shares"][0]);
            let nothing = [
                "7 claimed yes no no no null []",
                "0 others yes no no no null []",
            ];
            assert!(
                nothing.iter().all(|n| users.iter().any(|u| u == n)),
                "{users:?}"
            );
        }

        // A link is not followed, and a name is a name.
        let (_, link) = ask("path=/f/in/%C3%A8%20%3Cb%3E").await;
        assert_eq!(
            (&link["thing"], &link["steps"][3]["name"]),
            (&json!("link"), &json!("%C3%A8%20%3Cb%3E"))
        );
        let long = format!("path=/{}", "a".repeat(300));
        // The page gets nothing about a dataset whose record would not say that somebody looked.
        let audit = private();
        let audit = audit.path().join("audit.sock");
        channel.open_audit(&audit).unwrap();
        let (status, e) = call(
            &audit,
            "GET",
            "/v1/datasets/main/permissions?path=/&by=Ada",
            "",
        )
        .await;
        assert_eq!((status, &e["error"]["code"]), (409, &json!("not_recorded")));
        for nothing in [long.as_str(), "path=/x", "path=/f/in/%C3%A8%20%3Cb%3E/y"] {
            let (status, e) = ask(nothing).await;
            assert_eq!((status, &e["error"]["code"]), (404, &json!("no_such_path")));
        }
        let many: Vec<String> = (1..=101).map(|n: u32| n.to_string()).collect();
        for bad in [
            String::new(),
            "path=..".into(),
            "path=/&path=/".into(),
            "path=/&uids=x".into(),
            "path=/&by=Anna".into(),
            format!("path=/&uids={}", many.join(",")),
            format!("path={}", "/a".repeat(64)),
        ] {
            assert_eq!(ask(&bad).await.0, 400, "{bad}");
        }
        assert!(channel.stop(std::time::Duration::from_secs(5)).await);
        drop(ds);
        stack.close().unwrap();
    }
}
