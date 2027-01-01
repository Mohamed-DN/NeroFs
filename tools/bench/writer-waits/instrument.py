#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
"""Turns a throwaway copy of NeroFS into a measuring build: vfs_bench busy-read then prints every stage of
the VFS, the journal and the packs that lasted WAIT_US microseconds or more (default 50,000), for
report.py. Never commit the result. Usage, in the root of a clean worktree: instrument.py"""
import os, shutil
here = os.path.dirname(os.path.abspath(__file__))
os.chdir("crates")
shutil.copy(os.path.join(here, "wait.rs"), "nerofs-core/src/wait.rs")
p = "nerofs-core/src/lib.rs"; s = open(p).read(); assert "pub mod time;" in s and "mod wait" not in s
open(p, "w").write(s.replace("pub mod time;", "pub mod time;\npub mod wait;", 1))
import re
def ed(p,*prs):
    s=open(p).read()
    for a,b in prs:
        assert a in s,(p,a); s=s.replace(a,b,1)
    open(p,'w').write(s)
W=lambda n:f'let _w = nerofs_core::wait::stage("{n}");'
J='nerofs-journal/src/'; V='nerofs-vfs/src/vfs/'
s=open(J+'dir.rs').read(); i=s.index("impl JournalDir for FsDir") if "impl JournalDir for FsDir" in s else s.index("fn remove(&self, name: &str) -> Result<()> {\n            let path")
h,t=s[:i],s[i:]
for a,n in [("fn remove(&self, name: &str) -> Result<()> {","journal unlink segment"),("fn sync_dir(&self) -> Result<()> {","journal sync directory"),("fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {","journal write call"),("fn sync_data(&mut self) -> Result<()> {","journal fdatasync (roll/new)"),("fn sync_data(&self) -> Result<()> {","journal fdatasync (group)")]:
    assert a in t,a; t=t.replace(a,a+"\n            "+W(n),1)
open(J+'dir.rs','w').write(h+t)
ed(J+'journal.rs',("fn roll(&mut self, first: Lsn) -> Result<()> {","fn roll(&mut self, first: Lsn) -> Result<()> {\n        "+W("journal roll")),
 )
ed(J+'group.rs',("        let mut g = self.lock()?;\n        // Never roll","        let wait = nerofs_core::wait::stage(\"append: wait for journal lock\");\n        let mut g = self.lock()?;\n        drop(wait);\n        // Never roll"),
 ("            g.exclusive_waiting += 1;\n            while g.syncing {","            "+W("append: wait for group sync before roll")+"\n            g.exclusive_waiting += 1;\n            while g.syncing {"),
 ("    pub fn sync(&self) -> Result<Lsn> {","    pub fn sync(&self) -> Result<Lsn> {\n        "+W("group sync, whole")),
 ("        let mut g = self.lock()?;\n        g.exclusive_waiting += 1;","        let wait = nerofs_core::wait::stage(\"with_journal: wait\");\n        let mut g = self.lock()?;\n        g.exclusive_waiting += 1;"),
 ("        let mut g = ExclusiveGuard {","        drop(wait);\n        "+W("with_journal: held")+"\n        let mut g = ExclusiveGuard {"))
ed(V+'mod.rs',("    alloc: MutexGuard<'a, Alloc>,\n}","    alloc: MutexGuard<'a, Alloc>,\n    _held: nerofs_core::wait::Stage,\n}"))
s=open(V+'ops.rs').read(); s=s.replace("                    alloc: lock,\n","                    alloc: lock,\n                    _held: nerofs_core::wait::stage(\"mutation lock: held\"),\n"); open(V+'ops.rs','w').write(s)
ed(V+'ops.rs',
 ("    pub(super) fn begin_long(&self) -> Result<Change<'_>> {\n","    pub(super) fn begin_long(&self) -> Result<Change<'_>> {\n        "+W("begin: room and lock, all tries")+"\n"),
 ("    fn wait_for_room(&self) -> Result<bool> {","    fn wait_for_room(&self) -> Result<bool> {\n        "+W("wait for room")),
 ("    pub(super) fn lock_mutation(&self) -> Result<MutexGuard<'_, Alloc>> {","    pub(super) fn lock_mutation(&self) -> Result<MutexGuard<'_, Alloc>> {\n        "+W("mutation lock: wait")),
 ("    pub(super) fn overlay_read(&self) -> Result<RwLockReadGuard<'_, Overlay>> {","    pub(super) fn overlay_read(&self) -> Result<RwLockReadGuard<'_, Overlay>> {\n        "+W("overlay read lock: wait")),
 ("        let Ok(mut ov) = self.inner.overlay.write() else {","        let wait = nerofs_core::wait::stage(\"overlay write lock: wait (writer)\");\n        let guard = self.inner.overlay.write();\n        drop(wait);\n        let Ok(mut ov) = guard else {"),
 ("        let appending = self.inner.appending.begin();","        let stage = nerofs_core::wait::stage(\"append, whole\");\n        let appending = self.inner.appending.begin();"),
 ("        drop(appending);","        drop(appending);\n        drop(stage);"),
 ("        if let Some(chunks) = self.inner.data.scrub_data() {\n            for op","        if let Some(chunks) = self.inner.data.scrub_data() {\n            "+W("log: look at the object data")+"\n            for op"),
 ("        self.admit_space(&record, bytes, &kvs)?;","        {\n            "+W("log: room on the disk")+"\n            self.admit_space(&record, bytes, &kvs)?;\n        }"),
 ("                self.inner.data.check_edit(ino, inode.size)?;","                {\n                    "+W("write: check_edit")+"\n                    self.inner.data.check_edit(ino, inode.size)?;\n                }"),
 ("                let (padded_offset, padded) = {\n                    let ov","                let (padded_offset, padded) = {\n                    "+W("write: read the edges")+"\n                    let ov"),
 ("            let (inode, acl) = self.inode_and_acl(ino)?;\n            check_data_file(&inode, \"write\")?;","            let inode_read = nerofs_core::wait::stage(\"write: read the inode\");\n            let (inode, acl) = self.inode_and_acl(ino)?;\n            drop(inode_read);\n            check_data_file(&inode, \"write\")?;"))
ed(V+'applier.rs',("    apply_batch(inner, st, &batch)?;","    {\n        "+W("applier: batch")+"\n        apply_batch(inner, st, &batch)?;\n    }"),
 ("        let mut ov = inner.overlay.write().map_err(|_| poisoned(\"overlay\"))?;\n        let left","        let wait = nerofs_core::wait::stage(\"overlay write lock: wait (applier)\");\n        let mut ov = inner.overlay.write().map_err(|_| poisoned(\"overlay\"))?;\n        drop(wait);\n        "+W("overlay write lock: held (applier)")+"\n        let left"),
 ("            cleanup_once(inner, &mut st)?;","            "+W("applier: cleanup")+"\n            cleanup_once(inner, &mut st)?;"))
ed(V+'apply.rs',("    let paced = inner.pace.begin();","    "+W("checkpoint, whole")+"\n    let paced = inner.pace.begin();\n    let data = nerofs_core::wait::stage(\"checkpoint: data\");"),
 ("    drop(paced);","    drop(paced);\n    drop(data);\n    let rows = nerofs_core::wait::stage(\"checkpoint: metadata commit\");"),
 ("    st.carved = c;\n    retire_applied(inner, st)?;\n","    st.carved = c;\n    drop(rows);\n    {\n        "+W("checkpoint: retire the journal")+"\n        retire_applied(inner, st)?;\n    }\n"))
T='nerofs-storage/src/object/tier.rs'; s=open(T).read()
for a,n in [("    fn write_pack(&self, pack_id: u64, bytes: &[u8]) -> Result<()> {","pack: write and sync"),("    fn sync_dir(&self) -> Result<()> {","pack: sync directory"),("    fn lock(&self) -> Result<MutexGuard<'_, TierState>> {","pack state lock: wait"),("    fn flush_locked(&self, st: &mut TierState) -> Result<()> {","pack state lock: held for a flush")]:
    assert a in s,a; s=s.replace(a,a+"\n        "+W(n),1)
open(T,'w').write(s)
ed(V+'admit.rs',("    fn settle(&self, reserve: u64) -> Result<()> {","    fn settle(&self, reserve: u64) -> Result<()> {\n        "+W("room: store everything and count anew")))
B='nerofs-vfs/examples/vfs_bench.rs'
ed(B,("    let before = Usage::now()?;\n    let (reads, writes) = std::thread::scope","    let before = Usage::now()?;\n    let watch: u64 = std::env::var(\"WAIT_US\").ok().and_then(|v| v.parse().ok()).unwrap_or(50_000);\n    nerofs_core::wait::start(watch);\n    let (reads, writes) = std::thread::scope"),
 ("                let at = mix(n ^ (a.run << 40)) % blocks * 4096;\n                let data = payload.stamped(4 * KIB, n, a.run);","                let at = mix(n ^ (a.run << 40)) % blocks * 4096;\n                let data = payload.stamped(4 * KIB, n, a.run);\n                "+W("WRITE")),
 ("            let at = mix(n ^ (a.run << 40) ^ (1 << 63)) % blocks * 4096;","            let at = mix(n ^ (a.run << 40) ^ (1 << 63)) % blocks * 4096;\n            "+W("READ")),
 ("    let after = Usage::now()?;\n    let tail = Instant::now();\n    quiesce(vfs)?;","    let after = Usage::now()?;\n    for line in nerofs_core::wait::lines() {\n        eprintln!(\"{line}\");\n    }\n    let tail = Instant::now();\n    quiesce(vfs)?;"))
