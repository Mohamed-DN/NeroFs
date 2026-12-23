# WP-MB3 — VFS subset that NFSv3 needs at once

- Lane / step: mini-beta lane MB-3 (`plan/phase-2/MINI-BETA.md` §2, §MB-3), pulled from step 2.4 ·
  Tags: `integrity` `security`
- Gates: G1, G2 (Opus reviewer), G3, **G4**, G5
- Design sources: `plan/phase-1/WP-1.5.md` (records, write-ahead rule, overlay, applier, recovery),
  `plan/phase-1/WP-1.6.md` (harnesses), `docs/METADATA_ENGINE_DESIGN.md` §3, `docs/STORAGE_ENGINE_DESIGN.md`,
  `docs/PROTOCOL_COMPATIBILITY.md` (PC-4, PC-6, PC-18, PC-19, PC-60, PC-71..73), ADR-0005,
  R-1.5-*, R-1.6-*, R-1.8-4..7, MB-Q8 (decided: persistent per-directory 64-bit cookies, journaled with
  namespace changes, schema v2 shape)
- Crates: `nerofs-core` (error kinds, `Principal`), `nerofs-metadata` (schema), `nerofs-storage`
  (one read-only `statvfs` call), `nerofs-vfs` (everything else). `nerofs-nfs` and `nerofs-server` are not touched.

## Goal

The VFS gains everything an NFSv3 adapter needs from it on day one, with the Phase 1 guarantees
unchanged: every mutation is one self-contained, idempotent journal record; after any crash the visible
state is the state after a prefix of the logged operations that contains every `local-durable`
acknowledgement. The VFS stays synchronous and protocol-agnostic (no NFS type appears in it).

## 1. Scope

| Area | Deliverable |
|---|---|
| Symlinks | `symlink`, `readlink`; `lookup` returns the link itself, never follows (TM-PT-02, PC-19a) |
| Hard links | `link`, a link count on files, the inode removed at its last unlink, rename onto or over a link |
| Ownership | `setattr` gains `uid`, `gid`; POSIX `_POSIX_CHOWN_RESTRICTED` rules |
| Access | every operation takes `&Principal` (uid, gid, supplementary gids) and checks owner/group/other mode bits; `access(p, ino, mask)` answers NFS `ACCESS` |
| Limits | `statfs` (from the data plane), `pathconf`, `limits` |
| Readdir | stable 64-bit cookies and a cookie verifier (MB-Q8); `readdir(p, dir, cookie, verifier, limit)` |
| Exclusive create | `create_exclusive` keeps the 8-byte verifier durably; a retransmission is idempotent |
| Epoch | `Vfs::epoch()` (B-P3-02) |
| Errors | `FileTooLarge` (B-P3-01, replaces the VF-1 `InvalidArgument`), `NotPermitted`, `TooManyLinks`, `BadCookie` |
| B-P2-08 | `setattr(mode)` on a file whose owner read bit is clear: resolved by design (R-MB3-17) |

Out of scope (absent, never stubbed): special files, xattrs, ACL evaluation (WP-2.4c adds it behind the same
`Principal`), open-unlinked hold, quotas, set-gid directory inheritance (added later, R-MB3-31), atime update on read, NFS
"owner may always read" override (an adapter question; MB-4 measures it), cross-dataset `XDEV` (one VFS is one
dataset; the adapter answers `XDEV` for a handle of another dataset).

## 2. Interfaces (reviewed first, R-MB3-22)

```rust
// nerofs-core::principal
pub struct Principal { /* uid, gid, groups (<= 32) */ }       // Principal::new(uid, gid, &[u32]) -> Result<_>; Principal::root()
pub struct AccessMask(u32);   // READ 1, LOOKUP 2, MODIFY 4, EXTEND 8, DELETE 0x10, EXECUTE 0x20 (RFC 1813 ACCESS3 values)
pub struct AccessFlags(u8);   // NONE, OWNER_OVERRIDE (R-MB3-29)

// nerofs-vfs (all take &Principal first except getattr, readlink, sync, statfs, pathconf, limits, epoch)
fn lookup(&self, p, dir, name) -> Result<Attr>;                 fn getattr(&self, ino) -> Result<Attr>;
fn create(&self, p, dir, name, mode) -> Result<Attr>;           fn mkdir(&self, p, dir, name, mode) -> Result<Attr>;
fn create_exclusive(&self, p, dir, name, mode, verifier: [u8; 8]) -> Result<(Attr, bool /*created*/)>;
fn symlink(&self, p, dir, name, target: &[u8]) -> Result<Attr>; fn readlink(&self, ino) -> Result<Vec<u8>>;
fn link(&self, p, ino, dir, name) -> Result<Attr>;
fn read(&self, p, ino, offset, len) -> Result<Vec<u8>>;         fn write(&self, p, ino, offset, data, class) -> Result<WriteReply>;
fn setattr(&self, p, ino, SetAttr { size, mode, uid, gid, atime: Option<SetTime>, mtime: Option<SetTime> }) -> Result<Attr>;
fn unlink(&self, p, dir, name) -> Result<()>;                   fn rmdir(&self, p, dir, name) -> Result<()>;
fn rename(&self, p, sdir, sname, ddir, dname) -> Result<()>;
fn readdir(&self, p, dir, cookie: u64, verifier: u64, limit: u32) -> Result<DirPage { entries (name, ino, type, cookie), eof, verifier }>;
fn access(&self, p, ino, requested: AccessMask) -> Result<AccessMask>;
// Fix round 1 (R-MB3-29): flags for the calls that check w. The plain calls pass AccessFlags::NONE.
fn write_with(&self, p, ino, offset, data, class, flags: AccessFlags) -> Result<WriteReply>;
fn setattr_with(&self, p, ino, set, flags: AccessFlags) -> Result<Attr>;
fn access_with(&self, p, ino, requested, flags: AccessFlags) -> Result<AccessMask>;
fn statfs(&self) -> Result<StatFs>;  fn pathconf(&self) -> PathConf;  fn limits(&self) -> Limits;  fn epoch(&self) -> u64;
enum SetTime { Now, At(Timestamp) }
```

## 3. Format (all behind incompat bit 1 of the `F` stamp)

Key layout of schema v1 stays; one extension, laid out in the shape WP-2.1b carries into v2 (the inode record
already reserved the locator length and body; the cookie index is the v2 "stable 64-bit cookie" table).

| Key | Value | Change |
|---|---|---|
| `F` | stamp + dataset id | stamp carries `incompat` bit 1 (`INCOMPAT_MB3`); a stamp without it is refused (R-MB3-1) |
| `I` ‖ id | inode record | header 99 bytes as v1; type 3 = symlink; locator 2 = inline (body = target); flags bit 0 = create verifier tail (R-MB3-2) |
| `D` ‖ parent ‖ name | child `u64` ‖ type `u8` ‖ cookie `u64` (17 bytes) | cookie added |
| `R` ‖ parent ‖ cookie `u64` | child `u64` ‖ type `u8` ‖ name | new: the cookie index, readdir order |
| `E` | `u64` | new: boot epoch, written with a durable engine commit at open (R-MB3-14) |

Journal payload version 2 for every record (version 1 → `UnsupportedFormat`). Kinds (R-MB3-5):
`0x010A` SYMLINK, `0x010B` LINK; `0x010C..=0x010F` reserved. CREATE, MKDIR, UNLINK, RMDIR, RENAME keep their
kinds with the v2 layouts below. A Phase 1 binary refuses the dataset twice (stamp, payload version).

### 3.1 Inode record (value of `I`, 99 + n bytes)

Offsets 0..99 as v1 (WP-1.5 §2.1). Changes: type byte 3 = symlink (4, 5 stay unsupported); `flags` bit 0
(`0x0001`) = "create verifier present", other bits must be 0; locator tag 2 = inline with the locator length
(offset 97) = n and the body (offset 99, n bytes) = the symlink target; tag/type pairs: directory + 0, regular + 1,
symlink + 2; after the locator body, 8 bytes of create verifier iff flags bit 0 (regular files only). Symlink
rules: 1 ≤ n ≤ 4 096, no NUL, `size` = n, `parent` = 0, mode = 0o777 at creation. The record is consumed
exactly: 99 + n (+ 8) bytes, otherwise `Corrupt`.

### 3.2 Records (payload = `u8` version 2, then fields; `inode` = `u16` length + inode value)

| Kind | Name | Fields after the version |
|---|---|---|
| 0x0101 | INIT | dataset id (16), stamp (26, incompat bit 1 set), root inode, limit `u64` ≥ 2 |
| 0x0102 | ALLOC | limit `u64` ≥ 2 |
| 0x0103 | CREATE | parent id, name, child id, child inode (regular), parent inode, cookie |
| 0x0104 | MKDIR | as CREATE (child directory) |
| 0x010A | SYMLINK | as CREATE (child symlink with target) |
| 0x010B | LINK | parent id, name, target id, target inode (post-image, nlink ≥ 2), parent inode, cookie |
| 0x0105 | UNLINK | parent id, name, victim id, victim type `u8` (1 or 3), cookie, survivor flag `u8` [+ survivor inode], parent inode |
| 0x0106 | RMDIR | parent id, name, victim id, parent inode, cookie |
| 0x0107 | RENAME | src dir, src name, src cookie, dst dir, dst name, dst cookie, moved id, moved inode, src dir inode, same-dir flag [+ dst dir inode], replaced flag `u8` [id, cookie, type `u8`, survivor flag [+ inode]], entry type `u8` |
| 0x0108 | SETATTR | id, inode, flags (bit 0: size changed) |
| 0x0109 | WRITE | id, offset `u64`, inode, bytes |

Engine effects (blind, in this order). CREATE/MKDIR/SYMLINK: put `I`(child), put `D`+`R`(parent, name, cookie),
put `I`(parent); data `create_empty` for CREATE only. LINK: put `D`+`R`, put `I`(target), put `I`(parent).
UNLINK: delete `D`+`R`; survivor → put `I`(victim), else delete `I`(victim) and, for a regular file, data
`remove`; put `I`(parent). RMDIR: delete `D`+`R`, delete `I`(victim), put `I`(parent). RENAME: delete `D`+`R`
(src, src cookie); put `D`+`R` (dst, dst cookie); put `I`(moved), `I`(src dir), [`I`(dst dir)]; replaced:
delete `D`+`R` is implicit in the overwrite of the destination `D`, but its `R` key (replaced cookie) is
deleted explicitly; survivor → put `I`(replaced), else delete `I`(replaced) and, for a regular file, data
`remove`. SETATTR, WRITE as before.

Structural checks owned by decode (R-1.5-21 extended): every inode image has the type its field requires and
a consistent target/verifier; the cookie of an added entry equals the post-image `change` of the directory
that gains it plus 1 (so ≥ 3: cookies 0..=2 belong to adapters, R-MB3-4); a UNLINK survivor has the victim's
type and nlink ≥ 1; a RENAME over a directory replaces a directory without survivor, a RENAME of a
non-directory replaces a non-directory; LINK target is not a directory; ids are consistent as before.
State-dependent checks owned by the applier (R-1.5-12): the dirent exists with the recorded child, type and
cookie; a survivor's nlink is the stored nlink − 1 and a removal without survivor finds nlink 1; a LINK
target's nlink is the stored nlink + 1; the new entry and its cookie key are absent.

## 4. Rulings

| Id | Decision | Why | Cost if wrong |
|---|---|---|---|
| R-MB3-1 | The `F` stamp of an MB-3 dataset has `incompat` bit 1; the binary requires it (a Phase 1 dataset is `UnsupportedFormat`, no upgrade path, MB-Q3); journal payload version is 2 and version 1 is refused; the inode record version stays 1 | INV-9; older binaries refuse by stamp and again by payload version; no dual decoding of two layouts | a Phase 1 lab dataset must be recreated |
| R-MB3-2 | The symlink target lives in the inode value (locator tag 2, body = target); the create verifier is a flagged 8-byte tail | the v1 layout already reserved locator length and body, and WP-2.1b's inode v2 carries the target inline, so the later move is a re-encoding; records that re-put an inode image keep the target automatically | `InodeRecord` is no longer `Copy` |
| R-MB3-3 | Directory entries carry their cookie (`D` value 17 bytes); the cookie index `R` = parent ‖ cookie → child ‖ type ‖ name is what readdir scans | readdir needs no `D` lookup per entry; removal knows the cookie to delete | one extra key write per create, link, rename and remove (measured in MB-4, not gated) |
| R-MB3-4 | cookie of an added entry = post-image `change` of the directory + 1 (≥ 3), stored explicitly in the record; cookies 0, 1, 2 are reserved for the adapter ("start", ".", ".."); readdir lists in cookie order (creation order of the entry, a renamed entry gets a new cookie) and resumes at `cookie > c`; `eof` is true when nothing follows; the verifier is a fixed function of (inode id, btime) of the directory and never changes while the directory lives; cookie ≠ 0 with a wrong verifier → `BadCookie` | stability under deletion of the cursor entry (Linux `rm -rf`), no per-directory counter field, deterministic replay, the model can reproduce it | a directory whose entries are renamed repeatedly lists them again at the end (POSIX allows) |
| R-MB3-5 | Kinds `0x010A` SYMLINK and `0x010B` LINK are new; the removal and rename records generalise under payload v2 (§3.2); `0x010C..=0x010F` stay reserved | a changed layout under a new payload version needs no second kind per operation | none |
| R-MB3-6 | Link counts: `link` → nlink + 1 (ctime = now, change + 1), refused at `LINK_MAX` = 65 000 (`TooManyLinks`); `unlink` of a file with nlink > 1 keeps the inode (nlink − 1, ctime = now, change + 1, survivor image in the record); the inode and host file go with the last name; `rename` onto a name whose inode is the moved inode (two links to one file) succeeds and changes nothing (no record); `rename` over a non-directory with nlink > 1 keeps that inode with nlink − 1; a non-directory may replace a non-directory of another type (file over symlink); `link` of a directory → `IsADirectory` (PC-18); symlinks may be linked | POSIX `rename(2)`; Linux compares inodes first | none |
| R-MB3-7 | Symlink target: 1..=4 096 bytes (empty → `InvalidArgument`, longer → `NameTooLong`, NUL → `InvalidArgument`), any other byte, stored verbatim, never interpreted; `size` = target length; mode 0o777; `readlink` of a non-symlink → `InvalidArgument`; `read`/`write`/size-`setattr` on a symlink → `InvalidArgument`; no permission check on `readlink` | TM-PT-02; Linux `symlink("")` is refused | none |
| R-MB3-8 | Principal: uid, gid, ≤ 32 supplementary gids. Class: uid = owner → owner bits only; else gid or a supplementary gid = group → group bits only; else other. uid 0 (after the adapter's squash) may read and write everything and search every directory; it may execute a non-directory only if some x bit is set | POSIX; root squash stays in NFS | none |
| R-MB3-9 | Permission per operation, checks in this order after the structural ones (Linux `may_create`/`may_delete`): lookup: x on the directory; create, mkdir, symlink, link, create_exclusive: x (before the name), then name, mode, exists → `AlreadyExists`, then w+x on the directory (`PermissionDenied`); unlink, rmdir: x, name, `NotFound`, w+x on the directory, sticky rule, then type errors, `DirectoryNotEmpty`; rename: x on both directories, names, source `NotFound`, same inode → `Ok`, descendant check, w+x on the source directory, sticky on the source, w+x on the destination directory, sticky on a replaced entry, w on a moved directory whose parent changes, then type errors; read: r on the file; write: w; readdir: r on the directory; setattr per R-MB3-11; getattr, readlink, sync, statfs: none | the model and the VFS use one order; Linux order keeps pjdfstest happy (MB-4) | an order that differs from Linux shows as a pjdfstest failure |
| R-MB3-10 | Sticky bit (0o1000) on a directory: removing or replacing an entry needs uid 0, or the directory's owner, or the entry's owner, else `NotPermitted` | POSIX; `/tmp` semantics | none |
| R-MB3-11 | `setattr`: size → regular file only (directory `IsADirectory`, symlink `InvalidArgument`), needs w; mode → owner or uid 0, else `NotPermitted`; uid → uid 0, or the owner naming its own uid, else `NotPermitted`; gid → uid 0, or the owner naming its current gid or a group it is in, else `NotPermitted`; `SetTime::At` → owner or uid 0 (`NotPermitted`), `SetTime::Now` → owner, uid 0 or w (`PermissionDenied`). Set-id effects: a write or a size change by a caller other than uid 0 clears the set-uid and set-gid bits of a regular file; a SETATTR that carries a uid or a gid clears them for every caller (R-MB3-25); a mode change by a caller outside the file's group clears set-gid. Order: `Stale`, mode > 0o7777 `InvalidArgument`, type rules, size limit (`FileTooLarge`), then permissions in the order size, mode, owner, group, times | `_POSIX_CHOWN_RESTRICTED`; clients honour set-id bits seen in attributes | none |
| R-MB3-12 | `access`: file: READ ⇐ r, MODIFY and EXTEND ⇐ w, EXECUTE ⇐ x, LOOKUP and DELETE never; directory: READ ⇐ r, LOOKUP ⇐ x, MODIFY, EXTEND, DELETE ⇐ w and x, EXECUTE never; symlink: READ only; the answer is the subset of the request that the same predicates grant | the answer must agree with what the operations enforce (client cache) | a mismatch confuses client caches; covered by a property test |
| R-MB3-13 | `create_exclusive`: name absent → create (w+x as `create`) and store the verifier, `created = true`; name present, a regular file whose stored verifier equals the argument → `Ok(attr, false)` with no record and no write permission needed; anything else → `AlreadyExists`. The verifier survives setattr and rename | RFC 1813 `EXCLUSIVE`; a retransmission after a lost reply must not fail | a client that retransmits after the file was replaced under the same name sees `AlreadyExists` (correct) |
| R-MB3-14 | `Vfs::epoch()` = `(boot << 8) | min(events, 255)`. `boot` is the engine key `E` incremented at every writable open and committed with `Commit::Checkpoint` (never journaled, so no LSN is added to the journal); `events` counts failure causes set since open (journal, data plane, engine, precondition), so the value changes on every restart and after each sticky failure. A read-only (unknown `ro_compat`) open reports `E` unchanged | PC-72: a verifier built from it changes whenever volatile data may have been lost, even when the journal end is the same after two crashes | the counter lives in the engine: a restored old engine could repeat a value (not a supported flow) |
| R-MB3-15 | New kinds in `nerofs_core::ErrorKind`: `FileTooLarge` (write end or size above `MAX_FILE_SIZE` or the data plane limit, replaces `InvalidArgument`; `len > MAX_IO` stays `InvalidArgument`), `NotPermitted` (EPERM class: chown, chmod, utimes, sticky), `TooManyLinks`, `BadCookie`. `PermissionDenied` is EACCES | the adapter needs one explicit table to `nfsstat3` | none |
| R-MB3-16 | `statfs` = the data plane's host file system (`DataStore::space`: total, free, available bytes; total, free, available files); `pathconf` = link_max 65 000, name_max 255, no_trunc, chown_restricted, not case-insensitive, case-preserving, symlink_max 4 096; `limits` = `MAX_IO`, `MAX_READDIR`, the data plane's maximum file size | MINI-BETA MB-3 | quotas come with Phase 2 |
| R-MB3-17 | B-P2-08 is resolved by design: file modes live in metadata only, host files are named by inode id with fixed mode 0600 (R-1.5-6), so `setattr(mode)` with the owner read bit clear cannot lock the server out of its own data file; the VFS then enforces the mode on the principal. Test `chmod_without_owner_read_keeps_the_data_plane_readable` | the backlog item assumed host modes follow VFS modes | none |
| R-MB3-18 | Reference model and generator: every operation above is in the model (independent code, shares `Principal`, `AccessMask` and core types only); the generator draws principals from a small pool (root, owner, group member, other, supplementary), emits every new operation with weight ≥ 5 % each (counted by a test), and readdir with valid, stale and wrong-verifier cookies; `Call { who, op }` replaces the bare `Op` | MINI-BETA T-L3 | none |
| R-MB3-19 | Known gaps listed in `PROTOCOL_COMPATIBILITY.md` §7.2 and left to MB-4/pjdfstest: no set-gid directory inheritance (closed by R-MB3-31), no atime on read, no `XDEV` in the VFS (the owner override is in the interface since fix round 1, R-MB3-29) | scope | pjdfstest failures classified in MB-4 |
| R-MB3-20 | `SetAttr.atime/mtime` become `Option<SetTime>`; `Now` reads the VFS clock once like every other time | NFS `SET_TO_SERVER_TIME` is what `touch` sends | none |
| R-MB3-21 | `create`/`mkdir`/`symlink` set owner = `p.uid`, group = `p.gid` (in a set-gid directory the group of the directory, R-MB3-31); there is no uid/gid argument | a caller could otherwise create files owned by anyone | none |
| R-MB3-22 | Interfaces first: §2 is the reviewed contract; MB-2 codes against it | MINI-BETA §2 order | a signature change costs the adapter a rebuild |
| R-MB3-23 | Recovery's removal set (R-1.5-19) records UNLINK victims without survivor whose type is regular and RENAME replaced regular files without survivor; symlink removals have no data effect | the host file exists only for regular files | none |

## 5. Acceptance criteria

1. Golden-byte tests for every key and value of §3 and for every record kind (round trip, truncated,
   trailing, over-long, every structural refusal); recovery is idempotent for each new record kind (replay twice over the
   same engine/data state, and replay over each partial state, ends equal).
2. A Phase 1 stamp, an unknown `incompat` bit, a payload version 1, an unknown kind in `0x010C..=0x01FF` are refused.
3. Every operation behaves as §4 says, including error precedence; no `unwrap` or panic on client- or
   disk-controlled paths; unit tests for the access table (owner, group, other, supplementary group, uid 0, execute rule) and each
   PC-18/PC-19 refusal.
4. The property test (≥ 10 000 sequences of 60 and of 400 operations on the lab, `NEROFS_VFS_PROPTEST_CASES=10000`)
   agrees with the model; every new operation is ≥ 5 % of the generated mix.
5. The simulated crash sweep (`NEROFS_VFS_CRASH_POINTS=100000 NEROFS_VFS_CRASH_MIN_PER_KIND=1000`, the nightly
   setting, at a recorded seed) recovers to a model state at or after the last `local-durable` acknowledgement; at
   least 1 000 crash points fire inside each of the 15 record variants an operation can produce (create, create with
   verifier, mkdir, symlink, link, unlink of the last name, unlink with a surviving name, rmdir, rename onto nothing,
   onto a file, onto a hard link, onto an empty directory, chown, other setattr, write); the recovered cookie index
   equals the model's. `Init` and `Alloc` are covered by the every-point tests. The 300-point CI run keeps the floor at 0.
6. The real SIGKILL loop (`NEROFS_VFS_KILL_ITERS=1000`, `redb` + `FsDir` + `NativeData`) exercises the new operations and
   recovers every acknowledged one, and 1 000 dm-flakey power cuts do the same (`tools/crash/power-cut.sh`), R-MB3-27.
7. `vfs_record_decode` fuzz target decodes the new records (10-minute run); schema decoders have tests.
8. `Vfs::epoch()` changes across reopen and after an injected sync failure and is stable otherwise.
9. `PROTOCOL_COMPATIBILITY.md` §7.2 and `THREAT_MODEL.md` rows updated; G1 green.

## 6. Test list

Unit (`vfs/tests/unit.rs`): `symlink_roundtrip_and_limits`, `lookup_does_not_follow`, `link_counts_and_last_unlink`,
`rename_over_hard_link_keeps_the_other_name`, `rename_same_inode_is_a_noop`, `link_to_directory_is_refused`,
`access_table`, `access_agrees_with_operations`, `chown_rules`, `chmod_rules`, `times_rules`, `sticky_directory`,
`permission_order_per_operation`, `cookies_are_stable_under_delete_and_insert`, `cookie_verifier_and_bad_cookie`,
`create_exclusive_is_idempotent_and_durable_across_reopen`, `epoch_changes_on_reopen_and_after_failure`,
`file_too_large_kind`, `statfs_and_pathconf`, `chmod_without_owner_read_keeps_the_data_plane_readable`,
`phase1_stamp_and_payload_v1_are_refused`, `setid_bits_cleared_for_non_root`. The tests live in
`vfs/tests/mb3.rs`, not in `unit.rs` (review nit N-4).
Codec (`record.rs`, `schema.rs`): golden bytes per key/record, structural refusals, `effects` per kind,
`decode_encode_round_trip` over a generated corpus. Recovery: `recovery_is_stable_across_repeated_reopens` (replay is LSN-gated, so later rounds replay nothing) and
`applying_every_record_twice_changes_nothing` (the engine and data effects of every record, applied twice to the same
stores).
Model (`model/tests.rs`): one test per new rule, `check_invariants` with link counts and cookies.
Property (`prop.rs`): `vfs_agrees_with_the_model`, `generator_covers_every_operation`.
Crash (`crash.rs`): `crash_random_workload` over the new generator, `crash_link_and_unlink_survivor_is_atomic`,
`crash_symlink_is_atomic`, `crash_cookie_index_matches_dirents`, `crash_during_epoch_bump`.
Real (`real.rs`): `sigkill_then_recover_keeps_every_acknowledged_operation` with the new operations; the op text format
round trips every new operation.

## 7. Risks

- Every record that re-puts an inode image of a symlink must carry its target: guaranteed by the inode value
  containing it, tested per record kind.
- The cookie index adds writes per namespace change (cost measured in MB-4).
- Check order differs from Linux in an unlisted corner: found by pjdfstest in MB-4; the model and VFS are
  changed together.
- `InodeRecord` losing `Copy` touches the applier and overlay code (mechanical).

## 8. Fix round 1 (G2 review `mb3-g2.md`)

The G2 review asked for changes. The controller ruled as below; the rulings are R-MB3-25..29. The interfaces-first
review of R-MB3-22 was not held separately before implementation; the G2 review covers it.

| Id | Decision | Why | Cost if wrong |
|---|---|---|---|
| R-MB3-25 | Set-id bits on chown follow Linux. A SETATTR that carries a uid or a gid (even one equal to the stored value, as `chown(2)` does) clears `S_ISUID` of a non-directory, and `S_ISGID` when `S_IXGRP` is set, for every caller, uid 0 included, and after an explicit mode of the same SETATTR (Linux `notify_change`). A directory keeps its bits. R-MB3-11 is amended. Test `chown_to_root_drops_setid_for_every_caller` (the `chown -R root` of a 04755 file) and the model | a root chown through a `no_root_squash` mount of a user-made 04755 file made a set-uid-root binary (G2 I-1) | a client that chowns and then expects the bit to stay sees it cleared, as on Linux |
| R-MB3-26 | The crash floor is a committed gate, counted per journal record variant. The sweep counts the crash points that fire inside each of 15 variants (`variant_of`: create, create_excl, mkdir, symlink, link, unlink_last, unlink_survivor, rmdir, rename_plain, rename_over_file, rename_over_link, rename_over_dir, chown, setattr, write). `nightly.yml` sets `NEROFS_VFS_CRASH_MIN_PER_KIND=1000` for its 100 000-point sweep; the 300-point CI run keeps 0. Twelve mixes (the five of round 0, `links_root` included, and seven that aim at a variant through `targeted`) reach the floor; the tallies of the lab run are in the fix-round report. Criterion 5 is corrected above | the floor was in no committed gate, and two variants were never counted (G2 I-2) | a regression that breaks atomicity of one variant fails the nightly |
| R-MB3-27 | T-L3 is run in full in this round: 1 000 SIGKILLs and 1 000 dm-flakey power cuts on the MB-3 head, with the MB-3 mixes. Criterion 6 is corrected above | the brief had lowered MINI-BETA T-L3 (G2 I-3) | none |
| R-MB3-28 | The implementer does not edit `plan/DECISIONS.md`: the R-MB3-24 row is reverted and the controller logs the lane rulings. Five crash mixes existed in round 0 (`any_op`, `data_heavy`, `namespace_heavy`, `links_heavy`, `links_root`); twelve now | lane rule (G2 I-4) | none |
| R-MB3-29 | The owner override is part of the interface. `AccessFlags` (`NONE`, `OWNER_OVERRIDE`) is passed to `write_with`, `setattr_with` and `access_with`; `write`, `setattr` and `access` pass `NONE`. With the flag and `p.uid == inode.uid` the write and truncate checks pass whatever the mode says (knfsd `NFSD_MAY_OWNER_OVERRIDE`); read, execute and search checks and every other rule are unchanged, and a non-owner gains nothing. MB-2b sets it for NFS WRITE and SETATTR(size). Tests `owner_override_lets_the_owner_write_a_read_only_file` and the `access_mask` unit | a client that opened a 0444 file it just created sends WRITEs the mode forbids (G2 I-5) | none |
| R-MB3-31 | Set-gid directory inheritance, as Linux `inode_init_owner` and `mode_strip_sgid`: in a directory with set-gid, `create`, `create_exclusive`, `mkdir`, `symlink` and `mknod` give the new entry the group of the directory, and `mkdir` the bit as well. A non-directory asked for with set-gid and group execute loses set-gid when the caller is neither uid 0 nor in that group. The group is fixed before the ACL is inherited and the quota is charged, so both use it. The model has the same rule. Replaces the set-gid part of R-MB3-19 and the group rule of R-MB3-21. (R-MB3-30 is a number of the G2 review.) Tests `a_setgid_directory_gives_its_group_to_new_entries`, `a_setgid_domain_charges_its_group_and_inherits_acls_for_it`, `vfs_agrees_with_the_model` | shared project directories lost their group with every new file | none |
| R-MB3-32 | A `setattr` that sets nothing does not sync. RFC 1813 asks that what the SETATTR modified is stable before the reply, and it modified nothing; volatile writes of others stay the business of COMMIT. Replaces the `setattr` with no field in the no-record row of WP-1.5 §6, which synced first. Test `an_empty_setattr_syncs_nothing` | every caller could force a sync of the whole dataset at will | none |

Dispositions of the minor findings and nits:

| Finding | Disposition |
|---|---|
| M-1 `link` checks no right on the source | Not changed: knfsd's `nfsd_link` has none either (Linux applies `protected_hardlinks` in `linkat(2)`, not in `vfs_link`), and a check would diverge from the client's expectations and the model. TM-PE-07 now states the residual risk and its dependence on unforgeable handles (MB-2) |
| M-2 overlay charge | Fixed: `charged` adds the encoded inode images the key map copies (test `every_pending_record_is_charged_its_payload_plus_the_overhead`) |
| M-3 `statfs` reports the data plane only | Not changed: reporting the minimum over the journal and engine file systems needs a space query on `JournalDir` and `MetadataEngine`, which changes the ruled interfaces of two other crates. Known gap in §7.2: a full journal file system fails the dataset read-only (fail-stop, no loss). Left for the deployment layout (MB-2) |
| M-4 `BadCookie` on verifier 0 | Fixed: verifier 0 means "none held" and is accepted with any cookie; a non-zero verifier must match; the verifier is never 0 |
| M-5 idempotence test | Fixed: the test is renamed and a new test applies every record's effects twice; the leftover statement is removed |
| M-6 payload v2 replaces the layouts | Open for the controller: the ruling R-MB3-1 stays as written because MB-Q3 gives no upgrade path |
| M-7 refusal test | Fixed: engine rows and journal files are compared byte for byte after a refused open. The corner of a Phase 1 journal beside an empty engine is unchanged (`Journal::open` may cut a torn tail of that journal first) |
| M-8 `XDEV` | Moved to the MB-2 acceptance: compare the datasets of both handles on LINK and RENAME and return `XDEV`, with a test |
| M-9 successful outcomes | Fixed: the generator names free names for links, and aims unlinks and renames at files with several links; the model test and the property test assert floors of successful `symlink`, `link`, `create_excl`, `unlink_survivor` and `rename_over_link` operations |
| N-1 order differences from Linux | Not changed; pjdfstest in MB-4 shows which matter |
| N-2 `LINK_MAX` for subdirectories | Fixed: `mkdir` returns `TooManyLinks` when the parent has `LINK_MAX` links (test `link_max_bounds_links_and_subdirectories`) |
| N-3 mix index shift | Accepted: earlier failing seeds map to other mixes; the seed still reproduces a failure on the current tree |
| N-4 test file | The list in §6 now names `mb3.rs` |
| N-5 read-only open reports the stored epoch | Comment only: no binary of this lane sets `ro_compat` |
| N-6 fuzz line | In the fix-round report |
