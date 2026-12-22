# WP-2.4c — ACL model and evaluation

- Step: 2.4c (`plan/phase-2/PHASE-2-PLAN.md` §2.4c)
- Branch: `wp-2.4c-acl-model`
- Tags: `integrity`, `security`, `semantics`
- Gates: G1, G2 (independent integrity & security review), G3, G4, G5
- Rules bound here: `PC-40`, `PC-41`, `PC-43`, `T-O3`, `TM-PE-01`, `TM-PE-02`, `TM-PE-07`, `I-22` (`Q2-20`)

## 1. Scope

1. **Opaque SIDs on `Principal` & `IoContext` (`I-22`)**:
   - `nerofs-core`: add `MAX_SID_LEN = 68`, `MAX_SIDS = 64`, `OpaqueSid(Vec<u8>)`, and `sids` field on
     `Principal` (`with_sids`, `sids`, `has_sid`).
   - `nerofs-storage`: attach `principal: Option<Principal>` to `#[non_exhaustive] IoContext`
     (now `Clone`, no longer `Copy`), with `with_principal` and `principal`.
2. **Canonical NFSv4 ACL model (`nerofs-metadata::acl`, `PC-40`, `PC-41`, `PC-43`, `T-O3`)**:
   - Bounds: `MAX_ACL_ACES = 128`, `MAX_ACL_BYTES = 65_536`.
   - Strict v1 codec stored under metadata key `A ‖ ino` (sealed via `NFMV` with `K_ds.metadata`
     and `A ‖ ino` AAD on encrypted datasets).
   - First-match canonical evaluation (`Acl::evaluate`); `NULL_DACL` allows all; empty ACL without
     `NULL_DACL` denies all; when an ACL is present on an inode, **mode bits are never consulted
     for enforcement** (`PC-40`).
   - Mode synchronization (`Acl::from_mode`, `Acl::to_mode`, `Acl::apply_chmod` per RFC 7530 §6.4.1).
   - Child inheritance (`Acl::inherit_for_child`, `PC-43`): `FILE_INHERIT`, `DIRECTORY_INHERIT`,
     `NO_PROPAGATE_INHERIT`, `INHERIT_ONLY`, `INHERITED`, `CreatorOwner`/`CreatorGroup` substitution.
   - Fidelity classes (`Exact`, `Approximated`, `Refused(AclRefusalReason)`) and structural
     `WindowsAce` ↔ NFSv4 `Ace` round trip (including `INHERITED_ACE` `0x10 <-> 0x80`), refusing
     Windows object, callback, mandatory-label, and unknown ACE types (`>= 4`, `PC-41`).
3. **VFS records, enforcement, inheritance, and cleanup (`0x0130..=0x0133`)**:
   - `KIND_SET_ACL = 0x0130`: replace/set an inode's ACL and derived mode summary atomically.
   - `KIND_DELETE_ACL = 0x0131`: remove an inode's ACL (falling back to authoritative mode bits).
   - `KIND_SETATTR_ACL = 0x0132`: `setattr` with mode synchronized into an existing ACL via
     `apply_chmod` in one atomic record.
   - `KIND_CREATE_WITH_ACL = 0x0133`: `create`/`mkdir`/`symlink`/`mknod` installing an inherited
     ACL atomically alongside the new inode and directory entry.
   - Every final inode removal (`Unlink` without survivor, `Rmdir`, `Rename`/`CasefoldRename`
     replacing a directory or final link, `ReclaimOrphan`) emits `EngineEffect::DeleteAcl(id)`.
   - All VFS permission checks (`ops.rs`, `ext.rs`, `profile.rs`) consult `get_acl` and evaluate
     the ACL whenever present.
   - Public API: `Vfs::{getacl, setacl, deleteacl, check_acl_access}`.

## 2. Frozen wire layouts (`0x0130..=0x0133`, key `A`)

- `PREFIX_ACL = b'A'` (`A ‖ ino[8]`): `Acl` v1 bytes (plaintext) or `NFMV`-sealed bytes (encrypted).
- `Acl` v1: `version(1)=1 | flags(1) | ace_count(u16 BE) | reserved(4)=0 | ace[0..ace_count]`.
  Each ACE: `ace_type(1) | ace_flags(u32 BE) | ace_mask(u32 BE) | who_kind(1) | who_payload`.
- `KIND_SET_ACL = 0x0130`: `id(8) | inode_v2 | acl_len(u32 BE) | acl_bytes`.
- `KIND_DELETE_ACL = 0x0131`: `id(8) | inode_v2`.
- `KIND_SETATTR_ACL = 0x0132`: `id(8) | inode_v2 | flags(1) (bit 0 = size changed) | acl_len(u32 BE) |
  acl_bytes`. The flags byte is the one of `SETATTR`: one call may change mode and size together, and
  the record must stay one atomic unit (R-2.4c-9).
- `KIND_CREATE_WITH_ACL = 0x0133`: `create_acl_kind(1) | new_entry | acl_len(u32 BE) | acl_bytes`.

## 3. Acceptance criteria

1. Tests pass: `sec_acl_matrix`, `sec_admin_not_root`,
   `pc40_mode_ignored_when_acl_present_and_chmod_sync`,
   `pc41_fidelity_classes_and_windows_roundtrip`,
   `pc43_inheritance_on_create_mkdir_symlink_mknod`,
   `t_o3_acl_bounds_and_zero_plaintext`, `acl_crash_points_and_delete_cleanup`.
2. Fuzz target `acl_decode` and `vfs_record_v2_decode` pass 60 s smokes with 0 crashes.
3. Independent G2 integrity & security review completed with all Critical/Important findings fixed.

## 4. Rulings

- **R-2.4c-1 (canonical form, strict).** `Acl::validate` is the single definition of a storable ACL;
  the codec, the records and `setacl` all use it. At most 128 ACEs; `NULL_DACL` only with zero ACEs;
  mask bits within `0x001F_01FF`; flag bits within `0xFF`; `SUCCESSFUL_ACCESS`/`FAILED_ACCESS` only on
  audit and alarm ACEs; `INHERIT_ONLY` or `NO_PROPAGATE` only together with `FILE_INHERIT` or
  `DIRECTORY_INHERIT`; `IDENTIFIER_GROUP` exactly on `Gid` ACEs (RFC 7530 tells servers to ignore it on
  special identifiers, so an adapter strips it there before the call); a `Sid` who never holds a
  well-known SID that has its own kind (`S-1-1-0`, `S-1-3-0`, `S-1-3-1`).
- **R-2.4c-2 (set on an inode).** `Acl::validate_for(is_dir)` adds: no inheritance flag on a
  non-directory (RFC 7530 §6.2.1.4.1), and on a directory `2 × inheritable ACEs + 5 ≤ 128`, so that a
  later create below it can never fail because the inherited ACL outgrows the bound (nor a later chmod
  of the child: a sequence of them adds at most 6 ACEs, and 122 + 6 = 128).
- **R-2.4c-3 (evaluation).** ACEs are evaluated in stored order, never reordered; the first ALLOW or
  DENY that mentions a bit decides it; undecided bits are denied. Audit, alarm and inherit-only ACEs
  and `CREATOR_*` ACEs never match. Uid 0 holds every bit, except `EXECUTE` on a non-directory, which
  needs one effective ALLOW ACE with `EXECUTE`. No group, SID or other principal has a bypass
  (TM-PE-02).
- **R-2.4c-4 (chmod).** PC-40: only `OWNER@`, `GROUP@` and `EVERYONE@` ACEs change; named, audit,
  alarm and inherit-only ACEs stay byte for byte. The result satisfies
  `to_mode(apply_chmod(m)) == m & 0o777` (RFC 7530 §6.4.1.1 MUST). An effective ACE that is also
  inheritable is split first, so chmod never changes what children inherit. Consequence, documented:
  chmod does not revoke a right granted to a *named* principal (the RFC asks for it only as SHOULD).
  It never revives one either: replacing a special DENY ACE must not expose a named ALLOW ACE behind
  it. Rights behind an effective `EVERYONE@` DENY are dropped from named ALLOW ACEs (they were dead for
  everyone); an `OWNER@`/`GROUP@` DENY in front of a named ALLOW keeps the rights the new mode does not
  give that class. This holds for one chmod: a mode that does give the class the right removes the DENY
  for good, so after `chmod 0664` and `chmod 0644` the named grant is in force. chmod fails with
  `InvalidArgument` when the result would exceed 128 ACEs.
- **R-2.4c-5 (create).** When the parent's ACL has ACEs the child inherits, the child gets the
  inherited ACL with the mode of the call applied by R-2.4c-4 (RFC 7530 §6.4.3 case 1). Otherwise the
  child has no ACL and its mode is authoritative.
- **R-2.4c-6 (who may change what).** `setacl`/`deleteacl`: owner, uid 0, or `WRITE_ACL`. The owner is
  never locked out (RFC 7530 §6.3.1.1). chmod stays owner or uid 0 even with `WRITE_ACL`: chmod can set
  the set-user-id bit, an ACL cannot. chown stays as in MB-3; `WRITE_OWNER` and `WRITE_ATTRIBUTES` are
  stored, not honoured (less is granted than the ACL says), and `READ_ATTRIBUTES` is stored, not
  enforced: `getattr` checks no right, as for modes. `S-1-3-2`, `S-1-3-3` and `S-1-3-4` (Owner Rights)
  are refused, because their Windows meaning is not enforced. An ACL change by a delegate (neither owner nor uid 0) clears set-user-id and
  set-group-id: otherwise it could grant itself execute and run the file as its owner.
- **R-2.4c-7 (deleting an entry).** With an ACL on the target or the parent, RFC 7530 §6.2.1.3.2:
  `DELETE` on the target or `DELETE_CHILD` on the parent allows; an explicit deny of either (with
  neither allowed) refuses; otherwise `ADD_FILE` on the parent decides. Search on the parent and the
  sticky rule still apply. Consequence: an owner can grant itself `DELETE` and remove its file from a
  directory it cannot write, in every profile; the sticky bit prevents it (residual risk, TM-PE-07).
- **R-2.4c-8 (owner override).** `AccessFlags::OWNER_OVERRIDE` keeps its MB-3 meaning with an ACL
  present; it depends on ownership, not on mode bits, and the owner could rewrite the ACL anyway.
- **R-2.4c-9 (records).** ACL and inode post-image travel in one record; no crash point shows one
  without the other.
- **R-2.4c-10 (views).** `getacl` returns `Exact` for a stored ACL and `Approximated` for the ACL
  derived from the mode of an inode without one. The derived form is never stored or enforced.
- **R-2.4c-11 (named attributes).** With an ACL, `READ_NAMED_ATTRS`/`WRITE_NAMED_ATTRS` decide extended
  attribute access; where the ACL neither allows nor denies them, `READ_DATA`/`WRITE_DATA` decide, so
  an ACL made of plain read and write rights behaves as the mode did.
- **R-2.4c-12 (write rights).** A write or truncate needs `WRITE_DATA` (RFC 7530 §6.2.1.3.1: any
  offset, growing the file included). A caller with `APPEND_DATA` alone cannot write: the VFS has no
  append-only open, so granting it would be wider than the ACL. Creating an entry needs `ADD_FILE` or,
  for a directory, `ADD_SUBDIRECTORY`; moving a directory to another parent also needs both on the
  moved directory.
- **R-2.4c-13 (downgrade).** `INCOMPAT_ACL = 1 << 3` is set in the format record in the transaction that
  stores the first ACL row and is never cleared. An older binary would enforce the mode instead of the
  ACL, so it must refuse the dataset (TM-PE-07).
- **R-2.4c-14 (partly known caller).** A DENY fails closed: `DENY Sid` matches every caller without SIDs
  (all NFS callers until `PC-42` exists), and `DENY Gid`/`DENY GROUP@` match a caller whose group list may
  be cut (AUTH_SYS with all 16 places used). An ALLOW never matches on a guess. A client that leaves a gid
  out of a shorter list is not detected: under AUTH_SYS it could claim any uid as well. Gid 0 removed by
  root squash counts as not held. The ruling covers stored ACLs: without one the mode decides as before,
  and `check_acl_access`, which evaluates the ACL the mode stands for, can then report less than is allowed.
- **R-2.4c-15 (handles).** `open_handle` with `DELETE` needs `DELETE` in the ACL, or ownership or uid 0
  without one; the SMB adapter has to add the right the parent directory gives (`DELETE_CHILD`). A handle
  without access blocks no read, write or delete through its share mode; it still counts as an open, so
  a rename cannot replace the file meanwhile (PC-7; to settle with the SMB adapter). `set_delete_pending` needs a handle opened with `DELETE`.
- **R-2.4c-16 (read for execute).** NFSv3 READ is allowed to whoever may execute the file, even when the
  ACL denies `READ_DATA` explicitly. RFC 7530 §6.3.1.1 describes exactly this case (the ACL denies
  `READ_DATA` and allows `EXECUTE`), because the server cannot tell reading from executing; the client
  enforces the difference with ACCESS, whose answer does not include READ.
- **R-2.4c-17 (unreadable ACL).** A corrupt ACL row or one of a later version denies every operation that
  needs it. The owner and uid 0 can replace or remove it, and uid 0 can remove or rename the object.
- **R-2.4c-18 (accepted consequences).** The mode of a create can give more than the inherited ACL
  (RFC 7530 §6.4.3, R-2.4c-5), also when an NFSv3 client sends no mode and the adapter uses its default.
  A former owner keeps an ACE that names its uid, one made from `CREATOR_OWNER` included, over chown and
  chmod, as on Windows. chmod does not touch `WRITE_ACL`, `DELETE` and the other rights without a mode bit
  on the special ACEs. A lost ACL row falls back to the mode and is not detected; an inode flag that would
  expose it is left to the scrub work.
- **Deferred.** Recursive propagation of a changed parent ACL to existing children (PC-43) belongs to the
  SMB adapter (Phase 3), which does it with `setacl` per child; identity mapping between SIDs and uids is
  `PC-42` (Phase 3).
