# WP-2.4a — Special files, xattrs, sparse files, open-unlinked hold, and `EXDEV`

- Step: 2.4a (`plan/phase-2/PHASE-2-PLAN.md` §2.4a)
- Branch: `wp-2.4a-vfs-extended`
- Tags: `integrity`, `security`, `semantics`
- Gates: G1, G2 (independent integrity & security review), G3, G4, G5
- Rules bound here: `PC-7`, `PC-50`, `PC-60`, `PC-63`, `PC-64`, `PC-65`, `T-O4`, `ADR-0014` D1

## 1. Goal

1. **Special files (`mknod`, `PC-64`)**: `Fifo`, `Socket`, and gated `CharDevice` / `BlockDevice`
   (refused unless `VfsOptions::allow_device_nodes = true` and caller is root). `InodeRecord::rdev`
   encoded under `FLAG_RDEV = 1 << 4`.
2. **Extended attributes (`PC-50`, `T-O4`)**: separated namespaces (`User`, `Ea`, `S3Meta`, `S3Tag`,
   `Dav`), ASCII upper-casing for `Ea`, optional `XattrBridge::Ea` (`user.nerofs.ea.<NAME>`),
   limits 64 KiB value / 256 KiB total per inode (`ErrorKind::FileTooLarge`), domain-encrypted via
   `NFDV` under `K_d.data` on encrypted datasets, cleaned up automatically on final unlink/rmdir/
   rename-replace/orphan-reclaim.
3. **Sparse files (`PC-63`, `PC-65`)**: `punch_hole`, `allocated_ranges`, and `allocate`
   (`PreallocPolicy::BestEffort` extends with holes; `Strict` refuses with `Unsupported`).
4. **Open-unlinked hold & SMB delete-pending (`PC-7`)**: `StateManager` tracks `delete_pending`
   (blocks new opens) and open counts; removing the last link of an open regular file logs
   `OrphanUnlink` (`Z ‖ ino`) and pins its chunks in `GcHolds::add_open_unlinked`. Closing the last
   handle logs `ReclaimOrphan`; recovery automatically reclaims surviving `Z ‖ ino` orphans.
5. **`EXDEV` across erase domains (`ADR-0014` D1)**: `ErrorKind::CrossDevice` (mapped to
   `NFS3ERR_XDEV` = `18`) enforced in `Vfs::link` and `Vfs::rename`.
6. **Change counter (`PC-60`)**: bumped on `mknod`, `setxattr`, `removexattr`, `punch_hole`, and
   `allocate`.

## 2. Frozen wire layouts (`0x0110..=0x0115`)

- `KIND_MKNOD = 0x0110` (`NewEntry` with child type in `{Fifo, Socket, CharDevice, BlockDevice}`).
- `KIND_SETXATTR = 0x0111` (`ino`, `ns`, `name`, `value`, `inode` post-image; domain-encrypted).
- `KIND_REMOVEXATTR = 0x0112` (`ino`, `ns`, `name`, `inode` post-image; domain-encrypted).
- `KIND_PUNCH_HOLE = 0x0113` (`ino`, `offset`, `len > 0`, `inode` post-image).
- `KIND_ORPHAN_UNLINK = 0x0114` (`parent`, `name`, `victim`, `victim_type`, `cookie`, `parent_inode`,
  `victim_inode` with `nlink == 0`).
- `KIND_RECLAIM_ORPHAN = 0x0115` (`ino`).
- Metadata prefix `PREFIX_ORPHAN = b'Z'`: key `Z ‖ ino[8]`, empty value.
- `XattrValue` v1: `version(1)=1 | name_len(u16) | name | val_len(u32) | val` (`NFDV`-wrapped when
  encrypted, AAD binding `dataset_id ‖ domain_id ‖ key_epoch ‖ b"xattr" ‖ ino ‖ ns`).

## 3. Acceptance criteria

1. `mknod` (`PC-64`), `xattrs` (`PC-50`/`T-O4`/encryption/bridge/cleanup), `sparse` (`PC-63`/
   `PC-65`), `open-unlinked` + `delete-pending` + crash orphan reclaim (`PC-7`), and
   `xdev_across_domains` (`ADR-0014` D1) all pass on both `ObjectData` and `SimData`.
2. Crash/property sweep across all 6 new record kinds preserves zero lost or corrupted data.
3. Fuzz target `xattr_record` passes 60 s smoke with 0 crashes; `vfs_record_v2_decode` passes 60 s
   smoke with 0 crashes.
4. Independent G2 review completed and all Critical/Important findings fixed.
