# NeroFS — Erase ledger of persisted structures

> Document status: **Draft** (WP-2.5d). Checked by `scripts/check-erase-ledger.sh` in CI.
> The claim and its limits are defined in `docs/adr/0014-erase-domains-encryption-and-dedup.md`
> (D8, D9). This file only assigns each structure to them.

Whoever adds a metadata key prefix, a VFS journal record kind or a file format magic adds a row here
and answers one question: **after an erase reaches `Destroyed`, what can still be read from every
copy of this structure, backups and freed blocks included?**

Everything below holds for **encrypted** datasets only. Unencrypted and Native File Mode datasets
have no erase claim (ADR-0014 D1).

**Classes**

- **Erased**: domain content under `K_d`. Unreadable after `Destroyed`.
- **Residual**: stays readable to whoever holds `K_ds` or the raw bytes, with the ADR-0014 D9 row.
- **None**: holds nothing that belongs to a domain.

This table is about what the keys protect in copies that nobody can reach any more. In the dataset itself the
purge also removes the rows of an erased domain, live and in every snapshot, and garbage collection then removes
its chunks. The rows `T`, `L` and `S` stay, and so does the entry of the
erased directory itself in snapshots of its parent (ADR-0014 D9 row 13).

## Metadata key prefixes

| Prefix | Structure | Class | Notes |
|---|---|---|---|
| `F` | Format record | None | Dataset and default domain ids |
| `N` | Inode id limit | None | |
| `K` | Data-synced LSN | None | |
| `V` | Carved LSN | None | |
| `W` | Drained LSN | None | |
| `E` | Boot counter | None | |
| `G` | Semantic profile | None | |
| `I` | Inode record | Erased + Residual (row 1) | Symlink target erased; sizes, times, mode, owner, link count stay |
| `D` | Directory entry | Erased + Residual (rows 3, 4) | Name erased (keyed hash and `NFDV`); parent and child ids stay. The entry of a domain root belongs to the parent domain |
| `R` | Directory cookie index | Erased + Residual (rows 3, 4) | As `D` |
| `C` | Casefold index | Erased + Residual (rows 3, 4) | As `D` |
| `X` | Extended attribute | Erased + Residual (row 1) | Name and value erased; inode id, namespace, value length stay |
| `A` | ACL | Residual (row 1) | Under `K_ds` by decision (ADR-0014 D6) |
| `M` | Chunk manifest | Erased + Residual (row 2) | Keyed tags cannot be linked to a plaintext without `K_d`; lengths and addresses stay |
| `Z` | Orphan marker | Residual (row 3) | Inode id only |
| `O` | Remote pack record | Residual (row 2) | Chunk addresses and lengths |
| `B` | Scrub state and findings | Residual (rows 2, 3) | Chunk addresses, pack ids, inode ids, LSNs and times; no names, no content. Findings are capped and go away once the item is no longer seen |
| `T` | Domain table | Residual (row 3) | Domain ids, nesting, state |
| `L` | Erase ledger | Residual (row 3) | Kept for ever by design: domain ids, times, key holder answer, root inode |
| `S` | Snapshot record, domain roots, restore state | Residual (rows 3, 13) | Snapshot name and time, domain ids, inode counts and hashes over the stored (sealed) bytes. Under `K_ds` |
| `H` | Row preserved for a snapshot | As the original row, plus Residual (row 13) | The stored bytes of an `I`, `D`, `R`, `C`, `X`, `A`, `M` or `Z` row, never sealed again: what was under `K_d` stays under `K_d`. Snapshots keep past attributes and tree shape until they are deleted |
| `Q` | Quota usage and limits | Residual (row 1) | Per dataset, uid and gid: totals of bytes and inodes, under `K_ds`; the uid or gid itself is in the key, in clear |
| `P` | Protocol state | Not defined yet | Reserved (Phase 3/5); names must be under `K_d` (ADR-0014 D6) |
| `U` | Dedup index | Not defined yet | Reserved (Phase 5); layout is `domain_id`, keyed tag |
| `J` | State that nothing else can rebuild | Not defined yet | Reserved (3A.4); names, paths and persons must be under `K_d` |
| `Y` | Indexes that a scan can rebuild | Not defined yet | Reserved (3A.4); names and links must be under `K_d` |

## VFS journal record kinds

On an encrypted dataset the body is sealed under `K_ds`; names, xattrs, symlink targets and data
inside it are sealed again under `K_d`. "Attributes" below means inode images (row 1).

| Kind | Record | Class | Notes |
|---|---|---|---|
| `0x0101` | Init | Residual (row 1) | Inode image of the dataset root |
| `0x0102` | Alloc | None | |
| `0x0103` | Create | Erased + Residual (rows 1, 3) | Name erased; attributes stay |
| `0x0104` | Mkdir | Erased + Residual (rows 1, 3, 4) | As Create |
| `0x0105` | Unlink | Erased + Residual (rows 1, 3) | As Create |
| `0x0106` | Rmdir | Erased + Residual (rows 1, 3) | As Create |
| `0x0107` | Rename | Erased + Residual (rows 1, 3, 4) | Both names erased |
| `0x0108` | Setattr | Erased + Residual (row 1) | Symlink target erased |
| `0x0109` | Write | Erased + Residual (rows 1, 2) | Data in an `NFCE` envelope; offset and length stay |
| `0x010A` | Symlink | Erased + Residual (rows 1, 3) | Name and target erased |
| `0x010B` | Link | Erased + Residual (rows 1, 3) | As Create |
| `0x0110` | Mknod | Erased + Residual (rows 1, 3) | As Create |
| `0x0111` | Setxattr | Erased + Residual (row 1) | Name and value erased |
| `0x0112` | Removexattr | Erased + Residual (row 1) | Name erased |
| `0x0113` | Punch hole | Residual (rows 1, 2) | Offset and length |
| `0x0114` | Orphan unlink | Erased + Residual (rows 1, 3) | As Create |
| `0x0115` | Reclaim orphan | Residual (row 3) | Inode id only |
| `0x0120` | Set profile | None | |
| `0x0121` | Casefold rename | Erased + Residual (rows 1, 3, 4) | All names erased |
| `0x0130` | Set ACL | Residual (row 1) | Mode and ACL entries |
| `0x0131` | Delete ACL | Residual (row 1) | |
| `0x0132` | Setattr with ACL | Erased + Residual (row 1) | As Setattr |
| `0x0133` | Create with ACL | Erased + Residual (rows 1, 3, 4) | As Create and Mkdir |
| `0x0140` | Set quota accounting | None | On or off, and the format record |
| `0x0141` | Set quota | Residual (row 1) | A uid or gid and its limits |
| `0x0142` | Charged | As the wrapped record, plus Residual (row 1) | Usage totals of the uids and gids it changes |
| `0x0150` | Snapshot create | Residual (row 13) | Snapshot name and time |
| `0x0151` | Snapshot delete | Residual (row 13) | As Snapshot create |
| `0x0152` | Snapshot restore | None | Snapshot id and restore count |
| `0x0153` | Snapshot seal | Residual (rows 3, 13) | As Snapshot create, plus domain ids, inode counts and hashes over sealed bytes |
| `0x0155` | Snapshot keep | Residual (row 13) | As Snapshot create |
| `0x0160` | Set domain | Residual (rows 1, 3) | Attributes of the directory and the domain ids; no name |
| `0x0161` | Erase request | Residual (row 3) | As `L` |
| `0x0162` | Erase cancel | Residual (row 3) | As `L` |
| `0x0163` | Erase | Erased + Residual (rows 1, 3) | The name of the root directory is sealed for the parent domain, so it goes with that one; the rest as `L` |
| `0x0164` | Erase progress | Residual (row 3) | As `L` |
| `0x0170` | Remote commit | Residual (row 2) | Chunk addresses and lengths |
| `0x0171` | Remote GC | Residual (row 2) | Chunk addresses and lengths |

## File, object and envelope formats

| Magic | Structure | Class | Notes |
|---|---|---|---|
| `NEROJRNL` | Journal segment | See the record kinds | In clear: frame headers (LSN, kind, length) and the record header with domain id and key epoch (row 3) |
| `NEROMARK` | Durable mark of the journal | None | Dataset id and one LSN |
| `NFCE` | Chunk envelope | Erased + Residual (rows 2, 5) | Header: ids, key epoch, salt, stored length |
| `NFMV` | Metadata value envelope | See the prefixes | Sealed under `K_ds` |
| `NFDV` | Name, target and xattr envelope | Erased + Residual (row 3) | Name length rounded up to 32 bytes; target and xattr lengths exact |
| `NFMF` | Manifest | As `M` | |
| `NFPK` | Local pack header | Residual (row 2) | |
| `NKPF` | Local pack footer | Residual (row 2) | Chunk addresses and lengths |
| `NFRO` | Remote object | Residual (row 2) | Old object versions: row 5 |
| `NFKS` | Key store record | Erased (row 5) | A wrapped key opens only with its `WEK`; tombstones and the numbers of old epochs stay |
| `NFKB` | Key store file | Erased (row 5) | As `NFKS`; old copies are useless after the roll |
| `NFKH` | Local sealed key holder | Residual (row 10) | Old copies of this file still hold the old `WEK`: the reason why its receipts stop at `KeysDeleted` |
| `NFAUDIT1` | Record of who changed what (WP-3-AUDIT), in the state directory | Erased + Residual (rows 1, 3) | Names and paths erased, their length rounded up to 32 bytes. Uid, address, export, times, sizes, rights, inode and domain ids stay in clear until the segment is removed (`keep_days`). The chain still verifies |
| `NFKC` | Copy of the key store with its `WEK`, in `copy_dir` | Residual (row 10) | Replaced by a new one before the old `WEK` is destroyed. One that somebody kept opens, with the root key and an old backup, what was erased since |
