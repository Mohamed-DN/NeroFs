# WP-1.5 — Minimal VFS: schema v1, journal records, applier, recovery

- Phase / step: 1.5 (`docs/EXECUTION_PLAN.md` §4) · Tags: `integrity`
- Gates: G1, G2 (Opus reviewer: integrity tag), G3, **G4**
- Document status: **Accepted** 2026-11-30 by the controller (owner delegation R-P-1); open
  questions resolved in §12. Drafted by an architect agent, reviewed by the controller.
- Design sources: `ARCHITECTURE.md` §4.2–§4.4, §5, §6; `STORAGE_ENGINE_DESIGN.md` §2 (INV-1, -3, -4,
  -8, -9), §3, §5; `METADATA_ENGINE_DESIGN.md` §1, §3; `PROTOCOL_COMPATIBILITY.md` §2, PC-2/3/4/6/10,
  PC-60, PC-70..73; `THREAT_MODEL.md` TM-PT-01, TM-PT-03; rulings R-1.1-4, R-1.2-13, R-1.3-1..4
- Depends on: WP-1.2 (journal), WP-1.3 (engine contract, engine chosen in 1.3c), WP-1.4 (only
  through the data seam of §4.5; no exact WP-1.4 API is assumed)
- Review batches: **A** schema + record codec + fuzz target · **B** applier, overlay, checkpoint,
  recovery + crash harness · **C** 1.5a operations · **D** 1.5b · **E** 1.5c · **F** 1.5d

## Goal

A protocol-neutral VFS for one `posix` dataset in which every mutation is one self-contained,
idempotent journal record; the metadata engine and the native data plane are views rebuilt from the
journal; after any crash the visible state is exactly the state after a prefix of the logged
operations that contains every `local-durable` acknowledgement (A3, A4, PC-73).

## 1. Scope

| Sub-WP | Operations | Records (§3) |
|---|---|---|
| 1.5a | `lookup`, `getattr`, `create` (regular file), `mkdir`, `read`, `write`, `unlink`, `rmdir`, `sync`; dataset init; applier, overlay, checkpoint, recovery | INIT, ALLOC, CREATE, MKDIR, UNLINK, RMDIR, WRITE |
| 1.5b | `setattr`: size (truncate/extend), mode, atime, mtime | SETATTR |
| 1.5c | `rename` within and across directories, replacing a file or an empty directory | RENAME |
| 1.5d | `readdir(dir, cursor, limit)` | — (read only) |

Out of scope (later phases; each refused or simply absent, never stubbed): hard links, symlinks,
special files, xattrs, ACLs and access checks (uid/gid are stored, not enforced), casefold index
(`C` keys, `windows`/`mixed` profiles), chown, atime update on read, open state and the
open-unlinked hold (PC-7), quotas, Virtual Object Mode, protocol cookie mapping, per-share relaxed
namespace durability.

Crate placement (R-1.5-1): key and value codecs in `nerofs-metadata::schema`; record codec, applier,
overlay, recovery and operations in `nerofs-vfs` (the applier writes the data plane, and only
`nerofs-vfs` may depend on `nerofs-storage`, `ARCHITECTURE.md` §6).

```rust
// Illustrative; names may change in review, semantics may not.
impl<E: MetadataEngine, D: JournalDir, S: DataStore> Vfs<E, D, S> {
    fn lookup(&self, dir: InodeId, name: &[u8]) -> Result<Attr>;
    fn getattr(&self, ino: InodeId) -> Result<Attr>;
    fn create(&self, dir: InodeId, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<Attr>;
    fn mkdir(&self, dir: InodeId, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<Attr>;
    fn read(&self, ino: InodeId, offset: u64, len: u32) -> Result<Vec<u8>>;
    fn write(&self, ino: InodeId, offset: u64, data: &[u8], class: Durability) -> Result<WriteReply>;
    fn setattr(&self, ino: InodeId, set: SetAttr) -> Result<Attr>; // size, mode, atime, mtime
    fn unlink(&self, dir: InodeId, name: &[u8]) -> Result<()>;
    fn rmdir(&self, dir: InodeId, name: &[u8]) -> Result<()>;
    fn rename(&self, sdir: InodeId, sname: &[u8], ddir: InodeId, dname: &[u8]) -> Result<()>;
    fn readdir(&self, dir: InodeId, after: Option<&DirCursor>, limit: u32) -> Result<DirPage>;
    fn sync(&self) -> Result<Lsn>; // NFS COMMIT / SMB FLUSH: every earlier record local-durable
}
```

Limits: `MAX_IO` = 8 MiB per `read`/`write` call; `MAX_FILE_SIZE` = 2^63 − 1; `MAX_READDIR` = 1 024
entries per call; name ≤ 255 bytes (PC-3).

## 2. Schema version 1 (metadata engine key layout)

All integers big-endian. `Timestamp` encodes as `i64` seconds + `u32` nanoseconds (12 bytes);
nanoseconds ≥ 10^9 decode as `Corrupt`. Every decoder consumes its input exactly (trailing bytes →
`Corrupt`). Prefixes are ASCII bytes; v1 writes only `F`, `N`, `K`, `I`, `D`. `C`, `X`, `A`, `M`,
`S`, `Q`, `P` stay reserved as in `METADATA_ENGINE_DESIGN.md` §3.

| Key bytes | Len | Value | Meaning |
|---|---|---|---|
| `0x46` (`F`) | 1 | `FormatStamp` (26) + dataset id (16) = 42 bytes | Schema stamp; refused if newer (INV-9) |
| `0x4E` (`N`) | 1 | `u64` limit | Inode-id reservation limit: ids < limit may have been handed out; never reissued |
| `0x4B` (`K`) | 1 | `u64` LSN | Data-synced LSN: native plane durable up to this LSN (= last checkpoint) |
| `0x49` (`I`) ‖ inode `u64` | 9 | inode record (§2.1) | One per live inode |
| `0x44` (`D`) ‖ parent `u64` ‖ name | 10..=264 | child `u64` ‖ type `u8` (9 bytes) | Directory entry |

Schema support: `SCHEMA_FORMAT = FormatSupport { min_version: 1, max_version: 1, known_ro_compat: 0,
known_incompat: 0 }`. `FormatStamp::check` decides at open: newer version or unknown `incompat` bit →
`UnsupportedFormat`; unknown `ro_compat` bit → dataset opens read-only. A dataset id in `F` that
differs from the configured one → `Corrupt` (as the journal does for segments). This is separate
from the engine's own `MetadataEngine::format()` stamp, which the engine checks first.

### 2.1 Inode record (value of `I`), 99 bytes in v1

| Off | Size | Field | v1 rule |
|---|---|---|---|
| 0 | 1 | record version | 1; other → `UnsupportedFormat` |
| 1 | 1 | type | 1 = regular, 2 = directory; 3..=5 reserved (symlink, fifo, socket); other → `Corrupt` |
| 2 | 2 | flags | 0 |
| 4 | 4 | mode | permission bits only, ≤ `0o7777` |
| 8, 12 | 4, 4 | uid, gid | stored, not enforced in Phase 1 |
| 16 | 8 | size | file: bytes; directory: number of entries |
| 24 | 4 | nlink | file: 1; directory: 2 + subdirectories |
| 28 | 4 | generation | `Generation::INITIAL` (ids are never reused, §3.4) |
| 32 | 8 | change | per-inode counter, +1 on every change of this inode (PC-60); 1 at creation |
| 40 | 8 | parent | directory: parent id (root: 1); file: 0 (hard links come in Phase 2) |
| 48 | 12 ×4 | atime, mtime, ctime, btime | core `Timestamp` |
| 96 | 1 | locator tag | 0 = none (directory); 1 = native by id (file); other → `Corrupt` |
| 97 | 2 | locator length | 0 in v1 (Phase 2 adds host fingerprint: dev, host inode, mtime, size) |
| 99 | n | locator body | empty in v1 |

Dirent type byte equals the inode type byte, so `readdir` needs no inode fetch.

### 2.2 Readdir cursor → `range`

Entries of directory `p` are the keys in `[D‖p, D‖(p+1))`; for `p = u64::MAX` the end bound is
`Excluded([0x45])`. A page is
`range(start, Excluded(end), limit)` with `start = Excluded(D‖p)` on the first page (no key equals
`D‖p`, names are non-empty) and `start = Excluded(D‖p‖cursor)` afterwards. `DirCursor` is the last
returned name (opaque to callers, validated as a name shape on input). Order is byte order of names
(PC-4 needs key order for S3 later). A cursor whose entry was deleted keeps working because the bound
is exclusive (PC-4 stability). `next` is `Some(last name)` when `limit` entries were returned, else
`None`. Mapping to protocol `u64` cookies is Phase 3 (OQ-3).

## 3. Journal records

### 3.1 Where file data lives (decision, R-1.5-3)

The data bytes of a `write` travel **inside the WRITE record**, together with the inode post-image
(size, mtime, ctime, change). The applier copies them to the native plane after the record is
durable. Reasons: `STORAGE_ENGINE_DESIGN.md` §3 ("metadata intents travel in the same record as
data", one fsync covers both) and §5 ("writes still go through the journal ... then are applied to
the host file"); INV-4 then holds by construction (size and data are one record), and a
data-plane-first design would need a second fsync and a reconcile on start, which the unified
journal exists to remove. `MAX_PAYLOAD` is 16 MiB; the largest WRITE payload is `MAX_IO` (8 MiB) +
122 bytes, so one call is always one record and one atomic unit (PC-8). Larger requests →
`InvalidArgument`; protocol adapters advertise a maximum transfer ≤ `MAX_IO`. Cost: data is written
twice (journal, then host file); measured in step 1.7.

### 3.2 Encoding

Payload = `u8` payload version (1; other → `UnsupportedFormat`) then fields. Primitives: `id` = `u64`
(non-zero); `name` = `u8` length (1..=255) + bytes; `inode` = `u16` length + inode record (§2.1);
`bytes` = `u32` length + bytes. Kinds `0x0100..=0x01FF` belong to the VFS; an unknown kind in that
range → `UnsupportedFormat` (refuse to open). Every record carries **post-images** (resulting
values), never deltas, so applying it is a blind put/delete (R-1.5-2).

| Kind | Name | Payload after version | Engine effects | Data effects |
|---|---|---|---|---|
| 0x0101 | INIT | dataset id (16), schema stamp (26), root `inode`, limit `u64` (≥ 2) | put F, I(1), N, K = 0 | — |
| 0x0102 | ALLOC | limit `u64` (≥ 2) | put N | — |
| 0x0103 | CREATE | parent `id`, `name`, child `id`, child `inode`, parent `inode` | put I(child), D(parent,name) → (child, 1), I(parent) | `create_empty(child)` |
| 0x0104 | MKDIR | as CREATE | put I(child), D → (child, 2), I(parent) | — |
| 0x0105 | UNLINK | parent `id`, `name`, victim `id`, parent `inode` | delete D(parent,name), I(victim); put I(parent) | `remove(victim)` |
| 0x0106 | RMDIR | as UNLINK | as UNLINK | — |
| 0x0107 | RENAME | src dir `id`, src `name`, dst dir `id`, dst `name`, moved `id`, moved `inode`, src dir `inode`, `u8` same-dir flag (1 iff src dir = dst dir; + dst dir `inode` if 0), replaced `id` (0 = none), `entry_type` `u8` (type of the moved entry, = type of `moved inode`; a replaced entry has the same type) | delete D(src); put D(dst) → (moved, type), I(moved), I(src dir), [I(dst dir)]; [delete I(replaced)] | [`remove(replaced)` if a file] |
| 0x0108 | SETATTR | `id`, `inode`, `u8` flags (bit 0: size changed; other bits 0) | put I(id) | `truncate(id, inode.size)` if bit 0 |
| 0x0109 | WRITE | `id`, offset `u64`, `inode`, `bytes` | put I(id) | `write_at(id, offset, bytes)` |

R-1.5-20: the rename record carries `entry_type` because the engine put of the destination dirent
needs the moved entry's type and a blind applier must not have to guess it; it equals the type of the
moved inode image, and a replaced entry has the same type (a rename never changes a type). SETATTR
has no separate size field: the new size is the `size` of the post-image inode, so the engine and
the data plane share one source of truth.

R-1.5-21: decode owns every structural check that needs no current state. Each `inode` decodes with
the schema (exactly 99 bytes) and has the type its kind requires (CREATE child regular, MKDIR child
directory, parent and directory images directories, WRITE and a size-changing SETATTR on a regular
file, WRITE image size ≥ offset + len, `entry_type` = moved type). The same-dir flag is 1 iff
`src dir = dst dir`. Ids are consistent: a new or removed inode is not its parent or the root;
`moved` and `replaced` are not the root, a directory of the rename or each other; same dir and same
name is no rename. Limits are ≥ 2, the INIT stamp passes the schema check (newer version or unknown
incompat bit: `UnsupportedFormat`), and `.` and `..` are never names. The applier owns the checks that
need state (R-1.5-12, including a monotonic ALLOC limit). UNLINK deletes the victim inode because
`nlink` is always 1 in Phase 1; hard links (Phase 2) need a victim post-image.

Rename stays one record (PC-6, `STORAGE_ENGINE_DESIGN.md` §3). Same-name rename produces no record.

### 3.3 Idempotency and replay (INV-8)

Engine effects are blind puts/deletes of post-images, applied in LSN order exactly once on the
state after LSN − 1 (engine applied LSN never moves back). Data effects are "set" operations on byte
ranges and file size (`create_empty` = create or truncate to 0; `remove` of an absent file
succeeds). Hence replaying the data effects of any durable range `(K, N]` on a host state that
already holds some of them, in any page-granular mix, ends in the same bytes and size as applying
them once: each byte touched by a record in the range takes the value of the last touching record,
and untouched bytes still hold their state at K (R-1.2-10 filesystem assumption, extended to the
data disk). This argument is the core of R-1.5-5 and is checked by the crash tests, not assumed.

### 3.4 Inode-id allocation (never reused, `ARCHITECTURE.md` §4.3)

The VFS hands out ids from `[next, limit)`. When `next == limit` it appends ALLOC(`limit + 1024`)
and syncs it **before** using any id of the block (a new inode is visible to readers before its
CREATE is durable, so a lost ALLOC must not let an id be reissued). After restart `next = limit = N`.
`u64` exhaustion → `NoSpace`.

## 4. Mutation path, overlay, applier

### 4.1 Mutation path (one mutation lock per dataset in Phase 1)

1. Dataset failed or read-only → `ReadOnly`. 2. Take the mutation lock. 3. Validate against the
visible state (overlay over an engine snapshot); a failed validation writes nothing. 4. Allocate an
id if needed (§3.4). 5. `now = clock.now()` once; build post-images. 6. `GroupCommit::append(kind,
payload, Volatile)` → LSN; an error marks the dataset failed. 7. Insert effects into the overlay at
that LSN; release the lock. 8. For `local-durable`: `GroupCommit::sync()` outside the lock (so group
commit batches concurrent operations); success → reply `local-durable`, failure → `ReadOnly`
(PC-71). 9. Wake the applier. Replay never reads the clock; times come from records (A11).

### 4.2 Overlay (pending table) — volatile writes visible without breaking R-1.3-3

The overlay holds every logged record not yet applied: newest pending value per key
(`BTreeMap<key, (Lsn, Option<value>)>`), pending data operations per inode in LSN order, and the
record queue for the applier. The engine only ever receives durable records; readers see
engine + overlay. Reads take the overlay read lock, then the engine snapshot and host bytes, then
apply overlay entries on top; the applier commits first and prunes (`lsn ≤ applied`) under the
write lock afterwards, so a reader never misses a change (it may see one twice with equal values).
`read` fills a buffer from the host file, replays pending WRITE/truncate operations in LSN order,
treats bytes beyond a pending truncate as recorded zeros, and returns `Corrupt` for any byte still
unknown (INV-3: never zero-fill). Memory bound `max_pending_bytes` (256 MiB, *tune*): mutators wait
while it is exceeded and the applier forces a journal sync.

### 4.3 Applier (single writer)

One thread per dataset; the only caller of `MetadataEngine::write()` and of data-plane writes
(R-1.3-2). Loop: if records older than `flush_interval` (1 s, *tune*, `Clock::monotonic`) or above
the pending soft limit are not durable, call `GroupCommit::sync()` (bounds the `volatile` loss
window); read the durable LSN `d`; take records in `(applied, d]` from the overlay queue in batches
(≤ 1 000 records or 8 MiB, *tune*); for each batch: data effects in LSN order → one engine write
transaction (precondition checks of R-1.5-12, puts/deletes, `set_applied_lsn(last)`,
`commit(Lazy)`) → prune the overlay. **Data effects are applied only from durable records too**
(R-1.5-4): a lost volatile record must not survive in a host file any more than in the engine.

### 4.4 Checkpoint (C = applied LSN)

Cadence: every 64 MiB of applied journal or 30 s (*tune*), after recovery and at clean shutdown.
1. `DataStore::sync_dirty()`: fdatasync every host file written, created or truncated since the last
checkpoint and fsync every host directory whose entries changed. 2. Engine transaction: put
`K = C`, `set_applied_lsn(C)`, `commit(Checkpoint)`. 3. `retire_before(C + 1)` via
`GroupCommit::with_journal` (R-1.2-13). Lazy commits between checkpoints never change `K`.

### 4.5 Data seam (`DataStore`, inside `nerofs-vfs`)

Operations the VFS needs, implemented for production by a thin adapter over WP-1.4's confined native
plane and for tests by `SimData` (feature `test-util`; unsynced writes, truncates, creates and
removes are dropped, kept or partly kept per 4 KiB page at a simulated crash):
`create_empty(id)`, `write_at(id, off, bytes, mode)`, `truncate(id, size, mode)`,
`remove(id, mode)`, `read_at(id, off, len)`, `size(id)`, `sync_dirty()`. Host names derive **only
from the inode id** (R-1.5-6); no client-supplied name reaches the host filesystem (TM-PT-01/03).
In `mode = Steady` a missing host file for a live inode is `Corrupt` (also for `remove`). The
replayer passes `mode = Recovery` **only** for an id that the record being replayed or a later
record in the range removes; then a missing host file is created and `remove` of an absent file is
`Ok` (R-1.5-19, review finding: otherwise a lost synced file would be silently zero-filled, INV-3).

### 4.6 Failure states (sticky until the dataset is reopened)

| Failure | Mutations | Metadata reads | Data reads | Restart |
|---|---|---|---|---|
| Journal append or sync error (INV-2) | `ReadOnly` | served | served | journal recovery, replay |
| Data-plane write, truncate or sync error | `ReadOnly` | served | `Io` | replay data from K + 1 (journal not retired) |
| Engine commit error (incl. applied-LSN conflict) | `ReadOnly` | served | `Io` | replay from L + 1 |
| Precondition violation (R-1.5-12) | `ReadOnly` | served | `Io` | refused with `Corrupt` until investigated |
| Unknown `ro_compat` bit in `F` | `ReadOnly` | served | served | upgrade the binary |

After a journal failure the applier still applies records ≤ the durable LSN, then stops; no checkpoint
runs while the dataset is failed.

## 5. Startup and recovery

1. Open the engine (engine stamp checked). 2. Snapshot: `F` absent requires applied LSN 0
(else `Corrupt`); `F` present → stamp check and dataset id check (§2). 3. `L = applied_lsn`,
`K` (absent = 0); `K > L` → `Corrupt`. 4. `Journal::open(dir, dataset, opts, known_durable = L)`
(torn tail repaired; ends before L → `Corrupt`; R-1.2-4). 5. `K + 1 < journal.first_lsn()` →
`Corrupt`. 6. Replay from `K + 1`: records with LSN ≤ L → data effects only (`Recovery` mode);
LSN > L → data effects then engine effects, batched in `Lazy` commits. An empty engine whose first
record is not INIT → `Corrupt`. 7. Empty engine and empty journal → append INIT (`local-durable`)
and apply it. 8. Every recovered record is durable after `open` (R-1.2-11), so applied = last LSN;
checkpoint (§4.4) unless `K` already equals it. 9. `next = limit = N`; start the applier; accept
operations.

| Crash between / during | Found at restart | Why the result is correct |
|---|---|---|
| Init: before INIT is durable | empty engine; empty or torn journal | `open` removes the torn tail; INIT is written again |
| Init: INIT durable, not applied | `F` absent, L = 0, journal holds INIT | replay from 1 applies it |
| Append and sync of a mutation | record present or absent | present → replayed (never acknowledged if the sync did not return); absent → never acknowledged `local-durable` |
| Sync and apply | durable record above L | replayed into engine and data plane |
| Data effects and engine commit | host ahead of engine | data redo from K + 1 is idempotent (§3.3); engine from L + 1 |
| Lazy commit lost by power cut | engine at an earlier commit ≥ last checkpoint (`WP-1.3.md` crash contract) | replay from the older L |
| Lazy commit kept, host pages lost | engine L ahead of host data | data redo starts at K + 1 ≤ L, not L + 1 (R-1.5-5) |
| Checkpoint step 1 (data sync) | `K` unchanged | redo from the old K + 1 |
| Checkpoint step 2 → 3 | K = C, old segments still present | retired at the next checkpoint |
| Retirement | prefix of removals (R-1.2-8) | contiguous log; replay unaffected |
| ALLOC durable, later CREATEs lost | N = new limit | ids below N are never reissued |
| Recovery replay or recovery checkpoint | L′ ∈ [L, last], K unchanged or = last | the same procedure restarts from K + 1 / L′ + 1 |

## 6. Durability per operation (`ARCHITECTURE.md` §4.2, PC-70)

| Operation | Acknowledged class | Notes |
|---|---|---|
| create, mkdir, unlink, rmdir, rename, setattr | `local-durable`, always | strict default; a relaxed per-share option needs a config key and is out of scope (R-1.1-3) |
| write | caller's choice: `volatile` or `local-durable` | `volatile` = NFS UNSTABLE, SMB write without write-through |
| sync | `local-durable` for every record appended before the call | |
| write of 0 bytes, setattr with no field, rename onto the same name | no record; with `local-durable` requested, `sync()` first | |
| ALLOC, INIT (internal) | `local-durable` before use | §3.4 |
| `replicated-durable`, `remote-durable` | `Unsupported` | from the journal (R-1.2-6) |
| lookup, getattr, read, readdir | — | see logged state, including not-yet-durable records |

Readers may observe a change before it is durable; only acknowledgements carry a durability promise
(the same as a local filesystem's page cache).

## 7. Errors

### 7.1 Name rules (`posix` profile only in Phase 1; PC-2, PC-3, PC-10)

| Order | Rule | Kind |
|---|---|---|
| 1 | empty | `InvalidArgument` |
| 2 | longer than 255 bytes | `NameTooLong` |
| 3 | contains NUL (0x00) or `/` (0x2F) | `InvalidArgument` |
| 4 | `.` or `..` | `lookup`: resolves to the directory / its parent (root's parent is root, PC-2); every other operation and a readdir cursor: `InvalidArgument` |
| 5 | not valid UTF-8 | new names (create, mkdir, rename destination): `InvalidArgument`; other operations do not check (no such name can exist yet → `NotFound`) |

An inode id that does not exist is `Stale` (a handle to a removed object); a missing name is
`NotFound`. Host I/O errors stay `Io` (R-1.1-4) and never become client-visible `NotFound`.

### 7.2 Per operation, checks in this order (the reference model uses the same order)

| Operation | Checks → kind |
|---|---|
| lookup | dir missing → `Stale`; not a directory → `NotADirectory`; name (§7.1) → `InvalidArgument`/`NameTooLong`; absent → `NotFound` |
| getattr | missing → `Stale` |
| create, mkdir | dataset failed → `ReadOnly`; dir `Stale`/`NotADirectory`; name; mode > `0o7777` → `InvalidArgument`; name exists (any type) → `AlreadyExists`; ids exhausted → `NoSpace`; journal → `ReadOnly` |
| read | missing → `Stale`; directory → `IsADirectory`; `len > MAX_IO` → `InvalidArgument`; offset ≥ size → empty; data failed → `Io`; unknown byte → `Corrupt` |
| write | `ReadOnly`; class not volatile/local-durable → `Unsupported`; `Stale`; directory → `IsADirectory`; `len > MAX_IO` or `offset + len > MAX_FILE_SIZE` → `InvalidArgument`; journal → `ReadOnly` |
| setattr | `ReadOnly`; `Stale`; mode > `0o7777` → `InvalidArgument`; size on a directory → `IsADirectory`; size > `MAX_FILE_SIZE` → `InvalidArgument` |
| unlink | `ReadOnly`; dir `Stale`/`NotADirectory`; name; absent → `NotFound`; target is a directory → `IsADirectory` |
| rmdir | `ReadOnly`; dir `Stale`/`NotADirectory`; name; absent → `NotFound`; target not a directory → `NotADirectory`; target has entries → `DirectoryNotEmpty` |
| rename | `ReadOnly`; src dir, then dst dir `Stale`/`NotADirectory`; src name, then dst name; source absent → `NotFound`; same dir and name → `Ok`, no record; source is a directory and dst dir is the source or below it → `InvalidArgument`; destination exists: file → directory `IsADirectory`, directory → file `NotADirectory`, directory → non-empty directory `DirectoryNotEmpty` |
| readdir | `Stale`; `NotADirectory`; `limit` 0 or > `MAX_READDIR` → `InvalidArgument`; cursor not a valid name shape → `InvalidArgument` |
| sync | `ReadOnly` after a failure |

The descendant check walks `parent` links from the destination directory to the root; more than
2 048 steps (a 4 096-byte path bound) → `Corrupt`.

### 7.3 Attribute effects (defines the model)

| Operation | Target | Parent directories |
|---|---|---|
| create | size 0, nlink 1, change 1, all four times = now, locator 1 | mtime = ctime = now, size + 1, change + 1 |
| mkdir | size 0, nlink 2, change 1, times = now, parent = dir | as create, plus nlink + 1 |
| write | size = max(size, offset + len), mtime = ctime = now, change + 1 | — |
| setattr | given fields; ctime = now; change + 1; size changed and no mtime given → mtime = now | — |
| unlink, rmdir | removed (host file removed at apply) | mtime = ctime = now, size − 1, change + 1; rmdir: nlink − 1 |
| rename | moved: ctime = now, change + 1, parent = dst dir (directories) | each distinct parent: mtime = ctime = now, change + 1; src size − 1, dst size + 1 unless replacing; moving a directory across: src nlink − 1, dst nlink + 1; replaced directory: dst nlink − 1 |

Whether every row matches POSIX in detail (for example ctime on rename) is `UNVERIFIED` and is
settled by the parity cases of Phase 3; the model and the VFS follow this table until then.

## 8. Test plan

### 8.1 Unit tests

- **Schema:** golden bytes for every key and value; key order equals `(parent, name bytes)` order;
  range bounds for `p = u64::MAX`; decoders reject wrong lengths, bad nanoseconds, unknown type or
  tag (`Corrupt`), unknown record version (`UnsupportedFormat`); newer `F` stamp and unknown
  `incompat` bit refused, unknown `ro_compat` → read-only, foreign dataset id → `Corrupt`.
- **Records:** golden bytes and round trip per kind; truncated, trailing and over-long fields
  rejected before allocation; effects mapping per kind; fuzz target `vfs_record_decode` (CI smoke
  60 s, as WP-1.2f).
- **Operations:** one test per row and per error of §7.2, with the precedence order; name table of
  §7.1; attribute table of §7.3 with `ManualClock`.
- **Overlay:** a volatile write is readable before it is durable and before it is applied; readdir
  merges pending creates and removals; read across a pending truncate-then-extend returns zeros only
  for the recorded hole; a missing host range is `Corrupt`; a deterministic interleaving of applier
  commit and prune with a reader never loses a change.
- **Applier:** never applies above the durable LSN (engine and `SimData`); batch commits; the
  checkpoint calls `sync_dirty` before `commit(Checkpoint)` and retires `C + 1`; the flush interval
  makes volatile records durable without client syncs.
- **Failure injection:** journal fsync failure → this and every later mutation `ReadOnly`, including
  concurrent waiters (A5); data-plane sync failure and engine commit failure → failed state of §4.6;
  each recovers on reopen with no acknowledged record lost.

### 8.2 Reference model (for 1.6a, R-1.5-13)

`nerofs-vfs::model` behind `#[cfg(any(test, feature = "test-util"))]` (the crate-graph check of
R-1.1-6 keeps it out of production). A plain tree of nodes (`BTreeMap<InodeId, Node>`, file bytes as
`Vec<u8>`, children as `BTreeMap<Vec<u8>, InodeId>`) implementing the API of §1 with §7 and §7.3 as
its specification. It shares only core types with production code: no schema, record, overlay or
validator code, so one bug cannot hide in both. The proptest harness (op generator over a small name
alphabet to force collisions; shared `ManualClock`) lands with 1.5a at small case counts; 1.6a scales
it to ≥ 10 000 sequences and writes the A3 report. Compared after every step: result or error kind,
names, types, sizes, contents, structure, mode, times, nlink, change counter.

### 8.3 Crash tests: one per state transition (G4)

Harness: `SimDir` (journal), `MemEngine::crash` (engine), `SimData` (data plane); a crash point is any
I/O call of the three; after a crash, every component applies its power-loss model, the stack is
reopened (optionally crashing again during recovery) and checked: the recovered state equals the
model after operation *i*, where *i* is the last operation whose record LSN ≤ the recovered last LSN,
and *i* is at least the last operation acknowledged `local-durable`.

| Transition | Test |
|---|---|
| INIT, first open | `crash_during_init` |
| ALLOC + CREATE/MKDIR | `crash_ids_never_reused` (handle to a lost create never resolves to a new inode) |
| CREATE, MKDIR, UNLINK, RMDIR, SETATTR, WRITE (volatile and durable) | `crash_random_workload` per kind mix |
| RENAME (same dir, cross dir, replace file, replace empty dir, directory move) | `crash_rename_is_atomic` |
| Applier batch (data then engine) | `crash_between_data_and_engine_apply` |
| Lazy commit kept, host data lost | `crash_engine_ahead_of_data` (R-1.5-5) |
| Checkpoint steps 1, 2, 3 | `crash_during_checkpoint` |
| Recovery replay and recovery checkpoint | `crash_during_recovery` |
| Journal, data-plane, engine failure states | `fail_then_reopen_*` |

### 8.4 Rename edge cases (unit and model)

Into itself or a descendant → `InvalidArgument`; over an existing file (file replaced, host file
removed, nlink and sizes per §7.3); directory over an empty directory (replaced); directory over a
non-empty directory → `DirectoryNotEmpty`; file over a directory → `IsADirectory`; directory over a
file → `NotADirectory`; same directory and same name → `Ok` without a record; across directories
(parent link, both parents' nlink and size); destination is an ancestor of the source
(`DirectoryNotEmpty`); source absent → `NotFound`.

### 8.5 G4 evidence for step 1.5

≥ 10 000 simulated crash points over random workloads, crashes during recovery and checkpoints
included, zero lost `local-durable` acknowledgements, zero partial operations; a real `SIGKILL` loop
(≥ 10 000 kills) on the lab VM with `FsDir`, the 1.3c engine and the native plane on the three ext4
disks of R-P-2; fsync-failure injection on journal and data plane; format refusal of `F` and of
payload versions; property test vs the model per OQ-6. Engine power-cut tests stay in 1.6b (R-1.3-4).

## 9. Rulings (to log as R-1.5-n after controller review)

| Id | Decision | Why | Cost if wrong |
|---|---|---|---|
| R-1.5-1 | Schema codecs in `nerofs-metadata::schema`; records, applier, overlay, operations in `nerofs-vfs` | `ARCHITECTURE.md` §6; the applier needs the storage crate | move a module |
| R-1.5-2 | One record per VFS operation, holding post-images; apply is blind | idempotent replay (INV-8) with no precondition logic in recovery; rename atomic | larger records (~100 bytes per touched inode) |
| R-1.5-3 | Write data inside the WRITE record; `MAX_IO` = 8 MiB | §3.1 | double write of data; revisit with 1.7 numbers |
| R-1.5-4 | The write-ahead rule (R-1.3-3) also covers the data plane | a lost volatile record must not survive in a host file | volatile data reaches the host file only after a sync |
| R-1.5-5 | Two cursors: engine from L + 1, data plane from K + 1 (K = last checkpoint, key `K`) | a kept lazy engine commit can be ahead of unsynced host pages | a longer data redo after a crash (bounded by the checkpoint interval) |
| R-1.5-6 | Phase 1 native plane: one host file per inode, named from the id; namespace only in metadata; locator tag for later layouts | no host namespace to reconcile; client names never reach the host | sharing an existing host tree in place needs a new locator (OQ-4) |
| R-1.5-7 | Overlay for logged, unapplied records; readers merge; memory bound with back-pressure | volatile writes visible without engine writes above the durable LSN | memory and merge cost on reads |
| R-1.5-8 | Inode ids reserved in durable blocks of 1 024 | never reuse an id a reader may have seen | one extra fsync per 1 024 creates |
| R-1.5-9 | Namespace ops and setattr always `local-durable`; write chooses; `sync()` added | strict default (§4.2) without an unread config key | none until per-share relaxation is needed |
| R-1.5-10 | Data-plane or engine failure fails the dataset (mutations `ReadOnly`, data reads `Io`) until reopen | cached pages after a failed writeback cannot be trusted (as R-1.2-11) | metadata stays readable, data unavailable until restart |
| R-1.5-11 | Readdir in name byte order; cursor = last name | stable under concurrent change (PC-4); S3 order later | Phase 3 needs a cookie map (OQ-3) |
| R-1.5-12 | The applier checks cheap preconditions (parent exists, dirent absent/present as the record says) and treats a violation as `Corrupt` | turns a logic bug into a refusal instead of silent divergence | a false positive stops a dataset |
| R-1.5-13 | Reference model in `nerofs-vfs` behind `test-util`, independent of production code | A3 needs an oracle that cannot share bugs | duplicated logic to maintain |
| R-1.5-14 | Missing inode id → `Stale`; missing name → `NotFound` | handle semantics (PC-1) | protocol mapping review in Phase 3 |

## 10. Acceptance criteria

1. Schema v1 and every record kind have golden-byte tests; newer or unknown formats refused (INV-9);
   decoders bounded; `vfs_record_decode` fuzz smoke runs in CI.
2. Every operation of §1 behaves as §7 and §7.3 say, including error precedence; no `unwrap` or
   panic on client- or disk-controlled paths.
3. The engine applied LSN and the data plane never include a record above the journal's durable LSN
   (tests on `MemEngine` and `SimData`).
4. Volatile writes are readable before they are durable and applied; `sync()` makes them durable.
5. Recovery follows §5; every row of the crash table has a passing test (§8.3).
6. Failure states of §4.6 hold, including A5 for the journal and the data plane.
7. **G4** evidence of §8.5 recorded in the ledger.
8. Model and VFS agree on ≥ 1 000 proptest sequences in CI (≥ 10 000 per OQ-6).
9. G1 green on the lab VM and on GitHub; `PROTOCOL_COMPATIBILITY.md` and design docs updated where
   this brief fixes a rule (G3 documentation sync).

## 11. Open questions

- **OQ-1** `GroupCommit` has no non-blocking durable-LSN read; `with_journal(|j| Ok(j.durable_lsn()))`
  works but waits for an in-flight fsync. Add `GroupCommit::durable_lsn()` (small change to
  `nerofs-journal`, its own review)?
- **OQ-2** WP-1.4's native-plane API is not known here; §4.5 lists what the adapter must provide
  (notably `sync_dirty` covering directory fsyncs). Gaps go back to WP-1.4.
- **OQ-3** Mapping name cursors to NFS `u64` cookies and verifiers (Phase 3).
- **OQ-4** Owner: Phase 1 Native File Mode does not share an existing host tree in place
  (`ARCHITECTURE.md` §4.1 goal); is a mirrored-namespace locator a Phase 2 item?
- **OQ-5** Host `ENOSPC` at apply time after a `local-durable` acknowledgement fails the dataset
  (data safe in the journal); space admission belongs with quotas (Phase 2).
- **OQ-6** G4 for this step needs the ≥ 10 000-sequence property test, which EXECUTION_PLAN places in
  1.6a: pull it into 1.5 (recommended; the model lands with 1.5a) or evaluate step 1.5's G4 after 1.6a.
- **OQ-7** Directory size = entry count (not 4 096) and the §7.3 time rules: confirm or replace with
  recorded DittoFS/Linux behaviour.
- **OQ-8** Where the semantic profile is persisted (dataset `F` record or share catalog) once
  casefold arrives.
- **OQ-9** Tuning values (`MAX_IO`, block of 1 024 ids, batch size, flush interval, checkpoint
  cadence, pending bound) are starting points for step 1.7.

## 12. Controller resolution of the open questions (2026-11-30)

| OQ | Resolution | Logged as |
|---|---|---|
| OQ-1 | Add `GroupCommit::durable_lsn()`, a non-blocking read of a shadow value updated whenever the durable LSN advances; small change in `nerofs-journal`, reviewed with batch B | R-1.5-15 |
| OQ-2 | The VFS owns the `DataStore` seam of §4.5; the production adapter over WP-1.4's native plane is written after WP-1.4 merges; gaps found then go back to the storage crate as a follow-up WP | R-1.5-16 |
| OQ-3 | Phase 3 (protocol cookies) | — |
| OQ-4 | Phase 1 stores files by inode id (R-1.5-6). Sharing an existing host tree in place (`ARCHITECTURE.md` §4.1 Native File Mode goal) becomes a Phase 2 item with its own locator kind; flagged for owner review | R-1.5-17 |
| OQ-5 | Accepted: `ENOSPC` at apply time fails the dataset; data stays safe in the journal; admission control with quotas in Phase 2 | R-1.5-10 |
| OQ-6 | Pulled into step 1.5: the model and the proptest harness land with batch A/B; CI runs ≥ 1 000 sequences, the lab VM run for step 1.5's G4 uses ≥ 10 000; step 1.6a keeps the A3 report and the long runs | R-1.5-18 |
| OQ-7 | Accepted as written and marked `UNVERIFIED` until the Phase 3 parity cases | — |
| OQ-8 | Decided when the casefold profile arrives (Phase 2) | — |
| OQ-9 | Starting values as written; tuned with step 1.7 data | — |

Work split (parallel, R-P-4): batch **A1** schema codecs (`nerofs-metadata::schema`) and batch
**A2** reference model (`nerofs-vfs::model` + proptest generator) by agents in their own worktrees;
record codec, overlay, applier, recovery and operations by the controller.

## Batch C1 design (VFS core)

Scope: `Vfs` for one dataset with every operation of §1, the mutation path (§4.1), overlay (§4.2),
applier (§4.3), checkpoint (§4.4), failure states (§4.6) and recovery (§5), plus the property test
and the crash tests of §8.2–8.3.

**Modules** (`crates/nerofs-vfs/src/vfs/`): `mod.rs` (`Vfs<E, D, S>`, `VfsOptions`, `Attr`,
`SetAttr`, `DirEntry`, `DirPage`, `WriteReply`, `FailureCause`), `ops.rs` (operations and the
mutation path), `overlay.rs` (`Overlay`, the merged `View` used by every read), `apply.rs`
(precondition checks, engine and data effects of a batch, checkpoint), `applier.rs` (the applier
thread), `recovery.rs` (open and replay), `tests/` (unit, property, crash and real-file tests).
`Vfs` holds an `Arc<Inner>` shared with the applier thread: `Arc<E>` engine, `GroupCommit<D>`,
`Arc<S>` data store, `Arc<dyn Clock>`, the mutation lock (which also guards the id allocator
`{next, limit}`), the overlay (`RwLock`), the sticky failure set and the applier state (`Mutex`:
applied LSN, K, bytes and time since the last checkpoint).

**Threading.** One dedicated applier thread per dataset (`std::thread`), never a storage-pool
worker: it is the only caller of `MetadataEngine::write()` and of data-plane mutations
(R-1.3-2). Protocol threads call the operations; reads run on the caller's thread. In tests the
applier can be run by hand (`ApplierMode::Manual`, feature `test-util`), which makes the order of
all I/O calls deterministic for the crash sweep.

**Lock order** (a thread takes locks only in this order, and never waits for the applier while
holding one): mutation lock → overlay (read for validation, write for insert); the journal's
internal lock is taken only inside `GroupCommit` calls. The applier: applier state → engine write
transaction → data store → overlay write lock (prune). Readers: overlay read lock → engine
snapshot → data store reads. The applier never takes the mutation lock, and a mutator never takes
the applier state, so neither can wait for the other. A mutator that finds the pending bound
exceeded waits *before* taking the mutation lock, and re-checks the bound and the failure state
once it holds it (fix round 1).

**Overlay bound.** Every logged, not yet applied record sits in the overlay: newest pending value
per engine key, pending records per inode (for reads), and the queue for the applier; each record
is held once (`Arc<Record>`). Its size is the sum of the payload lengths. Above
`max_pending_bytes` (256 MiB) mutators wait (back-pressure) and the applier syncs the journal;
above half of it the applier syncs on its own (soft limit). Pruning removes exactly the keys and
data entries of the applied records (no scan of the whole overlay).

**Applier.** A step: if the oldest pending record is older than `flush_interval` or the soft limit
is exceeded, `GroupCommit::sync()`; read `d = durable_lsn()`; take records in `(applied, d]`
(≤ 1 000 records, ≤ 8 MiB); open one engine write transaction; for each record check the
state-dependent preconditions (R-1.5-12) on the transaction and apply its engine effects; then
apply every data effect in LSN order (`Steady`); `set_applied_lsn(last)`; `commit(Lazy)`; then
prune the overlay under its write lock. Data effects come before the commit, so the host is never
behind the engine's lazy state except by a crash, which the K cursor covers (R-1.5-5).

**Checkpoint order** (C = applied LSN): (1) `DataStore::sync_dirty()`, (2) engine transaction
putting `K = C` with `set_applied_lsn(C)` and `commit(Checkpoint)`, (3) `retire_before(C + 1)`.
Why: K = C claims that the host holds every data effect ≤ C durably, so the host sync must come
first; the journal records ≤ C are the only other copy of that state, so they may go only after
both the host data and the engine state containing C are durable. Any other order has a crash
window in which a record needed by replay is gone. Cadence: 64 MiB of applied payload or 30 s
(monotonic clock), after recovery and at `close`.

**Recovery** (§5): read `F`, `L` and `K` from one engine snapshot; open the journal with
`known_durable = L`; refuse `K + 1 < first_lsn`. Pass 1 streams the records from `K + 1` and
builds the removal set R-1.5-19: `removed[id]` = the highest LSN in `(K, last]` of a record that
removes `id` (UNLINK victim, a RENAME's replaced file). Pass 2 streams the records again: data
effects of every record with mode `Recovery` exactly when `removed[id] ≥ lsn` (the removal is this
record or a later one), `Steady` otherwise; for records above `L` the preconditions and engine
effects go into a write transaction that is committed `Lazy` every `recovery_commit_records`
(bounded memory). The removal set holds one entry per removed id in the replayed range, which the
checkpoint cadence bounds. Then INIT on an empty dataset, the final checkpoint unless `K` equals
the last LSN, `next = limit = N`, and the applier starts. With an unknown `ro_compat` bit nothing
is replayed or written: the records from `K + 1` are loaded into the overlay (readers see the full
logged state; the host bytes are replayed in memory on read) and mutations return `ReadOnly`.

**Property test.** The same random operation sequence (`model::generate_op`) runs on `Vfs`
(`MemEngine` + `SimDir` + `SimData`, manual applier, applier steps and checkpoints at random
points so reads see the overlay) and on the model, with one shared `ManualClock` advanced between
operations. Every outcome is compared; the full state (attributes, names, bytes, structure) is
compared every few steps and at the end. The CI default is 1 000 sequences;
`NEROFS_VFS_PROPTEST_CASES` scales it.

**Crash sweep.** Test wrappers around `SimDir`, `MemEngine` and `SimData` share one I/O countdown;
when it reaches zero, that call and every later one fails without touching the simulator, so
"crash just before I/O call n" is exact and reproducible. A run generates a workload, runs it with
a random crash point, then crashes the three simulators (`PowerLoss` or `ProcessKill`), reopens
(optionally crashing again during recovery) and checks: the recovered journal end `R` covers every
operation acknowledged `local-durable`; the state equals the model after the last operation whose
record LSN is ≤ `R`; the engine holds no unreachable inode or dirent; the data plane holds exactly
the live files. `NEROFS_VFS_CRASH_POINTS` scales the number of points. The SIGKILL loop runs the
same comparison with `redb` + `FsDir` + `NativeData`: the parent generates operations with the
model, streams them to a child process that runs them and reports each result, kills it, recovers
and compares (`NEROFS_VFS_KILL_ITERS`, `NEROFS_VFS_KILL_DIR`).

## Batch C1 rulings

Choices the brief left open, decided by the batch C1 implementer (to be confirmed by review).

| Id | What | Why | Cost if wrong |
|---|---|---|---|
| C1-1 | INIT writes the reservation limit 2 (`INIT_LIMIT`): no id is reserved yet, so the first create appends ALLOC(2 + 1024) and syncs it | one rule everywhere (`next = limit = N` after every open, §3.4); ids start at 2 like the model's | one extra fsync at the first create of a dataset |
| C1-2 | Inside an applier batch the preconditions and engine effects go into the open write transaction first, then all data effects, then the lazy commit | a record that violates a precondition never reaches the host; the host is still written before the commit (§4.3 order of data before engine commit kept) | the engine write transaction stays open during data I/O (single writer, so no contention) |
| C1-3 | `read` takes the file length from the host read itself (`off + bytes returned`), never from a separate `size` call | a size read and a data read at different moments can see two different host states while the applier writes; one call gives one state | none known; a missing host file for a live inode without a pending create is `Corrupt` |
| C1-4 | Unknown `ro_compat` bit: no replay and no checkpoint; the records from `K + 1` are loaded into the overlay so reads show the logged state; the open fails with `ReadOnly` if they exceed `max_pending_bytes`. `Journal::open` still repairs a torn journal tail (the journal's own format, not the schema's) | ro_compat forbids writes by an older binary, but readers must not lose acknowledged records | a large unapplied journal cannot be opened read-only; a newer binary must open it |
| C1-5 | A journal error in append or sync is reported as `ReadOnly` (the cause is kept in the message and in `Vfs::failures`) | §7.2 says journal failures are `ReadOnly`; one kind for every mutation after the failure (A5) | callers cannot tell the first failure from later refusals by kind alone |
| C1-6 | If the overlay insert fails after a successful append (only possible through an internal bug), the dataset fails with cause `Precondition` | the logged record could not be shown or applied; continuing would let the views diverge | a bug stops the dataset instead of being hidden |
| C1-7 | A checkpoint is skipped when `K` already equals the applied LSN; no checkpoint runs while the dataset is failed | §4.4 and §5 step 8; nothing new to make durable | none |
| C1-8 | The removal set of R-1.5-19 keeps, per removed id, the highest removing LSN in `(K, last]` (UNLINK victims and replaced files of RENAME); `Recovery` iff `removed[id] >= lsn` | ids are never reused, so "this record or a later one removes the id" is exactly that comparison | memory proportional to the removals in the replay range (bounded by the checkpoint cadence) |
| C1-9 | Back-pressure waits before the mutation lock; under the lock the bound (and the failure state) is checked again, and the mutator drops the lock and waits again if it is still exceeded (Minor-1, Minor-4). With the hand-driven applier (tests) the waiting mutator runs applier steps itself and proceeds when nothing more can be applied | waiting under the mutation lock would block every other mutator; the re-check closes the window between the wait and the lock; the manual mode has no thread to wait for | the bound is exceeded by at most the records of one mutation (an ALLOC and one record, ≤ 8 MiB + 122 bytes of payload plus the 9-byte ALLOC payload) |
| C1-10 | Directory emptiness (rmdir, rename over a directory, and the applier's precondition) is decided by the dirent range, not by the directory's size field | the entries are the truth; the size is derived from them | one range read of one key per check |
| C1-11 | The ALLOC precondition accepts a limit equal to the current one (monotonic, not strictly increasing) | the brief asks for "never moves backwards" | none |
| C1-12 | The applier thread wakes on a signal or every 10 ms of real time; the flush interval and the checkpoint interval are measured on `Clock::monotonic` | a test clock can drive both intervals; the tick only bounds the reaction time | up to 10 ms extra delay for a volatile flush |
| C1-13 | `Vfs::close` is the clean shutdown (sync, apply everything, checkpoint); dropping a `Vfs` stops the applier thread without a checkpoint | the next open replays from `K + 1` either way; a destructor should not do fallible I/O | a dropped dataset replays more on the next open |
| C1-14 | Recovery decodes every record from `K + 1`, also those ≤ `L` whose engine effects are not reapplied | a record that no longer decodes is damage that must stop the open, wherever it is | none |
| C1-15 | `ApplierMode::Manual`, `Vfs::apply_pending` and `Vfs::next_inode_id` exist only with feature `test-util` (crate-graph check, R-1.1-6); `Vfs::checkpoint` is public in production | deterministic simulation needs a hand-driven applier; a production build has only the thread | none |
| C1-16 | The crash sweep's countdown fails a call before it reaches the simulator (a crash between two calls); torn writes and partial persistence come from the `SimDir` and `SimData` power-loss models, and the engine always crashes with `MemEngine::crash` (any commit at or after its last checkpoint), also for a process kill | exact, reproducible crash points; the harshest engine model is the safest | a crash inside one call is not modelled beyond what the simulators' power-loss models already cover |
| C1-17 | `MAX_IO` has one definition, `record::MAX_IO`; `data::MAX_IO` re-exports it; the model keeps its own `u32` for independence (R-1.5-13), pinned by the test `max_io_has_one_value_everywhere` | brief item 7 | none |
| C1-18 | `NativeData::remove` of a directory at a data-file name is `Corrupt` (does not fail the store), as every other non-regular data file | review leftover; damage is not a host fault | none |

### Batch C1 rulings, fix round 1 (G2 reviews of 48f0ec0)

| Id | What | Why | Cost if wrong |
|---|---|---|---|
| C1-19 | Read-only open (`ro_compat`, controller ruling): host bytes that a record in `(K, end]` changes are served only through the overlay built from that range. Every such record is in the overlay, and `read` replays the inode's pending data operations over the host bytes (as recovery would on disk), so a stale host page or size left by a power loss is overwritten in the result; bytes no record touches are host state at K, which the checkpoint made durable. The alternative (`Io` for those inodes) was not needed | the overlay replay already exists for steady state and has the INV-3 rule (unknown bytes are `Corrupt`, never zero) | reads of a large unapplied range cost one replay per read; the open fails if the range exceeds `max_pending_bytes` (C1-4) |
| C1-20 | R-1.5-23 as implemented: the applier thread body runs under `catch_unwind` with an exit guard; a panic, a poisoned lock, an error that the apply path did not record, or any exit without a stop request fails the dataset with cause `Engine`; the thread then ends and is not restarted. `wait_for_room` re-checks the failure state on every 10 ms wake-up, and waiters for a thread-run checkpoint return `ReadOnly` once the thread has ended A poisoned overlay lock (a panic while a writer held it) also fails the dataset (cause `Engine`) but the overlay is still read through `into_inner()`, so metadata reads stay served as §4.6 requires; this is safe because `insert` changes the maps only after every fallible step and `prune` runs after the engine commit, so a stopped writer leaves only states whose values are all in the engine; `log` re-checks the failure state, so nothing more is logged | a dead applier must never leave mutators waiting for room that will not come, nor make metadata unreadable | the dataset needs a reopen after any applier bug, even a transient one |
| C1-21 | With the applier thread, `checkpoint()` and `close()` post a request to the thread and wait for its result; only the hand-driven applier and the read-only mode run them on the caller's thread. Recovery (before the thread starts) still runs on the opening thread | Minor-6: data-plane mutations and syncs stay on the dedicated applier thread; no public call may come from a storage-pool worker | a caller of `checkpoint()` waits up to one applier tick (10 ms) longer |
| C1-22 | `Vfs::stats()` reports checkpoints and retired segments since open, not counting the checkpoint at the end of recovery | the SIGKILL loop must prove that kills land in checkpoints and retirements (I-3); also an operator signal | none |
| C1-23 | Recovery pass 1 checks the stamp and the dataset id of a replayed INIT when the engine is empty (Minor-2): an unknown `ro_compat` bit takes the read-only path (C1-4, C1-19), a foreign dataset is `Corrupt`; both before anything is written. Pass 2 checks every record's preconditions before its data effects (Minor-5), the order of the applier (C1-2) | a dataset that could only be opened read-only must not be initialised by replay; a violating record must not touch the host | none |
| C1-24 | The SIGKILL loop uses 16 KiB segments, checkpoints every 16 KiB of applied payload or 100 ms, and asserts that the children ran checkpoints and retired segments; one run uses one disk, so the lab evidence on the three ext4 disks is three runs (command in `src/vfs/tests/real.rs`) | I-3, M-5 | the loop is slower per operation than with production settings |
