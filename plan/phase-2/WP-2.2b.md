# WP-2.2b — GC, reconcile, orphan reclaim, compaction, and dataset purge

- Step: 2.2 (`plan/phase-2/PHASE-2-PLAN.md` §2.2b)
- Branch: `wp-2.2b-gc-compaction`
- Tags: `integrity`, `security`
- Gates: G1, G2 (independent integrity review), G3, **G4**
- Owner rulings bound here: `T-O6`, `T-P5`, `T-C1`, `T-C2`, `INV-5`, `INV-6`, `INV-7`, `TM-MC-04`, `TM-XT-02`

## 1. Goal

Implement crash-safe garbage collection, reconciliation, orphan reclamation, pack compaction, and
full dataset purge for Virtual Object Mode datasets:

1. **Mark-and-sweep keyed by object identity (`pack_id` + `ChunkAddress`)** with explicit holds for:
   - live committed manifests,
   - open-unlinked files (`WP-2.4a` hook via `GcHolds::add_open_unlinked`),
   - snapshots (`WP-2.5c` hook via `GcHolds::add_snapshot`),
   - in-flight carves (`CarveHoldGuard`) and drains (`DrainHoldGuard`).
2. **Grace period (`T-O6`, `DEFAULT_GC_GRACE = 3600 s`)** driven strictly by `Clock::monotonic()`.
   Tracking state is in-memory only, so a restart conservatively resets every dead candidate's
   grace timer (never shortens grace across a crash).
3. **Per-remote serialization** via a shared `Arc<Mutex<()>>` (`remote_op_lock`) acquired beneath
   `drain_lock` and above VFS `mutation`/applier locks.
4. **Copy-before-delete compaction (`INV-5`, `INV-6`, `INV-7`)**:
   - Reads and BLAKE3-verifies every live chunk from fragmented source packs.
   - Writes, `sync_pack`, and `sync_dir` the replacement pack `P_new` strictly before removing any
     source pack.
   - When attached to a remote tier and any source pack is committed remotely, uploads and `INV-5`
     verifies `P_new`, commits `Record::RemoteGc` (`0x0171`), and checkpoints **before** issuing
     remote deletes for the superseded packs.
5. **Reconcile & orphan reclaim**:
   - Lists `packs/<dataset_hex_32>/` on the remote store.
   - Classifies objects into `orphans` (valid dataset `NFRO` key not in `O`, reclaimed after grace
     up to `max_orphan_reclaim_per_pass`), `missing_committed_packs` (in `O` but missing remotely —
     surfaced explicitly, never silently deleted), and `unrecognized_keys` (left untouched).
6. **Dataset purge (`BACKLOG.md` §3 parity)**:
   - Purges remote objects first (returns `Unavailable` without wiping local state if offline),
     then local packs, journal segments, and metadata KV entries (`TM-XT-02`: isolated to one
     dataset).

## 2. Frozen wire layout — `KIND_REMOTE_GC = 0x0171`

- Lives in reserved range `0x0170..=0x017F` (`PHASE-2-PLAN.md` §6 rule 1).
- Outer v3 header uses `(default_domain, KeyEpoch::INITIAL)`.
- Payload body (wrapped in `NFMV` under `K_ds.metadata` on encrypted datasets):
  `added_count(u32) | [len(u32) | RemotePackMeta_bytes]* | removed_count(u32) | [pack_id(u64)]*`.
- Strict decode invariants:
  - `added_count <= MAX_REMOTE_COMMIT_PACKS` (4096)
  - `removed_count <= MAX_REMOTE_GC_REMOVED` (4096)
  - `added_count + removed_count > 0`
  - `removed_pack_ids` strictly sorted ascending with no duplicates
  - no duplicate `pack_id` in `added_packs`
  - no `pack_id` appearing in both `added_packs` and `removed_pack_ids`
  - zero trailing bytes.
- Preconditions in `check_preconditions`:
  - dataset initialized (`F` present),
  - any `added` pack already in `O` must match `pack_hash`, `pack_len`, and `etag`,
  - every `removed` pack id must currently exist in `O`.
- Engine effects: `PutRemotePack` for each added pack, `DeleteRemotePack` for each removed pack id.
  Zero data-plane effects during apply; `RemoteCatalog` updates strictly post-commit via
  `DataStore::apply_remote_gc`.

## 3. Lock ordering

`drain_lock` → `remote_op_lock` → VFS `mutation`/applier → `ObjectData::state` → `LocalTier::state`.

## 4. Acceptance criteria

1. `gc_never_deletes_referenced_t_p5`: 10,000 sequences (release) of randomized writes, overwrites,
   truncates, unlinks, renames, checkpoints, drains, holds, clock advances, and GC passes with full
   byte-for-byte readback and verified space reclamation.
2. `gc_crash_during_mark_sweep_and_compaction_t_c1`: 10,000 simulated crash points (release) with
   `>= 1,000` points having `Record::RemoteGc` in flight; zero reachable objects lost (`INV-7`).
3. `gc_sigkill_1000_cycles_on_ext4` (`T-C2`): 1,000 real `SIGKILL` cycles on ext4 (`RedbEngine` +
   `FsDir` + `FsPackBackend` + encrypted `ObjectData`) with compaction and GC active.
4. Grace period (`T-O6`) verified under `ManualClock`; every hold verified individually; reconcile
   and orphan reclaim verified; dataset purge verified with sibling isolation (`TM-XT-02`).
5. Independent G2 integrity review completed and all Critical/Important findings fixed.
