# ADR-0016: Metadata Snapshots by Before-Image Rows

- Status: Proposed (2026-12-22, `WP-2.5c`)
- Deciders: owner (pending), integrity review (G2, pending)
- Phase: 2
- Related: ADR-0005 (journal), ADR-0014 (erase domains), `I-01`, `I-14`, `plan/phase-2/WP-2.5c.md`

## Context

A dataset needs snapshots that are cheap to create, can be deleted in any order, survive crashes and
work on every metadata engine. File data is already immutable: chunks are addressed by content and
GC keeps what a manifest references. Only the metadata rows change in place. On encrypted datasets
those rows are sealed with their own key as associated data, and an erase domain's key may be gone.

## Options considered

1. **Before-image rows**: the first change of a row after a snapshot copies its old bytes to a new
   key prefix. Create is O(1); a first change costs one extra row; reading a snapshot probes newer
   epochs.
2. **Full copy of the metadata per snapshot**: simple, but create is O(files).
3. **redb persistent savepoints**: O(1) and no extra code, but tied to one engine; restoring one
   invalidates all later ones, and freed pages stay allocated while it lives.
4. **An epoch in every key**: O(1), but changes every existing key and turns each read into a range
   scan.

## Decision

Option 1.

1. Old rows are stored verbatim under `H ‖ snapshot_id ‖ original_key`, for the prefixes `I`, `D`, `R`,
   `C`, `X`, `A`, `M` and `Z`. They are never sealed again, so no operation on them needs a domain key.
2. The snapshot id is the LSN of its create record. A create is always the first record after a
   checkpoint, so its replay is deterministic.
3. Every write of a protected prefix goes through one wrapper (`nerofs_metadata::cow::CowTxn`). The
   format flag `RO_COMPAT_SNAPSHOTS` keeps binaries without it from writing. A binary may declare that
   flag as known only when all its writers use the wrapper.
4. Delete hands rows to the previous snapshot or drops them, in small idempotent steps that are not
   journaled. Snapshots being deleted keep taking part in all rules until their last row is gone.
5. Restore is offline and dataset-wide, goes through the same wrapper, keeps newer snapshots and is
   finished at open after a crash. Inode ids are never reused.
6. The reported `change` attribute and the directory cookie verifier include a restore epoch, so that a
   client cache cannot be valid again by accident after a restore.
7. The Merkle root covers the stored bytes, per inode, then per erase domain, then per dataset. The
   exact hash inputs are in the module documentation of `nerofs_metadata::snapshot_root`.

## Consequences

- With no snapshot, writes pay no extra read. With one, a change costs at least one extra lookup, and
  the first change of a row one extra write. A large file's manifest is copied whole, once per
  snapshot in which it changes.
- The cost of reading an old snapshot grows with the number of newer ones; the limit of 256 snapshots
  bounds it.
- A write that bypasses the wrapper corrupts the past without an error. A guard test and mutation
  tests cover this.
- Metadata that was lost or is older than a snapshot or restore in the journal cannot be rebuilt from the
  journal. Open refuses it, because the rebuilt snapshot could lack content.
- The root detects damage. It does not prove authenticity against someone who can rewrite the engine.
- Reconsider if WP-2.6 measures a write cost with one snapshot that users would notice, or if
  manifests become chunked, which would remove the whole-manifest copy.

## Acceptance criteria

`plan/phase-2/WP-2.5c.md` §12. Not met yet: the tests have run in a cloud
container only, not on the lab gate, and this ADR is still a proposal.
