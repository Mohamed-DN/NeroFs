# Review: manifests larger than one metadata value

Object data plane only. The server does not offer it yet.

**Defect.** A manifest was one metadata value, at most 16 MiB: about 207 000 chunk extents. The write
that went over it was acknowledged, the next checkpoint failed the dataset, and so did every later
open, which replays the same write. Test: `object_manifest_larger_than_one_metadata_value`; without
the fix it stops at the open with "metadata value is 16777631 bytes; the limit is 16777216".

**Fix.** Pieces of 16 MiB under `M ‖ ino ‖ offset`, written in the checkpoint transaction and joined at
open. No extent count of its own makes a manifest unreadable. From 2^20 extents on, a file takes no more edits
(`FileTooLarge`, before the edit is logged). A dataset that was stuck opens again.

**Independent review:** approved for data safety, no Critical finding. It tried sizes around each
multiple of the limit on both engines and about 40 kinds of damage to the pieces. A second
round approved the changes made after the first.

| # | Finding | Answer |
|---|---|---|
| I-1 | Each edit hashes and checks the whole manifest. With the first limit, 2^22 extents, 60 edits took 48.8 s to replay in the reviewer's container | Hash and check once per file and checkpoint; limit lowered to 2^20. 60 edits at the new limit then took 6.7 s there. Edits still walk the whole list, so by extrapolation a full checkpoint interval of one-byte writes to such a file (about 27 900) needs about 48 minutes at open. The carve rewrite that follows removes that and is needed before object mode is offered |
| M-1 | A file at the limit, truncated and written again, was refused until the next checkpoint | Only extents inside the current size count. If the file grows past its old pieces before the next checkpoint, they count again and a write can be refused until then |
| M-2 | The limit also bounds ordinary files, since adjacent writes are not joined | Stated in `STORAGE_ENGINE_DESIGN.md` and at the constant; joining them is the next change |
| M-3 | Wrong comment about the growth per edit | Corrected |
| M-4 | An older binary refuses such a dataset with `Corrupt`, not `UnsupportedFormat` | Accepted, it fails closed. For the release notes |
| M-5 | Stale backlog note in `WP-2.5b.md` | Updated |

**Already on main, open:**

- a full local tier can still refuse the next open; storage quotas (WP-2.5a) own this;
- each failed open of a stuck encrypted dataset leaves one more unused pack. The first open with this
  fix may need more local capacity. For the release notes.

**Runs (cloud container, not the lab):** `cargo test --workspace --locked`: 1008 passed, 0 failed, 1 ignored.
Clippy with warnings denied: clean.

**Note, 2026-12-23 (WP-2.2c).** Pieces are now 1 MiB − 8 KiB, because the space admission has to charge what one database
value really takes. Values written in pieces of 16 MiB are read and replaced at the next change. Edits find their
place by binary search instead of walking the list, so the 48 minutes above no longer apply; the measurements are in
`wp-2.2c-g2.md`.
