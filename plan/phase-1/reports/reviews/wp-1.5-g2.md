# WP-1.5 G2 review record (VFS batches)

Reviewers: independent agents that did not write the code (Opus-class for `integrity` batches,
Sonnet-class for the reference model). One section per batch; rounds in order.

## A1 — metadata schema codecs (`nerofs-metadata::schema`), tag `integrity`

- Round 1 (48eb4cb): Spec ✅ (every offset, length and prefix of §2 checked), Integrity ❌.
  Important: `FormatRecord::decode` checked the length before the stamp (a longer v2 `F` value
  would read as `Corrupt`, not `UnsupportedFormat`, INV-9); `InodeRecord::encode` accepted any mode
  (a durable record that later fails to decode would block recovery). Minor: fixed-offset encode,
  `parse_dirent_key` name rules, type/locator pairing.
- Round 2 (1b1d645): all fixed; new Important — `file_type` and `locator` as separate fields
  re-opened the "encodes but does not decode" trap. Ruling: the locator follows from the type.
  The implementer's choice that an unknown `ro_compat` bit at the exact v1 length gives read-only
  access was judged correct (R-1.1-7); a future writer that lengthens `F` must set an incompat bit.
- Round 3 (a2fc988): Fixed. Spec ✅ Integrity ✅ Quality ✅. **Accepted.**

## A2 — reference model (`nerofs-vfs::model`)

- Round 1 (fbb9235, 58252e4): Spec ✅ (every §7.2 row and order, every §7.3 effect, every §8.4
  rename case, ids never reused); Oracle ✅ with one Important gap — the generator could reach the
  model-only 256 MiB cap where a correct VFS succeeds. Implementer rulings 1–12 on brief
  ambiguities accepted.
- Round 2 (ac2f813): generator never reaches the cap (`Outcome::ModelLimit`, 2 000 × 50 test);
  more coverage (`RemoteDurable`, writes over `MAX_IO`, ancestor-destination renames); invariants
  for mode and btime. Spec ✅ Oracle ✅ Quality ✅. **Accepted.** Constraints for 1.6a: monotonic
  `ManualClock`; compare new inode ids; model has no restart notion.

## B2 — data seam and `SimData` (`nerofs-vfs::data`), tag `integrity`

- Round 1 (13825ed): Spec ✅, crash model at least as strict as ext4 `data=ordered`, Integrity ❌:
  Recovery mode recreated any missing file, so a lost synced file would be zero-filled (INV-3).
  Ruling R-1.5-19. Minor F2–F7 (contract docs, gap marking, remove-then-create as a new inode,
  more fault tests, adapter notes, `remove` in Steady mode).
- Round 2 (46faae1): all fixed; "at or after" is the correct Recovery boundary. Spec ✅
  Integrity ✅ Quality ✅. **Accepted.** Doc wording fixed by the controller (20c47fb); known
  narrowing: remove → create → remove gives two crash outcomes, not three (harmless for replay).

## B1 — journal record codec (`nerofs-vfs::record`), tag `integrity`

- Round 1 (9c7b1a7): Spec ❌ (RENAME and SETATTR layouts differed from §3.2, undocumented),
  Integrity ❌: decode accepted records whose effects would corrupt the schema — same-dir flag not
  checked against the ids, SETATTR size with two sources of truth, opaque inode bytes with no type
  cross-checks, no checks of id relations, limits below 2, unchecked INIT stamp. Replay
  idempotency and post-image property confirmed. Rulings R-1.5-20 (layout) and R-1.5-21 (decode
  owns stateless structural checks, the applier owns state-dependent ones).

## D — native `DataStore` adapter (`nerofs-vfs::data_native`), tags `integrity`, `security`

- Round 1 (caa3bd9): Spec ✅ Security ✅ (names only from ids, modes 0700/0600, everything through
  the confined plane) Quality ✅, Integrity ❌: directory entries created by a previous process were
  never fsynced after a replay, so a later power loss could drop a synced file's entry (or bring
  back a removed one). Ruling R-1.5-22. Minor: host `EINVAL`/`EFBIG` did not fail the store; reads
  unbounded (cap `MAX_IO`); doc; copy and lock notes. Deviations accepted: low-byte shards, local
  flag plus plane latch, real host faults in tests, no 1 GiB cap, kept descriptors with an internal
  sync at 512 (safe under R-1.3-3: it only makes already-applied durable records durable earlier).
- Round 2 (8243f8e): all Fixed. Spec ✅ Integrity ✅ Security ✅ Quality ✅. **Accepted.** Open
  Minor: a directory at a data-file name fails the store on `remove` (`IsADirectory`) instead of
  `Corrupt`; `data::MAX_IO` duplicates `model::MAX_IO` (single source in batch C).
- Round 2 (608f01a): F1–F7 and both spec gaps Fixed; §3.2 amended (R-1.5-20, R-1.5-21). Spec ✅
  Integrity ✅ Quality ✅. **Accepted** and merged (2ab6855); integration branch green on the dev VM
  (308 tests, clippy, fmt, crate graph). Follow-up Minor commit in progress: unknown inode version →
  `UnsupportedFormat`; WRITE image size bound; CREATE/MKDIR child size 0 and MKDIR nlink 2;
  stateless parent-link checks moved into decode; `INODE_RECORD_LEN` constant.

## C1 — VFS core (`nerofs-vfs::vfs`), tag `integrity` — two reviewers (production code; tests)

- Round 1 (888fe1b..48f0ec0). Production: Spec ✅ Integrity ✅ Quality ✅ — write-ahead, append and
  publish race, overlay read order and INV-3 rebuild, checkpoint order, recovery cursors, the
  R-1.5-19 removal set, id allocation, failure bits and INV-1 verified; Important-1: an applier
  panic or poisoned lock did not fail the dataset and could hang mutators (R-1.5-23); Minor-1…8;
  read-only open could serve stale host bytes after a power loss (ruling, C1-19). Tests: §8.3 ✅,
  Oracle ❌ — host bytes and sizes not checked after recovery, id reuse checked in one scenario,
  SIGKILL loop almost never killed during a checkpoint, late acknowledgements ignored,
  `known_durable` untested (I-1…I-5, M-1…M-5).
- Round 2 (1fdc5e6..2cbee29): every finding Fixed. Production Spec ✅ Integrity ✅ Quality ✅; tests
  §8.3 ✅ Oracle ✅. Mutation checks: a no-op host truncate fails 10 tests, id reuse fails 13.
- Round 3 (ad19523, reviewed by the controller): a differing result after the crash point must be
  an error; a poisoned overlay fails the dataset but metadata reads are still served (C1-20).
  **Accepted.**
