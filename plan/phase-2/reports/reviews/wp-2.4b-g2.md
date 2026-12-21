# WP-2.4b — Independent G2 Review (Integrity & Security)

- Branch: `wp-2.4b-semantic-profiles`
- Reviewer subagent: `489b56d8-078e-41fb-a55f-f705c1a2f5b4`
- Scope: `docs/adr/0015-unicode-casefolding.md`, `plan/phase-2/WP-2.4b.md`,
  `crates/nerofs-metadata/{Cargo.toml,src/profile.rs,src/lib.rs,src/schema_crypto.rs,src/schema.rs}`,
  `crates/nerofs-vfs/src/{record.rs,vfs/{mod,ops,ext,overlay,apply,recovery,profile}.rs,vfs/tests/wp24b.rs}`,
  `fuzz/{Cargo.toml,fuzz_targets/name_rules.rs}`.
- Initial verdict: **CHANGES REQUIRED** (2 Critical, 5 Important, 6 Minor).
- Final disposition: **All 2 Critical, 5 Important, and 6 Minor findings fixed before lab verification.**

## Findings & Resolutions

| ID | Severity | Location | Finding | Resolution |
| --- | --- | --- | --- | --- |
| C-1 | Critical | `crates/nerofs-vfs/src/record.rs:1834-1854` | Missing `match record { ... }` wrapper around `Record::Init` / `Record::SetProfile` arms in `encode`. | Wrapped match arms properly in `match record { ... }`. |
| C-2 | Critical | `crates/nerofs-metadata/Cargo.toml`, `Cargo.lock`, `src/profile.rs`, `ADR-0015`, `WP-2.4b.md` | `Cargo.lock` already pins `icu_*` at `2.4.0` (Unicode 18.0), while `Cargo.toml` used loose `"2"` and docs/constant claimed Unicode 16.0 (`1600`). | Pinned `icu_casemap = "=2.4.0"` and `icu_normalizer = "=2.4.0"`; updated `UNICODE_CASEFOLD_VERSION = 1800`, golden bytes (`[1, 2, 0x07, 0x08, 0, 0, 0, 0]`), `ADR-0015`, and `WP-2.4b.md` to Unicode 18.0. |
| I-1 | Important | `crates/nerofs-vfs/src/vfs/ops.rs:1616-1622` | Hard-link same-inode rename `"Foo" -> "BAR"` (when `"Foo"` and `"bar"` share an inode in `mixed`) triggered `case_only_rename = true` and failed `apply` precondition. | Required `*dst_stored == src_stored` in `case_only_rename` so cross-link same-inode renames stay POSIX no-ops. |
| I-2 | Important | `crates/nerofs-vfs/src/vfs/profile.rs:278-334` | `switch_profile` checked `from == target` outside the mutation lock, released the lock before `make_durable()`/`run_checkpoint(true)`, and stored `Inner.profile` before apply/checkpoint succeeded. | Acquired `self.begin()?` before `from == target` and held the mutation lock across flush, checkpoint, preflight, `log`, `make_durable()`, and `run_checkpoint(true)` (acyclic: applier never locks `mutation`); updated `Inner.profile` only after `run_checkpoint(true)` returns `Ok(())`. |
| I-3 | Important | `crates/nerofs-vfs/src/vfs/apply.rs:158-172` | `Record::SetProfile` precondition did not compare immutable `FormatRecord` fields (`dataset`, `default_domain`, `stamp.version`, `stamp.ro_compat`, non-casefold `stamp.incompat` bits) against stored `F`. | Decoded stored `FormatRecord` and asserted equality on all immutable fields. |
| I-4 | Important | `crates/nerofs-vfs/src/vfs/recovery.rs:832-876` | `open_read_only` initialized `casefold` from `start.profile` rather than post-replay state, ignored `RebuildCasefoldIndex`, and stored `start.profile` instead of final `active_profile`. | Kept `kvs` empty for `rec.lsn <= start.applied` (already in engine; preserves `data_ops`), handled `SetProfile` + `rebuild_casefold_kvs` for `rec.lsn > start.applied`, and stored final `active_profile` in `Inner.profile`. |
| I-5 | Important | `crates/nerofs-vfs/src/vfs/recovery.rs:138-161, 572-619` | `read_start` decoded/decrypted key `G` before `Vfs::open` verified encryption mode, dataset ID, and default domain (returning `Corrupt` instead of `InvalidConfig`). | Returned raw `profile_bytes` from `read_start` and decoded/decrypted `G` via `decode_start_profile` after encryption-mode, dataset, and domain checks in `Vfs::open`. |
| M-1 | Minor | `crates/nerofs-vfs/src/vfs/profile.rs:80-137` | `lookup_smb_compat` split exact lookup and fallback scan across two `with_view` snapshots and returned `InvalidArgument` on non-UTF-8 lookups. | Unified exact lookup (including `.` and `..`) and fallback scan into a single `with_view`, returning `NotFound` for non-UTF-8 input. |
| M-2 | Minor | `crates/nerofs-metadata/src/profile.rs:243-256` | `is_windows_reserved_device` missed trailing spaces before extension, `CONIN$`/`CONOUT$`, and superscript `COM`/`LPT` digits (`¹`, `²`, `³`). | Added `.trim_end_matches(' ')`, `CONIN$`/`CONOUT$`, and char-based check for `'1'..='9' \| '\u{00B9}' \| '\u{00B2}' \| '\u{00B3}'`. |
| M-3 | Minor | `crates/nerofs-vfs/src/vfs/apply.rs:407-461` | `CasefoldRename` precondition did not assert destination spelling absent and casefold index `C` pointing to `replaced_name`. | Added both assertions in `check_preconditions`. |
| M-4 | Minor | `crates/nerofs-metadata/src/profile.rs:260-279` | Non-empty precondition on `is_smb_representable` was undocumented. | Documented non-empty precondition in doc comment. |
| M-5 | Minor | `crates/nerofs-metadata/src/profile.rs:284-314` | Pre-existing `U+F0xx` collision limitation and 8-character scope on `smb_map_private_use` / `smb_unmap_private_use` were undocumented. | Documented both limitations in doc comments. |
| M-6 | Minor | `crates/nerofs-vfs/src/vfs/tests/wp24b.rs` | Missing regression tests for non-canonical `src_name` case-only rename, hard-link same-inode rename in `mixed`, `CON .txt`/`CONIN$`/`COM²`, non-UTF-8 `lookup_smb_compat`, tampered `SetProfile` `FormatRecord`, and missing-key encrypted open with key `G`. | Added `wp24b_g2_regressions` covering all listed cases. |
