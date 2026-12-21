# WP-2.4b — Semantic profiles, casefold/NFD index, and name rules

- Step: 2.4b (`plan/phase-2/PHASE-2-PLAN.md` §2.4b)
- Branch: `wp-2.4b-semantic-profiles`
- Tags: `integrity`, `security`, `semantics`
- Gates: G1, G2 (independent integrity & security review), G3, G4, G5
- Rules bound here: `PC-10..PC-16`, `PC-88`, `TM-PT-05`, `ADR-0006`, `ADR-0015` (`Q2-17`, `Q2-18`)

## 1. Scope

1. **Profiles at VFS level (`Q2-17`)**: `Posix`, `Windows`, `Mixed` (`object` deferred to Phase 5).
   Stored durably in metadata key `G` (`ProfileRecord`) and mirrored in format flag
   `INCOMPAT_CASEFOLD_INDEX = 1 << 2`.
2. **Unicode 18.0 casefold/NFD index (`ADR-0015`, `PC-11`, `PC-12`, `PC-13`)**:
   - `fold_name_key(s)` = `NFD(simple_fold(NFD(s)))` using ICU4X `icu_casemap = "=2.4.0"` +
     `icu_normalizer = "=2.4.0"` (`UNICODE_CASEFOLD_VERSION = 1800`).
   - Index key `C ‖ parent ‖ folded` (plain) or `C ‖ parent ‖ BLAKE3-keyed(K_d.name, folded)` (encrypted).
   - Index value = exact stored spelling (plain) or `NFDV`-sealed via `seal_domain_name` (encrypted).
3. **Name validation & SMB helpers (`PC-10`, `PC-15`, `PC-16`)**:
   - `validate_utf16_name` rejects unpaired surrogates, NUL, `/`, empty, > 255 UTF-8 bytes.
   - `is_smb_representable` checks UTF-8, control chars `0x00..=0x1F`, `\ : * ? " < > |`, trailing
     space/dot, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
   - Reversible PUA mapping (`smb_map_private_use` / `smb_unmap_private_use`).
   - `Windows` profile rejects Windows-illegal names on create/rename/link/mknod; `Posix`/`Mixed`
     keep them and report them via predicates.
   - `Vfs::lookup_smb_compat` implements `PC-15` (exact match first, else unique casefold match,
     else `NotFound`).
4. **Profile switch preflight & atomic migration (`PC-14`, `PC-88`)**:
   - `Vfs::preflight_profile_switch` reports casefold collisions, non-UTF-8 names, and
     Windows-illegal names.
   - `Vfs::switch_profile` refuses when blockers exist, otherwise logs `Record::SetProfile`
     (`0x0120`) and rebuilds/clears prefix `C` inside the write transaction.
5. **Cross-case replacing rename (`KIND_CASEFOLD_RENAME = 0x0121`)**:
   - Atomically removes the old spelling's `D`/`R`/`C` keys and inserts the new spelling's keys
     when renaming `a` onto existing `B` (different spelling, same fold key) in `Windows`/`Mixed`.

## 2. Frozen wire layouts (`0x0120..=0x0121`, key `G`)

- `PREFIX_PROFILE = b'G'`: `version(1)=1 | profile(1) | unicode_version(u16 BE) | reserved(4)=0` (8 bytes).
- `INCOMPAT_CASEFOLD_INDEX = 1 << 2` in `FormatRecord.stamp.incompat`.
- `KIND_SET_PROFILE = 0x0120`: `profile(1) | unicode_version(u16 BE) | format(58 bytes)`.
- `KIND_CASEFOLD_RENAME = 0x0121`: `Rename` fields + `replaced_name` (`put_name_wire`).

## 3. Acceptance criteria

1. Tests pass for `PC-10..PC-16`, `PC-88`, `prop_casefold_idempotent` (10,000+ strings),
   `sec_unicode_collision` (`TM-PT-05`), zero-plaintext scan of encrypted `C` keys/values, and
   crash-point tests across create, case-only rename, cross-case replace rename, and profile switch
   on both `SimData` and `ObjectData`.
2. Fuzz target `name_rules` passes 60 s smoke with 0 crashes; `vfs_record_v2_decode` passes 60 s
   smoke with 0 crashes.
3. Independent G2 review completed with all Critical/Important findings fixed.
