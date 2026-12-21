# ADR-0015: Unicode Normalization and Simple Case Folding for Semantic Profiles

- Status: Accepted (2026-12-21, `WP-2.4b`, resolves `Q2-18`)
- Phase: 2
- Related: ADR-0006 (semantic profiles), ADR-0014 (encrypted names), `PC-10..PC-16`, `PC-88`, `TM-PT-05`

## Context

`windows` and `mixed` semantic profiles require case-insensitive, case-preserving directory lookups
and collision detection without O(n) directory scans (`PROTOCOL_COMPATIBILITY.md` §3 L2, §4.1).
MacOS clients frequently send NFD names while Linux and Windows clients send NFC names (`PC-12`).
Changing the Unicode version or case-folding rules on an existing dataset changes its collision key
and silently breaks existing index lookups (`C` prefix).

## Decision

1. **Crate choice:** Use ICU4X **`icu_casemap` `=2.4.0`** and **`icu_normalizer` `=2.4.0`**
   (`Unicode-3.0` license, already allowed in `deny.toml`) in `nerofs-metadata`, matching the
   `icu_*` `2.4.0` crates already present in `Cargo.lock` so zero duplicate Unicode tables enter the
   dependency graph. Both crates ship compiled static data with zero runtime filesystem or
   environment I/O and zero `unsafe` in NeroFS code.
2. **Pinned Unicode version:** Pin **Unicode 18.0** (`UNICODE_CASEFOLD_VERSION = 1800`, shipped by
   ICU4X `2.4.0`), recorded in metadata key `G` (`ProfileRecord`). Opening a dataset whose stored
   `unicode_version` differs fails closed with `ErrorKind::UnsupportedFormat`.
3. **Canonical fold function (`fold_name_key`):**
   - Pass 1: NFD decomposition (`DecomposingNormalizer::new_nfd()`).
   - Pass 2: Unicode simple case folding (`CaseMapper::new().simple_fold(ch)`, `CaseFolding.txt`
     statuses `C + S`, 1-to-1 code point mapping).
   - Pass 3: NFD decomposition again to guarantee strict idempotence
     (`fold_name_key(fold_name_key(s)) == fold_name_key(s)`) even where simple folding interacts
     with canonical combining classes.
4. **Encrypted compatibility:** On encrypted datasets (`ADR-0014` D6), the casefold index key is
   `C ‖ parent ‖ BLAKE3-keyed(K_d.name, fold_name_key(name))`, and its value is the exact stored
   spelling `NFDV`-sealed under `K_d.name`. Neither plaintext names nor folded names hit disk.
5. **Upgrades:** Updating the pinned Unicode version requires an explicit migration job that
   preflights for newly introduced collisions (`PC-14`) and rebuilds prefix `C` atomically.

## Consequences

- NFC and NFD spellings collide cleanly in `windows`/`mixed` (stricter than NTFS; `PC-12`).
- Zero-plaintext guarantees hold for casefold index keys and values on encrypted datasets.
- Future Unicode updates cannot silently alter lookup semantics on existing datasets.
