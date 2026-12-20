# G2 + Crypto Security Review — WP-2.1a

- Work package: `WP-2.1a` (`plan/phase-2/WP-2.1a.md`, branch `wp-2.1a-crypto-envelope`)
- Reviewer: Independent read-only review agent (`07050538-fc8a-48fe-b1bd-f41af660d7a8`)
- Date: 2026-12-20
- Initial verdict: **NEEDS-FIX** (3 Critical, 7 Important, 14 Minor, 6 Nit)
- Post-fix verdict: **READY FOR FREEZE** (all Critical, all Important, and applicable Minor items fixed and re-verified on `nerofs-lab`)

## Dispositions

### Critical
1. **Orphaned `WEK_{n+1}` crash/retry wedge in `FlatKeyStore::roll_wek_and_erase_domains`** — **FIXED**: loop skips orphaned epochs (`AlreadyExists`), and rolls back via `destroy_wek(new_epoch)` if any `wrap` or `persist()` fails.
2. **Unbounded HTTP response read in `LabHttpTransport::request`** — **FIXED**: capped with `stream.take(MAX_RESP_BYTES + 1)` (`1 MiB`).
3. **HTTP header CRLF injection & unvalidated `mount`/`host`/`token`** — **FIXED**: `reject_ctl_or_ws` and `validate_mount` enforced in `OpenBaoConfig::validate`, `LabHttpTransport::new`, and `LabHttpTransport::request`.

### Important
4. **Silent `AeadAlg::None` downgrade when `subkeys.is_some()`** — **FIXED**: `open_chunk` refuses `AeadAlg::None` with `ErrorKind::Corrupt` whenever `subkeys` is `Some(...)`.
5. **Missing `Transfer-Encoding: chunked` / `HTTP/1.x` validation** — **FIXED**: status line requires `HTTP/1.`, headers parsed case-insensitively, `chunked` explicitly refused, `Content-Length` verified.
6. **Secret buffers not zeroized on error paths** — **FIXED**: `inner`, `plain`, `req`, `body`, `resp.body`, and `plain_b64` wrapped in `Zeroizing<...>` or explicitly zeroized; stack key copies zeroized after move.
7. **Cross-context reuse of `b"nerofs chunk v1"` HKDF info label** — **FIXED**: added `derive_labeled_aead`; key wrapping uses `b"nerofs wrap v1"`, local sealed key holder uses `b"nerofs local-kh v1"`, chunk envelopes retain `b"nerofs chunk v1"`.
8. **Missing `FormatStamp` on `NFKB` snapshot header** — **FIXED**: added `FormatStamp` v1 to `NFKB` encoding and decoding.
9. **Missing structural/epoch checks in `decode_snapshot` & `NFKS`** — **FIXED**: rejected duplicate ids, domain/tombstone overlap, live `wek_epoch != current_epoch`, and `DomainId::ZERO` on `DomainKey`/`Tombstone`.
10. **`tag`/`cdc` subkeys bound to `key_epoch` vs ADR-0014 D2** — **FIXED**: `tag` and `cdc` now derive from `domain_id` salt only (stable across `key_epoch` rotation); `data` and `name` bind `(domain_id, key_epoch)`.

### Minor (fixed in this pass)
- `FlatKeyStore::init` cleans up `WEK_1` on `persist()` error (#11).
- `OpenBaoTransitKeyHolder::create_wek` requires HTTP `404` to treat a key as absent (#12).
- `OpenBaoConfig::validate` rejects empty authority; IPv6 host-port bracket check added (#13).
- `LocalSealedKeyHolder::open` uses `fs::symlink_metadata` before `O_NOFOLLOW` (#14).
- `LocalSealedKeyHolder::decode_state` rejects duplicate entries; `read_regular_private` caps read size at 16 MiB (#15).
- `base64_decode` rejects non-zero unused padding bits per RFC 4648 §3.5 (#17).
- `decode_snapshot` uses `bytes.len().saturating_sub(pos) < len` (#20).
- Stack key copies zeroized (#21); timeout setter errors propagated (#22); `ErrorKind::Internal` doc comment corrected (#25); `checked_mul` used in `decode_state` (#26).
- Deferred / documented notes: `OpenBaoTransitKeyHolder::create_wek` partial `POST /config` failure (mitigated by `roll_wek` skip-ahead); `FormatStamp::check` `Access::ReadOnly` enforcement (Phase 2.1b integration); `open_chunk` `expected_key_epoch` caller contract (Phase 2.1b/Phase 6); non-Linux `local_file.rs` fallbacks; `OsRng` in `destroy_wek`.

## Verification
- Unit tests added for: `AeadAlg::None` downgrade refusal, `tag`/`cdc` stability across `key_epoch`, orphaned `WEK_2` skip-ahead on `roll_wek_and_erase_domains`, CRLF/path/authority/base64-padding validation.
- Full G1 + `cargo deny` (root + fuzz) + `check-headers`/`check-unsafe`/`check-crate-graph`/`shellcheck` + `spikes/s07-erase-domain` (9/9) + 60 s fuzz smoke (`chunk_envelope` and `key_store_record`, 0 crashes) re-verified on `nerofs-lab`.
