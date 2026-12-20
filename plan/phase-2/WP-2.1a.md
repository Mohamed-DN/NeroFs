# WP-2.1a — Keys, key holders, and the chunk envelope

- Phase / step: 2.1 (`plan/phase-2/PHASE-2-PLAN.md` §2.2)
- Tags: `security`, `integrity`
- Gates: G1, G2 (independent crypto security review before freezing format), G3, **G4**, G5
- Decision authority: `docs/adr/0014-erase-domains-encryption-and-dedup.md` (Accepted, `R-2.0-2`)

## 1. Goal

Implement the cryptographic foundation for Phase 2 encrypted Virtual Object Mode datasets:
- Pure, deterministic, zero-`unsafe` key hierarchy, chunk envelope codec (`NFCE`), and flat
  key-store record codec (`NFKS`) in `nerofs-core::crypto` (using `aws-lc-rs`, `blake3`, `zeroize`).
- Strongly typed identifiers in `nerofs-core::id`: `DomainId`, `KeyEpoch`, `WekEpoch`,
  `ChunkAddress`, `KeyedTag`.
- `KeyHolder` trait and three implementations in `nerofs-security::keyholder`:
  - `MemoryKeyHolder` (destroy-capable test holder; zeroizes destroyed WEKs),
  - `LocalSealedKeyHolder` (local sealed file inside a `0o700` dir, `can_confirm_destroy = false`,
    receipts capped at `KeysDeleted` per ADR-0014 D7 & Q2-06),
  - `OpenBaoTransitKeyHolder` (OpenBao Transit API v1 over `OpenBaoTransport`; built-in
    `LabHttpTransport` strictly requires `allow_insecure_http_lab = true` per `TM-CX-02`).
- `FlatKeyStore` in `nerofs-security::keystore` managing wrapped `K_ds`, flat wrapped `K_d`s,
  domain tombstones, and crash-safe WEK rolling (`WEK_n` destroyed only after `WEK_{n+1}` key store
  is durably committed).
- Fuzz targets `chunk_envelope` and `key_store_record` in `fuzz/`.
- Threat-model updates (`TM-CX-03`, `TM-CX-06`).

## 2. Wire Formats (v1, frozen after G2 review)

### 2.1 Chunk Envelope (`NFCE`, ADR-0014 D3)
- Header (84 bytes, big-endian):
  `magic[4] = "NFCE" | version u16 = 1 | flags u16 (0xFF00 incompat mask) | aead_alg u8 (0=none, 1=AES-256-GCM/HKDF-SHA256) | compression u8 (0=none) | reserved u16 = 0 | dataset_id[16] | domain_id[16] | key_epoch u32 | salt[32] | stored_len u32`
- Inner plaintext (before optional AEAD):
  `tag[32] | plain_len u32 | chunk_policy_id u16 | payload[plain_len]` (38-byte inner header)
- `aead_alg = 1`: `HKDF-SHA256(ikm = K_d.data, salt = header.salt, info = "nerofs chunk v1")` ->
  44 bytes (`key[32] || nonce[12]`); `AES-256-GCM(key, nonce, aad = header[..84], inner)`.
- `address = BLAKE3-256(envelope)`.
- `tag = BLAKE3-keyed(K_d.tag, payload)` (encrypted) or `BLAKE3-256(payload)` (unencrypted).

### 2.2 Key-Store Record (`NFKS`)
- AAD prefix (64 bytes, passed to key holder wrap/unwrap):
  `magic[4] = "NFKS" | version u16 = 1 | kind u8 (1=DatasetKey, 2=DomainKey, 3=Tombstone) | reserved u8 = 0 | dataset_id[16] | domain_id[16] | wek_epoch u64 | key_epoch u32 | reserved[12] = 0`
- On-disk record:
  `magic[4] | FormatStamp[26] | kind u8 | reserved u8 | dataset_id[16] | domain_id[16] | wek_epoch u64 | key_epoch u32 | erase_lsn u64 | erased_at_ns u64 | wrapped_len u32 | wrapped_key[wrapped_len]`
- `FormatStamp` checked on decode; unknown versions/incompat bits/record kinds/trailing bytes refused.

## 3. Acceptance Criteria

1. Golden-byte tests for `EnvelopeHeader` (84 B), unencrypted & encrypted envelopes, and `NFKS` records.
2. Property: `open(seal(x)) == x`; single-bit flip in any byte of header, ciphertext, or AEAD tag fails with `ErrorKind::Corrupt`.
3. Cross-dataset, cross-domain, and cross-epoch transplant fails (AAD binding).
4. Unknown `aead_alg`, `compression`, `version`, `incompat` bit, and `reserved != 0` return `ErrorKind::UnsupportedFormat`.
5. `tag` differs across two domains for identical plaintext.
6. Crash-safety & backup-restore tests on `FlatKeyStore` and `LocalSealedKeyHolder`.
7. `OpenBaoTransitKeyHolder` tested end-to-end against a real local mock HTTP server, including TLS refusal.
8. Fuzz smoke (60 s each on `nerofs-lab`) for `chunk_envelope` and `key_store_record`: 0 crashes.
9. `spikes/s07-erase-domain` builds, tests pass, and `cargo run` exits 0 (ADR-0014 criterion 1).
10. Full G1 gate green on `nerofs-lab` and GitHub Actions CI (`x86_64`, `aarch64`, `cargo-deny`, `fuzz smoke`).
11. Independent G2 crypto security review committed under `plan/phase-2/reports/reviews/wp-2.1a-g2.md`.
