# WP-2.2a — Remote tier: S3 driver, drain, `remote-durable`, offline mode, `B-P2-05`

- Step: 2.2 (`plan/phase-2/PHASE-2-PLAN.md` §2.2)
- Branch: `wp-2.2a-remote-tier`
- Tags: `integrity`, `security`
- Gates: G1, G2 (independent security & integrity review), G3, **G4**, G5
- Owner rulings bound here: `Q2-21`, `Q2-22`, `INV-1`, `INV-5`, `INV-6`, `INV-8`, `INV-9`,
  `TM-RP-02`, `TM-CX-02`, `TM-CR-05`, `TM-CR-08`, `TM-PA-03`, `B-P2-05`

## 1. Goal

Add the remote object tier for Virtual Object Mode datasets:

1. Self-describing remote pack objects (`NFRO`, `I-04`, rollback check `TM-RP-02`).
2. `RemoteStore` trait, `SimRemote` versioned fault-injection backend (`Timeout`,
   `ServerError5xx`, `PartialUpload`, `LostAck`, byte corruption, truncation, version rollback),
   and feature-gated `S3RemoteStore` (`object_store` on one private tokio thread, `Q2-21`).
3. Bounded deterministic `ChunkReadCache` with `SeqTracker` sequential prefetch and optional
   local-tier hydration.
4. `HealthGate` offline mode (non-local reads fail with retryable `ErrorKind::Unavailable` →
   `NFS3ERR_JUKEBOX`; local writes continue until `LocalTier` is full → `ErrorKind::NoSpace`).
5. Drain pipeline (`INV-5`: upload + `HEAD` size + footer/hash readback verification strictly
   before `Record::RemoteCommit` `0x0170` references any pack), `Durability::RemoteDurable`, and
   journal truncation after remote commit.
6. `B-P2-05`: multi-segment journal recovery fuzz target `journal_recover_multi` +
   `remote_object_footer` with committed seed corpora.
7. Live S3 lab verification (`Q2-22`) with scrubbed raw logs in `plan/phase-2/reports/wp-2.2a-s3-lab.md`.

## 2. Frozen wire layouts

### 2.1 Self-describing remote pack object (`NFRO`, `nerofs_storage::object::remote_object`)
- Object key: `packs/<dataset_hex_32>/<pack_id:016x>.nfro` (`TM-XT-02`).
- Body: `pack_bytes[pack_len] || footer[104]`.
- **Footer (104 bytes at EOF, BE)**:
  `magic "NFRO"(4) | version(u16=1) | flags(u16=0) | dataset_id(16) | pack_id(u64) | pack_len(u64) | pack_hash(32 = BLAKE3(pack_bytes)) | footer_hash(32 = BLAKE3(footer[0..72]))`.
- `pack_len` must be at least `PACK_HEADER_LEN + PACK_FOOTER_LEN + 4` and equal `bytes.len() - 104`.
- Unknown `version` or non-zero `flags` return `ErrorKind::UnsupportedFormat` (`INV-9`).

### 2.2 Metadata prefixes & remote catalog value (`nerofs_metadata::schema`)
- `PREFIX_DRAINED = b'W'`: 8-byte big-endian `u64` drained LSN (`W <= applied`).
- `PREFIX_REMOTE_PACK = b'O'`: key `O ‖ pack_id[8]`, value `RemotePackMeta` (wrapped in `NFMV`
  under `K_ds.metadata` on encrypted datasets):
  `version(u8=1) | pack_id(u64) | pack_len(u64) | pack_hash(32) | etag_len(u16) | etag_bytes | chunk_count(u32) | [address(32) | offset(u64) | length(u32)]*`.
- Bounds: `MAX_ETAG_LEN = 256`, `MAX_REMOTE_PACK_CHUNKS = 1 << 20`, `length > 0`,
  `offset + length <= pack_len`, no trailing bytes.

### 2.3 Journal record (`KIND_REMOTE_COMMIT = 0x0170`, `nerofs_vfs::record`)
- Lives in the reserved `0x0170..=0x017F` range (`PHASE-2-PLAN.md` §6 rule 1).
- Outer v3 header uses `(default_domain, KeyEpoch::INITIAL)`.
- Payload body (wrapped in `NFMV` under `K_ds.metadata` on encrypted datasets):
  `drained_lsn(u64) | pack_count(u32) | [len(u32) | RemotePackMeta_bytes]*`.
- Applied atomically to `W` and `O ‖ pack_id` keys; zero data-plane effects.

### 2.4 TLS, credentials, and durability rules
- `S3Config::validate()` refuses plain `http://` unless `allow_insecure_http_lab == true`
  (`TM-CX-02`) and exposes zero certificate-verification skip flags (`TM-CR-08`).
- `RemoteSecret` redacts `Debug`, has no `Display`/`Clone`, and zeroizes on drop (`TM-CR-05`).
- `Durability::RemoteDurable`:
  - Returns `Unsupported` if no remote tier is attached.
  - Returns `Unavailable` before logging if `HealthGate` is offline.
  - Logs `Write` at `LocalDurable`, then applies + checkpoints + drains + commits `RemoteCommit`
    with `W >= write_lsn` before returning `Ok(RemoteDurable)` (`INV-1`).
  - Transient remote errors return `Unavailable` without tripping the sticky `INV-2` read-only
    latch so local writes continue until `LocalTier` fills (`NoSpace`).

## 3. Acceptance criteria
1. `T-C5`: 10,000+ injected remote faults and mid-drain crashes on `SimRemote` leave zero dangling
   references (`INV-5`) and zero data loss.
2. Every `remote-durable` acknowledgement reads back byte-for-byte after a crash and complete loss
   of the local tier.
3. `sec_remote_ciphertext`: scanning every object version in `SimRemote` (and the live S3 bucket)
   finds zero canary filename, zero canary plaintext, and zero unkeyed hash.
4. Offline mode, `NoSpace` back-pressure, bounded `ChunkReadCache`, `SeqTracker` prefetch, optional
   hydration, rollback detection (`TM-RP-02`), TLS refusal (`TM-CX-02`), and credential redaction
   (`TM-CR-05`) all covered by tests.
5. Live S3 lab run (`Q2-22`) including >= 100 `SIGKILL` cycles during drain, scrubbed raw logs
   recorded in `plan/phase-2/reports/wp-2.2a-s3-lab.md`.
6. Fuzz targets `remote_object_footer` and `journal_recover_multi` (`B-P2-05`) with committed seed
   corpora pass smoke/extended runs with 0 crashes.
