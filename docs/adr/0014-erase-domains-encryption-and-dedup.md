# ADR-0014: Erase domains, chunk encryption and dedup scope

- Status: Accepted (2026-12-20, owner step 2.0 decision Q2-01..Q2-30; amended with Q2-07, Q2-12, Q2-30)
- Deciders: owner (Mohamed-DN)
- Phase: 2 (format frozen at step 2.1; some features later, see "Phasing")
- Spike: BACKLOG S-07 (ideas I-12, I-21, I-31; R2-01). Report:
  `plan/phase-2/reports/s07-erase-domain.md`. Model: `spikes/s07-erase-domain/`.

## Context

`ROADMAP.md` Phase 2 and `EXECUTION_PLAN.md` step 2.0 require S-07 to be decided before any chunk
or manifest format is frozen. Three ideas pull against each other (`BACKLOG.md` §4):

- **I-12 crypto-erase**: destroying a key should make a domain's data unreadable everywhere, also
  in snapshots, the remote tier and backups. T9 and T16 found that this claim is false in general:
  Linux fscrypt key removal does not wipe in-use per-file keys, and plaintext in kernel caches is
  "freed but not wiped" (https://docs.kernel.org/filesystems/fscrypt.html, read 2026-12-02).
- **I-21 / dedup**: a chunk shared by two files is stored once. If two erase domains share a
  chunk, destroying one domain's key either breaks the other domain's file or leaves the chunk
  readable.
- **I-31 delta transfer**: a "which chunks do you have" query is an existence oracle.

The current design text has the conflict built in. `STORAGE_ENGINE_DESIGN.md` §4 makes the chunk
id the unkeyed BLAKE3 of the plaintext when dedup is on. That id is stored in manifests, the dedup
index and remote object names, so it survives key destruction: after an erase, anyone with a
candidate file can still confirm the domain held it. Journal and metadata are plaintext today
(Phase 1); `ARCHITECTURE.md` §4.9 requires every tier to be encrypted per dataset.

### Prior art (pages read on 2026-12-02 unless marked)

| Source | What it shows | Used for |
|---|---|---|
| Linux fscrypt, kernel docs (link above) | Per-file keys derived with HKDF-SHA512 from a master key and a 16-byte per-file nonce. Key removal leaves in-use per-file keys and VFS-cache plaintext unwiped. Sizes, timestamps, permissions and xattrs are not protected. Rename or link into a directory with another policy fails with `EXDEV`. Policies are set on empty directories only. | Residual rows 1, 7; the domain-boundary rule; the per-chunk subkey idea |
| Tahoe-LAFS, convergence secret (https://tahoe-lafs.readthedocs.io/en/latest/convergence-secret.html) | Convergent encryption allows "confirmation of a file" and "learn the remaining information" attacks. Holders of one convergence secret form one dedup domain, and each holder can run both attacks inside it. | Dedup scope = trust scope; rejection of convergent encryption |
| restic design (https://restic.readthedocs.io/en/stable/100_references.html) | Blob id = unkeyed SHA-256 of plaintext, stored inside the encrypted pack header. Random IV per blob. The doc lists chunk-size fingerprinting as a leak. | Plaintext hash kept inside the ciphertext, never outside |
| BorgBackup security internals (https://borgbackup.readthedocs.io/en/stable/internals/security.html) | Chunk id = MAC of the plaintext under a separate secret id key. The buzhash chunker uses a secret per-repository seed. The doc says the repository "does not hide the size of the chunks". | Keyed tag; seeded chunker; chunk sizes listed as a residual |
| OpenZFS native encryption, FreeBSD list post (https://lists.freebsd.org/pipermail/freebsd-fs/2018-August/026588.html) | Encrypted dedup only works between datasets that share a master key ("snapshots and clones"). Size, holes and dedup relationships leak. | Dedup inside one key domain, including its snapshots, is an accepted industry trade-off |
| Apple Platform Security, data protection overview (https://support.apple.com/guide/security/data-protection-overview-secf6276da8a/web) | A new 256-bit key per file, or per extent. Macs with Apple silicon default to one volume key. | Per-file keys exist in production. Erase by key destruction was not on that page, so it is not cited for erase |
| NIST SP 800-88 Rev. 2 landing page (https://csrc.nist.gov/pubs/sp/800/88/r2/final) | Lists "cryptographic erase" as a keyword only. The preconditions are in the PDF, which was not read | UNVERIFIED: the preconditions must be checked before any compliance wording |
| DupLESS / message-locked encryption; Harnik et al. on dedup side channels | Leads from memory. **Not read** | Not used as evidence |

## Options considered

1. **Plaintext-addressed chunks with dataset-wide dedup** (the current §4 text). Dedup works
   across the dataset and a simple index is enough. After an erase, the unkeyed ids still link the
   domain to known content. Cross-domain shared chunks either break survivors or outlive the
   erase. Scrub cannot check stored bytes without the key. **Rejected.** The model shows all
   three failures.
2. **Convergent encryption with global or dataset dedup.** Dedup is maximal and needs no index.
   But the key is derivable from the plaintext, so the confirmation and learn-remaining-information
   attacks (Tahoe-LAFS) work for anyone with a guess, before and after erase. **Rejected.**
3. **Per-file keys only** (fscrypt v2, APFS, OCI FSS). Per-file erase is simple, but nothing
   dedups across files, and a share-level erase has to touch millions of keys. **Rejected as the
   only mode.** It is kept as the *file domain* kind (below).
4. **Dataset as the only erase domain.** Simplest; dedup per dataset. It cannot erase one person's
   or one project's data without erasing the whole dataset. **Kept as the default domain, not
   enough alone.**
5. **Hierarchical wrapping** (a nested domain's key wrapped by its parent domain's key). Erasing a
   parent would then erase its children for free. But erasing a child under a live parent leaves
   old copies of the child's wrapped key (backups, freed pages) unwrappable by the live parent key,
   unless every ancestor is rotated too. **Rejected.**
6. **Erase by deleting the wrapped domain key only**, with no wrapping-epoch roll. Every metadata
   backup, key-store backup and freed metadata page that holds the old wrapped key brings the
   domain back while the wrapping key lives. **Rejected.** The model's `proposed-no-roll` scheme
   shows this.
7. **Erase by physical overwrite or purge as the guarantee.** This cannot reach flash remapping,
   old object versions, object-locked buckets or backups. **Rejected as the guarantee; kept as
   hygiene** (the `Purged` state).
8. **Deterministic encryption (AES-SIV per domain) instead of a dedup index.** Equal plaintexts
   give equal ciphertexts, so anyone who sees the stored bytes learns equality. **Rejected.** A
   random-salt envelope plus a per-domain index gives the same dedup, and only holders of the
   index learn equality.
9. **Manifests encrypted under the domain key.** The purge after an erase needs chunk addresses
   once the key is gone, and keyless GC and scrub need them too. **Rejected.** Manifests stay
   under the dataset key, and the values in them that come from the plaintext are keyed.
10. **ADR-0014 as decided below**: ciphertext-addressed chunks, a keyed plaintext tag inside the
    ciphertext, dedup scoped to one erase domain, names under the domain key, a flat key store
    under a rolled wrapping-epoch key. **Chosen.**

## Decision

### D1. Erase domains

- Every encrypted Virtual Object Mode dataset has one **dataset domain**. Erasing it is a dataset
  crypto-erase.
- A **directory domain** is set on an empty directory, as fscrypt does. Everything created below
  it belongs to it, except nested domains.
- A **file domain** is set when a file is created (by policy, by label I-29, or through the API).
  It is the "per-file key" case of I-12. No separate per-file key level exists.
- Domains may nest. Erase is recursive: erasing a domain erases every domain nested in it. The
  receipt lists them all.
- Every file and directory belongs to exactly one domain. Rename or hard link across a domain
  boundary fails with `EXDEV` (`NFS3ERR_XDEV`, SMB `STATUS_NOT_SAME_DEVICE`); clients fall back to
  copy and delete. Server-side copy or clone across domains decrypts and re-encrypts; it never
  shares a chunk.
- Domain ids are random 128-bit values, so they do not count domains or encode names.
- Native File Mode datasets and unencrypted datasets have no erase domains and no erase claim.
  Their erase is delete plus purge. **Encryption is set when a dataset is created and cannot be
  turned on later in place**, so an erase-capable dataset never holds plaintext written earlier.

### D2. Key hierarchy

| Key | Created | Stored | Protects |
|---|---|---|---|
| KEK (root) | operator | key holder: KMS, Vault/OpenBao, KMIP, HSM, TPM, or a local sealed file (`SECURITY_ARCHITECTURE.md` §5) | wraps the WEK |
| **WEK_n**, wrapping-epoch key, one per dataset, epoch `n` | at dataset creation and at every roll | **only in the key holder**; NeroFS never persists it outside the holder | wraps the dataset key and every domain key |
| K_ds, dataset key | at dataset creation | key store (catalog), wrapped under WEK_n | inode attributes, manifests, the journal's non-domain fields, pack footers, ACLs |
| **K_d**, domain key, one per domain | when the domain is created | key store, wrapped under WEK_n (**flat**, never under a parent domain key) | everything that belongs to the domain, through subkeys |

Subkeys come from K_d through HKDF, with distinct labels: `data` (chunk and journal payloads,
inline small-file data, xattr values, symlink targets, search-index shards of I-32), `tag` (keyed
plaintext tag), `name` (names) and `cdc` (chunker seed). A `key_epoch` field in every envelope
lets K_d be rotated later (Phase 6) without a format change. A rotated domain keeps its tag and
cdc subkeys for its whole life, so dedup still works across key epochs. Unwrapped keys live only
in process memory, in buffers that are zeroized when dropped.

### D3. Chunk envelope (the stored bytes, the same on every tier)

```
envelope = header || ciphertext || aead_tag[16]
header   = magic "NFCE" | format_version u16 | flags u16 (incompat / ro_compat bits, B-M1-09)
         | aead_alg u8 | compression u8 | reserved u16
         | dataset_id [16] | domain_id [16] | key_epoch u32
         | salt [32] (random per chunk) | stored_len u32                          (84 bytes)
ciphertext = AEAD_Encrypt(key = HKDF(K_d.data, salt, "nerofs chunk v1"), aad = header,
                          plaintext = inner)
inner    = tag [32] | plain_len u32 | chunk_policy_id u16 | compressed plaintext
address  = BLAKE3-256(envelope)                           (SHA-256 in a FIPS build)
tag      = BLAKE3-keyed(K_d.tag, plaintext)               (HMAC-SHA-256 in a FIPS build)
```

- **Ciphertext-addressed.** The chunk address is a hash of the stored bytes. It says nothing about
  the plaintext and it can be checked without any key.
- **Plaintext hash inside.** The keyed tag sits *inside* the ciphertext and in the manifest. It
  never appears in an envelope header, a pack footer, an object name or anything sent to the
  remote tier.
- A fresh 32-byte salt gives every chunk its own subkey and nonce, so no (key, nonce) pair repeats however
  many chunks a domain has. The AEAD for `aead_alg = 1` is **AES-256-GCM** through `aws-lc-rs`
  (the only crypto provider, `RUST_TECHNOLOGY_EVALUATION.md`), using HKDF-SHA256 with the 32-byte
  chunk salt, IKM = `K_d.data`, and info = `"nerofs chunk v1"` expanding 44 bytes (32-byte key +
  12-byte nonce), subject to the independent WP-2.1a security review. `aead_alg` 0 means
  unencrypted, and an unknown value is refused (INV-9).
- Compression happens before encryption, so sizes leak (row 2 below). The plaintext length is not
  in the header. Per owner decision **Q2-12**, Phase 2 freezes the `compression` header byte and
  writes value `0` (none) only; compression codecs are deferred to Phase 5.
- Journal data payloads use the same envelope. Per owner decision **Q2-30**, a carve decrypts a
  journal payload in process, re-chunks with the FastCDC gear table seeded from `K_d.cdc`, and
  re-encrypts each chunk into a fresh envelope with a fresh 32-byte salt.

### D4. Manifest (metadata engine, `M` prefix, held in segments)

Per file version: `format_version`, inode, generation, `domain_id`, `chunk_policy_id` (I-21:
FastCDC parameters seeded from K_d.cdc, fixed blocks, or whole file), `hash_alg`, `tag_alg`, and
extents `{file_offset u64, plain_len u32, address [32], tag [32]}` with explicit holes (INV-3).
The Merkle root of I-01 covers `(offset, len, address)`, so a snapshot can be verified without a
key. Manifests are encrypted under K_ds, not K_d (option 9). GC, scrub, repair and the purge after
an erase work from addresses alone.

**Verification.** *Without a key* (scrub, remote verify, GC, backup verify, repair from another
copy): `BLAKE3(envelope) == address`, plus the manifest Merkle root. *With the key*: AEAD open,
whose AAD binds dataset, domain and epoch, so a chunk moved into another domain fails;
decompress; check `keyed_tag(plaintext) == inner.tag == manifest.tag` (end to end, I-03); check
`plain_len`. Both levels fail closed (INV-6).

### D5. Dedup scope

- Dedup stays **off by default** and is opt-in per dataset (unchanged). When it is on, the scope
  is **one erase domain**. The index key is `(domain_id, tag)` and the value is the address. Two
  domains never share a chunk; they cannot, because their tag keys and data keys differ.
- Inside a domain, dedup covers every file, snapshot and clone of that domain. Erase therefore
  never meets a chunk that another domain still uses.
- Dedup runs at **carve time, in the background**, never on the write path. Write latency does not
  depend on whether content was a duplicate. Quotas charge logical bytes. Together these remove the
  timing and quota oracles.
- **I-31 delta transfer** compares only against manifests of files the principal can read (its
  own earlier versions, rsync style). It never asks the dedup index "do you have this". A client
  that holds K_d.tag can run the Tahoe attacks inside that domain, so the server never gives it
  out.
- The FastCDC gear table is seeded from K_d.cdc (borg's secret chunker seed), so chunk boundaries
  cannot be predicted without the key. That this resists size fingerprinting is UNVERIFIED; borg
  only claims it is harder.
- Accepted leak: anyone who can write into a domain may still learn, from coarse physical-space
  numbers (`statfs`, admin usage reports), that another writer in the same domain stored the same
  content. **The domain is the trust boundary for dedup.** Users who must not confirm each other's
  files belong in different domains.

### D6. Names and other metadata (metadata schema v2)

- A directory entry key is `parent id ‖ BLAKE3-keyed(K_d.name, "D" ‖ parent id ‖ name)`. The place is part
  of the hash, so equal names in two directories do not look equal (addendum A2). The value holds the child,
  the type and the AEAD-encrypted name, padded to a 32-byte bucket. The casefold index uses a keyed
  hash of the casefolded name. Readdir order becomes keyed-hash order; it is still stable, and no
  protocol needs name order.
- xattr names and values, symlink targets, inline small-file data (I-23), names inside persisted
  protocol state (`P` prefix) and names in journal intents use the domain's subkeys.
- **Audit** records name objects by `(dataset, domain, inode)` and carry the name encrypted under
  a key of K_d of its own (`nerofs-domain-audit-v1`; amended 2026-12-26, WP-3-AUDIT). The hash chain covers the ciphertext, so after an erase the chain still verifies and
  the names are gone. The change feed (I-18) does the same.
- Inode attributes (size, times, mode, owner, link count), ACLs, the tree shape and the domain
  table stay under K_ds. They are not part of the erase claim (row 1).
- This is metadata schema v2 with an `incompat` bit. Phase 1 schema v1 and journal v1 datasets
  stay unencrypted and are never converted in place.

### D7. Erase procedure and receipt

| State | Done when | Effect |
|---|---|---|
| `Requested` | caller authorized (separate role, TM-RW-03); holds checked (I-14, see owner questions) | none yet; can be cancelled |
| `Sealed` | `ERASE(domain set)` journal record is `local-durable` | the subtree leaves the namespace; I/O on open handles fails; a tombstone `(domain_id, erase LSN)` is kept for ever as the erase ledger row (R2-01) |
| `KeysDeleted` | wrapped K_d records removed from the live key store; key cache and decrypted chunk cache entries for the domain evicted and zeroized | the running server can no longer read the domain |
| `Destroyed` | WEK_{n+1} created; every surviving wrapped key rewrapped; destruction of WEK_n confirmed by the key holder; every replica acknowledged (Phase 6) | **no copy of K_d anywhere is unwrappable**: old key-store backups, metadata backups, freed metadata pages and journal remnants are all wrapped under WEK_n or under keys only WEK_n unwraps |
| `Purged` | every metadata row of the domain is deleted, live and in snapshots, manifests and dedup index range included. The chunks, local and remote (old versions where the bucket allows), are garbage from then on and go with the next collections, after the grace period; the state does not wait for them (D9 row 15) | hygiene only; not part of the guarantee |

- Recovery replays an `ERASE` record idempotently and then finishes the state machine. Records
  before the erase LSN that belong to a tombstoned domain apply their metadata effects only; their
  payloads cannot be opened and are dropped (INV-8).
- Rolls may be batched within a window (owner question 4). The receipt records the time of each
  state, the WEK epochs, the key holder's destroy confirmation and the version of the residual
  table below. Each transition is an audit event.
- **Restore after an erase** always unwraps with the *current* key store: data and metadata from
  an old backup plus today's wrapped keys. Domains erased since the backup have no key, so they
  stay erased; every other domain restores. Old key-store backups are useless after a roll, by
  design. Only the latest key-store backup is kept for recovery.
- A key holder that cannot prove destruction (a local sealed file on flash, whose deletion cannot
  be verified) caps the receipt at `KeysDeleted`, and the receipt says so.

### D8. What erase removes

When a domain reaches `Destroyed`, no key that NeroFS or its key holder still holds can open any
persisted copy of that domain's **file content** (chunks on the local and remote tiers, old object
versions, journal payloads, inline data), **names** (directory entries, journal intents, audit
records, change-feed records, protocol state), **xattr values, symlink targets, search-index
shards**, or **keyed tags**. This holds on every tier and in every remnant: freed metadata pages,
freed device blocks, metadata backups, key-store backups, and whole-disk backups of the server's
volumes. Keyed tags and ciphertext addresses cannot be linked to a candidate plaintext.

### D9. What erase does NOT remove

| # | Location | What remains | Why | Mitigation, or "not covered" | Phase 2 test |
|---|---|---|---|---|---|
| 1 | Metadata engine freed pages, metadata backups, journal remnants | Inode attributes: sizes, timestamps, mode, owner, link count; ACLs | Kept under K_ds so GC, scrub and quotas work without domain keys (fscrypt has the same limit) | **Not covered.** The purge deletes the live rows | `erase_residual_attrs_documented` (asserts they *are* still present, so this table stays true; rows 3 and 4 too) |
| 2 | Local tier, remote tier, packs | Ciphertext lengths, chunk count, placement, `domain_id`, `key_epoch`, object timestamps | The header must stay readable for keyless verify and purge | **Not covered.** The seeded chunker makes size fingerprinting harder (UNVERIFIED) | `erase_header_fields_only` (envelope header parse; no plaintext-derived field) |
| 3 | Metadata engine | Tree shape (parent and child ids, entry counts), name lengths rounded up to 32 bytes | Needed for namespace integrity | **Not covered** | covered by the row 1 test |
| 4 | Parent domain's directory | The **domain root's own name** (its entry in the parent directory) | It lives in the parent domain, under the parent's key | **Not covered.** Give domain roots neutral names, or erase the parent | covered by the row 1 test |
| 5 | Remnants: flash, old object versions, Object Lock, backups | The ciphertext bytes themselves | Physical deletion cannot reach these | **Covered cryptographically**, not physically. `Purged` deletes what it can | `erase_key_reachability` (below) |
| 6 | NFS and SMB client caches, Offline Files, agent caches, copies users made (including the `EXDEV` copy fallback into another domain) | Plaintext | Outside the server (TM-CX-04) | **Not covered.** Revocation stops *new* access only | `erase_client_cache_documented` (lab, per OS, Phase 3) |
| 7 | Server process memory, host swap, hibernation image, core dumps, kernel socket buffers, CPU registers | Plaintext and keys | The allocator and the kernel do not wipe freed memory (fscrypt says the same for its caches) | Best effort: keys and chunk-cache buffers zeroized on drop, except copies inside libraries; key pages are **not** `mlock`ed (it needs `unsafe`; deferred since WP-2.1a); core dumps off; encrypted swap or no swap recommended (TM-CX-06). **Not covered** | `erase_cache_evicted` (with the first plaintext cache; there is none yet); `erase_lab_swap_scan` (lab, documents the host setting) |
| 8 | OS page cache | Only ciphertext for encrypted VOM datasets | Virtual Object Mode never writes plaintext to a file | Covered | `erase_marker_scan` on a raw image |
| 9 | Logs, traces, metrics, audit or change-feed records already exported (syslog, OTLP, external consumers, external search indexes) | Whatever left the system | Outside NeroFS | **Not covered.** Rule: no names or content in logs at `info` and above for encrypted datasets; exports carry ids or encrypted names (owner question 8) | `erase_log_redaction` |
| 10 | Key holder (KMS, HSM) | WEK_n during the holder's pending-deletion window, and in the holder's own backups or replicas | Outside NeroFS | The receipt reports the holder's destroy status and time. **Trust in the key holder is assumed** | `erase_key_holder_destroy_confirmed` (against a dev Vault/OpenBao in the lab) |
| 11 | Replicas (Phase 6) | Live K_d on a partitioned replica | Replication lag | `Destroyed` waits for every replica's acknowledgement | Phase 6 |
| 12 | The domain, before the erase | Same-domain dedup oracle through coarse physical-space numbers | Dedup scope = domain (D5) | Accepted. No write-path dedup, logical quotas, no index queries | `dedup_no_write_timing_oracle`, `dedup_quota_logical` |
| 13 | Metadata snapshots (`S` and `H` rows, WP-2.5c), until they are deleted | Snapshot names and times; the domain root's own name in its parent directory; per sealed snapshot the number of inodes of the domain and the checksum of its rows. Until the purge also the inode attributes, ACLs and the shape of the tree as they were | The parent's rows belong to another domain; the checksum lets the rest of the snapshot still be verified | **Not covered** until the snapshot is deleted. The purge removes every other row of the domain from every snapshot | `a_purge_removes_the_erased_tree_everywhere`, `a_purged_snapshot_is_still_checked` |
| 14 | Recycle bins and other directories outside the domain (for example the recycle bin of the SMB bridge) | Whatever was moved or copied there, in full and readable | It is content of another domain | **Not covered.** A recycle bin must lie inside the domain, or be emptied or erased with it. The SMB bridge must keep one bin for each domain before the two are offered together | to be written with the recycle bin |
| 15 | Local tier, remote tier | The encrypted chunks of a purged domain, until garbage collection deletes them | GC has a grace period and runs on its own | **Covered cryptographically**, like row 5. The receipt says that it does not know | `a_purge_removes_the_erased_tree_everywhere` (GC after the purge leaves none) |

Rows 13 to 15 are new in version 2 of this table. A receipt names the version it was written with.

### D10. Format-versioning hooks (all present from step 2.1)

Envelope: `magic`, `format_version`, `flags` (incompat / ro_compat), `aead_alg`, `compression`,
`key_epoch`, `domain_id`, `dataset_id`. Inner header: `tag`, `plain_len`, `chunk_policy_id`.
Manifest: `format_version`, `hash_alg`, `tag_alg`, `chunk_policy_id`, `domain_id`. Metadata
schema v2 with a "names encrypted" incompat bit. Journal v2 with `domain_id` and envelope payloads.
Key-store record version and WEK epoch. Domain tombstone record. A binary refuses any unknown
algorithm id or incompat bit (INV-9, B-M1-09).

### Phasing

The format of D3, D4 and D6, with `domain_id` everywhere, is frozen at step 2.1. Phase 2
implements the dataset domain, directory domains, and the erase state machine up to `Destroyed`
with at least one key holder that can destroy keys (owner decision **Q2-06**: `LocalSealedKeyHolder`
capped at `KeysDeleted`, plus `OpenBaoTransitKeyHolder`). Per owner decision **Q2-07**, the
domain-scoped dedup tag and index layout are frozen in Phase 2 while dedup implementation is
deferred to Phase 5. Per **Q2-12**, compression implementation is deferred to Phase 5 (header byte
stays `0`). File domains need only policy and API work on the same format; `STORAGE_ENGINE_DESIGN.md`
§4 places per-file keys in Phase 6. I-31 stays Phase 4–5 under the D5 rule.

State on 2026-12-23: WP-2.5d implements the dataset domain, directory domains and the whole state machine, `Purged` included, as a
library API. `prop_dedup_never_crosses_domains` comes with dedup, `erase_audit_chain_verifies` with the audit chain.

## Consequences

- Dedup across erase domains is given up. With the default single dataset domain, the dedup ratio
  matches per-dataset dedup.
- Per-chunk overhead is about 140 bytes (84-byte header, 38-byte inner header, 16-byte AEAD tag):
  about 0.003 % at a 4 MiB average chunk, about 0.05 % at 256 KiB. This is arithmetic, not a
  measurement.
- Every erase costs one key-holder key creation, one destroy request and a rewrap of every live
  wrapped key in the dataset (one small AEAD operation per domain).
- Name lookups compute a keyed hash; readdir order changes. The cost is measured in the step 2.6
  baseline (1 M small files).
- On acceptance, these documents change: `STORAGE_ENGINE_DESIGN.md` §4 (chunk id, encryption,
  crypto-erase text), `SECURITY_ARCHITECTURE.md` §5, `THREAT_MODEL.md` (an erase row set from D9;
  TM-XT-01 dedup scope becomes the domain), `METADATA_ENGINE_DESIGN.md` §3 (schema v2),
  `PROTOCOL_COMPATIBILITY.md` (`EXDEV` across domains), `ARCHITECTURE.md` §4.10 (dedup row).
- **Cost if wrong.** Before production data exists (Phase 7), a format change costs code only.
  After that, a change to addressing, the tag or name encryption means re-encrypting and
  rewriting every chunk and every metadata row of every dataset: an I-27 migration at full data
  size. A wrong *claim* costs more than a wrong format: an erase receipt that over-promises is a
  compliance failure, which is why D9 is part of the decision.
- **Triggers for a new ADR**: the security review at step 2.1 rejects the per-chunk-subkey AEAD
  construction; no supported key holder can destroy keys on demand; the 2.6 baseline shows the
  name-hash dirents above the threshold set in the Phase 2 plan; the owner rules names out of the
  erase claim (D6 then falls back to K_ds and row 4 widens to every name).

## Addendum A1 (2026-12-22): what directory rows and journal records are bound to

D3 and D6 did not say which plaintext fields next to an envelope are authenticated. In an encrypted
dataset they are now part of the associated data (AAD). Unencrypted datasets do not change. All
integers are big-endian.

**Entry names** (`NFDV`, format version 2, key from `K_d.name`):

```
AAD     = header[44] | dataset_id[16] | domain_id[16] | context
context = 'D' | parent(8) | child(8) | file_type(1) | cookie(8)    D row and its R row (26 bytes)
        | 'C' | parent(8) | keyed_hash(32)                         C row: its own key  (41 bytes)
        | 'J' | parent(8)                                          name in a journal record (9 bytes)
```

- The row layouts are unchanged. A `D` lookup also compares the opened name with the requested one,
  because the key is a hash of the name. The cookie of an `R` row comes from its key.
- A `C` row holds only a spelling. It is bound to its own key, and the `D` row it leads to carries
  the child, type and cookie.
- Every change of an entry (rename, new cookie, index rebuild) seals the name again.
- `NFDV` version 2 also covers symlink targets and xattrs, whose context did not change.

**Journal records** (encrypted payload version 4; unencrypted records stay at version 3):

```
payload = 4 | flags=1 | domain_id[16] | key_epoch(4) | body
AAD     = NFMV header[40] | dataset_id[16] | kind(2) | domain_id[16] | key_epoch(4) | lsn(8)
body    = NFMV(record fields)                                       every kind except WRITE
        | len(4) | NFMV(meta) | len(4) | NFCE(data)                 WRITE
meta    = inode(8) | offset(8) | image_len(2) | image | BLAKE3-256(NFCE envelope)[32]
```

- The LSN is bound for every record kind, because the gap was general: two records of one kind,
  domain and epoch could stand in for each other.
- The data of a WRITE is bound through the address of its envelope in the sealed metadata. The
  address fixes every byte of the envelope and so the length, and the metadata holds the inode and
  the offset under the LSN. The `NFCE` format, shared with the chunks in packs, does not change.
- The payload is sealed before the append, outside the journal lock. The VFS holds its mutation
  lock, so it is the only appender and knows the next LSN. The journal's `append_at` checks that LSN
  under its own lock and writes nothing on a mismatch.

**Refusal.** `NFDV` version 1 and encrypted payloads of version 3 fail with `UnsupportedFormat`. No
encrypted dataset existed, so there is no migration and no new `incompat` bit.

**Cost.** An encrypted lookup opens one more envelope (one key derivation and one AES-GCM pass over
32 to 288 bytes), and a create under a casefold profile seals a second one. A WRITE computes one more
hash of its envelope on replay. Unencrypted datasets do not pay for this.

**Not covered.** Rows carry no version, so putting back an older row, and deleting a row, are not
detected. A record is accepted at its LSN whenever it was sealed with the same keys: one from an older
copy of the dataset, or one whose LSN was used again after a crash lost it, is not told apart.
Removing records from the end of the journal looks like a crash, and putting back an older journal
and metadata database together looks like that older state. The format record, the cursors, the allocation limit
and the orphan markers are still stored without authentication. Of the journal record header, only
the kind and the LSN are authenticated.

## Addendum A3 (2026-12-23): XAES-256-GCM for rows and names

**Problem.** Every metadata row and directory name is its own envelope, with its own key and nonce
derived by HKDF-SHA256. A lookup opens three of them, a listing one per entry. For values this small
the derivation costs more than the decryption, most of all on processors without SHA instructions.

**Decision.** `NFMV` envelopes and directory-name `NFDV` envelopes are written with algorithm 2,
[XAES-256-GCM](https://c2sp.org/XAES-256-GCM): AES-256-GCM under a key derived with AES-256-CMAC in
the counter-mode KDF of NIST SP 800-108r1, from a random 192-bit nonce. It needs two AES blocks per
envelope and no hash. The code is checked against both test vectors of the specification.

- **Keys.** Two new HKDF subkeys, `K_ds.rows` and `K_d.name_rows`, with labels of their own. No key
  is used by both algorithms. `K_d.name_rows` comes from `K_d`, so an erase removes it like the others.
- **Layout.** Nothing moves: the nonce takes the first 24 bytes of the 32-byte salt field, and the
  last 8 must be 0. The algorithm byte and the salt field are part of the AAD, as before.
- **Nonces.** They are random. The specification allows 2^80 messages under one key with a collision
  risk of 2^-32.
- **Unchanged.** Symlink targets, xattrs and chunks (`NFCE`) stay on HKDF-SHA256: they are opened
  rarely, or are large enough that the derivation does not matter. What each envelope is bound to
  (D6, addendum A1) does not change, and neither does the erase claim.

**Compatibility.** Envelopes of algorithm 1 are still opened, so a dataset may hold both, and a row
moves to algorithm 2 when it is next written. A version without this addendum refuses each algorithm 2
row with `UnsupportedFormat`, but not the dataset: it may open one that holds both, and write to it,
before it meets such a row. There is no new `incompat` bit, because no released version can create an
encrypted dataset. If one is released before this change, the bit is needed. This changes a format
frozen at step 2.1.

**Alternatives.** A cache of opened directory inodes was tried and dropped: it kept more plaintext
in memory for little gain. AES-256-GCM directly under one key with 96-bit random nonces is limited
to 2^32 messages per key, too few for metadata rows. AES-256-GCM-SIV has the same nonce length and
costs two passes.

**Cost.** To be measured in the lab with `vfs_bench` before and after, against `T-B4`. The result belongs in
the step 2.6 report, not here.

## Acceptance criteria

1. `spikes/s07-erase-domain` builds and its tests pass on the lab VM. `cargo run` exits 0: the
   proposed scheme keeps its claim, and the three rejected schemes fail it.
2. Phase 2 test suite, on an encrypted dataset with canary domains (random marker content and
   marker names):
   - `erase_key_reachability`: collect raw images of the journal, metadata and data devices, the
     bucket with every object version, and every backup, plus every key reachable from the live
     key holder. Try to open every envelope and every encrypted name of the erased domain with
     every reachable key: zero successes after `Destroyed`.
   - `erase_marker_scan`: no marker plaintext or marker name, and no unkeyed BLAKE3 of a marker,
     in any of those images.
   - `erase_survivors_verify`: every other domain reads back and verifies, with and without keys.
   - `erase_crash_matrix`: a crash at every state transition. Recovery completes the erase and
     never leaves the domain readable after `KeysDeleted` was acknowledged.
   - `erase_restore_old_backup`: an old backup with the current key store restores every live
     domain and none of the erased ones. An old backup with its own old key store opens nothing
     after its WEK was destroyed.
   - `erase_scrub_without_key`: erased-but-unpurged chunks still pass the keyless scrub, with no
     false alarm.
   - `erase_audit_chain_verifies` after an erase.
   - `xdev_across_domains`: rename, link and clone across domains (VFS level in Phase 2, protocol
     level in Phase 3).
   - `prop_dedup_never_crosses_domains`: property test over random writes in many domains.
   - The tests named in the D9 rows.
3. Each D9 row has a test or is marked "Phase 3" or "Phase 6" in that test list. CI fails if a
   new persisted structure has no row in D9: the ledger check of R2-01.

## Addendum A2 (2026-12-23): where a name is, is part of its hash

Rows are looked up by a keyed hash of the name. The hash used to cover the name alone, so someone who copied the
metadata could see that two directories hold the same name, or that two files have the same extended attribute. It now
covers the start of the row key as well: `D ‖ parent` for a directory entry, `C ‖ parent` for the case-insensitive index
and `X ‖ inode ‖ namespace` for an extended attribute. No released version wrote encrypted datasets, so there is no
conversion and no new format number: a dataset made by a development build before this change does not find its names
and must be created again.

Still visible in a copy: the number of rows and their places in the tree, the lengths of names rounded up to 32 bytes, and
the lengths of link targets and attribute values.
