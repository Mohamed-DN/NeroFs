# S-07 spike report: erase domains, encryption and dedup

- Date: 2026-12-02 · Author: agent (spike S-07) · For: owner review at Phase 2 step 2.0
- Decision proposed: **ADR-0014** (`docs/adr/0014-erase-domains-encryption-and-dedup.md`), status Proposed
- Model: `spikes/s07-erase-domain/` (std-only Rust; executed on the lab VM on 2026-12-02: 9 of 9 tests pass, `cargo run` exits 0;
  raw output in `spikes/s07-erase-domain/output.txt`)
- Backlog: S-07 (I-12, I-21, I-31; R2-01). `BACKLOG.md` §5 has no status column, so it is not
  edited

## 1. Question

What chunk and manifest layout lets key destruction erase a domain, without breaking dedup or
verification? And exactly what does erase remove, and what does it not remove?

## 2. Method

1. Read the design inputs: `BACKLOG.md` §4–5, `STORAGE_ENGINE_DESIGN.md`,
   `SECURITY_ARCHITECTURE.md`, `THREAT_MODEL.md`, `ARCHITECTURE.md` §4.1, §4.9 and §4.10,
   `METADATA_ENGINE_DESIGN.md`, `ROADMAP.md` Phase 2, `EXECUTION_PLAN.md` 2.0–2.2, ADR-0005, and
   research T8, T9, T14 and T16.
2. Read the prior art pages listed in ADR-0014 "Prior art": fscrypt, Tahoe-LAFS convergence
   secret, restic design, BorgBackup security internals, a FreeBSD list post on OpenZFS encrypted
   dedup, the Apple data protection overview, and the NIST SP 800-88r2 landing page. Leads that
   were not read are marked so and are not used as evidence.
3. Paper design: the key hierarchy, the envelope, the manifest, the dedup scope, name handling
   and the erase state machine (ADR-0014 D1–D7).
4. Model: a reachability model run on one scenario under four schemes (§3). The proposed design
   should keep its claim, and each rejected alternative should visibly fail it.
5. Enumerated every place a copy of domain data, a name or a key can persist (ADR-0014 D9). Each
   row gives the reason, the mitigation or "not covered", and a named Phase 2 test.

## 3. The model

**What it is.** A small Rust program with no dependencies. Keys are symbolic ids, encryption is a
label naming the key a value needs, and hashes are FNV-1a stand-ins. It checks **reachability**,
not cryptographic strength: the cryptography is assumed sound and reviewed separately at step 2.1.

**What it simulates.**
- A dataset with a wrapping-epoch key in a key holder (KMS stand-in), a dataset key, and per-domain
  keys with derived subkeys (data, tag, name).
- The domains: the dataset domain, directory domains `hr` and `eng`, and a file domain nested in
  `hr`.
- Writes with dedup through a dedup index. Content is shared inside `hr` and also across domains:
  `boilerplate` in `eng` and `hr`, `footer` in `hr` and the dataset domain.
- A metadata-level snapshot, a drain to the remote tier, a metadata and key-store backup, a client
  read (client cache), and pages swapped out to unencrypted host swap.
- Erase of `hr`, which by nesting also erases the file domain, followed by a physical purge.

**Deletion is pessimistic.** A deleted copy moves to a remnant location: freed metadata pages,
device remnants, or old object versions. Only the zeroized process cache really disappears. The
attacker holds every persisted byte, including remnants and backups, plus every key that still
exists.

**Per copy owned by the erased domains**, the model reports `Readable`, `Confirmable only` (a
guessed plaintext can be checked against it) or `Opaque`. It also reports, per scheme:
- surviving files the server can no longer read;
- chunks shared across domains;
- dedup savings;
- how many live chunk copies a keyless scrub can verify.

The four schemes are:

| Scheme | What it is |
|---|---|
| `proposed` | ADR-0014 |
| `proposed-no-roll` | ADR-0014 without the wrapping-epoch roll (rejected option 6) |
| `plain-hash-dataset` | `STORAGE_ENGINE_DESIGN.md` §4 as written: unkeyed plaintext hash as chunk id, dedup per dataset, names under the dataset key (option 1) |
| `convergent` | convergent encryption with global dedup (option 2) |

**How to run** (lab VM, toolchain pinned by the repository `rust-toolchain.toml`):

```sh
cd spikes/s07-erase-domain
cargo test            # 9 tests: claim holds for proposed; each rejected scheme fails
cargo run --release   # prints one Markdown table per scheme; exit 0 iff the proposed claim holds
```

The output should be saved next to this report as `s07-erase-domain/model-output.txt` when it is
run, as for the metadata-engine spike.

## 4. Results

**Executed 2026-12-02 on the lab VM** (output: `spikes/s07-erase-domain/output.txt`). The run
agrees with the expectations below: the erase claim HOLDS for `proposed` and FAILS for
`proposed-no-roll`, `plain-hash-dataset` and `convergent`. The numbers are counts in the model,
not measurements of a system.

### 4.1 Model outcome (expected, confirmed by the 2026-12-02 run)

| Check | proposed | proposed-no-roll | plain-hash-dataset | convergent |
|---|---|---|---|---|
| Erased content (chunks, names, tags, wrapped keys) opaque in every NeroFS location and remnant | yes | **no**: the old wrapped key in the key-store backup and in freed pages unwraps under the live WEK, so everything is readable | **no**: unkeyed tags and addresses confirm guessed content; names (dataset key) readable | **no**: every chunk is confirmable or readable by anyone who guesses the content; names readable |
| Surviving files still readable after erase and purge | yes | yes | **no**: `readme.txt` depends on a chunk sealed with `hr`'s key | yes |
| Chunks shared across domains | 0 | 0 | 2 | 2 |
| Dedup inside a domain (`payroll-copy` reuses all its chunks) | yes | yes | yes | yes |
| Live chunk copies a keyless scrub can verify | all | all | none (the address is over the plaintext) | none |
| Documented residuals still exposed (attributes, domain root name, client cache, swap) | yes, as ADR-0014 D9 rows 1, 4, 6, 7 say | yes | yes | yes |

### 4.2 Design findings

1. **The current §4 chunk id cannot coexist with erase.** An unkeyed plaintext hash outlives the
   key: in manifests, the dedup index, backups and object names. So an erased domain stays
   confirmable. Fix: address chunks by a hash of the ciphertext, and keep a *keyed* plaintext tag
   inside the ciphertext and in the manifest.
2. **Deleting the wrapped key is not enough.** Copies of a wrapped key sit in metadata backups,
   key-store backups, freed copy-on-write pages and journal remnants. They stay unwrappable as long
   as the wrapping key lives. Erase must therefore roll the dataset's wrapping-epoch key and
   destroy the old one in a key holder that can really destroy keys. A flat key store keeps the
   roll cheap: one rewrap per live domain.
3. **Restore must use the current key store.** Because of finding 2, an old backup can only be
   restored together with today's wrapped keys. Erased domains then stay erased and every other
   domain restores.
4. **Dedup scope must equal erase scope, and that is also the trust scope.** Cross-domain dedup
   either breaks survivors or keeps erased content readable. Inside one domain, the Tahoe-LAFS
   attacks still apply to anyone who can write there, so dedup runs at carve time and never on
   the write path, quotas charge logical bytes, and I-31 never queries the index.
5. **Names are the hard part, not chunks.** Chunk erase falls out of the envelope design. Names
   sit in directory-entry keys, the casefold index, journal intents, audit records, protocol
   state and the change feed. Covering them needs keyed-hash directory keys (metadata schema v2)
   and encrypted names in audit records (the hash chain stays verifiable over ciphertext).
6. **Manifests must stay readable without the domain key.** GC, scrub, repair and the post-erase
   purge need chunk addresses once the key is gone. Manifests therefore sit under the dataset key,
   and every plaintext-derived value in them is keyed.
7. **Some things erase cannot remove**: attributes, sizes, tree shape, the domain root's own name,
   client copies, process memory and swap, exported logs, and the key holder's internal copies.
   ADR-0014 D9 lists them with tests, so the claim is narrow and true rather than broad and false
   (T9/T16 finding on I-12, R2-01).

### 4.3 Not done in this spike

- No cryptographic review of the per-chunk-subkey AEAD construction. It is scheduled for step 2.1.
- No check that the pinned aws-lc-rs exposes HKDF and AES-GCM (UNVERIFIED).
- No measurement of anything: name-hash lookup cost, key-roll latency against a real key holder,
  and dedup ratio all belong to step 2.6 or to the Phase 2 tests.
- NIST SP 800-88r2 cryptographic-erase preconditions were not read (only the landing page). No
  compliance wording may cite it until they are.

## 5. Open questions for the owner (decide at step 2.0)

1. **Names in the erase claim.** Should names (directory entries, xattr names, symlink targets,
   names in audit records) be erased with the domain? Recommended: **yes**. Cost: metadata schema
   v2 with keyed-hash directory entries and a changed readdir order. If no, D6 falls back to the
   dataset key, and every name becomes a documented residual.
2. **Erase vs time-locked snapshots (I-14).** May a domain held by a compliance-mode or
   governance-mode snapshot lock be erased? Recommended: refuse while a compliance hold exists;
   allow a governance hold only through a separate role (I-15 quorum later).
3. **Erase delay and role (TM-RW-03).** Erase is the most destructive operation. Recommended: a
   separate role, and a cancellable delay before `KeysDeleted` (24 h default, configurable, 0
   allowed).
4. **Roll window.** Should the wrapping-epoch key roll at once per erase, or in a batch?
   Recommended: batched within a window of at most 24 h; the receipt shows `KeysDeleted` and
   `Destroyed` times separately.
5. **Key holder for Phase 2.** Which destroy-capable key holder is implemented first (Vault or
   OpenBao transit, TPM NV index, or a cloud KMS)? And is a local sealed key file allowed for
   erase-capable datasets, with the receipt capped at `KeysDeleted`? Recommended: allow it with
   the cap, and implement one destroy-capable holder in Phase 2.
6. **Dedup default and scope.** Confirm that dedup stays off by default, and that losing
   cross-domain dedup is accepted.
7. **Domain limits.** What is the maximum number of domains per dataset, and who may create file
   domains (admin or policy only, or any user)? Recommended: admin or policy only in Phase 2; the
   limit is set in the Phase 2 plan.
8. **Exported audit and logs.** May exported audit records (syslog, OTLP) carry plaintext names?
   If yes, erase cannot cover them (D9 row 9). Recommended: ids and encrypted names only, with a
   per-share opt-in for plaintext names.
9. **`statfs` free space.** Report physical free space, which is a coarse same-domain dedup
   oracle, or logical? Recommended: physical (what admins expect), with the leak documented.
10. **FIPS builds.** Is FIPS a target? If yes, the address uses SHA-256 and the tag uses
    HMAC-SHA-256 (the algorithm ids already allow this). If no, the FIPS build path is dropped
    from the 2.1 test matrix.
