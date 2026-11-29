# T8 - New product and engineering ideas for NeroFS

Status: DONE_WITH_CONCERNS (see section 5). Date: 2026-11-29. Author: ideas worker (T8).

## 0. Method, honesty rules

- Inputs read: `docs/PRODUCT_VISION.md`, `docs/ARCHITECTURE.md`, `docs/COMPETITOR_FEATURE_MATRIX.md` (all, esp. §6-8), `docs/UPSTREAM_CODE_ANALYSIS.md` (§1-3, appendix §9-10), `AGENTS.md`.
- This is **judgment work, not evidence work**. Nothing here is verified against external sources. Every "prior art to check" entry is a *name to be verified by the verification worker*; I make no claim about what those products actually do (all are UNVERIFIED unless the repo docs already cite them).
- Evidence anchors inside the repo are cited as `doc §` (e.g. `ARCH §4.3`). Claims about DittoFS come from `UPSTREAM_CODE_ANALYSIS.md` and are as good as that file.
- Labels: **[SPECULATION]** = plausible but unproven feasibility or value; **[FIRM]** = follows directly from an existing documented design element or documented gap.
- Effort: S (<1 eng-month), M (1-3), L (3-9), XL (>9). Estimates are guesses by the author. Phases are the 1-7 plan from the project docs (1 = core/journal/metadata, 2 = NFS/VFS, 3 = SMB, 4 = NeroNet/agents, 5 = S3/WebDAV/SFTP, 6 = HA/replication, 7 = hardening/sign-off), as implied by ARCH §6-8 and PRODUCT_VISION; the actual phase table was not in my inputs (UNVERIFIED mapping).
- AGENTS.md constraints respected: no custom cryptography (ideas use established primitives only), no weakening of durability, deny-by-default.

Index (36 ideas): Integrity I-01..I-06 | Security I-07..I-16 | Cross-protocol I-17..I-19 | Performance I-20..I-23 | Operations I-24..I-27 | NeroNet I-28..I-29 | Client I-30..I-31 | AI-adjacent I-32..I-33 | Developer experience I-34..I-36.

---

## 1. Integrity

### I-01 Merkle-rooted, verifiable snapshots
- **Problem:** Snapshots are only as trustworthy as the metadata engine; silent corruption or tampering of a snapshot (or a restore from remote tier) is undetectable. Competitors give checksums per block (ZFS) but not a single verifiable root per point-in-time.
- **How:** Chunk manifests (FastCDC + BLAKE3, ARCH §4.1) are already content-addressed. Hash each file's manifest list into a file node, directories into a tree over (name, inode, attrs-hash, child-hash), giving a root hash per snapshot. Root is written to the journal and the hash-chained audit log (I-06). `nerofs snapshot verify <id>` walks and re-verifies; restore and replication compare roots. Incremental: only dirty paths rehash (persistent tree).
- **Phase:** 1 (manifest/tree format), 3-6 (verify/replicate). **Effort:** M. **Risk:** hashing metadata incl. xattrs/ACL canonically is subtle; hot-directory rehash cost. [FIRM on feasibility, SPECULATION on overhead].
- **Depends:** metadata schema (ADR-0004), manifest format, canonical ACL serialization.
- **Measure:** 100% of injected single-bit corruptions in chunk, manifest or dirent detected by verify; snapshot-create overhead < X% of write throughput (X set in benchmark plan); root equality across replica restore.
- **Prior art to check:** ZFS (Merkle block tree), Btrfs send/receive, restic/borg/Kopia repo formats, Git, Datomic-style persistent trees, Noms/Dolt prolly trees, Perkeep.

### I-02 Continuous, rate-limited scrub with read-repair
- **Problem:** DittoFS verifies BLAKE3 only on remote fetch; local tier is CRC32 and a corrupt journal-only block gives EIO with no second copy (`UPSTREAM §9.1 item 4`). Cold data rots unseen.
- **How:** Scrub is a journaled, resumable background job (cursor persisted) that walks chunk manifests, re-reads local and (sampled) remote chunks, verifies BLAKE3, and repairs from the other tier (local<->remote) or replica (Phase 6). Runs in the QoS "background" class (I-22), paced by observed foreground latency. Reports bytes verified, errors, time-since-last-verified per dataset as Prometheus metrics. Never repairs silently: each repair is an audit event.
- **Phase:** 1 (job framework + verify), 6 (replica repair). **Effort:** M. **Risk:** read amplification on remote tier (egress cost) - needs sampling policy; repair races with GC.
- **Depends:** I-03 (strong local checksum), I-22 (scheduler), GC holds.
- **Measure:** time to detect injected corruption (target bound per dataset size); foreground p99 latency regression under scrub < agreed budget; % of data verified within N days.
- **Prior art to check:** ZFS scrub/resilver, Btrfs scrub, Ceph deep-scrub, RustFS bitrot healing (`COMPETITOR §6`), Lustre LFSCK.

### I-03 End-to-end ingest checksums (wire to disk) with algorithm agility
- **Problem:** DittoFS has CRC32 locally, BLAKE3 only remote (`UPSTREAM §3`). A corrupt buffer between wire and journal is checksummed *after* corruption.
- **How:** Journal records carry a strong checksum (BLAKE3 or XXH3 for hot path, with algorithm id in header) computed once at ingest and reused as the chunk id input where possible. Where the protocol supplies integrity data (S3 `x-amz-checksum-*`/Content-MD5, SMB3.1.1 signing/encryption, NFS-over-TLS/krb5i), verify it and compare against the stored value ("verified-from-client" flag in the audit). Optional per-share "verify on read" at cache fill (not every read).
- **Phase:** 1 (format), 5 (S3). **Effort:** S-M. **Risk:** CPU cost on small writes; double hashing if chunk id differs from record checksum. [FIRM]
- **Depends:** journal record format (must carry algo id now).
- **Measure:** injected-bitflip tests at each stage (NIC buffer sim, page cache sim, disk) detected before ack for supplied-checksum protocols; CPU/GB cost in benchmark.
- **Prior art to check:** ZFS/Btrfs checksum-on-write, AWS S3 additional checksums, T10 DIF/PI, Ceph BlueStore checksums.

### I-04 Self-describing remote objects (disaster recovery from the bucket alone)
- **Problem:** In DittoFS remote objects are not self-describing; without the Badger metadata the bucket is unreadable as files, and catalog backup is design-only (`UPSTREAM §7`, `§10.2`).
- **How:** Each packed block carries a footer index (chunk ids, offsets, lengths, owning dataset/format version); periodic signed "manifest checkpoints" (metadata snapshot + I-01 root) are uploaded under a well-known prefix; keys wrapped under a recovery key (I-12). `nerofs recover --from-bucket` rebuilds metadata from the latest checkpoint plus journal-less delta scan of blocks. Enables "metadata backup" which `PRODUCT_VISION C6` already lists as a dropped-for-scope DittoFS capability worth restoring.
- **Phase:** 1 (object format), 4-6 (recover tool). **Effort:** M-L. **Risk:** checkpoint cadence = RPO; large namespaces make restore slow; key escrow.
- **Depends:** I-01, I-12, object plane format versioning.
- **Measure:** full-loss restore drill: RTO per TB and namespace size; zero-metadata recovery test passes in CI nightly.
- **Prior art to check:** restic/Kopia/borg repositories, Duplicacy, JuiceFS metadata backup, Ceph RGW multisite, S3 File Gateway.

### I-05 Power-loss and fault-injection campaign with a published durability report
- **Problem:** DittoFS tests fsync failures via a seam but "no real power-loss test" (`UPSTREAM §9.2`). Durability claims in NeroFS ("every reply declares a class", ARCH §4.2) are only credible if tested.
- **How:** `IoBackend` trait (ARCH §4.6) gets a simulated implementation that records every write/fsync/rename and can "crash" at any point, reordering/dropping un-fsynced writes per a configurable disk model (sector tearing, lost cache). Replay journal recovery from each cut; assert the invariants of `UPSTREAM §3` (size never ahead of durable data, ack implies recoverable). Complement with real dm-flakey/dm-log-writes runs on Linux CI. CI publishes a "durability matrix" per release.
- **Phase:** 1. **Effort:** M. **Risk:** disk-model fidelity; false confidence if model optimistic.
- **Depends:** IoBackend trait with injectable clock/IO (I-35).
- **Measure:** number of crash points explored per CI run; zero invariant violations; bugs found before release.
- **Prior art to check:** CrashMonkey/ACE, ALICE, FoundationDB simulation, SQLite crash tests, TigerBeetle VOPR, LevelDB/RocksDB fault-injection env.

### I-06 Hash-chained, externally anchored audit log
- **Problem:** ARCH §3 already specifies append-only, hash-chained audit. A chain defeats edits in the middle but not truncation or full rewrite by a root attacker; auditors want proof.
- **How:** Periodically (e.g. each N records/minutes) emit a signed checkpoint (chain head + count) to an independent sink: a second host, NeroNet peer, S3 bucket with object lock, syslog/SIEM, or an RFC 3161 timestamp authority. `nerofs audit verify` proves continuity between anchors. Checkpoints also bind snapshot roots (I-01). Keys: server audit signing key held separately from admin credentials.
- **Phase:** 2 (log), 4 (NeroNet anchor), 7 (external anchors). **Effort:** S-M. **Risk:** clock trust, key management; signing algorithm choice via approved crypto crate only.
- **Depends:** audit format; trusted-time source (I-14).
- **Measure:** tamper tests: delete/modify/truncate any record, detection rate 100% given an anchor within the window; anchor lag bound.
- **Prior art to check:** Certificate Transparency / Trillian, Sigstore Rekor, Amazon QLDB, auditd + remote log shipping, Immudb.

---

## 2. Security

### I-07 Capability-bound NFS handles with key epochs
- **Problem:** NFSv3 "the handle is the credential" (`UPSTREAM §9.4`). ARCH §4.3 already adds a truncated MAC; open questions: key rotation, cross-restart validity, binding.
- **How:** Handle = `version | dataset | inode | gen | key_epoch | MAC`. Server keeps N active epoch keys (overlap) so rotation never invalidates live handles; a "panic rotate" drops old epochs and forces re-mount. Optionally mix an export/zone-class tag into the MAC so a handle obtained from the `lan` export is invalid on the `neronet` listener. Constant-time verification; MAC truncation length justified in SECURITY_ARCHITECTURE.
- **Phase:** 2. **Effort:** S. **Risk:** 64-byte limit; clients that cache handles long-term across rotations.
- **Depends:** ARCH §4.3, secret store.
- **Measure:** forged-handle fuzz = 0 accepts; rotation test with live clients causes zero ESTALE during overlap.
- **Prior art to check:** Linux `nfsd` file handle fsid/`no_subtree_check` behavior, FreeBSD/NetBSD handle signing, NetApp/Isilon secure export features (UNVERIFIED).

### I-08 Device attestation as a first-class policy input
- **Problem:** Network membership is not identity; spec C2 relies on "device identity is part of every decision" (VISION #4) but no concrete attestation exists.
- **How:** `DeviceContext` (ARCH §4.5) filled from: mTLS client cert issued by NeroNet or a NeroFS enrollment CA; optional hardware-bound key (TPM 2.0 on Windows/Linux, Secure Enclave on Apple, Android Keystore/StrongBox) held by `nerofs-agent`; periodic signed posture claims (OS version, disk encryption on, agent version). Protocols that cannot carry device identity (plain SMB/NFS) are classed `unattested` and policy can restrict them to read-only, specific zones, or non-classified data (I-29). [SPECULATION on posture claims being trustworthy without a full MDM.]
- **Phase:** 4. **Effort:** L. **Risk:** per-OS attestation APIs vary; attestation can be replayed or proxied; support burden.
- **Depends:** agent, NeroNet device identity (needs NeroNet docs, ARCH §8).
- **Measure:** policy test matrix: same user, attested vs unattested device yields different decisions; time to revoke a device (<= 5 s target from ARCH §4.5).
- **Prior art to check:** Tailscale device posture, Microsoft Intune/Entra device compliance, Google BeyondCorp, WebAuthn/FIDO attestation, SPIFFE/SPIRE.

### I-09 Policy-as-code with a verifiable, versioned policy language
- **Problem:** Admins configure access via screens and ACLs that drift; auditors cannot diff policy; competitor examples: Taildrive grants in policy file (`COMPETITOR §6`).
- **How:** Policy snapshot (ARCH §4.5) authored in a small declarative language (candidates: Cedar, CEL, OPA/Rego - pick by evaluation; needs total termination and fast evaluation) stored in Git/catalog, schema-validated, signed, and versioned with a revocation epoch. Static analysis: detect unreachable rules, overly-broad allows, contradiction with deny-by-default. Evaluated as pure function (no I/O).
- **Phase:** 2 (engine), 4 (zone/device attributes). **Effort:** M-L. **Risk:** language choice lock-in; performance on per-op hot path (needs cached compiled decisions bounded by epoch); expressiveness vs safety.
- **Depends:** ARCH §4.5, I-10, I-11, I-24.
- **Measure:** decisions/sec per core on the hot path; 100% of ops audited with policy version; equivalence tests between policy language and ACL evaluation.
- **Prior art to check:** AWS Cedar (and its verified analysis), Open Policy Agent, Google Zanzibar/SpiceDB, Tailscale ACL/grants, Casbin.

### I-10 Explainable access decisions ("why was this denied")
- **Problem:** Cross-protocol permissions (NFSv4 ACL + zone + device + share profile) are opaque; support tickets are "access denied" with no reason; protocol errors (STATUS_ACCESS_DENIED, NFS3ERR_ACCES, S3 403) carry little info.
- **How:** `Decision{allow|deny, reason, audit_id}` (ARCH §4.5) is extended with a structured trace: ordered list of rules/ACEs evaluated, which layer decided (share perm, zone, device, ACL ACE n, semantic profile, lock/lease), and the minimal fix hint. Wire clients get the standard error plus an opaque `audit_id` (and for S3, an `x-nerofs-decision-id` header); admins run `nerofs explain --audit-id X` or `nerofs explain --user U --path P --op write --from zone=neronet`. Trace redaction rules so users never see other principals' info.
- **Phase:** 2. **Effort:** S-M. **Risk:** leaking policy structure to attackers if exposed to clients (so only the id goes on the wire); storing traces costs space (sample or store only denies + sampled allows).
- **Depends:** policy engine returns trace; audit schema.
- **Measure:** % of denies in test matrix with a correct reason; median time to resolve "access denied" tickets in pilot (qualitative).
- **Prior art to check:** AWS IAM Policy Simulator / Access Analyzer / CloudTrail error detail, Windows Effective Access tab, `getfacl`/`accesschk`, SpiceDB `CheckPermission` debug trace.

### I-11 Dry-run policy simulation and replay against real audit history
- **Problem:** Changing policy risks locking out users or opening access; no way to preview impact.
- **How:** `nerofs policy plan -f new.policy` replays the last N days of audit events (principal, device, zone, share, op, object ACL snapshot reference) through the candidate policy and reports: newly denied operations (breakage), newly allowed (exposure), unchanged. Output grouped by user/share. Requires the audit record to include enough decision inputs (store input hash + ACL version).
- **Phase:** 4. **Effort:** M. **Risk:** audit volume and privacy (paths are sensitive); ACL history needed to replay accurately; replay is approximate. [SPECULATION on how faithfully ACL state can be reconstructed.]
- **Depends:** I-09, I-10, audit schema design now.
- **Measure:** simulation vs actual outcome agreement on a staged policy change (>= 99% on replayed ops).
- **Prior art to check:** AWS IAM Access Analyzer policy validation, Kubernetes OPA dry-run/audit, Cloudflare Access policy tester, Terraform plan.

### I-12 Per-file/per-dataset crypto-erase via key hierarchy
- **Problem:** "Delete" on CoW + dedup + snapshots + remote object tiers never reliably erases data; compliance (GDPR erase, decommissioning) needs provable erasure. OCI File Storage uses per-file keys (`COMPETITOR §6`).
- **How:** Key hierarchy: root KEK (KMS/Vault/TPM/passphrase) -> per-dataset KEK -> per-file (or per-directory-subtree/"erase domain") DEK id recorded in metadata; chunk payloads encrypted with AEAD from an established crate. Erasing a domain destroys the wrapped DEK and journals the erase; ciphertext chunks become unreadable even if still in snapshots/remote tier/backups. Dedup conflict: cross-domain dedup leaks and defeats per-domain erase, so dedup is *within an erase domain only* (or convergent encryption is explicitly rejected). Snapshot of erased file shows "erased" marker.
- **Phase:** 1 (format: key-id field in chunk/manifest from day one), 5-7 (UI/policy). **Effort:** L. **Risk:** high - key management bugs lose data; DEK cache in memory; performance; interplay with Merkle roots (I-01 hash ciphertext or plaintext? choose ciphertext-addressed + plaintext hash inside); crypto only via approved crates (AGENTS.md).
- **Depends:** security architecture, KMS integration, I-01, dedup design.
- **Measure:** after erase, scan of local disk, journal, remote bucket and snapshot restore returns no plaintext and DEK unrecoverable; throughput cost of encryption; KMS outage behavior (documented).
- **Prior art to check:** OCI File Storage per-file keys, Linux fscrypt, ZFS native encryption (per-dataset), NetApp secure purge, Cryptomator, AWS KMS key deletion, JuiceFS/SeaweedFS encryption (SeaweedFS AES256-GCM at rest per matrix).

### I-13 Ransomware canaries and inline write-entropy detection
- **Problem:** Matrix §7 gap 5: OSS file servers have no protocol-level ransomware defense beyond snapshots; ONTAP SnapLock/antivirus and S3 Object Lock are the only references.
- **How:** Three layered signals, all server-side and content-light: (a) **canary files** seeded per share/dir with names/types attractive to encryptors; any write/rename/delete by a non-admin principal triggers an alert and a session containment action; (b) **write-entropy sampling**: sample first/last KB of rewritten blocks; high-entropy rewrites of previously low-entropy file types at high rate; (c) **behavioral counters** per principal/session: files modified per minute, extension changes, mass renames, delete rate, vs share baseline (I-33 for learned baseline). Action ladder (policy-configured): alert -> throttle (I-22) -> force snapshot + lock it (I-14) -> make session read-only -> revoke session/device (I-16). Entropy computed while data is already in memory (shares work with I-21 adaptive chunking).
- **Phase:** 4-5. **Effort:** M. **Risk:** false positives (compression, backups, legit encryption such as VeraCrypt volumes); can be evaded by slow or low-entropy encryption [SPECULATION on detection rates]; entropy of already-compressed files is high so baseline per file type needed.
- **Depends:** audit pipeline, snapshot lock, QoS, session revocation.
- **Measure:** detection latency (files lost before containment) against a published set of ransomware emulation scripts; false positive rate on a corpus of normal workloads (compile, backup, media). Bound: "<= N files encrypted before lockout" (N set empirically).
- **Prior art to check:** NetApp ONTAP Autonomous Ransomware Protection, Synology/QNAP ransomware features, Nextcloud ransomware protection app (UNVERIFIED per matrix), Windows FSRM file screening/canaries (File Server Resource Manager), research on entropy detection (e.g. CryptoDrop), Varonis.

### I-14 Immutable, time-locked snapshots (WORM) with tamper-proof time
- **Problem:** Admin account compromise deletes snapshots too; matrix gap 5. S3 Object Lock and SnapLock exist but not for SMB/NFS in OSS.
- **How:** A snapshot (or path-scoped retention rule) can be locked until time T in two modes: *governance* (privileged multi-party override, I-15) and *compliance* (nobody, including root, can shorten or delete until T except by destroying the whole dataset key - which is itself blocked while locks exist). Time source: monotonic server clock cross-checked against NTP/NTS sources and a hardware RTC counter; if clock jumps backward more than a threshold, locks become *longer*, never shorter. Locked state lives in the journal and Merkle root (I-01); GC honors holds (`UPSTREAM §3`). Native File Mode only if the host FS offers it (`chattr +i`/ZFS holds) - else capability-negated (ARCH §4.1).
- **Phase:** 2 (snapshot hold metadata), 5-7 (UI, compliance mode). **Effort:** M. **Risk:** an unremovable lock can fill the disk (quota guard needed); legal semantics of "compliance mode" claims; physical access still wins (document it).
- **Depends:** snapshots, GC holds, trusted time, I-15.
- **Measure:** adversarial test: root-level API attempts to delete/shorten/GC locked data all fail; clock-rollback tests never shorten.
- **Prior art to check:** AWS S3 Object Lock, NetApp SnapLock, ZFS holds, Btrfs read-only snapshots, OCI retention rules (`COMPETITOR §3`), Wasabi/MinIO object lock.

### I-15 Quorum (two-person) approval for destructive and weakening admin operations
- **Problem:** A single compromised admin token can delete snapshots, disable audit, shorten retention, or widen policy.
- **How:** A small catalog of "dangerous operations" (destroy dataset, delete locked snapshot under governance mode, disable audit sink, change auditor, relax durability, rotate/destroy root KEK) require M-of-N approvals by distinct admin principals using step-up auth (WebAuthn). Pending requests are audit events with a TTL; approvals are signed. Break-glass offline path documented.
- **Phase:** 4-7. **Effort:** M. **Risk:** admin friction; small sites have one admin (make it opt-in per operation).
- **Depends:** control plane API, authn step-up, audit.
- **Measure:** none of the listed ops executes with fewer than M approvals under fuzzing of the API; median approval time.
- **Prior art to check:** AWS MFA delete, Vault Shamir/quorum, HashiCorp Sentinel, GitHub required reviews, Google "Multi-party approval".

### I-16 Revocation fan-out with measured bound
- **Problem:** ARCH §4.5 sets a target of <= 5 s to invalidate decisions on revoke; each protocol keeps state (SMB sessions/channels, NFSv4 clients/delegations, S3 presigned URLs and STS tokens, WebDAV/SFTP sessions) so a single epoch counter is not enough. Spec C2 "no new access after leaving".
- **How:** A single `RevocationBus` publishes `(subject: user|device|session|zone-membership, epoch)`. Each edge adapter registers a handler that: SMB - tear down session/tree connect and invalidate channels; NFSv4 - expire client id, recall delegations, drop state; NFSv3 - re-check on next op (stateless; policy per-op, `UPSTREAM §10.1`); S3 - deny-list token ids/presigned signatures until expiry; SFTP/WebDAV - close sessions. NeroNet adapter subscribes to membership changes and publishes. Open handles of revoked sessions are closed with `lease break` semantics, not abandoned. End-to-end latency metric per protocol.
- **Phase:** 2 (bus + NFS), 3-5 (others), 4 (NeroNet source). **Effort:** M. **Risk:** state machines for SMB durable handles on revoke; in-flight writes ordering; false revocation on NeroNet flap (needs hysteresis policy).
- **Depends:** policy epoch, state manager, NeroNet adapter.
- **Measure:** p99 revoke-to-denial time per protocol (<= 5 s target) in the test harness; zero allowed ops after t+bound.
- **Prior art to check:** Kerberos ticket lifetime limits, OAuth token revocation (RFC 7009), Tailscale key expiry/device deauth, SMB `smbcontrol close-share`, Ceph SMB remote control (`COMPETITOR §6`).

---

## 3. Cross-protocol semantics

### I-17 Semantic-profile linter and "protocol lens" view
- **Problem:** C1: one dataset can't carry every protocol's semantics. Users create names that collide by case, S3 keys with `//` or trailing slash, long paths, forbidden SMB characters, reserved names; failures appear far from the cause.
- **How:** Static checker `nerofs profile check <share>` scans an existing tree (and runs on import/native-mode attach) and reports every object that would be invisible, ambiguous or unwritable through each enabled protocol under the declared profile. At runtime `nerofs lens <path>` shows how one object appears via SMB, NFS, S3 key, WebDAV URL, SFTP path (name, case, attributes, ACL projection, xattr mapping, timestamps resolution) and the guarantee table row that applies. Refusals carry a documented error code mapped per protocol (ARCH `PROTOCOL_COMPATIBILITY`). [FIRM: extends C1.]
- **Phase:** 2 (lens), 5 (linter for S3/WebDAV). **Effort:** M. **Risk:** large trees need streaming scan; semantic drift between linter and runtime unless both use the same name-mapping module.
- **Depends:** semantic profiles, casefold index, name-mapping library shared by all edges.
- **Measure:** zero silent name-collision cases in cross-protocol test matrix; linter finds 100% of seeded problems in a fixture tree.
- **Prior art to check:** Samba `vfs_catia`/`mangled names`, macOS NFD/NFC normalization issues, Dropbox/OneDrive naming restrictions linters, `pjdfstest`, S3 key-vs-path mappers (s3fs, goofys, Mountpoint for S3).

### I-18 Unified change feed (one source for every notification protocol)
- **Problem:** SMB CHANGE_NOTIFY, NFSv4 CB_NOTIFY (directory delegations), S3 event notifications, WebDAV sync tokens, and agent sync each need "what changed" - DittoFS implements change notify as a 2,237-line registry (`UPSTREAM §0`). Duplicated logic = divergence.
- **How:** The unified journal (ARCH §4.2) already orders every namespace and data change with an LSN. Expose a per-dataset **change stream** (LSN, op, inode, path-at-time, principal, protocol-of-origin) and derive all notifications from it: SMB change notify and NFS CB_NOTIFY filters, S3 events (to webhook/queue), WebDAV `sync-collection` tokens (= LSN), agent hydration (I-30), replication (Phase 6), search indexer (I-32), anomaly detector (I-33), audit. Consumers hold durable cursors (LSN) so they resume after restarts; ACL-filtered per consumer. [FIRM on journal fit.]
- **Phase:** 1 (journal records carry the needed fields), 2-5 (consumers). **Effort:** M-L. **Risk:** journal truncation vs slow consumers (retention policy / cursor lag alarms); path-at-time on renames.
- **Depends:** journal format, VFS hooks.
- **Measure:** event latency write->notification p99; no missed events across crashes (replay test); one code path serves >= 4 consumers.
- **Prior art to check:** Linux fanotify/inotify limits, Windows USN journal, macOS FSEvents, Ceph RGW bucket notifications, Postgres logical decoding/Debezium CDC, WebDAV `sync-collection` (RFC 6578).

### I-19 Lock and lease inspector with forced-break API
- **Problem:** "Who holds this file and why can't I write?" across SMB handles, NFS delegations, NLM locks, S3 multipart intents. Ceph's SMB module has a remote-control channel to inspect and disconnect clients (`COMPETITOR §6`).
- **How:** State manager (ARCH §4.4) exposes read-only introspection (owner, protocol, client address, lease type, age, blocked waiters) and a privileged, audited `break` operation with protocol-correct semantics (lease break with timeout, then close). Output integrated with `explain` (I-10): a denied/blocked write lists the blocking holder.
- **Phase:** 3. **Effort:** S-M. **Risk:** forced breaks can corrupt client state if done wrongly; privilege and audit required.
- **Depends:** state manager design (must be queryable), API.
- **Measure:** inspector output matches ground truth in 100% of cross-protocol lock test cases; forced break leaves client in a protocol-valid state (smbtorture/pynfs cases).
- **Prior art to check:** Samba `smbstatus`/`net serverid`, Linux `/proc/locks`, `nfsd` state files, Ceph SMB gRPC control, Windows `Get-SmbOpenFile`/`Close-SmbOpenFile`.

---

## 4. Performance

### I-20 Zero-copy read and write paths (where the protocol allows)
- **Problem:** Userspace servers burn CPU on copies; matrix gap 9: SMB Direct/multichannel/RDMA in userspace not demonstrated by any OSS server.
- **How:** Read: cache and journal buffers held as refcounted `Bytes`; fill once (verify checksum at fill, I-03), then send via vectored writes (`writev`/`MSG_ZEROCOPY`), `sendfile`/`splice` for plaintext NFS/WebDAV/S3 over non-TLS, kTLS for TLS where available. Write: receive into page-aligned buffers (`io_uring` provided buffers/registered buffers), append to journal with `O_DIRECT` where benchmarks justify. Limits stated honestly: SMB signing/encryption and TLS userspace crypto require touching the bytes, so zero-copy applies only to unencrypted/kTLS paths. [SPECULATION on net gain; must be benchmarked per ADR-0003 principle "measured, never assumed".]
- **Phase:** 2 (buffer model), 5-7 (io_uring/kTLS/RDMA tuning). **Effort:** L. **Risk:** `unsafe` surface (AGENTS.md inventory); portability (Windows/macOS fall back); lifetime bugs.
- **Depends:** IoBackend trait, buffer abstraction in codecs (design now so XDR/SMB decode borrows from request buffer, `UPSTREAM §10.3`).
- **Measure:** CPU cycles/byte and GB/s at fixed durability vs baseline copy path, on identical hardware; throughput vs DittoFS/Samba under same `BENCHMARK_STRATEGY`.
- **Prior art to check:** Chimera NAS (io_uring userspace, RDMA), ksmbd (kernel SMB Direct), Seastar/DPDK storage servers, Linux `ktls`, `splice`/`sendfile` NFS servers, Ceph Crimson.

### I-21 Adaptive chunking and content-aware data policy
- **Problem:** Fixed FastCDC params (1/4/16 MiB, `UPSTREAM §7`) suit documents but are wrong for VM images, databases, already-compressed media, tiny files.
- **How:** Per-file chunk policy chosen from cheap signals sampled at carve time: write pattern (append-only, random overwrite, sequential), entropy (also feeds I-13), extension/MIME hint, file size. Policies: fixed 64 KiB-1 MiB blocks for random-overwrite files (VM/DB), CDC for documents/source, "no dedup, no compress" for high-entropy media, whole-file object for tiny files (I-23). Policy recorded in the manifest so readers need no knowledge of it. Dedup scoped per erase domain (I-12).
- **Phase:** 1 (manifest supports variable chunk descriptors), 5 (heuristics). **Effort:** M. **Risk:** heuristics can regress dedup ratio; complexity in GC/compaction; a mis-classification never affects correctness, only efficiency. [SPECULATION on gains; measure.]
- **Depends:** manifest format, carver, benchmark corpus.
- **Measure:** dedup ratio and write amplification vs fixed policy on corpora (VM images, source trees, photos, Office docs); CPU cost of sampling < 1%.
- **Prior art to check:** restic/Kopia/borg chunkers, ZFS recordsize per dataset, Btrfs compression heuristics ("incompressible" detection), VDO, Ceph BlueStore compression modes, FastCDC paper.

### I-22 Per-share and per-principal QoS with background classes
- **Problem:** Noisy neighbor, backup/scrub/drain stealing latency from interactive users. Ceph SMB offers per-share QoS (`COMPETITOR §6`), Samba 4.25 adds cluster-wide rate limiting (matrix source [1]); most NFS servers have none.
- **How:** All I/O enters a class-aware scheduler in front of `IoBackend` (mClock-style: reservation, weight, limit per share/principal/protocol class); background classes (scrub, drain-to-remote, GC, rebuild) have low weight with latency-feedback throttling. Limits apply at the VFS layer so they hold across protocols (a user cannot dodge a limit by switching SMB->S3). Admin sees live per-class queue depth and throttle reasons.
- **Phase:** 2 (hooks in VFS/IoBackend), 4-5 (policy surface). **Effort:** M. **Risk:** fairness under bursty small I/O; interactions with fsync group commit (do not throttle journal commit of already-queued data into starvation).
- **Depends:** VFS interface carries `Principal`/share on every I/O; IoBackend queueing.
- **Measure:** victim workload p99 latency under aggressor load with vs without QoS; limit accuracy within +/-5%.
- **Prior art to check:** Ceph mClock scheduler, Linux blk-cgroup io.max/io.latency, NetApp QoS policy groups, VMware SIOC, Samba rate limiting.

### I-23 Small-file inline storage and namespace batching
- **Problem:** Source trees, `node_modules`, mail, thumbnails: millions of small files make per-file chunking and per-file journal records expensive; DittoFS notes many-small-files hits per-shard carve limits (`UPSTREAM §9.5`).
- **How:** Files below a threshold (e.g. <= 64 KiB, tunable) are stored inline in journal/metadata records and packed into shared blocks for the remote tier; directories get batched readdir+getattr (READDIRPLUS, SMB QUERY_DIRECTORY with attributes, compound requests) served from one metadata page scan; negative-lookup cache; casefold index (ARCH §4.4) avoids O(n) misses. [SPECULATION on thresholds.]
- **Phase:** 1-2. **Effort:** M. **Risk:** metadata engine write amplification; value-size limits of chosen KV engine.
- **Depends:** metadata engine choice (ADR-0004), manifest design.
- **Measure:** files/sec create/stat/read on a 1M-small-file benchmark (e.g. git checkout, untar) vs ext4+kernel NFS, Samba, DittoFS under identical durability.
- **Prior art to check:** ZFS special vdev + small blocks, Lustre Data-on-MDT, CephFS inline data, ext4 inline_data, NetApp inline data, Haystack/f4 (Facebook), SeaweedFS needle volumes.

---

## 5. Operations

### I-24 Declarative GitOps configuration with plan/apply and drift detection
- **Problem:** Operability from day one is a vision pillar; DittoFS config lives in control-plane DB plus files (three stores to back up, `UPSTREAM §10.2`).
- **How:** The full desired state (shares, datasets, backends, identity providers, policies, retention, QoS) is one versioned schema; `nerofs apply -f dir/` computes a typed diff (plan), validates (incl. policy lint I-09, profile lint I-17), shows risky changes (durability relaxed, access widened) needing explicit flag, applies atomically through the control-plane catalog. Server continuously compares live vs last-applied and reports drift; UI/API edits are allowed but flagged as drift or write back as Git commits (optional). Config bundle signed (optional).
- **Phase:** 2 (schema, CLI), 4 (policy/zone). **Effort:** M. **Risk:** schema evolution; secrets handling (references, not values); partial-apply failure semantics.
- **Depends:** control plane catalog, OpenAPI.
- **Measure:** idempotence test (apply twice = no change); RTO to rebuild a server from Git + data; zero config changes without an audit event.
- **Prior art to check:** Ceph `ceph smb apply` (matrix source [4]), Terraform plan/apply, Kubernetes controllers/Operators, Talos/NixOS declarative config, TrueNAS middleware config.

### I-25 One snapshot catalog presented natively on every protocol
- **Problem:** Matrix gap 10: previous-versions UX differs per protocol; admins rebuild each manually.
- **How:** Single snapshot/version catalog in the metadata engine exposed as: SMB `@GMT` tokens / Previous Versions (FSCTL_SRV_ENUMERATE_SNAPSHOTS), NFS `.snapshot`-style hidden dir (read-only, per-share option), S3 versioned reads (`versionId` mapped to snapshot LSN) on object/mixed shares, WebDAV `/.snapshots/` collection and `Version` headers, SFTP virtual dir. Read-only at the VFS layer; ACLs evaluated at the *snapshot's* ACL state; recycle-bin (trash) uses the same catalog.
- **Phase:** 2 (NFS), 3 (SMB), 5 (S3/WebDAV). **Effort:** M-L. **Risk:** ACL-at-time semantics; very large snapshot counts; SMB protocol details.
- **Depends:** snapshot design, I-01, VFS read-only overlay.
- **Measure:** same restore scenario performed via each protocol returns byte-identical content; Windows Explorer previous-versions test passes.
- **Prior art to check:** Samba `vfs_shadow_copy2`, NetApp `.snapshot`, ZFS `.zfs/snapshot`, S3 versioning, OneDrive/Dropbox version history.

### I-26 Flight recorder: protocol-level trace ring buffer that replays in the test harness
- **Problem:** Cross-client bugs (macOS Finder, Windows Explorer quirks) are impossible to debug without packet captures, and customers will not hand over pcaps of private data.
- **How:** Each connection keeps a bounded ring of decoded, redacted protocol events (op, ids, status, timing, lock/lease transitions; payload hashes instead of content; names optionally hashed). On error/slow-op/admin trigger, the buffer is dumped as a support bundle in the same format the parity harness records (AGENTS.md: record -> port -> diff). A support bundle can be replayed deterministically against a dev build (I-35).
- **Phase:** 2. **Effort:** M. **Risk:** privacy (redaction correctness), overhead on hot path (lock-free ring, off by default for payload hashes).
- **Depends:** edge adapters' structured event layer, parity-case format.
- **Measure:** percentage of field bugs reproducible from a bundle without the customer environment; overhead < 1-2% CPU when armed (to be measured).
- **Prior art to check:** rr/Pernosco ideas, Wireshark/tshark SMB/NFS dissectors, `nfsstat`/`nfsdebug`, Datadog/Sentry breadcrumbs, FoundationDB trace logs.

### I-27 Online format migration with dry-run and rollback window
- **Problem:** DittoFS durability knobs changed meaning and "migration code paths are high risk" (`UPSTREAM §9.1 item 5`).
- **How:** Every on-disk structure (journal, manifest, metadata schema, object blocks) has a version stamp and a *capability set*. Upgrade flow: `nerofs upgrade --plan` (reads only, lists transformations and estimated time/space), `--apply` (staged, dual-read), then a rollback window during which the old binary can still read; only `--finalize` makes it irreversible. Binary refuses to open newer formats rather than guessing.
- **Phase:** 1 (version fields) - tooling later. **Effort:** M. **Risk:** testing every N->N+1 path forever; writers supporting two formats.
- **Depends:** format design discipline in Phase 1.
- **Measure:** upgrade matrix CI (every released version -> current) with crash injection mid-upgrade; zero data loss.
- **Prior art to check:** ZFS feature flags, PostgreSQL pg_upgrade, CockroachDB version gates, Samba cluster functional level (matrix §6), LevelDB/RocksDB format versions.

---

## 6. NeroNet integration (interface not yet specified; all items depend on NeroNet docs, ARCH §8)

### I-28 Zone-aware policy, LAN-preferred path selection and instant share discovery
- **Problem:** Same share reachable via LAN and NeroNet; users should transparently use the fastest allowed path and find shares without typing hostnames; policy should differ by zone.
- **How:** Network gate classifies each connection (`lan`, `neronet`, `public`, `unknown`, ARCH §2). Policy attributes include zone and zone-specific limits (e.g. `neronet`: bulk read throttle, no delete; `lan`: full). Agent discovers servers via mDNS/DNS-SD on LAN and a NeroNet directory service off-LAN, caches endpoints per share, probes latency, prefers LAN, fails over to NeroNet; SMB multichannel/NFSv4.1 session trunking used where supported so one session spans interfaces; mid-session zone change triggers re-evaluation and optional step-up (revocation bus I-16). Discovery responses reveal only shares the authenticated device may see (no unauthenticated enumeration).
- **Phase:** 4. **Effort:** L. **Risk:** spoofed mDNS announcements (require server identity verification by key); zone transitions mid-write; protocol limits on mid-session path change.
- **Depends:** NeroNet adapter, agent, device identity (I-08).
- **Measure:** time-to-first-mount from a cold client; failover time on LAN loss with open files; zero unauthenticated share listings in tests.
- **Prior art to check:** Tailscale MagicDNS/DERP path selection, Bonjour/Avahi SMB advertisement, SMB multichannel, NFS trunking RFC 8881, Syncthing local discovery, ZeroTier.

### I-29 Data classification labels as a policy dimension
- **Problem:** Zone and device rules are blunt: "no confidential data on mobile over NeroNet" needs per-object sensitivity.
- **How:** Labels (e.g. `public/internal/confidential/restricted`, custom) stored as a first-class metadata field (inherited from parent, overridable with permission, never user-spoofable on the wire). Policy: `(label, zone, device-attestation)` -> allow/deny/read-only/no-offline-cache (I-30). Labels propagate through copy/rename within NeroFS; exposed through xattr (`user.nerofs.label` read-only for non-privileged) and S3 object tags. Labels also drive retention/immutability defaults (I-14) and crypto-erase domains (I-12).
- **Phase:** 1 (metadata field reserved), 4 (policy). **Effort:** M. **Risk:** label drift/mislabeling; propagation on cross-share copy; UX.
- **Depends:** metadata schema, policy engine inputs.
- **Measure:** negative tests: restricted object never readable from disallowed zone/device via any protocol; label propagation correctness on rename/copy/hardlink fixtures.
- **Prior art to check:** Microsoft Purview/Azure Information Protection sensitivity labels, Windows Dynamic Access Control claims/classification, SELinux MLS, AWS Macie tags.

---

## 7. Client experience

### I-30 Cross-OS on-demand files with a policy-bounded offline cache
- **Problem:** Remote and mobile users want to browse everything and open files without syncing all; spec C2 admits caches cannot be fully revoked.
- **How:** `nerofs-agent` presents placeholders using native OS facilities: Windows Cloud Files API (Cloud Filter), macOS File Provider, Linux FUSE (or plain NFS/SMB mount when preferred), iOS File Provider, Android SAF/DocumentsProvider. Hydration pulls only needed chunks (I-31). Offline cache: encrypted at rest with a device-bound key (I-08), size/age quotas, server-pushed policy bounds (labels I-29 decide "never cache", "cache for 24 h", "pinned"), TTL after which an offline copy requires re-validation; on revoke the agent evicts and key-shreds (best-effort, honest about residual risk, VISION C2). Conflict handling: server version wins and client copy is kept as a conflict file; never silent overwrite.
- **Phase:** 4 (desktop), later (mobile). **Effort:** XL. **Risk:** very high - per-OS APIs and bugs; sync conflict semantics; support load; Windows Cloud Files / File Provider require signed apps and have limits [SPECULATION on timeline].
- **Depends:** agent, change feed (I-18), device identity, labels.
- **Measure:** time to first byte on a 10 GB file open; offline-bound enforcement tests per OS; data-loss incidents = 0 across conflict test matrix.
- **Prior art to check:** OneDrive Files On-Demand, Dropbox Smart Sync, Nextcloud virtual files, iCloud Drive/macOS File Provider, rclone mount, Cryptomator vaults, Google Drive for desktop.

### I-31 Chunk-aware delta transfer ("has-chunks" protocol) for agent and S3 clients
- **Problem:** WAN/NeroNet uploads of large changed files re-send everything; the server already holds a content-addressed chunk map.
- **How:** Agent chunks locally with the same FastCDC parameters (policy id from I-21), sends chunk BLAKE3 list; server answers "missing" set; only missing chunks uploaded, then the file manifest committed atomically (visible on close, journaled). Reverse direction: downloads only chunks not in the local chunk store. Respect authorization: a client must not learn whether arbitrary hashes exist (dedup oracle attack): `has-chunks` is answered only for chunks the principal could read or for hashes the client proves it holds (e.g. prove knowledge via challenge on a random subrange). Optional S3 extension header set for multipart (documented as non-standard).
- **Phase:** 4-5. **Effort:** M-L. **Risk:** dedup side-channel leaks (cross-user existence oracle); interaction with per-domain encryption (I-12): dedup only within domain; protocol versioning.
- **Depends:** manifest and chunk id format, agent, authz on chunk existence.
- **Measure:** bytes sent vs file size for typical edits (e.g. 1% change -> ~<5% transfer); oracle test: unauthorized principal learns nothing about presence.
- **Prior art to check:** rsync, Dropbox block-level sync, Syncthing block exchange, restic/Kopia, casync/desync, Microsoft Remote Differential Compression (RDC), LBFS (low-bandwidth FS).

---

## 8. AI-adjacent (NeroBrain) - only where privacy holds

### I-32 Local, ACL-faithful semantic and full-text search index
- **Problem:** Finding files by meaning across SMB/NFS/S3 data; cloud AI would leak data and violate "private by default".
- **How:** Optional per-share indexer subscribes to the change feed (I-18), extracts text with sandboxed parsers (separate process, seccomp/job objects; untrusted-input rule), builds full-text plus embedding index using a *local* model. Index entries are tagged with the object's ACL version; queries run as the caller and **every hit is re-authorized by the policy engine** before display (index never bypasses authz). Index is encrypted with the dataset key and inherits crypto-erase (I-12): erasing a domain drops its index shards. No telemetry, no network egress by default; model weights are a deployment artifact. Embedding inversion/leakage risk documented. [SPECULATION on usefulness vs resource cost on small servers.]
- **Phase:** 5-7 (post-core). **Effort:** L. **Risk:** high attack surface (parsers), index leaks content to an admin who cannot read the files (design decision: index readable only via query path); model supply chain; resource usage.
- **Depends:** I-18, I-12, policy engine API for bulk authorization.
- **Measure:** no hit ever returned for an object the caller cannot read (property test over random ACL sets); recall/precision on a labelled corpus; indexing throughput per core; zero outbound connections in network tests.
- **Prior art to check:** Elasticsearch/Meilisearch/Tantivy, Windows Search/Spotlight (ACL filtering), Nextcloud Full Text Search, Glean/Dropbox Dash permission-aware search, Microsoft Purview.

### I-33 Metadata-only behavioral anomaly detection
- **Problem:** Insider exfiltration, compromised accounts, mass-read before ransomware; content inspection is both costly and privacy-hostile.
- **How:** Features derived only from audit/change-feed metadata (ops per minute by class, distinct directories touched, bytes read, time-of-day, zone, device, rename/delete ratios), per-principal and per-share rolling baselines (simple robust statistics first: EWMA/MAD; learned models only if they beat the baseline). Output: scored alerts with explanation (which feature deviated), feeding the response ladder (I-13) and SIEM. Models and features are local; export to NeroBrain is aggregated or pseudonymized with admin opt-in. [SPECULATION: false-positive rate in small teams may make it noisy.]
- **Phase:** 5-7. **Effort:** M. **Risk:** false positives; privacy of behavioral profiles (employee monitoring regulation) - must be a documented, admin-visible, auditable feature with retention limits.
- **Depends:** audit/change feed schema, I-13.
- **Measure:** precision/recall on injected scenarios (mass copy, off-hours access) over a recorded workload; alert volume per 100 users per week.
- **Prior art to check:** Varonis, Microsoft Defender for Identity/Cloud Apps, Splunk UBA, Elastic anomaly detection, Wazuh.

---

## 9. Developer experience

### I-34 Embeddable library mode (`nerofs-embed`)
- **Problem:** Hard to test or reuse a storage core that only exists as a daemon; NeroOS/NeroCloud and desktop apps could use a local NeroFS volume.
- **How:** Crate boundary design (ARCH §6: core never imports protocols) makes VFS + journal + metadata + storage usable as a library with in-process `Vfs` API (no network), pluggable `IoBackend` (in-memory/real), no global state (fix of `UPSTREAM §10.3` package-global pattern), no background threads unless explicitly spawned (caller drives or opts-in to runtime). Used by: tests, tools (fsck, recover, migrate), agent local cache, embedded NeroOS storage. Stable API only after explicit ADR; semver'd.
- **Phase:** 1 (design constraints), 2+ (publish). **Effort:** S-M if designed in; L if retrofitted. **Risk:** API stability burden; unsafe misuse by embedders.
- **Depends:** trait-based dependency injection, no globals, runtime-agnostic core [FIRM: cheap now, expensive later].
- **Measure:** the conformance suite and a sample app run in-process; core crate compiles with no network dependency.
- **Prior art to check:** SQLite, RocksDB/redb embedding, `fuse-backend-rs`, Chimera's VFS module model (matrix §6), JuiceFS SDK, OpenDAL.

### I-35 Deterministic simulation testing (clock, network, disk, scheduler)
- **Problem:** Distributed and stateful protocol bugs (lease break races, grace period, failover) are rare, non-reproducible bugs; DittoFS has 268 skipped tests and concurrency-heavy files (`UPSTREAM §9.2`, §9.3).
- **How:** All time, randomness, I/O and network access in core and edges goes through injectable traits (`Clock`, `Rng`, `IoBackend`, `Transport`). A simulator runs client models + server in one thread under a seeded scheduler injecting faults (drops, reorders, partitions, fsync failures, clock skew); any failure is reproducible by seed. Properties checked: durability invariants (I-05), lock exclusivity across protocols, lease/delegation break correctness, revocation bound (I-16). Run for hours in CI on many seeds.
- **Phase:** 1 (design rule: no direct `std::time`/`std::fs`/sockets in core). **Effort:** M-L, but only cheap if adopted at Phase 1 [FIRM].
- **Depends:** AGENTS.md rule additions; async runtime compatible with simulation (ARCH §4.6 chose Tokio - must confirm a deterministic mode, e.g. a current-thread runtime plus virtual time; feasibility UNVERIFIED).
- **Measure:** bugs found per CPU-hour; seeds replayed to green; coverage of state machines.
- **Prior art to check:** FoundationDB simulation, TigerBeetle VOPR, Antithesis, Jepsen, `turmoil` (Tokio), `madsim`, `loom`/`shuttle` for concurrency.

### I-36 Conformance kit as a product (scorecard runnable against any server)
- **Problem:** Parity with DittoFS and comparisons with Samba/ksmbd/Chimera (spec, VISION C7) need a repeatable, neutral yardstick; marketing claims of "compatibility" are usually unverifiable (the README-vs-code problem in this very project).
- **How:** Package the record/replay parity cases (AGENTS.md) plus wrappers for pjdfstest, smbtorture, WPTS, pynfs, Connectathon, s3-tests as `nerofs-conformance` with one scoreboard (pass/fail/skip-with-reason per feature, mapped to `PROTOCOL_COMPATIBILITY.md`). Runs against NeroFS, DittoFS, Samba, etc.; results published with environment manifests. Skips require a reason code (fixing the 268-unexplained-skip anti-pattern). Licenses of each suite must be checked before bundling (matrix §8 notes).
- **Phase:** 1 (harness), continuous. **Effort:** M (continuous). **Risk:** license of bundled suites (GPL for smbtorture - run as external tool, do not bundle); maintenance of wrappers; benchmark/compat claims must follow AGENTS.md no-fabrication.
- **Depends:** test environment (Linux VM lab, Windows/macOS clients).
- **Measure:** scoreboard stable and reproducible across two machines; number of features with an executable test / total documented features.
- **Prior art to check:** Samba `smbtorture`, Microsoft WindowsProtocolTestSuites, pynfs, Connectathon, pjdfstest, Ceph s3-tests, ChromiumOS `fs-test`, fstests (xfstests).

---

## 10. Ranking: top 10 by value / effort

Scoring is the author's judgment (value to differentiation and risk reduction divided by effort); not measured. Ties broken by "cheap now, expensive later".

| Rank | ID | Idea | Why (value / effort) |
|---|---|---|---|
| 1 | I-10 | Explainable access decisions | S-M effort; directly serves vision pillar #1 and support load; deny-by-default is unusable without it |
| 2 | I-35 | Deterministic simulation (with I-05 durability campaign) | Biggest bug-finding lever for a stateful multiprotocol server; costs little only if adopted in Phase 1 |
| 3 | I-14 | Immutable time-locked snapshots | M; answers a gap with no OSS competitor (matrix §7.5); mostly metadata and GC rules |
| 4 | I-18 | Unified change feed from the journal | M-L but collapses 5+ notification mechanisms into one and unlocks I-30/I-32/I-33; free byproduct of the unified journal |
| 5 | I-13 | Ransomware canaries + entropy detection (with I-14, I-16 response ladder) | M; top buyer-visible differentiator; builds on parts above |
| 6 | I-01 | Merkle-rooted verifiable snapshots | M; manifest is already content-addressed; strongest integrity story, ties to I-04 and I-06 |
| 7 | I-24 | GitOps declarative config with plan/apply | M; vision pillar #6; Ceph shows demand; cheap if catalog is designed for it |
| 8 | I-16 | Revocation fan-out with measured bound | M; delivers spec C2 "no new access" and ARCH's 5 s target; mostly wiring |
| 9 | I-03 + I-02 | End-to-end ingest checksums, then continuous scrub | S-M then M; closes DittoFS weakness (`UPSTREAM §9.1.4`); format field needed now |
| 10 | I-36 | Conformance kit as a product | M, continuous; makes every other claim checkable; supports parity and marketing |

Close misses: I-12 (crypto-erase: very high value, L effort, hard), I-31 (delta transfer: high value, M-L), I-25 (unified snapshot catalog), I-22 (QoS), I-34 (library mode).

## 11. What must change the architecture now (Phase 0-2) vs what can be added later

### Design in now (retrofit is very expensive; each is a format, trait or schema decision)

| ID | Decision to take in Phase 0-2 | Why it cannot wait |
|---|---|---|
| I-12 | Key id / erase-domain field in chunk and manifest formats; encryption scope = erase domain; dedup scoped to domain | Changing chunk addressing and dedup scope after data exists means rewriting all data |
| I-01 | Content-addressed manifest tree format with canonical metadata hashing and a stored root per snapshot | Merkle structure must be the native snapshot representation, not an add-on |
| I-03 | Checksum algorithm id in journal and chunk headers; strong local checksum | Journal format is the on-disk contract (also I-27 version stamps) |
| I-04 | Self-describing block footer/index and checkpoint concept in the object format | Object layout is hard to change once buckets are populated |
| I-18 | Journal records carry principal, protocol-of-origin, path-at-time/parent ids so a change feed can be derived | Missing fields cannot be reconstructed later |
| I-10 / I-11 | `Decision` carries structured trace; audit records store decision inputs (policy version, ACL version, zone, device) | Audit schema needs the inputs now for explain and replay |
| I-06 | Audit record format with chain + checkpoint/anchor structure; separate signing key concept | Chain format and key separation in SECURITY_ARCHITECTURE |
| I-14 | Snapshot/hold metadata, trusted-time source and "locks only get longer" rule in snapshot and GC design | GC holds already exist upstream; time model is a core invariant |
| I-16 | Revocation bus abstraction in edge adapter contract; per-protocol revoke handlers required by trait | Each adapter must implement it from the start |
| I-22 | Principal/share/class on every VFS and IoBackend call; queueing point in IoBackend | Changing signatures later touches every crate |
| I-29 | Label field reserved in metadata (inherit semantics) | Schema migration is cheaper if reserved |
| I-35 / I-05 / I-34 | Injectable Clock/Rng/IoBackend/Transport; no globals; runtime-agnostic core (check Tokio determinism, ADR-0003) | Retrofitting determinism into a built core is rarely achieved |
| I-07 | Handle key epoch field and overlap rotation | Handle format is a wire/persistence contract (ARCH §4.3) |
| I-21 | Manifest supports variable-size/variable-policy chunks | Manifest format |

### Can be added later (additive on top of the above)

I-02 scrub (after I-03), I-08 attestation, I-09 policy language choice (engine interface fixed now, language swap later), I-11 simulation tool, I-13 detection logic, I-15 quorum approvals, I-17 linter and lens, I-19 inspector, I-20 zero-copy paths beyond the buffer model, I-23 small-file inline (if metadata engine supports values), I-24 GitOps (if catalog schema is declarative), I-25 snapshot overlays, I-26 flight recorder, I-27 upgrade tooling (version stamps are the only "now" part), I-28 NeroNet path selection, I-30 on-demand client, I-31 delta transfer (needs I-21 manifest only), I-32 search, I-33 anomaly detection, I-36 conformance kit.

## 12. Concerns and caveats

1. **No external verification done.** All "prior art" lists are leads, not findings; the verification worker should check whether each idea is already in a product and downgrade "novelty" accordingly. Ideas such as ransomware canaries/entropy detection and WORM exist in some products (e.g. ONTAP per matrix); differentiation is delivering them across all protocols in an open, memory-safe server.
2. **Scope risk.** Many ideas are individually M but together exceed the capacity implied by `PRODUCT_VISION C3` ("single-node excellence first"). Recommend adopting only the "design in now" subset in Phase 0-2 and scheduling the rest by measured demand.
3. **Phase mapping is inferred** (phase table not in my inputs). Adjust after reading the project plan.
4. **Cryptographic items (I-06, I-12, I-14, I-31) need a security review** and must use only crates named in `RUST_TECHNOLOGY_EVALUATION.md` (AGENTS.md: no custom crypto). Dedup + encryption + per-file erase (I-12 vs I-21 vs I-31) conflict and require an ADR before any format is frozen.
5. **Tokio vs deterministic simulation (I-35)** is an unresolved tension with ADR-0003; feasibility UNVERIFIED.
6. **Privacy-sensitive items (I-32, I-33, I-13)** need an explicit data-protection design (retention, admin visibility, employee-monitoring law); treat as opt-in per share.
