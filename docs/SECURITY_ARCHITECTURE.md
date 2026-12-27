# NeroFS — Security Architecture

> Status: **Proposed** (Phase 0, 2026-11-29). Threats and their tests are in `THREAT_MODEL.md`.
> This document describes the target. **Built today:** trusted zones and exports, `AUTH_SYS` with squashing
> and reserved ports, signed file handles, permission checks (mode bits and ACLs), bounded parsers with fuzz targets, a
> crash-safe journal. **Not built, or not reachable from the server:** Kerberos, TLS, users and login, the
> policy engine, encryption at rest, the audit trail, signed releases. `THREAT_MODEL.md` §4.0 has the
> state of every threat.

## 1. Principles

1. **Deny by default.** No share, protocol, listener or zone is reachable until a policy allows it.
2. **AuthN ≠ AuthZ.** Authentication produces a `Principal`; authorization is a separate policy
   evaluation with the principal, device, network zone, share, operation and object ACL as inputs.
3. **Least privilege for the process.** Non-root service user; only `CAP_NET_BIND_SERVICE` if a
   port < 1024 is bound; systemd sandboxing; seccomp profile; read-only root in containers.
4. **No custom cryptography.** Only vetted libraries (provider chosen in
   `RUST_TECHNOLOGY_EVALUATION.md`), standard protocols (TLS 1.3, SMB3 AES-GCM, Kerberos, SigV4).
5. **Memory safety at the edge.** Every wire parser is safe Rust, bounds-checked, with a fuzz target.
6. **Everything security-relevant is audited** in one protocol-neutral audit stream.

## 2. Identity

| Source | Protocols | Notes |
|---|---|---|
| Local users and groups | all | Argon2id password hashes; NT hash stored only if NTLM is enabled for the share (documented risk) |
| LDAP / OpenLDAP / FreeIPA | all | bind + search; RFC2307 / SFU attributes for UID/GID; TLS required (no skip-verify flag in production builds) |
| Active Directory | SMB (Kerberos, NTLM), NFS krb5 | domain join as a machine account; idmap_ad / idmap_rid compatible with DittoFS mapping |
| Kerberos | SMB, NFS (RPCSEC_GSS krb5/krb5i/krb5p) | keytab in secret store, rotation without restart |
| OIDC | API, web UI, WebDAV, S3 (STS-style temporary keys) | PKCE for browser flows |
| SAML | web UI only, if required by customers | Phase 6 |
| Service identities | API, S3 | scoped tokens / access keys, expiring, revocable |
| Devices | all (as policy input) | mTLS certificates from enrolment, or NeroNet device identity |

UID/GID/SID mapping: one `IdMap` service; stable algorithmic mapping for local users (machine SID
+ RID formula, as DittoFS `pkg/auth/sid/mapper.go`) so migrated data keeps owners; AD via RFC2307
attributes or RID ranges; unmapped identities map to a per-dataset "nobody" and are audited.

## 3. Authorization

- Policy model: RBAC for administration (roles: owner, admin, operator, auditor, share-admin);
  per-share access rules (principal/group × permission set) evaluated before object ACLs; object
  ACLs are NFSv4-style (bit-compatible with Windows ACEs), POSIX mode as a projection.
- Access-based enumeration: listings (SMB srvsvc, NFS exports, S3 ListBuckets, WebDAV PROPFIND)
  show only what the caller may access (DittoFS added this for srvsvc in v0.37.0).
- Squash modes per share (`none`, `root_to_guest` default, …) apply to every protocol.
- Tenant isolation: each tenant has separate datasets, keys and policy namespace; no shared chunk
  ids across tenants (dedup scope ≤ tenant) to prevent cross-tenant confirmation attacks.
- Policy decisions are explainable: every deny carries a machine-readable reason, visible to
  admins (`nerofs policy explain`), never leaked in detail to the client.

## 4. Transport security

| Protocol | Requirement |
|---|---|
| SMB | SMB 3.1.1 with pre-auth integrity; signing required; encryption AES-128/256-GCM preferred; SMB1 never; guest disabled by default |
| NFS | Kerberos (krb5i/krb5p) or NFS-over-TLS (RFC 9289) for untrusted zones; AUTH_SYS only in zones the admin marks as trusted, and never for the `public` zone. NFS-over-TLS is there, off by default (`[listener.tls]`); it names computers, not users, so until krb5 exists NFS listeners are enabled only in zones the admin marks trusted. The network gate (zone classification and listener binding, ADR-0008) is in place before the first listener (Phase 3) |
| HTTP (API, S3, WebDAV) | TLS 1.3 (1.2 allowed by config), HSTS for the UI; SigV4 for S3 |
| SFTP | SSH with modern KEX/ciphers only; keys or certificates; no password auth by default |

## 5. Data protection

Encryption at rest per dataset (all tiers, including local journal and metadata — DittoFS left
these plaintext), keys wrapped by a KEK from: local sealed file (TPM-sealed where available),
HashiCorp Vault / OpenBao, KMIP, or cloud KMS. Crypto-erase on dataset deletion. Authenticated
NFS file handles (keyed MAC, `ARCHITECTURE.md` §4.3).

## 6. Ransomware resilience

- Immutable, time-locked snapshots on a schedule (Virtual Object Mode).
- Detection signals (Phase 6): write-entropy spikes, mass rename/extension change, canary files;
  response policy: alert, throttle, or switch the principal's sessions to read-only.
- Recovery: point-in-time restore of a share or of the files a principal changed after time T.

## 7. Audit

Append-only, hash-chained; the newest hash is kept on another machine instead of signed checkpoints (WP-3-AUDIT section 8);
records: authentication, policy decision (deny always; allow sampled or full per share),
administrative change, share access, data deletion, key operations. Export: syslog (RFC 5424),
OTLP logs, JSON files. Retention and integrity verifiable with `nerofs audit verify`.

## 8. Supply chain and build

`cargo deny` (advisories from the RustSec database, licenses, bans, sources) in CI, which stands in for `cargo audit` (R-1.8-9); dependency review for
every new crate (maintenance, `unsafe` count, license); pinned CI actions by SHA; reproducible
builds; SBOM (CycloneDX) and signed artifacts (Sigstore/cosign) per release; `cargo vet` or
`cargo crev` evaluation in Phase 1.

## 9. Unsafe inventory

| Module | Reason | Mitigation |
|---|---|---|
| `crates/nerofs-storage/src/uring.rs` (feature `io-uring`, Linux, opt-in; WP-1.7b, R3-11) | Pushing an io_uring submission entry hands the kernel raw pointers to a buffer and a file descriptor, plus registered fixed buffers (`FixedPool`, 32 × 64 KiB) for small transfers (eight `unsafe` blocks: the request entries, the wake-up read of the `eventfd`, freeing `WakeBuf`, `register_buffers`, `free_raw_bufs`, `FixedPool::ptr`, `copy_from_slice`, and `copy_to_vec`); descriptors come only from a `std::fs::File` recognised at registration (R-1.7b-12) | Every buffer, descriptor and file handle an entry refers to is owned by the in-flight table (or `FixedPool`, which has no `Drop` impl and is only unregistered/freed on clean shutdown with `table.live == 0` and `in_use == 0`) from before the push until its completion is reaped, never freed or moved in between; on an abnormal thread exit both leak what may still be in flight and `Table::drop` fails affected write/allocate/sync files (R-1.7b-5). Tests: `src/tests/uring.rs`, the whole storage suite and the VFS real-file tests on this backend (`NEROFS_TEST_BACKEND=uring`, `NEROFS_VFS_IO_BACKEND=uring`, also in CI), the VFS SIGKILL loop and power cuts on the lab VM. G2 review with the `security` tag. No fuzz target: the module parses no input |

Every future entry needs: justification, `// SAFETY:` comments, tests, fuzzing where it parses input, reviewer sign-off.

## 10. Vulnerability handling

See `SECURITY.md`. CI fuzzes every target of `fuzz/` for a minute on each push and for 12 minutes
every night; longer runs are started by hand. A crash found by fuzzing is a
security bug until triaged otherwise.

## 11. Certificate and secret lifecycle (Proposed; nothing implemented)

Closes the spec §11 gap "secret and certificate management". All choices are proposals pending an ADR; tool
names (ACME, CRL, OCSP) are standard mechanisms, not yet evaluated crates (crate choice goes through
`RUST_TECHNOLOGY_EVALUATION.md`; no custom cryptography).

| Topic | Proposal |
|---|---|
| Server certificates | Two supported sources, chosen per deployment: (a) a NeroFS-operated internal CA (offline root, online intermediate, per-server leaf certificates); (b) ACME (RFC 8555) against an operator-chosen CA for names reachable by the CA. Operator-supplied certificate files are always allowed. Default lifetime of leaf certificates 90 days or less. |
| Device certificate enrolment | A desktop agent or device enrols with a one-time token issued by an admin (RBAC role `admin`); the agent generates its key locally (TPM/secure enclave where available, `CROSS_PLATFORM_STRATEGY.md`), sends a CSR, and receives a short-lived client certificate used for mTLS and as the `DeviceContext` input to the policy engine. Enrolment and every renewal are audit events. |
| Rotation | Server and client certificates are renewed automatically before expiry (target: at two thirds of lifetime). Listeners reload certificates without restart. Handle MAC keys rotate with the two-key overlap of `ARCHITECTURE.md` §4.3; Kerberos keytabs rotate without restart (§2); dataset KEKs rotate by re-wrapping data keys, not by re-encrypting data. |
| Revocation | Preferred: short-lived certificates (device certificates in days, not months), so revocation is mostly expiry. Where longer lifetimes are required: CRL published by the internal CA and/or OCSP; the policy engine also denies by device id on revocation-epoch change (≤ 5 s target, `ARCHITECTURE.md` §4.5), independent of certificate expiry. |
| Secret store options | Local sealed file (0600, TPM-sealed where available) as the minimum; systemd credentials (`LoadCredential=`); HashiCorp Vault / OpenBao; KMIP; cloud KMS (§5). Secrets are write-only through the API and never logged (`THREAT_MODEL.md` TM-CR-05). |
| Backup of keys | Backups contain wrapped keys only; the KEK is backed up separately under admin control. Loss of the KEK means loss of the data, which is shown in the encryption UI. |
| Open questions | Which internal-CA implementation (own with vetted crates vs an external CA such as step-ca); OCSP stapling support in the chosen TLS stack; HSM support. `UNVERIFIED` until evaluated. |
