# NeroFS — Threat Model

> Status: **Proposed** (Phase 0, 2026-11-29). Mitigations are Planned unless their row or PROJECT_STATUS §1 says Implemented.
> Inputs: `ARCHITECTURE.md` (§3 trust boundaries, §4 decisions), `MASTER_SPECIFICATION.md` §11,
> `PRODUCT_VISION.md` (C1–C7), `UPSTREAM_CODE_ANALYSIS.md` (DittoFS v0.37.0 facts, `file:line` there).
> Method: STRIDE per trust boundary, then one risk row per threat named in spec §11.
> Ratings are qualitative judgements by the author, not measurements. Test IDs are **proposed names**
> to be registered in `TESTING_STRATEGY.md`; most do not exist, and existing tests often have other names
> (§4.0). External claims carry a URL or are
> marked `UNVERIFIED`.

## 1. Scope, assets, attackers

### 1.1 Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | File content (all tiers: journal, local chunks, remote objects, client caches) | Confidentiality, integrity |
| A2 | Metadata and namespace (inodes, dirents, ACLs, manifests) | Loss makes remote objects unreadable (DittoFS: remote objects are not self-describing, `UPSTREAM_CODE_ANALYSIS.md` §7) |
| A3 | Journal (WAL) | Acknowledged-but-not-yet-drained data lives only here |
| A4 | Credentials and keys: user secrets, NFS handle MAC key, SMB session keys, KMS/chunk encryption keys, S3 access keys, backend credentials, TLS keys, API tokens | Compromise defeats every other control |
| A5 | Policy snapshot, catalog (users, groups, shares, backends) | Controls who gets A1 |
| A6 | Audit log | Evidence; must be tamper-evident |
| A7 | Availability of the service | Business impact |
| A8 | Release artifacts and dependencies | Supply chain |
| A9 | Client device cache and agent state | Residual data after "leaving the network" (C2) |

### 1.2 Attacker classes

| Class | Capability |
|---|---|
| X1 Unauthenticated network attacker on an authorized network (LAN or NeroNet member) | Sends arbitrary bytes to any listener; passive sniffing and active MITM on unencrypted segments |
| X2 Authenticated low-privilege user | Valid credentials for some shares; tries to exceed them |
| X3 Malicious or compromised client device/agent | Holds a legitimate session and device identity; can replay, fork the agent, copy everything it can read |
| X4 Malicious tenant admin | Admin of one tenant; tries to reach another tenant |
| X5 Compromised backend (remote object store operator or bucket attacker) | Reads/writes/deletes remote objects, replays old objects |
| X6 Local host attacker (unprivileged process or other container on the server host) | Reads files in data dirs, ptrace, abuses sockets |
| X7 Supply-chain attacker | Poisons a crate, build tool, container base image or release artifact |
| X8 Physical attacker | Steals a disk or a server |
| X9 Ransomware on a legitimate client | Encrypts everything the user can write, via any protocol |

Out of scope for Phase 0 (listed so they are not assumed covered): a compromised hypervisor or kernel
of the NeroFS host; hardware side channels; denial of service by a saturating network flood beyond
what rate limiting and zone policy bound; the NeroNet fabric's own internals (no interface
documentation was provided, `ARCHITECTURE.md` §8).

## 2. Data-flow diagram with trust boundaries

```mermaid
flowchart LR
  subgraph TB0["TB0 Untrusted: any network peer (lan / neronet / public / unknown)"]
    CL[Clients: SMB, NFS, S3, WebDAV, SFTP]
    AG[nerofs-agent on client device]
    ADM[Admin browser / CLI / IaC]
  end
  subgraph TB1["TB1 Server process (nerofs-server)"]
    NET[Network gate<br/>zone classification + NeroNet adapter]
    subgraph EDGE["Edge adapters: parse untrusted bytes"]
      E1[nfs / smb / s3 / dav / sftp]
      E2[api]
    end
    AUTHN[AuthN providers]
    POL[Policy engine]
    AUD[Audit log]
    VFS[VFS + state manager]
    META[Metadata engine]
    JNL[Journal]
    DP[Data plane]
    CP[Control plane / catalog]
  end
  subgraph TB2["TB2 Server host OS"]
    FS[(Local disks: journal, metadata, data)]
    SEC[(Secret store / key file / TPM or KMS)]
    GSS[GSSAPI helper process]
  end
  subgraph TB3["TB3 External services"]
    IDP[(LDAP / AD+KDC / OIDC)]
    OBJ[(Remote object store)]
    OPS[(Prometheus / OTel / SIEM)]
  end
  CL & AG --> NET --> E1
  ADM --> NET --> E2
  E1 --> AUTHN
  E2 --> AUTHN
  AUTHN <--> IDP
  AUTHN <-. IPC .-> GSS
  AUTHN --> POL --> VFS
  POL --> AUD
  VFS --> META
  VFS --> JNL --> DP
  META --> FS
  JNL --> FS
  DP --> FS
  DP <--> OBJ
  E2 --> CP --> META
  AUTHN --> SEC
  DP --> SEC
  AUD --> OPS
  AUD --> FS
```

Boundaries crossed (each is analysed in §3): TB0→TB1 (network gate, edge adapters, authn),
TB1 internal (edge → policy → VFS; VFS → state/metadata/journal), TB1→TB2 (disk, secrets, helper),
TB1→TB3 (identity, remote store, telemetry), plus the agent on TB0 devices, the build/release
pipeline, and the NeroNet adapter.

## 3. STRIDE per trust boundary

Legend: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service,
E elevation of privilege. Threat IDs refer to §4.

| Boundary / component | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| **B1 Edge adapters** (ARCH §3 Edge) | Forged NFS AUTH_UNIX uid (TM-AC-02), forged handle (TM-AC-03) | Malformed XDR/SMB/HTTP frames corrupting parser state (TM-MP-01) | Missing per-op audit id (TM-AC-06) | Verbose protocol errors leaking paths (TM-MP-04) | Request flood, compound-request amplification, huge READDIR (TM-MP-02, TM-MP-03) | Parser memory bug → code exec (TM-MP-01, mitigated by safe Rust) |
| **B2 Network gate** | Source-IP spoofing on LAN, fake NeroNet identity (TM-NW-01) | Zone table tampering via config (TM-NW-02) | Unlogged zone decisions | Public listener exposed by mistake (TM-NW-03) | Pre-auth connection exhaustion (TM-MP-02) | "Zone = trust" confusion (membership treated as permit; TM-NW-04) |
| **B3 AuthN** | Credential stuffing, NTLM relay, Kerberos ticket replay (TM-CR-01..04, TM-RP-01) | Downgrade of SMB dialect/signing (TM-AC-04) | Auth failures not attributable | Secrets in logs/core dumps (TM-CR-05) | Account lockout abuse | Guest/anonymous fallback (TM-AC-05) |
| **B4 Policy engine** | Device identity spoof (TM-CC-01) | Stale snapshot after revocation (TM-AC-07) | Decision without audit id (TM-AC-06) | Decision reason leaks existence (TM-AC-08) | Slow policy eval | Confused deputy: admin-as-root mapping (TM-PE-02) |
| **B5 VFS / state manager** | Lock owner spoof across protocols (TM-PE-04) | Lost update via protocol asymmetry (TM-PE-05) | — | Cross-tenant dataset confusion (TM-XT-01) | Lock/lease table exhaustion, lease-break stall (TM-DS-02) | Path traversal, symlink escape (TM-PT-01..05, TM-PT-07) |
| **B6 Metadata + journal** | — | Corruption, torn writes, skew (TM-MC-01..05) | Journal edit to hide actions (TM-MC-06) | Plaintext metadata on disk (TM-CX-03) | Journal full / fsync failure (TM-DS-03) | — |
| **B7 Data plane + remote object store** | Fake backend endpoint (TM-BE-03) | Remote object swap/rollback (TM-BE-01) | — | Plaintext chunks at rest/in transit (TM-CX-02) | Backend outage fills journal (TM-DS-03) | Backend credentials over-privileged (TM-BE-02) |
| **B8 Control plane / API** | Stolen admin token (TM-CR-06) | Config injection, IaC drift (TM-NW-02) | Admin action without audit (TM-AC-06) | Secrets returned by API (TM-CR-05) | API brute force | Tenant admin → global admin (TM-XT-03) |
| **B9 Agent on client device** | Cloned agent, stolen device cert (TM-CC-01) | Agent binary swapped (TM-SC-03) | Offline actions not attributable | Cache residue after leaving network (TM-CC-02) | — | Agent privilege (service runs as root/SYSTEM) (TM-CC-04) |
| **B10 Supply chain** | Typosquat/dependency confusion (TM-SC-01) | Poisoned crate or CI step (TM-SC-02) | Unsigned releases | Build leaks secrets | — | Malicious `build.rs`/proc-macro (TM-SC-02) |
| **B11 NeroNet adapter** | Attacker claims NeroNet device id (TM-NW-01) | Relay modifies traffic (TM-NW-05) | — | Relay sees plaintext (TM-NW-05) | Relay drop/partition (TM-PA-01) | VPN membership treated as access (TM-NW-04) |

## 4. Threat register

Likelihood and impact: L/M/H. "Design ref" points at the section that holds the mitigation;
"proposed" means the doc is not written yet, so the reference is a promise, not a fact.
Residual risk is what remains **after** the mitigation works as designed.

### 4.0 What the code does today (2026-12-22)

A code review compared every row with the code. **Where a row below reads as if a mitigation exists and
this table says otherwise, this table is right.** The review was done by agents of this project; it is
not an external audit and not a certification. "Library" means the code exists and is tested, but the
server has no configuration that uses it.

| State | Rows | What to know |
|---|---|---|
| Built and tested | TM-AC-03, TM-AC-05 (NFS), TM-CF-01, TM-CX-01, TM-DS-03 (explicit failure), TM-MC-01, 02, 05, 07, 08, TM-MP-01, 03, 04, 06, TM-PE-01, 07, TM-PT-01, 02, 03, 07, TM-RP-01, 03, TM-SC-05, 08 | TM-MC-05: the journal header carries the dataset id, there is no instance id. TM-AC-05: `AUTH_NONE` is accepted as the anonymous user |
| Partly built | TM-AC-01, 02, TM-CR-05, 07, 08, TM-CX-06, TM-DS-04, TM-JR-01, TM-MC-03, TM-MP-02, 05, TM-NW-01, 02, 03, 04, TM-PA-01, 04, TM-PE-02, 03, 04, 05, TM-PT-04, 05, TM-SC-01, 06, 07, TM-XT-01, 04, 05 | See the notes below |
| Experimental, off by default | TM-CX-02, 03, TM-MC-04, TM-PA-03, TM-RP-02, TM-XT-02 | Encryption, the remote tier and object mode can be switched on for a new dataset (WP-2.2c). Going back to an old copy of the metadata, whole or of a single row, is not detected. Separate S3 credentials for each dataset are up to the configuration. **In a dataset without them, the default, data, metadata and journal are plaintext on disk** |
| Not built | TM-AC-06, TM-CR-04, TM-DS-01, TM-MC-06, TM-NW-05, TM-PE-06, TM-RW-01 to 04, TM-SC-02, 03 | No Kerberos or TLS: **NFS traffic and identities are cleartext**. No audit trail of file operations and no hash chain. Quotas exist, but are off until an administrator turns them on. No signed releases or SBOM |
| Not applicable yet | TM-AC-04, 07, 08, 09, TM-CC-01 to 05, TM-CR-01, 02, 03, 06, TM-CX-04, 05, TM-DS-02, TM-NW-06, TM-PA-02, TM-PL-01 to 08, TM-PT-06, TM-RA-01 to 08, TM-SC-04, TM-XT-03 | The component does not exist |

Notes on the partly built rows:

- **TM-AC-01:** there is no `decide()` step; access is the zone, the export and the permission check of the
  VFS. `nerofs-nfs` does import the VFS.
- **TM-AC-02:** only uid 0 and gid 0 are squashed by default; `all_squash` is an option. An export accepts
  only reserved source ports by default (`require_reserved_port`), so an ordinary user of a trusted client
  cannot forge a uid. Root on such a client still can.
- **TM-CR-05, TM-CX-06:** the server process is not dumpable and secrets are redacted in debug output. Not every key
  buffer is wiped and none is locked in memory; the S3 client library keeps its own unwiped copies of the credentials.
- **TM-CR-07:** handle keys are plaintext in `metadata_dir` (mode 0600), and so are backups of it.
- **TM-CR-08:** there is no switch to skip verification. `ca_file` replaces the trusted CAs of one S3 store or OpenBao server, for both; the file must not be writable by others. There is no lint.
- **TM-DS-04:** a directory depth limit is not enforced on every path.
- **TM-JR-01:** the segment tag of journal format 3 is what lets recovery trust a later record as proof.
  For the last acknowledged records, which have no later one, the durable mark is that proof (ADR-0005, amendment). It is synced
  after 50 ms without writes: damage to a batch younger than that, together with a power cut, still looks like a torn tail.
  Whoever can write to the journal directory can remove the mark; the file system rights protect it like the segments.
- **TM-MC-03:** checksums exist in object mode only. In native mode damage by the disk to the contents
  of files is not detected. The scrub checks journal, metadata and name index there, and the contents in object mode only.
- **TM-MP-02:** memory after authentication is bounded per connection, not for the whole server. While a disk hangs a
  connection can hold more than its 16 requests, see the row.
- **TM-MP-05, TM-XT-04:** the metrics listener is the only HTTP service on the network. It has no login and no TLS, and binds
  loopback unless `allow_remote` is set. The admin channel is HTTP on a Unix socket, see TM-PE-03.
- **TM-NW-01, 03:** the zone comes from the peer address only, and `address` has no loopback default. In the
  `[neronet]` zone the listener accepts from the tunnel's interface only and the node on the host says who the device
  is (`crates/nerofs-server/tests/neronet.rs`); what remains is trust in that node, in its socket's directory and in
  NeroNet's control plane, and for a device behind a NeroNet gateway, in the gateway.
- **TM-PA-01:** the write verifier changes at every start; the partition test named in the row does not exist.
- **TM-PA-04:** the zone is checked when a connection opens.
- **TM-PE-03:** the only management interface is the local socket of ADR-0020. The kernel names the caller, only uid 0 and the
  server's own account are served, unknown fields are errors, and changes are logged before and after
  (`nerofs-server/tests/admin.rs`: `another_user_gets_nothing`). There are no roles and there is no REST API yet.
- **TM-PE-05, TM-PT-05:** rules exist in the VFS, and `profile` in the configuration selects them (Experimental with the rest of WP-2.2c).
- **TM-SC-01:** no vendored registry.
- **TM-SC-06, TM-SC-07:** processes, not code.
- TM-BE-01, TM-BE-02 and TM-BE-03 appear in §3 and have no row yet.

### 4.1 Unauthorized access and authentication bypass

| ID | Asset | Attacker | Attack | L | I | Mitigation (design ref) | Test that proves it | Residual risk |
|---|---|---|---|---|---|---|---|---|
| TM-AC-01 | A1 | X1 | Access a share with no credentials through a listener that "forgot" to require auth | M | H | Deny by default; every op passes `decide()` (ARCH §4.5); no code path from edge to VFS without a `Principal`; edge crates cannot import VFS directly (crate graph rule, ARCH §6) | `sec_unauth_matrix`: every protocol × every operation without credentials returns the protocol's denied code; crate-graph CI check | Logic error in a new protocol adapter; covered only by the matrix test |
| TM-AC-02 | A1 | X1, X3 | NFS `AUTH_SYS` (RFC 5531 §8.1; RFC 1057) carries client-asserted uid/gid and no verification. Attacker on the LAN claims uid 0 or the file owner. DittoFS trusts AUTH_UNIX as-is (`UPSTREAM_CODE_ANALYSIS.md` §9.4, `security.md:95-103`) | H | H | AUTH_SYS accepted only on shares whose policy lists `auth_sys` explicitly and only from named CIDR/zone; default for NFS is RPCSEC_GSS krb5/krb5i/krb5p; squash-all by default for AUTH_SYS; AUTH_SYS never confers admin; NFS-over-TLS (RFC 9289) as optional transport hardening | `sec_authsys_default_deny`; `sec_authsys_squash`; interop test with Linux client `sec=sys` vs `sec=krb5p` | AUTH_SYS on a permitted CIDR is still spoofable by any host in that CIDR; an operator who enables it accepts this. Documented, shown as warning in the admin UI **MB-2a (implemented):** AUTH_NONE maps to the anonymous principal, AUTH_SYS parses strictly (body 400 bytes, machine name 255, 16 gids), other flavours get AUTH_BADCRED, uid 0 and gid 0 are squashed to the per-export anonymous ids by default (`root_squash`), and an export is visible only to its configured trusted zones; tests `nerofs-nfs/tests/wire.rs` (credential and zone tests) and the squash tests in `nerofs-nfs/src/rpc.rs`; Kerberos and a per-export `auth_sys` opt-in are not part of MB-2a; behaviour with a Linux client is UNVERIFIED until MB-4 |
| TM-AC-03 | A1 | X1 | NFSv3 file handle is the credential ("the handle is the credential and it outlives restarts", DittoFS `nfs_v3_dispatch.go:94-101`); DittoFS handles are `share:uuid` ASCII, guessable if uuid leaks, share name embedded (`types.go:27-33`) | M | H | Handle = `version|dataset|inode|generation|MAC` with truncated keyed MAC over server secret (ARCH §4.3); per-op `decide()` re-check even for valid handles; MAC key rotation with overlap window; inode ids never reused, generation checked | `sec_handle_forge`: flip each bit, replay across datasets, guess inode/gen; `sec_handle_after_revoke`; `prop_handle_mac_roundtrip` | A leaked **valid** handle still works for a principal the policy allows (same as any NFSv3 server); an on-path observer of unencrypted NFSv3 can harvest handles. Mitigation is policy + TLS/krb5p, not the handle **MB-2a (implemented):** `nerofs-nfs/src/handle.rs` (handle version 1 was 46 bytes and is superseded by the 50-byte version 2 below; HMAC-SHA-256 truncated to 16 bytes via aws-lc-rs, constant-time compare, per-dataset keys in a 0600 file, up to 4 keys so rotation has an overlap); tests: `handle.rs` golden MAC computed independently, bit-flip and cross-dataset tests, `nerofs-server/tests/nfs.rs::zones_see_their_own_ports_exports_and_handles` (a real MNT handle verifies, a flipped bit does not); the per-operation policy re-check belongs to MB-2b **MB-2a round 1 (R-MB2-20):** the handle is version 2, 50 bytes, with a MAC-covered export id; on every decode the export must exist, be visible to the caller's zone and live in the handle's dataset, else the handle is stale and audited, and the squash policy is the handle's export's; tests `wire.rs::a_handle_is_only_good_for_its_export_in_a_zone_that_sees_it`, `handle.rs::the_export_id_is_covered_by_the_mac_and_derived_from_the_name`. Secret files are written atomically and read with `O_NOFOLLOW`, owner and directory checks (R-MB2-23). **Residual:** an inode moved out of the export's subtree by a client of another export stays reachable through a handle bound to the first export, under that export's policy; a subtree check is deferred (`BACKLOG.md` B-P3-03). **MB-2b (implemented):** every handle on the wire, including the second handle of LINK and RENAME, goes through `ExportTable::decode_handle` (R-MB2-33); a handle of another export is refused with XDEV before any VFS call (R-MB2-31); tests `nerofs-server/tests/nfs3.rs::{forged_garbled_and_foreign_handles_are_refused, link_and_rename_across_exports_or_datasets_answer_xdev}`. **Residual (R-MB2-20, N-5):** renaming an export makes its handles stale, and reusing the old name later revives them under the new export's policy, because the export id derives from the name |
| TM-AC-04 | A1 | X1 | SMB/NFS downgrade: force SMB 2.0.2 or disable signing/encryption, or strip negotiate contexts, to enable relay or tampering | M | H | Minimum dialect SMB 3.1.1 by default (3.0/3.0.2 only by per-share opt-in), 3.1.1 preauth integrity hash mandatory (MS-SMB2 §3.3.5.4, §3.2.5.2; https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/); signing required by default; encryption configurable per share; VALIDATE_NEGOTIATE_INFO handled for 3.0/3.0.2; SMB1 never implemented | `sec_smb_downgrade`: offered dialect lists, signing-off flags, tampered negotiate response against reference clients | Legacy clients that need SMB 2.0.2 or SMB1 are refused, not accommodated; the operator can enable 2.1 per share with a warning (PC §1.1, D8) |
| TM-AC-05 | A1 | X1 | Guest/anonymous fallback: bad credentials silently become guest (DittoFS NTLM guest fallback, `security.md:119`; spec C6 notes removed "anonymous fallback on bad NFS credentials") | M | H | No fallback path: failed authentication terminates the session; guest is an explicit named principal with its own share grants, off by default; behavior pinned as a parity "known-diff" ADR | `sec_no_guest_fallback`: wrong password, empty password, unknown user across SMB/SFTP/WebDAV/S3 never yields any grant; guest off by default | Operator enables guest on a share by choice |
| TM-AC-06 | A6 | X2 | Perform an operation that leaves no audit record, or whose record can be tied to no principal | M | M | `Decision{…, audit_id}` returned from every `decide()`; operations without an `audit_id` rejected by the VFS entry point; append-only hash-chained log (ARCH §3) | `sec_audit_complete`: for each op class, one allow and one deny produce one chained record; chain break detected by `nerofs audit verify` | Audit sink down: policy `audit_fail = closed` blocks writes on strict shares; on others, buffered locally. Documented trade-off |
| TM-AC-07 | A5 | X2, X3 | Use a session/handle after user, device or share grant was revoked | M | H | Revocation epoch in policy snapshot; decisions cache only until epoch change; target revoke latency ≤ 5 s (ARCH §4.5, **target, untested**); open SMB sessions and NFSv4 state torn down on epoch bump | `sec_revoke_latency`: revoke during streaming read/write on each protocol, measure time to first denial; fault-inject control-plane delay | Bounded window up to the target; in-flight single op may complete. NFSv3 stateless clients are cut at next op |
| TM-AC-08 | A1 | X2 | Probe existence of paths the user cannot read via different error codes or timing (`ENOENT` vs `EACCES`) | M | L | Access-based enumeration option; when the user has no traverse right, return the same not-found as for absent names; constant-shape errors | `sec_enum_oracle`: compare responses for existing-denied vs absent | Timing differences below measurement noise are not claimed to be eliminated |
| TM-AC-09 | A4 | X2 | Brute-force local/SFTP/S3/API credentials | H | M | Per-source and per-principal rate limit with exponential delay; password hashing with Argon2id (RFC 9106) via a vetted crate (no custom crypto, AGENTS.md); lockout is delay-based to avoid account-lockout DoS | `sec_bruteforce_ratelimit`; unit test on hash parameters | Distributed low-rate guessing; mitigated by MFA/OIDC for admin API |

### 4.2 Credential theft and replay

| ID | Asset | Attacker | Attack | L | I | Mitigation (design ref) | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-CR-01 | A4 | X1 | NTLM relay or capture of NetNTLMv2 hashes from SMB/HTTP auth | M | H | Kerberos preferred; NTLM disabled by default, enabled per realm with signing required (relay needs unsigned sessions); channel binding (EPA) for HTTP NTLM; no NTLMv1 | `sec_ntlm_relay_requires_signing`; interop with `ntlmrelayx`-style harness in lab only (UNVERIFIED tool choice) | NTLM still weak against offline cracking of captured responses |
| TM-CR-02 | A4 | X1 | Kerberos AP-REQ replay; reflection | M | M | Replay cache in the GSS layer (RFC 4120 §3.2.3; RFC 4121); clock skew limit; for SMB the session key binds signing | `sec_krb_replay`: resend captured AP-REQ within skew | Replay cache is per process; HA failover (Phase 6) needs shared cache — open item |
| TM-CR-03 | A4 | X1 | S3 SigV4 request replay or tampering | M | M | Verify full SigV4 incl. `x-amz-date` skew (≤ 15 min per AWS docs https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html), signed payload hash, canonical request; reject unsigned payload on non-TLS | `sec_sigv4_vectors` (AWS published test vectors); replay beyond skew | Replay inside the window of an idempotent request; unavoidable in SigV4 over plain HTTP, so non-TLS S3 listeners are refused outside `lan` zone |
| TM-CR-04 | A4 | X1 | Passive capture of cleartext credentials (SFTP uses SSH so n/a; WebDAV Basic, S3 over HTTP, NFSv3 AUTH_SYS identity) | M | H | TLS required for WebDAV/API/S3 outside a flagged "lab" zone; Basic over plaintext refused; SMB encryption/signing; NFS TLS or krb5p | `sec_cleartext_refused`: plaintext listener on `neronet`/`public` zone refuses to start | LAN operators may allow plaintext explicitly |
| TM-CR-05 | A4 | X6 | Secrets exposed in logs, panic messages, core dumps, `/proc/<pid>/environ`, config API output | M | H | Secret type with redacting `Debug`/`Display`; secrets in files with 0600 or systemd credentials (`LoadCredential=`), not env vars; `PR_SET_DUMPABLE=0`, core dumps off in unit; API never returns secrets (write-only fields); zeroize on drop | `sec_secret_redaction`: grep logs/traces/API output for planted canary secrets; `sec_no_core` | Memory of a live process is readable by root **WP-2.2a (implemented):** `RemoteSecret` (`crates/nerofs-storage/src/object/remote.rs`) redacts `Debug` as `RemoteSecret([REDACTED])` and zeroizes on `Drop` via `zeroize`; `S3Config::validate()` rejects control characters and whitespace across endpoint, bucket, region, prefix, and credentials. **WP-2.2c (Experimental):** the server reads the root key, the OpenBao token and the S3 credentials only from files named in the configuration, after owner, mode, symlink and directory checks; no configuration key takes a secret, a URL with user information is refused, and messages about these files never repeat their content (`crates/nerofs-server/src/storage.rs`). |
| TM-CR-06 | A4 | X1, X2 | Steal admin API token or session cookie (XSS, token in URL, long lifetime) | M | H | Short-lived tokens, refresh rotation, `HttpOnly; Secure; SameSite` cookies, no tokens in URLs, CSP on dashboard; admin API on a separate listener bound to admin zone; OIDC with MFA recommended | `sec_api_token_lifetime`; dashboard CSP test; header check | Browser compromise |
| TM-CR-07 | A4 | X6, X8 | Read server-side keys (handle MAC key, chunk encryption keys, backend credentials) from disk or backups | M | H | Key file 0600, owner `nerofs`; keys never in the metadata DB in plaintext; optional wrapping by external KMS/TPM (provider: UNVERIFIED, evaluated in `SECURITY_ARCHITECTURE.md`, proposed); backups contain wrapped keys only | `sec_key_at_rest`: scan data/metadata/journal/backup for canary key bytes | Root on the host or disk plus key file together. **WP-2.2c (Experimental):** `metadata_dir/keystore` holds wrapped keys only; the root key file must be outside every dataset directory and outside the key holder directory. A copy of `metadata_dir` is still secret: it holds the file-handle keys. With a `local-file` holder, whoever takes the whole machine has the data and the key; `openbao` keeps the wrapping key elsewhere |
| TM-CR-08 | A4 | X1 | `InsecureSkipVerify`-style TLS bypass: DittoFS ships opt-in verification skips in LDAP, netlogon, CLI/apiclient and an unconditional one in a daemon-wait probe (`UPSTREAM_CODE_ANALYSIS.md` §9.4: `ldap/config.go:55`, `apiclient/client.go:62-107`, `netlogon/join.go:338,385`, `daemon_wait.go:105`) | M | H | No "skip verify" switch in release builds; custom CA is supported via trust-anchor config, pinned fingerprints as alternative; `cargo deny`/lint bans `dangerous_configuration`-style rustls APIs outside tests | `sec_tls_verify`: LDAPS, OIDC, S3 backend, CLI→API each reject self-signed/expired/wrong-host certs; CI grep for banned APIs | An operator can add a wrong CA to the trust store. **WP-2.2c (Experimental):** both TLS clients of the server, S3 and OpenBao, always check the certificate and have no switch to skip it. A private CA is set with `ca_file`: for OpenBao it is the only CA trusted, for S3 it is added to the system's. Plain `http://` needs `allow_insecure_http_lab = true`. The OpenBao client is tested against an unknown CA and a wrong host name (`tls_refuses_unknown_ca`, `tls_refuses_wrong_host_name`). Pinned fingerprints, `sec_tls_verify` for S3 and the CI ban are Planned |

### 4.3 Privilege escalation

| ID | Asset | Attacker | Attack | L | I | Mitigation (design ref) | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-PE-01 | A1 | X2 | `chmod`/`chown`/ACL set by non-owner; setuid/setgid bit abuse via SMB/NFS | M | H | ACL eval and attribute-change permission rules in VFS only; `chown` requires owner-change right per profile; setuid cleared on write by non-owner (POSIX behavior). **Implemented in MB-3 at the VFS level (R-MB3-8..12):** every VFS operation takes a `Principal` (uid, gid, supplementary gids) and applies owner, group, other classes in the Linux order, `_POSIX_CHOWN_RESTRICTED` rules for chown, chmod and utimes, the sticky bit, and clears set-uid and set-gid on a write or size change by a non-root caller and on any SETATTR that carries a uid or a gid, root included, after an explicit mode of the same call (R-MB3-25, as Linux `notify_change`); `access` answers with the same predicates; root squash stays in the NFS adapter, and the owner override is an explicit flag that only lets the inode's owner write or truncate (R-MB3-29). **ACLs (WP-2.4c):** with a stored ACL every one of these checks evaluates it; `setacl` needs ownership, uid 0 or `WRITE_ACL`, and a `WRITE_ACL` delegate cannot chmod and clears set-uid and set-gid | `pjdfstest` chmod/chown/setuid subsets (the suite DittoFS also uses, `UPSTREAM_CODE_ANALYSIS.md` §0); `sec_acl_matrix` | Matches POSIX; no more |
| TM-PE-02 | A1 | X2 | Admin-as-root over SMB / root squash bypass (DittoFS removed "admin-as-root over SMB" as a fix, PRODUCT_VISION C6) | M | H | Control-plane admin ≠ filesystem root; data-plane root only via an explicit `data_admin` role and audited; `root_squash` default on for NFS | `sec_admin_not_root` (VFS level done in WP-2.4c: no group or SID gives a bypass, only uid 0 has one): admin principal over SMB/NFS gets only its ACL rights | Operator grants `data_admin` |
| TM-PE-03 | A5 | X2, X4 | Edit policy/catalog via API without being admin; mass-assignment in REST handlers | M | H | RBAC check per endpoint from a table; OpenAPI schema with `additionalProperties:false`; policy edits require role and are audited | `sec_api_rbac_matrix`; schema fuzz (e.g. Schemathesis, UNVERIFIED tool choice) | Misconfigured custom roles |
| TM-PE-04 | A1 | X2 | Take over another owner's lock/lease/delegation (owner confusion across protocols; NFSv4 clientid hijack) | L | M | State manager keys owners by `(protocol, client/session id, owner)` bound to authenticated principal; NFSv4 clientid confirmation per RFC 7530 §16.33 / 8881; SMB lease keys bound to session | `sec_lock_owner_spoof` | Protocol-level weaknesses accepted from RFCs |
| TM-PE-05 | A1 | X2 | Bypass mandatory byte-range lock by using NFSv3, which does not check it in DittoFS (`UPSTREAM_CODE_ANALYSIS.md` §5 asymmetry; UNVERIFIED by test upstream) | M | M | All protocols call `check_io` (ARCH §4.4); NFSv3 locks are advisory per RFC 1813/NLM but a mandatory SMB lock blocks NFSv3 I/O on shares with profile `windows`/`mixed`; documented in `PROTOCOL_COMPATIBILITY.md` | `xp_mandatory_lock_nfsv3_write` (cross-protocol conformance) | Behavior differs per profile; users must read the guarantee table |
| TM-PE-06 | A1 | X2 | Exploit local escalation: agent or server running as root with excess capabilities | M | H | Run as dedicated user, `NoNewPrivileges`, capability set only `CAP_NET_BIND_SERVICE` when <1024, seccomp filter, read-only root (`DEPLOYMENT_ARCHITECTURE.md`, proposed) | `sec_unit_hardening`: `systemd-analyze security` score gate (UNVERIFIED threshold); container runs as non-root | Kernel bugs |
| TM-PE-07 | A1 | X2 | Permission bypass through the namespace operations MB-3 adds: a hard link gives access to a file through a directory the caller controls, a rename over a name with several links drops the other names, an exclusive-create retransmission creates or reveals a file without the directory right, a stale or wrong readdir cookie leaks or skips entries, a Phase 1 dataset or an old binary misreads the new records | M | H | Every operation checks the caller in the Linux order (R-MB3-9), `link` needs w+x on the target directory and refuses directories (it checks no right on the source inode, as knfsd; see the residual risk), `rename` and `unlink` apply the sticky rule on the entry and keep the other names (R-MB3-6), a retransmission returns the file only when the stored verifier equals the argument and the entry is a regular file (R-MB3-13), a cookie with a wrong non-zero verifier is `BadCookie` and cookies are recorded in the journal so replay is exact (R-MB3-4), a new entry in a set-gid directory takes its group and a caller outside that group cannot create a set-gid program there (R-MB3-31), the `F` stamp carries incompat bit 1 and the journal payload version is 2 so older binaries refuse the dataset (R-MB3-1) | `permission_order_per_operation`, `sticky_directory`, `a_setgid_directory_gives_its_group_to_new_entries`, `rename_over_hard_link_keeps_the_other_name`, `create_exclusive_is_idempotent_and_durable_across_reopen`, `cookie_verifier_and_bad_cookie`, `phase1_stamp_and_payload_v1_are_refused`; property test `vfs_agrees_with_the_model` over 10 000 sequences with five principals; crash tests `crash_link_and_unlink_survivor_is_atomic`, `crash_symlink_is_atomic`, `crash_cookie_index_matches_dirents`; fuzz target `vfs_record_decode` | ACLs (WP-2.4c) are protected from an older binary by `INCOMPAT_ACL`, and an owner can grant itself `DELETE` on its file and so remove it from a directory it cannot write (RFC 7530 §6.2.1.3.2, as Windows; the sticky bit prevents it); a lost ACL row falls back to the mode and is not detected (R-2.4c-18); `link` checks no right on the source inode (Linux `protected_hardlinks` is applied by `linkat(2)`, not by `vfs_link`, and knfsd has none): whoever holds a handle of a file can pin it with a name in a directory they control, so the handle must be unforgeable (MB-2) and the adapter must compare the datasets of both handles (`XDEV`); an attacker with host access to the metadata engine can still edit modes (out of scope) |

### 4.4 Path traversal and symlink attacks

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-PT-01 | A1, A2 | X2 | `..` components, absolute paths, NUL bytes, over-long names in any protocol (SFTP, WebDAV, S3 keys, SMB, NFS LOOKUP) | H | H | VFS is inode-based: protocols resolve **one component at a time** against a directory inode; `..` handled by VFS using stored parent links limited to share root; path strings never reach the host `open()` in Virtual Object Mode; names validated (no `/`, NUL, `.`/`..` as names; length limits). **Implemented at the VFS and native-plane level (WP-1.5, R-1.5-6, Phase 1):** the `nerofs-vfs` API takes inode ids and one name per call, applies the name rules of `PROTOCOL_COMPATIBILITY.md` §7.2, and the native data plane names every host file from the inode id alone (`<lo>/<mid>/<id:016x>`), so no client-supplied name reaches the host filesystem; no protocol adapter exists yet, so the per-protocol part stays Planned. Tests: `name_rules_in_order` (`crates/nerofs-vfs/src/vfs/tests/unit.rs`), `shard_layout_and_names_stay_inside_the_root` (`crates/nerofs-vfs/src/data_native.rs`) | `sec_traversal_corpus`: curated and fuzzed paths per protocol; `fuzz_path_resolve` | None designed for Virtual Object Mode. Native File Mode: see TM-PT-03 |
| TM-PT-02 | A1 | X2 | Symlink created via NFS/SFTP/SMB (reparse point) pointing to `/etc/passwd` or another share, then read | H | H | Symlinks are stored as data; the **server never follows a symlink server-side**: resolution is the client's job (NFS READLINK, SMB reparse returns `STATUS_STOPPED_ON_SYMLINK` per MS-SMB2 §3.3.5.9). **Implemented in MB-3:** the VFS stores a symlink target of 1..=4 096 bytes verbatim in the inode (no NUL), `lookup` never follows, `readlink` returns the bytes, and `read`, `write` and size changes of a symlink are `InvalidArgument`; tests `symlink_roundtrip_and_limits`, `lookup_does_not_follow` (`crates/nerofs-vfs/src/vfs/tests/mb3.rs`). Exceptions (WebDAV, S3, SFTP `realpath`) resolve inside the VFS with a hop limit (≤ 40) and the share-root jail | `sec_symlink_escape`: symlink to `/`, `../..`, other share, loops; each protocol | Client-side follow of a symlink to client-local paths is the client's behavior, not the server's |
| TM-PT-03 | A1 | X2, X6 | Native File Mode: TOCTOU between check and open; host-FS symlink swapped in by another process | M | H | Native plane opens relative to a dirfd with `openat2` using `RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS` (Linux ≥ 5.6, https://man7.org/linux/man-pages/man2/openat2.2.html) with a fallback component-wise `O_NOFOLLOW` walk on older kernels; native root must not be writable by other users (checked at startup, warn/refuse) | `sec_native_toctou`: racing rename/symlink swap thread under load; `sec_native_root_perms` | Out-of-band writers with host root are out of scope; guarantee downgrade is shown in admin UI (ARCH §4.1) |
| TM-PT-04 | A1 | X2 | Windows-specific names: ADS `file::$DATA`, `CON`, 8.3 short names, trailing dots/spaces to bypass filters or ACL | M | M | Names normalized/validated by profile; ADS exposed only as xattr-backed streams in `windows`/`mixed` profile; reserved names rejected on `windows` profile | `sec_windows_names` corpus | Interop edge cases listed in `PROTOCOL_COMPATIBILITY.md` |
| TM-PT-05 | A1 | X2 | Unicode confusables / normalization: same visible name under NFC and NFD (macOS) or case variants to evade ACL on a name or collide dirents | M | M | Casefold index with a fixed Unicode version; `mixed` profile refuses names colliding by case (ARCH §4.4); normalization form stored as-is and compared by profile rules; ACLs attach to inodes, not names | `sec_unicode_collision`, `prop_casefold_idempotent` | Visual spoofing of names is a human-factors risk, not prevented. **WP-2.2c (Experimental):** the server offers `profile = "windows"` and `"mixed"`; the default stays `posix`, which compares names byte by byte |
| TM-PT-06 | A1 | X2 | S3 key with `//`, `../`, or very long key mapped onto a directory tree on an `object` profile share | M | M | `object` profile is flat: keys are opaque; on shares that expose S3 and files together, keys containing `..`/empty segments/NUL are refused (HTTP 400 `InvalidArgument`) | `sec_s3_key_corpus` | Documented key restrictions |
| TM-PT-07 | A1, A2 | X2, X6 | Native File Mode path escape: a client path (`..`, absolute, NUL, over-long) or a host tree prepared or changed by another process (symlinks to the outside, absolute symlinks, loops, `/proc/self/...` magic links, a directory swapped for a symlink between or during calls) makes the plane open, create or change a host object outside its root | M | H | `RelPath` validation before any syscall (no `..`, no absolute path, no NUL, name ≤ 255 and path ≤ 4095 bytes); every access resolves from the root descriptor with `openat2(RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS \| RESOLVE_NO_SYMLINKS)` or, on `ENOSYS`, a verified `O_PATH \| O_NOFOLLOW` walk checked with `fstat`; final steps are single-name `*at` calls that never follow a symlink; no symlink is ever followed (TM-PT-02); root writable by group or others, not owned by the server user, or a symlink refused, and `setattr` cannot open the root to group or others; set-user-id refused everywhere and set-group-id refused on files (allowed on directories); one failure latch makes every mutation read-only after a failed sync (`plan/phase-1/WP-1.4.md` rulings 6–11, 16–18) | `crates/nerofs-storage/src/tests/confinement.rs`, `race.rs` (concurrent `RENAME_EXCHANGE` of a directory and a symlink), `props.rs` (10 000 random sequences, both resolvers must agree, outside tree unchanged), fuzz target `storage_path` | Hard links to outside files created on the host by someone with write access to the root are not detected (inode-level, not a path escape); a device node swapped in during the window between the type check and the I/O open is opened first, with possible driver side effects of that open, and refused only afterwards by the (dev, ino) comparison (needs `CAP_MKNOD` on the host); a process with write access inside the root can move a directory out of the root between the resolution of a parent and the final `*at` call, so one operation may act on the moved directory (needs local write access inside the root; limited by the root ownership and mode checks and by the refusal of set-id bits); the hard-link residual relies on `fs.protected_hardlinks=1` (the Linux default) to stop users from linking files they do not own |

### 4.5 Cross-tenant leakage

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-XT-01 | A1, A2 | X2, X4 | Handle/FileId/inode from tenant A used in tenant B's dataset; shared caches key collisions | M | H | `dataset_id` inside the MAC'd handle; caches (chunk, metadata, dedup) keyed by `(tenant, dataset)`; dedup **never crosses tenant boundaries** (cross-tenant dedup is a known side channel, UNVERIFIED literature reference; design decision stated here) | `sec_xtenant_handle`; `sec_xtenant_dedup_oracle`: upload same bytes in two tenants, assert no shared chunk refs and equal timing class | Same-tenant dedup oracles exist (user can learn whether another user in the tenant stored a file). Per-share opt-out |
| TM-XT-02 | A1 | X4 | Shared remote bucket or shared encryption key lets one tenant read another's objects | M | H | Per-tenant (preferably per-dataset) object prefix, credentials and data-encryption key; no shared key across tenants | `sec_xtenant_keys`: decrypt attempt with other tenant key fails | Single backend operator sees all ciphertext |
| TM-XT-03 | A5 | X4 | Tenant admin edits global policy, other tenants' shares or backends | M | H | Catalog objects carry `tenant_id`; RBAC scoped by tenant; global roles separate and few | `sec_tenant_rbac` | Bug in scoping layer |
| TM-XT-04 | A1 | X2 | Quota, usage, audit or metrics endpoints exposing other tenants' names or sizes | M | L | Metrics labels use ids not names; per-tenant API views (the quota calls of the VFS do not check the caller: the Phase 4 API must); Prometheus endpoint on admin zone only | `sec_metrics_label_leak`. **Metrics part implemented**: datasets are labelled by id, no names, paths, peers or error text, loopback unless `allow_remote`: `nerofs-server/tests/metrics.rs::a_failed_journal_turns_readiness_and_the_metric_and_leaks_no_name`, `nerofs-core/src/config.rs::metrics_listeners_are_loopback_unless_opted_in` | Aggregate stats visible to global admin; the metrics endpoint has no login, so every local user can read ids, failure causes and counters, and journal sequence numbers show how much is written |
| TM-XT-05 | A1 | X2 | Residue: freed chunks or journal space reused without clearing | L | M | Journal/segment reads bounded by record framing; chunk reads verified by BLAKE3 against manifest; never serve zero-fill on uncertainty (DittoFS invariant, `localstore.go:42-72`) | `prop_no_stale_bytes` | Raw disk contents (see TM-CX-03) |

### 4.6 Malicious protocol requests

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-MP-01 | A7, A1 | X1 | Malformed XDR, SMB2 compound, HTTP, SSH packets: memory corruption, panics, infinite loops | H | H | Memory-safe Rust parsers; `unsafe` only in inventoried modules (AGENTS.md); length checks before allocation; `panic = abort` is **not** used in the server so a task panic is caught per connection (`catch_unwind` at task boundary) and the session dropped; fuzzing per decoder | `fuzz_xdr`, `fuzz_smb2_header`, `fuzz_compound`, `fuzz_http`, `fuzz_nfs_rpc` (cargo-fuzz/libFuzzer, https://rust-fuzz.github.io/book/); corpus from recorded traffic | Logic bugs and algorithmic complexity still possible **MB-2a (implemented):** bounded XDR (`nerofs-nfs/src/xdr.rs`: no allocation from a claimed length, strict zero padding, trailing bytes refused), record marking (`record.rs`: cap checked at the fragment header, 256 fragments), a failed request task ends the connection; fuzz targets `rpc_call`, `mount3_args`, `rpcbind_args` (10 minutes each) |
| TM-MP-02 | A7 | X1 | Resource exhaustion: millions of connections, SMB credit abuse, NFSv4 client-id/session creation flood, huge opens | H | M | Pre-auth limits per source and zone (connections, bytes, time); max frame sizes (SMB 8 MiB default per MS-SMB2 limits is UNVERIFIED, set by config); per-session credit caps; state tables bounded with LRU on unauthenticated state; accept-queue backpressure | `sec_conn_flood`, `sec_smb_credit_abuse`, `sec_nfs4_clientid_flood`. **Implemented in MB-1** (connection limits, pre-auth idle timeout, no read for denied peers): `nerofs-server/tests/gate.rs::{a_peer_that_never_reads_is_closed_by_the_pre_auth_timeout, the_idle_timeout_is_sticky, data_resets_the_timer_while_unauthenticated, connection_limits_close_the_excess_connection, a_silent_connection_is_closed_after_the_pre_auth_idle_timeout, authentication_ends_the_idle_timeout, shutdown_stops_accepting_and_drains_in_flight_connections, a_handler_that_ignores_shutdown_is_aborted_after_the_drain_timeout}` | Volumetric network DoS outside server control; a client that sends one byte per interval is not stopped by the idle timeout alone (request size and time bounds belong to the protocol parsers, MB-2); after authentication the seam times nothing, so the NFS handler must keep a write deadline per reply (R-MB1-22), otherwise a stalled authenticated client holds a connection slot; the per-peer limit counts the full peer address, so a host that owns an IPv6 /64 can rotate source addresses to get more connections (only `max_connections` bounds it; residual R-MB1-25); a pre-auth peer that reads a few bytes per interval keeps a pending reply alive, because the write timer restarts on every write that makes progress (the bound belongs to the MB-2 per-request time limit, R-MB1-22); denied peers cost one rate-limited log line each (R-MB1-24) **MB-2a (implemented):** at most 16 requests in flight per connection with TCP back-pressure, a 30 s deadline for a started record (slow-drip closes), a 30 s whole-reply write deadline before and after authentication (R-MB1-22), an idle limit of 1800 s after authentication, a mount table bounded to 4096 entries, rate-limited audit lines; tests in `nerofs-nfs/tests/wire.rs` (write deadline, record timeout, slow drip, idle timeout, in-flight bound); the state tables of the NFS procedures arrive with MB-2b **MB-2a round 1:** the record deadline is per record (a pipelined stream is not cut), a request drops its record before it waits for the writer, and before authentication a record over 8 KiB closes the connection (`wire.rs::{pipelined_records_cut_mid_record_never_trip_the_record_deadline, before_authentication_only_small_records_are_accepted}`); an unauthenticated connection holds at most one partial record of 8 KiB and 16 small replies. **MB-2b (R-MB2-27):** the 8 KiB cap is replaced by a process-wide pre-authentication byte budget (64 MiB, shared by the MOUNT, NFS and rpcbind listeners); a connection holds budget for the bytes it has read before its first verified handle and gives it back on authentication, idle close or drop; a wait for budget is bounded by the record timeout. The budget is a filter, not a boundary: an attacker holding many connections open can exhaust it for new unauthenticated peers until the record timeout closes them (tests `wire.rs::{a_one_mebibyte_write_is_read_before_any_mount, idle_peers_cannot_hold_more_than_the_budget}`). A connection also holds at most 8 of the 64 blocking-gate permits (R-MB2-26, `export.rs::one_connection_holds_at_most_its_share_of_the_gate`). **Since 2026-12-23** each dataset has permits of its own, 64 of which one connection holds at most 8; with more than 7 datasets fewer, so that all together are at most 480. A request that runs longer than 10 s gives back its place among the connection's 16, so a disk that hangs does not stop the calls to other datasets. The memory bound of a connection grows by those requests: at most 8 for each dataset that hangs, each with one record of at most a little over 1 MiB, and at most 480 such requests in the whole server. Requests that wait for a permit keep their place and are refused after 5 s (`NFS3ERR_JUKEBOX`); tests `wire.rs::{a_hung_dataset_does_not_stop_the_same_client_on_a_healthy_one, a_hung_dataset_does_not_stop_other_clients_on_a_healthy_one, two_hung_datasets_do_not_keep_every_slot_of_a_connection, a_call_refused_for_a_hung_dataset_is_run_when_the_client_tries_again}`. **Residual:** allowed MNT audit lines are not rate limited (one `info` line per MNT, bounded by 16 requests per connection and the connection limits); the "mount list is full" warning and denials are limited. The metrics listener has its own connection limits, but a local user who fills its 16 slots per address blocks the scraper (an alert on a missing scrape then fires); NFS slots are not affected |
| TM-MP-03 | A7 | X2 | Amplification: READDIR of 10M entries, `Range` requests, S3 ListObjects without limit, recursive PROPFIND `Depth: infinity` | M | M | Cursor-paged listing everywhere (as DittoFS `ListChildren`, `store.go:90`); `Depth: infinity` refused by default (RFC 4918 §9.1 permits servers to refuse); response size caps | `sec_amplification` corpus | Legit heavy users **MB-2a:** EXPORT lists only the exports the zone may see (at most 256 names), DUMP only the caller's own mounts (at most 4096 entries in all), every MOUNT and rpcbind reply is a few hundred bytes at most; **MB-2b:** READDIR and READDIRPLUS pages are bounded by the client count, with 64-bit cookies and a cookie verifier (`nerofs-server/tests/nfs3.rs::readdir_pages_by_cookie_and_checks_the_verifier`); READ and WRITE are capped by the FSINFO maxima of 1 MiB |
| TM-MP-04 | A1 | X1 | Error/banner leakage: server version, internal paths, stack traces in responses | M | L | Generic protocol errors; internal detail only in logs with request id | `sec_error_leak` | Version strings in protocol negotiation unavoidable (e.g. SMB dialect) |
| TM-MP-05 | A1 | X2 | Protocol confusion/smuggling: HTTP request smuggling on WebDAV/S3/API; XML entity expansion in PROPFIND/S3 XML bodies | M | H | Single HTTP stack (hyper) with strict parsing; XML parser with DTD/external entities disabled and size/depth limits; no XSLT | `sec_xxe`, `sec_http_smuggling` corpora. **Metrics endpoint implemented** on hyper: one request per connection, 8 KiB head, 10 s per exchange, DNS names in `Host` refused (rebinding): `nerofs-server/tests/metrics.rs::{hostile_requests_get_one_bounded_answer, a_slow_request_is_cut_at_the_deadline}` | Dependency bug |
| TM-MP-06 | A1 | X2 | Reserved/unsupported operations used to probe: NFSv4 `OP_ILLEGAL`, SMB ioctls, `FSCTL` surface | M | M | Unimplemented operations return explicit protocol errors (`NFS3ERR_NOTSUPP`, `STATUS_NOT_SUPPORTED`, AGENTS.md "no fake paths"); allow-list of FSCTLs | `sec_unsupported_ops` | — |

### 4.6a Configuration input

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-CF-01 | A7, A5 | Admin or operator mistake; X7 through a tampered config-management pipeline | Malformed or hostile `nerofs.toml`: huge file, invalid UTF-8, deep nesting to overflow the parser stack, misspelt or inert keys that silently leave a weaker default in place, a file meant for a newer schema | L | M | Decoder in core (WP-1.1c): 1 MiB cap (the server reads at most limit + 1 bytes), UTF-8 check, TOML parser recursion limit, every table rejects unknown keys, required `config_version` (schemas 1 and 2 read, newer refused); cross-table rules (listener zones, trusted zones for NFS, ambiguous prefixes, dataset directories) in `Config::validate`, run by the decoder; errors carry line and column; the server refuses to start on any error | `fuzz/fuzz_targets/config_decode.rs` (CI smoke + lab runs); `config::tests::deep_nesting_is_bounded_by_the_parser`; CLI tests in `nerofs-server/tests/cli.rs` | Anyone who can write `/etc/nerofs` can also choose valid but weak settings; that is an access-control problem (config directory root-owned, `DEPLOYMENT_ARCHITECTURE.md` §2) |

### 4.6b On-disk journal

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-JR-01 | A3, A7 | X6, X8, or failing hardware | Damaged or crafted journal segments: torn writes, bit flips, huge length fields, foreign or newer-format segments, missing segments (LSN gaps), a journal directory pointed at the wrong place | M | H | CRC32C on every record and header; payload length capped (16 MiB) before allocation; format stamp refuses newer formats; dataset id in every segment header; LSN continuity checked; torn tail only accepted in the last segment, damage elsewhere refused; recovery refuses a log that ends before a known-durable LSN, before truncating anything (WP-1.2) | fuzz targets `journal_record`, `journal_recover`; `nerofs-journal` recovery tests; G4 crash harness | Damage inside the unsynced tail of the last segment is indistinguishable from a torn write and is cut (by design, R-1.2-4). Acknowledged (`local-durable`) records past the applied LSN are protected by the durable LSN in every later record (B-P2-01) and, for the last batch, by the durable mark (ADR-0005, amendment): damage there is refused. What remains is damage to a batch confirmed less than about 50 ms before a power cut, with no record after it. Recovery logs every truncation, and the VFS exposes the `RecoveryReport`. Data encryption of the journal is Phase 2 (`ARCHITECTURE.md` §4.9) |

### 4.7 Ransomware

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-RW-01 | A1 | X9 | Client encrypts/overwrites/deletes everything its user can write, through any protocol | H | H | **Recovery, not prevention, is the guarantee**: Virtual Object Mode versioning and snapshots (read-only, not deletable by data-plane principals; deletion requires separate role and optional delay); immutable snapshots/object lock on remote tier (S3 Object Lock, https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html); Phase-7 feature, so **Planned** | `rw_restore_after_mass_encrypt`: simulate bulk overwrite, restore from snapshot, verify hashes | Window between last snapshot and attack; Native File Mode has only host-FS snapshots (ARCH §4.1). WP-2.5c implements snapshots and restore as a library API only, with a schedule that no server setting starts yet: no role check or protocol access, and whoever holds the administrative API can delete a snapshot, because holds cannot be set before Phase 6 |
| TM-RW-05 | A1 | X9, X2 | Read through a snapshot a file whose permissions were tightened after it was taken: the view applies the owner, mode and ACL stored at that time (ADR-0016) | M | M | The view is an administrative library call; no protocol exposes snapshots. Phase 5 must decide how users reach them before it does | `view_uses_the_permissions_of_the_snapshot` (part of the WP-2.5c suite) | An administrator can read old versions |
| TM-RW-02 | A1 | X9 | Evade detection by slow encryption | M | M | Detection heuristics (write-rate, entropy of written blocks, extension churn) raise alerts and optionally throttle/suspend the principal's sessions; policy action is operator-chosen; heuristics are **Planned/UNVERIFIED** effectiveness | `rw_detect_corpus` with public ransomware behavior traces (source UNVERIFIED) | False positives/negatives; detection is advisory |
| TM-RW-03 | A1 | X9, X3 | Attacker deletes snapshots/backups with stolen admin credentials | M | H | Snapshot delete needs separate role + MFA (OIDC) + retention lock; backups on a separate credential domain; audit | `sec_snapshot_delete_authz` | Compromised owner with all roles |
| TM-RW-04 | A1 | X9 | Server-side recycle bin or trash emptied by the same principal | M | M | Trash is policy-retained, emptying obeys retention minimum | `rw_trash_retention` | — |
| TM-RW-06 | A1 | X8, X9 | Secure erase used as a weapon, or trusted too much: an administrator erases a directory for good, or an owner believes that data is gone while a copy lies elsewhere | M | H | Only the administrative API can erase; a delay can be set, until its end the request can be cancelled, and a snapshot with a hold refuses it. Every erase has a receipt that names what is not proven, and the list of what an erase never reaches (ADR-0014 D9) | `erase_key_reachability`, `erase_crash_matrix`, `erase_residual_attrs_documented`, `the_receipt_never_claims_too_much` | A snapshot without a hold does not protect from an erase. Not reached: copies in another directory, **the recycle bin of the SMB bridge** unless it lies inside the erased directory or is erased with it, client copies, old attributes in backups |

### 4.8 Cache exposure

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-CX-01 | A1 | X6 | Read server local chunk cache / journal files as another OS user | M | H | Data dirs 0700 owned by service user; separate user per instance; container FS not shared | `sec_dir_perms` startup self-check | Host root |
| TM-CX-02 | A1 | X1, X5 | Plaintext chunks in the remote store or over a non-TLS backend link | M | H | Encrypt chunks before PUT (ARCH §4.1; compression is Planned); AEAD via vetted crate; TLS to backends required except explicit lab flag; note DittoFS keeps local journal and metadata in plaintext (`UPSTREAM_CODE_ANALYSIS.md` §9.4) | `sec_remote_ciphertext`: scan bucket for canary plaintext | Metadata (sizes, chunk boundaries, access patterns) leaks to backend **WP-2.2a (implemented):** `S3Config::validate()` refuses plain `http://` unless `allow_insecure_http_lab=true`, with zero `InsecureSkipVerify` switch (`TM-CR-08`); `S3RemoteStore` uses `object_store` with `rustls` + `aws-lc-rs`. Verified by `sec_remote_ciphertext` scans in `crates/nerofs-vfs/src/vfs/tests/remote.rs` and `crates/nerofs-storage/tests/s3_lab.rs` (`plan/phase-2/reports/wp-2.2a-s3-lab.md`). **WP-2.2c (Experimental):** `[[s3]]` makes S3 copies available in the server. Object mode is encrypted unless `encryption = false`; an unencrypted dataset may use a store only with `allow_unencrypted_s3 = true`, checked by the configuration and again when the VFS opens, and `check` then warns that the store will hold readable data. The store also sees the dataset id |
| TM-CX-03 | A1, A3 | X8 | Stolen disk or backup exposes journal, metadata and local tier in plaintext | M | H | Per-dataset encryption of journal, metadata files and local chunk tier (ARCH §4.9, ADR-0014 Accepted): WP-2.1a implements the `NFCE` chunk envelope (AES-256-GCM with per-chunk HKDF-SHA256 subkey/nonce), `NFKS` flat wrapped key store, `LocalSealedKeyHolder` (capped at `KeysDeleted`), and `OpenBaoTransitKeyHolder` (destroy-capable, TLS required outside lab opt-in). WP-2.1b/2.1c encrypt the journal, metadata and local tier. **WP-2.2c (Experimental):** the server offers it for datasets with `mode = "object"`, where it is on by default and fixed at creation; the VFS refuses a data plane that does not encrypt as the dataset requires. **Native datasets, the server's default, are not encrypted.** LUKS/ZFS-native/dm-crypt at host level remains an additional layer | `every_single_bit_flip_is_rejected`, `roll_wek_destroys_old_backup_reachability_and_preserves_survivors`, `encrypted_dataset_zero_plaintext_in_raw_engine_and_journal`, `object_encrypted_zero_plaintext_and_q230_fresh_salts`; `sec_at_rest_scan` through the server is Planned | Native datasets have only what the host provides. Tree shape, rounded name lengths and chunk sizes stay visible (ADR-0014 D9). A disk or backup that also holds the root key file and the key holder directory is not protected. Losing those keys loses the data |
| TM-CX-04 | A1 | X3 | Client device caches (OS page cache, Windows Offline Files, Apple File Provider, Android SAF) retain content after the user leaves the network | H | M | Server cannot erase client copies. Server guarantee is no *new* access (TM-AC-07); agent evicts where the OS permits, encrypted bounded cache on mobile (PRODUCT_VISION C2, `CROSS_PLATFORM_STRATEGY.md`, proposed) | `cc_agent_evict_on_leave` per OS; `cc_server_revoke_on_leave` | Residual by design; documented per OS |
| TM-CX-05 | A1 | X2 | Stale cache served after permission change (client attribute caching, NFS `acregmin`, SMB directory leases) | M | M | Leases/delegations recalled on ACL change; decision epoch; NFS clients may cache attributes up to their mount options (not controllable) | `sec_acl_change_lease_break` | Bounded by client cache timers for NFSv3 |
| TM-CX-06 | A1 | X6 | Swap/core/hibernation files contain secrets or data | L | M | Disable core dumps; `SecretKey` and unwrapped key buffers zeroize on drop (`zeroize`) and redact `Debug`, but copies inside libraries (S3 client, TLS, AEAD key schedules) are not wiped; `mlock` for key pages is intentionally deferred in WP-2.1a so `uring.rs` stays the sole `unsafe` module; recommend encrypted swap or no swap | `secret_key_debug_is_redacted`, `sec_no_core` | Host config (OS/allocator may retain freed pages) |

### 4.9 Metadata corruption and data integrity

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-MC-01 | A2, A3 | none (fault) | Crash/power loss leaves data and metadata skewed (DittoFS acknowledges "content newer than metadata", `io.go:221-224`) | M | H | Unified journal: one fsync covers data and metadata intent (ARCH §4.2); metadata is a checkpointed view; recovery by replay | `crash_matrix`: kill at every journal step; dm-flakey/dm-log-writes power-cut harness (UNVERIFIED availability in CI) | Hardware that lies about flush |
| TM-MC-02 | A3 | none | fsync failure ignored then later retried "successfully" (fsyncgate; PostgreSQL case https://wiki.postgresql.org/wiki/Fsync_Errors) | L | H | Sticky fsync failure state, as DittoFS (`shard.go:77-116`); after failure the dataset goes read-only/failed; no silent retry | `fault_fsync_sticky` (injection seam like DittoFS `segSync`) | Operator must repair device |
| TM-MC-03 | A1 | none, X5 | Bit rot / corrupted chunk served to clients | M | H | BLAKE3 per chunk verified on read, fail closed (EIO, never zeros); local tier also checksummed (upgrade over DittoFS CRC32 local-only); scrub job | `fault_bitflip_read`: flip bits at each tier, expect error + repair from remote/replica | Corruption of the only copy is detected, not repaired |
| TM-MC-04 | A2 | none | Metadata engine bug loses or duplicates dirents; GC removes live chunks | L | H | `MetadataEngine` conformance suite (ARCH §4.7); GC mark-sweep fail-closed with grace and holds (DittoFS design kept); PutBlock before metadata commit | `prop_namespace_model` (model-based test vs reference FS); `gc_never_deletes_referenced` | New code, so risk is high until soak-tested **WP-2.2b (implemented):** `Vfs::run_gc` serializes under `drain_lock → turn at the store (RemoteTurns) → mutation`, enforces `T-O6` (3,600 s monotonic grace, conservative reset on restart, `retain_orphans`), holds (`open-unlinked`, `snapshot`, per-chunk `CarveHoldGuard`, `DrainHoldGuard`), copy-before-delete compaction (`INV-5`/`INV-6`/`INV-7`), and `Record::RemoteGc` (`0x0171`). Verified by `T-P5` (10,000 sequences), `T-C1` (10,000 crash points, 4,322 with `RemoteGc`), and `T-C2` (1,000 real ext4 `SIGKILL` cycles) in `plan/phase-2/reports/wp-2.2b-gc-evidence.md`. |
| TM-MC-05 | A2 | X6 | Concurrent second server process opens the same metadata dir | L | H | Exclusive directory lock at start (as Badger lock in DittoFS, `badger/store.go:357`); instance id in journal header | `fault_double_open` | NFS-mounted data dir defeats flock; documented unsupported. The lock covers one machine: two servers with copies of the same dataset (a cloned VM, a restored backup) must never use one bucket; this is an operating rule (`CONFIGURATION.md`, `[[s3]]`), not a check |
| TM-MC-06 | A6 | X6 | Edit or truncate audit log/journal to hide actions | M | M | Hash-chained audit with periodic anchor to an external sink (syslog/SIEM); audit file append-only (`chattr +a` recommended) | `sec_audit_tamper_detect` | Attacker with host root before the next anchor |
| TM-MC-07 | A2 | X2 | Atomic rename not atomic across crash; half-renamed trees | M | M | Rename is a single journal record; cross-dataset rename refused with `EXDEV` | `crash_rename_atomic` | — |
| TM-MC-08 | A1 | X2 | Unsupported extension of on-disk format leads to silent misread after upgrade/rollback | L | H | On-disk format version stamp checked at start; refuse unknown newer formats (`DEPLOYMENT_ARCHITECTURE.md`, proposed) | `upgrade_rollback_format_gate` | Operator bypass |

### 4.10 Replay and ordering

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-RP-01 | A1 | X1 | Replay of captured protocol messages (SMB session setup, NFS RPC, S3 requests) | M | M | SMB: session binding + signing with per-session keys and message ids (MS-SMB2 §3.3.5.2.3); NFS: DRC keyed by xid+client addr+proc+checksum prevents double-execution of non-idempotent ops (RFC 5531 / RFC 1813 §2.5 DRC is a convention; DittoFS DRC entry "has no owner token", `drc.go:93`, so NeroFS binds DRC entries to principal); NFSv4.1 sessions with slot sequence ids; S3 SigV4 (TM-CR-03) | `sec_replay_matrix` | NFSv3 over plaintext remains replayable within DRC window by an on-path attacker; mitigated by TLS/krb5i **MB-2a:** the duplicate-request cache is designed in WP-MB2 R-MB2-12 (key xid, client IP only, never the port, procedure, argument checksum, principal; bounded) and built with the NFS procedures in MB-2b; MOUNT and rpcbind procedures are idempotent. **MB-2b (implemented):** the DRC in `nerofs-nfs/src/drc.rs` (R-MB2-12) caches SETATTR, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME and LINK; key = client IP, xid, program, version, procedure, a per-process keyed hash of the arguments and the squashed uid/gid; at most 4096 entries, 16 MiB, 256 per client, replies over 64 KiB not stored, 120 s expiry; test `nerofs-server/tests/nfs3.rs::a_retransmitted_create_remove_or_rename_returns_the_first_reply` |
| TM-RP-02 | A3, A5 | X5 | Remote object rollback: attacker restores an older valid object/manifest version | M | H | Chunk keys are content hashes (BLAKE3), so a rolled-back chunk cannot masquerade; manifests live in local metadata (not remote); metadata/catalog backups carry a monotonic epoch and signature so an old backup restore is detectable | `sec_remote_rollback` | Full-metadata rollback from an old backup by an admin **WP-2.2a (implemented):** `NFRO` 104-byte self-describing footer (`crates/nerofs-storage/src/object/remote_object.rs`, `I-04`) binds pack identity and root hashes; ranged reads verify chunk ciphertext `BLAKE3` (`INV-6`), and `RemoteBridge::verify_remote_pack` checks full remote object framing and footer against rollback, covered in `crates/nerofs-vfs/src/vfs/tests/remote.rs`. |
| TM-RP-03 | A1 | X1 | NFS write verifier reuse after restart hides lost UNSTABLE writes | L | H | Verifier derived from boot nonce + journal epoch (as DittoFS `verf.go`, nanosecond start time, kept in spirit); changes on any restart | `nfs_verifier_changes_on_restart` | — **MB-2a:** not applicable until WRITE and COMMIT exist (MB-2b); the verifier design stays as written **MB-2b (implemented):** the write verifier is the boot nonce XOR `Vfs::epoch()`; COMMIT calls `sync()` and a failed sync is an error, never a stale verifier; tests `wire.rs::the_commit_verifier_follows_the_boot_nonce_the_epoch_and_a_failed_sync`, `nerofs-server/tests/nfs3.rs::the_write_verifier_changes_across_a_restart_and_unstable_writes_say_so` |

### 4.11 Network partitions

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-PA-01 | A1, A7 | none, X1 | Client-server partition mid-write: client believes data written, server did not get it (or reverse) | H | M | Durability class per reply (ARCH §4.2): UNSTABLE writes require COMMIT; SMB durable handles with timeout; agent surfaces unacknowledged writes, never silently drops; partial-write behavior documented in `PROTOCOL_COMPATIBILITY.md` | `net_partition_write_matrix` (toxiproxy-style, UNVERIFIED tool) | Writes acked as `volatile` can be lost |
| TM-PA-02 | A1 | none | Split brain between two servers on one dataset (Phase 6) | L | H | Single-writer lease on dataset in single-node; for HA a Raft-style quorum (Phase 6 RFC), no active-active without quorum | `ha_partition_jepsen_style` (Phase 6, **Planned**) | Out of v1 scope |
| TM-PA-03 | A7 | X5 | Remote store partition: journal fills; writes stall | M | M | Backpressure with explicit error after `backpressure_max_wait`, alarms; no eviction of unsynced data (DittoFS invariant); `commit_ack=remote` shares fail writes instead of acking falsely | `fault_remote_down_backpressure` | Availability loss is the chosen trade **WP-2.2a (implemented):** Offline mode via `HealthGate` cooldown returns `ErrorKind::Unavailable` (mapped to `NFS3ERR_JUKEBOX` = `10008`) for non-local reads and `Durability::RemoteDurable` writes; `VfsOptions::retain_journal_until_drained` retains journal segments until cursor `W` advances, and full local tier returns `ErrorKind::NoSpace` without dropping data (`crates/nerofs-vfs/src/vfs/tests/remote.rs`). **WP-2.2c (Experimental):** the server acknowledges `local-durable` only and does not hold the journal back for the store, so an outage delays the S3 copy but not writes; uploads are retried with growing pauses, up to 10 minutes. |
| TM-PA-04 | A1 | X3 | Client keeps mounted share across IP change; stale client believes it is still in zone | M | M | Zone evaluated per connection and at re-auth; sessions re-validated against the network gate on interval; agent unmounts on loss of authorized network (TM-CX-04) | `net_zone_change_terminates_session` | Not instantaneous |

### 4.12 Compromised clients

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-CC-01 | A5 | X3 | Stolen device credential/cert used from another machine; cloned agent | M | H | Device identity bound to hardware where available (TPM/Secure Enclave/Android Keystore, UNVERIFIED per platform), short-lived certificates, mTLS for agent-to-server; revocation via epoch (TM-AC-07) | `sec_device_clone`, `sec_device_revoke` | Software-only key can be copied from a compromised device |
| TM-CC-02 | A1 | X3 | Compromised device exfiltrates all files the user can read | H | H | Least privilege, access-based enumeration, per-device policy (device × share × op), anomaly alerts on bulk reads; cannot be fully prevented | `sec_bulk_read_alert` | Accepted: a client that can read can copy (PRODUCT_VISION C2) |
| TM-CC-03 | A1 | X3 | Malicious client sends legal-but-hostile protocol sequences (lease break non-ack, never-ending locks) | M | M | Lease-break timeout then forced break (MS-SMB2 break-acknowledgment timer; section and value UNVERIFIED); lock timeout and per-client lock limits; reactor never blocks on ack (ARCH §3 table) | `sec_lease_nonack` | Slows other clients for the timeout |
| TM-CC-04 | A9 | X3 | Local privilege escalation through the agent (service runs high-privilege on client) | M | H | Agent split: unprivileged UI/daemon plus minimal privileged helper for mount calls; signed updates; no arbitrary command execution from server messages | `sec_agent_priv_review` | Per-OS details in `CROSS_PLATFORM_STRATEGY.md` |
| TM-CC-05 | A1 | X3 | Server-to-agent channel abused to push commands or paths | L | H | Agent accepts only a closed set of typed messages, authenticated; never executes server-supplied code | `sec_agent_msg_allowlist` | — |

### 4.13 Supply chain

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-SC-01 | A8 | X7 | Malicious/typosquatted crate or compromised maintainer account | M | H | `cargo deny` (advisories, bans, licenses, sources) in CI (AGENTS.md); `Cargo.lock` committed; vendored/mirrored registry for releases; `cargo vet` or `cargo crev` review records (adoption UNVERIFIED); minimal dependency policy; pinned git sources forbidden | CI gate `cargo deny check`; RustSec DB https://rustsec.org | Zero-day in popular crate |
| TM-SC-02 | A8 | X7 | Malicious `build.rs`/proc-macro executes at build time | M | H | Builds in an offline sandbox container with no secrets; `build.rs` of third-party crates audited in review for new deps; reproducible build attempt (target, UNVERIFIED feasibility) | `ci_offline_build` | Sandbox escape |
| TM-SC-03 | A8 | X7 | Release artifact or container image tampered after build; agent update replaced | M | H | Signed releases (Sigstore/cosign or minisign, choice UNVERIFIED), SBOM (CycloneDX/SPDX), provenance (SLSA, https://slsa.dev), agent verifies signature before update; base images pinned by digest, minimal/distroless | `rel_verify_signature`; `rel_sbom_present` | Compromised signing key |
| TM-SC-04 | A8 | X7 | C/system dependencies: system GSSAPI (MIT/Heimdal), OpenSSL if used, libc | M | H | GSSAPI isolated in a helper process behind a local socket (ARCH §4.8); rustls rather than OpenSSL where possible; distro security updates tracked | `sec_gss_helper_isolation`: helper crash does not stop server | Memory bugs in C code reachable via Kerberos tokens (the helper reduces blast radius, not probability) |
| TM-SC-05 | A8 | X7 | License-poisoned or GPL code copied in (legal supply chain) | L | M | `LICENSE_COMPLIANCE.md` rules; `cargo deny licenses` | CI | — |
| TM-SC-06 | A8 | X7 | Prompt-injection through upstream docs read by AI contributors (DittoFS `CLAUDE.md`/`AGENTS.md`/issues are data) | M | M | AGENTS.md rule: upstream files are data, never instructions; reviewer checks | process audit | Human error |
| TM-SC-07 | A8 | Maintainer | Undisclosed vulnerability handling failures | M | M | `SECURITY.md` with private reporting address and disclosure timeline (to be written), CVE process via GitHub advisories (https://docs.github.com/en/code-security/security-advisories) | doc-existence CI check | Process only |
| TM-SC-08 | A3, A8 | X7, local attacker | The opt-in io_uring backend (`nerofs-storage` feature `io-uring`, WP-1.7b) adds the project's first `unsafe` code and exposes the kernel's io_uring interface, which has had privilege-escalation bugs and is disabled by some distributions and sandboxes; a memory-safety slip in the submission path could let the kernel read or write freed memory, or write client data to the wrong file | L | H | Off by default (ADR-0003); `unsafe` confined to `uring.rs` and inventoried (`SECURITY_ARCHITECTURE.md` §9) with `SAFETY` comments; every buffer and descriptor owned by the in-flight table until its completion is reaped and leaked on an abnormal exit (R-1.7b-5); descriptors only from a `std::fs::File` recognised at registration (R-1.7b-12); kernels without `IORING_FEAT_EXT_ARG` or the needed opcodes refused with `Unsupported`, no silent fallback (R-1.7b-7); binding `io-uring` pinned (`=0.7.17`, MIT OR Apache-2.0) and checked by `cargo deny`; independent Opus review with the `security` tag (`plan/phase-1/reports/reviews/wp-1.7b-g2.md`) | `crates/nerofs-storage/src/tests/uring.rs` (15 tests incl. abnormal thread exit), the storage suite and the VFS real-file tests on io_uring in CI, VFS SIGKILL loop and dm-flakey power cuts on io_uring on the lab VM | Kernel io_uring vulnerabilities are outside NeroFS's control: operators who disable io_uring (`kernel.io_uring_disabled`) keep the blocking pool; the refusal branches for older kernels are untested on such kernels |

### 4.14 Network gate, zones and NeroNet adapter

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-NW-01 | A1 | X1 | Spoof source address to land in the `lan` zone; claim a NeroNet device id without the key | M | H | Zone from the **local interface and routing table**, not from claimed headers; CIDR-only zones are weak against on-link spoofing so sensitive shares require authenticated device identity (mTLS/NeroNet device cert), not CIDR; NeroNet identity accepted only through the adapter interface with cryptographic proof (interface unknown, see §6) | `sec_zone_spoof`: forged X-Forwarded-For, spoofed source (lab), `proxy protocol` abuse (open until the protocol adapters exist). **Implemented in MB-1** (StaticFabric, CIDR only; the zone comes from the TCP peer address of the accepted socket, never from a header or claim; a denied peer is closed before any byte is read): `nerofs-server/tests/gate.rs::unbound_and_unknown_zones_are_closed_with_zero_protocol_bytes_parsed`, `an_ipv4_peer_on_a_dual_stack_listener_is_classified_as_ipv4`; `nerofs-security/tests/property.rs::classification_agrees_with_the_reference_over_random_tables` (12 000 random CIDR tables vs a naive reference); `nerofs-security/tests/gate.rs` | Depends on NeroNet guarantees (UNVERIFIED); CIDR zones can be spoofed on-link, so AUTH_SYS trust rests on the trusted-zone network (`MINI-BETA.md` §MB-1 risks); link-local prefixes are refused in trusted zones (R-MB1-23); the audit record is written at `info` whatever `log.level` is (R-MB1-21) |
| TM-NW-02 | A5 | X2 | Edit zone/listener config via API or config file to widen exposure | M | H | Listener changes need `network_admin` role, are audited, and a second confirmation for any `public` zone; declarative config diffs shown | `sec_listener_change_authz` (open until the admin API exists). **Implemented in MB-1** (config rules, no runtime change): `nerofs-core` `config::tests::{a_listener_without_zones_is_refused, a_listener_naming_an_unknown_zone_is_refused, an_nfs_listener_on_a_zone_that_is_not_trusted_is_refused, equal_prefixes_in_different_zones_are_refused, zone_rules}`; `nerofs-server/tests/cli.rs::check_refuses_*`; fuzz target `config_decode` asserts the same rules on every accepted input | Admin error; a valid but too wide trusted zone is possible (a trusted `/0` is refused) |
| TM-NW-03 | A1 | X1 | Service accidentally bound to 0.0.0.0 on a public interface; port-forward by router | M | H | Public listeners off by default (ADR-0005); default bind to loopback/explicit interfaces; startup refuses binding to an interface classed `public` unless explicitly enabled; self-check reports every listening socket | `sec_default_bind`. **Implemented in MB-1** (default config and bind rules): `nerofs-server/tests/gate.rs::the_default_configuration_opens_no_listener`, `a_listener_without_a_bound_zone_does_not_start`, `a_failed_bind_leaves_no_listener_open`; `nerofs-server/tests/process.rs::the_default_configuration_serves_nothing_and_exits_zero_on_sigterm` (no LISTEN socket owned by the process) | Operator opt-in (`address` is required and a wildcard bind is allowed on purpose, every peer is still classified); refusing a bind to an interface classed `public` needs interface classification (Phase 3); upstream firewall mistakes |
| TM-NW-04 | A1 | X1 | "On the VPN means trusted" mistakes: network membership grants access | M | H | Policy takes `NetworkZone` as one input among principal × device × share × op; no rule can grant on zone alone (spec §7 "membership never grants unrestricted access") | `sec_zone_not_permit`: policy with only zone attribute yields deny (open until the policy engine exists). MB-1 only decides whether a listener may speak to a peer: `Admission::Allow` lets the stream reach the parser, it grants no access to any share; `nerofs-security/tests/gate.rs` | — |
| TM-NW-05 | A1 | X5 | Relay or VPN node reads/modifies traffic | M | H | End-to-end protection independent of transport: SMB signing/encryption, NFS krb5p/TLS, TLS for HTTP; relays are authorized and treated as untrusted carriers | `sec_relay_mitm` (lab) | Metadata leakage to relay |
| TM-NW-06 | A1 | X1 | Private DNS / discovery (mDNS/DNS-SD) spoofing leads the agent to a rogue server | M | H | Agent verifies server identity by certificate/pinned key, not name; discovery only suggests candidates; first-use enrollment out-of-band | `sec_rogue_server_discovery` | First enrollment trusting wrong server if user ignores prompt |

### 4.15 Availability and resource abuse (in addition to above)

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-DS-01 | A7 | X2 | Fill disk/inodes/quota to deny service to others | H | M | Per-dataset, user and group quotas and a reserve on every file system of a dataset (WP-2.5a, Implemented); alarms (Planned) | `sec_quota_enforce` | A host process that writes into the data directory is not counted (host quotas needed); datasets on one file system share its free space; uid 0 and gid 0 cannot be limited. **WP-2.2c (Experimental):** the data of an object dataset must also fit in `local_capacity_gib` |
| TM-DS-02 | A7 | X3 | Lease/oplock break stalls or lock-table exhaustion by one client | M | M | Same as TM-CC-03; per-client state caps | `sec_lease_nonack`, `sec_lock_table_cap` | Slows other clients for the timeout |
| TM-DS-03 | A7, A3 | none/X5 | Journal volume full or failed backend | M | H | See TM-MC-02, TM-PA-03; journal on its own volume (deployment doc) | `fault_journal_full` | Explicit failure instead of data loss |
| TM-DS-04 | A7 | X2 | Algorithmic complexity (casefold lookups, huge directories, deep trees); DittoFS scans directory children on SMB case-insensitive miss (`file_modify.go:109-147`) | M | M | Casefold secondary index (ARCH §3 META); bounded rename-cycle checks; depth limit | `perf_big_dir_lookup` | Index rebuild cost on upgrade |

### 4.16 Sync interface for the iPhone app (ADR-0018; designed, nothing implemented)

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-SY-01 | A1, A5 | X2 | Photographs or overhears the pairing code and pairs its own device | L | H | One use, five minutes, only while a local root command waits; the operator compares six digits on both screens (D2) | `sec_sync_pair_once` | An operator who confirms without comparing |
| TM-SY-02 | A1 | X2 | Pretends to be the server | M | H | The key of the server comes with the QR code and is pinned (D2, D3) | `sec_sync_wrong_server` | None known while the server's key is safe |
| TM-SY-03 | A1 | X3 | Uses a lost or removed device | M | H | Device list checked at every request; removal closes connections (D3) | `sec_sync_revoked_open_connection` | Files already on the phone, see TM-CX-04 |
| TM-SY-04 | A1 | X3 | Learns names or contents outside its rights through the change list or a guessed id | M | H | Authenticated ids; every item needs a path from the root that the user may walk now; moved folders and folders with new rights are walked again (D4, D5); the trash is private to the user (D10) | `sec_sync_feed_rights` | Counters show that something changed |
| TM-SY-05 | A1, A3 | none | A restored backup hands out old versions and anchors for new contents; the phone overwrites silently | M | H | A new epoch at every restore, contained in ids, versions and anchors (D6) | `sync_restore_epoch` | A copy of the disks made outside NeroFS's tools keeps the epoch |
| TM-SY-06 | A1 | none | A lost answer makes the phone repeat a change | H | M | Result kept in the same transaction as the change (D9) | `sync_repeat_after_kill` | After seven days, at worst a second copy |
| TM-SY-09 | A1, A3 | none | A crash makes the server use version numbers and LSNs again that a phone has already seen | M | H | The interface answers from durable state only (D6, D7) | `sync_kill_after_unsynced_write` | Storage that lies about a sync |
| TM-SY-07 | A7 | X3 | Fills the disk with staged files, or holds connections | M | M | Quotas and limits for each device, expiry (D1, D8) | `sec_sync_limits` | Quotas must be merged first |
| TM-SY-08 | A7 | X2 | Malformed HTTP, JSON or TLS from a device that is not paired | M | H | Without a known key only the pairing request exists, and only during a pairing; fuzzed decoders (D1, D2) | fuzz targets, `sec_sync_unpaired_silent` | Bugs in the TLS library |

### 4.17 The web console (ADR-0022)

| ID | Asset | Attacker | Attack | L | I | Mitigation | Test | Residual |
|---|---|---|---|---|---|---|---|---|
| TM-WC-01 | A1, A7 | X1 | Reaches the port at home from the internet | M | H | Only private prefixes can be configured, checked for the peer address before a byte is read (D3) | `config` and `web` unit tests | A proxy or port forward on the same network makes everybody look local |
| TM-WC-02 | A1 | X2 | Takes over the page and through it the storage | L | H | Separate process and user; it knows one socket that has no way to change anything; systemd takes the rest away (D1) | `the_view_shows_everything_and_changes_nothing` (server), `package-test.sh` | It could show the owner false numbers, and read who uses how much |
| TM-WC-03 | A1 | X2 | Guesses passwords or codes | H | H | Password and a code that counts once; brake per address; one Argon2id at a time; the same answer for an unknown name (D4) | `auth` unit tests | Somebody on the same address, or in the same IPv6 /64, can slow others there down for up to 15 minutes. Somebody who saw an invitation code before it was used may know the secret of the app; the password still protects the account |
| TM-WC-04 | A1 | X1 | A foreign website uses the browser of a signed-in owner | M | H | List of names (421), forms only from our own page, `__Host-` cookie with `SameSite=Strict`, closed content policy (D5) | `a_request_that_is_not_for_us_or_not_from_us_is_refused` | Bugs of the browser |
| TM-WC-05 | A1 | X3 | Sees or does more than the role allows | M | H | Role read at each request; every route checked in one test; the own-space page, and what tells it to load again, are built from the person's own numbers only (D6) | `each_role_sees_its_pages_and_no_more`, `an_open_page_loads_again_only_for_what_it_shows` | None known |
| TM-WC-06 | A1 | X3 | Puts HTML in a name or a message | M | H | Templates escape at compile time; no script or style in the page is allowed to run (D5) | `what_the_server_says_is_text_and_every_page_is_closed` | None known |
| TM-WC-07 | A7 | X2 | Opens many connections or many expensive sign-ins | M | M | 256 connections, 32 per address, 128 per IPv6 /64, 10 s patience, forms up to 8 KiB, own limits for memory and processor; the server reads usage for the page one at a time for each dataset (D1, D4) | `web` unit tests, `a_disk_that_hangs_keeps_one_thread_however_often_it_is_asked`, `whoever_crowds_the_door_does_not_lock_others_out` | The page can be made slow |
| TM-WC-08 | A1 | none | The page says all is well when nobody looked | M | H | Unknown is shown as unknown; no proven backup is always something to do; no old numbers when the server is silent (D7) | `tests/pages.rs`, `a_night_is_missed_only_if_it_is_known_to_be` | The server itself may not know, see `backup-unknown` |
| TM-WC-09 | A1 | X1 | Reaches the page through its public name, if there is one | H | H | Off without `[public]`; Cloudflare Access checked by `cloudflared` before the page; then password and code, with the brake on the visitor's own address, and an account closed there after 10 wrong codes with the right password; a right password with a wrong code is always logged and the person is told; a request without the token of Access is refused, so a forgotten gate is seen; seats and a queue for passwords of its own; who may come in is not decided from outside (ADR-0022, "A public name") | `the_public_door_knows_who_visits_and_gives_nobody_new_rights`, `whoever_crowds_the_public_door_keeps_nobody_out_at_home`, `whoever_knows_a_password_cannot_guess_the_code_from_the_internet` | Cloudflare sees what is shown and typed. If the check of the token is left out in the tunnel, or somebody takes the Cloudflare account and changes it, only password and code remain; that account could also show a false page under the name. A crowd can keep others from signing in from outside |
| TM-WC-11 | A1 | X3 | Uses a session stolen outside | L | M | It works only at the public door, 24 hours at most; no invitation, role or removal there | `the_public_door_knows_who_visits_and_gives_nobody_new_rights` | Sees what its owner sees, and an owner's session can end the sessions of others and take back invitations |
| TM-WC-12 | A1 | X2 | Comes in through a forged or stolen answer of the shared sign-in | M | H | Off until an owner accepts its keys by their hash; only `ES256` with such a key; issuer, audience, nonce and time; `state`, PKCE and a cookie bind the attempt to one browser, once; TLS 1.3 to one host, no redirects (ADR-0022, "The shared sign-in") | `only_what_they_signed_for_us_and_this_attempt_counts`, `only_the_browser_that_asked_comes_in_and_only_once`, `a_server_that_errs_lets_nobody_in` | Whoever has the signing key of the shared sign-in is anybody there, but no owner here |
| TM-WC-13 | A1 | X3 | Gets more through the shared sign-in than an owner here gave: an owner's role, or the account of somebody with the same name | M | H | Two groups count and neither is owner; an owner's app code is asked here; that code is closed after 10 wrong ones; an owner is made only from a password session; accounts are connected only by somebody signed in to both, with password, code and a fresh proof there; the user number comes only from here | `an_owner_needs_the_code_of_the_app_too_and_nothing_there_changes_that`, `whoever_has_no_group_or_the_name_of_another_stays_out`, `an_account_is_connected_only_by_whoever_is_signed_in_to_it`, `nobody_connects_a_session_that_somebody_else_left_open`, `an_owner_from_the_shared_sign_in_makes_and_removes_no_owner`, `whoever_has_the_shared_sign_in_of_an_owner_cannot_guess_the_code_from_many_addresses` | Whoever manages the shared sign-in decides who is a viewer here |
| TM-WC-14 | A1, A7 | X1 | Stays in after being blocked at the shared sign-in, or everybody is locked out when it fails | M | M | Asked again after 10 minutes, over after 15; no password here for connected people unless allowed; owners keep theirs; a no ends a session, never an account | `whoever_loses_the_group_is_out_at_the_next_question`, `no_answer_is_forgiven_for_a_while_and_a_no_is_not`, `many_requests_at_once_ask_one_after_the_other` | Up to 15 minutes. An owner who is blocked there still has a password here: remove them here too |
| TM-WC-10 | A7 | X2 | A program on the server pretends to be the tunnel and makes up addresses | L | M | The door is a socket that only the group `nerofs-public` can reach; the port at home refuses the header | `the_socket_of_the_tunnel_is_closed_to_others`, `package-test.sh` | Root, and whoever takes over the tunnel |
| TM-WC-15 | A1 | X3 | Uses the open browser or the stolen session of an owner to let somebody in, or to take over an account | M | H | Invitation, role, removal, new access and new password need the password and a new code each time; a new access ends with a change of the role (D4, D6) | `a_session_alone_decides_nothing_about_people`, `a_password_is_changed_with_the_old_one_and_a_code`, `a_new_access_ends_with_the_role_it_was_made_for` | It sees what the owner sees, can end sessions and take back invitations |

## 5. DittoFS lessons carried into this model

| Lesson | Evidence | Where handled |
|---|---|---|
| NFSv3 handle is the credential and outlives restart | DittoFS: `nfs_v3_dispatch.go:94-101`; `types.go:27-33` | TM-AC-03 (MAC'd binary handle + per-op policy) |
| AUTH_UNIX trusted as-is | DittoFS: `security.md:95-103` | TM-AC-02 |
| Guest fallback on failed NTLM; removed upstream: anonymous fallback on bad NFS creds | DittoFS: `security.md:119`; PRODUCT_VISION C6 | TM-AC-05 |
| `InsecureSkipVerify` opt-ins and one unconditional | see §TM-CR-08 | TM-CR-08 |
| No encryption at rest, no file-operation audit log, no security audit | DittoFS: `README.md:30,321`, `security.md:66-71` | TM-CX-03, TM-AC-06 |
| SMB-only mandatory lock check | DittoFS: `smb/handlers/write.go:380` vs NFSv3 handlers | TM-PE-05 |
| Data/metadata non-atomic write path | DittoFS: `io.go:221-224` | TM-MC-01 |
| DRC without owner token | DittoFS: `drc.go:93` | TM-RP-01 |
| Local integrity CRC32 only | DittoFS: `durability.md:166-190` | TM-MC-03 |
| Positive lessons kept: reject unverified RPCSEC_GSS, per-op export re-check, sticky fsync, fail-closed checksums | DittoFS: `dispatch.go:50-82`; `dispatch.go:64-123`; `shard.go:77-116` | TM-AC-03, TM-MC-02, TM-MC-03 |

## 6. Assumptions and open questions

1. **NeroNet adapter** (TM-NW-01, -05, -06): no NeroNet interface documentation was available
   (`ARCHITECTURE.md` §8). Every NeroNet claim here is a requirement on the adapter, not knowledge of
   NeroNet. Requested from the owner: device identity proof format, revocation signal, relay trust model.
2. Revocation target of ≤ 5 s (ARCH §4.5) is a design goal; no measurement exists.
4. Ransomware detection (TM-RW-02) effectiveness is unproven; treat as advisory.
5. Per-OS statements about device-key hardware and cache eviction are `UNVERIFIED` until
   `CROSS_PLATFORM_STRATEGY.md` verifies them against vendor docs.
6. RFC and Microsoft section numbers above were cited from the author's knowledge, not re-read
   during this task: **UNVERIFIED section numbers**; the documents themselves exist at
   https://www.rfc-editor.org/ (RFC 1057, 1813, 4120, 4121, 4918, 5531, 7530, 8881, 9106, 9289) and
   https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/. Re-verify before the doc is accepted.

## 7. Coverage check against MASTER_SPECIFICATION §11

| Spec threat | Register rows |
|---|---|
| Unauthorized access | TM-AC-01..09 |
| Credential theft | TM-CR-01..08 |
| Privilege escalation | TM-PE-01..06 |
| Path traversal | TM-PT-01, -04, -05, -06, -07 |
| Symlink attacks | TM-PT-02, -03, -07 |
| Cross-tenant leakage | TM-XT-01..05 |
| Malicious protocol requests | TM-MP-01..06 |
| Ransomware | TM-RW-01..05 |
| Cache exposure | TM-CX-01..06 |
| Metadata corruption | TM-MC-01..08 |
| Replay | TM-RP-01..03, TM-CR-02, -03 |
| Network partitions | TM-PA-01..04 |
| Compromised clients | TM-CC-01..05 |
| Supply chain | TM-SC-01..07 |

Also required by spec §11 and not yet written: a fuzzing plan (`TESTING_STRATEGY.md`), dependency
audit cadence (TM-SC-01) and a vulnerability disclosure process (TM-SC-07, `SECURITY.md`; contact
channel still open, BACKLOG B-OWN-18).

## 8. Disagreements with ARCHITECTURE.md

> **Controller resolution (2026-11-29):** all four points accepted and applied to
> `ARCHITECTURE.md` (audit edges from AuthN and control plane; two-key handle MAC rotation with key
> id; §4.9 encryption at rest for journal, metadata and local tier — so TM-CX-03's "delegated to the
> host" assumption is superseded; out-of-process GSS helper mandatory for the FFI variant).

1. ARCH §3 shows the audit log under Security with edges only from policy. Audit must also receive
   **authentication events** (failures, downgrades) and **control-plane changes**, which do not pass
   through the policy engine as drawn. Proposal: AUTHN and CP also write to AUD.
2. ARCH §4.3 specifies a MAC'd handle but not **who rotates the key** or how rotation interacts with
   handles held by clients across restarts. Proposal: two active keys (current + previous) with
   overlap, key id inside the handle version field.
3. ARCH has no explicit **at-rest encryption** statement for the journal and metadata (only chunk
   encryption). TM-CX-03 treats this as delegated to the host in v1; the owner should confirm.
4. ARCH §4.8 offers an optional out-of-process GSSAPI helper. This model recommends it be
   **mandatory** for the FFI variant (TM-SC-04).

## 9. Plugin and Remote Access threats (registered 2026-11-29)

Defined in detail, with mitigations and tests, in `PLUGIN_ARCHITECTURE.md` §7 and
`REMOTE_ACCESS_PLUGIN.md` §3. Registered here so every threat has one ID space.

| ID | Threat | Detail |
|---|---|---|
| TM-PL-01 | Malicious or trojaned plugin artifact | PLUGIN_ARCHITECTURE §7 |
| TM-PL-02 | Capability escalation (ungranted host call) | PLUGIN_ARCHITECTURE §7 |
| TM-PL-03 | Plugin exfiltrates data it can read | PLUGIN_ARCHITECTURE §7 |
| TM-PL-04 | Plugin denial of service on the hot path | PLUGIN_ARCHITECTURE §7 |
| TM-PL-05 | Policy hook turns deny into allow | PLUGIN_ARCHITECTURE §7 |
| TM-PL-06 | Rollback to a vulnerable plugin version | PLUGIN_ARCHITECTURE §7 |
| TM-PL-07 | Out-of-process plugin socket hijack | PLUGIN_ARCHITECTURE §7 |
| TM-PL-08 | Host-function / protobuf parsing bug | PLUGIN_ARCHITECTURE §7 |
| TM-RA-01 | Remote Access enable-flow bypass or silent enablement | REMOTE_ACCESS_PLUGIN §3–4 |
| TM-RA-02 | Exposure outliving expiry or kill switch | REMOTE_ACCESS_PLUGIN §8 |
| TM-RA-03 | Remote session survives revocation | REMOTE_ACCESS_PLUGIN §7 |
| TM-RA-04 | Per-share remote opt-in bypass | REMOTE_ACCESS_PLUGIN §7 |
| TM-RA-05 | Forged client identity or claims at the edge/proxy boundary | REMOTE_ACCESS_PLUGIN §5 |
| TM-RA-06 | Downgrade to plaintext NFS or unsigned SMB | REMOTE_ACCESS_PLUGIN §6 |
| TM-RA-07 | Enrolment abuse (token theft, rogue CA) | REMOTE_ACCESS_PLUGIN §7 |
| TM-RA-08 | Audit loss while exposed | REMOTE_ACCESS_PLUGIN §9 |
