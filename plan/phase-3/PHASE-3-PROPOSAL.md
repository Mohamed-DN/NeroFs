# Phase 3 proposal: a server people can use, then safe sharing

> Document status: goal and order **Accepted** (owner, 2026-12-22, option A: Linux first, then Windows; ADR-0017).
> Work package details and sizes stay **Proposed** until each has its own brief. Code facts are from `main` at `2b89d8f` (server wiring re-checked at `a3524e2`), read, not run.
> Proposed amendments (2026-12-22, not accepted yet): `IMPROVEMENTS-2026-12.md`, marked "Proposed" below.
> Source marks: **[V]** checked by the author of this plan, some through a page extraction tool · **[A]** read by
> a research agent, not re-checked, so check it before relying on it · **[J]** judgement.

## 1. Summary

1. **The engine is ahead of the product.** The server always opens plaintext Native File Mode with default
   options (`crates/nerofs-server/src/datasets.rs`, `open_inner`), and `[[dataset]]` has no key for object
   mode, encryption, S3 or semantic profiles (`crates/nerofs-core/src/config.rs`, `DatasetConfig`) [V].
   ACLs (merged as WP-2.4c), quotas, scrub and snapshots need the same wiring.
2. **Phase 3 should start only when that gap is closed** (stage 3A). The owner asked for this on 2026-12-22 and
   most of it is already being built, so 3A is mainly a list of what must be true before a new protocol starts.
3. **Then NFSv4.1 with locks (3B), then SMB 3.1.1 (3C)**, both on one lock and permission model.
4. **Security comes with each protocol, not after it** (owner priority, 2026-12-22): real identities and
   encrypted transport are exit criteria of 3B and 3C.
5. **No planned feature is dropped.** NLM/NSM (locking for NFSv3) moves from first to last in the phase, because
   it needs separate services and NFSv4.1 has locking built in.
6. **S3, WebDAV, SFTP, web UI, HA and Kubernetes work stay where they are**, after Phase 3.

## 2. Whom Phase 3 serves first (decided: option A)

| Option | Order after 3A | For | Against |
|---|---|---|---|
| **A. Linux first (chosen)** | NFSv4.1 with locks → SMB 3.1.1 | Reuses the RPC, handle and export code that exists; proves persisted locks and restart recovery before SMB needs them; suits Proxmox and Kubernetes users | Windows and most Mac users wait; gains nothing for the built-in Windows NFS client, which is v2/v3 only [V][1] |
| B. Windows first | SMB 3.1.1 → NFSv4.1 | Largest desktop audience; the order ADR-0007 already accepted | Largest and riskiest step first: accounts, signing, security descriptors and leases arrive together |
| C. Both at once | NFSv4.1 and SMB 3.1.1 in parallel after shared identity | Shortest calendar path if enough review and lab time exists | Both change the same state manager and VFS files, and there is one lab; the two hardest packages would be reviewed together |

No survey comparing SMB and NFS use was found, so A over B is a judgement about risk and reuse, not a
measured demand. All options begin with 3A and the authentication spike S-03. One self-hosting survey (about
890 answers) reports Windows clients at 63 %, Linux 59 %, macOS 34 % [A][3]. That is the best argument for B.

## 3. What the research changed

| Finding | Consequence |
|---|---|
| Sharing one file over SMB and NFS is still hard: a 2026 FOSDEM talk on joining Samba and NFS-Ganesha lists lease against delegation conflicts, SMB share modes, byte-range locks and ACL mapping as open [V][4]. DittoFS already claims this, as experimental software [V][6] | The position to aim for is **proven** safe sharing: published tests with server kills. "All protocols" and "SMB in Rust" are not unique any more |
| ZeroFS states that over NFS, `fsync` can return before data is on stable storage [V][2] | NeroFS acknowledges a stable NFS write only after its journal is durable. Keep this rule on the S3 tier, and show it in tests |
| Small Rust SMB servers exist, for example `smb-server` 0.12.2 (created 2026-04-30, last update 2026-12-03) [V][5]. Its own documentation lists Kerberos, security descriptors, quotas and Previous Versions as not supported [V]; it keeps its own lock tables [A] | Study it in spike S-04. Do not adopt it whole: it would bypass the NeroFS state manager. `RUST_TECHNOLOGY_EVALUATION.md` and gap 4 of the competitor matrix need a correction |
| DittoFS is the closest rival: MIT, NFSv3 to v4.2, SMB up to 3.1.1, shared ACL model; its README says experimental, no security audit [V][6] | Compete on proven correctness and recovery, not on the feature count |
| TrueNAS 27 serves SMB, NFS and S3 in its free edition [A][7] | It is the default choice for most users. NeroFS must be easier to try and must run without owning the disks |
| Windows 11 24H2 requires SMB signing by default and Pro refuses guest fallback [A][8] | Signing and real accounts are in the first SMB package, not a later one |
| Discussions of new storage projects ask about data loss, power-cut tests, AI-written code and the number of maintainers [A][9] | Publish the crash evidence and its limits, state AI use openly, and seek an outside human review |

## 4. Stage 3A: usable server (before any new protocol)

Work on 3A.1, 3A.6 and 3A.7 had started in other branches when this was written (packaging, offline
backup/restore and corrected docs are in PR 5). Sizes are relative (S, M, L), not dates.

| WP | Content | State | Size | Done when |
|---|---|---|---|---|
| 3A.1 Dataset options | Config keys and server wiring for object mode, encryption with a key holder, S3 tier, profile | Started | M | Each option works over an NFS mount with restart and kill tests; an unsupported combination fails in `check` |
| 3A.2 Operator commands | `status`, offline data check, scrub, snapshot, quota, GC, key roll. Local only, no network API | New | M | Every Phase 2 feature can be used without writing Rust; each command has a test on a real dataset |
| 3A.3 Health and metrics | The Prometheus endpoint left over from step 3.0, on the management zone; a signal when a dataset turns read-only | New | S | A failed journal raises an alert without reading logs |
| 3A.4 Format promise | Freeze formats after WP-2.5d; one golden dataset per release in CI; a written compatibility policy. For the iPhone app also a version counter for contents alone in the inode record, a random dataset epoch that every restore renews, and reserved key prefixes | New | M | CI opens every golden dataset; an unknown format is refused clearly and never damaged |
| 3A.5 Multi-protocol seam | Move the `Dataset` trait out of `nerofs-nfs`; pass protocol, owner and open id through every VFS call; release-by-client; a distinct "locked" error | New | M | No `ProtocolKind::NfsV3` literal remains in `vfs/ops.rs` or `vfs/ext.rs`; NFSv3 behaves as before |
| 3A.6 Evidence gaps | Fuzz NFS, RPC and MOUNT decoders and run the S3 tests in CI; prove that `gc_sigkill` kills during GC; finish the 24 h pre-auth fuzz run (T-L2) | Started | S | CI shows each; the GC test counts kills that landed inside a GC pass |
| 3A.7 First beta | Package, guide, backup drill, private vulnerability reporting, a "how durability is tested" page, issue templates | Started | S | A person outside the project installs it, stores data, restarts, backs up and restores using the docs alone |
| 3A.8 Way back after a failure | **Proposed**; item 1 is done (PR 17). Never start empty beside existing data; one bad dataset does not stop the others; a restore invalidates old file handles; a lost file costs one file; offline check | New | M | Tests of `IMPROVEMENTS-2026-12.md`, section 2, items 1, 2, 3, 5 and 6. Items 1 to 4 come before 3A.7 |

Two reasons for 3A.5 now: the read path passes no lock owner and no open id to `check_io` (`vfs/ops.rs`)
[V], so a stateful client could be blocked by its own lock; and `map_state_conflict` turns every conflict into
`PermissionDenied` [V], so a client cannot tell "retry" from "never".

**Performance note for WP-2.6.** `run_gc` holds the dataset's mutation lock across flush, checkpoint, mark and
sweep (`vfs/gc.rs`) [V]. That is correct today and invisible, because no user can reach GC. Measure the write
pause in WP-2.6 before 3A.1 exposes object mode.

## 5. Stage 3B: NFSv4.1 with locks

0. **3B.0 Person from the network** (M; **Proposed**). NeroNet names the person behind a connection, and every request of
   that connection acts as that person; no answer means refusal. For NFSv3 too. Needs 3A.5 and a lookup in NeroNet.
1. **3B.1 Persisted client state** (M). Client records, opens and locks in the reserved `P` prefix, versioned;
   a grace period after restart. Replaces the in-memory rule Q2-19 and fulfils PC-34 for NFS.
2. **3B.2 Sessions and compound engine** (L). Built in-house. `embednfs` is a reference only: its README
   supports only macOS over localhost [V][10]. No general-purpose Rust NFSv4.1 server was found [A].
3. **3B.3 Files, locks, ACLs** (L). Every file operation NFSv3 offers, plus open/close, byte-range locks and
   NFSv4 ACLs. Delegations wait.
4. **3B.4 Conformance** (M). `pynfs` against a loopback server; Linux and current macOS clients on the lab.

5. **3B.5 Kerberos for NFS** (M). RPCSEC_GSS with integrity and privacy, after spike S-03. Until it passes, NFSv4.1
   stays in zones marked trusted, like NFSv3, because AUTH_SYS trusts the uid the client sends.

**Exit:** two Linux clients contend for locks with no lost update; locks survive 200 server kills or are refused
explicitly; the pynfs result is published with its failures; NFSv3 results are unchanged.

**Beside 3B: the iPhone app** (owner, 2026-12-22, R-3.0-2). After stage 3A, the HTTPS sync interface and the app are built
beside NFSv4.1 instead of in Phase 6; `IPHONE-PLAN.md` holds the steps. Linux first, then Windows is unchanged. The
interface has its own listener and shares no lock state with NFSv4.1; it costs 3B some review and lab time.

## 6. Stage 3C: SMB 3.1.1 on the same files

1. **3C.1 Identity** (M; starts beside 3B, which needs it for 3B.5). Local users and a stable SID to uid/gid map, then LDAP. Quota keys stay 8 bytes
   because a SID always resolves to a local id first (PC-42).
2. **3C.2 Codec decision, spike S-04** (S). Fuzz and round-trip `smb-msg` behind a wrapper.
3. **3C.3 Session and signed I/O** (L). Negotiate, authenticate, sign, read and write from Windows 11.
4. **3C.4 Leases, encryption, security descriptors, share listing** (L).
5. **3C.5 Cross-protocol proof** (M). SMB and NFSv4.1 clients work on the same files under a seeded test, with
   server kills. This is the result that sets NeroFS apart, and it is published whatever it shows.

**After 3C: NLM/NSM** (M), for clients that must stay on NFSv3, such as the built-in Windows NFS client.

Time Machine needs durable handles and Apple extensions [A][11], so it stays in Phase 5.

## 7. Spikes to run first

| Spike | Question | Stop rule |
|---|---|---|
| S-03 Authentication | Can `sspi` accept NTLM and Kerberos logins from Windows 11 and `smbclient`, and return the session key? | If neither it nor an isolated system GSSAPI helper works, 3B.5 and 3C are re-planned |
| S-09 NFSv4.1 session | Does a Linux client mount, lock, survive a server kill and reclaim against an in-memory file system? | If reclaim cannot be made reliable, 3B is re-planned before 3B.2 |
| S-04 SMB messages | Are the `smb-msg` decoders robust under fuzzing, and do they refuse bad input? | Any unfixable panic or unbounded allocation means an own codec |

S-03 runs first even under option A, because it is the largest unknown in the phase. A press report expects
Windows to turn NTLM off by default in 2027 or 2028 [A][12], so an NTLM-only design would age quickly.

## 8. Effect on Phase 2

Scope and order of WP-2.4c to WP-2.7 do not change. Two checks were sent to the threads that own them:

- **WP-2.5c:** snapshot times should be unique per second in a dataset. Windows selects a snapshot by time stamp,
  and a server must fail the open if none exists at that time [V][13].
- **WP-2.4c (closed):** ACL entries are evaluated in stored order and never sorted. The PC-40 wording, which said
  "canonical order", was corrected in the merge `a3524e2`.

Before SMB or NFS show snapshots, file handles also need a snapshot id. The handle is 50 bytes and NFSv3 allows
64 (`crates/nerofs-nfs/src/handle.rs`) [V], so this fits in a later handle version.

## 9. Later than Phase 3 (kept in the roadmap, none removed)

| Item | Why not now |
|---|---|
| S3, WebDAV, SFTP front ends | Garage, RustFS, SeaweedFS and versitygw already serve S3 users |
| Web interface | A command line covers the need; no evidence of stronger demand was found |
| HA, replication, CSI driver | One node must be trusted first (challenge C3 in `PRODUCT_VISION.md`) |
| More encryption, dedup or AI features | None removes a reason why people cannot use NeroFS today |

## 10. Risks

| Risk | Response |
|---|---|
| Parallel branches collide in `record.rs`, `schema.rs` and `ops.rs` | Finish Phase 2 merges before 3A.5 starts; one package at a time touches those files |
| Users trust a beta with their only copy | Beta label, backup guide and format policy on the first screen |
| One maintainer and AI-assisted code reduce trust | Say so openly; ask an outside engineer to review the journal and recovery path first |
| Stateful protocols bring restart bugs | Kill tests are an exit criterion of 3B and 3C, not a later task |

**Funding, for information.** NLnet's Restack and CodeSupply calls close on 3 January 2027 at 12:00 CET [V][14].
Its policy on generative AI could not be read, and a secondary source says proposals may not be AI-written. Only
the owner can judge and write an application. Later calls are likely enough that this should not drive the plan [J].

## 11. What could not be confirmed

- Protocol demand among small offices; direct user demand in the DittoFS issue tracker.
- How well current macOS works with NFSv4.1 over a network. The `embednfs` README shows that it needs an explicit
  `vers=4.1` [V][10]; the available manual page is from 2017.
- RFC 8881 text (blocked from the research environment); 3B needs it read in full first.
- First-release contents of comparable projects; only their current packaging was seen.

## Sources

1. <https://learn.microsoft.com/windows-server/storage/nfs/nfs-overview>
2. <https://github.com/Barre/ZeroFS>
3. <https://selfhosted-survey-2025.deployn.de>
4. <https://ftp.fau.de/fosdem/2026/ub4136/DMKKYH-open-source-multiprotocol.vtt> (automatic captions)
5. <https://crates.io/crates/smb-server>
6. <https://github.com/cubbit/dittofs>
7. <https://www.truenas.com/blog/truenas-27-rc1-feature-set/>
8. <https://techcommunity.microsoft.com/blog/filecab/accessing-a-third-party-nas-with-smb-in-windows-11-24h2/4154300>
9. <https://hn.nuxt.dev/item/48761493>, <https://hn.svelte.dev/item/45423004>
10. <https://docs.rs/crate/embednfs/0.4.1/source/README.md>
11. <https://developer.apple.com/library/prerelease/content/releasenotes/NetworkingInternetWeb/Time_Machine_SMB_Spec/index.html>
12. <https://petri.com/windows-11-iakerb-localkdc-reduce-ntlm/>
13. <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/da357ac3-fb52-4cb7-a389-6970b223cd74>
14. <https://nlnet.nl/news/2026/20261103-call.html>
