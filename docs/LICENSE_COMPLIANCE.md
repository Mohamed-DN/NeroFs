# NeroFS — License Compliance

> Status: **Accepted license, compliance process Proposed** (2026-11-29). Engineering guidance,
> **not legal advice**; confirm with counsel before any commercial agreement.

## 1. NeroFS license

**NeroFS is licensed under the GNU Affero General Public License, version 3 only
(`AGPL-3.0-only`).** Decided by the owner on 2026-11-29 (ADR-0009). Full text: [`LICENSE`](../LICENSE)
(official text from gnu.org, SHA-256 `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`).

What this means in practice:

| Situation | Obligation |
|---|---|
| Someone runs unmodified NeroFS for themselves or customers | None beyond keeping notices |
| Someone modifies NeroFS and distributes it (binary, appliance, container image) | Must publish the complete corresponding source of their version under AGPL-3.0 |
| Someone modifies NeroFS and lets users interact with it **over a network** (hosted service, SaaS, managed NAS) | Must offer those users the source of their modified version (AGPL §13) |
| Someone talks to NeroFS only through its protocols (SMB, NFS, S3, WebDAV, SFTP, REST) | No obligation: clients and integrations over the network are separate programs |

Why `-only` and not `-or-later`: it keeps the license fixed at the version the owner chose, so a
future AGPL version cannot change the terms without the owner's decision. The owner can still
relicense their own code later (see §4).

Every source file carries:

```text
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
```

## 2. What may enter the NeroFS codebase

AGPL-3.0 can absorb code under compatible licenses. Compatible does not mean preferred: see rule 4.

| Source license | Copy or port code into NeroFS? | Dependency (crate / library)? | Notes |
|---|---|---|---|
| MIT, BSD-2/3, ISC, Zlib, CC0, BSL-1.0, Unicode | Yes, keep notices | Yes | e.g. DittoFS (MIT), nfsserve (BSD-3) |
| Apache-2.0 | Yes, keep NOTICE | Yes | Compatible with GPLv3-family (one-way) |
| MPL-2.0 | Yes, MPL files stay MPL | Yes | File-level copyleft |
| LGPL-2.1-or-later, LGPL-3.0 | Possible, see rule 4 | Yes (dynamic or static, AGPL is stronger) | e.g. Chimera NAS (LGPL-2.1, other texts in `LICENSES/` not audited) |
| GPL-3.0(-or-later) | Possible, see rule 4 | Yes | AGPL-3.0 §13 explicitly allows combining with GPL-3.0 code, e.g. Samba (GPL-3.0-or-later) |
| AGPL-3.0 | Possible, see rule 4 | Yes | e.g. ZeroFS, Garage, SFTPGo (licenses partly UNVERIFIED) |
| **GPL-2.0-only** | **No** | **No** | Incompatible with (A)GPL-3.0 — e.g. Linux kernel code (ksmbd) |
| **CDDL-1.0** | **No** | **No** (OpenZFS only as host filesystem) | Incompatible with GPL family |
| **SSPL, BUSL, Commons Clause, "non-commercial" licenses** | **No** | **No** | Not open source / incompatible (e.g. BeeGFS commercial-use restrictions, UNVERIFIED) |
| Unknown / no license | No | No | Treat as all rights reserved |

## 3. Rules

1. Classify every reuse as **direct reuse**, **modified upstream code**, **independent
   implementation**, **external service integration** or **architectural inspiration** (spec §17)
   and record direct/modified reuse in [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
2. Copied or modified code keeps its original copyright and license notice next to the NeroFS
   SPDX line, e.g. `// Portions Copyright (c) 2025 DittoFS authors, MIT` plus the MIT text in
   `THIRD_PARTY_NOTICES.md`.
3. Rewriting in Rust does not remove obligations: a close port is a derivative work of the
   original and must respect its license (all compatible ones above are fine).
4. **Prefer permissive sources for code that NeroFS copies.** Code copied from GPL/LGPL/AGPL
   projects is compatible, but it belongs to its authors: the owner could never relicense those
   parts (for example for a commercial license, §4). So: GPL/LGPL/AGPL code is copied only with an
   ADR that accepts this cost; otherwise those projects inform behavior only.
5. `cargo deny` gates every build with the dependency rules of §2 (deny list: GPL-2.0-only,
   CDDL-1.0, SSPL-1.0, BUSL-1.1, unknown).
6. Every release ships an SBOM (CycloneDX) and a generated dependency license inventory, and the
   server exposes a "Source" link (AGPL §13) in the web UI and the API (`GET /api/v1/about/source`)
   pointing to the exact source of the running version.
7. Test tools under GPL (smbtorture, pynfs, xfstests) may be used and bundled in test
   infrastructure; they are never needed at runtime.
8. Microsoft Open Specifications (MS-SMB2, MS-FSCC, MS-DTYP) come with Microsoft's Open
   Specification Promise — review its terms before a commercial agreement (UNVERIFIED terms).

## 4. Owner-retained options

The owner holds the copyright of everything the owner writes, so the owner may additionally offer
that code under other terms (for example a commercial license for companies that cannot accept
AGPL). That only works for code the owner can relicense: external contributions need a
**contributor agreement** that grants this right (decision D13), and copied copyleft code (rule 4)
can never be relicensed.

## 5. Clients and mobile apps

The App Store terms are widely reported to conflict with GPL-family licenses (UNVERIFIED for
current Apple terms). Because the owner holds the copyright, the iOS/Android apps and client
SDKs may use a different license (Apache-2.0 or MPL-2.0 proposed) — decision D14, before Phase 4.
Protocol clients do not need to be AGPL: they talk to the server over the network.

## 6. Upstream projects (classification)

| Project | License (verified from) | Use in NeroFS |
|---|---|---|
| DittoFS v0.37.0 | MIT (`LICENSE` in tree) | Functional reference; code reuse allowed with notice; strategy is behavioral reimplementation (ADR-0002) |
| rust-anything | Apache-2.0 (GitHub API) | Method only |
| RustFS | Apache-2.0 | Reference; external S3 backend |
| nfsserve / nfs3_server | BSD-3-Clause | Reference |
| rocketsmbd | MIT | Reference |
| smb-rs crates (smb-msg, smb-dtyp, smb-fscc) | MIT (Cargo.toml; LICENSE.md wording to re-check) | Candidate dependency |
| SeaweedFS, JuiceFS | Apache-2.0 | Reference |
| Chimera NAS | LGPL-2.1 (+ unaudited texts) | Reference (rule 4) |
| Samba, OpenMediaVault | GPL-3.0 | Reference; smbtorture in tests (rule 4, 7) |
| Linux ksmbd | GPL-2.0 (kernel) | Behavior only — incompatible |
| Nextcloud | AGPL-3.0 | Integration target over WebDAV/OIDC |
| ZeroFS, Garage, SFTPGo, Seafile, Cryptomator | AGPL-3.0 (partly UNVERIFIED) | Reference (rule 4) |
| MinIO | AGPL-3.0; community edition archived 2026-04-25 (UNVERIFIED) | Benchmark peer only |
| BeeGFS | Commercial-use restrictions (UNVERIFIED) | Behavior only — incompatible |
| OpenZFS | CDDL-1.0 | Host filesystem only — incompatible for code |
| Ceph | LGPL-2.1/3.0 mix (repo NOASSERTION) | Backend over network protocols |
| Microsoft WindowsProtocolTestSuites | MIT (to verify) | Test tool |
| pynfs, pjdfstest, xfstests | GPL-2.0 / BSD / GPL-2.0 (to verify per tool) | Test tools only (rule 7) |
