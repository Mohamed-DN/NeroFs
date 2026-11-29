# NeroFS — License Compliance

> Status: **Researching** (Phase 0, 2026-11-29). Engineering guidance, **not legal advice**.
> Confirm with counsel before a commercial release. **No NeroFS license has been chosen**
> (owner decision, spec §17).

## 1. Upstream projects

| Project | License (verified from) | Category for NeroFS | Allowed use |
|---|---|---|---|
| DittoFS v0.37.0 | MIT (`LICENSE` in tree) | Primary functional reference | Code reuse allowed with copyright + permission notice; current strategy is behavioral reimplementation, so no code is copied without an ADR |
| rust-anything (method) | Apache-2.0 (GitHub API) | Process/methodology | Method used; no code in product |
| RustFS | Apache-2.0 | Reference / possible backend | Code reuse allowed with NOTICE; used as external S3 backend first |
| nfsserve / nfs3_server | BSD-3-Clause | Reference | Code reuse allowed with notice; study only for now |
| rocketsmbd | MIT | Reference | Study only (T3) |
| smb-rs crates (smb-msg, smb-dtyp, smb-fscc) | MIT (Cargo.toml; LICENSE.md wording to re-check) | Candidate dependency | Allowed after license file check |
| SeaweedFS, JuiceFS | Apache-2.0 | Reference | Allowed with NOTICE |
| Chimera NAS | LGPL-2.1 (+ other license texts in `LICENSES/`, not audited) | Reference | **Behavior only**; no code copied or statically linked |
| Samba, OpenMediaVault | GPL-3.0 | Reference; smbtorture as external test tool | **Behavior only**; tools run as separate processes, never linked or bundled in product artifacts |
| Linux ksmbd | GPL-2.0 (kernel) | Reference | Behavior only |
| Nextcloud | AGPL-3.0 | Integration target | Behavior only; integrate over WebDAV/OIDC |
| ZeroFS, Garage, SFTPGo, Seafile, Cryptomator | AGPL-3.0 (T7, partly UNVERIFIED) | Reference | Behavior only |
| MinIO | AGPL-3.0; community edition archived 2026-04-25 (T7, UNVERIFIED) | Benchmark peer only (`warp` as external tool) | Never a dependency |
| BeeGFS | License with commercial-use restrictions (T7, UNVERIFIED) | Reference | Behavior only |
| OpenZFS | CDDL-1.0 (repo reports NOASSERTION) | Backend (host FS) | Used as the host filesystem only; no code |
| Ceph | LGPL-2.1/3.0 mix (repo NOASSERTION) | Backend | Via network protocols (RGW S3, CephFS mount); no linking in v1 |
| Microsoft WindowsProtocolTestSuites | MIT (to verify) | Test tool | Allowed in test infrastructure |
| pynfs, pjdfstest, xfstests | GPL-2.0 / BSD / GPL-2.0 (to verify per tool) | Test tools | Run as external tools in CI; never bundled |

## 2. Rules

1. Classify every reuse as one of: **direct reuse**, **modified upstream code**, **independent
   implementation**, **external service integration**, **architectural inspiration** (spec §17).
   Record it in `THIRD_PARTY_NOTICES.md` (direct/modified) or in the relevant design doc
   (inspiration).
2. Copied or modified code keeps its original copyright header plus an SPDX line, e.g.
   `// SPDX-License-Identifier: MIT` and `// Portions Copyright (c) <year> <DittoFS authors>`.
3. Rewriting in Rust does not remove obligations: a close port of GPL/LGPL code is a derivative
   work. For copyleft references, the implementer reads specifications (RFCs, MS-SMB2, MS-FSCC,
   MS-DTYP) and documented behavior, not source code (clean-room discipline for SMB work that
   consults Samba behavior).
4. `cargo deny` license allow-list (see `RUST_TECHNOLOGY_EVALUATION.md` §3) gates every build.
5. SBOM (CycloneDX) and a generated dependency license inventory ship with every release.
6. Protocol specifications: Microsoft Open Specifications (MS-SMB2 etc.) come with Microsoft's
   Open Specification Promise / patent terms — review before commercial release (UNVERIFIED terms,
   to check with counsel).

## 3. License model options (for the owner)

| Model | Pros | Cons |
|---|---|---|
| Apache-2.0 everything + paid support/hosting | Maximum adoption; patent grant; compatible with all reused code | Competitors can sell it |
| Open-core: Apache-2.0 core + proprietary enterprise modules (HA, advanced identity, ransomware, UI extras) | Common model (SeaweedFS, JuiceFS, DittoFS PRO UI); revenue | Must keep a clean module boundary; community trust |
| Source-available (BSL/FSL) converting to Apache-2.0 after N years | Protects against cloud resale | Not OSI open source; some users and distros avoid it |
| AGPL core + commercial license (dual) | Strong copyleft against SaaS resale | Corporate adoption friction; CLA needed |

Recommendation for discussion only: decide before the first public commit of code, because the
contributor agreement (DCO vs CLA) depends on it.
