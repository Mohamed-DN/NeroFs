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
| MIT, MIT-0, BSD-2/3, ISC, Zlib, CC0, BSL-1.0, Unicode-3.0 / Unicode-DFS-2016, CDLA-Permissive-2.0 | Yes, keep notices | Yes | e.g. DittoFS (MIT), nfsserve (BSD-3); CDLA-Permissive-2.0 covers data such as root-certificate bundles |
| Apache-2.0, Apache-2.0 WITH LLVM-exception | Yes, keep NOTICE | Yes | Compatible with GPLv3-family (one-way) |
| NCSA (University of Illinois/LLVM) | Not planned | Only `libfuzzer-sys` in the fuzz workspace (`deny.toml` exception); never in a shipped binary | Permissive, GPL-compatible |
| ISC AND (Apache-2.0 OR ISC) (`aws-lc-rs` 1.18.1 or later, lock 1.19.0; `aws-lc-sys`) | Not planned | Yes, `nerofs-nfs` (HMAC for file handles) | `aws-lc-sys` also lists MIT, BSD-3-Clause and Apache-2.0 for the bundled AWS-LC C code; every component is on the `deny.toml` allow list, so no exception was needed. It builds C code (needs cmake and a C compiler) |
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

## 4. Contributions and owner-retained options

**Decided 2026-11-30 (D13): Developer Certificate of Origin (DCO 1.1, https://developercertificate.org).**
Every commit in an external contribution carries a `Signed-off-by: Name <email>` line
(`git commit -s`); a CI check rejects pull requests with unsigned commits (Phase 1). There is no
CLA. Contributors keep their copyright and license their work under the license of the files they
touch (AGPL-3.0-only for the server, Apache-2.0 for the paths in §5).

Consequences the owner accepted:

- The owner holds the copyright of everything the owner writes and may offer *that* code under
  other terms. Code that contains external contributions cannot be relicensed (for example to a
  commercial license or to another open-source license) without the consent of every contributor
  involved. Copied copyleft code (rule 4) can never be relicensed.
- Therefore **any change of the project license must be decided before the first external
  contribution is merged.** After that point it needs every affected contributor's agreement.

## 5. Clients, SDKs and plugin interfaces (Apache-2.0)

**Decided 2026-11-30 (D14, D18): Apache-2.0** for the paths below. Apache-2.0 code may be included
in the AGPL-3.0 server (one-way compatible); the reverse is not possible, so server code never
moves into these paths.

| Path (planned) | License | Why |
|---|---|---|
| `apps/nerofs-ios`, `apps/nerofs-android` | Apache-2.0 | App-store terms are widely reported to conflict with GPL-family licenses (UNVERIFIED for current Apple terms) |
| Client SDKs and protocol client libraries | Apache-2.0 | Integrators can embed them in any product; clients talk to the server over the network |
| Plugin interface files (`plugin-interfaces/`: WIT worlds, `.proto` packages) and `nerofs-plugin-conformance` | Apache-2.0 | Third-party plugin authors can implement them without AGPL obligations (`PLUGIN_ARCHITECTURE.md` §9) |

Files in these paths start with `// SPDX-License-Identifier: Apache-2.0` and the same copyright
line; each path gets its own `LICENSE` file with the Apache-2.0 text when it is created. The agent
(`apps/nerofs-agent`), the web UI and K1 built-in plugins stay AGPL-3.0-only unless a later ADR says
otherwise.

### 5.1 NeroFS Plugin Exception

**Decided 2026-11-30 (ADR-0012).** NeroFS adds an additional permission under AGPL-3.0 section 7:
`LICENSE-EXCEPTION.md` ("NeroFS Plugin Exception 1.0"). WebAssembly and out-of-process plugins
that use only `plugin-interfaces/` and contain no AGPL NeroFS code (Independent Plugins) may use
any license, including proprietary. NeroFS itself, its modifications and K1 built-in plugins stay
AGPL-3.0-only. Every AGPL source file carries the exception line as the third header line:

```rust
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
```

Shell and Python files and GitHub workflows carry the same three lines with `#` comments (after
the shebang line when there is one); `scripts/check-headers.sh` checks them in G1. TOML, JSON and
Markdown files carry no header.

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
