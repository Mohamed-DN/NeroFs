# ADR-0010: Plugin model: built-in, WASM and out-of-process plugins, default deny

- Status: Accepted (2026-11-30, owner decisions D16 and D18)
- Deciders: owner (Mohamed-DN)
- Phase: 4 (K1 registry, grants, audit, kill); 6 (K2 and K3 hosts, conformance kit)

## Context
`ARCHITECTURE.md` sec. 1 driver 6 requires that new protocols, backends and identity providers plug in without touching the core. The owner decided on
2026-11-29 that remote access exists only as a plugin that is disabled by default, so a plugin framework with explicit enabling, audit and a kill switch is now a
dependency of that feature (ADR-0011). Evidence: `research/raw/T18-remote-access-options.md` Part B (web search snippets; most licence and maturity claims
UNVERIFIED). Security constraints: `SECURITY_ARCHITECTURE.md` (deny by default, audit everything), `THREAT_MODEL.md` TM-SC-01..04. Licence: NeroFS is AGPL-3.0-only (`LICENSE_COMPLIANCE.md`).
Full design: `PLUGIN_ARCHITECTURE.md`.

## Options considered
1. **Cargo features only (compile-time).** Safest and simplest (T18). Cannot add a plugin without rebuilding; no third-party ecosystem; cannot run a GPL-2.0 or proprietary scanner. Risk: low; flexibility: low.
2. **In-process dynamic libraries (`abi_stable`, `stabby`, `xabi`, `dlopen`).** No isolation, ABI coupling, same privileges as the server (T18: not recommended for security-critical servers). Rejected.
3. **WebAssembly components only (Wasmtime plus WIT).** Sandboxed and typed (T18 top pattern 1). Runtime overhead; cannot hold sockets or large native engines; component-model maturity and resource-limit details UNVERIFIED. Insufficient alone.
4. **Out-of-process gRPC over Unix socket only (CSI / go-plugin style).** Process isolation and versioned contracts (T18 top pattern 2). Heavy for small hooks; the process boundary is not a sandbox without OS controls. Insufficient alone.
5. **Three kinds with one capability model (K1 built-in, K2 WASM, K3 process).** Each feature uses the lightest kind that is safe for it. Cost: three runtimes to build and test, one common host and broker. Risk: medium (scope), mitigated by phasing: only K1 is needed first.
6. **Extism instead of raw Wasmtime.** Simpler authoring, weaker typed contracts, same engine (T18). Rejected: choose one runtime.

## Decision
- Adopt option 5.
  - **K1 built-in plugins** compiled in by cargo feature, registered at start, **runtime-disabled until an admin enables them**. Used for remote access, NeroNet fabric, core ransomware signals, built-in audit sinks and built-in backends.
  - **K2 WASM extension plugins** on Wasmtime with WIT worlds for policy hooks (veto-only), audit sinks, event handlers.
  - **K3 out-of-process plugins** over gRPC on a Unix domain socket for antivirus, extra storage backends, identity providers and NeroCloud/NeroBrain connectors (default; interfaces UNKNOWN).
- **No in-process native dynamic libraries**, ever, without a new ADR.
- **Capability model:** capabilities declared in a manifest, granted by an admin, scoped, default deny, bound to the plugin version digest, revocable at runtime, every use audited. Catalogue in `PLUGIN_ARCHITECTURE.md` sec. 4.1.
- **Policy hooks are add-deny only.** A plugin can never turn a deny into an allow and never replaces the policy engine.
- **Fail closed** for every security-relevant hook and required sink; the only configurable relaxation is the per-share `scan.on_close` option.
- **Lifecycle:** install, verify signature, review capabilities, enable, health, disable/kill, uninstall. Unsigned artifacts are refused; no skip-verification flag in production builds. Signature scheme (cosign or minisign) remains UNVERIFIED and is settled by the Phase 1 spike (same open item as TM-SC-03); baseline requirement is offline-verifiable signatures with admin-held trust roots.
- **Versioning:** semver; WIT package versions, protobuf package `v<MAJOR>`, Rust API crate version; host supports current and previous major for at least two minor releases (proposal); a plugin outside the supported range is not started.
- **Conformance kit** (`nerofs-plugin-conformance`) is mandatory in CI for first-party plugins.
- **Licence assumption (legal question, UNVERIFIED, counsel):** K1 plugins are part of NeroFS (AGPL-3.0-only). K2 and K3 plugins are assumed to be separate works that talk over defined interfaces; their licence is their author's choice. Interface files (WIT, proto) and the conformance kit are **Apache-2.0** (owner decision D18, 2026-11-30; `LICENSE_COMPLIANCE.md` sec. 5).
- Wasmtime is not added as a dependency until the Phase 1 spike confirms licence, component-model stability and resource limiting (fuel or epoch, memory limiter) and `cargo deny` passes.

## Consequences
- Rules in: a single audited path for risky features to be disabled by default; third-party extensions without rebuilding the server; a sound home for antivirus and exotic backends.
- Rules out: native `.so` plugins; plugins that rewrite policy or touch journal/metadata directly; "fail open" defaults.
- Work added: plugin host, capability broker, signature verification, WIT and proto definitions, conformance kit, K3 supervisor, fuzzing of the host boundary. Only the K1 part and grant/audit/kill are on the critical path for Phase 4-5.
- New threats TM-PL-01..08 are proposed in `PLUGIN_ARCHITECTURE.md` sec. 7 and must be registered in `THREAT_MODEL.md` by its owner.
- A new ADR is triggered if: the Wasmtime spike fails (then K2 slips or is dropped and K3 takes its use cases); policy-hook latency exceeds the hot-path budget; counsel finds that K2/K3 plugins are derivative works (then the licence assumption and distribution model change); or a plugin escape is demonstrated.

## Acceptance criteria
1. A K1 plugin is present in the binary and runs no code beyond registration until enabled; default configuration enables none (`plugin_default_disabled`).
2. Enabling requires an authenticated admin, shows the capability diff, and is audited; a plugin with an unsigned or digest-mismatched artifact is rejected (`plugin_unsigned_rejected`, `plugin_digest_mismatch`).
3. A plugin calling an ungranted capability is denied and audited (`plugin_ungranted_call_denied`); revoking a grant takes effect on the next call and closes resources it created.
4. A policy hook cannot convert deny to allow (`plugin_cannot_allow`); a hook that times out or crashes yields deny (`plugin_hook_fail_closed`).
5. The conformance misbehaviour suite (infinite loop, memory bomb, panic, oversized output, spoofed events) leaves the host serving other clients with bounded impact.
6. `nerofs plugin kill <id>` and `--all` work without network access and are idempotent.
7. Compatibility test: a plugin built for API N-1 runs on host N; an out-of-range plugin is rejected, not run.
8. Every plugin lifecycle event and host call of risk High or Critical appears in the audit log with plugin id and digest.
