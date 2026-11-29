# T18 - Remote access options and plugin integration patterns (web research)

Date: 2026-11-29. Method: WebSearch only (about 10 queries). No pages were opened in full and no code was inspected.
Status labels follow the research set (COMMON.md rule 3). Most items below rest on search snippets or secondary sources, so they are marked accordingly. Anything not searched is listed as UNVERIFIED at the end.

Limitation: the search results were mixed in quality. Several version and date claims come from third-party blogs. Items that need confirmation are flagged.

## Part A - Remote access mechanisms

Columns: name | URL | what it does | protocols | auth model | inbound port? | license | maturity / last release | reported risks | fit for NeroFS

**SMB over QUIC (Windows Server / Windows 11)**
- URL: https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic
- What: SMB 3.x tunnelled over QUIC (UDP 443 with TLS 1.3), so SMB can be reached without a VPN.
- Protocols: SMB 3.x over QUIC.
- Auth: Certificate-based client access control; server can restrict to listed clients or disable the client. Kerberos/NTLM inside the tunnel, per Microsoft docs (UNVERIFIED in detail).
- Inbound port: Yes, UDP 443 on the server.
- License: Proprietary (Microsoft).
- Maturity: Included in all Windows Server 2025 editions per search snippet. Microsoft's Windows Server 2025 page still carries a PREVIEW notice, so GA status must be checked. Windows 11 client support is listed as version 24H2 or later (secondary check needed).
- Risks: Exposes SMB on the internet, which is a high-value target. No CVE checked in this pass (UNVERIFIED).
- Fit: Relevant as a reference for an SMB remote mode with cert-based client control. Do not expose SMB directly without it.

**Samba (SMB over QUIC client support)**
- Status: UNVERIFIED. A secondary blog says Samba 4.23 or newer supports QUIC as a client. No Samba or Microsoft source confirmed this.

**NFS over TLS (RFC 9289)**
- URL: https://www.rfc-editor.org/rfc/rfc9289.html
- Correction to the brief: RFC 9289 is titled "Towards Remote Procedure Call Encryption by Default". It is a general ONC RPC document, not an NFS-only RFC. It uses opportunistic TLS for RPC and updates RFC 5531.
- Protocols: ONC RPC (NFS, and other RPC services) with TLS.
- Auth: TLS with PKIX; DANE/DNSSEC mentioned as dependencies; RPCSEC_GSS optional.
- Inbound port: Yes (NFS port 2049 or the RPC port).
- License: IETF document (RFC).
- Maturity: Proposed Standard (Sep 2022). Linux/client implementation status UNVERIFIED.
- Fallback: Policy decides whether to continue without TLS or abort. Important: a fallback path can silently downgrade. NeroFS should require TLS with no plaintext fallback for remote mode.
- Fit: Good model for NFS remote encryption. Reject the plaintext fallback.

**WireGuard family**
- wireguard-go: https://git.zx2c4.com/wireguard-go (URL not retrieved in search; UNVERIFIED). License MIT per a 2019 Cloudflare post; not re-verified.
- BoringTun (Rust): https://github.com/cloudflare/boringtun. License BSD-3-Clause (Cargo.toml of 0.7.1 per search snippet). Userspace implementation.
- GotaTun: a fork of BoringTun. Its docs say the code is under MPL-2.0 for changes after 2026-03-05, with earlier contributions under BSD-3. Treat as a license-check item before any use.
- Auth: Public-key cryptography only (no user identity, no MFA). Any reachable WireGuard endpoint exposes UDP to the internet.
- Inbound port: Yes, one UDP port.
- Risks: No user-level authorization; key management is manual unless layered on a control plane.
- Fit: Good as a transport layer under a remote mode, with identity handled above it. BoringTun is the Rust candidate to evaluate. Note the WireGuard trademark belongs to Jason A. Donenfeld; the BoringTun project is not endorsed by him.

**Tailscale (Serve and Funnel)**
- URL: https://tailscale.com/kb/1223/tailscale-funnel ; https://tailscale.com/docs/features/tailscale-serve
- What: Serve = tailnet-only HTTPS proxy. Funnel = public internet exposure of the same URL.
- Auth: Tailnet identity (SSO) for Serve. Funnel: public visitors have no Tailscale identity; the app must do its own auth (per a third-party guide; the official docs were not read in full).
- Inbound port: Not required for Serve/Funnel (outbound connection to Tailscale relays). Funnel makes the service publicly routable.
- License: Client is BSD-3-Clause (UNVERIFIED in this pass). Control plane is proprietary SaaS.
- Maturity: Production-ready as a product. Security bulletins exist (https://tailscale.com/security-bulletins); a bulletin reference TS-2026-017 was mentioned by a third party, not checked.
- Risks: Funnel exposure is public by design. A community forum report described port 443 Funnel exposing every path behind a reverse proxy with no per-path control (anecdotal). The same port cannot be both Serve and Funnel; the most recent config wins.
- Fit: Reference for a "disabled by default, explicit opt-in" remote mode. Do not reuse Funnel's public-exposure model. Serve-like tailnet-only access fits the NeroNet model better.

**Headscale**
- URL: https://github.com/juanfont/headscale (UNVERIFIED URL; confirm)
- License: BSD-3-Clause (per secondary source).
- Maturity: Self-hosted Tailscale-compatible control server. Latest version claims from secondary blogs (about v0.29.x in late 2026) are UNVERIFIED; check GitHub releases.
- Auth: Tailscale node keys; OIDC supported (UNVERIFIED in this pass).
- Inbound port: Control server needs inbound HTTPS.
- Fit: Self-hosted alternative to Tailscale SaaS, aligned with a self-hosted product. Operating it is a security-critical service in its own right.

**NetBird**
- License: Changed from BSD-3 to AGPLv3 from v0.53.0 (August 2025), with a commercial license option (per NetBird's own blog, search snippet). AGPL means NeroFS may only learn from behavior, not copy code (COMMON / AGENTS.md license rule).
- Latest version: secondary claim only (UNVERIFIED).
- Auth: SSO/OIDC, MFA through the IdP (UNVERIFIED in detail).
- Fit: Behavior reference only, due to AGPL.

**Cloudflare Tunnel (cloudflared)**
- URL: https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
- What: Outbound-only tunnel from a host to Cloudflare edge; no inbound port.
- Auth: Cloudflare Access (SSO, device posture, mTLS on paid tiers per a third-party post; verify on Cloudflare pricing page).
- License: Apache-2.0 per a third-party directory; LICENSE file not checked (UNVERIFIED).
- Risks: Traffic terminates at a third party (TLS decrypted at the edge). Conflicts with a data-sovereignty goal. SaaS dependency.
- Fit: Good UX reference; unsuitable as a default for a self-hosted, data-sovereign product.

**frp (reverse proxy, self-hosted tunnel)**
- URL: https://github.com/fatedier/frp
- CVE-2026-40910: authentication bypass in HTTP vhost routing when `routeByHTTPUser` is used. Affected 0.43.0 to 0.68.0; fixed in 0.68.1. NVD score 9.1 (CNA GitHub score 6.5). No known exploitation per Feedly (snapshot). Advisory: GHSA-pq96-pwvg-vrr9 (from search result).
- CVE-2026-73564: parsing bug in the optional SSH Tunnel Gateway (pkg/ssh/server.go), affected 0.53.0 to 0.70.1, fixed in 0.70.1. CNA score 8.7.
- License: Apache-2.0 (UNVERIFIED in this pass).
- Fit: Shows that a self-hosted tunnel needs the same scrutiny as any internet-facing gateway. Do not use as a dependency for NeroFS remote mode without a current audit. Use these CVEs as test cases for the parser and routing logic.

**OpenZiti**
- License: Apache-2.0 (secondary source). Maintained by NetFoundry. Latest version claim (v0.71.4, May 2026) UNVERIFIED.
- Model: Overlay zero-trust network, identity-based dial/bind; no inbound ports on the hosting side.
- Fit: Strong candidate for "dark" services with no open port. Evaluate for complexity cost.

**Pomerium**
- License: Apache-2.0 (secondary source; not checked upstream).
- Model: Identity-aware proxy (OIDC, device context policies).
- Fit: Good pattern for putting an identity-aware proxy in front of WebDAV and S3 HTTP APIs. Version not verified.

**Teleport**
- License: UNVERIFIED. Search returned no license data. Teleport has had mixed open-source/enterprise licensing; check before any reuse.
- Model: Identity-aware access for SSH, Kubernetes, DB, apps. Certificate-based.
- Fit: Reference only until license is verified.

**Authelia / Authentik (MFA front)**
- Not searched. UNVERIFIED. Both are commonly used OIDC/forward-auth front ends; licenses and versions must be checked (Authelia Apache-2.0, Authentik MIT per general knowledge, not verified here).

**WebAuthn / passkeys for API and WebDAV**
- Not searched in this pass. UNVERIFIED. Expected design: WebAuthn at the IdP or a login page, then bearer tokens or mTLS for WebDAV/S3 clients (which cannot do WebAuthn ceremonies).

**mTLS with device certificates (step-ca / smallstep)**
- Not searched. UNVERIFIED. step-ca is commonly cited (Apache-2.0 per general knowledge). Confirm in a follow-up.

**Nextcloud, Synology QuickConnect, TrueNAS remote access**
- Not searched. UNVERIFIED. Product references only. QuickConnect is a relay-based service; TrueNAS offers Tailscale and Cloudflare integrations (UNVERIFIED).

**HTTP/3 and QUIC Rust stacks (quinn, s2n-quic)**
- Not searched. UNVERIFIED. Expected: quinn (MIT/Apache-2.0) and s2n-quic (Apache-2.0). Confirm before use.

### Top 5 remote-access mechanisms (provisional)
1. **NFS over TLS (RFC 9289) plus mTLS** - standards-based, encrypts RPC, and avoids a new transport. Require TLS with no plaintext fallback.
2. **WireGuard (BoringTun or a verified Rust implementation) with identity above it** - small, audited design; outbound-capable; needs an identity and policy layer on top.
3. **OpenZiti or Pomerium (identity-aware, no open inbound port)** - fits "disabled by default" and the no-open-port goal; higher complexity.
4. **Headscale (self-hosted Tailscale-compatible control plane)** - self-hosted, aligns with data sovereignty; the control server becomes a critical service.
5. **SMB over QUIC with certificate-based client control** - a useful reference for SMB remote mode; GA status for the server must be verified first.

Explicitly not recommended as default: Tailscale Funnel (public exposure), Cloudflare Tunnel (third-party TLS termination), ngrok (reference only), frp (recent CVEs), NetBird (AGPL).

## Part B - Plugin integration patterns

Columns: name | how plugins load | isolation | ABI / versioning | examples | license

**Rust cargo features (compile-time)**
- Load: compiled in via `cfg(feature)`.
- Isolation: none beyond the Rust module boundary; same process, same privileges.
- ABI: Source compatibility only; no runtime ABI.
- Examples: most Rust crates. Standard pattern.
- Fit: Safest for a security-critical storage server. Plugins are reviewed and built with the core, so there is no supply-chain surprise at runtime.

**abi_stable (crate)**
- URL: https://docs.rs/abi_stable
- Load: Dynamic library (dlopen) with a stable ABI layer.
- Isolation: None; native code runs in the host process.
- ABI: Each 0.y.0 and x.0.0 is a separate ABI (per search snippet). Version-checked at load.
- License: Verify on crates.io (UNVERIFIED).

**stabby (crate)**
- Load: Dynamic library with ABI-stable types.
- Isolation: None.
- ABI: Stable-type representations; less detail verified.
- Fit: Same risk profile as abi_stable. Not recommended for security-critical plugins.

**xabi (crate)**
- Newer; generates a C-compatible ABI from Rust traits. Maturity low (0.1.x per docs.rs listing). Treat as experimental.

**HashiCorp go-plugin**
- URL: https://github.com/hashicorp/go-plugin
- Load: Separate subprocess; host launches, health-checks and kills it; gRPC or net/rpc over a local connection.
- Isolation: Process boundary (no memory sharing); not a security sandbox (plugin runs with host user rights unless OS sandboxed).
- ABI: Protocol versioning via a handshake and protobuf service definitions.
- Used by: Terraform, Nomad, Vault (per search snippet).
- License: MPL-2.0 (UNVERIFIED in this pass; check repo). Go, so not directly reusable by Rust code; pattern reference only.

**Kubernetes CSI / CNI (out-of-process)**
- Load: Driver runs as a separate container/process; exposes gRPC over a Unix domain socket; sidecars handle the Kubernetes API. CSI spec: https://github.com/container-storage-interface/spec (v1.0.0 spec.md referenced in search).
- Isolation: Process and container boundary. Supervision by the orchestrator.
- ABI: Versioned gRPC service definitions in the CSI spec.
- License: CSI spec Apache-2.0 (UNVERIFIED in this pass).
- Fit: Strong model for storage-plugin lifecycle (provisioning, mount) with a versioned contract. Good match for NeroFS storage backends.

**Envoy / Proxy-Wasm**
- URL: https://github.com/proxy-wasm/spec
- Load: WebAssembly module loaded by the proxy host; event callbacks.
- Isolation: Wasm sandbox (linear memory, no host access except through ABI calls).
- ABI: Proxy-Wasm ABI; v0.2.1 is the widely implemented version (per search snippet). Envoy adds extras such as `proxy_call_foreign_function`, which widens the surface.
- License: Apache-2.0 (UNVERIFIED in this pass).
- Fit: Good for request-level policy hooks (auth, audit, rate limits) on HTTP protocols. Less relevant for SMB/NFS data paths.

**Wasmtime + WIT component model**
- URL: https://github.com/bytecodealliance/wasmtime (UNVERIFIED URL; confirm)
- Load: Component loaded by a Wasmtime host; typed interfaces defined in WIT.
- Isolation: Wasm sandbox; capabilities granted explicitly by the host.
- ABI: WIT contracts are typed and versioned by package/interface versions.
- License: Apache-2.0 with LLVM exception (UNVERIFIED in this pass).
- Fit: Strongest candidate for NeroFS plugins that need sandboxing and language neutrality. Costs runtime overhead and needs a careful host-function surface. Search snippet noted the component-model feature was judged robust in 2023; current status UNVERIFIED.

**Extism**
- Load: Plugin runtime built on Wasmtime (per search snippet).
- Isolation: Wasm sandbox.
- ABI: Simpler plugin-oriented API than WIT; less typed.
- License: UNVERIFIED in this pass (likely BSD-3; check).
- Fit: Good for authoring ease; weaker typed contracts than WIT. Choose one runtime, not both, to limit attack surface.

**Zellij / Lapce WASM plugins**
- Zellij and Lapce use Wasm plugins. Not verified in this pass (UNVERIFIED). Useful as product references only.

**Vector / Fluent Bit plugin models**
- Not verified in this pass. Vector: Rust, components compiled in (UNVERIFIED). Fluent Bit: C, plugins compiled in plus Go/Wasm options (UNVERIFIED).

**Samba VFS modules**
- Not verified in this pass. Samba VFS modules are loaded as shared libraries into smbd (dynamic, same-process). This is a known security-sensitive model (UNVERIFIED in this search; general knowledge).

**containerd plugins**
- Not verified in this pass. containerd uses compile-time plugin registration (Go init) with a plugin registry (UNVERIFIED).

### Top 3 plugin patterns (provisional)
1. **Wasmtime + WIT component model** - sandboxed, typed, language-neutral; best fit for untrusted third-party or optional plugins. Cost: runtime overhead and host API design.
2. **Out-of-process gRPC over Unix socket (CSI-style, or go-plugin-style)** - process isolation and versioned contracts; strong fit for storage backends and the remote-access plugin, which can run as a separate, least-privilege process.
3. **Cargo features (compile-time)** - simplest and safest for first-party modules shipped with the server; no runtime ABI risk.

Avoid for untrusted plugins: abi_stable, stabby, and in-process dynamic libraries (no sandbox, ABI coupling).

## Concerns for the design team
- RFC 9289 has a plaintext fallback policy; NeroFS must forbid it in remote mode.
- Public-exposure products (Funnel, Cloudflare Tunnel, frp) change the threat model; the remote plugin should be opt-in and disabled by default, as the owner decided.
- frp CVEs in 2026 show that tunnel/gateway parsers and routing logic are a real attack surface; plan fuzzing and an audit.
- License traps: NetBird (AGPL), GotaTun (MPL-2.0 after 2026-03-05), Teleport (unknown), frp (Apache-2.0 unverified). Check before any code reuse.
- Several version and date claims in this report come from secondary blogs. Confirm against GitHub releases and vendor pages before citing as fact.

## UNVERIFIED / not covered in this pass
Authelia, Authentik, step-ca/smallstep, WebAuthn/passkeys, Nextcloud, Synology QuickConnect, TrueNAS, quinn, s2n-quic, Samba QUIC client status, SMB over QUIC CVEs, Windows 11 GA status, Teleport license, Pomerium version, Vector/Fluent Bit/containerd/Zellij/Lapce details, Samba VFS details, most license claims marked above, and all version/date claims for Headscale, NetBird, OpenZiti.

## Sources (from search results, not all opened)
- https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic
- https://www.rfc-editor.org/rfc/rfc9289.html
- https://github.com/cloudflare/boringtun
- https://tailscale.com/kb/1223/tailscale-funnel
- https://tailscale.com/docs/features/tailscale-serve
- https://github.com/fatedier/frp (CVE-2026-40910: https://nvd.nist.gov/vuln/detail/CVE-2026-40910 ; CVE-2026-73564: https://www.rapid7.com/db/vulnerabilities/cve-2026-73564/)
- https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/
- https://github.com/proxy-wasm/spec
- https://github.com/hashicorp/go-plugin
- https://github.com/container-storage-interface/spec
