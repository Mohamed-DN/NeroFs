# T18 — Remote (off-network) access options and plugin-integration patterns (mechanical web research)

Read COMMON.md in this folder first. Output: <root>\research\raw\T18-remote-access-options.md

Context: the owner decided that NeroFS is reachable only from authorized networks (LAN, NeroNet) by default, but an
optional **remote-access plugin, disabled by default**, may allow access from outside, because opening it puts the
network at risk. We need the evidence base to design it safely, and the best way to integrate plugins.

Part A — Remote access mechanisms. For each, record: name | URL | what it does | protocols carried | auth model
(device certs, OIDC, MFA, WebAuthn) | needs inbound port? | license (SPDX) | maturity / last release | risks reported
(CVE or known incidents, with link) | fit for NeroFS (one line).
Cover at least: SMB over QUIC (Windows Server, Windows 11 client, Samba status), NFS over TLS (RFC 9289),
WireGuard / wireguard-go / boringtun (Rust), Tailscale Funnel and Serve, Headscale, NetBird, Cloudflare Tunnel,
ngrok (as reference), frp, OpenZiti, Pomerium, Teleport, Authelia/Authentik (MFA front), WebAuthn/passkeys for API
and WebDAV, mTLS with device certificates (step-ca / smallstep), Nextcloud remote access model, Synology QuickConnect
and TrueNAS remote access (as product references), HTTP/3/QUIC Rust stacks (quinn, s2n-quic).

Part B — Plugin integration patterns used by infrastructure software. For each: name | how plugins load
(compile-time feature, dynamic library, separate process over gRPC/Unix socket, WebAssembly component model,
eBPF) | isolation/sandboxing | ABI/versioning approach | examples (project + URL) | license.
Cover at least: Rust cargo features, `abi_stable` / `stabby` crates, HashiCorp go-plugin (gRPC subprocess), Envoy/Proxy-Wasm,
Wasmtime + WIT component model, Extism, Zellij/Lapce WASM plugins, Vector/Fluent Bit plugin models, Kubernetes CSI/CNI
(out-of-process), Samba VFS modules, containerd plugins.

Only cite what you actually found; mark UNVERIFIED otherwise; never invent URLs. Use web search, not api.github.com.
End with: top 5 remote-access mechanisms and top 3 plugin patterns, each with one-line reasons.
Do not spawn subagents. Reply in at most 10 lines.
