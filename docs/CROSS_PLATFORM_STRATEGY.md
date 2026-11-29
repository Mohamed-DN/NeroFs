# NeroFS — Cross-Platform Strategy

> Status: **Proposed** (Phase 0, 2026-11-29). Nothing here is implemented; every item is "Planned".
> Inputs: `ARCHITECTURE.md` (§2, §3, §4.5), `PRODUCT_VISION.md` (challenge C2).
>
> **Verification note.** This document was written without live fetching of the vendor pages cited.
> URLs are the official documentation entry points as known at writing time; their current content was
> not re-read in this session. Every OS-policy fact below is therefore "documented behavior as
> understood", and any fact marked `UNVERIFIED` must be confirmed against the cited page before an ADR
> relies on it. Version numbers (for example "macOS 15.4") are the ones most likely to be wrong.

## 1. Scope and the honest guarantee

The specification says remote storage "becomes inaccessible when the client leaves authorized
networks". PRODUCT_VISION C2 already narrows this. This document states exactly what is and is not
enforceable.

**What NeroFS can guarantee (server side, all OSes):**

1. **No new access** after the device/principal loses authorization or the connection leaves an allowed
   `NetworkZone`: the server revokes sessions and denies new operations within the revocation epoch
   bound (target ≤ 5 s, to be tested; `ARCHITECTURE.md` §4.5). Open SMB sessions are dropped;
   NFSv3 handles stop working because every request is re-evaluated by the policy engine and the
   handle MAC alone is not sufficient.
2. **No access via a stolen handle/URL** once the principal or device is revoked.
3. Every decision is audited (`ARCHITECTURE.md` §3, Audit log).

**What NeroFS cannot guarantee (client side):**

1. Erasure of bytes already delivered to the client. A client that read a file may hold it in the OS
   page cache, an offline-files store, a File Provider materialized copy, an app sandbox, a backup, or
   a screenshot. A compromised or malicious client can copy anything it was authorized to read.
2. That an OS will unmount, hide or evict on a network change. Each OS either lacks such a hook or
   restricts when third-party code may run.
3. Anything on a device where the agent is stopped, uninstalled or tampered with. The agent is a
   cooperating component, not a trust anchor (`THREAT_MODEL.md`, compromised-client threats).

**Therefore the product wording must be:** "NeroFS revokes server access when a device leaves
authorized networks, and the NeroFS agent removes or evicts local copies where the operating system
permits. Data already read by a device cannot be recalled." Marketing text must not say "inaccessible".

## 2. Common agent model

`nerofs-agent` (Planned; `apps/nerofs-agent` in `ARCHITECTURE.md` §6) is one Rust core plus thin
platform shells.

```mermaid
flowchart TB
  subgraph Core["agent-core (Rust, shared)"]
    DISC[Discovery<br/>config URL, DNS SRV, mDNS/DNS-SD]
    ATT[Device identity<br/>keypair in OS keystore, mTLS/attestation]
    POLC[Policy client<br/>zones, revocation epoch, cache TTL]
    NETW[Network monitor trait]
    MNT[Mount manager trait]
    CCH[Cache manager<br/>encrypted, bounded, evictable]
    AUDC[Local event log]
  end
  subgraph Shells["Platform shells"]
    WIN[Windows service + tray<br/>Rust]
    MAC[macOS LaunchDaemon/Agent + menu bar<br/>Rust + Swift]
    LIN[Linux systemd user/system unit<br/>Rust]
    IOS[iOS app + File Provider ext<br/>Swift, Rust via FFI]
    AND[Android app + DocumentsProvider<br/>Kotlin, Rust via JNI]
  end
  Core --> Shells
  Shells -->|SMB/NFS mount or provider API| SRV[NeroFS server]
```

Agent duties common to all platforms:

| Duty | Behavior | Notes |
|---|---|---|
| Discovery | Order: (1) enrolled server URL from config/MDM; (2) DNS SRV record; (3) mDNS/DNS-SD on the local link (RFC 6762, RFC 6763). | Discovery results are hints only; the server certificate/identity is verified against the enrolled pin. Never trust an mDNS answer for authentication. NeroNet-based discovery: depends on NeroNet docs (not provided; Planned, Phase 4). |
| Enrollment | Generates a device keypair in the OS keystore (TPM/Secure Enclave/Keystore where available), registers with the control plane, receives a short-lived client certificate. | Gives `DeviceContext` in `ARCHITECTURE.md` §4.5. Attestation strength differs per OS (see §9). |
| Zone check | Local hint: is the server reachable on an authorized zone? Server decides authoritatively. | Local check only drives UX and unmount timing; it is not a security boundary. |
| Mount/automount | Create the OS-native mapping (§3–§7) after authentication. | Prefer OS-native mechanisms over a userspace filesystem where they work. |
| Reconnect | Exponential backoff with jitter; re-auth with refreshed credentials; on revoke reply, stop retrying and unmount. | SMB durable handles and NFSv4 grace/lease give transparent reconnect only inside their timeouts (`PROTOCOL_COMPATIBILITY.md`). |
| Network loss | Debounce (default 10–30 s, configurable), then unmount/hide/evict per policy. | Hard NFS mounts block applications; see §5. |
| Credentials | Short-lived tokens or Kerberos tickets; no long-lived password on disk. | Stored in OS keystore. |

## 3. Windows 10 / 11 and Windows Server

### 3.1 Native access

| Mechanism | Detail | Source |
|---|---|---|
| SMB mapping | `net use` / `New-SmbMapping` / Explorer "Map network drive"; SMB client built in; port 445 only. | https://learn.microsoft.com/windows-server/storage/file-server/file-server-smb-overview |
| NFS client | Optional feature "Client for NFS" (NFSv2/v3 only; Windows Server and Enterprise/Education SKUs; not Home). UNVERIFIED whether any current SKU ships an NFSv4 client; assume no. | https://learn.microsoft.com/windows-server/storage/nfs/nfs-overview |
| Offline Files (client-side caching, CSC) | Caches network files locally; works with SMB shares; deprecated-in-practice for new features. Share can set caching to `None` to block it. | https://learn.microsoft.com/windows-server/storage/folder-redirection/deploy-offline-files |
| Cloud Files API (Cloud Filter, `cfapi`) | Placeholder/on-demand hydration used by OneDrive-style providers; sync root registered per provider. Lets NeroFS show files without downloading. | https://learn.microsoft.com/windows/win32/cfapi/build-a-cloud-file-sync-engine |
| Userspace FS | WinFsp (FUSE-like; GPLv3 with FLOSS exception — license review required before shipping, see `LICENSE_COMPLIANCE.md`) or Dokan (LGPL/MIT dual, UNVERIFIED). | https://winfsp.dev/ , https://dokan-dev.github.io/ |
| SMB over QUIC | Tunnels SMB over UDP 443 with TLS 1.3. Server support is Windows Server 2022 Azure Edition / 2025; client Windows 11. NeroFS server would need its own QUIC transport (Planned, not in ARCHITECTURE v1). | https://learn.microsoft.com/windows-server/storage/file-server/smb-over-quic |

### 3.2 Recommended approach

- **Phase A (desktop first): plain SMB 3.1.1 mapping** created and monitored by the agent. No custom
  driver. Requires NeroFS SMB signing and encryption on by default (modern Windows clients also
  refuse unsigned/guest SMB by default; Windows 11 24H2 requires signing for outbound SMB —
  UNVERIFIED version, see https://learn.microsoft.com/windows-server/storage/file-server/smb-signing ).
- **Phase C: Cloud Files placeholder provider** for "open without syncing everything" (vision user
  story). Rust via the `windows` crate.

### 3.3 Agent duties and OS restrictions

| Topic | Documented behavior | Consequence |
|---|---|---|
| Services and drive mappings | Mapped drives belong to a logon session; a service in Session 0 cannot create a mapping visible to the interactive user. | Agent = service (policy, enrollment, revocation) + per-user helper (mapping, tray). Source: https://learn.microsoft.com/windows/win32/services/interactive-services |
| Automount at logon | Persistent mappings (`/persistent:yes`) reconnect on first access; logon scripts/scheduled task at logon also work. | Agent helper starts at logon and maps after auth. |
| Reconnection | SMB client has built-in reconnect and, for SMB 3.x, durable/persistent handles and transparent failover if the server supports them. Persistent mapping shows a red X until first use after a network change. | Agent should explicitly `WNetCancelConnection2`/remap rather than rely on the red-X state. |
| Disconnect on network loss | `net use /delete /y` or `WNetCancelConnection2(..., force=TRUE)` removes the mapping; open handles can make forced removal drop unsaved data. | Agent warns the user before forced disconnect; data loss risk is documented. |
| Caching | Redirector caches file data and metadata (oplock/lease-based; directory and file-info caches). Offline Files (if enabled by policy) keeps a local copy that stays readable offline. | Server cannot revoke. Agent can disable CSC via share setting `ShareCaching=None` (server-side, NeroFS SMB `ShareFlags`) and via Group Policy (admin). |
| Background execution | Services run without a logged-in user; no general restriction. Windows Defender/Controlled Folder Access and Power management (modern standby) can suspend networking on laptops. UNVERIFIED details. | Treat sleep/resume as network loss and re-evaluate on wake. |
| Guest/insecure logon | Insecure guest SMB2/3 is disabled by default on Windows 10 1709+/11. | NeroFS must not offer guest access (consistent with deny-by-default). https://learn.microsoft.com/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3 |
| Windows Server | Same SMB client; Server Core has no tray. | Agent runs as service only; no UI helper. |

### 3.4 "Inaccessible after leaving the network" on Windows

- **Guaranteed:** server stops serving the session; agent can remove the mapping, unless handles are
  open and the user cancels.
- **Not guaranteed:** files in Offline Files cache, files opened/saved to local disk, Explorer
  thumbnails, search index, Cloud Files hydrated placeholders (stay on disk until dehydrated),
  pagefile/hibernation contents.
- **Mitigation available:** set `ShareCaching=None`; for Cloud Files, agent dehydrates placeholders
  (`CfDehydratePlaceholder`) and unregisters the sync root; pair with BitLocker (admin policy; NeroFS
  can only check and report, not enforce).

## 4. macOS

### 4.1 Native access

| Mechanism | Detail | Source |
|---|---|---|
| Finder "Connect to Server" | `smb://host/share`; SMB client in kernel (`smbfs`), SMB 3.x. Also `mount_smbfs`. | https://support.apple.com/guide/mac-help/connect-to-a-server-mchlp1154/mac |
| NFS | `mount -t nfs` (NFSv3 and v4 via `nfs.conf`); `automount`/autofs (`/etc/auto_master`) for on-demand mounts. | man pages `mount_nfs(8)`, `automount(8)`, `auto_master(5)` |
| File Provider (replicated) | `NSFileProviderReplicatedExtension`: system keeps local replica and calls the extension to sync; items appear in Finder sidebar; supports dataless/evictable files. | https://developer.apple.com/documentation/fileprovider/replicated_file_provider_extension |
| User-space filesystems | Kernel extensions are deprecated; `FSKit` (user-space file system extensions) introduced in macOS 15.4 (UNVERIFIED version) https://developer.apple.com/documentation/fskit . macFUSE exists and is third-party (license/availability review needed). | |
| WebDAV | Finder supports `https://` WebDAV; weak performance/semantics. Not recommended as primary. | |

### 4.2 Recommended approach

- **Phase A:** agent (Rust, LaunchDaemon + per-user LaunchAgent + menu bar app) mounts SMB 3.1.1
  with `mount_smbfs` or `NetFSMountURLAsync` (NetFS framework), credentials from Keychain.
  https://developer.apple.com/documentation/netfs
- **Phase C:** File Provider replicated extension in Swift, as "on-demand" experience. Rust core
  linked as a static library via a C ABI (uniffi or cbindgen). The extension runs in a separate
  process with memory and lifetime limits set by the system (UNVERIFIED exact limits).

### 4.3 Agent duties and OS restrictions

| Topic | Documented behavior | Consequence |
|---|---|---|
| Automount | autofs requires root-owned config (`/etc/auto_master`), which MDM or installer can write; SIP does not protect these files but system updates may reset them (UNVERIFIED). Mounts under `/Volumes` are created by user or NetFS. | Prefer agent-driven NetFS mount in user session over autofs edits. |
| Sleep/wake | SMB mounts often go stale after sleep or network change; Finder may beachball. | Agent unmounts (`diskutil unmount force` / `umount -f`) on network change and remounts. |
| Disconnect | Forced unmount can lose unsaved data; apps may hang on a dead NFS `hard` mount. Use `soft`/`intr`-style options only with documented data-loss risk for NFS. | Default: SMB; NFS only for Linux-like workloads. |
| Background execution | LaunchDaemons run without login. Apps in the user session are subject to App Nap and TCC (privacy) prompts. File Provider extensions are launched and killed by the system on demand. | The extension cannot hold a long-lived connection reliably; use short operations and system-driven `signalEnumerator`/push (UNVERIFIED mechanics). |
| Notarization/MDM | System extensions and network extensions need entitlements, notarization, and (for MDM-silent approval) a configuration profile. | Distribution via Developer ID or Mac App Store; plan for Apple Developer Program membership (cost, UNVERIFIED). |
| Caching | `smbfs`/NFS client use the unified buffer cache; File Provider keeps replicated items on disk until evicted (`NSFileProviderManager.evictItem`) or the domain is removed (`removeDomain`). | Eviction is system-mediated; items with unsynced local changes are not evicted. |

### 4.4 "Inaccessible after leaving the network" on macOS

- **Guaranteed:** server revocation; agent can unmount SMB/NFS and remove the File Provider domain.
- **Not guaranteed:** local page cache is dropped on unmount, but files copied elsewhere, Spotlight index
  entries/thumbnails (`mds`, Quick Look cache), Time Machine backups and materialized File Provider
  copies not yet evicted remain. FileVault (admin policy) protects at rest only.

## 5. Linux

### 5.1 Native access

| Mechanism | Detail | Source |
|---|---|---|
| SMB | `mount -t cifs` (`cifs-utils`, kernel `cifs.ko`), SMB 3.1.1, signing/encryption (`seal`), `multiuser`, Kerberos via keyring. | https://www.kernel.org/doc/html/latest/admin-guide/cifs/usage.html |
| NFS | `mount -t nfs4`/`nfs`; `sec=krb5p`; `hard`/`soft`, `nconnect`; NFSv4.1 sessions. | `nfs(5)` https://man7.org/linux/man-pages/man5/nfs.5.html |
| On-demand | systemd automount: `x-systemd.automount`, `x-systemd.idle-timeout=`, `_netdev`; or autofs. | https://www.freedesktop.org/software/systemd/man/latest/systemd.automount.html |
| FUSE | For a NeroFS-specific userspace mount (cache + policy); needs `/dev/fuse`; unprivileged mounts via `fusermount3`. | https://www.kernel.org/doc/html/latest/filesystems/fuse.html |
| GVfs/GIO | Desktop file managers (GNOME) mount `smb://` in user session (libsmbclient). | |

### 5.2 Recommended approach

Phase A: agent (Rust, systemd unit; user instance for per-user mounts) configures kernel `cifs`
or `nfs4` mounts through a generated `.mount`/`.automount` unit pair, with `x-systemd.idle-timeout`,
`_netdev`, and credentials via Kerberos or a root-only credential file/keyring. Network monitoring via
`netlink` (rtnetlink) events or NetworkManager D-Bus (`StateChanged`). No FUSE unless a feature needs it.

### 5.3 Agent duties and OS restrictions

| Topic | Behavior | Consequence |
|---|---|---|
| Reconnect | cifs reconnects automatically; NFS `hard` retries forever and blocks processes in uninterruptible sleep (`D` state); `soft` returns errors but can corrupt app-level assumptions (`nfs(5)` warns of data corruption with soft+UDP/timeouts). | Default `hard` with `intr` semantics via signal-kill (`-o hard` and use `umount -f`/`-l` by agent on loss); never `soft` for writable shares by default. |
| Unmount on loss | `umount -f` (NFS), `umount -l` (lazy; detaches the namespace but open files keep working until closed). | Lazy unmount does NOT revoke open handles; server revocation does. |
| Page cache | Kernel caches data; `FS-Cache`/`cachefilesd` can persist cache on disk for NFS/CIFS (`-o fsc`). | Do not enable `fsc` on shares that require disconnect-sensitivity unless the cache directory is encrypted (agent may warn). Dropping cache: unmount discards clean pages; `posix_fadvise(DONTNEED)` is advisory. |
| Background | No OS restriction on daemons; containers and sandboxes (Flatpak/Snap) may block mounts. | Document that sandboxed apps see mounts only via portals. |
| Privilege | `mount` needs `CAP_SYS_ADMIN`; the agent splits privileged helper (mount) from unprivileged logic. | Minimal setuid-free design: systemd unit owns mounts. |

### 5.4 "Inaccessible after leaving the network" on Linux

- **Guaranteed:** server revocation; agent can lazy/force unmount.
- **Not guaranteed:** root on the client can read anything cached, ptrace the process, or dump the page
  cache; files copied are not tracked; `fsc` cache persists on disk. Encrypted disk is admin policy.

## 6. iOS / iPadOS

### 6.1 Native access

| Mechanism | Detail | Source |
|---|---|---|
| Files app "Connect to Server" | Built-in SMB client (`smb://`) in Files; browse and open; Apple does not document SMB 3.1.1 encryption support on iOS (UNVERIFIED). Not controllable by third-party code. | https://support.apple.com/guide/iphone/connect-to-file-servers-iphc7d5b4b0a/ios (UNVERIFIED URL slug) |
| File Provider extension | Original (non-replicated) and `NSFileProviderReplicatedExtension` (available to third-party apps on iOS 16+, UNVERIFIED). Appears in Files app and other apps' document pickers. | https://developer.apple.com/documentation/fileprovider |
| No mounts | iOS does not expose a POSIX mount namespace to apps; no NFS, no FUSE. | |

### 6.2 Recommended approach

Swift app + File Provider extension talking to NeroFS over HTTPS (WebDAV or the NeroFS REST API;
S3 is not suitable for per-user policy) rather than SMB, with the Rust core linked via FFI for
chunking, hashing and policy logic. Using SMB from the extension requires an SMB client library
that fits App Store rules and extension memory limits (UNVERIFIED feasibility). SMB through Files app's
built-in client remains available but is outside NeroFS control (no device identity, no agent).

### 6.3 Restrictions

| Topic | Documented behavior | Consequence |
|---|---|---|
| Background execution | No persistent daemons. Apps get limited background time (`BGTaskScheduler`, background `URLSession`); extensions are launched on demand with strict memory limits (UNVERIFIED exact numbers). https://developer.apple.com/documentation/backgroundtasks | Agent cannot watch the network continuously; enforcement is lazy: checked when the extension is invoked or when a push arrives. |
| Network changes | `NWPathMonitor` works only while the process runs. https://developer.apple.com/documentation/network/nwpathmonitor | Cannot reliably react while suspended. |
| Eviction | `NSFileProviderManager.evictItem`/dataless items; system may also evict under storage pressure. Domain removal deletes replicated content. | Agent can evict when it runs; if never launched, copies persist. |
| Data protection | Files are subject to Data Protection classes; extension files default to protected-until-first-unlock unless set (UNVERIFIED default). https://developer.apple.com/documentation/uikit/protecting_the_user_s_privacy/encrypting_your_app_s_files | Use `completeUntilFirstUserAuthentication` or stricter and document. |
| Push | Server-to-extension change notifications use APNs (UNVERIFIED mechanics for File Provider push). | Requires a push path from the self-hosted server to Apple's service (a privacy and "no public exposure" tradeoff; ADR needed). |
| MDM | Managed devices can supply managed open-in and block unmanaged providers. | Recommend MDM for enterprise. |

### 6.4 "Inaccessible after leaving the network" on iOS

- **Guaranteed:** server stops serving; extension fails requests with `NSFileProviderError.serverUnreachable`
  or `.notAuthenticated`.
- **Not guaranteed:** materialized items stay in the extension's storage until evicted or the domain is
  removed; "Open in another app"/Share/Save-to-Files copies, backups, screenshots. Remote wipe only via MDM.
  NeroFS may implement a **policy-bounded offline window** (items unreadable after N hours unless the
  server was reached; enforced by encrypting cached items with a key that expires). That is
  cooperative enforcement by our own extension, not an OS guarantee.

## 7. Android

### 7.1 Native access

| Mechanism | Detail | Source |
|---|---|---|
| No built-in SMB/NFS client | Stock Android has no SMB/NFS mount UI. Third-party file managers implement their own clients. | |
| Storage Access Framework (SAF) / `DocumentsProvider` | NeroFS app implements `DocumentsProvider`, so files appear in the system picker and Files app, and are available to apps via `ContentResolver` URIs. | https://developer.android.com/guide/topics/providers/document-provider |
| Streaming | `StorageManager.openProxyFileDescriptor` supports random-access reads from a remote source (API 26+). | https://developer.android.com/reference/android/os/storage/StorageManager |
| Scoped storage | Apps cannot read arbitrary external paths; reinforces SAF. | https://developer.android.com/training/data-storage |

### 7.2 Recommended approach

Kotlin app implementing `DocumentsProvider`, with Rust core via JNI/uniffi, speaking HTTPS to NeroFS
(REST/WebDAV, not SMB). Credentials/device keys in Android Keystore (hardware-backed where present,
StrongBox UNVERIFIED availability per device).

### 7.3 Restrictions

| Topic | Documented behavior | Consequence |
|---|---|---|
| Background | Doze and App Standby defer network and jobs; foreground services require a notification and (Android 14+) a declared foreground service type; OEM battery killers are stricter (UNVERIFIED, vendor-specific). https://developer.android.com/training/monitoring-device-state/doze-standby , https://developer.android.com/develop/background-work/services/fgs/service-types | Cannot guarantee continuous presence; use `WorkManager` and `ConnectivityManager.NetworkCallback` while alive. |
| Provider process | `DocumentsProvider` is started on demand by the system; may be killed. | Revocation checked per request; short-lived. |
| Caching | Files handed to other apps via URIs may be copied by them (client apps are untrusted). | Cannot be recalled. |
| Eviction | App can delete its own cache; user "Clear storage" wipes it. `FLAG_SECURE` limits screenshots only inside our own UI. | Encrypt cache with Keystore-bound key; bound by TTL. |
| Revocation grants | Persisted URI permissions (`takePersistableUriPermission`) can persist across restarts. | Provider must re-check authorization on every `openDocument`. |

### 7.4 "Inaccessible after leaving the network" on Android

- **Guaranteed:** server revocation; provider returns errors; app can purge its own encrypted cache.
- **Not guaranteed:** copies saved by other apps, backups (`allowBackup=false` mitigates ours),
  rooted devices. Work profile + MDM allow remote wipe of the profile.

## 8. Feasibility table

Rating: High = achievable with documented APIs; Medium = achievable with caveats or UNVERIFIED items;
Low = not achievable as stated.

| Capability | Windows | macOS | Linux | iOS/iPadOS | Android |
|---|---|---|---|---|---|
| Native mount with no custom driver | High (SMB) | High (SMB/NFS) | High (cifs/NFS) | Low (Files SMB only, no control) | Low (none) |
| Agent auto-discovery (mDNS/SRV) | High | High (Bonjour) | High (Avahi/own) | Medium (local-network permission prompt, UNVERIFIED) | Medium (multicast lock; NSD API) |
| Automount at login/boot | High | High | High | n/a | n/a |
| Reconnect after network change | High (SMB) | Medium (stale mounts) | High (cifs), Medium (NFS hard) | Medium (lazy) | Medium (lazy) |
| Unmount/hide on network loss | High | High | High (force/lazy) | Medium (only when code runs) | Medium (only when code runs) |
| On-demand placeholders (no full sync) | High (Cloud Files) | High (File Provider) | Medium (FUSE) | High (File Provider) | High (DocumentsProvider) |
| Evict local copies on revoke | Medium (Cloud Files only) | Medium (File Provider only) | Low (kernel cache, own cache only) | Medium | Medium (own cache only) |
| Prevent offline reading of already-synced data | Low | Low | Low | Medium (own TTL-key scheme) | Medium (own TTL-key scheme) |
| Device attestation | Medium (TPM, UNVERIFIED API plan) | Medium (Secure Enclave) | Low–Medium (TPM, optional) | Medium (App Attest, UNVERIFIED) | Medium (Play Integrity, UNVERIFIED; Google-dependent) |
| Rust core reuse | High | High | High | Medium (FFI) | Medium (JNI) |

## 9. Languages and build split

| Component | Language | Reason |
|---|---|---|
| agent-core (discovery, enrollment, policy client, cache, mount manager traits) | Rust | Shared, memory-safe, one codebase. |
| Windows service/tray | Rust (`windows`, `windows-service` crates) | Native APIs without C++. |
| macOS daemon/menu bar | Rust + Swift (UI, File Provider, Keychain, NetFS) | File Provider and entitlements are Swift/ObjC-first. |
| Linux agent | Rust | systemd, netlink, D-Bus (zbus). |
| iOS File Provider | Swift (+ Rust static lib) | Required by Apple frameworks. |
| Android provider | Kotlin (+ Rust via JNI) | Required by Android SDK. |

Device attestation outcomes feed `DeviceContext`; attestation is an input to policy, never a grant.

## 10. Phased plan (desktop first)

| Phase | Deliverable | Depends on |
|---|---|---|
| X0 (Phase 0, now) | This document; ADR on "no new access" wording; confirm UNVERIFIED items | — |
| X1 (after server SMB/NFS, ARCHITECTURE Phase 3) | Linux agent: systemd mount units, netlink monitor, enrollment, revocation test | NFS, SMB, policy engine |
| X2 | Windows agent: service + user helper, SMB mapping, Session-0 split | SMB 3.1.1, signing/encryption |
| X3 | macOS agent: NetFS mount, LaunchDaemon/Agent, menu bar | SMB |
| X4 | Cross-platform "leave the network" test suite (per OS: revoke → measure time to failed I/O, unmount, residual cache listing) | X1–X3 |
| X5 (Phase 5+) | Windows Cloud Files provider; macOS File Provider | REST/WebDAV API stable |
| X6 | Android DocumentsProvider app; iOS File Provider app | API stable, MDM and policy decisions |
| X7 | QUIC transport / NeroNet-based discovery | NeroNet docs (Phase 4) |

## 11. Tests proving the C2 wording

1. Revocation latency: revoke device while a client reads; measure time to first denied operation (≤ 5 s target).
2. Per-OS residual-data inventory after revoke: list files/caches still readable (Windows Offline Files,
   macOS File Provider replica, Linux `fsc`, mobile caches); expected output is the documented residual list.
3. Network-loss behavior: pull the cable/disable Wi-Fi; record whether apps hang (NFS hard), time to unmount, data-loss behavior with dirty data.
4. Stolen NFSv3 handle/SMB session replay after revoke is rejected (`THREAT_MODEL.md`).
5. Mobile offline-window: cached item unreadable after TTL without server contact.

## 12. Open items and UNVERIFIED list

- macOS version that introduced FSKit and its capabilities.
- Windows 11 SMB signing default version; availability of any NFSv4 Windows client.
- iOS: replicated File Provider minimum version, extension memory limits, push mechanism, SMB capabilities of Files app.
- Android: Play Integrity/StrongBox coverage; OEM background limits.
- WinFsp/Dokan/macFUSE license compatibility with NeroFS's chosen license (owner decision pending).
- Apple Developer Program and Google Play policy/fee requirements.
- NeroNet discovery/attestation interface (no documentation supplied).

## Disagreements with ARCHITECTURE.md

None. Note for ARCHITECTURE §2/§3: mobile clients are assumed to use HTTPS APIs (REST/WebDAV) rather
than SMB; this implies the `nerofs-api`/WebDAV surface must support device-bound client certificates.
