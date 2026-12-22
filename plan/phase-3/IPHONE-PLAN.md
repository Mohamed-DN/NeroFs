# NeroFS on the iPhone: from a network drive to storage that feels built in

> Document status: direction **Accepted** (owner, 2026-12-22, R-3.0-2): the app is built after stage 3A, beside NFSv4.1. The
> order of `PHASE-3-PROPOSAL.md` (ADR-0017) does not change. Step 1 is built (`docs/SMB_BRIDGE.md`), step 2 is done, step 3 is
> drafted (`docs/adr/0018-sync-interface-for-the-iphone-app.md`, **Proposed**). Steps 4 to 7 are not started.
> Marks: **[V]** read at the source by the author, partly through a page extraction tool · **[T]** tested in this
> repository · **[J]** judgement.

## 1. Recommendation

Build a **NeroFS app for iPhone with a File Provider extension**, and keep **SMB** beside it.

| | SMB (bridge now, native in stage 3C) | App with File Provider |
|---|---|---|
| Where it appears in Files | Under *Shared*, after *Connect to Server* | Under *Locations*, like iCloud Drive |
| Without a connection | Nothing opens | Files opened before still open; changes are sent later [V][1] |
| Copy is cut off | Start again | The system retries [V][2] |
| The same file changed twice | The last save wins once nobody holds the file open | The app sees both versions and can keep both [V][2] |
| Search, thumbnails, tags | Limited | Supported by the system interface [V][1][3] |
| Signing in | Name and password kept by the phone | A key made on the phone that never leaves it, Face ID to open the app |
| Also serves | Mac, Windows, other apps | iPhone and iPad; the same code can serve the Mac later [V][2] |
| Needs from NeroFS | SMB, planned as 3C | A small HTTPS interface (section 3) |
| Costs | Nothing | 99 USD a year to Apple, from step 5 on [V][4] |

Only the app gives "as if it were storage of the device". SMB stays the open door for every device without an app,
and the bridge serves people until both exist. `docs/CROSS_PLATFORM_STRATEGY.md` §6.2 had already chosen HTTPS and a
File Provider for iOS; this plan confirms it and makes it concrete.

## 2. What was confirmed

| Question | Answer |
|---|---|
| What does Files speak to a server? | SMB. Apple said in 2019 "we support connecting to SMB 3.0 servers" [V][5]. The user guide names no protocol [V][6] |
| Is the modern File Provider open to third-party apps on iPhone? | Yes, `NSFileProviderReplicatedExtension` since iOS 16 [V][7]. The system keeps the local copies, frees space, never drops unsent changes [V][1] |
| How does the phone learn of changes on the server? | A push through Apple, or the app asks and signals the system [V][2][8] |
| How do others do it? | Nextcloud's iOS extension still uses the older class `NSFileProviderExtension` (main branch, 2026-12-22) [V]. Its code is GPL-3.0: we may learn from it, not copy it into an Apache-2.0 app |
| Can it be built without a Mac? | GitHub's macOS machines are free and unlimited for public repositories [V][9], and include Xcode and the simulator |
| Can it be tested without paying? | Partly. A free Apple account installs on one's own phone, but it expires after 7 days and "advanced" capabilities are excluded [V][10]. Whether a File Provider and its shared app group work with it is **not confirmed**. One developer reports that the replicated extension fails in the simulator for lack of an entitlement [V][11]. Step 2 found the way: with the entitlement for testing, the whole path runs in the simulator, without an Apple membership |

**Requirements for stage 3C (native SMB) [V][12]:**

1. **Named streams.** Apple devices mount a share read-only if the server has none.
2. **A real, non-zero file id in every directory entry.** Apple devices drop entries whose id is zero.

Both belong in 3C's acceptance tests. The macOS client test of the bridge can be reused for 3C unchanged.

## 3. What NeroFS must offer first: the sync interface

One new listener type, HTTPS only, off by default, bound to zones like every listener (ADR-0008). This section gives the
reasons; the design is ADR-0018 with `docs/api/sync-v1.yaml`, and it wins where the two differ.

| Need | NeroFS today | To build |
|---|---|---|
| An id that survives rename and is never used again | **Has it**: inode ids are never reused (`crates/nerofs-vfs/src/model.rs`) | Expose it, signed like NFS handles |
| A version of each file, to notice conflicts | **Partly**: one `change` counter per inode for content and attributes together | A second counter for content only. Changes the on-disk record, so it belongs in 3A.4, before the format promise, also if the interface comes later |
| "What changed since my last visit?" | Missing. The journal has the facts and backlog item I-18 describes a feed | A bounded change list with an anchor. When the anchor is too old the server says so and the phone starts over, which the File Provider supports [V][2] |
| Replace a file completely or not at all, only if nobody changed it | Atomic rename exists; the condition does not | A staged file + `replace if version is N`, in one journal record that also keeps the item's id |
| Range reads, listing in pages | Has both in the VFS | HTTP mapping |
| Who is calling | NFS trusts the network | A device identity (below) |

**Security.** Pairing: the server's command line shows a QR code with its address, the fingerprint of its certificate
and a code that works once for five minutes. The phone makes a P-256 key in the Secure Enclave and sends the public
part; from then on every connection is TLS 1.3 with that key, to that certificate only. No password exists. One command
removes a device. Each device maps to one NeroFS user, and permissions and ACLs are checked as for every protocol.
Libraries: `rustls` with `aws-lc-rs`, and `hyper`, which are already chosen. Fuzz target for each decoder. Reached from
outside only by VPN, as today.

**Push.** Sending pushes needs Apple's key of the app's publisher [V][8], which cannot be given to every self-hosted
server. So the first version has no push: the phone asks when Files or the app is open and in the background times iOS
grants. A small relay that learns only "something changed for device X" is a later, optional step.

## 4. Steps

Each step ends with a test that can fail. Sizes are relative.

| Step | Content | Size | Done when | Needs from the owner |
|---|---|---|---|---|
| 1 Bridge | Samba in front of NeroFS | S | A real iPhone passes the short test in `docs/SMB_BRIDGE.md` | Five minutes with the phone |
| 2 Spike S-10 | Smallest app and replicated extension on GitHub's simulator against a toy server | S | Listed, opened, saved and deleted a file through the system's own file access, or a clear reason why the simulator cannot | Nothing |
| 3 Interface design | ADR and OpenAPI file for section 3, threat model entries. The ADR compares it with WebDAV plus RFC 6578 [14], which already has a change list with a token and a full resync, but reports a move as a removal and a new address, so it would need a stable id added | S | Reviewed; every File Provider call has a matching request | Nothing |
| 4 Sync interface | Pairing, read, write with versions, change list | L | Property test against the VFS model; 200 server kills lose no acknowledged upload; two devices changing one file never lose a version silently; decoders fuzzed | Nothing |
| 5 App, reading | Pair, browse, open, offline, thumbnails, Face ID | M | Simulator tests in CI, then a phone through TestFlight | **Apple membership, 99 USD a year** |
| 6 App, writing | Save, rename, move, delete, conflicts kept as a second copy | L | Aeroplane-mode test: change on both sides, reconnect, both versions exist | Trying it daily with copies |
| 7 Comfort | Photo upload, push relay, share sheet, iPad and Mac | M | Each its own brief | Choice of what matters |

**When a Mac is needed:** probably never for building; signing and sending to TestFlight can run on GitHub with an
Apple key stored as a repository secret [J]. TestFlight builds last 90 days and up to 100 internal testers need no
review [V][13]. The App Store is a later, separate decision.

**Step 2 is done (2026-12-22).** `spikes/s10-ios-file-provider` ran on GitHub's `macos-26` machine in an iOS 26.2 simulator
([run 51118584821](https://github.com/Mohamed-DN/NeroFs/actions/runs/51118584821)): 8 of 8 checks passed. The system listed the provider's files, downloaded one
on demand, uploaded a new and a changed one, fetched a change made on the server after a signal, and renamed and deleted.
A later run failed: a new file was not uploaded within the 40 seconds the test allowed. With more time it
passed again ([run 51126963634](https://github.com/Mohamed-DN/NeroFs/actions/runs/51126963634)), but the first
listing of the folder took almost four minutes in the simulator; a real phone must show whether that is normal. The system chooses the moment of an upload, so the app must show what still waits. What else it taught:

- A new provider is off until the person switches it on in Files. The app must explain that step. In the simulator the
  entitlement `com.apple.developer.fileprovider.testing-mode` does it.
- The system finds the extension only some seconds after the installation, so adding it must be tried again.
- The name of a new file arrived with its accents as separate characters (`e` + U+0300). The interface must
  find `è` in either form, or two files with the same visible name can appear.

It does not show how a real phone behaves: background time, memory limits and loss of network remain for steps 5 and 6.

## 5. Where it fits

Step 2 is done, and step 3 touches no server code and can start now. Step 4 waits for stage 3A, because it needs the shared
seam of 3A.5 and the format promise of 3A.4. It then runs **beside** NFSv4.1 (3B): it has its own listener and shares
no lock state machine. The owner chose this on 2026-12-22 instead of Phase 6; "Linux first, then Windows" stays.
The cost is review and lab time taken from 3B.

**What 3A.4 must include for it:** a version counter for contents alone in the inode record, a random epoch
of the dataset that every restore renews, and reserved key prefixes (ADR-0018).

**A permanent home for the bridge.** The bridge must run on the machine that runs NeroFS, and that machine must stay on.
A new small virtual machine is the owner's choice. Suggested [J]: Debian 13 or Ubuntu 24.04, 2 CPU cores, 2 GB of memory, 16 GB for the
system, a separate virtual disk for the files (sized for what will be stored, and backed up elsewhere), and one network
card on the home network with a fixed address. No port is opened on the router.

## 6. Risks

| Risk | Response |
|---|---|
| Sync loses a change silently | Conditional replace on the server is the only way to write; conflicts always make a second copy |
| Two protocols change one file | Every write moves the same version counter, whoever makes it |
| Apple changes the rules or the interface | Only the thin Swift layer depends on it; the interface of section 3 is ours |
| The phone is the only copy of new photos | The app shows "saved on the server" only after the durable answer, and the guide repeats: beta, not the only copy |

## Sources

1. <https://developer.apple.com/documentation/fileprovider/synchronizing-the-file-provider-extension>
2. <https://developer.apple.com/documentation/fileprovider/synchronizing-files-using-file-provider-extensions>
3. <https://developer.apple.com/documentation/fileprovider/replicated-file-provider-extension>
4. <https://developer.apple.com/programs/whats-included/>
5. <https://developer.apple.com/videos/play/wwdc2019/710/>
6. <https://support.apple.com/guide/iphone/a-file-server-share-files-iphone-computer-iphb14a056dd/16.0/ios/16.0>
7. <https://developer.apple.com/documentation/fileprovider/nsfileproviderreplicatedextension>
8. <https://developer.apple.com/documentation/fileprovider/using-push-notifications-to-signal-changes>
9. <https://docs.github.com/en/actions/reference/runners/github-hosted-runners>
10. <https://developer.apple.com/support/compare-memberships/>
11. <https://developer.apple.com/forums/thread/710116>
12. <https://developer.apple.com/forums/thread/831359> (found by a developer, not stated by Apple)
13. <https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/>
14. <https://datatracker.ietf.org/doc/html/rfc6578>
