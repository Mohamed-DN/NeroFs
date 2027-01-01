# What to build next: roadmap review, December 2026

> Status: **Proposed** (2026-12-22). The owner asked for a wide search of what people would love in NeroFS and for one order of work.
> This file orders new and existing items. It removes nothing from `docs/ROADMAP.md`, and the exit criteria there stay.
> Robustness work is in `plan/phase-3/IMPROVEMENTS-2026-12.md` and is not repeated here.
> Marks: **[V]** page or code read, some pages as stored copies; **[S]** only a search result; **[J]** our judgement.
> Sizes S, M, L, XL are relative, not dates.

## 1. Summary

1. **People love storage that never loses anything and says so in plain words.** The top topics are disk health, ransomware, backups that
   work, and getting deleted files back [V][1][2][3][4]. Protocols come after that.
2. **Snapshots are the base of most of it**: old versions, ransomware recovery, backup copies. NeroFS has them in object mode only, and object
   mode is still Experimental [V]. Making object mode trustworthy is worth more than any single feature.
3. **NeroFS should not rebuild photo or office apps.** It should be the best place for their files. Immich and Nextcloud do not reliably
   notice changes on network storage today [V][5][6]; NeroFS can tell them.
4. **Everyday use must not need a terminal.** A small page for the owner moves ahead of the full dashboard of Phase 4.
5. **S3 access moves forward from Phase 5**, in a small and safe form, beside native SMB. It does not pass NFSv4.1.

## 2. Decisions that stay

- Linux first (NFSv4.1), then Windows (SMB 3.1.1): R-3.0-1.
- The iPhone app is postponed without a date (owner), replacing R-3.0-2. The SMB bridge stays the way to NeroFS from an iPhone. The design is
  kept: ADR-0018 stays Proposed (R-3.0-3).
- Security first, and no feature is removed.
- Everything works without an account at a vendor and without an Internet connection.

## 3. The order

### Now

None of these needs a paid account.

| # | What | Why people care | Size | Needs | Risk |
|---|---|---|---|---|---|
| 1 | One damaged dataset does not stop the others | One fault does not take everything offline | S | Snapshots merged | Missing data must be loud: not ready, log, metric |
| 2 | A backup that proves itself: restores a sample, says when it last worked, warns when it did not run | A backup nobody tested is a hope. Early signs of interest, no numbers [V][7] | S-M | Done in PR 32 | Low |
| 3 | Guide and test: Immich on NeroFS | A real use on the first day. The Immich database stays on a local disk [V][8] | S | Nothing | Test with a copy, never with somebody's only photos |
| 4 | Automatic snapshots: every hour, day and week, old ones removed by rule | Nobody takes snapshots by hand | M | Snapshots, object mode | At most 256 snapshots; full disks |
| 5 | Old versions people open themselves: a `.snapshots` folder, and "Previous Versions" in Windows through the bridge | Get a file back without asking anybody | M | 4 | Old permissions apply to old versions; the bridge maps everyone to one user |
| 6 | Alerts that reach the owner: disk full, damaged data, late backup, disk health | Disk health is the top topic at TrueNAS: 108 replies, 499 likes [V][1] | S-M | Metrics exist | Sends data out, so off until the owner sets it up |
| 7 | Reserve what later items need in the disk format. Done: `docs/METADATA_ENGINE_DESIGN.md`, section 3.7 | No conversion of data later | S | Before the freeze in 3A.4 | See section 4 |

### Next

| # | What | Why people care | Size | Needs | Risk |
|---|---|---|---|---|---|
| 8 | Page for the owner: health, space, snapshots, restore a file | No terminal | M to view, L to restore | 4; a login and TLS, a security review | First page with a login |
| 9 | Ransomware brake: many files change at once, an alert goes out and the last good snapshot is kept | Attacks on home storage are current [V][2] | M | 4, person per connection | Backups look similar, so it never blocks on its own |
| 10 | Change notices for Immich and Nextcloud | New photos appear at once, without a daily scan | M-L | 7, stage 3A.5 | Lost notices: every reader needs a way to catch up |
| 11 | NFSv4.1 with locks (3B) | Safe sharing between Linux computers | L | Stage 3A | As planned |
| 12 | Encrypted copy to another place (any S3 store) | Fire and theft | L | 4; names and keys must be in the copy | Lost keys; a taken-over server must not be able to delete the copy |
| 13 | Time Machine through the bridge, labelled experimental | macOS 27 ends backups to Time Capsule [V][9] | S-M | The bridge, a size limit | A broken backup destroys trust: long tests first |
| 14 | Easy start: setup in a few questions, a real test on a Raspberry Pi | Packages for arm64 exist already | S-M | 8 for the questions | Memory use of object mode there is unknown |
| 15 | Native SMB (3C), with recycle bin and instant copies | Windows and Mac without Samba. Snapshots miss files that are made and deleted between two of them [V][4] | XL | 3B | As planned |
| 16 | S3 access, first part: private buckets for backup programs and apps | A gap since MinIO stopped its open project [V][10] | L | 3A, 3B, TLS; beside 15 | Mistakes in signatures and uploads |

### Later

| # | What | Why later | Size |
|---|---|---|---|
| 17 | **The same files over SMB and S3** | Needs the lock tests of 15, and 16. By design only a `mixed` dataset can be written from both sides (`PROTOCOL_COMPATIBILITY.md`) | M-L |
| 18 | S3 versions and locked backups | Needs snapshots that cannot be deleted. TrueNAS sells both as premium [V][11] | L-XL |
| 19 | Files in the browser, then links with an end date, password and upload only | Similar products had serious holes in exactly these links [V][12]. After 8 and a security review | L |
| 20 | Search by name, later by content | Must hide what a person may not see, and must not weaken encryption | M, then XL |
| 21 | Undo for one person or device ("everything since 3 o'clock") | Item 7 records who; the tool comes after 4 | L |
| 22 | Friend backup: two homes keep a copy for each other | After 12, over a private network | M after 12 |
| 23 | Safe folder for an AI helper: it works on a copy, the owner accepts or refuses | New and promising, no proof of demand | M-L |
| 24 | iPhone app; office documents in the browser; files on demand on computers | The app is postponed by the owner; the other two need 10 and 19 | L-XL |

### Not worth it for us

- **Apps, containers and virtual machines on the storage server.** Demand is real, but it is a second product and a larger target.
- **Our own RAID.** Use ZFS, Btrfs or mdadm below NeroFS.
- **Our own photo app with faces and maps.** Immich does it well.
- **Automatic blocking on suspicion.** It would stop honest backups. Blocking stays a decision of the owner.
- **An AI that changes settings or permissions.**
- **A Mac client based on FSKit, for now.** A developer reported serious faults in macOS 27.0 [V][13].

## 4. Reserve now, before the format freeze (3A.4)

Done on 2026-12-23; the places are in `docs/METADATA_ENGINE_DESIGN.md`, section 3.7.

The decoders refuse unknown flags and reserved bytes that are not zero, so spare bytes alone do not help. Each point is either defined now or
covered by a feature bit with `upgrade-format`.

| Where | What | For |
|---|---|---|
| Inode record | A version counter for contents alone | 10, 16, 17, app |
| Dataset | A random epoch that every restore renews | 10, 12, app |
| Journal record | Who (person or device) and over which protocol; sealed in encrypted datasets | 9, 21, audit |
| Journal kinds | Replace the contents of a file and keep its id; copy by reference | 15, 16 |
| Snapshot record | Made by hand, by schedule, by alarm or for a backup; how long it is kept | 4, 9, 12 |
| Key prefixes | Changes, parent of a file, recycle bin, links, backup position | 10, 12, 15, 19, 20 |

## 5. What only NeroFS and NeroNet together can offer

Agreed in outline with the NeroNet work on 2026-12-22. NeroFS keeps working without NeroNet.

| What | State | First step |
|---|---|---|
| A person's rights follow them: NeroNet says who calls, NeroFS applies permissions and history | In progress. A device added with a plain WireGuard profile has no person until an administrator names one | Finish the adapter |
| "Storage" as a ready-made service: pick a share, a person and an end | NeroNet opens a port, not a share | NeroFS answers which shares exist and who may use them |
| A guest gets one share for a few days, without a public link | After the point above | Same |
| A touched decoy protects the files; a burst of changes warns the network | Next | One signed event each way. Quarantine starts as an alert with one button |
| Friend backup | Later | NeroNet has no link between two separate networks today |
| One console | Later | NeroFS gives a read-only view |

## 6. What starts first

- **Now:** 2 is done (PR 32). For 3 a guide is drafted; its test waits for object mode.
- **Right after snapshots:** 1, then 7 and 4, then 5. Item 6 can run beside them.

## 7. What would change this order

- First users mainly want a backup target: 16 moves before 15.
- Object mode does not hold in the lab: native files need their own recycle bin first, because snapshots do not cover them.
- The NFSv4.1 trial S-09 fails: 3B is planned again, and 16 moves up.

## 8. Not confirmed

- No survey shows how many people want undo, AI folders or change notices. The order there is our judgement.
- Likes and replies in a forum are not a market study. Reddit was not read.
- Published security advisories for the `s3s` library: none found in one search. Check again before use.
- Whether Samba on a Mac is good enough for long Time Machine use.
- Memory and speed of object mode on a Raspberry Pi.

## 9. Where each point stands (2027-01-01)

Read in the code at `621a2992`. "Built" says that the code is on `main`, not that it is switched on.

| Point | State |
|---|---|
| 1, 2, 4, 7, 8, 9 | Built. 4 needs object mode; 9 only warns on native datasets, which have no snapshots |
| 5 | One file back by command and web page. No `.snapshots` folder, no "Previous Versions" in Windows |
| 6 | Built, through NeroNet. No message straight to a phone without it |
| 12 | Encryption and the S3 tier are built. No copy elsewhere that can be restored alone |
| 20 | Search by name in one's own old versions only |
| 3 | A guide is drafted, not tested |
| 10, 11, 13 to 19, 21 to 23 | Not started; for 14, arm64 packages exist |
| 24 | The iPhone app is postponed by the owner |

Open and in no point above: checksums for native data, a limit for people who have none of their own (`nerofs quota set --user` and the limit of each space exist), Kerberos (S-03), deleting a space, recovery targets (B-OWN-07), a security contact (B-OWN-18).

Proposed next: removal of old backups; 12; one file straight from a backup; object mode out of Experimental; the limit for people without one; 10 with 3; 11; 15; 16.

## Sources

1. https://forums.truenas.com/c/features/12/l/votes
2. https://bleepingcomputer.com/news/security/synology-warns-customers-of-ongoing-c3rb3r-ransomware-attacks
3. https://forums.unraid.net/topic/169731-unraid-future-feature-desires-poll (2024: integrated backups first, 226 of 684 voters)
4. https://forums.truenas.com/t/not-accepted-recycle-bin-smb-share-checkbox-truenas-25-10/53793
5. https://docs.immich.app/features/libraries/
6. https://docs.nextcloud.com/server/stable/admin_manual/configuration_files/external_storage/smb.html
7. https://forum.proxmox.com/threads/vaultwitness-automatic-restore-tests-for-proxmox-backup-server-backups-self-hosted.187161/
8. https://docs.immich.app/install/requirements
9. https://macrumors.com/2026/09/16/macos-27-ends-time-machine-backups-time-capsule
10. https://lwn.net/Articles/1077739/
11. https://www.truenas.com/docs/scale/27/shares/s3objectstorage/
12. https://osv.dev/vulnerability/CVE-2026-27611 and https://osv.dev/vulnerability/CVE-2026-45157
13. https://developer.apple.com/forums/thread/842736
