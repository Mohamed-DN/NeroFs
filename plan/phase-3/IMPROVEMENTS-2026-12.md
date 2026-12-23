# What would make NeroFS better for real use, and what NeroNet changes

> Status: **Proposed** (2026-12-22). It proposes changes to `PHASE-3-PROPOSAL.md`; it decides nothing by itself.
> Code facts are from `main` at `36126ec`, and from `3891ce7` for items 1 to 3.
> Marks: **[R]** reproduced by the author with a debug build and scratch data · **[V]** the author read the source or
> code · **[A]** read by a research agent and not re-checked · **[J]** judgement.

## 1. Summary

1. **The way back after a failure is the weakest part.** The journal refuses damage correctly, but after a refusal
   the operator has only a full restore. Two common faults stop more than they should (section 2). These fixes are
   small and should come before the first beta.
2. **"Linux first, then Windows" stands.** NeroNet does not replace NFSv4.1, because it gives no file locks.
3. **NeroNet can give a person per connection sooner than Kerberos.** Proposed: build that first, keep Kerberos, and
   let the need for several people on one computer decide when Kerberos is built.
4. **The HTTPS sync interface does not go before NFSv4.1.** It may run beside it, as the iPhone plan proposes.

## 2. Ordered list

Sizes are relative (S, M, L), not dates.

| # | Improvement | Why | Size | Test that proves it |
|---|---|---|---|---|
| 1 | **Never start an empty dataset beside existing data.** Done in PR 17: a start refuses data that the metadata and the journal do not account for | With the metadata lost and the journal damaged, the first start is refused but leaves a new empty metadata file. After the operator moves the damaged journal away, the server starts "ready" and empty, beside the old files [R]. File ids start again, so the first new file overwrote an old one in the test [R] | S | Every combination of lost, empty and damaged journal, metadata and data: the server starts with the old content or refuses, and creates nothing when it refuses |
| 2 | **One bad dataset must not stop the others.** Done: the others are served, and the bad one is an error in the log, not ready in `/readyz` and a metric | With two datasets and one damaged, the server exited and served neither [R] | S | One of two datasets damaged: the other serves, `/readyz` names the failed one by id, the log by name; a client that stayed mounted works again after the repair |
| 3 | **A restore must invalidate old file handles.** Done in PR 30 | File ids given out after the backup are given out again after a restore, with the same generation and the same handle keys [R]. A client that stayed mounted could address a different file | S | Mount, back up, create files, restore, create others: every old handle gets `NFS3ERR_STALE` or `BADHANDLE`. The guide says to unmount **before** restoring |
| 4 | **A full disk must still allow reads, deletes and a restart** | Today a full data disk stops the dataset, reads included (`docs/OPERATIONS.md` 5.3) [V]. ZFS and CephFS both keep deletes working when full [V][1][2] | In progress with quotas (WP-2.5a); read-only open: S | Fill journal, metadata and data disks one at a time and together: read, delete, restart while full, delete again. Add a read-only open when replay cannot finish |
| 5 | **A lost native file must cost one file, not the dataset** | A write to a file whose data is missing fails when applied, and an applier failure of the data plane marks the whole dataset as failed [V]. The next start replays the same write and refuses [A] | M | Remove one data file, write to it, restart: only that file reports an error, and its path is shown |
| 6 | **Offline `check`, plus a "server refuses to start" chapter** | redb's own message asks for an integrity check that no NeroFS command runs [A]. The check must run on a copy, because redb repairs in place (WP-2.5b, F11) | M | Each kind of damage gives a stable code, one next step, and a non-zero exit |
| 7 | **Power-loss tests under redb** | redb before 4.2 could "silently roll back or corrupt durably committed transactions if a crash occurred while recovering from an earlier crash" [V][3]. We use 5.0.0, which has that fix. Our simulator covers the journal; no crate supplies redb with a simulated disk [V] | M | A redb storage backend that drops, reorders and tears unsynced writes; crash again **during** recovery; compare with a model of acknowledged operations |
| 8 | **Format rule and explicit upgrade** (3A.4) | "Going back is not supported" is written but only enforced when a newer feature bit is set [A]. ZFS separates installing software from upgrading the format [A][4] | M | Version N reads N and N-1. Installing never changes the format. `upgrade-format` copies and verifies the metadata first. An older server refuses clearly. Interrupted upgrades are tested on datasets from every release |
| 9 | **Backup that is checked and noticed** | `nerofs-backup create` stops the service without checking free space on the backup disk [V]. JuiceFS skips its automatic backup above a size limit with only a log line [V][5] | S | Space is checked before stopping; `status` and metrics show the age of the last verified backup; the drill checks the metadata file too |
| 10 | **Metadata copy to a second disk, then incremental backup** | If the metadata file is lost after the journal has been trimmed, names cannot be rebuilt [A]. Garage documents the same class of loss: "A corrupted database file is generally not recoverable" [V][6]. Snapshots (WP-2.5c) live in the same file, so they do not help here | M, then L | Delete the metadata file, restore the copy, replay what the journal still has, and report exactly what is missing |
| 11 | **Probe the S3 store before trusting it** | A ZeroFS user lost the pointers of 433,819 files; the reporter blames a store whose conditional writes were not atomic. The issue is open and the cause is not confirmed [V][7] | S | N simultaneous conditional writes to one key: exactly one succeeds, or the tier refuses to start. A missing chunk is an I/O error, never zeros |

Items 1 to 3 are small and independent of the Phase 2 branches in content, but they touch `datasets.rs`, so they go in
after the open branches. Items 1 to 4 should be done **before 3A.7** (first beta). Item 6 extends 3A.2, item 8 is 3A.4,
and item 11 belongs to 3A.1.

## 3. What NeroNet changes

### 3.1 Who is calling

Today NFSv3 trusts the user id that the client sends. A private network proves the **device**, not the person.

| Way | Gives | Does not give | Size |
|---|---|---|---|
| **A. Network lookup**: address to device and person; every request of that connection becomes that person | No client can claim another person's id. Works with NFSv3 and with any NFS client | Several people on one computer count as one. A stolen unlocked device still works | M |
| **B. NFS over TLS with a certificate per person** | The same without NeroNet, or behind address translation | Same limit. RFC 9289 alone identifies the machine; the draft that adds a person is not an RFC yet and expires on 9 March 2027 [V][8]. The Linux NFSv3 mount step has no TLS code [V][9] | L |
| **C. Kerberos** | The only one that separates several people on one computer: "cryptographic proof of a user's identity in each RPC request" [V][10] | Needs a login server, clocks and keys that a home owner must run [J] | L |

**Proposed order: A, then C when several people share a computer, with B as a later option** for networks without
NeroNet. Nothing is dropped. Kerberos leaves the exit criteria of 3B only for exports that use A; an export that
is reachable without A or C stays limited to trusted zones, as ADR-0017 already says.

**Rules for A**
- An unknown device, a shared or service device, a device that forwards for others, or a lookup that does not answer:
  **refuse**. Tailscale documents the trap: for a tagged node its user field "doesn't reflect the ACL identity that the node
  is running as" [V][11].
- Cached answers are keyed by the device's key, not only by address, and expire quickly.
- The lookup must not block the accept path. `Fabric::classify` is synchronous on purpose, so the adapter answers
  from a local table that NeroNet keeps current.
- Removing a device or changing its owner closes its open connections within 5 seconds.
- With NFSv4.1, one device can never use the sessions, opens or locks of another.

**What is needed from NeroNet:** (1) a local lookup from address to device key, person and trust level; (2) an event
stream with a sequence number, so that a missed event is noticed; (3) a guarantee that an address is not given to
another device while an old answer may still be used.

NeroNet's own research thread checked these on 2026-12-22 [A]: (3) holds and needs a permanent test; (1) does not
exist yet; (2) is not fast enough yet. So 3B.0 waits for work in NeroNet, NeroFS promises no cut-off time until a joint
test measures it, and the lookup answer must carry its age and be refused when stale. Start with IPv4.

**Tests:** claim ids 0, 1000 and 65534 from one device, and every file belongs to the mapped person; two devices
cannot act as each other; stop the lookup, and new connections are refused; remove a device during a large write and
measure the cut; give a used address to another person.

### 3.2 HTTPS sync interface or NFSv4.1 first?

**NFSv4.1 stays first.** The sync interface serves phones and offline copies. It has no locks, so it does not solve
two Linux computers editing one file. It also needs 3A.4 and 3A.5, as 3B does. The Samba bridge (PR 13) covers the
iPhone in the meantime. Once 3A is done, the sync interface can run beside 3B, at the cost of review and lab time.

Two points to settle before its design is fixed:
- **The content-only version counter** (IPHONE-PLAN section 3) changes the inode record, so it must be decided before
  the format promise. Proposed: add the field in 3A.4, even if the interface comes later.
- **Compare with a standard first.** WebDAV with RFC 6578 has a change list with a token, and a stale token leads to
  a full resync [V][12]. It reports a move as a removal plus a new address [V][12], so it needs an added stable id.
  The interface design should say why it does or does not build on it.

## 4. Proposed changes to the plan

| Where | Change |
|---|---|
| Stage 3A | New **3A.8 Way back after a failure** (M): items 1, 2, 3, 5 and 6. Items 1 to 4 become a condition of 3A.7 |
| 3A.1 | Add the S3 probe (item 11) |
| 3A.2 | Add backup age and checks (item 9) |
| 3A.4 | Add the N and N-1 rule, `upgrade-format`, and the fields of `../ROADMAP-REVIEW-2026-12.md`, section 4 |
| 3A.5 | Pass an **authenticated person** with every call, whatever proved it, so A, B, C, SMB and the sync interface share one path |
| 3A.6 | Add power-loss tests under redb (item 7) |
| New 3B.0 | **Person from the network** (M): way A, for NFSv3 at once and for NFSv4.1 later. Needs 3A.5 and the NeroNet lookup |
| 3B.5 | Kerberos stays, after 3B.0; its spike S-03 still runs, because SMB needs it too |
| After 3B | Metadata copy and incremental backup (item 10); NFS over TLS (way B) |

If accepted, ADR-0019 records the identity order and amends ADR-0017 points 2 and 4.

## 5. What would change this advice

- Several people regularly use one Linux computer: Kerberos moves before NFSv4.1 leaves trusted zones.
- NeroNet cannot give a person, or cannot cut access in time: way B replaces way A.
- The iPhone app is postponed without a date (owner, R-3.0-3), so the sync interface does not go first.

## 6. Not confirmed

- Item 3 from a client: the repeated ids and keys were observed on the server side only.
- Item 5 was read in the code, not run. Item 4 was not run on a full disk by the author.
- How redb behaves under real power loss. Its own tests were not assessed.
- First-setup complaints about other products: no good evidence was found.
- User reports about other products are single cases, not measures of how common a problem is.

## Sources

Read on 2026-12-22; three pages (7, 8, 12) came through a page extraction tool from copies of 3 to 9 December.

1. <https://raw.githubusercontent.com/openzfs/zfs/master/tests/zfs-tests/tests/functional/no_space/enospc_rm.ksh>
2. <https://raw.githubusercontent.com/ceph/ceph/main/doc/cephfs/full.rst>
3. <https://raw.githubusercontent.com/cberner/redb/master/CHANGELOG.md>
4. <https://raw.githubusercontent.com/openzfs/zfs/master/man/man7/zpool-features.7> [A]
5. <https://raw.githubusercontent.com/juicedata/juicefs/main/docs/en/administration/metadata_dump_load.md>
6. <https://raw.githubusercontent.com/deuxfleurs-org/garage/main-v2/doc/book/reference-manual/known-issues.md> (LMDB)
7. <https://github.com/Barre/ZeroFS/issues/667>
8. <https://www.ietf.org/archive/id/draft-cel-nfsv4-rpc-tls-othername-04.html>; RFC 9289 section 4.2 [A]
9. <https://raw.githubusercontent.com/torvalds/linux/master/fs/nfs/mount_clnt.c>
10. <https://raw.githubusercontent.com/linux-nfs/nfs-utils/master/utils/mount/nfs.man>
11. <https://raw.githubusercontent.com/tailscale/tailscale/main/tailcfg/tailcfg.go>
12. <https://datatracker.ietf.org/doc/html/rfc6578>
