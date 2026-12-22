# ADR-0018: Sync interface for the iPhone app

- Status: Proposed. The owner decided on 2026-12-22 to build the app after stage 3A, beside NFSv4.1; this record is the design
- Deciders: owner (Mohamed-DN)
- Phase: 3 (after stage 3A, `plan/phase-3/IPHONE-PLAN.md` steps 3 to 6)

## Context
The Files app shows a storage service like storage of the phone only through a File Provider extension. The system keeps
the copies, asks the extension for items, changes and contents, and hands it the person's changes, also those made without
a connection. Spike S-10 ran that path in GitHub's simulator. Facts that bind the server:

- Every item needs an identifier that stays the same through renames, moves **and new contents**. The version has two
  parts, contents and metadata [1].
- Changes are asked for from an *anchor*. If the anchor is too old, the extension says so and the system starts over [2].
  An anchor must never be newer than the listing it came with, or changes are skipped without a sign [3].
- A change arrives with the version it was based on. The system repeats a change whose answer was lost [2].
- The name of a new file arrived in decomposed Unicode in S-10.

What NeroFS has today: inode ids that are never reused, one `change` counter per inode, atomic rename. What it lacks: a
version of the contents alone, the way from a file to its name and directory (`Attr::parent` is `None` for files), a list
of changes, and a way to replace contents without changing the inode id. ADR-0008 (zones) and the crash rules of ADR-0005 apply.

## Options considered
1. **WebDAV with RFC 6578.** It has a change list with a token and a full resync, and other clients exist. It reports a
   move as a removal and a new address [4], so a moved folder would be downloaded again; it would need our own stable id,
   resumable upload, repeat protection and device pairing. What remains standard is little, at the price of an XML
   parser that faces the network. Still useful for other clients later (Phase 5), on the same change list.
2. **SMB from inside the extension.** No new server interface, but it waits for 3C, needs an SMB client library in Swift,
   and SMB has no list of changes since a point in time.
3. **A small HTTPS interface made for this use.** Everything needed and nothing else; we own the clients of both ends.

## Decision
Option 3. The draft of the requests is `docs/api/sync-v1.yaml`; where the two differ, this record wins.

**The rule above all others:** the phone drops its own copy of a change only after the server confirmed it as durable. Every
other answer, whatever its reason, leaves the change on the phone or puts it beside the original as a new file.

**D1. Listener.** Type `sync`, off by default, bound to zones like every listener. It refuses to start if one of its zones contains
an address that is not private (RFC 1918, 100.64.0.0/10, unique local, link-local). TLS 1.3 only, without session resumption
and without early data, so that D3 sees every connection. HTTP/1.1 only in version 1. Fixed limits for headers, body,
connections and time.

**D2. Pairing.** A local root command opens one pairing for one user, for five minutes, and shows a QR code: address,
SHA-256 of the server's public key, and a random 128-bit code. The phone makes a P-256 key that stays in its Secure
Enclave, connects only to a server that proves the key from the QR code, and sends its public key with the code. Phone and
command then both show six digits made from both keys and the code; the device is stored only after the operator
confirms that they are equal. The first key that sends the code owns it: the same key may ask again if the answer was lost, any
other key ends the pairing, and so do five wrong codes. There is no password and no pairing without the command.

**D3. Every later connection** uses TLS client authentication with that key. The server looks the key up in its list of
devices, at the handshake **and at every request**. Certificates are only the envelope that TLS needs; no authority or
expiry date is trusted. This departs from the short-lived certificates of `SECURITY_ARCHITECTURE.md` §11 on purpose: with one
server and a list, removing a device works at once and closes its connections. The app accepts the server's pinned key only.

**D4. Rights.** A device acts as one NeroFS user on the datasets named at pairing, optionally read-only. It can never be
root. The VFS checks mode bits and ACLs for every request, as for NFS. Listings, single items and changes contain an item only if
the user can reach it **now** by walking from the root; a changed item that is out of reach is reported as removed, which tells the device
only that some item with a meaningless id changed. When a
folder is moved, or its rights change, its entry in the change list says `relist`, and the app walks that folder again, because
what became visible or invisible below it has no entry of its own. A change of the user's groups expires the anchors of
the user's devices.

**D5. Ids.** The id is made from the dataset's epoch (D6) and the inode id, authenticated with a key that is used for this alone
and does not rotate, unlike the key of the NFS handles. When the phone replaces contents, the **inode stays** and takes over the
contents of the staged file; id, owner, mode, ACL and attributes remain. Its `generation` rises, so that an NFS client with
unsent writes gets "stale" instead of writing into the new contents. Recovery repeats data effects since the last
checkpoint; an old write must not land on the new contents, so the inode points to a new data object, and the old one is
freed after the checkpoint. A file replaced over NFS or SMB by "write a new
file and rename" gets a new id, and the phone sees a removal and a new item. A file with several names (hard links) is
listed once for each name, with its own ids, and cannot be changed from the phone.

**D6. Versions and restarts.** `contents` is a new counter in the inode record that changes only with the contents; `metadata` is today's
`change`. Two things could make a number return with another meaning:

- *A crash.* The VFS shows records before they are durable, and after a crash their numbers are used again. So this interface
  answers from durable state only: after its last read, also
  before an error answer, it takes the newest logged LSN and waits until the journal is durable up to it.
- *A restored backup or snapshot.* The dataset has a random 128-bit **epoch**. A restore must write a new one, with a server
  command that `nerofs-backup restore` calls, before the dataset is served. Ids, versions and anchors all contain it, so
  everything handed out before a restore is refused, and the phone starts over. Before it does, the app offers to save into a
  folder *Recovered* what the restored server does not have: changes that wait on the phone, **and downloaded files that are
  missing or different on the server**, since the phone may hold the only copy. Spike S-11 tests whether iOS allows
  the second part; if not, the app warns and waits for the person before it starts over.

**D7. Change list.** A table with the latest change of each item, keyed by the LSN of the journal record, written in the
same metadata transaction that applies the record. It is derived data: built by a scan when the interface is switched on,
together with an index from file to name and directory, and dropped when it is switched off. Switching on, age and count
(defaults 90 days and one million) raise the floor. An anchor is epoch, device and LSN. The server answers "expired" when
the epoch differs, the LSN is below the floor or above the last one applied. **An anchor is never newer than the last record
applied to the table**, also when the journal is ahead. There is no request for "the current anchor": each listing carries the
anchor read before its first page, and after a walk the app keeps the **oldest** anchor of the walk.

**D8. Writing contents.** The app opens an upload and names its target (the item, or the folder for a new one), so that the
server can choose the erase domain and check rights and quota first. Pieces are acknowledged with their offset, and
the hash of the whole is checked. A second request puts the contents in place: as a new item, or as the new contents of an item
**only if its contents version is still the one the phone saw and it is not in the trash**. The staged bytes are durable
before that one journal record is written, and the answer waits until the record is durable. If the version differs, the
answer is a conflict, the staged file stays, and the app puts it beside the original as a second copy. Staged files count
against quotas, have limits for each device, and end after 24 hours or with a restart of the server. That has its own answer,
`upload_gone`, never mixed up with a missing item; the app then sends the file again.

**D9. Repeats.** Every change carries a random key, which the app stores with the change before it sends it. The result and the
hash of the request are part of the journal record of the change and kept for seven days or 1000 results of the
device. A repeat gets the first answer; the same key with another request is refused. After that time a repeat can at worst
cause a conflict or a second copy.

**D10. Renaming, moving, deleting.** Rename and move name the folder and the name the phone saw, not the metadata version, which
moves with every write. If they still match, the change is made; dates are simply set. Deleting a file also names its
contents version. Deleting a folder needs `recursive` and an anchor, and is refused if anything below the
folder changed after it, or if something below is not the user's to delete. The anchor is the one of the listing the person saw:
the app makes it part of the folder's version, which the system hands back with the deletion; a newer anchor from the app's own records
is not allowed. The server checks under the lock for changes, after everything logged is applied to the table. After a refusal
the app shows the folder again with its new version, and the person can delete again.

Deleted items go, by one rename, to a trash that belongs to the user (mode 0700, one for each erase domain) under a unique name;
the original name, folder and time are kept in the metadata. Files shows them as *Recently Deleted*. They are read-only there for
the phone, and removed for good by a second deletion or after 30 days by default. An NFS client that has a file open can still write to it;
each such change starts the 30 days again. Their space counts until then.

**D11. Downloads.** The server holds back the last piece until it has checked that the contents version did not change while it was
reading; if it did, it breaks the connection off and the phone asks again.

**D12. Names.** The app sends names in Unicode NFC, and the server refuses others. Creating or renaming is refused if the
directory has an entry that is equal after NFC, whatever its stored form. Existing names are shown as stored. A name that is not
UTF-8 is shown with a replacement and cannot be changed from the phone.

**D13. Not in version 1:** push (the phone asks when Files or the app is used and when iOS grants background time); tags and other
extended attributes, which stay on the phone; creating symbolic links.

### What must enter the format promise (3A.4)
The field `contents_version` in the inode record; the `epoch` of the dataset, with the command that renews it; and reserved
key prefixes for the original place of trashed items (which is not derived data), the results of D9 and the tables of D7.

## Consequences
- Two devices that change one file both keep their version, as two files.
- With the interface on, each create, rename and unlink writes more metadata, and a read right after an NFS write waits for a
  sync. Measure both before it ships; if the small-file rate of WP-2.6 falls by more than 10 %, reconsider the tables of D7.
- A copy of the disks that is put back without NeroFS's restore keeps its epoch. The guide must name the command for that case.
- A lost phone is shut out by one command. Files already on it stay there, protected only by the phone's passcode. Face ID in the
  app protects the app, not files opened through Files.
- Everything is Apple-only in the thin Swift layer. An Android client could use the same interface.
- **To prove before step 4 (spike S-11):** a Secure Enclave key for client authentication in `URLSession`, in the app, in
  the extension and in a background upload; pinning a self-made certificate on a bare IP address under App Transport
  Security. An Apple engineer confirms such an identity can be made [5], not that background uploads can use it. The simulator
  cannot settle the Secure Enclave part. If it fails: a key in the Keychain, never leaving the device, stated as weaker.

## Acceptance criteria
1. Model test: random operations from two devices and an NFS client, with lost answers, repeats, trash and moves, against the VFS model.
   Every content that a device got acknowledged exists afterwards under some name, unless an NFS client overwrote it in place, and each device that catches up from any anchor equals a
   full listing by its user.
2. 200 server kills during uploads, changes and unsynced NFS writes: no acknowledged change is lost or done twice, and no version
   that a device saw returns with other contents.
3. Restore a backup, then make as many changes as were lost: an old id, anchor and version are each refused, and a file that only the
   phone still has is offered for *Recovered*.
   Kill the server around a replacement with older NFS writes in the journal: the new contents are exact.
   An NFS client with unsent writes to the replaced file gets "stale".
4. A removed device (also on an open connection), a second key for one code, and a device asking for an item its user cannot
   reach are refused, and logged with the device's name.
5. TLS 1.2, a resumed session and an unknown client key get no HTTP answer; without a client key only `/pair` answers, and only while a
   pairing is open. A zone with a public address stops the start.
6. Each decoder has a fuzz target. Limits hold with 1000 idle connections and with bodies that never end.
7. A write over NFS during a download never yields a mixed file on the phone.
8. Every callback of `NSFileProviderReplicatedExtension` used by the app has a request in the table below.

| The system asks | Request |
|---|---|
| item | `GET /items/{id}` |
| list a folder or the trash | `GET /items/{id}/children` |
| list the working set | the app walks the folders the phone holds, with the request above |
| changes since an anchor | `GET /changes?since=` |
| fetch contents, or a part | `GET /items/{id}/contents` with `Range` and `If-Match` |
| create a file | `POST /uploads`, `PATCH /uploads/{id}`, `POST /items` |
| create a folder | `POST /items` |
| new contents | `POST /uploads`, `PATCH /uploads/{id}`, `PUT /items/{id}/contents` |
| rename, move, dates, restore from the trash | `PATCH /items/{id}` |
| delete, also a folder with its contents | `DELETE /items/{id}` |
| tags, symbolic links | answered by the app as not supported, D13 |

## Sources
1. <https://developer.apple.com/documentation/fileprovider/replicated-file-provider-extension>
2. <https://developer.apple.com/documentation/fileprovider/synchronizing-files-using-file-provider-extensions>
3. <https://developer.apple.com/forums/thread/831362> (answer marked as accepted, by an Apple engineer)
4. <https://datatracker.ietf.org/doc/html/rfc6578> sections 3.5.1 and 3.5.2
5. <https://developer.apple.com/forums/thread/723516>
