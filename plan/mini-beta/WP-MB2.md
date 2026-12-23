# WP-MB2 — ONC RPC/XDR, rpcbind, MOUNT v3 and the NFSv3 adapter

- Lane / step: mini-beta lane MB-2 (`plan/phase-2/MINI-BETA.md` §2), pulled from step 3.1 (no
  NLM/NSM) · Tags: `security`, `integrity`
- Gates: G1, G2 (Opus reviewer), G3, **G4**, G5
- Design sources: ADR-0003 (Tokio for protocol servers), ADR-0008 (zones), `MINI-BETA.md` §MB-2,
  §3 (T-L1, T-L2, T-L6) and §7 (MB-Q1, MB-Q7: decided as recommended), `WP-MB1.md` (the handler
  seam, R-MB1-22), `PROTOCOL_COMPATIBILITY.md` (PC-1, PC-8, PC-71, PC-72, PC-81, §6, §7),
  `THREAT_MODEL.md` TM-MP-01..03, TM-AC-02/03, TM-RP-01, TM-RP-03, `RUST_TECHNOLOGY_EVALUATION.md`
  (NFS row: own codec, nfsserve studied, not depended on; crypto: aws-lc-rs), RFC 5531 (ONC RPC
  v2), RFC 4506 (XDR), RFC 1833 (rpcbind), RFC 1813 (NFSv3, appendix I MOUNT v3)
- Crates: `nerofs-nfs` (edges: core, vfs, security), `nerofs-server` (composition root),
  `nerofs-core` (config: `[[export]]`, protocol `rpcbind`)

## Goal

A Linux NFS client can talk RPC to NeroFS through the network gate: it finds the services through
a minimal rpcbind, lists the exports its zone may see, and mounts one with MOUNT v3 to receive a
MAC-protected root file handle, and nothing else works yet. Every byte parsed on the way is
bounded and consumed exactly, no connection holds a slot after its peer stops reading, and a
forged or foreign handle is refused. MB-2b (after MB-3 lands) adds the 22 NFSv3 procedures on
top of the same seam.

## Scope split

| Part | Deliverable |
|---|---|
| **MB-2a** (this brief, implemented now) | XDR codec; RPC record marking, call and reply headers, AUTH_NULL and AUTH_SYS (squash, anonymous ids); the connection driver (bounded in-flight, per-reply write deadline); the file handle module (HMAC key file); MOUNT v3 (NULL, MNT, UMNT, UMNTALL, EXPORT, DUMP); rpcbind v2/v3/v4 (NULL, GETPORT, GETADDR); `[[export]]` config and `protocol = "rpcbind"`; the server opens the datasets and closes them (checkpoint) on SIGTERM; NFS program 100003 answers a stub NULL and `PROC_UNAVAIL` for the rest; fuzz targets `rpc_call`, `mount3_args`, `rpcbind_args` |
| **MB-2b** (after MB-3) | NFSv3 procedures 0-21 (`MKNOD`: `NFS3ERR_NOTSUPP`), the VFS-to-`nfsstat3` table, WCC, write verifier, durable exclusive `CREATE`, the duplicate request cache (designed here, R-MB2-12), READDIR/READDIRPLUS with cookies, fuzz target `nfs3_args`, the Linux-client interop evidence is MB-4 |

Out of scope for both: NLM, NSM, RPCSEC_GSS, UDP, portmap `SET`/`UNSET`/`CALLIT`/`DUMP`,
AUTH_DH, MOUNT v1/v2, NFSv2, NFSv4, a mount of a sub-directory of an export, per-principal
policy beyond owner/mode checks (the VFS owns those, MB-3).

## Rulings (to be logged in `plan/DECISIONS.md` as R-MB2-n)

### Crate layout and seams

1. **R-MB2-1: layout.** `nerofs-nfs` holds everything protocol: `xdr` (reader, writer), `rpc`
   (constants, call and reply headers, credentials), `record` (sans-io record-marking decoder and
   encoder), `handle` (file handle, HMAC keys, key file), `export` (export table, the `Dataset`
   trait, `PortTable`, `MountTable`), `program` (the `Program` trait, `RpcService`), `mount`,
   `rpcbind`, `nfs` (the stub program MB-2b fills), `conn` (the asynchronous connection driver).
   `nerofs-nfs` knows nothing of `nerofs-server`: the driver is generic over `AsyncRead +
   AsyncWrite`, and `nerofs-server` adapts it to `ProtocolHandler` (`nfs_handler.rs`) and owns
   dataset opening (`datasets.rs`). The decoders are pure functions on `&[u8]`, so the fuzz targets
   call them directly. *Why:* the crate graph forbids `nfs -> server`; sans-io parsers are
   testable and fuzzable without sockets. *Cost if wrong:* moving a module.
2. **R-MB2-2: the `Dataset` trait is the only VFS surface `nerofs-nfs` sees.** `trait Dataset:
   Send + Sync { fn id(&self) -> DatasetId; fn resolve(&self, components: &[String]) ->
   Result<Resolved>; }` with `Resolved { node: NodeRef { ino, generation }, is_dir }` (round 1 fixed
   the name drift: the brief first said `resolve_dir`). `nerofs-server` implements it for the
   real stack (`Vfs<BatchEngine<RedbBackend>, FsDir, NativeData>`, a newtype, because the orphan
   rule forbids implementing a `nerofs-nfs` trait on a foreign type and `nerofs-nfs` may not name
   the metadata engine). MB-2b extends the trait. *Why:* MB-3 changes the `nerofs-vfs`
   signatures in parallel (a `Principal` on every call); the adapter that has to change is one
   file in `nerofs-server`, not the protocol code. MB-2a uses `lookup` and `getattr` only; **no
   change to `nerofs-vfs`** and no new VFS API is needed. *Cost if wrong:* a trait method.
3. **R-MB2-3: the `Program` seam.** `trait Program: Send + Sync { fn number(&self) -> u32; fn
   versions(&self) -> (u32, u32); fn call<'a>(&'a self, ctx: &'a CallCtx, procedure: u32, args:
   &'a [u8]) -> ProgramFuture<'a>; }` returns `ProcOutcome::{Results(Vec<u8>), ProcUnavail,
   GarbageArgs, SystemErr}`. `RpcService` is a list of programs; the `nfs` listener serves MOUNT
   (100005) and NFS (100003), the `rpcbind` listener serves rpcbind (100000) only; a program a
   listener does not serve is `PROG_UNAVAIL` there. MB-2b adds the procedures inside the NFS
   program and nothing else changes. *Cost if wrong:* a trait change.
4. **R-MB2-4: dependencies.** `nerofs-nfs`: `tokio` (same pin as the server; `io-util`, `time`,
   `sync`, `rt`, `macros` for tests), `tracing` (audit events), `aws-lc-rs` (HMAC; MB-Q7 and
   `RUST_TECHNOLOGY_EVALUATION.md` name it the single crypto provider). `nerofs-server` gains
   edges to `nerofs-nfs`, `nerofs-vfs`, `nerofs-metadata`, `nerofs-storage`, `nerofs-journal`
   (all allowed by `scripts/check-crate-graph.sh`). The brief first expected an `OpenSSL` licence
   expression on `aws-lc-sys` that `deny.toml` would refuse; `cargo deny` showed that every
   component (ISC, Apache-2.0, MIT, BSD-3-Clause) is already allowed, so no exception exists
   (round 1 corrected this text; `LICENSE_COMPLIANCE.md` §2 has an informational row). The
   manifest says `aws-lc-rs = "1.18.1"`, the lock resolves 1.19.0. `rustix` (`fs`, `process`) is
   added for `O_NOFOLLOW` and the effective uid of the secret files (already a dependency of the
   storage and journal crates). No `unsafe`.
   *Cost if wrong:* a crate swap.

### XDR

5. **R-MB2-5: XDR API.** `XdrReader<'a>` over a `&[u8]`: `u32`, `i32`, `u64`, `i64`, `bool` (only 0
   and 1), `enum_u32`, `fixed_opaque(n) -> &[u8]`, `opaque(max) -> &[u8]`, `string(max) ->
   &[u8]` (bytes: NFS names are not UTF-8), `array_len(max, min_item_bytes) -> usize` (the count
   times the smallest possible item must fit in the bytes that remain, so a hostile count cannot
   cause a large allocation or a long loop), `remaining`, `finish()` (an error unless every byte
   was consumed). Every length is checked against its bound and against `remaining` before any
   slice, `Vec` or loop uses it; the reader never allocates (it returns slices). Padding bytes
   must be zero (RFC 4506 §3.9 says they are; a strict decoder is canonical, which the round-trip
   property test needs; a client that sends non-zero padding is refused with `GARBAGE_ARGS`).
   `XdrWriter` builds into a `Vec<u8>` (`u32`, `u64`, `bool`, `fixed_opaque`, `opaque`, `string`)
   and is infallible except that a variable item longer than `u32::MAX` is refused (unreachable in
   practice, the type returns `Result`). *Cost if wrong:* a lenient flag.

### Record marking, headers, authentication

6. **R-MB2-6: record marking (RFC 5531 §11).** `RecordDecoder` is sans-io: `push(&mut self,
   bytes) -> Result<(), RecordError>` and `next_record() -> Option<Vec<u8>>`. Limits: a record is
   at most `MAX_RECORD_BYTES` = 1 MiB + 64 KiB (rtmax/wtmax 1 MiB, T-L6, plus header room: an
   AUTH_SYS call header is at most about 850 bytes); a record has at most `MAX_FRAGMENTS` = 256
   fragments; a zero-length fragment is legal (it counts toward the 256); the fragment length is
   checked against the record cap **before** a byte of the fragment is accepted, and the buffer
   grows only with bytes that actually arrived (a claimed 1 MiB fragment costs nothing until sent).
   Any violation is fatal for the connection (the stream cannot be resynchronised): close, no
   reply, one `warn` event. A record that has started must complete within `RECORD_TIMEOUT`
   (30 s from its first byte): the slow-drip bound R-MB1-11 left to MB-2. *Cost if wrong:* a
   constant.
7. **R-MB2-7: call and reply headers.** `parse_call(&[u8]) -> Result<Call, CallError>` reads xid,
   `mtype`, `rpcvers`, program, version, procedure, credential and verifier. Outcomes: a record too
   short to hold the xid and the six words (24 bytes), or a `mtype` that is not CALL: no reply,
   the record is dropped (a REPLY from a client is meaningless; a short record cannot be
   answered), counted, and for a short record the connection is closed. `rpcvers != 2` answers
   `MSG_DENIED / RPC_MISMATCH(2, 2)`. A credential or verifier whose body is longer than 400
   bytes or than the record: `MSG_DENIED / AUTH_ERROR` with `AUTH_BADCRED` (credential) or
   `AUTH_BADVERF` (verifier). Replies: `PROG_UNAVAIL`, `PROG_MISMATCH(low, high)`, `PROC_UNAVAIL`,
   `GARBAGE_ARGS` (arguments that do not decode, **including trailing bytes**), `SYSTEM_ERR`
   (an internal failure; never a panic, never a path in the message). Every reply carries an
   AUTH_NULL verifier. Replies are built in one `Vec<u8>` and written as a single-fragment record.
8. **R-MB2-8: credentials.** AUTH_NULL and AUTH_SYS are the only flavours. AUTH_SYS (RFC 5531
   appendix A): `stamp`, `machinename` (at most 255 bytes), `uid`, `gid`, at most 16 `gids`, the
   body consumed exactly; anything else (bad lengths, trailing bytes, 17 gids) is `AUTH_BADCRED`.
   Any other flavour (AUTH_SHORT, AUTH_DH, RPCSEC_GSS, unknown) is `AUTH_BADCRED` too: there is no
   downgrade and no guest fallback (PC-80). AUTH_NULL means the **anonymous** principal (the
   export's `anon_uid`/`anon_gid`, never root) and is accepted on every procedure of MOUNT and
   rpcbind. Root squash is applied by `Principal::squash(&ExportPolicy)`: with `root_squash` (the
   default) uid 0 becomes `anon_uid`, gid 0 becomes `anon_gid`, and gid 0 is dropped from the
   supplementary list; without it root stays root. The squash is done where the export is known
   (MB-2b applies it on every NFS call; MB-2a applies and tests it for MOUNT's audit identity).
   AUTH_SYS only travels over a listener bound to trusted zones (MB-1): the zone is the
   trust (TM-AC-02, residual unchanged).
9. **R-MB2-9: "authenticated" and the write deadline (R-MB1-22).** The connection is marked
   authenticated (`AuthHandle`, which ends the seam's pre-auth idle timeout) when a **MNT
   succeeded** in MB-2a, and in MB-2b when the first NFS procedure with a valid handle succeeded.
   NULL, rpcbind calls, EXPORT, DUMP and refused MNTs never authenticate: an rpcbind
   connection stays under the 30 s pre-auth idle timeout for its whole life. After
   authentication the driver enforces: (a) **a write deadline per reply**, `REPLY_WRITE_TIMEOUT`
   30 s for the whole record (not "per progress": a peer that reads one byte per second is
   closed), applied also before authentication so that the total bound R2-M2 asked for exists;
   (b) **an idle timeout** `POST_AUTH_IDLE_TIMEOUT` 1 800 s with no request in flight (Linux
   clients reconnect transparently, RFC 5531 does not require connection persistence); (c) the
   record timeout of R-MB2-6. All durations are fields of `ConnOptions` so tests use short ones;
   the defaults are `(tune)` values for MB-4, constants (not config keys, R-1.1-3).
10. **R-MB2-10: in-flight bound and back-pressure.** At most `MAX_INFLIGHT` = 16 requests per
    connection are processed at once (a semaphore; the reader waits for a permit before reading
    the next record, so TCP back-pressure reaches the client and nothing is dropped); the reply
    queue is a bounded channel of the same size; a single writer task writes replies in
    completion order (RPC matches by xid). Each request runs on its own task; VFS calls (MB-2b,
    and the path resolution of MNT) go through `BlockingGate`, a process-wide semaphore of 64
    permits around `spawn_blocking`, because the VFS is synchronous (I-34) and the Tokio blocking
    pool is not bounded by the connection count. On server shutdown the reader stops, in-flight
    requests finish, their replies are flushed (within the write deadline) and the task ends.
    *Amended 2026-12-23: the 64 permits are per dataset (at most 480 in all), a call that gets none in 5 s
    answers `NFS3ERR_JUKEBOX` without having started, and a request that runs longer than 10 s gives its
    place among the 16 back, so that a hanging disk stops its own dataset only.*

### Handles

11. **R-MB2-11: file handle (PC-1, MB-Q7).** *Amended by R-MB2-20 (round 1): the layout below
    is version 2, 50 bytes, with a MAC-covered export id after the dataset id and the label
    `"NeroFS NFS handle v2"` over the first 34 bytes.* 46 bytes (version 1, superseded):
    `layout_version u8 (=1) | key_id u8 | dataset_id [16] | inode u64 BE | generation u32 BE |
    mac [16]`. `mac` = HMAC-SHA-256 (`aws_lc_rs::hmac`) over the ASCII label `"NeroFS NFS
    handle v1"` followed by the first 30 bytes, truncated to 16 bytes. Decoding: a length other
    than the layout's, a `layout_version` other than the current one, a `key_id` the dataset has no key for, an unknown
    `dataset_id`, a zero inode or a failing MAC (verified with `hmac::verify`, constant time) is
    `BadHandle` (NFS3ERR_BADHANDLE); the dataset id is read before the MAC only to pick the key
    (it is not a secret). A handle that verifies but names a removed inode or a different
    generation is `STALE` (MB-2b, from the VFS). **Keys are per dataset**, stored in
    `<metadata_dir>/nfs-handle-keys` (so a restored dataset keeps its handles, and a handle from
    dataset A is also refused by the key of dataset B): a text file of lines `<key_id 1..=255>
    <64 hex digits>` (at most 4 lines); the first line signs, every line verifies (rotation:
    prepend a line, restart; remove the old line after clients remounted). When the file does
    not exist the server creates it (`create_new`, mode 0600, one random key of 32 bytes from
    `OsRng`, file and directory fsynced). An existing file is refused with a message unless it is
    a regular file (no symlink), its mode has no group or other bits, and every line parses (a
    malformed or duplicate id, an all-zero key). Key bytes are never logged and live in
    `hmac::Key` after parsing. The dataset id comes from `<metadata_dir>/dataset-id` (32 hex
    digits, created the same way with `OsRng`) because `Vfs::open` takes it as input and the
    metadata stamp refuses a different one. *Why:* the key must survive restarts (handles
    outlive them, PC-1) and must not live in the config file that admins copy around. *Cost if
    wrong:* the file name or location.

### Duplicate request cache (design; built in MB-2b)

12. **R-MB2-12: DRC.** One cache per server (shared by connections, so a reconnecting client
    still hits it). Key: `(client IP canonical, xid, program, version, procedure, 64-bit keyed
    hash of the argument bytes, principal uid and gid after squash)`; the hash is SipHash with a
    per-process random key (`std::hash::RandomState`), so a client cannot craft collisions. Only
    non-idempotent procedures are cached (SETATTR, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR,
    RENAME, LINK); WRITE and COMMIT are idempotent and are re-executed. Entry states: `InProgress`
    (a duplicate that arrives meanwhile is dropped, no second execution) and `Done(reply bytes)`
    (a duplicate gets the stored reply). Bounds: 4 096 entries, 16 MiB of stored reply bytes, 256
    entries per client IP, a reply over 64 KiB is not stored, entries expire after 120 s; eviction
    is least recently used, never an `InProgress` entry. A cache miss is always safe (the
    procedure runs again as it would for a client that never retried). MB-2a ships the key type and
    its tests only if MB-2b needs the hook; the cache itself is MB-2b's. *Cost if wrong:* bounds.

### Exports, zones, MOUNT, rpcbind

13. **R-MB2-13: `[[export]]` keys (schema 2, additive).** `name` (required; `[a-z][a-z0-9_-]{0,31}`;
    unique; the client mounts `/<name>`), `dataset` (required; must name a `[[dataset]]`), `path`
    (default `"/"`; the export root inside the dataset: absolute, no empty, `.` or `..` component,
    no NUL, each component at most 255 bytes, at most 1 024 bytes in all, no trailing slash except
    the root), `zones` (required; 1..=64; each a known zone and **trusted**: an export is served
    over AUTH_SYS), `root_squash` (default `true`), `anon_uid` and `anon_gid` (default 65534).
    At most 256 exports. `[[export]]` in a schema-1 file gets the "needs config_version = 2"
    message. Protocol value `rpcbind` is added next to `nfs`; it also requires trusted zones.
    *Why:* MINI-BETA §MB-2 (`[[export]]` is "filled by MB-2"). *Cost if wrong:* pre-release key
    renames.
14. **R-MB2-14: how a connection's zone reaches export filtering.** The accepted connection
    carries the zone the gate classified (`AcceptedConnection::zone`). The server adapter copies
    it, the peer and local addresses and the listener name into `ConnContext`, and every
    `Program::call` receives `&CallCtx` with it. `ExportTable::visible(zone)` is the only way
    MOUNT lists or resolves exports: EXPORT lists the visible ones (the group list is empty: zone
    names are not disclosed); MNT of a name that does not exist **and** of a name the caller's
    zone may not see both answer `MNT3ERR_NOENT` (no existence oracle; audited with the real
    reason). The zone name is never taken from the wire.
15. **R-MB2-15: MOUNT v3 behaviour.** Only version 3 (`PROG_MISMATCH(3,3)` otherwise). MNT: the
    path must equal `/<name>` of a visible export (one trailing `/` is ignored; no resolution of
    `.`/`..`, no sub-directory mount: `NOENT`); the export root is resolved in the VFS at each MNT
    (a removed or renamed export directory gives `NOENT`; a non-directory `NOTDIR`; a VFS failure
    `IO`); the reply holds the 46-byte handle and `[AUTH_SYS]` as the flavour list. A `dirpath`
    over 1 024 bytes is `GARBAGE_ARGS`. UMNT and UMNTALL change the mount list only. DUMP returns
    the **caller's own** entries (host = the peer IP as text, never another client's: the mount
    list is not disclosed across clients). The mount list is bounded (4 096 entries keyed by
    peer IP and export name; when full MNT still succeeds and the entry is not recorded, counted).
    The list is informational: nothing is authorised by it. Audit: every MNT writes target `audit`,
    `event="mount"`, fields `listener`, `peer`, `zone`, `export`, `decision`, `reason` (allow at
    `info`; deny at `warn`, rate limited like the gate's, R-MB1-24).
16. **R-MB2-16: rpcbind (MB-Q1, minimal).** Versions 2, 3 and 4 on the same port, `rpcbind`
    listeners only. v2 (portmap): NULL, GETPORT. v3 and v4: NULL, GETADDR. Everything else is
    `PROC_UNAVAIL` (SET, UNSET, DUMP, CALLIT are absent: the registry is read-only and cannot
    be used to register or to amplify). Only TCP exists (`prot = 6` / netid `tcp` and `tcp6`);
    only program 100003 version 3 and 100005 version 3 are known; anything else answers port 0
    (`""` for GETADDR), which is the protocol's "not registered". **Zone binding:** the answer is
    the port of the first `nfs` listener, in config order, whose bound zones include the
    caller's zone; none gives 0. Ports are filled into a `PortTable` after `Server::start` (port
    0 listeners get their real port); until then answers are 0. GETADDR returns the universal
    address `a.b.c.d.p1.p2` (or the IPv6 text form with `.p1.p2`) using the **local** address the
    client connected to. Port 111 needs `CAP_NET_BIND_SERVICE`; tests use high ports; `rpcinfo` and
    `mount` against 111 are MB-4. `AcceptedConnection` gains the `local` address for this.
17. **R-MB2-17: NFS program stub.** Program 100003: version 3 only (`PROG_MISMATCH(3,3)`); procedure
    0 answers; procedures 1..=21 answer `PROC_UNAVAIL`; others `PROC_UNAVAIL`. MB-2b replaces
    the stub inside the same `Program`. It does **not** authenticate the connection (R-MB2-9).
18. **R-MB2-18: datasets opened and closed by the server.** `serve` opens every `[[dataset]]`
    before it binds a listener (journal recovery runs at open; a failure stops the start with
    exit 1 and the dataset name), builds one `Dataset` per dataset and one export table, then
    starts. After `Server::run` returns (drain finished or aborted) the server drops the handlers,
    unwraps each dataset and calls `Vfs::close` (journal sync, apply, checkpoint); a dataset that
    is still referenced is logged at `error` and skipped (the journal replays at the next open:
    nothing is lost); a close error is logged and makes the exit status 1. `serve` no longer logs
    "not opened by this build". Opening needs the blocking pool of `nerofs-storage`
    (`BlockingPool`) as the `IoBackend` (the io_uring backend stays opt-in and unused here).
    A dataset without a `[[export]]` is still opened (the admin configured it).
19. **R-MB2-19: audit and logging of RPC errors.** Protocol errors (bad record, bad header) log at
    `warn` with `peer`, `listener` and the reason only, rate limited (burst 20, 10 per second per
    process, with `suppressed_before`); no payload bytes and no paths in logs (TM-MP-04).

### Fix round 1 (G2 review of MB-2a)

20. **R-MB2-20: the handle is bound to its export (controller ruling for M-3).**
    - The handle carries a MAC-covered 32-bit export id; the layout version byte is 2 and the
      handle is 50 bytes: `version u8 (=2) | key_id u8 | dataset_id [16] | export_id u32 BE |
      inode u64 BE | generation u32 BE | mac [16]`, MAC over the label `"NeroFS NFS handle v2"`
      and the first 34 bytes. Nothing was released with version 1, so there is no migration.
    - `export_id` = the first 4 bytes, big-endian, of SHA-256(`"nerofs-export-id-v1"` followed by
      the export name). Two exports whose ids collide are refused when the export table is built
      (`ExportTable::new`, at `serve` start before any listener binds). *Deviation:* the brief
      asked for config validation; `nerofs-core` has no hash function (aws-lc-rs lives in
      `nerofs-nfs`, MB-Q7), so the refusal is at start, not in `nerofs-server check`. The odds of
      a collision are 2^-32 per pair; the message names both exports.
    - On every decode of a handle from the wire (`ExportTable::decode_handle`, used by MB-2b for
      every procedure): the MAC must verify (else `BADHANDLE`); then the export must exist, be
      visible to the connection's zone and have the handle's dataset id; otherwise the handle is
      stale (`NFS3ERR_STALE`) and an audit event (`target "audit"`, `event = "handle"`,
      `reason` one of `export_unknown`, `export_not_visible_to_zone`, `export_dataset_mismatch`,
      rate limited) says why. Squash and anonymous-id policy come from the handle's export.
    - MB-2b obligation: LOOKUP of `..` stops at the export root (the root of the export's
      subtree answers itself, as for a mounted file system root).
    - Residual (TM-AC-03, PC-1): an inode moved out of the export's subtree by a client of another
      export stays reachable through a handle bound to the first export, under that export's
      policy. A subtree check (walk the ancestors of the inode on each use) is deferred and is
      on the backlog list.
21. **R-MB2-21: record limits per connection (M-1, M-2).** The record deadline is per record: it
    restarts whenever a record completes (`RecordDecoder::completed_records`), so a long
    pipelined stream that is cut mid-record at every read is not closed. A request task drops its
    record bytes before it waits for the writer. Before the connection has authenticated (a MNT
    succeeded) a record larger than `PRE_AUTH_MAX_RECORD` = 8 KiB is refused at its fragment
    header and closes the connection; no MOUNT or rpcbind call is near that size. Bound per
    unauthenticated connection: one partial record of at most 8 KiB plus 16 small replies in
    the queue. A client that sends a large record in the same read as its first MNT is closed
    (it must wait for the MNT reply, as every real client does).
22. **R-MB2-22: anonymous ids are never 0 (M-4).** `validate_exports` refuses `anon_uid = 0` and
    `anon_gid = 0`.
23. **R-MB2-23: secret files (L-1, L-2).** The key file and `dataset-id` are created through a
    temporary file in the same directory (mode 0600, synced), linked to their name without
    replacing anything, and the directory is synced; they are read with `O_NOFOLLOW`, must be
    regular files owned by the effective user with no group or other bits, and their directory must
    not be writable by group or others.
24. **R-MB2-24: audit and logs (L-3, L-4).** The MNT audit event carries the squashed `uid` and
    `gid` of the call for the export it asked for. The "mount list is full" warning is rate
    limited. Allowed MNT events are not limited: a trusted-zone peer can write one `info` line per
    MNT at line rate; this is a documented residual (TM-MP-02), bounded by the 16-request window
    per connection and the connection limits.
25. **R-MB2-25: rpcbind GETADDR (L-6).** The universal address uses the address the chosen `nfs`
    listener is bound to; for a wildcard bind it uses the address the rpcbind connection arrived
    on.
26. **MB-2b obligations recorded in round 1.** L-5: `BlockingGate` is one process-wide FIFO of 64
    permits; MB-2b must give each connection a share (for example at most 8 permits per
    connection) or queue fairly, before a VFS-bound procedure uses it. L-7: the verifier flavour is
    not checked (an AUTH_SYS call with a non-AUTH_NONE verifier is accepted); the decision to
    answer `AUTH_BADVERF` waits for the Linux-client evidence of MB-4. TM-RP-01: the DRC key has
    the client IP, not the port (R-MB2-12 as written); the TM text is corrected.

### G2 re-review of round 1 (controller rulings, 2026-12-03)

27. **R-MB2-27: what lifts the pre-auth record cap (amends R-MB2-21 and R-MB2-9 for MB-2b).** A
    successful MNT proves only that the peer's zone sees an export, so the 8 KiB cap is a filter
    against idle peers, not a security boundary; and a Linux client's NFS connection never sends
    MNT, so after a reconnect its first record is often a 1 MiB WRITE. Ruling, applied in MB-2b:
    (a) a connection is authenticated after a successful MNT **or** after any NFS call whose
    handle passes `decode_handle`; (b) before that, a record up to the 1 MiB protocol cap is
    accepted, but a connection's pre-auth records count against a **process-wide pre-auth byte
    budget** (default 64 MiB, fixed constant until a config key is read); a record that does not
    fit makes the connection stop reading (back-pressure) until budget frees, and a connection
    that waits longer than the record deadline is closed; the 8 KiB per-connection cap is removed.
    The budget was chosen over "peek the first 8 KiB for a valid handle" because it needs no
    streaming parse and bounds memory for every program. MB-2b test: reconnect, then a 1 MiB WRITE
    with no MNT on that connection, succeeds; many idle peers sending 1 MiB records cannot exceed
    the budget. MB-2b routes **every** handle through `decode_handle`. TM-MP-02 says the cap is a
    filter, not a boundary.
28. **R-MB2-28: AC5 exact-reply matrix stays on in-memory pipes.** The real-socket tests cover
    zone filtering, rpcbind, EXPORT, MNT and the hidden-export answer; the reply bytes do not
    depend on the transport. Accepted; MB-4's Linux-client interop covers the real socket.
29. **MB-2b obligations from the re-review:** N-1 TM-AC-03 still says a 46-byte handle (it is 50);
    N-3 remove stale `.{name}.tmp{pid}` files of the secret writers at start; N-4 document that
    creating the secret files needs hard links in the metadata directory's file system; N-5 the
    residual of R-MB2-20 adds that renaming an export makes its handles stale and reusing an old
    name revives them under the new export's policy; N-6 the export-id collision check may move to
    `nerofs-server check` (optional).
    Lane-wide (before the lane merges): example and test addresses use the documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) instead of common LAN prefixes.

### MB-2b (controller rulings, 2026-12-03, after MB-3 was approved)

The branch now contains MB-3 (merge `2506dad`): the VFS gained `Principal`, `AccessFlags`,
symlinks, hard links, `statfs`/`pathconf`/`limits`, readdir cookies with a verifier, durable
exclusive create, `Vfs::epoch()` and the error kinds `NotPermitted`, `FileTooLarge`,
`TooManyLinks`, `BadCookie` (`plan/mini-beta/WP-MB3.md`, its review
`plan/mini-beta/reports/reviews/mb3-g2.md`).

30. **R-MB2-30: owner override per procedure, as knfsd.** WRITE and SETATTR with a size call the VFS
    with `AccessFlags::OWNER_OVERRIDE`. **ACCESS uses the plain `access` (no override)**, so an
    owner is not told it may write a 0444 file (MB-3 review R1-M1); test: an owner's ACCESS on a
    0444 file denies MODIFY while its WRITE through an already-granted handle succeeds. READ: check
    knfsd's source (`fs/nfsd/vfs.c`, `nfsd_read`/`nfsd_permission`, cite the line) and apply the
    override to READ only if knfsd does; record the finding either way (R1-N5).
31. **R-MB2-31: cross-dataset LINK and RENAME answer `NFS3ERR_XDEV`** when the two handles belong
    to different datasets or exports (MB-3 M-8), checked before any VFS call, with a test.
32. **R-MB2-32: FSSTAT and FSINFO report the data store.** `tbytes`/`fbytes`/`abytes` and file
    counts come from the VFS `statfs` (the data plane's file system). A full journal or metadata
    file system is not reported; it fails the dataset read-only (sticky, `NFS3ERR_ROFS`), which
    `PROTOCOL_COMPATIBILITY.md` states as a known gap (MB-3 M-3).
33. **R-MB2-33: every handle from the wire goes through `ExportTable::decode_handle`**, then the
    VFS; no procedure may build a VFS id from handle bytes another way. LOOKUP `..` at the export
    root returns the root itself.
34. **MB-2b carries the earlier obligations:** R-MB2-27 (pre-auth budget, reconnect-then-1-MiB-WRITE
    test), R-MB2-26 L-5 (per-connection share of the blocking gate), R-MB2-29 N-1…N-6, the lane's
    documentation address ranges, and the MB-2 acceptance criteria of `plan/phase-2/MINI-BETA.md`
    §MB-2 (golden tests for every procedure, `nfs3_args` fuzz at T-L1, verifier change across
    restart and after an injected sync failure, cached replies for retransmitted CREATE, REMOVE and
    RENAME, every refused procedure listed in `PROTOCOL_COMPATIBILITY.md`).

#### MB-2b implementation rulings (worker, 2026-12-03)

35. **R-MB2-35: write verifier and stability.** The verifier is the 64-bit boot nonce (from the
    operating system's random source at start) XOR `Vfs::epoch()`. `UNSTABLE` maps to the volatile
    durability and is acknowledged `UNSTABLE`; `DATA_SYNC` and `FILE_SYNC` map to local-durable and
    are answered `FILE_SYNC`. `COMMIT` syncs the whole dataset (the VFS has no per-file sync) and
    answers an error, with the old verifier unchanged, when the sync fails.
36. **R-MB2-36: CREATE modes.** `UNCHECKED` on an existing name is a success that truncates only when
    the sattr carries a size; `GUARDED` on an existing name is `NFS3ERR_EXIST`; `EXCLUSIVE` calls
    `create_exclusive` with the 8-byte verifier (`CREATE_VERIFIER_LEN`, defined in `nerofs-nfs`
    because `nerofs-metadata` is not an allowed dependency edge).
37. **R-MB2-37: READDIR cookies.** `.` is cookie 1 and `..` cookie 2, synthesised by the adapter (`..`
    at the export root is the root); VFS cookies start at 3. The page limit is derived from the
    client's `count`; `NFS3ERR_TOOSMALL` only when not even one entry fits and something was dropped;
    `eof` is the VFS `eof` and nothing was dropped. READDIRPLUS reads attributes per entry.
38. **R-MB2-38: the DRC stores the reply of any outcome** of a cached procedure (errors included), as
    RFC 1813 section 2.5 convention; a running duplicate is dropped (`ProcOutcome::Drop`), and when
    the cache holds only running calls a new call runs uncached rather than being refused.
39. **R-MB2-39: READ has no owner override (R1-N5).** knfsd's `nfsd_read` acquires the file for read
    only; the override is in `nfsd_permission` and `nfsd_open`. Exact source lines UNVERIFIED (the
    page was fetched without line anchors). NeroFS READ uses the plain check, consistent with
    R-MB2-30 for ACCESS.
40. **R-MB2-40: pre-authentication budget accounting.** One `PreAuthBudget` (64 MiB) is created per
    process and shared by all handlers. A connection's `Hold` counts the bytes it has read before
    authentication (each fragment header counts 4 bytes more), gives them back as each record is
    finished, and gives back everything on authentication, idle close or drop. A wait for budget is
    bounded by the record timeout and ends in `RecordTimeout`. Any NFS call whose handle verifies
    authenticates the connection. The 8 KiB record cap of MB-2a is removed.
41. **R-MB2-41: the `Dataset` trait mirrors the VFS one to one**, with the principal and access flags
    passed through; the implementation lives in the server (`RealDataset`), so `nerofs-nfs` depends on
    `nerofs-vfs` and nothing else new.
42. **R-MB2-42: documentation address ranges.** All examples, docs and tests use RFC 5737/3849
    documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).
    Private prefixes are kept only where a test explicitly exercises private-range parsing (the
    `"fd00::/8"` ULA non-link-local test in `crates/nerofs-core/src/config.rs`, with an explanatory
    comment), plus the 8-byte `"10.0.0.1"` peer string in the MOUNT DUMP golden layout test.
43. **R-MB2-43: N-6 (export-id collision check in `nerofs-server check`) is not built.** The start
    already refuses a collision (R-MB2-20); a second check in the `check` command is deferred.
44. **R-MB2-44: two flaky tests fixed, not the code under test.** The audit-capture test installs a
    process-wide tracing subscriber once (the callsite interest cache made it fail about half of the
    runs); the write-deadline test sets a 5 s post-authentication idle limit so the idle and write
    timers no longer race.

### Usability rulings from the user-guide check (controller, 2026-12-03)

Checking `docs/USER_GUIDE.md` on the lab VM found that a fresh share cannot be used without root on
the client. These go into the MB-2b fix round with the G2 findings.

45. **R-MB2-45: owner and mode of a new dataset's root.** `[[dataset]]` gains `root_uid`, `root_gid`
    (default 0) and `root_mode` (octal string, default `"0755"`), applied once when the dataset is
    created and ignored afterwards (a later change is logged at `warn`, not applied). `0` stays
    allowed for the owner; the mode is limited to permission bits. The guide's first-use step then
    needs no `root_squash = false` and no client-side `chown`.
46. **R-MB2-46: `--help` matches the build.** The help text says what `serve` serves today.
47. **R-MB2-47: `check` reports what `serve` would refuse.** `check` also checks the dataset
    directories (mode, owner, separation) and, when they exist, the `dataset-id` and
    `nfs-handle-keys` files, with the same messages as `serve`; a missing directory is reported as
    "will be created", not as an error.

### MB-2b G2 fix-round rulings (controller, 2026-12-03; review `reports/reviews/mb2b-g2.md`)

48. **R-MB2-48: DRC correctness (I-1).** `InProgress` entries never expire; each `Ticket` carries a
    unique id and finishes or removes only its own entry; `finish` on a `Done` entry removes the old
    LRU tick and size first; `evict_one` pops the chosen tick and reports `true` only when an entry
    was removed, so no eviction loop can spin. Unit test: begin, pass the expiry, retransmit, finish
    both, fill the per-client cap.
49. **R-MB2-49: READ follows knfsd (I-2), superseding R-MB2-39.** READ grants the owner override
    for regular files and, when read is denied, falls back to execute permission (Linux v6.12
    `nfsd_file_acquire_gc` → `NFSD_MAY_OWNER_OVERRIDE`; `nfsd_permission` "read access to binaries
    even when mode 111"). ACCESS keeps no override (R-MB2-30). Tests: owner read after `chmod 0`,
    mode-0111 read; the PROTOCOL_COMPATIBILITY row is corrected.
50. **R-MB2-50: WCC pre-op attributes are atomic or absent (I-3, PC-60).** The VFS returns the
    pre- and post-images of the target (and of the parent for namespace operations) taken under the
    mutation lock it already holds. For any procedure where that is not done in this round, the
    reply sends `pre_op_attr` = FALSE (RFC 1813 permits it); a pre-image read in a separate call is
    never sent. The "best effort" wording is removed.
51. **R-MB2-51: Minor and Nit findings.** M-1 to M-5 and N-1 to N-5 are fixed as the review
    suggests: fragment-header accounting, an owned per-connection permit moved into the blocking
    closure, the full documentation-address sweep (private prefixes only where a test is about
    private-range parsing, with a comment; R-MB2-42 corrected), the budget test polls instead of
    sleeping, byte-vector goldens for each reply shape, and one end-to-end test that a real journal
    sync failure changes the WRITE/COMMIT verifier or answers ROFS.
52. **R-MB2-52: the user guide follows the code.** `docs/USER_GUIDE.md` is updated to R-MB2-45..47
    and its everyday-use section is run end to end on the lab VM as an ordinary user (root only for
    `mount`, `umount` and the mount point), with `nolock` on every mount.
53. **R-MB2-53: owner and group in the attributes of a create.** CREATE, MKDIR and SYMLINK take a uid
    or a gid from uid 0 only (after the squash); for everyone else both are ignored, as knfsd
    `nfsd_create_setattr` does, so the group stays the one of R-MB3-31 and the remaining attributes
    still apply. Before, a refused owner dropped them all.

## Acceptance criteria

1. XDR: every decoder bounds each length before use; a property test (random values, 20 000
   cases) round-trips every type and every truncation of an encoding fails with an error, never a
   panic; trailing bytes fail `finish`.
2. Record marking: zero-length fragments, a maximum-size record, 256 fragments, 257 fragments (refused),
   a fragment that would exceed the cap (refused before reading it), a truncated record (no
   output, then the timeout), a record split across arbitrary read sizes (property test): all pass.
3. Golden byte tests exist for every message type implemented (call header, each reply kind,
   AUTH_SYS, record header, MOUNT NULL/MNT/UMNT/UMNTALL/EXPORT/DUMP arguments and results,
   rpcbind NULL/GETPORT/GETADDR arguments and results, the file handle with a fixed key whose MAC was
   computed independently).
4. Forged (each of the 46 bytes changed), garbled (every shorter and longer length), foreign
   (another dataset's key, an unknown dataset id) and zero-inode handles are refused; the key file
   is created 0600, a group-readable file is refused, a symlink is refused, a malformed file is
   refused.
5. End to end over a real socket, from a trusted zone and from another trusted zone whose
   export list differs: rpcbind returns the port only for a bound zone; EXPORT is filtered; MNT
   of a visible export returns a handle that decodes to the export root; MNT of a hidden export is
   `NOENT` and audited; AUTH_NULL, AUTH_SYS, a bad credential (`AUTH_BADCRED`), a wrong program,
   version and procedure, garbage arguments, an `rpcvers` of 3: each gets the exact reply.
6. R-MB1-22: a peer that never reads is closed by the per-reply write deadline, after
   authentication too; a record that stalls after its first byte is closed by the record
   timeout; the post-authentication idle timeout closes a silent authenticated connection.
7. In-flight bound: with 16 requests blocked inside a program, the 17th record is not read until
   one finishes (counter-based test).
8. Server: SIGTERM closes every dataset (a second `serve` start after SIGTERM finds a checkpointed
   dataset: no replay), a start with an unopenable dataset fails with exit 1.
9. Fuzz targets `rpc_call`, `mount3_args` and `rpcbind_args`, 10 minutes each on the lab VM, no crash;
   `THREAT_MODEL.md` TM-MP-01/02/03 (partly), TM-AC-02/03, TM-RP-01 (design), `PROTOCOL_COMPATIBILITY.md`
   (PC-1, PC-81, §7 entries, MB-2a status) and `CONFIGURATION.md` updated.
10. G1: fmt, clippy with and without `--all-features` (`-D warnings`), tests, `cargo deny` (both
    manifests), headers, unsafe, crate graph, shellcheck for touched scripts, on the final commit.

## Test list

Implemented tests by file (names are the test function names; run `cargo test -p nerofs-nfs -p
nerofs-server -p nerofs-core`). Golden bytes follow the RFCs and were written by hand or computed
independently (the handle MAC with Python `hmac`); none was captured from a real client
(UNVERIFIED until MB-4).

- `nerofs-nfs/src/xdr.rs`: `golden_string`, `integers_are_big_endian`, `opaque_is_padded_to_four_bytes`,
  `non_zero_padding_is_refused`, `lengths_are_checked_before_use`, `array_counts_must_fit_in_the_input`,
  `booleans_other_than_zero_and_one_are_refused`, `trailing_bytes_fail_finish`, `record_mark_is_filled_in`,
  `random_values_round_trip_and_every_truncation_fails` (20 000 random cases, every prefix of every
  encoding is refused).
- `nerofs-nfs/src/record.rs` (record-marking edge cases): `golden_single_fragment`,
  `fragments_are_joined_and_empty_ones_are_legal`, `a_lone_empty_last_fragment_is_an_empty_record`,
  `two_records_in_one_push`, `arbitrary_chunking_gives_the_same_records`,
  `a_truncated_record_yields_nothing_and_is_reported_partial`, `a_record_of_the_maximum_size_is_accepted`,
  `one_byte_over_the_maximum_is_refused_at_the_header`, `the_cap_counts_all_fragments_of_a_record`,
  `many_fragments_up_to_the_limit`, `one_fragment_too_many_is_refused`,
  `a_claimed_fragment_allocates_only_what_arrived`.
- `nerofs-nfs/src/rpc.rs`: `golden_call_header`, `golden_replies`, `golden_auth_sys`,
  `header_errors_are_classified`, `unusable_credentials_are_badcred`, `root_squash_maps_root_and_leaves_others`.
- `nerofs-nfs/src/handle.rs`: `golden_handle_bytes` (MAC computed independently),
  `every_bit_flip_is_refused`, `every_other_length_is_refused`, `handles_from_another_key_or_dataset_are_refused`,
  `inode_zero_is_refused_even_with_a_valid_mac`, `rotation_signs_with_the_first_key_and_verifies_with_all`,
  `key_text_rules`, `error_reasons`, and the key-file tests `a_missing_file_is_created_0600_and_read_back`,
  `a_group_readable_file_is_refused`, `a_symlink_or_directory_is_refused`,
  `a_malformed_file_is_refused_and_not_overwritten`.
- `nerofs-nfs/src/mount.rs`, `rpcbind.rs`, `export.rs`, `audit.rs`: golden MOUNT results
  (`golden_mnt_ok_result`, `golden_export_list`, `golden_dump_list`, `golden_dirpath_argument`),
  `export_paths` (including NUL), golden rpcbind arguments and `universal_addresses`, the mount table
  bound, the zone-keyed port table, the blocking gate, the authenticate hook, the audit rate limiter.
- `nerofs-nfs/tests/wire.rs` (18 tests over in-memory pipes): golden NULL replies; exact
  PROG_UNAVAIL, PROG_MISMATCH, PROC_UNAVAIL, GARBAGE_ARGS, RPC_MISMATCH and AUTH_BADCRED replies;
  AUTH_SYS and AUTH_NULL; EXPORT filtered per zone; MNT handle and authentication; hidden and missing
  exports answer alike; DUMP, UMNT, UMNTALL; rpcbind per zone; the write deadline, the record
  deadline, the slow drip, the post-authentication idle limit; invalid record marking; short records
  and ignored replies; many and fragmented records; the in-flight bound of 16; shutdown drain;
  peer half-close.
- `nerofs-server/tests/nfs.rs` (real sockets, real dataset, two zones by source address):
  `zones_see_their_own_ports_exports_and_handles` (rpcbind per zone, EXPORT, MNT handle verified with
  the dataset key, flipped bit refused, NOENT for other paths, outsider closed unread, clean close and
  reopen finds the directory) and `an_export_naming_a_missing_directory_is_noent_not_an_error`.
- `nerofs-server/tests/process.rs` (real binary): `nfs_listeners_open_the_datasets_and_close_them_on_sigterm`
  (exit 0, `dataset-id` and `nfs-handle-keys` mode 0600, identity stable across a restart) and
  `a_handle_key_file_that_others_can_read_stops_startup` (exit 1).
- `nerofs-core/src/config.rs`: `exports_are_read_with_documented_defaults`, `export_rules`,
  `rpcbind_is_a_protocol_that_needs_a_trusted_zone`, `schema_one_with_an_export_says_to_bump_the_version`.
- Fuzz (`fuzz/fuzz_targets`): `rpc_call`, `mount3_args`, `rpcbind_args`, 10 minutes each (results in
  the report). The first `mount3_args` run found that `export_name_of` accepted a NUL byte; fixed with
  a regression case in `export_paths`.

Fix round 1 additions: `wire.rs::{pipelined_records_cut_mid_record_never_trip_the_record_deadline,
before_authentication_only_small_records_are_accepted, a_handle_is_only_good_for_its_export_in_a_zone_that_sees_it,
two_exports_with_the_same_id_are_refused_and_an_export_of_another_dataset_is_stale,
getaddr_names_the_listeners_bound_address_unless_it_is_a_wildcard,
mnt_decisions_are_audited_with_the_reason_and_the_squashed_identity}` (a tracing capture layer
asserts the `audit` events); `handle.rs::{the_export_id_is_covered_by_the_mac_and_derived_from_the_name,
inode_zero_is_refused_even_with_a_valid_mac}` (the zero-inode branch is now reached with a valid
MAC); `secure_file.rs` tests; `xdr.rs::signed_fixed_and_array_values_round_trip_and_every_truncation_fails`;
`config.rs::export_rules` (anonymous id 0); `nerofs-server/tests/nfs.rs::a_shutdown_after_fresh_writes_leaves_nothing_to_replay`.
The golden handle vector was recomputed with Python 3 (`hmac.new(key, label + signed, sha256)`,
key 00..1f), not with this code; the export-id vectors with `hashlib.sha256`.
