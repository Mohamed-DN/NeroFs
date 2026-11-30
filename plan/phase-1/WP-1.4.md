# WP-1.4 — Storage (IoBackend, confined Native File Mode plane)

- Phase / step: 1.4 (`docs/EXECUTION_PLAN.md` §4) · Tags: `integrity`, `security` (path input from
  clients reaches host syscalls)
- Gates: G1, G2 (Opus reviewer: integrity and security tags), G3, **G4**, G5
- Implementer: sub-agent (Opus), controller merges
- Design sources: `STORAGE_ENGINE_DESIGN.md` §2 (INV-2, INV-4) and §5, `ARCHITECTURE.md` §4.6,
  ADR-0003, `DEPLOYMENT_ARCHITECTURE.md` §15 (`io_backend`), `THREAT_MODEL.md` TM-PT-01..03 and
  TM-PT-07, ROADMAP A9, BACKLOG B-M1-10, B-M1-19, B-M1-25, I-22, I-34
- Crate: `nerofs-storage`, which may depend only on `nerofs-core` and `nerofs-journal`
  (`scripts/check-crate-graph.sh`); this WP uses only `nerofs-core`

## Goal

A storage I/O seam that never loses an fsync error, and a Native File Mode plane in which no
client-supplied path can open, create or change anything outside the configured root directory,
whatever the host tree contains (symlinks to the outside, loops, magic links) and whatever another
process swaps into it while NeroFS works.

## Scope

| Sub-WP | Deliverable |
|---|---|
| 1.4a | `backend`: `IoBackend` trait (positional read, positional write, `fdatasync`/`fsync`, truncate, allocate) with an `IoContext` (dataset, I/O class) on every call; `IoFile` with the sticky per-file sync failure; `Pending<T>` completion; `BlockingPool`: dedicated named threads, bounded FIFO queue whose `submit` blocks when full |
| 1.4b | `native`: `NativePlane` confined to one root directory. Every host access resolves through `openat2(RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS \| RESOLVE_NO_SYMLINKS)` (`rustix`, safe API) or, when the kernel lacks `openat2` (`ENOSYS`), a verified `O_NOFOLLOW` component walk. Operations: create, open, read, write, sync, setattr (size, mode, times), rename (same and cross directory), unlink, mkdir, rmdir, readdir, stat. `RelPath` validates names before any syscall; host `errno` values map to `ErrorKind` through one explicit table |
| 1.4c | Path confinement (A9): property tests (random hostile operation sequences, differential between the two resolvers), real hostile symlink trees in temp dirs, race tests that swap a directory for a symlink while the plane works, fuzz target `storage_path`, threat-model row TM-PT-07 |

Out of scope: the io_uring backend (B-M1-27, step 1.7), the simulated in-memory `IoBackend` with
crash cuts (B-M1-11, harness step 1.6b), fanotify change detection and host-FS capabilities
(reflink, snapshots), the VFS wiring (step 1.5), configuration keys (a key exists only when code
reads it, R-1.1-3: `io_backend` and the native root are added by the server WP that reads them).

## Interfaces

```rust
pub trait IoBackend: Send + Sync + Debug {
    fn read_at(&self, ctx: IoContext, file: &IoFile, offset: u64, len: usize) -> Result<Pending<Vec<u8>>>;
    fn write_at(&self, ctx: IoContext, file: &IoFile, offset: u64, data: Vec<u8>) -> Result<Pending<()>>;
    fn sync(&self, ctx: IoContext, file: &IoFile, kind: SyncKind) -> Result<Pending<()>>;
    fn truncate(&self, ctx: IoContext, file: &IoFile, len: u64) -> Result<Pending<()>>;
    fn allocate(&self, ctx: IoContext, file: &IoFile, offset: u64, len: u64) -> Result<Pending<()>>;
}

impl NativePlane {
    pub fn open(root: &Path, resolve: ResolvePolicy, backend: Arc<dyn IoBackend>) -> Result<Self>;
    pub fn create(&self, path: &RelPath, mode: u32) -> Result<NativeFile>;
    pub fn open_file(&self, path: &RelPath, access: Access) -> Result<NativeFile>;
    pub fn read / write / sync / set_len / allocate (ctx, &NativeFile, ...) -> Result<Pending<_>>;
    pub fn setattr(&self, ctx: IoContext, path: &RelPath, attrs: &SetAttr) -> Result<Attr>;
    pub fn rename(&self, from: &RelPath, to: &RelPath) -> Result<()>;
    pub fn unlink / mkdir / rmdir / readdir / stat / sync_dir (...);
}
```

`NativePlane::open` takes `Arc<dyn IoBackend>`; a caller holding an `Arc<BlockingPool>` annotates
the binding as `Arc<dyn IoBackend>` (unsized coercion does not apply through `Arc::clone`).

## Rulings (to be logged in `plan/DECISIONS.md` as R-1.4-n)

1. **Completion handle, no runtime.** `IoBackend` calls return `Pending<T>`, completed by a worker
   thread; `wait()` blocks. No Tokio or futures in the storage crate (I-34: core stays
   runtime-agnostic). *Why:* the protocol crates can wrap `Pending` in their runtime later
   without changing the trait. *Cost if wrong:* an extra waker-based completion type (additive).
2. **`IoContext` on every call (I-22).** It carries the dataset id and an `IoClass`
   (`Foreground`, `Background`) now; it is `#[non_exhaustive]` so the principal and share are
   added when the security crate defines them, without changing the trait. The blocking pool
   serves all classes in FIFO order; the scheduler that uses the class comes in Phase 4–5.
   *Why:* the backlog marks the signature FORMAT-IMPACT. *Cost if wrong:* one ignored field.
3. **Back-pressure blocks, never drops.** `BlockingPool` has a bounded queue (default 4 threads,
   256 queued requests, *(tune)* in step 1.7); `submit` blocks while the queue is full. Dropping
   the pool closes the queue, runs every request already queued and joins the threads. *Why:* a
   full queue must slow writers down, not lose or reject a sync. *Cost if wrong:* a
   `try_submit` variant later.
4. **Sticky sync failure per file (INV-2 at backend level).** A failed `fdatasync`/`fsync` is
   returned exactly once, to the request that issued it, with its mapped kind; the `IoFile` is
   then failed and every later write, truncate, allocate and sync on it returns
   `ErrorKind::ReadOnly` (a distinct kind, so the original error is never reported twice and
   never turned into success). Syncs on one file are serialised under a lock that also checks the
   failed flag, so a sync that starts after a failed one can never report success (Linux clears
   the error after reporting it once). Reads stay allowed. Recovery needs a new open (a new
   `IoFile`). If the waiter dropped its `Pending`, the error is not delivered but the file is
   still failed. *Why:* fsyncgate; the journal (R-1.2-12) and the VFS rely on it. *Cost if
   wrong:* a file that could have recovered must be reopened.
5. **`allocate` never changes the visible size.** It is `fallocate(FALLOC_FL_KEEP_SIZE)`; a
   filesystem without it returns `Unsupported`. *Why:* INV-4 (visible size never exceeds durable
   data). *Cost if wrong:* a size-extending variant later.
6. **The native plane never follows a symlink.** Resolution uses `RESOLVE_BENEATH |
   RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS`, stricter than §5's `BENEATH | NO_MAGICLINKS`.
   Symlinks remain entries: `stat` reports them, `unlink` and `rename` act on the link itself,
   `readdir` lists them. *Why:* TM-PT-02 (the server never follows symlinks server-side; clients
   resolve them), and it makes `openat2` and the walk fallback give the same answer for every
   input, which is what makes the fallback verifiable. *Cost if wrong:* host trees that use
   in-root symlinks as directory shortcuts are refused; dropping `NO_SYMLINKS` later keeps
   `BENEATH` confinement.
7. **Fallback only on `ENOSYS`.** `ResolvePolicy::Auto` probes `openat2` once at open and falls back
   to the walk only on `ENOSYS`; any other probe error (for example a seccomp `EPERM`) fails the
   start. `Openat2Only` and `WalkOnly` force one resolver (tests run every case under both). The
   walk opens each component with `O_PATH | O_NOFOLLOW` and checks the opened object with `fstat`
   before using it as the next directory (verified walk, no check-then-use gap). *Why:* an
   unexpected error must not silently select the weaker path. *Cost if wrong:* an operator sets
   `WalkOnly` explicitly.
8. **Names are validated before any syscall; `..` is never resolved.** `RelPath` takes bytes
   (non-UTF-8 allowed, as on Linux) and rejects: empty input, a leading `/`, NUL, empty
   components (`//`, trailing `/`), `.` and `..` (`InvalidArgument`); a component over 255 bytes
   or a path over 4095 bytes (`NameTooLong`). The root is `RelPath::root()`. *Why:* TM-PT-01; the
   VFS walks parents by inode, so the plane never needs `..`. *Cost if wrong:* none known.
9. **One explicit `errno` table.** `ENOENT`→`NotFound`, `EEXIST`→`AlreadyExists`,
   `ENOTDIR`→`NotADirectory`, `EISDIR`→`IsADirectory`, `ENOTEMPTY`→`DirectoryNotEmpty`,
   `EINVAL`/`EFBIG`→`InvalidArgument`, `ENAMETOOLONG`→`NameTooLong`, `ENOSPC`/`EDQUOT`/`EMLINK`→
   `NoSpace`, `EROFS`→`ReadOnly`, `EACCES`/`EPERM`/`ELOOP`/`EXDEV` from resolution→
   `PermissionDenied`, `ESTALE`→`Stale`, `ENOSYS`/`EOPNOTSUPP`→`Unsupported`, everything else
   (`EIO`, `EBADF`, ...)→`Io`. `EXDEV` from `rename` (root spans two mounts) is `Unsupported`.
   R-1.1-4: `From<io::Error>` is never used on these paths. *Why:* a refused escape must look like
   a permission error to the client, never like "not found" or a server fault. *Cost if wrong:*
   one table row.
10. **`setattr` never acts through a path that could be swapped.** Times use `utimensat` with
    `AT_SYMLINK_NOFOLLOW` on the final name; mode uses `fchmod` on a descriptor opened
    `O_NOFOLLOW | O_NONBLOCK` and checked to be a regular file or directory; size uses the
    backend's `truncate` on a descriptor opened for writing and checked to be a regular file.
    Order: size, mode, times (so an explicit mtime wins over the truncation's mtime). Times are
    `Timestamp` values from the caller (the VFS reads "server time" from `Clock`). The fields are
    not applied atomically; atomicity is the journal's job (step 1.5). Symlinks accept only
    times. *Cost if wrong:* a file with mode `0000` owned by a non-root server cannot be chmodded
    back (open for reading fails); documented.
11. **The root must not be writable by group or others** (`mode & 0o022 == 0`), checked at open
    (TM-PT-03 "native root perms"). *Cost if wrong:* an operator fixes the mode or a later
    ruling relaxes the check.
12. **Per-crate `clippy.toml` bans path-based host access** (`std::fs::*` path functions,
    `File::open`, `OpenOptions::open`, `Path::exists`/`is_dir`/`metadata`, `rustix::fs::open`, ...)
    so every access goes through the confined resolver; the one root open and the tests carry a
    local `#[allow]` with a reason. *Cost if wrong:* local allows.
13. **Linux only for the native plane** (`cfg(target_os = "linux")`, `openat2` needs Linux 5.6);
    the backend and the pool build on any Unix. `readdir` returns the whole directory; cursors
    belong to the VFS readdir (1.5d). *Cost if wrong:* a streaming iterator later.
14. **G4 evidence at this step:** confinement suite and race tests under both resolvers,
    ≥ 10 000 random hostile operation sequences (differential: both resolvers must return the same
    kind for every step, and nothing outside the root may change), fsync-error propagation through
    a fault-injecting host file (`FaultyFile`, feature `test-util`). Crash injection is not
    applicable here: the plane keeps no state of its own; durability ordering is checked with the
    VFS in 1.5/1.6b. *Cost if wrong:* the harness of 1.6b covers it.
15. **Unsafe inventory unchanged.** `SECURITY_ARCHITECTURE.md` §9 lists modules with `unsafe`;
    this crate has none (`unsafe_code = "deny"`, `rustix` safe API only).

## Fix round 1 rulings (G2 review of tip 04f0ad3)

16. **R-1.4-16: one failure latch per native backend.** The plane owns one `FailLatch` shared by
    every `IoFile` it creates and by `sync_dir`. The first failed sync (file or directory) trips
    it; from then on every mutation (`create`, `mkdir`, `unlink`, `rmdir`, `rename`, `setattr`,
    write, truncate, allocate) and every sync, on any file or directory of the plane, returns
    `ReadOnly`. Reads stay allowed. The first failing call returns its own kind (`Io`).
    A sync that fails with `EROFS` is reported as `Io` (message: read-only filesystem), so
    `ReadOnly` always means "refused because of an earlier failure".
17. **R-1.4-17: mode bits.** `create` and `setattr` refuse `S_ISUID` and `S_ISGID` (`0o6000`) with
    `PermissionDenied`; the sticky bit is allowed. `setattr` on the root refuses any mode with
    group or other write (`0o022`). The root must also be owned by the effective user and is
    opened with `O_NOFOLLOW` (a symlinked root is refused).
18. **R-1.4-18: sync ordering barrier.** Each `IoFile` tracks its in-flight write, truncate and
    allocate requests; a sync waits until every one submitted before it has completed, then
    syncs. Documented on `IoBackend::sync`.
    Fix round 2: the mutation registration and the sync ticket are taken under the queue lock in
    `push`, so queue order equals ticket order and a sync never waits for a request queued behind
    it. Mode rule: set-user-id refused everywhere; set-group-id refused on files, allowed on
    directories (`create`, `mkdir`, `setattr` agree).

Minor findings: regular files are checked on an `O_PATH` descriptor before they are opened for
I/O and compared by (dev, ino) afterwards (a FIFO is never opened); `setattr` must not be called
from a pool worker (documented); the host-moves-a-parent residual and the hard-link residual are
recorded in `THREAT_MODEL.md` TM-PT-07; the clippy bans were extended; the property and race
tests now compare reads and listings with the host tree inside the root.

## Acceptance criteria

1. `BlockingPool` runs every operation on its own threads; a full queue blocks `submit` until a
   worker frees a slot (test); dropping the pool completes every queued request (test).
2. An injected sync error reaches the issuing waiter exactly once with its mapped kind; every
   later sync, write, truncate and allocate on that file returns `ReadOnly`; concurrent syncs
   report the original error exactly once and no sync after it succeeds; a dropped `Pending`
   still fails the file; other files are unaffected (tests on `FaultyFile`, also through
   `NativePlane::sync`).
3. Every plane operation works under both resolvers (functional tests) and returns the mapped
   kinds for the usual failures (missing, existing, not a directory, is a directory, not empty).
4. Confinement under both resolvers with real hostile trees: `..`, absolute paths, NUL and
   overlong names are refused before any syscall; relative and absolute symlinks to the outside,
   symlink loops and `/proc/self/...` magic links in any position are refused with
   `PermissionDenied`; an existing symlink at the final name is never followed (create, open,
   setattr); `unlink`/`rename` of a symlink act on the link only; a directory swapped for a
   symlink between calls or concurrently never lets an operation reach the outside. After every
   test the outside tree is byte-for-byte unchanged.
5. Property: ≥ 10 000 random operation sequences on hostile trees, both resolvers agree at every
   step and the outside tree never changes.
6. **G5:** fuzz target `storage_path` builds and runs ≥ 10 minutes on the lab VM without a crash;
   CI smoke 60 s. TM-PT-07 added to `THREAT_MODEL.md` with its tests.
7. G1 green on the lab VM (fmt, clippy with and without `--all-features`, tests, deny for both
   workspaces, headers, unsafe, crate graph, shellcheck, gitleaks).
