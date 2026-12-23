# NeroFS crash harnesses

Status: **Implemented** (WP-1.6 batch P, `plan/phase-1/WP-1.6.md` §4, rulings R-1.6-3 to R-1.6-5).
Root-only; never run in GitHub CI.

## Power cut (`power-cut.sh`)

The VFS SIGKILL loop (`crates/nerofs-vfs/src/vfs/tests/real.rs`, module docs) in power-cut mode.
The journal, the metadata engine and the data plane each get an ext4 file system on a dm-flakey
device over a sparse loop file. At the random moment a kill would come, the harness:

1. stops the child (`SIGSTOP`) and waits until no thread of it runs user code (each one is
   stopped or in uninterruptible sleep inside a system call, such as an `fdatasync` the cut
   may then interrupt): from
   here on it reports nothing, so every operation it reported was acknowledged after a
   completed sync;
2. runs the cut helper: `dmsetup suspend --nolockfs` on the three devices (in one of the six
   orders, chosen by the cut number), `load` of a `drop_writes` table, `resume` of all three
   (from here on, every write is dropped);
3. SIGKILLs the child and waits for it;
4. runs the restore helper: unmounts the three file systems (their dirty page cache goes to
   devices that drop it), drops the block devices' caches, loads the normal tables, mounts again;
5. recovers the dataset and runs every check of the kill loop (R-1.6-4): the journal covers
   every acknowledgement, the state equals the model after a prefix of the
   issued operations, no inode id is reissued, no orphan keys, host files equal the live files.

A non-zero exit of a helper fails the test with its output (printed before the child is reaped);
a failing cut helper resumes the devices first. The run fails if the three stores are not on
three distinct file systems, or if more than a tenth of the unsynced canary files it writes on
the three file systems just before each cut survive (a cut that drops the page cache drops
nearly all of them). The script refuses to start if a
device name or a mount point is in use, and removes its devices, loop devices, mounts, helpers
and (unless `NEROFS_PC_KEEP_IMAGES=1`) loop files on exit, also after a failure or a signal; the
test runs in its own process group, so teardown also stops its child and any running helper. On
a failure the test keeps the recovered dataset on the stores: run with
`NEROFS_PC_KEEP_IMAGES=1` to keep it for inspection (a failed cut is not reproducible from the
seed, since writeback timing varies).

### Run

Build the test binary as a normal user, then run the script as root:

```sh
bin=$(cargo test --release -p nerofs-vfs --lib --locked --no-run 2>&1 |
    sed -n 's/.*Executable unittests src\/lib.rs (\(.*\))$/\1/p')
sudo NEROFS_VFS_TEST_BIN="$bin" tools/crash/power-cut.sh /var/tmp/nerofs-pc 1000
sudo NEROFS_VFS_TEST_BIN="$bin" NEROFS_VFS_KILL_EPOCH=8 tools/crash/power-cut.sh /var/tmp/nerofs-pc 20 4660
```

Arguments: backing directory (loop files, mount points and helpers), number of cuts, optional
seed (decimal). Environment: `NEROFS_PC_PREFIX` (device name prefix, default `nerofs-pc`),
`NEROFS_PC_SIZE_MIB` (size of each loop file, default 2048, sparse), `NEROFS_PC_KEEP_IMAGES=1`;
any `NEROFS_VFS_KILL_*` variable (for example `NEROFS_VFS_KILL_EPOCH`, a fresh dataset every N
cuts) reaches the test. `sudo` resets the environment, so pass them on its command line.

Each cut prints a `vfs power cut <n>` line on stderr (cut and restore time, operations reported,
recovered and lost, journal end); the run ends with a
`vfs power cut:` summary (cuts that lost reported operations, timings). A cut takes about two
orders of magnitude longer than a kill (R-1.6-5) because of the unmount and the mount.

### What it does not cover

A cut lands between whole device writes: torn sectors and reordering inside one device's write
cache are not simulated (dm-log-writes replay, Phase 2; R-1.6-3). The three devices are
suspended one after the other (the order rotates through all six), so a later device may accept
writes for a few milliseconds after an earlier one stopped; a real power loss with independent
caches can produce the same state. The cut can land inside an in-flight sync, checkpoint or
retirement of the stopped child, so how much of its last operations reaches the devices varies
from cut to cut.

## Write errors (`power-cut.sh --error-writes`)

Status: run on the lab VM on 2026-12-23. Data device: seeds 1 to 5 on ext4 and on XFS (`c53ac16`), and again at
`928f8f7`. Journal and metadata device: seeds 1 to 3 (`fc2b07d`). 100 counted runs each, all passed. Results are in
`plan/phase-2/reports/e2-corruption.md`. `NEROFS_PC_DATA_FS=xfs` puts XFS on the data device; the default is
ext4, and the journal and metadata devices always have ext4.

`T-K3` (`plan/phase-2/WP-2.5b.md` §10.3, `B-P2-06`). The same three devices, but one of them
(`journal`, `meta` or `data`) gets a dm-flakey `error_writes` table: every write and flush fails with
an I/O error while reads still work. The script gives the test four commands, each run with `sh -c`
and with the number of the run, unique in one invocation, in `NEROFS_TK3_RUN`:

| Variable | What it does |
|---|---|
| `NEROFS_TK3_INJECT_CMD` | Writes a marker to the kernel log, then loads the `error_writes` table (`suspend --nolockfs`) |
| `NEROFS_TK3_CHECK_CMD` | Exit 0 if the kernel log shows an I/O error on that device after the marker, 3 if not |
| `NEROFS_TK3_RECOVER_CMD` | Loads the normal table; the file system stays mounted |
| `NEROFS_TK3_REMOUNT_CMD` | Unmounts all three file systems, runs `e2fsck -p` (and `-fy` in the one case described below), mounts them again |

It also sets `NEROFS_TK3_DEVICE`, `NEROFS_TK3_RUNS` and `NEROFS_TK3_SEED` (if given), and the store
directories as in the power-cut mode. The test must do, in each run:

1. acknowledge some writes, then inject;
2. write until the first failed sync, and check that it latches (the VFS test gives an error 60 s to
   reach the dataset, and fails if the kernel saw one and the dataset did not);
3. run the check; a run without an injected error (exit 3) does not count and is repeated;
4. recover the device, and check that no later write or sync succeeds;
5. close everything, remount, reopen, and check that every acknowledged write is present.

`e2fsck -p` refuses one state that failed writes can leave: "needs_recovery flag is clear, but journal
has data". The journal must then be replayed, because it holds what did not reach its place, and a plain
mount would discard it. The script runs `e2fsck -fy` in this case only, checks the result with
`e2fsck -fn`, and prints what was repaired at the end. The comparison with the model in step 5 stays
the same, so a file that is lost this way still fails the test.

The script counts the runs with an injected error itself and fails if there are fewer than asked
for. It also refuses a test binary that does not contain the test, because a filter that matches
nothing passes. All safety checks and the teardown are those of the power-cut mode.

The journal device can be tested alone, with the test in `nerofs-journal`
(`tests::error_writes`):

```sh
bin=$(cargo test --release -p nerofs-journal --lib --locked --no-run 2>&1 |
    sed -n 's/.*Executable unittests src\/lib.rs (\(.*\))$/\1/p')
sudo NEROFS_JOURNAL_TEST_BIN="$bin" tools/crash/power-cut.sh --error-writes journal /var/tmp/nerofs-pc 100
```

With `NEROFS_VFS_TEST_BIN` the script runs, for any of the three devices,
`vfs::tests::real::error_writes_latch_then_recover_keeps_every_acknowledged_operation`.

An error reaches NeroFS through ext4: the first failed write of file data fails the `fdatasync`, and
a failed ext4 journal write turns the file system read-only until the remount. Errors on a raw device
and errors on reads are not covered.
