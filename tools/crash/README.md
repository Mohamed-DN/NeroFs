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
