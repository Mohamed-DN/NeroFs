# E2 — Corruption, scrub and repair (WP-2.5b)

## Lab run (the gate)

On the lab VM, 2026-12-23, as reported by the lab. Commands: last section.

| Threshold | Commit | Run | Result |
|---|---|---|---|
| Workspace, release build | `928f8f7` | full suite | 1,548 passed, 0 failed |
| S3 and io_uring | `928f8f7` | 107 tests; 124 and 14 tests | All passed |
| `T-K1` journal, running | `928f8f7` | 50,000 corruptions | All detected |
| `T-K1` journal, at rest | `928f8f7` | 50,000 corruptions | All detected, **not counting** 13,303 cases of decision D1 (below) |
| `T-K1` local packs, remote objects | `928f8f7` | 300,000 each | Passed |
| `T-K2` engine, through the VFS | `928f8f7` | 50,000 each | 0 wrong answers |
| `T-K3` data device | `928f8f7` | 100 runs on ext4, 100 on XFS | All passed, nothing acknowledged was lost |
| `T-K3` journal device, metadata device | `fc2b07d` | seeds 1 to 3, 100 runs each on each device | All 600 passed, nothing acknowledged was lost |
| Journal rotate and retire | `928f8f7` | 100,000 crash points | No record lost |

On the merged head `ed39b6c` (joined with quotas, purge, snapshots and alerts), also as reported by the lab:

| Run | Result |
|---|---|
| Full suite | 1,566 passed in release, 1,549 in debug, 0 failed |
| S3 and io_uring | 107 tests; 124 and 14 tests, all passed |
| `T-K1` local packs and remote objects, new seeds, 30,000 each | Passed |
| `T-K2` through the VFS, new seeds, 5,000 cases | Passed |
| `T-K3` journal, metadata and data device (ext4), seed 4, 100 runs each | All passed, nothing acknowledged was lost |

In an earlier full run `the_listening_socket_counter_sees_a_real_listener` failed while other lab work was running;
alone it passed 5 of 5. `T-K3` first stopped on two states that the test did not know; see below.

## Early checks

**Where these ran:** a cloud container with 4 cores, unless a row says otherwise.

**Commit:** `ffd1d9c`, before the quotas (WP-2.5a) were joined, unless a row says otherwise. Seeds start at
20816000000. Each harness prints the seed of a failure.

### Campaigns

| Threshold | Run | Result |
|---|---|---|
| `T-K1` local packs | 10,000 corruptions | All detected; every one with a good second copy healed. 3,228 draws without effect on live data were redrawn |
| `T-K1` remote objects | 10,000 corruptions | The same; 3,242 redrawn |
| `T-K1` journal, running | 5,000 corruptions | 5,000 detected, 134 of them by the digest alone; 152 redrawn |
| `T-K1` journal, at rest | 5,000 corruptions | 5,000 detected, **not counting the cases below**; 547 redrawn |
| `T-K2` engine | 5,000 at rest, 5,000 running | 0 wrong reads, missing keys included. At rest: 2,162 refused at open, 620 rolled back and reported, 2,218 intact |
| `T-K2` through the VFS | 2,500 at rest, 2,500 running | 0 wrong answers. 1,573 running cases stopped the dataset, which reopened with everything acknowledged |
| `T-K3` write errors, data device | Lab VM, `c53ac16`: 5 seeds of 100 runs on ext4, 5 seeds of 100 on XFS | All passed. Every acknowledged operation was there after the reopen |
| Journal rotate and retire | 100,000 crash points | 82,170 inside an operation; no record lost |

The controls of `T-K2`, with the checks turned off, see wrong reads (10 of 10 wanted, at rest and running),
so the harness can notice them.

### At-rest journal cases outside the percentage (decision D1, provisional)

After an unclean stop these cannot be told apart from a normal torn tail, or have no segment tag. The owner
has not confirmed leaving them out. In the at-rest run of 5,000:

| Case | Count |
|---|---|
| Unwitnessed tail: damage to, or a cut in, the last batch | 1,218 |
| Unwitnessed tail: a record of another segment or dataset there | 85 |
| Format 2 segment, unencrypted: a record of another dataset with the same LSN | 67 |

The test prints all their seeds. With them the at-rest figure is 5,000 of 6,370; the running journal has no
such case.

**With the durable mark (ADR-0005, amendment of 2026-12-23).** The test now gives each journal one of three histories: the mark was
synced before the stop, it is lost, or a power cut left whatever it left of the unsynced writes. In a run of 5,000 detected cases in a
cloud container (first seed 1):

| Case | Count |
|---|---|
| Damaged journals with a synced mark | 1,981 |
| Unwitnessed tails among those | **0** |
| Unwitnessed tail without such a mark: damage or a cut | 455 |
| Unwitnessed tail without such a mark: a record of another segment or dataset | 31 |
| Format 2 segment, unencrypted: a record of another dataset with the same LSN | 52 |

The mark does nothing for the last row. The share of the three histories is a choice of the test, not a measure of how often they happen.
`T-K3` on the journal device was repeated with the mark (`eb4a4d2`, lab, 2026-12-23): seeds 1 to 3, data on ext4 and on XFS, the journal always
on ext4. All 600 runs passed, nothing acknowledged was lost.

### Tests

| Check | Result |
|---|---|
| `cargo test --release --workspace --all-features` | 1,243 passed, 0 failed, 1 ignored |
| Random campaign of the reviewer | 4,000 seeds: 18,657 crashes, 21,282 damages on one tier at a time, 12,572 repairs, 0 wrong or failed reads, 0 unrepairable |
| The same with manifests lost or damaged at crashes | 4,000 seeds, 5,976 manifests: exactly those files answered `Corrupt`, every other file read right |
| Manifest passes beside writers, erases, GC, drain and repair | 11,136 passes, no false finding, no deadlock |
| Fuzz `manifest_extents`, 601 s (`915f142`) | 49,822,493 runs, no crash |
| Fuzz `pack_salvage`, 601 s (`915f142`) | 11,005,386 runs, no crash |
| Fuzz `scrub_record`, 601 s (`915f142`) | 67,826,231 runs, no crash |

After the quotas were joined: the full workspace passed at `f6ca632` (main `048ef04` with the quotas and
erase step 7; 1,318 passed, 0 failed, 3 ignored). The tests on small file systems (24 MiB, and 200 inodes;
tmpfs) passed at `571aa94`. The third review round ran 2,900 more seeds with quotas, erases and key rolls: no
wrong read (`reviews/wp-2.5b-g2.md`). The change after it touches only the rollback mark at open. At `27f62fc`
the VFS and server tests passed (587, 3 ignored), and so did `T-K2` (engine 5,000 and VFS 2,000 cases, seed
20816000000, no wrong read); one metadata test failed, because a malformed applied LSN was refused earlier than
before. That is corrected in the commit after it, where all 134 metadata tests pass.

After the snapshots were joined (`d279bbe`) `T-K2` ran again: engine 5,000 cases and VFS 2,000 cases, seed
20816000000, no wrong read and no wrong answer.

With main `653fd9e` joined, the full workspace passed at `7e44817` (1,547 passed, 0 failed, 6 ignored). The last
change after it reads a damaged remote object twice; the scrub tests (54) and those of the object store (52) passed
with it.

### What `T-K3` found

The first runs on the data device failed on ext4: after a failed write and a restart, a file could show what the
disk held before in a new block. The cause was in the native store and is fixed by `7f405d0` (see `CHANGELOG.md`
and `docs/OPERATIONS.md` section 8). XFS never showed it. The test also learned that a failing disk may refuse an
operation before the dataset stops: that is allowed only if nothing was logged for it (for a new file, at most
the reservation of ids), and the dataset must stop within 60 s.

If the disk fails while nothing is waiting to be written, no write reaches it. The dataset then answers such
operations with I/O errors but does not mark itself as failed, so health checks stay green until the next write.

On the journal and metadata device the first lab runs stopped on two states that are no fault of NeroFS; the test
knows them since `fc2b07d`:

- ext4 can give up its journal in the last step of an unmount and leave a state that `e2fsck -p` refuses. The
  script replays the journal then, in this case only. `docs/OPERATIONS.md` section 5.6 tells the owner. The state did
  not come back in the 600 runs, so the replay itself was tried only on a prepared image.
- A read of the metadata file can be refused with `ReadOnly` a moment before the dataset stops. Accepted for the
  metadata device under the same conditions as the I/O error above.

## What is not proved

- On real devices: a page cache under scrub.
- `scrub` and `repair` are a library only. Nothing in the server starts them, and there is no configuration
  or metric yet. The degraded open is not the default.
- In an unencrypted dataset, damage to the plaintext tag or key epoch of a manifest extent passes the
  manifest check, because the root hash does not cover them. Reading the range gives `Corrupt`, never
  wrong bytes, and the page checksums of the metadata file catch it first.
- Foreground latency with scrub on (WP-2.6). One checkpoint and one open cost an extra sync each: 121 µs on
  average on the disk of the container.

## Behaviour an operator should know

- A file whose manifest is lost reads as `Corrupt` and can only be removed. Until then nothing is collected.
- If the journal still held acknowledged changes to that file, a degraded open gives them up and says so in
  the log, once for each. The finding itself names only the manifest. The alternative was a dataset that
  never opens again.
- Data of a sealed erase domain is not repaired and not uploaded. A damaged copy of it is no finding.

## Commands of the lab run

On a clean build directory, as root for the last part:

```bash
export NEROFS_TK1_JOURNAL_SEED=1 NEROFS_TK1_SEED=1 NEROFS_TK2_SEED=1 NEROFS_VFS_TK2_SEED=1
T="cargo test --release --locked"
NEROFS_TK1_JOURNAL_CASES=50000 $T -p nerofs-journal tk1_ -- --nocapture --test-threads=1
NEROFS_ROTATE_CRASH_POINTS=100000 $T -p nerofs-journal rotate_and_retire_crash_points -- --nocapture
NEROFS_TK1_CASES=300000 $T -p nerofs-storage object_tk1_ -- --nocapture --test-threads=1
NEROFS_TK2_CASES=50000 $T -p nerofs-metadata --test page_corruption -- --nocapture --test-threads=1
NEROFS_VFS_TK2_CASES=50000 $T -p nerofs-vfs damaged_metadata_never_gives_a_wrong_answer -- --nocapture

# T-K3: 100 write errors on each device. See tools/crash/README.md.
bin=$(cargo test --release -p nerofs-vfs --lib --locked --no-run 2>&1 |
    sed -n 's/.*Executable unittests src\/lib.rs (\(.*\))$/\1/p')
for d in journal meta data; do
    sudo NEROFS_VFS_TEST_BIN="$bin" tools/crash/power-cut.sh --error-writes $d /var/tmp/nerofs-pc 100
done
sudo NEROFS_PC_DATA_FS=xfs NEROFS_VFS_TEST_BIN="$bin" tools/crash/power-cut.sh --error-writes data /var/tmp/nerofs-pc 100
```

The small file system tests of `e5-snapshot-quota.md` matter here too: the metadata file is now compacted
through the checked backend. Keep every output in a log that starts with the commit.
