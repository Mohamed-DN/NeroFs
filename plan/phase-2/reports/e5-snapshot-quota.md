# E5 — Quota half (WP-2.5a)

Snapshots (the other half of E5) add their results with WP-2.5c.

**Where these ran:** a cloud container with 4 cores, not the lab. They are early checks. The gate is the run
on the lab VM, whose results are not part of this report.

**Commit:** `bd40b43973f15c6c12452ac59902485d498e3398`. Later commits up to the hand-over change documents
only, or merge history whose content was already in it.

| Check | Result |
| --- | --- |
| `cargo test --workspace --locked` | 1,139 passed, 0 failed, 2 ignored |
| CI on pull request 28 | every job passed; the release job does not run on pull requests |
| `quota_recount_after_crash_t_c1` | 10,000 crash points; 5,537 inside an operation, 3,096 inside a `CHARGED` record; counters equal a recount after each |
| `quota_admin_crash_points` | 906 each for on, off and repair, 240 each for setting and removing a limit |
| `random_operations_under_limits_agree_with_the_model` | 10,000 cases of 60 operations and 2,000 of 400, all agree |
| `quota_sigkill` | 1,000 kills, 1,490,785 operations checked, 54,944 checkpoints; counters equal a recount after each |
| `quota_gc_sigkill_1000_cycles_on_ext4` (container disk) | 1,000 kills inside `run_gc`, 220 outside; counters equal a recount after each |
| `a_full_file_system_never_fails_the_dataset` (24 MiB) | 4 write sizes, 3 rounds each; opens again every time |
| `each_store_may_be_the_full_one` | journal, metadata, data or all on the small file system, by bytes and by inodes; passed |
| `removed_metadata_makes_room_again` | 16 rounds; 990 to 994 files with mixed attributes and 15,882 to 15,893 with small ones per round |
| `large_rows_in_a_fragmented_engine_leave_room_to_reopen` | 9 cases; at least 1,404,928 bytes left |
| Fuzz `quota_record`, 62 s | 11,390,982 runs, no crash |
| Fuzz `vfs_record_v2_decode`, 62 s | 771,856 runs, no crash |
| Fuzz `schema_v2_value`, 62 s | 7,665,012 runs, no crash |

Different from the brief (§8, items 3 and 5):

- The brief asks for 10,000 model cases of 400 operations; 2,000 were run here. The lab run below does all.
- The brief asks for 1,000 crash points for each new record kind. Setting and removing a limit had 480 together
  here. The lab run below gives 1,000 for each.
- The brief asks for the model runs on each plane. At that commit they ran on the native plane only; see the next
  section.

The results of the small file system tests and of the fuzz targets were read from the terminal; no log was kept.

## Object plane

Added after that commit, tests only, and run in the same container. The remote tier is simulated; garbage
collection and draining run between the operations.

| Check | Result |
| --- | --- |
| `random_operations_under_limits_agree_with_the_model_on_objects` | 10,000 cases of 400 operations, half of them encrypted; all agree |
| `object_crashes_keep_the_quota_counters` | 115,000 crash points (110,000 in sequences of 40 operations, 5,000 of 300); counters equal a recount after each, also when all local packs are lost |

Most crash points fall between the operations, in the applier, checkpoints, garbage collection or drains: in the
largest run, 26,908 of 100,000 were inside an operation. The two tests use neither extended attributes nor files
that stay open after their removal.

Both fail when a replay leaves out the usage rows, and when a removed file stays counted. The counts are set with
`NEROFS_VFS_QUOTA_OBJ_MODEL_CASES`, `NEROFS_VFS_QUOTA_OBJ_MODEL_OPS`, `NEROFS_OBJ_QUOTA_CRASH_POINTS` and
`NEROFS_OBJ_QUOTA_CRASH_OPS`. The nightly workflow runs 20,000 crash points.

## Lab run

In a clean build directory, with a small file system and one with few inodes:

```bash
sudo mkdir -p /mnt/nerofs-small /mnt/nerofs-few
sudo mount -t tmpfs -o size=24m,mode=0777 tmpfs /mnt/nerofs-small
sudo mount -t tmpfs -o size=1g,nr_inodes=2000,mode=0777 tmpfs /mnt/nerofs-few

cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test -p nerofs-storage --features s3 --locked
NEROFS_TEST_BACKEND=uring cargo test -p nerofs-storage --features io-uring --locked
NEROFS_VFS_IO_BACKEND=uring cargo test -p nerofs-vfs --features io-uring --lib vfs::tests::real --locked
for s in scripts/check-*.sh; do bash "$s" || echo "FAILED $s"; done
cargo deny check && (cd fuzz && cargo deny check)

L="cargo test --release --locked -p nerofs-vfs --lib"
Q=vfs::tests::wp25a_limits
NEROFS_VFS_SMALL_FS_DIR=/mnt/nerofs-small NEROFS_VFS_FEW_FILES_DIR=/mnt/nerofs-few \
  $L -- --nocapture --test-threads=1 a_full_file_system each_store_may removed_metadata large_rows_in
NEROFS_VFS_QUOTA_CRASH_POINTS=10000 $L -- --nocapture --exact $Q::quota_recount_after_crash_t_c1
NEROFS_VFS_QUOTA_ADMIN_ROUNDS=500 $L -- --nocapture --exact $Q::quota_admin_crash_points
NEROFS_VFS_QUOTA_MODEL_CASES=10000 NEROFS_VFS_QUOTA_MODEL_OPS=400 \
  $L -- --nocapture --exact $Q::random_operations_under_limits_agree_with_the_model
NEROFS_VFS_QUOTA_OBJ_MODEL_CASES=10000 NEROFS_VFS_QUOTA_OBJ_MODEL_OPS=400 \
  $L -- --nocapture --exact $Q::random_operations_under_limits_agree_with_the_model_on_objects
NEROFS_OBJ_QUOTA_CRASH_POINTS=100000 \
  $L -- --nocapture --exact vfs::tests::object_crash::object_crashes_keep_the_quota_counters
# On ext4: a directory on the disk to test.
NEROFS_VFS_KILL_DIR="$HOME/kill" NEROFS_VFS_KILL_ITERS=1000 \
  $L -- --nocapture --exact vfs::tests::real::quota_sigkill
NEROFS_GC_SIGKILL_BASE="$HOME/kill" cargo test --release --locked -p nerofs-vfs --test gc_sigkill -- \
  --ignored --nocapture --exact quota_gc_sigkill_1000_cycles_on_ext4

cd fuzz
for t in quota_record vfs_record_v2_decode schema_v2_value; do
  cargo +nightly-2026-11-28 fuzz run $t -- -max_total_time=600
done
```

Create `$HOME/kill` first. Keep the output of every command in a log that starts with the commit. The small file systems must be empty before each run and are empty after it.
Unmount both at the end. Three server tests failed in an earlier container only, so look at them:
`nfs_listeners_open_the_datasets_and_close_them_on_sigterm`,
`the_default_configuration_serves_nothing_and_exits_zero_on_sigterm`,
`the_listening_socket_counter_sees_a_real_listener`.
