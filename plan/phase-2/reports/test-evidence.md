# Phase 2 test evidence, checked again

- **Date:** 2026-12-22
- **Where:** a cloud container and GitHub-hosted runners. **None of this ran on the lab VM**, so it
  does not replace the lab gate.
- **Code:** the crash sweeps ran on 6b7c9f2 (`main` 2b89d8f plus the damage fixes of
  `claude/project-thread-pry134`, 8045b0e); pjdfstest on 25f68d5, which also has `main` 7cb874c. The
  new T-C5 fails without the damage fixes. With their final version (f8302cd) a drain stores the
  data under another pack id when a partial object is in the way; T-C5 checks that behaviour now.

Some Phase 2 tests proved less than their report said. This lists what each one did, and what
replaces it. No threshold was lowered.

## What the old tests did

| Evidence | Reported | What the test did |
|---|---|---|
| `T-C2` `gc_sigkill` | 1,000 kills during GC and compaction | Instrumented, three runs of 1,000 cycles: the child reached GC in 129, 90 and 74 of them. Any failure of the child counted as a kill; one file was checked, every tenth cycle |
| `T-C1` GC crash points | 10,000 crash points | Every crash came after `run_gc` had returned |
| `T-P5` | 10,000 sequences | One sequence of 10,000 operations |
| `T-C5` remote faults | drains under faults and crashes | After iteration 6 every drain failed (4,110 `Corrupt`), and the test passed. Data was never read back with the local packs lost |
| `s3_lab` | 100 `SIGKILL` drain cycles | The child killed itself after a verified upload, on odd cycles only; even cycles exited normally |
| pjdfstest | 3,595 failures, no real bug | Ten files were looked at |

## What runs now

| Harness | Property | Largest run | Result |
|---|---|---|---|
| `gc_crash_at_every_io_call` | the n-th mutating I/O call of a GC pass fails, for every n, then kill or power loss | GitHub, 148,000 crashes inside `run_gc` | PASS |
| `drain_crash_at_every_io_call` | the same for `drain_remote` | GitHub, 115,584 crashes | PASS |
| `object_model_crash_sweep` | random operations against the reference model, GC and drain included, one crash each, then the state served by the remote alone | GitHub, 100,000 x 40 and 20,000 x 300 operations | PASS |
| `extended_ops_crash_at_every_io_call` | xattrs, holes, nodes, open-unlinked files, case folding | every `cargo test`, 528 crashes | PASS |
| `gc_sigkill` | real files, `SIGKILL` that counts only inside a pass, all 24 files checked after each | GitHub, 2,000 kills | PASS |
| `remote_drain_faults_and_crashes_tc5` | every injected fault is seen, every acknowledged drain is readable without local packs | 10,000 iterations: 4,062 faults, 5,539 acknowledged drains, 1,903 crashes with all local packs lost | PASS |
| `s3_lab_sigkill_during_upload` | RustFS 1.1.0, 8 MiB uploads cut by `SIGKILL` | GitHub, 100 cut uploads (38 absent, 62 complete), 148 acknowledged objects | PASS |
| `scripts/fuzz-all.sh` | all 22 targets (5 of 20 before) | GitHub, 60 s each | no crash |

Three bugs planted in the GC (the old remote pack deleted before the commit; swept packs deleted
before the commit; the directory of a compacted pack not synced) passed every old test. The new GC
sweep catches all three.

The new T-C5 also found, on its own, a defect of `main`: after the local packs are lost, a pack id is
used again and a drain acknowledges data that it did not upload. The damage-fix branch corrects it.

## pjdfstest: every failure has a cause

Rerun on a GitHub runner over an NFSv3 loopback mount, with the Linux kernel NFS server beside it as
a control (`tools/posix/README.md`). The totals equal the lab run: 238 files, 8,798 checks, 5,203
passed, 3,595 failed.

- **693** are the refusals themselves: NeroFS does not support NFSv3 `MKNOD` (R-MB2-17), so fifos,
  devices and sockets cannot be created.
- **2,900** follow from a refusal. 2,892 of them fail on the kernel server too when it is made to
  refuse the same nodes (`refuse-mknod.c`), with the same answer wherever the check prints one (a few
  only compare two times). The other 8 want the times of a directory
  to change because the node was created in it (`known-failures.txt`).
- **2** fail in the same way on the unmodified kernel server: one in `unlink/`, one in `utimensat/`.

A further 21 checks that the suite itself marks `TODO` fail on a control run too.

In a variant of the suite in which nothing depends on such a node, 3,064 checks run and only those
same 2 fail. The tests left out of it are `mkfifo/`, `mknod/`, `open/17.t` and `open/24.t`: what
NeroFS does with fifos, devices and sockets over NFS stays untested, because it does not support
them.

## Limits

- The crash sweeps use simulated stores. `gc_sigkill` uses real files but a kill, not a power cut;
  no power-cut run covers the object plane yet (`tools/crash/power-cut.sh` covers the native one).
- The S3 tests cover the client in `nerofs-storage`, not the server, which cannot use S3 yet.
