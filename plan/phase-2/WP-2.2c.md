# WP-2.2c — Object mode, encryption, S3 copies and profiles in the server

- Step: 2.2 (`plan/phase-2/PHASE-2-PLAN.md` §2.2)
- Tags: `integrity`, `security`
- Gates: G1, G2 (independent security and integrity review), G3, **G4**
- Depends on: WP-2.1a, WP-2.1b, WP-2.1c, WP-2.2a, WP-2.2b, WP-2.4b
- Rules bound here: `Q2-07`, `Q2-12`, `Q2-13`, `Q2-17`, `INV-5`, `INV-6`, `R-1.1-3`, `ADR-0014` D1/D2/D7, `TM-CR-05`, `TM-CR-08`,
  `TM-CX-02`, `TM-CX-03`
- Status: **Experimental**. Merged on 2026-12-23 (PR 60, `b7e6c67`) after the G2 reviews and the lab
  (`reports/reviews/wp-2.2c-g2.md`). Object mode is not offered before the change for small writes.

## 1. Goal

Let an administrator switch on, from the configuration file, what earlier work packages built as
libraries: Virtual Object Mode, encryption at rest, a second copy of file data in S3, scheduled garbage
collection and the name profiles. The default stays an unencrypted native dataset with the
`posix` profile.

Out of scope: `remote-durable` acknowledgement, eviction of local data, key rotation, crypto-erase, dataset
removal, quotas, scrub.

## 2. Decisions

1. **The configuration keys are additive to schema 2.** `[[key_holder]]`, `[[s3]]` and new `[[dataset]]`
   keys. A file without them means what it meant before. Object-mode keys on a native dataset are errors.
2. **A marker file pins the mode.** The format record does not say which data plane wrote the data.
   `metadata_dir/data-plane` exists only for object mode, and `data_dir/.nerofs-dataset` names the mode too, so
   either directory alone is enough to refuse the other mode.
3. **Keys are created only for a dataset that never held data:** no format record and an empty
   journal directory. An interrupted first start is repeated with a new dataset id, because the directories may be a
   copy of a dataset that went on elsewhere. Its first keys are set aside, not destroyed. Only a key that
   was created and could not be used is deleted again in the same start. For any other
   dataset a missing key stops the start and nothing is created.
4. **Secrets exist only as files.** The configuration names them. They are read after checks of owner, mode,
   type and directory, and no message repeats their content. The root key may not lie in a dataset or in
   the key holder directory.
5. **The remote target is pinned.** `metadata_dir/remote-target` holds the endpoint, bucket and prefix.
   Another target, or none, stops the start: the catalog must not vouch for objects that are elsewhere.
6. **Plaintext goes to S3 only by opt-in** (`allow_unencrypted_s3 = true`). The configuration checks it,
   and `Vfs::open` checks it again.
7. **Space is admitted before a write is acknowledged (WP-2.5a).** The object plane stores data after the
   acknowledgement, so the admission counts data, journal and metadata first, and the tier always takes what was
   acknowledged. This replaced the interim reserve of the server.
8. **One maintenance thread per object dataset** uploads and collects. A failure, also a panic, ends one attempt; it is
   logged and retried. If a panic leaves a lock of the write path poisoned, the next change fails the dataset. An S3 error never fails the dataset; a local I/O error in a step that changes
   the dataset still does. Uploads run in batches and make way for a due collection. Datasets that
   share a store take turns, in the order they asked; local space is freed without waiting for a turn.
9. **Acknowledgements stay `local-durable`.** An S3 outage must not stop local service.

## 3. Acceptance criteria

None is met until its evidence is linked here.

1. Configuration rules have tests, and `config/nerofs.example.toml` still decodes to the defaults.
2. Server tests over NFSv3 on encrypted and unencrypted object datasets: write, read back, restart, compare.
3. A changed mode, encryption switch, profile, S3 target, root key or lost key store is refused, and
   leaves the dataset unchanged.
4. Raw scan of all dataset directories and the bucket of an encrypted dataset finds no marker content and no
   marker name.
5. Filling a dataset to its limit gives "no space", never a failed dataset, also with small overwrites and after
   `SIGKILL`; it works again after a deletion and a collection, and after a higher limit.
6. S3 outage and recovery during writes and during a collection: no acknowledged data is lost, and the
   copy catches up.
7. `SIGKILL` loop on the lab VM with uploads and collections active, and at every step of the first
   start of an encrypted dataset (G4).
8. Restore of a backup made as in `docs/USER_GUIDE.md` 13.4, with a file-by-file comparison.
9. Measured: length of the write pause during collection, start time against stored data, and speed. (Pause: first
   figure in `docs/USER_GUIDE.md` 13.7; large datasets are open.)
10. G2 review completed and all Critical and Important findings fixed.

## 4. Known limits

- Writers wait while a collection checks and removes a group of packs. The check reads every manifest in memory,
  so it grows with the dataset. Copies and uploads no longer hold writers.
- Every start reads all local packs.
- A file may have 2^20 extents. Its list takes about 90 MB of memory at that size and is loaded again at the start. A
  checkpoint writes the whole list of each changed file; the admission charges that before the write is
  acknowledged, so a small metadata disk refuses writes to such files early. Small writes are joined
  (`STORAGE_ENGINE_DESIGN.md`, "Carve pass"), so mostly files with very many holes get there.
- Metadata restored over newer data makes the newer packs look unused. Documented (`gc_interval_secs = 0` after a restore), not
  detected.
- The support of the store for a conditional `PUT` is assumed, not tested at the start.
- One pass over the listing of the store has a limit of entries and of requests, not of time: a store that answers slowly, but in
  time for each request, holds up the collection and the uploads of the datasets that share it.
- A preserved row of a snapshot that cannot be read stops every collection of that dataset and holds back
  `remote-durable`, until no snapshot needs that row (`WP-2.5c` §8).
- The lookup of the OpenBao host name has no time limit of its own, only the resolver's.
- A small overwrite stores its 64 KiB block again. The old bytes stay in their chunk until the file uses less than half of
  it and it is collected.
- A checkpoint that needs a chunk which is only in the store may wait for the store, and writers with it. So may
  a read of a file that has unapplied writes and whose chunks are only in the store.
- During a rewrite the new pack counts as used beside the old ones, so a nearly full dataset may refuse a write for
  that time.
- A pack whose header, index or footer is damaged stops the start of the dataset (WP-2.5b).
- A remote pack with a chunk that has no readable copy anywhere is tried again by every collection, and the readable
  chunks of its group are uploaded for nothing each time.
- A damaged pack is not compacted and not repaired (WP-2.5b). Its readable chunks are uploaded in new packs.
- Failing background work is in the log only, not in the health check or the metrics.
- `nerofs-backup` refuses these datasets.
- Reconcile trusts the listing of the store to be complete and in key order; a store that lists out of order makes it
  fail, not delete.
- The S3 client library keeps copies of the credentials in memory that are not wiped (`TM-CR-05`).
- S3 copies do not free local space, and metadata has no copy in the store. The bucket alone cannot be restored.
- After an upload the size and footer of the object are checked, not its whole content (WP-2.5b).
- Two servers with the same dataset id must not share a bucket. This is a documented rule, not a check.
- `check` does not open datasets, so it does not find a changed mode, profile or target.
- Keys cannot be rotated or moved to another holder.
- Shutdown may wait for one S3 request and for the local part of a running collection.
