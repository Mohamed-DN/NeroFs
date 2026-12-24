# Review: small writes in the object data plane

Object data plane only. In the server, object mode is Experimental.

**Problem.** Each edit stored the whole chunk it touched again, so a 4 KiB overwrite stored about 1 MiB,
and every edit walked the whole manifest.

**Change.** A checkpoint folds all edits of a file and stores every new byte once, with the rest of its
64 KiB block. The rest of an old chunk stays a slice of it until the file uses less than half of it.
The rules are in `STORAGE_ENGINE_DESIGN.md` ("Carve pass" and "Known limits of object mode").

**Independent review:** six rounds before the encryption and S3 work was on main, and one on the result of the rebase (I-7). No round found wrong bytes, a lost chunk or a key
error, in random edits with collections, damaged and remote chunks and crashes. All Important findings
were about space, each reproduced by the reviewer and then fixed.

| # | Finding | Answer |
|---|---|---|
| I-1 | Blocks grew with the logical size of a file, so a thin 4 TiB file filled a small tier | They grow with the data and the number of pieces |
| I-2 | Above 7/8 full, old chunks were no longer given up, so overwrites filled the tier for good | Giving up goes on there, and starts earlier |
| I-3 | One small edit could then take the room of the writes after it | In a nearly full tier, at most 1 MiB and four times the new bytes per file and checkpoint |
| I-4 | The framing of new pieces was not counted | Counted, with a margin for other files |
| I-5 | Punches cost nothing at admission, but cut admitted writes into pieces | Counted, never refused |
| I-6 | The room on the host did not include the pack still in memory | Taken off |
| I-7 | With many acknowledged writes waiting on a nearly full disk, a checkpoint used their room for optional bytes; the dataset turned read-only until space was freed. No data was lost | The checkpoint leaves room for waiting changes, for copies of packs and for `min_free_bytes`, and takes at most half of the rest. Admission sees what a checkpoint is about to write |
| I-8 | On a nearly full disk, a checkpoint cut short after its packs were written could leave a dataset that did not open until space was freed. The next open planned the edits otherwise, so it stored them again beside those packs. No data was lost | Optional bytes are written only if the edits also fit a second time |
| I-9 | The same could still happen when small writes beside the interrupted edits were waiting, because these change how the edits are cut, and in encrypted datasets, which seal chunks anew each time | Admission counts new chunks twice on the host until everything is settled |
| I-10 | On a small disk, many random overwrites between two collections filled the last free space with chunks that were used in part. A collection then had no room for its copies, and writes were refused for good | Writes, and what a checkpoint stores beyond them, leave room to collections: one sixteenth of the tier and of the disk, at least 20 MiB (or an eighth), at most 64 MiB |
| I-11 | With 47 to 68% of live data the same end was still reached: every pack was used to more than half, so no collection touched it, and full stores take no edits that would give up old chunks | In a nearly full store a collection empties the least used packs, below 7/8, and has files write anew what they use of partly used chunks |
| I-12 | That cleaning chose files of a domain whose keys were already destroyed and that was not purged yet, and the dataset turned read-only | Such files are left alone |
| I-13 | Where an equal file still used a chunk whole, the cleaning stored parts of it a second time and freed nothing | Such chunks are left alone, and the cleaning stops once a round does not reduce what is stored |

The Minor findings are fixed, except that a tier nearly full of live data (above about three quarters) still
fills up under small overwrites; writes are then refused (`NoSpace`) and the dataset stays usable. This is a known limit in
the design document. When the tier or its disk is full, a trim forces checkpoints: in the largest case
the reviewer ran (130 000 punches in 1 GiB) it took 42 s instead of 22 s.

In the last round the reviewer ran readers, a writer, checkpoints, drain and collections together against a
simulated remote: 539 674 reads checked, 2 634 collections, no wrong block. It also found that a punch in a
file with a long list of chunks was refused for want of room for data; it is now refused only if that
list has no room.

The fix of I-7 was checked on simulated disks of 512 MiB to 8 GiB: 45 of 45 runs with an applier thread and
default options kept the reserve, and all datasets opened again with the right bytes. Those runs had no
crash; a later round found I-8 that way. Two minor findings of that check are fixed too: a dataset that
only ever reached the checkpoint at the end of a recovery never gave up old chunks, and one test did not
show what it needs. One stays: a write is admitted shortly before the checkpoint can see it. That is one
record at most, which the reserve covers.

**Residual:** the room of I-8 and I-9 covers one interrupted checkpoint. If the checkpoint of the next open is cut
short as well, on a disk that is still nearly full, the dataset may not open until space is freed. Nothing is lost.

**Known, Minor:** with a `min_free_bytes` of about the reserve plus the room of collections or more, on a disk that
runs full, the cleaning of I-11 finds no room: admission takes the larger of `min_free_bytes` and the reserve, the
cleaning takes both. The server does not set this option.

**Already so before this change:** until the next checkpoint, new bytes that lie over a damaged chunk are
not readable (`Corrupt`), although they are kept.

**Not covered:** a real disk or S3 store.
