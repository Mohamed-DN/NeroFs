# Where writers wait: steps for the lab

Question: on 27 and 28 December the longest wait of a writer on encrypted data was 5 to 8 s and did not
change. In the cloud one cause was found: the count of free space did not forget what was stored, took
the disk for full and made one writer store everything while all others waited. Is it the same here?

Time: about 15 minutes of runs plus two release builds. Do it with nothing else running on the VM.
Needs about 30 GB free on the disk of the run; note `df -B1` of that disk before every run.

1. Two clean worktrees, `base` = main before the pull request and `fix` = its head. In the root of each:
   `python3 tools/bench/writer-waits/instrument.py`
   (it stops with an assertion if the code has moved: the script then needs the new places).
   Build each with its own CARGO_TARGET_DIR:
   `cargo build --release -p nerofs-vfs --example vfs_bench --features test-util --locked`
   NEVER commit or install these builds.
2. One empty directory with `j`, `m`, `d` inside, for each build its own. For each build:
   `A="--store object-enc --journal DIR/j --meta DIR/m --data DIR/d --size-mib 4096"`
   `vfs_bench large-prepare $A`
   three times, base and fix in turn:
   `WAIT_US=100000 vfs_bench busy-read $A --secs 60 --threads 4 --run N > OUT.csv 2> OUT.waits`
   then `python3 tools/bench/writer-waits/report.py OUT.waits 3 > OUT.txt`.
   
3. Read: in the row `busy-write-4k` of the CSV column 10 is writes/s, column 15 the longest wait in us.
   In OUT.txt the line `room: store everything and count anew` is the cause found in the cloud. If it is
   missing in `base` and the waits are long all the same, the stages under "Write of ..." name the other one.
4. Save CSV, .waits, .txt and the df output as one tar, scrub it (tools/bench/scrub.sh) before a commit, and delete the
   directories of the runs.

The other two changes of the pull request, before and after, on the datasets of the reference benchmark:
opening after a kill (`recovery-object`: engine open was 13.40 s, open and replay 31.97 s) and creating
with 32 threads (`small-object`, 0.658 of unencrypted). Three rounds each, alternated.
