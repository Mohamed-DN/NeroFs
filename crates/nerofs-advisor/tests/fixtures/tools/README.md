# Real fio and iperf3 output

Captured on the lab VM (Debian 13, fio 3.39, iperf3 from the Debian archive) and scrubbed: the
home path became `/home/<user>/scratch`, the host name `<host>` and the loopback addresses `<ip>`.
Nothing else was edited.

- `fio-randread.json`: `fio --name=rand-read-4k --directory=<dir> --rw=randread --bs=4k --size=8m
  --numjobs=2 --runtime=2 --ioengine=psync --direct=1 --end_fsync=1 --unlink=1 --group_reporting
  --output-format=json` (the arguments `bench.fio` uses, with a small size and runtime).
- `fio-seqwrite.json`: the same with `--name=seq-write-1m --rw=write --bs=1m`.
- `iperf.json`: `iperf3 -c <loopback> -p <port> -t 2 -J` against a local `iperf3 -s -1`.

They are the evidence that the parsers in `src/probe/external.rs` read the real field layout
(R-PA1-10 called the parsers UNVERIFIED because neither tool was installed on the VM).
