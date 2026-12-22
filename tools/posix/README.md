# pjdfstest over NFSv3

Runs [pjdfstest](https://github.com/pjd/pjdfstest) (238 files, 8,798 checks) through the Linux NFS
client against `nerofs-server`, and gives **every** failed check a cause. Runs every night in
`.github/workflows/nightly.yml` (job `posix`), which keeps the raw TAP files as an artifact.

`pjdfstest.sh` makes four runs:

| | Suite as it is (`full`) | Regular files instead of fifos, devices and sockets (`supported`) |
|---|---|---|
| `nerofs-server`, `root_squash = false` | `nerofs-full` | `nerofs-supported` |
| Linux kernel NFS server (`control`) | `control-full` | `control-supported` |

- The **control** separates a limit of NFSv3 or of the Linux client from a fault of NeroFS: the same
  check, failing with the same answer on the kernel's own server, is not ours.
- The **supported** variant exists because NeroFS refuses NFSv3 `MKNOD` (R-MB2-17). One refused
  `mkfifo` makes the later checks on that name fail too, and a real bug could hide among them. In `supported` nothing depends on such a node, and a refusal
  explains nothing.

`classify.py` names the cause of each failure (`control`, `refused`, `cascade`,
`indirect`, `known`; see its header) and exits
with 1 if one has none. `known-failures.txt` lists the checks explained by hand; an entry that is no
longer needed fails the run.

```bash
sudo bash tools/posix/pjdfstest.sh target/release/nerofs-server ~/pjdfstest /mnt/pjdfstest
python3 tools/posix/classify.py /mnt/pjdfstest/tap --known tools/posix/known-failures.txt --list
```
