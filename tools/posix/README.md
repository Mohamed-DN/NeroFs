# pjdfstest over NFSv3

Runs [pjdfstest](https://github.com/pjd/pjdfstest) (238 files, 8,798 checks) through the Linux NFS
client against `nerofs-server`, and gives **every** failed check a cause. Runs every night in
`.github/workflows/nightly.yml` (job `posix`), which keeps the raw TAP files as an artifact.

`pjdfstest.sh` makes five runs:

| | Suite as it is (`full`) | Regular files instead of fifos, devices and sockets (`supported`) |
|---|---|---|
| `nerofs-server`, `root_squash = false` | `nerofs-full` | `nerofs-supported` |
| Linux kernel NFS server (`control`) | `control-full` | `control-supported` |
| The same, but it refuses those nodes too (`refuse-mknod.c`) | `refusing-full` | |

- The **control** separates a limit of NFSv3 or of the Linux client from a fault of NeroFS: the same
  check, failing with the same answer on the kernel's own server, is not ours.
- The **refusing** control answers the question "is this failure only a consequence of the refused
  node?" by experiment: the check must fail with the same answer on the kernel's server when that
  one refuses the node too.
- The **supported** variant exists because NeroFS refuses NFSv3 `MKNOD` (R-MB2-17). One refused
  `mkfifo` makes the later checks on that name fail too, and a real bug could hide among
  them. In `supported` nothing depends on such a node, and a refusal explains nothing.

`classify.py` names the cause of each failure (`control`, `refused`, `follows`, `known`; see its
header) and exits with 1 if one has none. `known-failures.txt` lists the checks explained by hand; an entry that is no
longer needed fails the run.

The kernel server must honour the supplementary groups that a client sends, as NeroFS does. Debian
and Ubuntu turn that off (`manage-gids=y`): set `manage-gids=n` under `[mountd]` in
`/etc/nfs.conf.d/` and restart `nfs-server`, or the control refuses four chowns that NeroFS accepts.

```bash
sudo bash tools/posix/pjdfstest.sh target/release/nerofs-server ~/pjdfstest /mnt/pjdfstest
python3 tools/posix/classify.py /mnt/pjdfstest/tap --known tools/posix/known-failures.txt --list
```
