# NeroFS user guide: the NFSv3 beta

How to build NeroFS, export a dataset over NFSv3 and mount it from a Linux client, as it works
today. Section 12 lists what was checked, and on which version of the code.

**To run NeroFS as a service, with a package, backups and upgrades, follow
[`OPERATIONS.md`](OPERATIONS.md) instead.** This guide runs it by hand from a source checkout, and
explains mounting, everyday use, security and troubleshooting for both.

> **Status: beta, not production.**
>
> - **The on-disk format may still change**, without a converter. Datasets made by the mini-beta
>   branches are already refused by current builds ([upgrade policy](OPERATIONS.md#8-upgrade)). Keep
>   your real data somewhere else and treat anything you store here as a copy.
> - **Trusted networks only.** NFS here uses `AUTH_SYS`: the server believes the user id a client
>   claims. A host in a trusted zone can claim to be any user. There is no Kerberos and no TLS.
>   Binding beyond a lab network needs the owner's approval (MB-Q4); do not do it on your own.
> - **What works:** NFSv3 over TCP, all 22 procedures except `MKNOD`; MOUNT v3; an optional minimal
>   rpcbind; network zones with a deny-by-default gate; root squash; writes that are durable
>   once acknowledged (see section 10); quotas and a status command for the owner; a clean shutdown on SIGTERM.
> - **Experimental:** object mode, encryption, S3 copies and garbage collection (section 13), and names
>   that are not case-sensitive (`profile`). Off unless you configure them.
> - **What does not:** file locking (no NLM/NSM, so clients mount with `nolock`), NFSv4, SMB, WebDAV,
>   SFTP, serving files over the S3 protocol, getting files back from a snapshot, a management UI. Section 10 has the
>   full list.
> - **In the code, but not reachable from the server yet:** ACLs and extended attributes. No
>   configuration key turns them on.

## Contents

1. [Requirements](#1-requirements)
2. [Quick start](#2-quick-start)
3. [Build](#3-build)
4. [Dataset directories and permissions](#4-dataset-directories-and-permissions)
5. [Configuration](#5-configuration)
6. [Check, start, stop, logs](#6-check-start-stop-logs)
7. [Mount from Linux](#7-mount-from-linux)
8. [Windows and macOS clients (untested)](#8-windows-and-macos-clients-untested)
9. [Security notes](#9-security-notes)
10. [Known limitations](#10-known-limitations)
11. [Troubleshooting](#11-troubleshooting)
12. [What was checked](#12-what-was-checked)
13. [Encrypted datasets and S3 copies (experimental)](#13-encrypted-datasets-and-s3-copies-experimental)

## 1. Requirements

| Side | Needs |
|---|---|
| Server | Linux, x86_64 or aarch64. The Rust toolchain named in [`rust-toolchain.toml`](../rust-toolchain.toml) (1.100.1); with `rustup` installed it is fetched automatically on the first `cargo` command inside the checkout. Free disk space for the build output (`target/`). |
| Linux client | The NFS client tools (`nfs-common` on Debian and Ubuntu, `nfs-utils` on Fedora and RHEL) and root access for `mount`. It can be the same machine as the server. |
| Windows, macOS | Not tested. See section 8. |

## 2. Quick start

Server and client on one machine, listening on loopback only. About ten commands, from nothing to
a mounted share. Each step is explained in the sections that follow.

```sh
git clone https://github.com/Mohamed-DN/NeroFs.git && cd NeroFs
cargo build --release --locked -p nerofs-server

export NERO_DIR="$HOME/nerofs-demo"
mkdir -p "$NERO_DIR"/{journal,metadata,data} && chmod 700 "$NERO_DIR"/{journal,metadata,data}
cat > "$NERO_DIR/nerofs.toml" <<TOML
config_version = 2

[[zone]]
name = "local"
trusted = true
cidrs = ["127.0.0.0/8"]

[[listener]]
name = "nfs-local"
protocol = "nfs"
address = "127.0.0.1"
port = 2049
zones = ["local"]

[[dataset]]
name = "main"
journal_dir = "$NERO_DIR/journal"
metadata_dir = "$NERO_DIR/metadata"
data_dir = "$NERO_DIR/data"
root_uid = $(id -u)
root_gid = $(id -g)
root_mode = "0755"

[[export]]
name = "proj"
dataset = "main"
zones = ["local"]
TOML

./target/release/nerofs-server check --config "$NERO_DIR/nerofs.toml"
./target/release/nerofs-server serve --config "$NERO_DIR/nerofs.toml" 2> "$NERO_DIR/server.log" &
echo $! > "$NERO_DIR/server.pid"

sudo mkdir -p /mnt/nerofs
sudo mount -t nfs -o vers=3,proto=tcp,nolock,port=2049,mountport=2049 127.0.0.1:/proj /mnt/nerofs
```

Then use the share directly (section 7.3); because `root_uid` and `root_gid` were set when the
dataset was created, no `root_squash = false` or client-side `chown` is needed. To finish:

```sh
sudo umount /mnt/nerofs
kill -TERM "$(cat "$NERO_DIR/server.pid")"
```

## 3. Build

```sh
git clone https://github.com/Mohamed-DN/NeroFs.git && cd NeroFs
cargo build --release --locked -p nerofs-server
./target/release/nerofs-server --version
```

The binary is `target/release/nerofs-server`. `--locked` makes cargo use the exact versions in `Cargo.lock`.

The commands:

| Command | Effect |
|---|---|
| `nerofs-server check --config <PATH>` | Validates the configuration file and exits. `0` valid, `1` invalid. |
| `nerofs-server serve --config <PATH>` | Opens the datasets, binds the listeners and serves until SIGTERM or SIGINT. |
| `nerofs-server keygen --out <PATH>` | Creates the root key file for encrypted datasets (section 13). |
| `nerofs-server switch-profile --config <PATH> --dataset <NAME> --to <PROFILE>` | Changes the file name rules of a dataset while the server is stopped ([`CONFIGURATION.md`](CONFIGURATION.md)). |
| `nerofs-server verify-copy --config <PATH>` | Checks that every file in a restored copy of a dataset has its data; used by `nerofs-backup drill`. Refuses a configuration with a listener, because it changes what it opens. |

A bare `nerofs-server --config <PATH>` is refused with exit status 2: only `serve` starts a
network service.

## 4. Dataset directories and permissions

A dataset is three directories that the server owns completely:

| Directory | Holds |
|---|---|
| `journal_dir` | the write-ahead journal |
| `metadata_dir` | the metadata database, `dataset-id` and `nfs-handle-keys` |
| `data_dir` | file contents: one host file per file, or pack files in object mode (section 13) |

Rules, all enforced at `serve`:

- The three paths are **absolute**, contain no `..`, and are **separate**: none may equal or sit
  inside another.
- Each directory must be **mode 700** (no group or other write permission is the stated rule;
  `775` is refused, `700` works) and owned by the user that runs the server. Use a dedicated
  directory tree that nothing else writes to.
- The `metadata_dir` file system must support hard links (some network file systems do not).
- Put them on a local file system. Each one is created with mode 700 if it does not exist, but
  create them yourself so the permissions are what you intended:

```sh
export NERO_DIR="$HOME/nerofs-demo"      # any absolute path you own, for example /srv/nerofs
mkdir -p "$NERO_DIR"/{journal,metadata,data}
chmod 700 "$NERO_DIR"/{journal,metadata,data}
```

`nerofs-server check` checks the dataset directories with the same rules as `serve` (mode, owner,
separation) and validates `dataset-id` and `nfs-handle-keys` when they already exist. A directory
of a new dataset that does not exist yet is reported as `will be created`, not as an error.

On the first start the server adds two small files to `metadata_dir`, both mode 600:
`dataset-id` (the dataset's identity) and `nfs-handle-keys` (the key that signs NFS file
handles). Section 9 explains why they matter.

## 5. Configuration

One TOML file. The complete reference, with every key and every rule, is
[`CONFIGURATION.md`](CONFIGURATION.md); this guide does not repeat it. Unknown keys are errors,
and `config_version = 2` is required.

A minimal file for a single machine (this is what the quick start writes):

```toml
config_version = 2

[[zone]]                       # who may connect: peers whose address is in these networks
name = "local"
trusted = true                 # NFS listeners accept trusted zones only
cidrs = ["127.0.0.0/8"]

[[listener]]                   # where the server listens
name = "nfs-local"
protocol = "nfs"               # MOUNT v3 and NFSv3
address = "127.0.0.1"          # there is no default; 0.0.0.0 must be written on purpose
port = 2049
zones = ["local"]              # the zones this listener talks to

[[dataset]]                    # where the data lives (section 4)
name = "main"
journal_dir = "/srv/nerofs/journal"
metadata_dir = "/srv/nerofs/metadata"
data_dir = "/srv/nerofs/data"
root_uid = 1000                # applied once on creation; ignored afterwards
root_gid = 1000
root_mode = "0755"

[[export]]                     # what a client can mount
name = "proj"                  # clients mount /proj
dataset = "main"
zones = ["local"]              # trusted zones that may see and mount it
```

How the pieces fit: a connection is served only if its peer address falls in a zone listed on the
listener it reached. An export is visible only to the zones listed on it. A peer in any other
zone is closed before a single byte is read, and a mount of an export it may not see is answered
exactly like a mount of one that does not exist.

Serving a real LAN instead of loopback means a zone for that network, a listener address on it,
and nothing else changed. With documentation addresses:

```toml
[[zone]]
name = "lan"
trusted = true
cidrs = ["192.0.2.0/24"]       # the network of the clients; host bits must be zero

[[listener]]
name = "nfs-lan"
protocol = "nfs"
address = "192.0.2.10"         # the server's own address on that network
port = 2049
zones = ["lan"]
```

Read section 9 before you do this.

The export root: a client can mount exactly `/<export name>`; sub-directory mounts are refused.
To offer a directory inside the dataset, set `path = "/some/dir"` on the export (the directory must
already exist). `root_squash`, `anon_uid` and `anon_gid` are explained in section 9.

## 6. Check, start, stop, logs

Check the file (exit status 0 means valid, 1 means it was refused, with the line and column when
there is one):

```sh
./target/release/nerofs-server check --config "$NERO_DIR/nerofs.toml"
# <path>: configuration is valid
```

Start it. The server runs in the foreground and writes its log to standard error, so redirect it
to keep a log, and keep the process id to stop it later:

```sh
./target/release/nerofs-server serve --config "$NERO_DIR/nerofs.toml" 2> "$NERO_DIR/server.log" &
echo $! > "$NERO_DIR/server.pid"
```

A healthy start logs these lines (the dataset id is random):

```text
INFO nerofs_server: nerofs-server starting version="0.0.0" config=...
INFO nerofs_server::datasets: dataset opened dataset=main id=...
INFO nerofs_server::server: listening listener=nfs-local protocol=nfs address=127.0.0.1:2049 zones=["local"] ...
INFO nerofs_server: nerofs-server ready listeners=1
```

`serve` exits with status 1 and an `ERROR` line if it cannot start (a directory mode, a port in
use, a bad config). Section 11 lists the messages.

Stop it with SIGTERM (or Ctrl-C if it runs in a terminal). Unmount the clients first (section
7.4). The server stops accepting, finishes in-flight requests (up to 30 seconds), syncs the
journal and exits with status 0:

```sh
kill -TERM "$(cat "$NERO_DIR/server.pid")"
tail -3 "$NERO_DIR/server.log"
# INFO nerofs_server: SIGTERM received
# INFO nerofs_server::server: listener stopped, draining listener=nfs-local in_flight=0
# INFO nerofs_server: nerofs-server stopped aborted=0
```

Logs:

- Where: standard error only. There is no log file option; use shell redirection or your service
  manager.
- Level and format: `[log] level = "info"` (`error`, `warn`, `info`, `debug`, `trace`) and
  `format = "text"` or `"json"` (one object per line).
- Audit lines: every connection decision and every mount is logged with target `audit`, always at
  `info` and above whatever `level` says. For example:

```text
INFO audit: zone classification event="zone_classified" listener=nfs-local peer=127.0.0.1 zone=local trusted=true decision="allow"
INFO audit: mount event="mount" listener=nfs-local peer=127.0.0.1 zone=local export=/proj decision="allow" uid=65534 gid=65534
WARN audit: mount refused event="mount" ... export=/nope decision="deny" reason="no_such_export"
WARN audit: zone classification ... zone=unknown trusted=false decision="deny" reason="unknown_zone"
```

  When a client cannot mount, `grep audit "$NERO_DIR/server.log"` usually says why.

## 7. Mount from Linux

### 7.1 The mount command

NeroFS serves NFS version 3 over TCP, without file locking. The options that matter:

| Option | Why |
|---|---|
| `vers=3,proto=tcp` | The only version and transport served. |
| `nolock` | NeroFS has no NLM/NSM. Without it the mount can still succeed on some clients, but locking calls will not work, and the mount helper starts `rpc-statd` and `rpcbind` on the client (observed on the check VM). |
| `port=2049,mountport=2049` | NFS and MOUNT share one port. Needed unless the server also runs the rpcbind listener on port 111 (below). |

```sh
sudo mkdir -p /mnt/nerofs
sudo mount -t nfs -o vers=3,proto=tcp,nolock,port=2049,mountport=2049 127.0.0.1:/proj /mnt/nerofs
mount | grep nerofs
```

For a remote server use its address in place of `127.0.0.1` (for example `nas.example:/proj`).
The export name after the colon is the one from `[[export]]`; `/proj/sub` and other paths are
refused.

**Standard ports 111/2049 or a custom port.**

- A custom port (any `port` in the listener, for example `20490`): pass the same number as both
  `port=` and `mountport=`. No rpcbind is needed. This is the tested path.
- `2049` is above 1023, so the server binds it as an ordinary user on Linux with default settings
  (tested). Another NFS server on the same machine (`nfs-kernel-server`) would hold it.
- Port `111` is privileged. A listener with `protocol = "rpcbind"` on port 111 (same zones as the
  NFS listener) lets clients that look up ports through rpcbind mount without `port=` and
  `mountport=`, and lets `showmount -e` work. Binding 111 needs root or a capability, and the
  system rpcbind must not already hold it. This was **not tested**; the rpcbind listener is TCP
  only and answers only the lookups of this server's own NFS listener.

### 7.2 First use: root owner and mode

A new dataset's root directory is initialized once from `root_uid`, `root_gid` (default `0`) and
`root_mode` (default `"0755"`, octal permission bits only) on `[[dataset]]`. Changing those fields
after the dataset already exists is ignored and logged at `warn`. Set `root_uid` and `root_gid` to
your user's ids when creating the dataset (as the quick start does) so you can write immediately
with `root_squash = true` (the default) and without a client-side `chown`.

If a dataset was already created with the default owner (`0:0`), you can hand it over once by
temporarily setting `root_squash = false` on the export, mounting, running
`sudo chown "$(id -u):$(id -g)" /mnt/nerofs`, unmounting, removing `root_squash = false`, and
starting the server again.

### 7.3 Everyday use

On the mounted directory the usual tools work as they do on a local disk:

```sh
cd /mnt/nerofs
echo hello > a.txt && cat a.txt           # create, write, read
mv a.txt b.txt                            # rename
ln b.txt hard.txt                         # hard link (link count 2 in `ls -l`)
ln -s b.txt soft.txt && readlink soft.txt # symbolic link; the target is stored, never followed by the server
chmod 640 b.txt && ls -l b.txt            # change mode
mkdir -p dir/sub && ls dir                # directories
rm hard.txt soft.txt && rmdir dir/sub dir # remove

dd if=/dev/urandom of=/tmp/big.bin bs=1M count=256
cp /tmp/big.bin big.bin && cmp /tmp/big.bin big.bin && echo identical
rm big.bin /tmp/big.bin
```

Files you create are owned by your client-side uid and gid, because that is what the client
sends. Changing the owner needs uid 0 on the client and `root_squash = false`.

### 7.4 Unmount

```sh
sudo umount /mnt/nerofs
```

Unmount before stopping the server. A default (`hard`) NFS mount whose server disappears makes
programs that touch it wait until the server returns.

### 7.5 Mount at boot: `/etc/fstab` (not yet tested)

```text
# not yet tested
nas.example:/proj  /mnt/nerofs  nfs  vers=3,proto=tcp,nolock,port=2049,mountport=2049,_netdev,nofail  0  0
```

## 8. Windows and macOS clients (untested)

**Nothing in this section has been run.**
The commands show what is expected to work; please report what you see.

Both need the server's standard ports, since neither client takes a custom port the way Linux
does: an `nfs` listener on 2049 and an `rpcbind` listener on 111 (section 7.1).

Windows (Pro, Enterprise or Server). Enable the "Client for NFS" feature, then in a command
prompt:

```bat
mount -o anon \\nas.example\proj Z:
```

`-o anon` asks for anonymous access, which this server maps to the export's `anon_uid` and
`anon_gid` (default 65534). Windows has no built-in way to send the Unix uid of a user, so expect
files to belong to that anonymous user.

macOS:

```sh
sudo mkdir -p /Volumes/nerofs
sudo mount -t nfs -o vers=3,resvport nas.example:/proj /Volumes/nerofs
```

`resvport` makes the client use a reserved source port. NeroFS requires one unless the export sets
`require_reserved_port = false`; without it the mount is refused with "access denied". If macOS complains about locking, add `nolocks`.

## 9. Security notes

- **Zones and exports are the only gate.** Nothing is reachable until an address is in a `trusted`
  zone, that zone is on a listener, and (for a mount) on an export. Everything else is closed
  before a byte is read. Membership never grants access to files: ordinary mode bits are checked
  on every operation.
- **Nothing is encrypted unless you turn it on.** Files, names and user ids cross the network as plain text without
  [NFS over TLS](OPERATIONS.md#518-nfs-over-tls), and data, metadata and journal are plain text on disk. Use a network you trust and, against a stolen disk,
  an encrypted file system under the data directories.
- **`AUTH_SYS` trusts the client.** The server cannot tell a real uid 1000 from a forged one. Any
  host in a trusted zone can read and change any file its claimed uid is allowed to. Make trusted
  zones only networks you fully control, and do not add `0.0.0.0/0` or a network that guests or
  untrusted devices share. The server refuses a trusted zone containing `/0` or the link-local
  ranges.
- **Root squash** (`root_squash = true`, the default). A client's uid 0 and gid 0 become
  `anon_uid` and `anon_gid` (default 65534). The anonymous user is never root; `0` is refused for
  both. Turn squash off only for a first-run `chown` (section 7.2) or a network where every root
  client is yours.
- **The handle key file.** `<metadata_dir>/nfs-handle-keys` holds the key that signs file handles,
  so a client cannot invent a handle for a file it has not been given. It is created with mode
  600, must stay mode 600 and owned by the server user, and must not be a symlink; otherwise the
  server refuses to start. Never share it. If it is lost, the server makes a new one, existing
  handles are refused and clients must remount. After going back to a backup that is intended: `nerofs-backup restore` leaves
  the file out, because an old handle could reach a different file (`OPERATIONS.md`, section 7).
  To rotate, add a new line `<id 1-255> <64 hex digits>` at the top and keep the old lines until
  clients remount.
- **Keep the server off untrusted networks.** Do not bind `0.0.0.0` on a machine with a public
  interface, do not port-forward 2049 or 111, and do not put it on the internet. Binding beyond
  the lab network is outside what this beta supports and needs the project owner's approval.
- **Renaming an export** (changing its `name`) makes the old handles stale; reusing an old name
  makes them valid again under the new export's rules. Rename deliberately.

Background: [`THREAT_MODEL.md`](THREAT_MODEL.md), [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md).

## 10. Known limitations

The authoritative list is in [`PROTOCOL_COMPATIBILITY.md`](PROTOCOL_COMPATIBILITY.md), section
1.2.0. In short:

- **No locking.** No NLM or NSM; mount with `nolock`. Programs that need `flock` or `fcntl`
  locks across clients will not get them.
- **NFSv3 over TCP only.** No NFSv2, NFSv4, UDP, Kerberos, NFS over TLS or the ACL side-band.
- **`MKNOD` is refused** (no device, socket or FIFO nodes).
- **Exports are whole directories.** A client mounts `/<export name>` only, not a sub-path.
- **A full disk refuses changes that need room.** When the journal, metadata or data disk has only
  its reserve left (1/16 of the disk, at most 64 MiB), such changes answer `NFS3ERR_NOSPC`; reading
  and removing files keep working. After the metadata disk was full, some long names and links may be
  refused until the next restart. `df` shows the data disk, not the other two.
- **A failing disk stops the dataset until restart.** If the journal fails, writes answer
  `NFS3ERR_ROFS` and reads keep working; if the data disk fails, reads fail too. Another program that
  takes the last space of a disk has the same effect.
- **Write durability.** `UNSTABLE` writes are acknowledged before they reach the disk; `COMMIT`,
  `fsync` and synchronous writes make them durable. After a server restart clients resend writes
  they had not committed.
- **Old versions come back by command only.** A dataset in object mode can take snapshots by command and by schedule
  ([`[dataset.snapshots]`](CONFIGURATION.md)), and the administrator can bring one file or folder back from them; clients cannot open them. A whole dataset cannot go back yet. Quotas work: see [the command `nerofs`](OPERATIONS.md#57-the-command-nerofs). ACLs and extended
  attributes are not reachable over NFSv3.
- **With snapshots:** while one exists and the metadata disk
  is nearly full, any change can fail with "no space left on device", even deleting a file, because the
  snapshot keeps what the change replaces. Deleting a snapshot still works then and makes room, the oldest most reliably
  ([how](OPERATIONS.md#57-the-command-nerofs)).
- **Secure erase is for developers so far.** An encrypted dataset in object mode can make a directory unreadable for
  good, in every snapshot and backup too, but only through the library. Whoever offers it must know that it does not
  reach copies outside that directory. A recycle bin, such as `.nerosmb-deleted` of the SMB bridge, must lie inside the
  protected directory, or be emptied or erased with it.
- **Hard links** need a metadata file system with hard link support.
- **One process per dataset directory set;** no clustering.
- **Not encrypted by default.** A dataset without `mode = "object"` stores file contents and names
  in clear; use disk encryption on the host. Object mode has its own limits (section 13.7).
- **No format stability before the first release** ([upgrade policy](OPERATIONS.md#8-upgrade)).

## 11. Troubleshooting

Messages below were produced while checking this guide.

| What you see | Cause and fix |
|---|---|
| `check` or `serve` exits 1: `dataset "main": <dir>: the directory is writable by group or others (mode 775); run chmod go-w on it` | A dataset directory has wrong permissions. `chmod 700` all three. |
| `check` or `serve` exits 1: `<dir>/nfs-handle-keys: the file is accessible by group or others (mode 644); run chmod 600 on it` | Key file permissions. `chmod 600` it. The same rule applies to `dataset-id`. |
| `serve` exits 1: `listener "nfs-local": cannot bind 127.0.0.1:2049: Address already in use` | Another process holds the port (another NeroFS, or `nfs-kernel-server`). Stop it or change `port` and the client's `port=` and `mountport=`. |
| `check`: `listener "nfs-local" (nfs) is bound to zone "local", which is not marked trusted` | NFS needs `trusted = true` on every zone of the listener and of its exports. |
| `check`: `line 27, column 1: unknown field ...` | A misspelt key; the message lists the valid ones. |
| `nerofs-server: use serve --config <PATH> to start the server` (exit 2) | Write `serve --config <PATH>`. |
| `mount.nfs: Connection refused for 127.0.0.1:/proj` | The client looked for the MOUNT port through rpcbind on 111 and found nothing. Add `port=` and `mountport=` (section 7.1) or run the rpcbind listener. |
| `mount.nfs: Connection reset by peer` | The server closed the connection: the client's address is in no zone bound to the listener. The log shows `zone=unknown ... reason="unknown_zone"` (or `zone_not_bound`). Fix the zone's `cidrs` or the listener's `zones`. |
| `mount.nfs: mounting host:/nope failed, reason given by server: No such file or directory` | No such export, or one this client's zone may not see (the server answers the same). Log reasons: `no_such_export`, `not_an_export_path` (you asked for `/proj/sub`). |
| `Permission denied` when you create a file in a fresh mount | The root directory defaults to owner uid 0, mode 755 when `root_uid`/`root_gid` were left at `0`. Set them on creation or see section 7.2. |
| The mount works without `nolock` but `rpc-statd` and `rpcbind` start on the client | That is the mount helper reacting to a locking-enabled mount. Add `nolock`. |
| `ERROR ... dataset not opened; it is not served`, a mount fails with a server fault, or programs hang on one share only | That dataset is damaged or its disk is missing; the others are served. See [`OPERATIONS.md`](OPERATIONS.md), section 5.6. |
| Programs hang on `/mnt/nerofs` after the server stopped | `hard` mount waiting for the server. Start the server again, or `sudo umount -f /mnt/nerofs` (or `-l`). |
| `showmount -e` says `Program not registered` | There is no rpcbind listener on 111, and `showmount` needs one (section 7.1). Mounting does not. |

## 12. What was checked

This guide was checked once, by hand, on a Linux x86_64 lab VM (Rust 1.100.1), server and client on the
same machine, loopback, **against the mini-beta code (MB-2b), not against the current `main`**. The
packaged service has its own automated check ([`OPERATIONS.md`](OPERATIONS.md#10-what-was-checked)).

- Checked as written: release build, `--version`, `--help`, `nerofs-server check` on missing dirs
  (`will be created`, exit 0), bad mode `775` (refused, exit 1), and valid mode `700` (exit 0);
  `serve` with `root_uid`/`root_gid`/`root_mode` and default `root_squash = true` (no
  client-side `chown` needed); mount with section 7.1 options (`vers=3,proto=tcp,nolock`,
  `rsize=1048576,wsize=1048576`); all everyday commands of section 7.3 as an ordinary user
  (`echo`/`cat`, `mv`, `ln`, `ln -s`/`readlink`, `chmod 640`, `mkdir -p`/`ls`, `rm`/`rmdir`,
  256 MiB copy + `cmp` identical); unmount and SIGTERM shutdown (`aborted=0`).
- Observed client behavior for `chmod 0` / `chmod 0111` files: the Linux NFSv3 client denied
  `cat` (`Permission denied`) via its `ACCESS` check before issuing `READ`, because `ACCESS`
  deliberately omits `OWNER_OVERRIDE` (`R-MB2-30`). Direct NFSv3 `READ` grants `OWNER_OVERRIDE`
  and `MAY_EXEC` fallback (`R-MB2-49`, covered by `nerofs-server` integration tests).
- Not tested in this loopback run: the `rpcbind` listener on port 111, the `/etc/fstab` line,
  Windows and macOS. Two-VM LAN interop, `pjdfstest` and the crash loops were run separately
  ([evidence](../plan/phase-2/reports/mini-beta-evidence.md)).

## 13. Encrypted datasets and S3 copies (experimental)

> **Read this first.**
>
> - **These modes are EXPERIMENTAL. Keep another copy of the data.** They have not been checked on the
>   lab VM yet; section 13.8 says what was run.
> - **Lost keys mean lost data, for ever.** Without the root key (KEK), the key holder or
>   `metadata_dir/keystore`, nobody can read an encrypted dataset. There is no recovery key.
> - **The S3 bucket alone is not a backup you can restore from.** File names, the lists of which
>   chunks make up a file, and the wrapped keys stay in `metadata_dir`.
> - **`mode` and `encryption` are fixed when the dataset is created.** To move existing data, create a
>   new dataset and copy the files.
> - **Never run two servers with the same dataset id on one bucket** (a cloned VM, or a restored backup
>   next to the original). Each deletes the objects of the other.

A dataset with `mode = "object"` stores files as verified chunks in pack files instead of one host file
per file. That mode can encrypt, and can keep a second copy of the file data in an S3-compatible
store. Every key is described in [`CONFIGURATION.md`](CONFIGURATION.md).

You need a server whose `--help` lists `keygen`. The steps add a dataset named `vault` to the setup
of section 2 and use the same `NERO_DIR`.

### 13.1 Create the root key

```sh
mkdir -p "$NERO_DIR/secrets" && chmod 700 "$NERO_DIR" "$NERO_DIR/secrets"
./target/release/nerofs-server keygen --out "$NERO_DIR/secrets/vault.kek"
```

Copy `vault.kek` now to a safe place away from this machine. The command never overwrites a file.

This example keeps the root key on the same disk as the data, which is enough to try it out. Whoever takes that disk
then has both, and the encryption protects only the copy in S3. For real use put `secrets` and the key holder
directory on another device, or use an OpenBao server. If a device is not mounted, the encrypted datasets stay closed
and the log says that the key is missing. Before the first encrypted dataset exists the server cannot know that: it then
warns that it creates `weks.sealed`, so check that the path is the one you meant.

### 13.2 Create the encrypted dataset

```sh
mkdir -p "$NERO_DIR"/vault/{journal,metadata,data}
chmod 700 "$NERO_DIR"/vault "$NERO_DIR"/vault/{journal,metadata,data}
cat >> "$NERO_DIR/nerofs.toml" <<TOML

[[key_holder]]
name = "disk"
kind = "local-file"
dir = "$NERO_DIR/key-holder"
kek_file = "$NERO_DIR/secrets/vault.kek"

[[dataset]]
name = "vault"
journal_dir = "$NERO_DIR/vault/journal"
metadata_dir = "$NERO_DIR/vault/metadata"
data_dir = "$NERO_DIR/vault/data"
root_uid = $(id -u)
root_gid = $(id -g)
mode = "object"
key_holder = "disk"
local_capacity_gib = 20

[[export]]
name = "vault"
dataset = "vault"
zones = ["local"]
TOML

./target/release/nerofs-server check --config "$NERO_DIR/nerofs.toml"
# dataset "vault": object mode is experimental; keep another copy of the data
# <path>: configuration is valid
```

`encryption` is `true` unless you switch it off. Choose `profile` now too, if you want names that are not
case-sensitive. Restart the server (section 6). The first start creates the keys; the log must say
`encrypted=true`:

```text
INFO nerofs_server::datasets: dataset opened dataset=vault id=... mode="object" encrypted=true s3="none" profile=Posix
```

Stop the server and make the first backup of the keys (section 13.4) **before** you store anything. Then
start it again and mount `/vault` as in section 7. To move files from another dataset, mount both,
copy, compare, and only then delete the old files. What the old dataset wrote to its disk was not
encrypted and may still be on that disk.

### 13.3 Add an S3 copy

The bucket must exist. Its credentials need to get, put, delete and list objects, nothing more.
Write them with an editor, so that they do not end up in the shell history:

```sh
(umask 077 && "${EDITOR:-vi}" "$NERO_DIR/secrets/offsite.s3")
```

```text
access_key_id = <access key id>
secret_access_key = <secret access key>
```

Add a store to `nerofs.toml`, and one line to the `[[dataset]]` table of `vault`:

```toml
[[s3]]
name = "offsite"
endpoint = "https://s3.example"
bucket = "nerofs"
credentials_file = "/home/you/nerofs-demo/secrets/offsite.s3"   # the full path

# in the [[dataset]] table named "vault":
s3 = "offsite"
```

Check the endpoint and bucket name before you start: the first start ties the dataset to them. Run `check`,
restart, and store a file. Within about a minute the log says:

```text
INFO nerofs_server::maintenance: S3 copy is up to date dataset="vault" packs=... drained_lsn=...
```

The line appears only after an upload. The objects are under `packs/<dataset id>/` in the bucket. A
warning with `task="S3 upload"` gives the reason of a failure; the server keeps trying.

What the copy is:

- A second copy of the pack files. Every chunk is verified before the upload; after it, the server
  checks the size and the footer of the object, but does not read the whole object back.
- Later than the write. A client gets its answer when the data is safe on the local disk. A
  file written since the last upload is only local.
- Not a way to save space. The local pack files stay, so `local_capacity_gib` must hold everything.
- Encrypted before it leaves the server if the dataset is encrypted. The store still sees the dataset
  id, the sizes and the times of the uploads. For a dataset with `encryption = false` the store holds
  readable data, and the server refuses that unless you set `allow_unencrypted_s3 = true`.

### 13.4 Back up the keys and the metadata

Stop the server first: files copied from a running server do not fit together.

```sh
kill -TERM "$(cat "$NERO_DIR/server.pid")"
tail --pid="$(cat "$NERO_DIR/server.pid")" -f /dev/null      # wait until it has ended

(umask 077
 # 1. what opens the data: keep this apart from the data
 tar -C "$NERO_DIR" -cpf "$HOME/vault-keys.tar" secrets key-holder nerofs.toml
 # 2. the dataset
 tar -C "$NERO_DIR" -cpf "$HOME/vault-data.tar" vault)
```

- Move both archives off this machine, to different places. Whoever has both can read everything. The
  first one also holds the S3 credentials.
- On a machine with the package, `nerofs-backup` does this better: it saves an encrypted dataset without its keys, and the server keeps
  a sealed copy of these on another disk ([`OPERATIONS.md`](OPERATIONS.md#62-the-keys-of-encrypted-datasets)). Archives made by hand as above hold the
  key store, so an old one with the matching key holder directory brings back what was erased since. Delete old ones.
- `verify-copy` checks a restored copy. It never contacts the bucket, so it finds out whether `data_dir` alone holds everything.
- `metadata_dir`, `journal_dir` and `data_dir` belong together. Always copy and restore all three from
  the same moment.
- Copy the key holder directory again after you create another encrypted dataset: that adds a key.
- With an OpenBao key holder there is no root key file. Back up OpenBao itself, with what is needed to
  unseal it.
- Test the backup: unpack it to the same paths on a machine without network access to the bucket,
  start the server and read some files. The original server must not see the test copy, and the test
  copy must not reach the bucket.
- **After a restore, set `gc_interval_secs = 0`** for the dataset before the first start, and remove it only when you have
  checked the files. If the metadata is older than `data_dir` or the bucket, newer data looks unused, and garbage
  collection would delete it.
- An old `metadata_dir` may name objects that garbage collection has since deleted from the bucket. The
  bucket does not replace the `data_dir` of an old backup.

### 13.5 What I need to be able to read my data again

All rows that apply, together:

| I need | For | Without it |
|---|---|---|
| `metadata_dir` | every dataset | Lost. It holds the names, the lists of chunks and, when encrypted, the wrapped keys (`keystore/`). Only a native dataset still has its file contents, without names |
| `metadata_dir/keystore/` | encrypted | Lost, even if everything else is there |
| The root key file (`kek_file`) | encrypted, `local-file` holder | Lost. `keygen` makes a different key, not the old one |
| The key holder directory (`dir`, file `weks.sealed`) | encrypted, `local-file` holder | Lost, even with the root key file |
| Or, in place of `keystore/` and `dir`: the key copy in `copy_dir` | encrypted, saved with `nerofs-backup` | Lost, if they are gone too |
| The OpenBao server with the key `nerofs-wek-<dataset id>-1`, and a valid token | encrypted, `openbao` holder | Lost if the key is gone. A new token is enough if only the token is gone |
| `journal_dir` from the same moment as `metadata_dir` | every dataset | The start is refused; the newest writes are gone |
| `data_dir`; or, in object mode, the bucket of the current `metadata_dir` with valid credentials | every dataset | File contents are lost. With the bucket only, what was written since the last upload is lost |
| `nerofs.toml` | every dataset | Can be written again; `mode`, `encryption`, `profile` and the `s3` target must be the same as before |

If `data_dir` is lost and the bucket is complete, the server can read the files from the bucket. It refuses a
missing or empty `data_dir` first, because the disk may only not be mounted. To confirm that the data is really
gone, create `data_dir` if it is missing (owner `nerofs`, mode 700), copy `dataset-id` from `metadata_dir` to
`.nerofs-dataset` in it, add a second line with the word `object` (same owner, mode 600), and restart the server.
Files stay in the bucket and are read from there; copy them to a new dataset. An automatic test covers this with a
simulated store, not with a real one.

### 13.6 Out of space

A write fails with `No space left on device` when the data would not fit in `local_capacity_gib`, or on the
host file systems of `data_dir`, `journal_dir` and `metadata_dir`, where the server keeps up to 64 MiB
free. Writes also leave up to 64 MiB of `local_capacity_gib` and of the disk of `data_dir` to garbage collection. Everything that was accepted stays safe, and the server can be stopped and started as usual.

- Removing files works, except with snapshots on a nearly full metadata disk (section 10). Cutting a file short may be refused when the disk of `metadata_dir` or `journal_dir`
  is full. Remove a file instead.
- Overwriting needs room for the new data, twice on the disk of `data_dir` until it is stored for good. What was
  replaced uses space until garbage collection has removed it.
- Deleted files count until garbage collection has removed them, one to two hours later with the defaults.

To get more room:

1. Make sure the volume of `data_dir` is large enough, and enlarge it if not.
2. Raise `local_capacity_gib` in `nerofs.toml`.
3. Restart the server.

Leave room for growth: choose a value well above what you plan to store, and keep at least a quarter of
`local_capacity_gib` and of the disk of `data_dir` free, half if files are changed in many small places. Garbage
collection rewrites packs to free space. With little room it frees less at a time, and in a nearly full dataset it
may find nothing to free: then writes are refused until you remove something or add room. Old versions that a
snapshot keeps, and data that an unchanged copy of the file still uses, cannot be freed either.

### 13.7 Limits you will notice

- **Small random overwrites cost more than their size.** A change of a few bytes stores the 64 KiB around it again. The
  old bytes use space until less than half of their chunk is in use and it is collected, so such a file can take
  about twice its size. Do not put databases or virtual disks here.
- **Overwritten or cut off bytes can stay for a long time.** They remain inside their old chunk, also in the store, for
  as long as the file uses at least half of it. In an encrypted dataset they are encrypted like the rest, and they go
  when their domain is erased.
- **A file written in many small, scattered pieces gets expensive.** The server keeps the list of pieces of such a file in
  memory, up to about 90 MB for one file, and reads it again at the next start. From 1,048,576 pieces on, the file takes no
  more writes. Neighbouring small writes are joined, so mostly files with very many holes get there. Copy the file to get
  a new one with few pieces.
- **Names are hidden, their lengths are not.** Someone who has the disk of an encrypted dataset sees the number of files,
  their sizes, the lengths of names (rounded up to 32 bytes), of link targets and of extended attribute values.
- **The start gets slower as data grows.** The server reads all pack files in `data_dir` at every start.
- **Writes pause briefly during garbage collection.** Reads continue. Copying, uploads and deletions
  in the store run beside the writers; only the final check of each group of packs stops them. Measured once, in a
  cloud container with a release build, 64 MiB of rewritten data and a local disk: the longest write
  took 36 ms, the typical one 0.3 ms. The check grows with the number of stored chunks, and larger datasets
  have not been measured yet. Set `gc_interval_secs` higher to collect less often.
- **Stopping can take longer.** The server may wait for one S3 request (up to `request_timeout_secs`,
  30 seconds by default) and for the local part of a running garbage collection. Uploads that are not
  done continue after the next start.
- **A slow store can delay some work.** Local reads and writes do not wait for an upload. A read of data that
  is only in the store waits for it, up to `request_timeout_secs` for each request, and so may
  a change of a chunk that is only there.
- **Damaged data is not repaired yet.** A damaged pack is not rewritten; the log names it. What is still
  readable in it is uploaded, and a chunk that is damaged here but intact in the store is read from
  there. Otherwise restore the files from another copy.
- **A pack file whose own header, index or footer is damaged stops the start.** The message names the file. Restore the
  dataset from another copy; a repair is planned.
- **Keys are not rotated**, and nothing moves a dataset to another root key or key holder.
- **Deleting a dataset has no command.** Remove its directories and the objects under
  `packs/<dataset id>/` yourself. Destroying the keys as a way to erase data is not offered yet.

| What you see | Cause and fix |
|---|---|
| `a secret must not be open to others (chmod 600, ...)` | Permissions of a secret file. `chmod 600` it. |
| `kek_file does not open the sealed keys, or they are damaged` | The wrong root key file, or a damaged `weks.sealed`. Restore the pair from the backup. |
| `the directory of a secret or CA file, here <dir>, must belong to root or the server's user ...` | A directory on the way to the file can be changed by others. Correct its owner or mode, or move the file. |
| `WEK <dataset id>:1 not found` | The key holder directory is empty or belongs to other datasets. Restore it. |
| `.../weks.sealed is missing, but dataset "..." has its keys there` | The disk of the key holder is not mounted, or `dir` names another directory. Mount it, or restore the key holder directory from the backup. |
| `.../keystore.nfks is missing` | Restore `metadata_dir` from the backup. |
| `the dataset has neither metadata nor a journal, but ... says that it was in use` | `metadata_dir` and `journal_dir` are empty, not mounted or restored only in part. Mount them, or restore all three directories from the same moment. |
| `key directory <dir> is already in use` | Another server, or `switch-profile` while the server runs. |
| `the dataset was created with mode = "native"; the mode cannot be changed` | Create a new dataset and copy the files. |
| `` `s3` points to another store than the one that holds the dataset's copies `` | Endpoint, bucket or prefix changed. Put the old values back, or see "S3 target" in [`CONFIGURATION.md`](CONFIGURATION.md). |

### 13.8 What was checked for this section

On 2026-12-22, with a debug build and no client: `keygen`, `check` and `serve` with a configuration like
the one above; the messages in the last table; stop, archive, restore to the same paths and start; and
`switch-profile`, also while the server ran.

**Not checked yet:** the lab VM, a mounted client on an object-mode dataset, a real S3 store or OpenBao
server behind `nerofs-server`, the restore of real files, and every speed.
