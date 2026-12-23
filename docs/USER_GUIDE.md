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
> - **What does not:** file locking (no NLM/NSM, so clients mount with `nolock`), NFSv4, SMB, S3,
>   WebDAV, SFTP, snapshots, a management UI. Section 10 has the full list.
> - **In the code, but not reachable from the server yet:** encryption, object mode, the S3 remote
>   tier, garbage collection, ACLs, extended attributes and case-insensitive names. No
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

The command line has three commands and one option:

| Command | Effect |
|---|---|
| `nerofs-server check --config <PATH>` | Validates the configuration file and exits. `0` valid, `1` invalid. |
| `nerofs-server serve --config <PATH>` | Opens the datasets, binds the listeners and serves until SIGTERM or SIGINT. |
| `nerofs-server verify-copy --config <PATH>` | Checks that every file in a restored copy of a dataset has its data; used by `nerofs-backup drill`. Refuses a configuration with a listener, because it changes what it opens. |

A bare `nerofs-server --config <PATH>` is refused with exit status 2: only `serve` starts a
network service.

## 4. Dataset directories and permissions

A dataset is three directories that the server owns completely:

| Directory | Holds |
|---|---|
| `journal_dir` | the write-ahead journal |
| `metadata_dir` | the metadata database, `dataset-id` and `nfs-handle-keys` |
| `data_dir` | file contents |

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
- **Nothing is encrypted.** Files, names and user ids cross the network as plain text, and data,
  metadata and journal are plain text on disk. Use a network you trust and, against a stolen disk,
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
- **No snapshots yet.** The file system layer can take them, but only in object mode, which no configuration key
  turns on. Quotas work: see [the command `nerofs`](OPERATIONS.md#57-the-command-nerofs). ACLs and extended
  attributes are not reachable over NFSv3.
- **For developers who take snapshots through the library:** while a snapshot exists and the metadata disk
  is nearly full, any change can fail with "no space left on device", even deleting a file, because the
  snapshot keeps what the change replaces. Delete a snapshot, the oldest first; that is never refused.
- **Secure erase is for developers so far.** An encrypted dataset in object mode can make a directory unreadable for
  good, in every snapshot and backup too, but only through the library. Whoever offers it must know that it does not
  reach copies outside that directory. A recycle bin, such as `.nerosmb-deleted` of the SMB bridge, must lie inside the
  protected directory, or be emptied or erased with it.
- **Hard links** need a metadata file system with hard link support.
- **One process per dataset directory set;** no clustering, no remote tier.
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
