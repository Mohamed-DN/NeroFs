# NeroFS operations: install, back up, restore, upgrade

> Status: **Draft**. How to run the current NeroFS as a service on a Linux server. Section 10 says
> which of these steps have been run, and where.
>
> **NeroFS is beta software. Never keep the only copy of your data in it.**

Read next: [`USER_GUIDE.md`](USER_GUIDE.md) for mounting and daily use,
[`CONFIGURATION.md`](CONFIGURATION.md) for every configuration key.

1. [What you need](#1-what-you-need)
2. [Get a package](#2-get-a-package)
3. [Install](#3-install)
4. [First share](#4-first-share)
5. [Run the service](#5-run-the-service)
6. [Backup](#6-backup)
7. [Restore](#7-restore)
8. [Upgrade](#8-upgrade)
9. [Remove](#9-remove)
10. [What was checked](#10-what-was-checked)

## 1. What you need

- A Linux server, x86_64 (`amd64`) or aarch64 (`arm64`), with systemd and Python 3.11 or newer
  (used by the backup tool). The package is built for Debian 12, Debian 13, Ubuntu 24.04 and newer.
- A local disk for the datasets. For real use give the journal, the metadata and the data a disk
  each (section 5.2).
- A second disk or another machine for backups.
- Clients on a network you control. NFSv3 has no passwords and nothing is encrypted on the wire: any
  machine in a trusted zone, and any program on it, can claim to be any user
  ([security notes](USER_GUIDE.md#9-security-notes)). Files are stored unencrypted.

## 2. Get a package

**There is no published release yet.** Until there is one, take a package in one of two ways.

*From CI.* The [`package` workflow](https://github.com/Mohamed-DN/NeroFs/actions/workflows/package.yml)
builds both architectures and tests them on a clean machine. Open a green run, download the
`nerofs-amd64` or `nerofs-arm64` artifact (GitHub asks you to sign in), and check it:

```sh
unzip nerofs-amd64.zip
sha256sum --check SHA256SUMS-*
```

*From source.* On the oldest distribution you want to run it on, with `rustup`, a C compiler,
`python3` and `binutils` installed:

```sh
git clone https://github.com/Mohamed-DN/NeroFs.git && cd NeroFs
cargo build --release --locked -p nerofs-server
python3 packaging/collect-licenses.py target/licenses.txt
packaging/build-package.sh --binary target/release/nerofs-server \
    --licenses target/licenses.txt --out dist
```

`dist/` then holds a `.deb` and a `.tar.gz` with the same files. The exact commit is in
`/usr/share/doc/nerofs/BUILD-INFO`.

## 3. Install

### 3.1 Debian and Ubuntu

```sh
sudo apt install ./nerofs_*_amd64.deb
```

This installs the server, the backup tool, the service and a user called `nerofs`. The service is
**stopped and disabled**, and the configuration opens no network port until you edit it.

| Path | What it is |
|---|---|
| `/usr/bin/nerofs-server` | the server |
| `/usr/bin/nerofs` | shows and changes the running server (section 5.7) |
| `/usr/sbin/nerofs-backup` | backup and restore |
| `/etc/nerofs/nerofs.toml` | the configuration; an upgrade never overwrites your changes silently |
| `/var/lib/nerofs/` | datasets, created on the first start, readable by `nerofs` only |
| `/usr/share/doc/nerofs/` | guides, licenses, a sample configuration |

### 3.2 Other distributions with systemd

Not tested. The archive has the same files:

```sh
tar -xzf nerofs-*-linux-amd64.tar.gz && cd nerofs-*-linux-amd64
sudo install -m 0755 usr/bin/nerofs-server usr/bin/nerofs /usr/bin/
sudo install -m 0755 usr/sbin/nerofs-backup /usr/sbin/
sudo install -m 0644 usr/lib/systemd/system/nerofs.service /etc/systemd/system/
sudo install -D -m 0644 etc/nerofs/nerofs.toml /etc/nerofs/nerofs.toml
sudo systemd-sysusers usr/lib/sysusers.d/nerofs.conf
sudo systemctl daemon-reload
sync
```

Do not leave out `sync`, here and after an upgrade: if the power fails within the next half minute, the new files can
otherwise be there with nothing in them.

## 4. First share

Add this to the end of `/etc/nerofs/nerofs.toml`. Replace the two addresses with your own network
and your server's address on it, and `1000` with the user and group id (`id -u`, `id -g`) that will
own the share:

```toml
[[zone]]
name = "lan"
trusted = true
cidrs = ["192.0.2.0/24"]        # the clients' network

[[listener]]
name = "nfs-lan"
protocol = "nfs"
address = "192.0.2.10"          # this server
port = 2049
zones = ["lan"]

[[dataset]]
name = "main"
journal_dir = "/var/lib/nerofs/journal/main"
metadata_dir = "/var/lib/nerofs/metadata/main"
data_dir = "/var/lib/nerofs/data/main"
root_uid = 1000                 # used once, when the dataset is created
root_gid = 1000

[[export]]
name = "share"
dataset = "main"
zones = ["lan"]
```

Check it and start:

```sh
sudo -u nerofs nerofs-server check --config /etc/nerofs/nerofs.toml
sudo systemctl enable --now nerofs
journalctl -u nerofs -n 20        # ends with "nerofs-server ready"
```

`check` runs as `nerofs` because the dataset directories must belong to the user that opens them.
Then, on a client:

```sh
sudo mkdir -p /mnt/share
sudo mount -t nfs -o vers=3,proto=tcp,nolock,port=2049,mountport=2049 192.0.2.10:/share /mnt/share
```

An export accepts only clients that connect from a port below 1024 (`require_reserved_port`). Linux does
that by default. For clients that cannot, and for `all_squash`, which gives every client user the same
identity, see the [export options](CONFIGURATION.md).

**Experimental:** encryption, object mode and S3 copies are off unless you configure them
([user guide, section 13](USER_GUIDE.md#13-encrypted-datasets-and-s3-copies-experimental)).
`nerofs-backup` saves a dataset in object mode with its snapshots, and an encrypted one once a copy of its keys has a place
on another disk (section 6.2). Without that it saves the others and then fails, so the alert about it stays.

## 5. Run the service

### 5.1 Daily commands

| To | Run |
|---|---|
| see whether it runs | `systemctl status nerofs` |
| see whether each dataset works, and its free space | `sudo nerofs status` |
| limit a user, a group or a dataset | `sudo nerofs quota --help`, section 5.7 |
| read the log | `journalctl -u nerofs` |
| see who connected or was refused | `journalctl -u nerofs --grep audit` |
| apply a changed configuration | `sudo systemctl restart nerofs` |

A restart is a clean stop: the server finishes open requests (up to 30 seconds), syncs the journal
and exits. Clients with a normal (`hard`) mount wait and carry on. After a crash, systemd starts the
server again after 5 seconds and the journal is replayed. If it does not start, systemd goes on trying, with
pauses that grow to a minute, until it works or you run `sudo systemctl stop nerofs`: after a power cut the network
often comes back later than the server.

### 5.2 Datasets on their own disks

List the disks in `/etc/fstab`, mounted at `/var/lib/nerofs/journal`, `/var/lib/nerofs/metadata` and `/var/lib/nerofs/data`
(ext4 or XFS), and keep the datasets one level below, as in section 4. The service waits for mounts
that are in `/etc/fstab` and does not start without them. If a disk can take longer than 90 seconds to show up, for
example in a USB case after a power cut, add `nofail,x-systemd.device-timeout=infinity` to its options there: the machine
then starts without it, and the service follows as soon as the disk is there. **It cannot know about a disk you mount by
hand.** If one or two of the three directories are on missing disks, the server does not open the dataset and writes
nothing in their place. If all three directories are on missing disks it
notices nothing and creates new, empty datasets on the directories below. If a disk is missing, mount
it before you start anything. The mounted directories must let `nerofs` in:

```sh
sudo chown nerofs: /var/lib/nerofs/{journal,metadata,data}
sudo chmod 700 /var/lib/nerofs/{journal,metadata,data}
```

For any other location, allow it in the service's sandbox and wait for its disk, with
`sudo systemctl edit nerofs`:

```ini
[Unit]
RequiresMountsFor=/srv/nerofs

[Service]
ReadWritePaths=/srv/nerofs
```

Paths below `/home` do not work: the service cannot see them.

### 5.3 Watch the free space

Without a quota (section 5.7), any client that may write can fill a disk. NeroFS keeps
a reserve on each file system it uses: 1/16 of its size, at most 64 MiB, and 1/16 of its inodes, at
most 1,024. When only the reserve is left, changes that need room fail with "no space"; reading and
removing files through NFS keep working and make room again.

Other programs do not respect that reserve. If one takes the last space, the dataset can stop as with
a failed disk, and may not start until there is room; free space that is not NeroFS's, or enlarge the
file system. Give NeroFS file systems of its own, and alert on the free space of all three
directories: `df` on a client shows the data disk only.

A start may take minutes when the metadata file system is nearly full and much of `metadata.redb` is
unused: the file is compacted first. The log says when that starts (`compacting the metadata file`),
when it ends, and the sizes. It is safe to interrupt.

### 5.4 Port 111

Only the optional `rpcbind` listener needs a privileged port. Allow it the same way:

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

### 5.5 Health checks

The server can answer health checks and Prometheus metrics on this machine. Add to
`/etc/nerofs/nerofs.toml` and restart:

```toml
[[zone]]
name = "admin"
trusted = true
cidrs = ["127.0.0.1/32"]

[[listener]]
name = "health"
protocol = "metrics"
address = "127.0.0.1"
port = 9464
zones = ["admin"]
```

`curl http://127.0.0.1:9464/readyz` answers `200` while every dataset accepts writes, and `503` with the
reason when one has become read-only, did not open at the start or cannot take new files, or when a disk keeps giving errors. Watch that, and that it answers at all. It has no login:
[what it shows and what it cannot see](CONFIGURATION.md).

### 5.6 When a dataset does not open or the server refuses to start

The server does not guess when a dataset is damaged, incomplete or on the wrong disk: it leaves that
dataset closed and serves the others. The same goes for one whose key holder or S3 settings are refused. **The service then looks healthy to systemd**, so watch `/readyz`
(section 5.5) or the log. `sudo nerofs status`, or `journalctl -u nerofs | grep 'dataset not opened'`, shows which one and why. With
no dataset left to serve, the server does not start. Datasets are opened one after the other, before anything is
served, so a disk that hangs without an error at that moment still holds up all of them. One that hangs later stops only its own
dataset: programs that use it wait, the others go on. Requests that have started on it are never given up, so once the disk
answers again they finish and nothing needs a restart.

While a dataset is closed, its exports cannot be mounted. Clients that had one mounted wait, as they do while the
server is down, and keep what they have not written yet. They carry on by themselves once the dataset is
repaired and the server restarted; after a restore they must mount again (section 7). The server does not try
again by itself.

Backups go on for the other datasets. One whose directories cannot be read is left out, and one that can be
read is copied as it is, damage included, so the drill fails. Either way the backup command and
`nerofs-backup status` report a failure until the repair. **Keep the older backups**, which hold the dataset intact.

To repair it:

1. If no dataset opened, stop the service, or systemd keeps trying again: `sudo systemctl stop nerofs`. Otherwise
   the others stay in service until step 5.
   If `sudo nerofs status` says that nothing new can be created in one of them, save what is new in that one first: it
   stays closed after the restart. If that is the dataset to repair, the server still uses its directories: once you
   have saved what is new, stop the service here as well.
2. **Do not delete or move single files** in the journal, metadata or data directories. They belong together (the only
   exceptions are `nfs-handle-keys`, section 7, and `durable-mark`, see "The journal ends too early" below).
3. Check that every disk of the dataset is mounted (section 5.2) and has free space (section 5.3). If one was
   not, mount it and go on with step 5.
   If a disk had write errors and works again, check its file system before it is mounted again, or let the start of the
   machine do it. For ext4 that is `sudo e2fsck -p /dev/...` on the unmounted disk. If it refuses with "needs_recovery flag
   is clear, but journal has data", run `sudo e2fsck -f /dev/...` and answer yes to "Run journal anyway". A mount without
   this check throws that journal away, and with it changes that the disk had already confirmed.
4. If the disks are fine, move the journal, metadata and data directories of the dataset away **together** and
   restore a backup (section 7). Keep the old ones until you have what you need: files in the data directory
   may still be whole, although their names are lost.
   Use these commands and not those of section 7, which put **every** dataset back to the date of the backup. For a dataset
   `photos` with the directories of section 4:

   ```sh
   # A directory that is missing altogether gives an error here that does not matter.
   for part in journal metadata data; do
       sudo mv /var/lib/nerofs/$part/photos /var/lib/nerofs/$part/photos.damaged
   done
   sudo nerofs-backup restore --from /mnt/backup/nerofs-20260101T020000Z --dataset photos
   ```
5. `sudo systemctl restart nerofs` (it also starts a service that you stopped). This interrupts the other datasets for a moment; their clients wait and carry on.

"No new dataset was created", "incomplete", "cannot be rebuilt" and "older than it" mean that the data directory holds files that
the metadata and the journal do not know: one of the three was lost, cut short, or comes from another date.
The server does not go on, because it would empty or replace files. If it finds such files only later, it goes on with
what it has but creates nothing new, and `/readyz` says `cannot create new files`. The next start then leaves the dataset closed, so copy what is new in it
to another computer, through the share, **before anything restarts the server**, and restore a backup. `nerofs-backup create --service nerofs` restarts it
too, and so does its timer at night: `sudo systemctl disable --now nerofs-backup.timer`, and enable it again after the repair. It cannot notice every such case: after the
metadata was lost or directories of different dates were mixed, compare important files with a backup even if it starts.

"Not a redb database: magic number mismatch" on a dataset that never started before means that its very first start
was interrupted, in a version older than this guide. Nothing was stored yet: start empty as described next. On any
other dataset the metadata file is damaged, and step 4 applies.

**The journal ends too early.** "journal ends at LSN 41 but LSN 45 was durable" means that the server had confirmed changes that
the journal no longer holds: the disk lost or damaged them. Here they are the last ones before the stop, in the example up to
four changes. The refused start did not alter the journal or the data. First do steps 1 to 3 above, because the disk may be
failing. Then restore a backup (step 4), or try to go on without the lost changes.

Going on without them works when they were, for example, new folders, new names or new permissions. **It usually does not work when
they created a file or made one longer:** the data directory then holds something that the journal does not explain, and the
start is refused again. That second start has already cut the damaged end off the journal, so it cannot be undone without a copy.
Try it only if the message names `docs/OPERATIONS.md`, and make the copy first. For a dataset `photos`, with room for a full copy
in `/mnt/copy`:

```sh
sudo systemctl stop nerofs
# The copy first; if any part of it fails, nothing after it runs.
sudo cp -a /var/lib/nerofs/journal/photos /mnt/copy/photos-journal &&
sudo cp -a /var/lib/nerofs/metadata/photos /mnt/copy/photos-metadata &&
sudo cp -a /var/lib/nerofs/data/photos /mnt/copy/photos-data &&
sudo mv /var/lib/nerofs/journal/photos/durable-mark /mnt/copy/photos-durable-mark &&
sudo systemctl start nerofs
```

If the dataset opens, the log says "journal recovery cut bytes". Files written in the last minute before the stop may be missing or
incomplete: check them. If it stays closed, restore a backup (step 4) and keep the copy: the files in its data directory
may still be whole.

To start empty on purpose, stop the service, move all three directories away together, and start it again; it
creates new ones. With separate disks, move the dataset directory of each (`.../journal/main` and so on), never the
mount point.

### 5.7 The command `nerofs`

`nerofs` shows and changes a running server. It works on the server machine only, through a local socket that
answers `root` and the user `nerofs`, never through the network. Nothing needs a restart.

```sh
sudo nerofs status                  # does each dataset work, what needs you, and what to do
sudo nerofs quota on main           # count what everybody uses
sudo nerofs quota list main         # who uses how much, and the limits
sudo nerofs quota set main --user 1000 --space 500GB
sudo nerofs quota set main --group 100 --files 200000
sudo nerofs quota set main --total --space 2TB
sudo nerofs quota set main --user 1000 --space none    # remove the limit
sudo nerofs quota check main        # count again and compare; changes nothing
sudo nerofs snapshot list main      # object mode only: what there is, who took it, what the schedule does next
sudo nerofs snapshot create main before-update
sudo nerofs snapshot delete main before-update    # asks for the name before it deletes
sudo nerofs snapshot versions main /docs/plan.txt        # which old versions of a file there are
sudo nerofs snapshot files main before-update /docs      # what a folder held then
sudo nerofs snapshot recover main before-update /docs/plan.txt    # bring it back beside that of today
sudo nerofs scrub status            # was the stored data checked, and is it intact (section 5.10)
sudo nerofs audit list main --kind deleted    # who deleted what (section 5.17)
sudo nerofs changes ok main         # many files were changed at once, and it was meant (section 5.19)
```

- **A limit for everybody who has none** is the table `[dataset.default_limits]` in the configuration ([CONFIGURATION.md](CONFIGURATION.md#default-limits)). In `quota list` such a limit has a `*`.
- **`quota on` and `quota repair` count every file, and everybody who writes to the dataset waits until the count is
  done.** With many clients writing, reading and other datasets can wait too. The command asks first; do it at a
  quiet time. `quota check` makes nobody wait.
- **Over a limit** the client gets "disk quota exceeded". Nothing is deleted, reading works, and removing files makes room.
  A limit below what is in use already is allowed: it only refuses growing.
- **What counts** is the size of the files as clients see it, so a sparse file counts in full. Files, folders and links each count as one in `--files`.
- Users and groups are numbers (`id NAME` on the client), because NFS clients send numbers. `root` has no limit of its own,
  but its files count in the total.
- Sizes need a unit: `500GB` is 500 x 1000^3 bytes and `500GiB` is 500 x 1024^3. Listings show GiB, so `500GB` appears as `465.6 GiB`.
- `quota set` prints the command that puts the old limits back. `quota off` needs all limits removed first.
- **Snapshots** need a dataset in object mode, which is experimental. A snapshot keeps the whole dataset as it was when it was taken. What a program has not
  saved yet, or a client still holds in memory, is not in it.
  - **They do not replace backups** (section 6): they are on the same disks as the files.
  - **Bring back one file or folder** with `recover`, while everybody goes on working. Nothing is ever replaced: if the name is taken, the old version lies
    beside it, as `plan (2026-12-24 10.05).txt`. `--to /FOLDER` puts it into another folder, which must exist. Then compare, and delete or rename yourself.
  - Paths begin at the top of the dataset, not at that of a share: for a share with `path = "/photos"`, the file `a.jpg` in it is `/photos/a.jpg`. Put names with spaces in quotes.
  - Who may open the old version: whoever may open the original, if nobody changed who may open it or a folder above it since the snapshot. If that was changed, or
    it was moved, deleted or replaced by another file (some programs do that when they save), or with `--to` another folder, only its owner may, and the command says
    how many. If it belongs to somebody else today, only root may. Look at the copy, then open it for others with `chmod` (`chmod -R` for a whole folder).
    If you take rights away from a file while its folder is being recovered, look at those of the copy too.
    The space counts for the owner. If there is not enough, or a limit is reached, nothing of it stays.
  - A name with control characters, or that is not UTF-8, cannot be typed. Recover the folder around it.
  - If the server stops in between, begin again. A folder `.nerofs-recovering-...` that is left over is removed by the next `recover` into the same place.
  - A folder is copied file by file, so a large one takes time and as much space as it has files. Other changes with `nerofs` wait until then.
  - In the dataset of the spaces (section 5.11), what is in a space comes back, not a whole space at once: only the server makes folders there.
  - One that you take stays until you delete it. It keeps the space of everything that is deleted or changed after it. A name has up to 64
    letters without accents, digits, `-`, `_` and `.`, and does not begin with `auto-`, as those of the schedule do.
  - `keep` keeps one of the schedule in the same way, for example the one from before a mistake: `sudo nerofs snapshot keep main auto-2026-12-24-0800Z`.
    It takes no place of those that the schedule keeps, but one of the 256. `release` gives it back, and then it may go at once.
    If the power fails in the middle of one of the two and you then start an **older** NeroFS, it can refuse the dataset ("unknown VFS record kind"). Nothing is lost: start the newer one once and stop it in order.
  - `delete` removes any of them for good, also one of the schedule, and asks you to type its name; in a script, add `--confirm NAME`. `--yes` does not
    help here. Today's files stay as they are. If the newest one of the schedule goes, it soon takes another, two in an hour at most.
  - **The disk is nearly full:** `delete` works when even deleting a file is refused. Begin with the oldest, **then wait before you delete more**: with the
    usual settings the room for files comes back after one to two hours. On the metadata disk NeroFS uses it again within minutes: files can be made and deleted,
    but `df` and the alert do not change until the server is restarted. With `gc_interval_secs = 0` no room for files comes back at all.
  - **The disk is full to the last byte,** because something else filled it: then `delete` is refused as well, because the server might have to stop
    changing the dataset. First remove something there that does not belong to NeroFS; 100 MB are enough.
    Until then the server goes on for a while and keeps new changes in the journal, up to about 64 MiB of them; unused data is not collected
    and nothing is uploaded to S3.
  - A dataset can have 256 snapshots; from 240 on the command warns. A new one or a deletion waits while the server collects unused data or counts for quotas.
- Every change is in the log, with the number of the user who asked: `journalctl -u nerofs --grep admin_`.

**Alerts on your phone through NeroNet.** If a NeroNet node runs on the same machine, it can bring the alerts of `nerofs status` to you:

```sh
sudo nerofs alerts neronet on       # turn it on; says at once whether NeroNet took the list
sudo nerofs alerts neronet          # how it goes, and which id stands for which dataset
sudo nerofs alerts neronet off
```

- No NeroNet node on this machine? Section 5.16 has another way.
- Allow alerts from NeroFS in NeroNet: its node needs `-storage-socket /run/neronet/storage.sock` and `-whois-group nerofs`, and that group must
  be able to enter the directory of the socket. For another path add `--node-socket PATH`, not below `/tmp` or `/home`, which the server cannot see.
- Only the node's account may write to that directory. Whoever puts a socket there gets the lists and can say "taken", so you would hear nothing.
- Only what is wrong, how much it matters and since when goes there, with made-up ids. Names, paths and addresses do not.
- A phone rings at most once in 10 minutes; what comes up in between is told together after that. Alerts that are only good to know never ring.
- If NeroNet hears nothing for 5 minutes, it says that this server does not answer: the machine died, or the server did.
- When the server is stopped in order, by you or by the nightly backup, it tells NeroNet, which then waits 2 hours. A backup that copies for
  longer raises that alert although all is well; it ends when the server is back.
  And if the server does not start again after it was stopped, you hear of it only after those 2 hours.
- `off` tells NeroNet too, so it does not wait for this server any more. If NeroNet is not running then, the server tells it later.
- The setting is kept in `/var/lib/nerofs/state/alerts-neronet.json` and survives restarts.

For scripts, `--output json` prints the answer as JSON, `--yes` skips the question, and the exit status is 0 done,
1 refused or failed, 2 wrong usage, 3 no server answers or it does not let you in, 4 a problem was found (`status` when a dataset is not writable or has an urgent alert, or the server no longer looks for alerts, `quota check`
when numbers are wrong, `snapshot list` when the schedule has a problem, `scrub status` when something is damaged or a disk answers no read, `audit verify` when the record is not whole or never ended as `--head` says, `alerts neronet` when it is on and NeroNet does not take the list).

*"no NeroFS server answers"* although the service runs: either the service was not restarted since an upgrade, or
the configuration comes from an older package and does not have the socket. Add this and restart:

```toml
[admin]
socket = "/run/nerofs/admin.sock"
```

Taking a whole dataset back to a snapshot and secure erase have no command yet.

### 5.8 The web console

A page for the browser of a computer or a phone: what needs you, who uses how much, what is shared with whom, and night by night whether
a proven backup was made. This version **only shows**; it changes nothing in the storage. It is off until you switch it on, answers only
private networks, and runs as a user that cannot reach your files or keys.

1. In `/etc/nerofs/nerofs.toml`, under `[admin]`, open the door that only shows, then restart the server at a quiet time:

   ```toml
   view_socket = "/run/nerofs-view/view.sock"
   ```

2. Copy the example and set the address of the server, the names people type, and your network:

   ```sh
   sudo cp /usr/share/doc/nerofs/console.example.toml /etc/nerofs/console.toml
   sudoedit /etc/nerofs/console.toml
   sudo systemctl enable --now nerofs-console
   ```

3. Let yourself in. The command prints a code that works once, for 24 hours:

   ```sh
   sudo -u nerofs-console nerofs-console invite --role owner --name NAME
   ```

4. Open `https://<server>:9443/welcome`. The page made its own certificate, so the browser warns once. Compare the fingerprint that the browser
   shows with the one of the server before you go on:

   ```sh
   sudo -u nerofs-console nerofs-console fingerprint
   ```

5. Type the code, scan the QR code with an app for one-time codes, and choose a password.

Changed `hosts` later? Restart the console: it makes a certificate for the new names, and browsers ask once more.

Invite others from the page, under *Users*. An **owner** manages users and sees the state of the server, and the names of files in the audit log. The page shows nobody the content of other people's files, but an owner decides who gets which space, so they can give themselves access to one; the log of the page shows it. Somebody with **read-only** sees the state of the server and changes nothing. Somebody with
**personal space only** sees how much they use, the time of the last backup and, if `files` is set in `console.toml`, how to open their files. Choose their space by its name. These roles are about the page; who opens which file is decided by the shares and their permissions.

  Deciding about people needs your password and a new code of the app each time, so an open browser is not enough.

- **You want another password:** choose your name, top right, then under *Password* choose *Change*, at home or through NeroNet. Your other browsers are signed out.
- **Somebody lost their password or phone:** *Users*, their name, *Reset sign-in*. From that moment the old password, app and connection
  with NeroID no longer open this page, so whoever has the lost phone is out at once. You get a code for them, for 24 hours, or one hour if they are an owner. Role and space stay. If the code
  ends unused or you revoke it, they stay out until you make another. An older version of `nerofs-console` does not start while somebody is out like this.
  If the page says that it was not saved, reset the sign-in again before you trust that the old one is closed.
  The password for opening files is another one: if the lost phone had it, change it on the server with `sudo nerofs-smb-bridge add-user NAME`, or `space-password NAME` for a space of
  their own. The log of the page keeps when the old access was closed and when the new one was used.
- **You remove an owner, or give them another role:** the open codes that they made in the page end with it.
- **You lost yours, and there is no other owner:** run step 3 again with the same name, on the server. A second owner spares you this.
- **Somebody left a browser open somewhere:** *Users*, their name, *Sign out of all sessions*. Their password and app still work; for a lost phone reset their sign-in.
- **Never forward this port from the internet.** From outside, use NeroNet or another VPN, or a public name as in section 5.9.
- **Somebody deleted or spoiled a file:** if `versions` is set in `console.toml` and `versions_socket` and `versions_shares` in `nerofs.toml`, a person with *personal space only*
  finds *Restore files* on their page: what they deleted recently, a search by name, and every moment that was kept, with the folder as it was. One click brings a file or a folder back. Nothing is replaced; if the name is taken, the
  copy has the date in its name. It works only at home or through NeroNet, for a share that opens with their own number, and only in object mode, which is experimental.
  With `files` and `deleted_days` the same page says where the SMB bridge keeps what they deleted.
  Owners and viewers do not see that page; use `nerofs snapshot recover` (section 5.7).
- **You want to know who deleted or changed something:** *Shared folders*, then *Audit log* (section 5.17).
- **Light, dark, Italiano, English:** choose your name, top right. The language can be chosen on the sign-in page too. Both are kept in that browser only.
- *"another nerofs-console uses ... already"* in its log: two of them were started with the same `state_dir`. Stop one. The command `invite` works beside a running page.
- *"Not done: your session expired"*: the form came after the session had ended, for example after a restart of the console. Nothing was changed; sign in and send it again.
- *"The server isn't responding"*: `systemctl status nerofs`; and check that `view_socket` is set and the server was restarted since.
- *Nights* are known while the console runs and the backups are checked. Of other nights the page shows nothing rather than a guess.
- Its own log: `journalctl -u nerofs-console`. Who signed in and what they changed is on the page, under *Users*.

### 5.9 The web console on a public name

Only if you want the page without NeroNet or a VPN. Cloudflare then sees what the page shows and what you type into it. No port of your
router is opened: `cloudflared` connects from the server to Cloudflare.

1. **First the gate.** In Cloudflare Zero Trust make an Access application for the name, with a policy that lets in only the people you name.
   Note its audience tag. For this name turn off what changes pages: Rocket Loader, email obfuscation, automatic analytics.
   Send `http://` to `https://` with a redirect rule for this name (*Always Use HTTPS* is one switch for all your names).
   Protect the Cloudflare account with two-factor sign-in: whoever takes it can send the tunnel other rules, without the check of step 4.
2. Open the second door, in `/etc/nerofs/console.toml`, and restart the console:

   ```toml
   [public]
   host = "nerofs.example.org"
   ```

3. Let `cloudflared` reach it: `sudo systemctl edit cloudflared`, then restart it after step 4.

   ```ini
   [Service]
   SupplementaryGroups=nerofs-public
   ```

4. In the configuration file of the tunnel. `access` is not optional: without it only the password and the code protect the page. A tunnel that
   is managed in Cloudflare's dashboard ignores this file: set the same there (*Protect with Access*).

   ```yaml
   ingress:
     - hostname: nerofs.example.org
       service: unix:/run/nerofs-public/console.sock
       originRequest:
         access:
           required: true
           teamName: YOUR-TEAM
           audTag: ["AUDIENCE-TAG"]
     - service: http_status:404
   ```

5. Try it from outside in a private window: the page of Cloudflare must come first, then that of NeroFS. *"This name must be guarded by Cloudflare
   Access"* means that step 1 or 4 is missing. Without signing in to Cloudflare, no address of the name may show anything of NeroFS:

   ```bash
   for p in / /sign-in /pulse /assets/console.css; do curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' "https://nerofs.example.org$p"; done
   ```

   Each line must be a redirect to `YOUR-TEAM.cloudflareaccess.com`, or a refusal.

From outside you can look, sign out, end sessions and revoke an invitation. Who may come in is decided at home or through NeroNet: invitations,
roles, removing somebody. You sign in apart at each of the two.

*"From the internet this account is blocked"*: somebody typed 10 wrong codes with the right password. Sign in once at home to unblock it. If it
was not you, your password is known: change it at home, under your name.

To close the door, remove `[public]` and restart the console.

### 5.10 Checking the stored data

Disks lose data silently. The server therefore reads what it stored again, slowly, and everything once in 30 days. It starts by itself, between 10 and
70 minutes after the server; nothing has to be set up. The settings are in `[dataset.scrub]` (`CONFIGURATION.md`).

```sh
sudo nerofs scrub status            # what was checked, when, and what was found
sudo nerofs scrub start main        # check everything now, at the same pace
sudo nerofs scrub stop main         # stop for a day, for example while a disk is busy
```

- **In a dataset with plain files (`mode = "native"`, the default) the contents of the files are not checked.** The server has no checksum of them.
  It checks its own journal, metadata and name index. Your protection for the files is a backup that passed its drill (section 6).
- `stop` lasts a day, or until `start` or a restart of the server. The check goes on from where it was.
- `start --s3-full` also reads every object in S3 completely. The command says how much that is and asks, because the store may charge for it.
  After `stop` or a restart this part goes on only when you ask for it again, from where it was, or when `remote_full_interval_days` is set.
- What a check finds is stored only while the metadata disk has room to spare. Until then it is in memory, and after a restart it is found again.
- **Damage in the metadata makes the dataset read-only at once**, before a wrong page is copied into new ones. This is meant so; what to do is below.

**If something is damaged**, `scrub status` says so and its exit status is 4. The log names each part:
`journalctl -u nerofs --grep 'scrub finding'`.
The alert `damage-found` comes up as well, on the page and on your phone if they are set up, and `check-late` when a complete check is overdue (`CONFIGURATION.md` has all alerts).

Start with two things, whatever it is. Look at the disk: `sudo smartctl -a /dev/...`, `journalctl -k`, its cable; one damaged part is often the
first of several. And check that you have a backup that passed its drill: `sudo nerofs-backup status`. Do not delete older ones now.

**Metadata.** The dataset is read-only, and every change that was confirmed is still in the metadata or the journal. Often only a page is damaged that is not
needed any more, so try a restart before a backup:

1. Copy what is newer than the backup to another computer, through the share. Reading works now, and after the restart the dataset may not open.
2. If the disk gives errors, replace it before anything else, and go on with step 4 of section 5.6.
3. `sudo systemctl restart nerofs`, then `sudo nerofs status`. If the dataset does not open, go on with step 4 of section 5.6.
4. If it opens, run `sudo nerofs scrub start main` at once and look at the result. **The server does not remember this damage after a restart**, because it
   could not write it down.

**Data** or **S3** (object mode). The damaged chunks belong to one or more files, and reading such a file gives an error. Restore these files from the backup,
then delete the damaged ones. The server does not name the files yet. Then run `sudo nerofs scrub start main`: a part that is no longer damaged leaves the list.

**File lists** (object mode). The content of the file with the number in the log cannot be found any more. Restore it from the backup.

**Name index** (only with `profile = "windows"` or `"mixed"`). A file can be missing when it is opened by its name, although its folder may still
list it. The file itself is whole, and the server can build the index again while it is stopped:

```sh
sudo systemctl stop nerofs
sudo -u nerofs nerofs-server switch-profile --config /etc/nerofs/nerofs.toml --dataset main --to posix
# Go on only if this worked. The next command needs a file that says "posix"; the real one stays as it is.
sed 's/^\( *profile *= *\).*/\1"posix"/' /etc/nerofs/nerofs.toml | sudo tee /etc/nerofs/index-repair.toml >/dev/null
sudo -u nerofs nerofs-server switch-profile --config /etc/nerofs/index-repair.toml --dataset main --to mixed   # or windows, as it was
sudo rm /etc/nerofs/index-repair.toml
sudo systemctl start nerofs
sudo nerofs scrub start main
```

A dataset with snapshots refuses the first command, and nothing changes: start the service again with `sudo systemctl start nerofs`. The server
cannot build the index of such a dataset yet. Restore the files that cannot be opened from the backup under other names, and keep the dataset:
nothing in it is lost.

If the switch back is refused because of names that differ only by case, somebody made the second one while the index was wrong. The dataset is now `posix`:

1. Remove `index-repair.toml`, set `profile = "posix"` in `/etc/nerofs/nerofs.toml` and start the service.
2. Rename one of the two names in the message, from a client. Both files are whole.
3. Stop the service, run the command with `--to mixed` (or `windows`) and `/etc/nerofs/nerofs.toml`, set the old `profile` there again and start the service.
   Then run `sudo nerofs scrub start main`.

**Journal.** Nothing to do. The server has stored what it describes elsewhere and removes the damaged part. `scrub status` says when something was last repaired.

*"the disk of data_dir answers no read"* is about the disk or its cable, not about single files, so no file is reported as damaged. The check goes on when the
disk answers again.

### 5.11 Spaces for single persons

**Status: Experimental.** A space is a folder for one person with a limit. It is made with one command, without a restart. Phones, PCs and Macs open it through
the SMB bridge ([`SMB_BRIDGE.md`](SMB_BRIDGE.md#10-a-space-for-each-person)); without the bridge it can only be mounted with NFS on the server itself.

1. Add a dataset that is used for nothing else, and the table. The numbers are the most that anybody can ever ask for:

   ```toml
   [[zone]]
   name = "bridge"
   trusted = true
   cidrs = ["127.0.0.1/32"]

   [[dataset]]
   name = "people"
   journal_dir = "/var/lib/nerofs/people/journal"
   metadata_dir = "/var/lib/nerofs/people/metadata"
   data_dir = "/var/lib/nerofs/people/data"

   [spaces]
   dataset = "people"
   zones = ["bridge"]
   max_spaces = 20
   max_space_gib = 100
   max_total_gib = 1000
   ```

   With the SMB bridge, add `shown_uid` and `shown_gid` as `nerofs-smb-bridge install` prints them.

   An NFS listener must have the zone `bridge` in its `zones`. All keys: [`CONFIGURATION.md`](CONFIGURATION.md).
2. `sudo systemctl restart nerofs`, then `sudo nerofs space list`.

| Command | What it does |
|---|---|
| `sudo nerofs space list` | Every space, open or closed, with its number and what it uses |
| `sudo nerofs space create anna --size 100GiB` | Makes it. The same command again changes nothing |
| `sudo nerofs space limit anna --size 200GiB` | Changes the limit |
| `sudo nerofs space close anna` | Ends the access at once. The files stay |
| `sudo nerofs space open anna` | Lets it be used again |

- The name of a closed space stays taken, so that nobody gets the space of somebody else by mistake. To give it to another person all the same: `space create anna --size 100GiB
  --beside-closed`. The new space is empty and has another number; the old one keeps its files. When several have one name, `--id` says which you mean.
- A closed space still counts for `max_spaces` and `max_total_gib`. A smaller limit frees some of it: `space limit anna --id NUMBER --size 1MiB` deletes nothing.
- Names have 2 to 20 small letters, digits and `-`. Names that mean something to Linux or Samba are refused.
- Every request and its result is in the log: `journalctl -u nerofs --grep audit`.
- **Back up this dataset before other people put files in it.** Going back to an old copy takes everybody in it back.

**Deleting a closed space** has no command yet. This deletes the files of that person for good, and stops the server for a moment twice:

1. Put a `#` before every line of `[spaces]`, add this, and restart the service:

   ```toml
   [[export]]
   name = "closed-spaces"
   dataset = "people"
   path = "/closed"
   zones = ["bridge"]
   root_squash = false
   ```
2. `sudo mount -t nfs -o vers=3,tcp,port=PORT,mountport=PORT,nolock 127.0.0.1:/closed-spaces /mnt`, with the port of the listener. `sudo ls /mnt` shows folders such as `anna-1900000000`: the
   name and the number.
3. Delete exactly that folder: `sudo rm -r --one-file-system /mnt/anna-1900000000`. Then `sudo umount /mnt`.
4. Take the export out, bring `[spaces]` back and restart. Its number is never given again.

*"the dataset for spaces is not as NeroFS leaves it"*: something in it was made or changed by other means, and the message names it. Put it back as it was, over an export like the one above.
Nothing is lost, and the next `nerofs space` command looks again.

**The socket for spaces.** With `socket = "/run/nerofs-spaces/spaces.sock"` in `[spaces]`, whoever is in the group `nerofs-spaces` can list, make and close spaces and set their
limits. It cannot read or delete a file, open a closed space, or give its name away, and it cannot set a limit below what is in use. Closings and lowered limits together
are at most 5 in an hour. It is for a program that brings orders from elsewhere, such as the next one. Leave it out if you have none.

### 5.12 Spaces that people ask for in NeroNet

**Status: Experimental.** In NeroNet somebody asks for a space, and an administrator says yes. `nerofs-spaces` on this server asks NeroNet every three seconds for what waits, does it,
and tells the result. NeroNet never connects to this server.

1. Spaces work (section 5.11), with the SMB bridge ([`SMB_BRIDGE.md`](SMB_BRIDGE.md#10-a-space-for-each-person)).
2. Add `socket = "/run/nerofs-spaces/spaces.sock"` to `[spaces]`, then `sudo systemctl restart nerofs`.
3. In NeroNet add this file server. It shows a token once.
4. `sudo nerofs-spaces connect https://neronet.example.org`, with the address of your NeroNet, and paste the token. It is tried before anything is saved.

*"this machine does not trust the certificate"*: your NeroNet has a certificate of an authority of its own. Copy the certificate of that authority to
`/usr/local/share/ca-certificates/neronet.crt`, run `sudo update-ca-certificates` and connect again.

`systemctl status nerofs-spaces` shows whether it works, and `journalctl -u nerofs-spaces` what it did. `sudo nerofs-spaces disconnect` stops it and forgets the token; the spaces stay.

- **The ceilings are yours.** Whatever NeroNet orders, `max_spaces`, `max_space_gib` and `max_total_gib` hold.
- NeroNet knows whole GB, counted as on the box of a disk: 20 GB are 20,000,000,000 bytes, and `nerofs space list` shows 18.6 GiB. If you set another limit here, such as `100GiB`, NeroNet shows the whole GB below it, 107.
- It changes and reports only spaces that it made. One that you made by hand is refused as `not_ours`, and NeroNet does not hear of it.
- It gives one first password for each new, empty space. A later password, and opening a closed space, need you on this server: `nerofs-smb-bridge space-password anna`,
  `nerofs space open anna`.
- **If somebody took over NeroNet,** they could make and close spaces within your ceilings and see the first passwords given meanwhile. Those stay good until you replace them:
  `sudo nerofs-spaces disconnect`, then `sudo nerofs-smb-bridge replace-space-passwords --since "2026-12-24 18:00"`. They could not read a file or get a later password.
- `/var/lib/nerofs-orders/orders.json` says which orders were done and which spaces are NeroNet's. An order that comes a second time, as from a restored NeroNet, gets its old answer.
  Without this file the spaces go on, but NeroNet can no longer change them.
- **Another NeroNet.** With spaces already here, `connect` to another address stops and asks which it is: `--moved` for the same NeroNet at a new address, which keeps its spaces, or
  `--another`, which gets none of them. Add `--another` also when a new, empty NeroNet has the old address.
- **When an older copy of this server comes back,** it would give numbers a second time that NeroNet knows as other spaces. Before `nerofs` starts, set `first_id` in `[spaces]` to a
  number well above all that were given, for example 1000 above the highest that `sudo nerofs space list` or NeroNet shows. If you forget it, NeroNet refuses the new space, it is closed here
  again, and `journalctl -u nerofs-spaces` names `first_id`. Spaces made after the copy are gone here, and NeroNet says so beside each.
- **When an older copy of NeroNet comes back,** it does not know the spaces made since. They stay open, and nobody closes them when their person goes. Go through `sudo nerofs space list`, and close
  what NeroNet does not show.
- While an order waits because `nerofs` does not answer, do not make a space of the same name by hand: the order would take yours as its own work.
- `sudo nerofs space list` shows every space of this server, also one that NeroNet does not know. That can happen when this server was away for more than a day, and somebody asked for the
  same name again meanwhile. Close it with `sudo nerofs space close NAME`; its files stay.

### 5.13 The web console with a shared sign-in
Off without `[login]`. It lets people come in with the sign-in that they use for other programs too, such as NeroID. Any server for OpenID Connect works if it signs with `ES256`, gives
renewal tokens for `offline_access`, and names the groups of a person as `nero_nerofs_viewer@HOST` or `nero_nerofs_person@HOST`, where `HOST` is the one of the issuer.

Before you begin, the page needs a name that browsers reach at home and a certificate that they trust (`certificate`, `key`), or everybody gets a warning in the middle of the sign-in. Keep
one owner with a password here: that is the way in when the shared sign-in is down.

1. On the server of NeroID, with the address of this page and `/oidc/callback` behind it:

   ```sh
   sudo neroid-product add nerofs https://NAME:9443/oidc/callback
   ```
2. The secret is now in `/etc/neroid/nerofs.secret` there; delete it there at the end. On this server, put it into a file that only root and the page can read. Nothing shows it on the screen or keeps it in the history of the shell:

   ```sh
   sudo install -m 0640 -o root -g nerofs-console /dev/null /etc/nerofs/console-login.secret
   sudo sh -c 'printf "Secret: "; stty -echo; IFS= read -r s; stty echo; echo; printf %s "$s" > /etc/nerofs/console-login.secret'
   ```
3. Add this to `/etc/nerofs/console.toml` and restart the page with `sudo systemctl restart nerofs-console`:

   ```toml
   [login]
   issuer = "https://iam.example.org/oauth2/openid/nerofs"
   page = "https://NAME:9443"
   # server = "192.0.2.55:443"   # if this machine may ask no name server
   ```

   If a firewall on this machine keeps the user `nerofs-console` from making connections, allow it this one address and port and no other.
4. Sign in with your password here. Under *Users*, *NeroID*, choose *Read keys*. Compare it with `sudo neroid-product show nerofs` on the other server, and turn it on.
5. People who have an account here already connect it on their own page (their name, top right). Everybody else just signs in; they get the role of their group. For *personal space only* an
   owner then chooses their space under *Users*.
   A space that is closed stands last in that list, with "closed" beside it: a new space can have the same name, and the files in the closed one are somebody else's.

- **Block somebody**: at the shared sign-in. They are out here after 15 minutes at the latest, or at once with *Sign out of all sessions* on their page under *Users*. An owner has a password here as well, so
  remove an owner here too.
- **"NeroID is using a signing key that hasn't been accepted"**: if somebody renewed the key there, compare and accept the new one under *Users*, *NeroID*: whoever came in from there signs in again. If nobody did, do not.
- **"NeroID rejects this console"**: the secret is wrong or was changed. Repeat step 2 and restart the page.
- **"The client secret file ... is missing or unreadable"**: the page works, but only with passwords here, and connected people who are not owners wait. Repeat step 2 and restart the page.
- **"The file login.json ... can't be read"**: owners come in with their password; connected people who are not owners wait. Put back the copy of `/var/lib/nerofs-console/login.json` and restart
  the page, or compare and accept the keys again under *Users*, *NeroID*. Turning it off there lets connected people use their password here again.
- **"Sign-in with NeroID is blocked"**: an owner typed 10 wrong codes of the app after the shared sign-in, or somebody who uses theirs did. Their password here still works, and signing in with it unblocks this way.
- **Turn it off** in the page, or remove `[login]`. Whoever came in from there is signed out, and connected people can use their password here again, also those who are blocked there.
- **An older version** of `nerofs-console` does not start once somebody is connected or came in from there: it could not tell who may come in. Go on with the newer one, or put back the copy of
  `/var/lib/nerofs-console` that you made before.

### 5.14 Old versions for everybody, without commands
Experimental, off by default. The server can let the web console show people their own files as they were on a day, and bring one back. This section sets up the server; the page needs
`versions` in `console.toml` too (section 5.8).

It works for shares with one person behind them, in a dataset in object mode that has snapshots (section 5.7):

- every space (section 5.11), and
- an `[[export]]` with `all_squash = true` and an `anon_uid` that no other export has.

Under `[admin]` in `/etc/nerofs/nerofs.toml`, then restart the server at a quiet time:

```toml
versions_socket = "/run/nerofs-versions/versions.sock"
versions_shares = ["spaces"]        # all spaces; or the names of exports, such as ["anna"]
```

- **What a person gets** is what was theirs in the snapshot, is still theirs, and is open to them today. If you closed a file or a folder since, or gave it to somebody else, they do not find it, also not under its old name. What
  was deleted, they find.
- **To take a file away from somebody, change its owner or its rights.** Moving it into a folder that is closed to them is not enough: as long as the file is theirs, its old versions are too.
- The old version lies beside the file of today, which is never replaced. It counts against their limit.
- **One search for everything that is gone**: in a space it also finds what the SMB bridge still has among the deleted files. Those are moved back to where they were, which works also when the space is full, 60 an hour.
- 60 things an hour from the snapshots for each share, also right after a restart, one at a time. A copy never takes the last hundredth of the room for files (4 GiB at most). With `nerofs snapshot recover` you can always do it for them.
- **What changed in a folder**: from one snapshot to the next, and what differs between a snapshot and today. It follows the same rules: what somebody may not see is not counted either.
- **Whoever is in the group `nerofs-versions` sees the names of files in these shares**, also of deleted ones. The user of the web console is, and nobody else should be. List only the shares that need it.
- **Do not list a share that several people use**, for example a folder of the SMB bridge with more than one account: they all have the same number, so each of them would be shown everything in it. What the
  bridge keeps of deleted files is left out there, because nothing says whose it is.
- Who brought back what is in the log: `journalctl -u nerofs --grep my_recover`. For an encrypted dataset without the name of the file, because the log outlives a secure erase.

### 5.15 Ask the disks how they are
Disks count their own errors, and some say so before they fail. The server is not allowed to ask them, on purpose. A small program of its own can, and tells the server:

```bash
sudo apt install --no-install-recommends smartmontools
sudo systemctl enable --now nerofs-disks.timer
sudo nerofs-disks
```

The last line shows the answer now: each disk under your datasets, also below RAID, LVM and encryption. The timer asks four times a day. If a disk warns, the alert `disk-worn` comes up in `sudo nerofs status` and
wherever you get your alerts. Then check your backup, and plan a new disk.

- **"says nothing bad" is no promise.** In a [study of 67,814 disks](https://www.backblaze.com/blog/what-smart-stats-indicate-hard-drive-failures/) about a quarter of those that failed had said nothing before. Only a backup helps against that.
- **"unknown"** means that the disk says nothing. Inside a virtual machine that is normal: the disks there are not real, and some always claim to be well, which is not believed. Run the program where the real disks are; in Proxmox, look at
  *Disks* of the node. Many USB cases, RAID controllers and ZFS also say nothing here.
- Errors that were counted warn for 30 days after the last new one. At the first look nobody knows how old they are, so they count as new.
- A disk that sleeps is not woken, unless it has slept for a week.
- The program runs as root, because only root may ask a disk. It has no network, listens to nobody, takes nothing from the server, and opens the disks for reading only. Turn it off with `sudo systemctl disable --now nerofs-disks.timer`, and remove
  `/var/lib/nerofs-disks` to end an open alert. The same helps if the alert stays after the disk was replaced, because another disk is always "unknown".
### 5.16 Alerts through NeroNet without a node here

**Status: Experimental.** `nerofs-spaces` can bring the alerts of `nerofs status` to NeroNet, which tells its administrators on their phones. Use it when no NeroNet node runs on this
machine. If one does, use that (section 5, *Alerts on your phone through NeroNet*): NeroFS has one receiver only.

- **This server is connected for spaces already** (section 5.12): `sudo nerofs-spaces alerts on`. `sudo nerofs-spaces alerts off` ends it, and the spaces go on.
- **Without spaces:** in NeroNet add this file server, then `sudo nerofs-spaces connect https://neronet.example.org --alerts-only`, and paste the token. `[spaces]` and the SMB bridge are not
  needed, and nobody can ask for a space here. `sudo nerofs-spaces disconnect` ends it.

`sudo nerofs alerts neronet` shows how it goes. What NeroNet gets, and how often a phone rings, is as with a node: codes and times with made-up ids, never a name or a path.

- NeroNet cannot turn it on or off from there.
- After a token stopped working, `nerofs alerts neronet` still shows the last list that was taken, until the next one, a minute at most. `journalctl -u nerofs-spaces` says it at once.
- *"this NeroNet does not take alerts from a file server yet"*: update NeroNet.
- If NeroNet is away, the lists wait here and NeroFS says that they were taken. They are in memory only; after a restart NeroFS brings them again within a minute.
- NeroNet says when it hears nothing from here for 15 minutes, or for 2 hours after an orderly stop. While the power is off at home and NeroNet runs there too, nobody can tell you.
- Only the server and root can write to `/run/nerofs-alerts/neronet.sock`. `nerofs-spaces` cannot change anything in NeroFS through it.
- **If somebody stole the token,** they could send NeroNet false alerts, or say that all is well here. `sudo nerofs status` and the web console go on telling the truth. A new token in NeroNet ends it;
  `connect` again with that one.

### 5.17 Who changed what

NeroFS can keep a record of who made, changed, renamed or deleted what. It is off until you ask for it. Tell the people concerned first: it says what
each of them does.

```toml
[audit]
datasets = ["main"]
```

Restart the server. [CONFIGURATION.md](CONFIGURATION.md#audit-optional-one) has the other keys: record reads too (`opened`), report a change only when its record is on disk
(`strict`), how long and how much is kept. Then:

```sh
sudo nerofs audit list main                                  # the last 100 changes, the newest first
sudo nerofs audit list main --kind deleted --path /photos    # who deleted something there
sudo nerofs audit list main --user 1000 --since 7d           # what one user did in the last week
sudo nerofs audit list main --kind read,refused --since 2026-12-24    # needs `opened` for reads
sudo nerofs audit verify main                                # is the record whole
```

To see it in the web console too (section 5.8), give the record a socket, tell the console where it is, and restart both, `nerofs` first:

```toml
# /etc/nerofs/nerofs.toml, under [audit]
socket = "/run/nerofs-audit/audit.sock"

# /etc/nerofs/console.toml, before the first line in square brackets
audit = "/run/nerofs-audit/audit.sock"
```

Owners then find the *Audit log* under *Shared folders*. It opens with what was deleted in the last 7 days. It asks for the password and a new code, stays open for a quarter of an hour in that browser, and
works only at home or through NeroNet. Your viewers never see it. All owners together have 240 pages an hour.

*Permissions* stands beside it and opens the same way. Type a folder or a file, or go down from the top: for each share that leads there you see who can read and change it, and for those without access which folder on the way is
closed. "Depends on group 50" means that the device says in which groups its user is, and this server cannot know that before. It is about NFS, and about people, not computers: it does not say that a listener asks for TLS or for a certificate (section 5.18). Whoever comes through the SMB bridge
counts as the one user of that share. The page changes nothing.
"Can still delete the file" stands beside somebody who may not change a file but may write in its folder: they can delete it, or put another one in its place.

*History*, under *Shared folders*, opens the same way and shows a folder over the last six weeks: a taller patch means more files changed on that day, an orange dot means that ten or more were deleted. Choose a day to
see what is different today. It compares the snapshots that are kept, so it knows nothing of a file that came and went between two of them. People with a space of their own find the same page for
their own files under *Restore files*, and can bring back what they see there.

The numbers come through the same socket: how many files are new, changed, moved and gone from one snapshot to the next, and which ones between a snapshot and today. As root you can ask for it too:

```sh
sudo curl -s --unix-socket /run/nerofs/admin.sock 'http://x/v1/datasets/main/story?path=/projects'
sudo curl -s --unix-socket /run/nerofs/admin.sock 'http://x/v1/datasets/main/snapshots/12/changes?path=/projects&change=gone'
```

An answer takes at most about 3 seconds. In a very large folder the older snapshots then have `null` instead of numbers, and a list says `partial`: that means "not looked at", never "nothing". Each question is in the record, without the path.

- **Who** is a user number and the address of the machine. A client can claim any number that the rules of the share let it have, so the address stands beside it. People who
  share a folder of the SMB bridge are one user here; each space has its own.
  In the console a name stands before the number, "Anna (1000)". It is the name of today: the number may have been somebody else's before.
- Paths begin at the top of the dataset. A name without a slash means that the folders around it are not known any more. `--path` finds a part of a path, in small or large letters.
- Many writes or reads of one file are two lines: the first one at once, the others together later, with their number.
- "deleted" is also a file that the SMB bridge moved into its bin, or that another one replaced.
- In an encrypted dataset the names are gone after a secure erase; the line stays.
- Whatever you look for, the answer also has the places where something can be hidden from it: events that are missing, a damaged part of the record, a start after a power cut, and events that were counted
  together on a busy day, of which only the first and the last name are known.
- **That you looked is recorded too**, with your user number and what you asked for. For the web console the record has the name that the console gave.
- `audit verify` finds damage. It cannot find a record that somebody with all rights on this machine shortened or wrote anew. If that matters to you, send the server's log
  to another machine as it is written (for example with `systemd-journal-upload`). It has a line `record_head` at each start, each end and once an hour. Take `head=` from one of
  them there, and run `sudo nerofs audit verify main --head RECORD:NUMBER:HASH`: it says whether the record still holds everything up to there. RECORD is the name
  of the record: one that began anew, because `/var/lib/nerofs/state` was not brought along to another machine, has another one.
- Alerts tell you when the record cannot be written, is damaged, or does not reach back as far as `keep_days`.
- A backup does not hold the record. Going back to a snapshot does not change it. After a restore bring it back as in section 7.

### 5.18 NFS over TLS

Without it whoever listens on the network can read files, names and user numbers, and change them on the way. SMB and NeroNet encrypt by themselves; this is for NFS clients
that come over an ordinary network. It is off until you give a listener a certificate.

You need a certificate for the name that clients mount, from a CA that they trust. In `/etc/nerofs/tls`, a directory of root that only root can write to:

```sh
sudo install -d -o root -g nerofs -m 750 /etc/nerofs/tls
sudo install -o root -g nerofs -m 640 nas.pem nas.key /etc/nerofs/tls/
```

```toml
# directly under the [[listener]] of NFS
[listener.tls]
cert_file = "/etc/nerofs/tls/nas.pem"
key_file = "/etc/nerofs/tls/nas.key"
required = false
```

Run `sudo -u nerofs nerofs-server check --config /etc/nerofs/nerofs.toml`, as the user of the service, because root could read a key that the service cannot. Then restart. `required = false` serves
old and new clients side by side. Once all of them use TLS, take that line out: from then on files are reachable through TLS only **on this listener**. Another NFS listener for the same zone needs the
table too, or it serves the same files in clear text; `check` and the log of each start say so.

A Linux client needs a kernel with TLS for RPC (6.5 or newer), and the service `tlshd` of the package `ktls-utils`, which must trust your CA (`x509.truststore` in
`/etc/tlshd.conf`) if the system does not. Then:

```sh
sudo mount -t nfs -o vers=3,proto=tcp,nolock,port=2049,mountport=2049,xprtsec=tls nas.example:/proj /mnt
```

With `client_ca_file` in the table only computers with a certificate of that CA get at files. On the client the certificate and key go under `[authenticate.client]` in `/etc/tlshd.conf`, and
the option is `xprtsec=mtls`.

- **What it does not do.** TLS protects the way and tells the client that it talks to the right server. `client_ca_file` says which **computers** may come. Who the user is remains what
  that computer claims, so its zone must still be one you trust.
- A client's certificate must come directly or through its own chain from that CA. If it names purposes (extended key usage), `clientAuth` must be among them.
- The mount itself goes in clear text on Linux, so others on the network can see the name of the share and its handle. The handle alone is of no use without TLS, and
  with `client_ca_file` not without a certificate. But without `client_ca_file` every computer of the zone can still mount.
- Somebody who can change what is on the way can keep the client from TLS. `xprtsec=tls` then fails and does not go on in clear text; a mount without that option would.
- A renewed certificate needs no restart: replace both files. Certificates of clients cannot be called back one by one; use a CA for this purpose alone, and a new one if a key was lost.
- The log says `tls_refused` with the start of the reason when a client does not come in. With `client_ca_file` it says `tls_client` with the SHA-256 fingerprint of the
  certificate when one does, so that you can find the computer behind a connection.
- Tried with a client written for the tests and, on 27 December 2026, in the lab with the client of Linux. Try it with your own clients before you rely on it.

### 5.19 Many files deleted or rewritten at once

A program that encrypts files, or a mistake with a large folder, changes many old files in a short time. NeroFS can notice that, tell you, and keep a
snapshot from before. It is off until the dataset has this table (all keys: [CONFIGURATION.md](CONFIGURATION.md#many-changes)):

```toml
[dataset.many_changes]
```

Restart the server. From then on, 200 old files of one user in ten minutes, or 1000 in 24 hours, open the urgent alert `many-changes`. A file is old after an hour, so imports and downloads do not count.

**Nobody is ever blocked**, because a clean-up looks the same as an attack.

When the alert comes:

1. `sudo nerofs status` says how many files, which user number, and the names of the snapshots that are kept.
2. **Was it you?** Then `sudo nerofs changes ok main`. The alert goes within a minute, and its snapshots belong to the schedule again, which may then remove them.
   `sudo nerofs changes ok main --keep` keeps them. After a power cut, or if the table was away meanwhile, they stay kept in any case, and the command says how to give them back.
3. **If nobody meant it, first stop the device that does it:** switch it off or take it off the network. If you do not know which one it is, stop the service: `sudo systemctl stop nerofs`.
   With a record (section 5.17), `sudo nerofs audit list main --user 1000 --since 1h` shows the address.
   The user number is what the device says, so it can name somebody who did nothing. Look for the device first, and blame nobody.
4. Look into the snapshot with `sudo nerofs snapshot files main NAME`, and bring folders back with `sudo nerofs snapshot recover main NAME /FOLDER` (section 5.7). They come back beside what is there now.
   Delete no backup until all is well.
5. At the end `sudo nerofs changes ok main --keep`.

- **Which snapshot:** the newest one from before the first of these changes. If there is none, the oldest one from after it, or the server takes one now. Then what was gone by that time is not
  in it, and the alert says so. So let the schedule take one every hour.
- **Sometimes there are two:** if a few old files were deleted slowly before, and then many fast, the older snapshot has everything and the newer one has more of that day's work. Take what you can from the newer one,
  and the rest from the older one. If another user began earlier, an older one is kept for that too.
- As long as the alert is open, its numbers grow. No more than one snapshot is ever taken for it.
- While a snapshot is kept or taken, everybody who writes waits for a moment, as when the schedule takes one.
- `changes ok` gives back only what the alert itself kept. A snapshot that you kept with `snapshot keep` stays, and so does one that the server took for the alert: delete that yourself.
- **A dataset in native mode has no snapshots.** There the alert only tells you; a backup is what helps.
- **What counts:** deleting a file, moving it into the bin of the SMB bridge, replacing it with another file, and writing over what it holds or making it shorter, once a day for each file.
  Not a write at the end, as in a log.
- **What it does not see:** changes below both limits, a folder that is moved into the bin or becomes one as a whole, a file under a name that belongs to the bridge, small additions to files below 64 KiB that also change what is there, and somebody with root on this server. A client that can claim any user number can spread its changes over many. It does not look into the files.
- People who share a folder of the SMB bridge are one user here, and so is everybody behind an export with `all_squash`: their changes add up.

## 6. Backup

A dataset is its journal, metadata and data **together**. File names, folders and permissions exist
only in the metadata; the data directory alone is a pile of numbered files. Copying the directories
while the server runs gives a copy that may not open. Use the tool:

```sh
sudo nerofs-backup create --to /mnt/backup --service nerofs
```

It stops the service, copies every configured dataset and the configuration file into a new
directory such as `/mnt/backup/nerofs-20260101T020000Z`, and starts the service again, also when
the copy fails or your session is cut off. **The share is unavailable during the copy**, so its length is how long it takes to
read all your data once. For datasets in object mode there is also a backup without a stop: section 6.4.

A dataset that cannot be read, for example because its disk is missing, is left out: the others are saved, the
command says which one is missing and fails.

Without `--service` the tool never stops anything: it refuses a dataset that a server has open.

Before it stops the service the tool checks that the copy fits on the backup disk. `--other-disk` also refuses a
directory on the system disk or on the disk of a dataset, which is what you get when the backup disk is not mounted.

Every backup is complete (also a live one, section 6.4: any other can be deleted), and the tool deletes old ones only if you say how many stay (section 6.1). A backup contains
all your files unencrypted (those of an encrypted dataset stay encrypted) and the keys that sign NFS handles; it is readable
by root only. Keep it that way where you copy it.

**The checksums in a backup find damage, not a forgery.** They are stored next to the archives, so whoever can change
the backup can change them too. A drill that passed does not say who made the backup either. `create` therefore
prints the SHA-256 of the manifest, and the manifest has the checksums of everything else. Note it somewhere the backup disk
does not reach, such as a password manager or another machine (the nightly backup writes it to `journalctl -u nerofs-backup`,
which is only on this one), and give it back when the backup comes from a disk or a machine that others can write to:

```sh
sudo nerofs-backup restore --from /mnt/backup/nerofs-20260101T020000Z --manifest-sha256 SUM
```

`verify`, `drill` and `restore` then refuse a backup that is not the one you noted. Without a noted checksum, restore only
backups from a place that nobody else can change.

A backup counts only once it has been restored. This does it without touching the live dataset:

```sh
sudo nerofs-backup drill --from /mnt/backup/nerofs-20260101T020000Z --workdir /mnt/scratch
```

The drill checks all checksums, restores into a temporary directory below `--workdir` (which needs
room for a full copy and must be reachable by the user `nerofs`; without the option it is `/var/tmp`; a directory that this user can change is refused), opens every dataset there, checks
that every file still has its data to the end, and removes the copy. **Never delete older backups
before the newest one has passed its drill:** `create` copies a dataset as it is, also one that has
already lost files, for example because the data disk was not mounted. The drill cannot find bytes
that changed on the disk before the backup; NeroFS does not checksum file contents in this mode.
In object mode it can: the drill reads every byte, and also what only a snapshot still has. A dataset with an S3 store is saved from
`data_dir` alone. The bucket is never asked, so the drill fails if only the bucket has a part of a file.
`nerofs-backup verify --from ...` checks only the checksums and the contents list of the copy: it says that the
copy is unchanged, the drill says that it is complete.

`verify`, `drill` and `restore` look at every entry of the archives before they unpack anything. They take only what a dataset
consists of, regular files and directories with paths inside the dataset (and a second name for such a file, which a killed first start leaves
behind), and refuse symbolic links, devices, pipes and set-user-ID files. `create` leaves out a dataset with such a file in its
directories, names the file and fails: move it away. They also refuse an archive that would need more than 2 GiB of memory to
read, and check the free space for its files before they write. `restore` makes missing directories as the user `nerofs`, so that
user must be able to write in the directory above, unless only root can. A drill also fails when a dataset in the saved configuration is not in the backup.

A drill that passes is noted in the backup. `create --drill` runs it at once, after the service has started again.
`nerofs-backup status --in /mnt/backup` lists the backups and fails when the newest one, or the newest one that passed its
drill, is more than 26 hours old (`--max-age HOURS` changes that). It also fails when the newest one has a file that an earlier check found
damaged, or lacks a dataset. (One in native mode may be missing in a live backup while another proven one of that age has it, see 6.4.) It reads notes and the sizes of the files, not their
contents: run `drill` again now and then, because a disk can damage a backup later.

### 6.1 Every night

The package has two timers, both off until you turn them on. One command goes the whole way, from no backup to one that was proven and one every night:

```sh
sudo nerofs-backup setup                              # names the disks that fit
sudo nerofs-backup setup --to /mnt/backup/nerofs
```

The disk must be connected, formatted with ext4 or XFS, mounted, and in `/etc/fstab` so that it is there after a restart. For a virtual machine, a virtual disk
that is stored on the same physical disk as the data does not count, and the command cannot see that from inside: look on the host.
It checks that the disk is another one than those of the system and the data, that nobody but root can change the directory, that there is room for a backup and
its drill, and that each encrypted dataset has its key copy (section 6.2). Then it says that the shares are away during the copy, and asks. With `yes` it makes the
first backup with its drill, and only if that one passed it writes `/etc/nerofs/backup.env` with the rule for old backups (`--keep`, below) and **turns the timers on**. That first run removes no old backup. Whatever
happens before, a failed check, a backup that did not pass, a full disk, Ctrl-C or a power cut, the settings are as before, so a nightly backup that was on goes on to its old place.
While a backup runs, `setup` refuses. After Ctrl-C a backup that has begun goes on by itself, and removes no older one; `sudo systemctl stop nerofs-backup` ends it and starts the server again.
`--live` is for datasets in object mode (section 6.4), `--workdir DIR` names the place of the drill, `--yes` does not ask. `--once` makes only the first
backup with its drill and leaves the timers as they are, and the rule for old backups; after 26 hours NeroFS then says that the backup is late, which is so. If a nightly backup was on already, it goes to the new place from then on.

The Backups page of the web console shows the same steps to whoever has no backup yet, and later the backups there are, the room on the disk and when the next one comes.
It reads what the last run or check wrote in `/var/lib/nerofs-backup/status.json`, so it can be up to 12 hours old, and it starts and deletes nothing.

By hand it is:

```sh
sudoedit /etc/nerofs/backup.env                       # NEROFS_BACKUP_DIR=/mnt/backup, and the other settings
sudo systemctl start nerofs-backup.service            # try it once now
sudo systemctl enable --now nerofs-backup.timer nerofs-backup-check.timer
```

`nerofs-backup.timer` makes a backup at 02:00 and runs its drill. **The share is unavailable during the copy**, unless you
turn on the live backup (section 6.4). A machine that
was off at 02:00 makes the backup when it starts again. The drill needs room for all your data in
`NEROFS_BACKUP_WORKDIR`, a directory that only root can change or one like `/var/tmp`. A backup that takes longer than 12 hours is
cut off (a live one goes on the next night); raise `TimeoutStartSec` with `systemctl edit nerofs-backup.service`. If the power
fails during a backup or a drill, the next one removes what it left unfinished (a live one goes on from it, section 6.4), or says
what to remove by hand: on some network disks it cannot tell whether another run still works there. `nerofs-backup-check.timer` runs `status`
at 08:00, at 20:00 and an hour after a start (raise
`NEROFS_BACKUP_MAX_AGE_HOURS` if a backup with its drill takes longer than six hours), so it also notices a backup that never started. A problem shows as a failed unit in `systemctl --failed` and in
`journalctl -u nerofs-backup -u nerofs-backup-check`, and `sudo nerofs status` says for each dataset when its backup is late or could not save it. To hear of it on a phone, see "Alerts on your phone through NeroNet" above. For Prometheus, `status --metrics FILE`
writes `nerofs_backup_newest_timestamp_seconds` and `nerofs_backup_newest_proven_timestamp_seconds` for the text file
collector of node_exporter; alert on their age.

To use another way of backup instead, turn both timers off and delete what the server knows of them, or it says for ever that the backup is late:

```sh
sudo systemctl disable --now nerofs-backup.timer nerofs-backup-check.timer
sudo rm -f /var/lib/nerofs-backup/status.json
```

**Old backups** go by a rule, `NEROFS_BACKUP_KEEP` in `/etc/nerofs/backup.env`. `7d,4w,6m` is what `setup` writes if every dataset has the table `[dataset.many_changes]` (section 5.19): one of each of the last 7 days that have any, of the last
4 such weeks and of the last 6 such months, about 17 in all. The nightly backup removes the others after its drill has passed. If the rule is empty, none is ever removed: when the
disk is full, the next backup is refused and the check fails a day later. By hand:

```sh
sudo nerofs-backup prune --in /mnt/backup/nerofs --keep 7d,4w,6m --dry-run    # says what would go, and why the others stay
sudo nerofs-backup prune --in /mnt/backup/nerofs --keep 7d,4w,6m
```

- What always stays: the newest backup, the newest of each dataset that passed its drill, everything newer than that, and what the tool cannot read or others can change. Each dataset counts for itself, so a weekly
  backup with a stop does not go because of the nightly live ones.
- **Nothing goes when the old backups may be all that is left:** while the alert `many-changes` is open, while nobody looks for it because a dataset has no such table, while the server does not answer, or if a dataset is less than half as large as in an older backup.
  The command says why and fails, and so does the nightly unit, although its backup is good. Look whether files are missing. If it was you, run the command by hand with `--smaller-is-right`, once: the larger backups from before are then no measure any more.
  `--without-server` is for a server that is stopped on purpose, or a dataset that you do not want to be watched.
- It cannot notice an attack that the alert did not see and that left the sizes as they were. The weeks and months are there for that: do not keep only days.
- After a power cut in the middle, what was half removed is in a hidden directory, `.nerofs-DATE.removing`, and the next run goes on with it. Until then it can still be whole: to have it back, rename it to `nerofs-DATE`.
- It waits for no other run: while a backup, a drill or a restore works in that directory, it removes nothing.

The tool leaves out a dataset with configuration keys it does not know, because part of such a dataset
could be somewhere it does not look. It saves the other datasets, names the one it left out and fails.

### 6.2 The keys of encrypted datasets

For encrypted datasets with a `local-file` key holder. Three things together open a backup of one, and two of them open nothing:

| What | Where | Who makes it |
|---|---|---|
| The backup, without any key | the backup disk | `nerofs-backup` |
| The key copy: the keys of the dataset, sealed under the root key | `copy_dir`, on another disk than the data, the system **and** the backup | the server, by itself |
| The root key (`kek_file`) | a place of your own, away from this machine: a password manager, a printed page in a safe | **you, once** |

**No NeroFS program ever copies the root key.** If this machine is gone and you have no copy of that file, nobody can open the backups,
the authors of NeroFS neither.

Why the keys are not in the backup: backups live for years, and with keys in it an old one would bring back what was erased for good
since. So only the newest key copy exists, and the server replaces it when keys change.

**Set it up once.** A small disk or stick that stays connected is enough, formatted with ext4 or XFS (a new stick usually is not: FAT and
exFAT know no owner of a file). A network disk is refused. A disk that hangs is given up after a minute, with the alert.
A stop or a restart of the server waits for it a few seconds at most: a process of its own (`nerofs-server key-copy-worker`) writes the copies, and stays
behind until the disk answers or is disconnected.

```sh
sudo mkdir -m 0700 /mnt/keys/nerofs && sudo chown nerofs: /mnt/keys/nerofs   # /mnt/keys is the mounted disk
sudoedit /etc/nerofs/nerofs.toml               # in the [[key_holder]] table: copy_dir = "/mnt/keys/nerofs"
sudo systemctl edit nerofs                     # the two lines below
sudo systemctl stop nerofs
sudo -u nerofs nerofs-server key-copy prepare --config /etc/nerofs/nerofs.toml
sudo systemctl start nerofs
sudo nerofs status                             # "Keys    its keys are copied, ..."
```

```ini
[Service]
ReadWritePaths=-/mnt/keys
```

Name the place where the disk is **mounted**, not the directory in it. systemd looks the path up before it starts the server, and for a
directory on a disk that hangs that lookup never ends: NeroFS would not start. The mount point needs no answer from the disk. The rights stay as
they are: the server can write only to the directory that belongs to it.

The `-` lets the server start without the disk. Then it serves your files, says so with the alert `key-copy-failed`, and writes nothing to
the empty directory: only the prepared place has the mark that it looks for. After you have connected the disk again, restart the server.

**Before you take out, repair or move any disk of NeroFS**, also one with your files, stop the server and look for a process that it left behind:

```sh
pgrep -af key-copy-worker
```

It should print nothing. A process there waits for a disk of the key copies that hangs, and as long as it is there **all disks of NeroFS stay in
use, even after `umount`**, which reports no error. Disconnect the disk that hangs and look again. If the process stays, shut the machine down
before you touch the other disks. The log says so too when the server stops.

**Show that you have the root key.** Bring the copy from where you keep it, for example on a stick, and try it. The server may run:

```sh
sudo sh -c 'runuser -u nerofs -- nerofs-server key-copy check --config /etc/nerofs/nerofs.toml --kek - < /mnt/stick/vault.kek'
```

It refuses the file that the server uses. It cannot know where another file came from: a copy that you make now, beside
the original, passes too and proves nothing. It fails too when this key opens a copy but not one that may be newer, as an older root key would. Until a check has passed, the drill of such a backup ends with an error, and the backup does not count as
proven. After six months `nerofs status` asks you to try it again.

**Restore.** `sudo nerofs-backup restore` as in section 7, with `--original-is-gone`: the restored dataset takes over the keys of its original,
so the two must never be in use together. The root key must be at `kek_file` first (owner `nerofs`, mode 0600) and the disk with the key copy
mounted; `--keys DIR` names it if it is somewhere else now. What was erased for good after the backup was made
is erased again, if the key copy was good at the time of that erase: while `key-copy-failed` is open it is not. A key holder that still knows newer keys
makes the restore refuse such an old copy; `--accept-older-keys` overrules that. It names every key copy that may be newer and does not open. If the restore stops half way, the dataset stays closed and the message names the command that ends it, `nerofs-server key-copy restore`; it can be repeated. Then make the
place yours, before you start the server:

```sh
sudo -u nerofs nerofs-server key-copy prepare --config /etc/nerofs/nerofs.toml --take-over
```

**The disk with the key copies is lost.** Nothing else is. Connect a new one, make the directory, and run `prepare` again.
If there is to be none any more: `key-copy give-up --dataset NAME --id ID` for each dataset (the id is in `dataset-id` in its `metadata_dir`). After
that no backup opens that was made until now, unless you still have a key copy.

An old directory of the dataset that you moved away (section 7) uses the same keys. It is a way back only until something is erased for good in the
restored one: then it never opens again.

What this cannot do:

- An old key copy that somebody kept (a snapshot of that disk, a copy in a cloud) still opens, together with the root key and an old backup, what was
  erased since. Do not copy that disk, and destroy it when you no longer need it. Nobody can prove that a flash disk forgot a file.
- Two partitions of one disk look like two disks. The server cannot tell; you can.
- With an OpenBao key holder the keys are in OpenBao, which has backups of its own, and `nerofs-backup` leaves the dataset out.

### 6.3 What the backup does not hold

`nerofs-backup` saves the datasets, `nerofs.toml` and, if there is one, the record of the orders from NeroNet: which spaces NeroNet made (`/var/lib/nerofs-orders/orders.json`). A restore puts
that record back where there is none, and never over a newer one. It holds the names of the spaces in clear text, also when the dataset is encrypted. Save the rest yourself if you want it back, as root and to a place that only root can read: some of it are secrets.

| What | Where | Without it |
|---|---|---|
| The root key and the key copies of encrypted datasets | section 6.2 | nobody opens the backup |
| The record of who changed what, silenced alerts | `/var/lib/nerofs/state` | the record begins anew |
| The other settings | `/etc/nerofs/console.toml`, `/etc/nerofs/backup.env`, what you added with `systemctl edit` | set them again |
| The certificate and key of NFS over TLS, if a listener has them | `/etc/nerofs/tls` (section 5.18) | the server does not start until they are there again: ask your CA for new ones |
| The people of the web console, its certificate | `/var/lib/nerofs-console` | invite them again |
| Names, passwords and settings of the SMB bridge | `/etc/nerosmb`, whole: with its `private/spaces.json` alone, nobody whose account is gone could get a first password again | add the users again, with new passwords |
| **The number of the user `nerosmb`** | `id nerosmb`; also `anon_uid` in `nerofs.toml` if you added the bridge as it printed | **all files from phones belong to this number** |
| The token for NeroNet | `/etc/nerofs-spaces` | make a new one: that is better than a copy |

The files that people deleted on the bridge and the old versions of snapshots are in the dataset, so the backup has them.

### 6.4 Without a stop: the live backup

**Status: Experimental.** For datasets in **object mode** only.

```sh
sudo nerofs-backup create --live --to /mnt/backup
```

Nobody loses a connection. For each dataset the server makes an *image*, the dataset at one moment (`nerofs backup-image
make`), the tool saves it and releases it. While an image is made, writes wait for a moment, as for a snapshot. While it
exists, what you delete gives its room back only with the release. If no server answers yet, for example right after a start of the machine, or
other work on the dataset goes on, the tool waits, two minutes at most.

For the nightly backup, set this in `/etc/nerofs/backup.env`; the timers stay as they are (section 6.1):

```sh
NEROFS_BACKUP_LIVE=--live
```

**What it takes.** The second backup copies only the files of data (*packs*) that are new. What the backup before already
has is taken over by a hard link, so it takes no room and no time. Each backup is still complete. The metadata and the
journal are copied whole each time. The drill still needs room for all your data.

**After an interruption**, run it again, or wait for the next night: a power cut, a kill, Ctrl-C, the limit of 12 hours of the nightly
unit, or a server that stopped during the copy. The packs that were copied stay in a hidden directory, `.nerofs-DATE.partial`, and the next live backup reads them once
and goes on from there. So a first backup of several TB may take several nights. That directory is no backup. It goes by itself: with the next live backup that has the
dataset, when it is 30 days old, when a new backup needs its room, and with any backup *with* a stop. The drill
does not go on from where it was: if it needs more than 12 hours, raise `TimeoutStartSec` (section 6.1).

**A pack that is damaged on the server.** A copy of it would have a correct checksum, so `nerofs-server verify-packs` looks into every new
pack once, at the copy. A pack that the disk does not give back completely counts as damaged too. The log says `DAMAGED ON THE SERVER` and what became of it:

- An older backup has the same pack whole: it is taken from there. The tool believes that it is the same one if size, beginning and end are equal, or all but a
  few blocks of 4 KiB. If more is gone, it does not guess.
- Only file contents in it are damaged: the backup holds the pack as it is, with zeros for what could not be read. A restore gives back all files but those with a damaged part.
- Its beginning, end or index is damaged, or it cannot be opened: the backup leaves it out, because no dataset opens with such a pack. Without
  it a dataset opens, and only the files with a part in it give an error.

In the last two cases the command ends with an error: **all else is saved, but keep your older backups**, look at the disk, and go on with
section 5.10. Each run tries that pack again until it is whole. The backup counts as proven only if its drill passes. If the disk gives nothing back of
more than 50 packs and more than a tenth of all, or of a file of the metadata or the journal, the dataset is not saved at all.

**Shared files rot together.** A file that several backups share is one file on the disk: if the disk damages it, all of them
are damaged. So each run reads about a thirtieth of what it takes over again, those not read for the longest first, and all
of it in about 30 runs. A damaged file is copied anew from the server, and the log says `DAMAGED BACKUP FILE` and names the
older backups that have it; their note of a passed drill is removed. The run still succeeds: **look for that line**
(`journalctl -u nerofs-backup | grep DAMAGED`) and check the disk. A second backup disk, filled in
turn, shares nothing with the first.

`verify` and `drill` read everything. What they find damaged is noted on the file itself (its sticky bit, `T` in `ls -l`), so every backup that shares it knows it: all of
them lose the note of their passed drill, the log names them, and the next live backup copies that file anew. **Make that one at once.** On a disk
that is read-only the note waits in `/var/lib/nerofs-backup/damage-not-noted.json` on this machine, and `status` fails until it could be written.

What the tool reads to prove a backup comes from the disk and not from memory (`verify`, `drill`, packs of an interrupted run). It cannot
do that for the cache of the disk itself, of a network disk or of ZFS.

Files are taken over only from backups that nobody but root can change. On a network disk that gives root's files to another user, or without hard
links, each backup copies everything.

What it does not do:

- It does not save datasets in native mode. See below if you have one beside others.
- A space that NeroNet makes while the images are made is in the backup, but after a restore NeroNet does not know it as
  its own (the record of the orders is saved just before the images, so that it never names a space that the backup does
  not have). The log says when that happened.
- It deletes old backups only by the rule of section 6.1. A file that several backups share goes with the last of them.
- It is no protection against what destroys the disk, and **none against malware**: a backup disk that stays mounted can be
  emptied by anything that runs as root on this machine. Keep a copy that is not connected.
- A tool of an older version refuses such a backup (`backup format 2`).

**A dataset in native mode beside others in object mode.** Keep `NEROFS_BACKUP_LIVE=--live` for every night, and once a week make a backup
with a stop, which holds all datasets:

```sh
sudo nerofs-backup create --to /mnt/backup --service nerofs --other-disk --drill --workdir /var/tmp
```

Do it at a time when the nightly one has long ended, for example from `/etc/cron.d`. It needs room for all your data, and removes what an
interrupted live backup had copied. The nightly one then succeeds as long as a backup of the last 8 days that passed its drill has the native dataset, and
fails otherwise. So that the check accepts a week too, set this in `/etc/nerofs/backup.env`:

```sh
NEROFS_BACKUP_MAX_AGE_HOURS=194
```

The price: what is new in the native dataset is up to a week old in the backup, and the check also takes 8 days to miss a nightly backup that never ran (one that failed still
shows at once in `systemctl --failed`). Never delete the newest backup with a stop.

## 7. Restore

Both kinds of backup are restored the same way. A restore copies the files; it never links a dataset to a backup. If it warns that packs were
damaged on the server when the backup was made, a file with a part in them gives an error when it is read: take that file from an older backup.

**Unmount the share on every client first.** Restoring fills **missing or empty** directories. The tool never overwrites a dataset, so move the
old one away first and delete it only when you are happy with the result:

```sh
sudo systemctl stop nerofs
sudo mv /var/lib/nerofs /var/lib/nerofs.old          # if there is an old one
sudo nerofs-backup restore --from /mnt/backup/nerofs-20260101T020000Z
sudo mv /var/lib/nerofs.old/state /var/lib/nerofs/   # what the server knows of itself: the record of who changed what, alerts
sudo systemctl start nerofs
```

If this server has spaces (section 5.11), raise `first_id` in `[spaces]` before that last command: section 5.12 says to what, and why.

Without the `mv` of `state` the record of who changed what (section 5.17) begins anew, and the old one stays in `nerofs.old`: do not delete that then.

With separate disks, move the dataset directories (`.../journal/main` and so on) instead, one by one.

On a new machine, install the package first and copy `nerofs.toml` from the backup to
`/etc/nerofs/`, changing addresses if they are different. The dataset names must match those in the
backup; the directories may be elsewhere. `--dataset NAME` restores one dataset, and `--owner USER`
is for a server that does not run as `nerofs`.

An encrypted dataset needs its keys as well: section 6.2, "Restore". Do not move its key holder directory away while other
datasets use it.

If the backup does not hold one of your datasets, the command above is refused. Do
not move the whole `/var/lib/nerofs` away then: move only the directories of the datasets that you restore, and restore
them one by one with `--dataset NAME`. A dataset whose directories are missing at the start of the server begins again as an empty one.

For a dataset in object mode, from whatever copy it comes, set `gc_interval_secs = 0` before the first start and keep it until you have checked the
files. Then the server deletes no data and removes no snapshot. For one with an S3 store the tool insists on it, and on `--original-is-gone`: a copy uses the same bucket as its original, and two servers on
one bucket destroy each other's data. When you allow it again, old snapshots go by their order and slowly, not because of their age.

Everything written after the backup is gone. Clients must mount the share again: `nerofs-backup restore` leaves
out the file `nfs-handle-keys`, so the server refuses every file handle from before the restore, and a client that stayed
mounted gets errors until it mounts again. This matters because file numbers given out after the backup are given
out again, and an old handle could reach a different file. If you go back in time **without** this tool, do that step yourself:

- A copy of the directories: delete `nfs-handle-keys` in the metadata directory of each dataset before you start the server.
- A snapshot of a virtual machine: disconnect its network before you go back, because the server may already run with the
  old keys. Then stop the service, delete the file for each dataset, start the service, and connect the network again.

### 7.1 Another machine takes over

For a dead or a new machine. Each step is one that this guide has elsewhere; **the whole way was not tried yet**, so keep the backup and the old disks until you are happy.

1. **The old machine never runs again** with these datasets: two servers for one dataset, one bucket or one set of keys destroy each other's data. Turn it off, and take away its automatic start and its
   network. **Do not delete it yet**, neither a virtual machine nor its disks: the next steps need what section 6.3 lists, and perhaps the disks. If it still starts, read that without a network and with
   the service off. Delete it only when everything works here and a new backup has passed its drill.
2. **The old numbers, before you install anything.** With the SMB bridge: `sudo groupadd --system --gid OLD nerosmb` and `sudo useradd --system --uid OLD --gid nerosmb --no-create-home --home-dir
   /var/lib/nerosmb --shell /usr/sbin/nologin nerosmb`. If you connect the old disks instead of restoring a backup, do the same for `nerofs`, whose home is `/var/lib/nerofs`: the files on them belong to its
   number. If a number is taken, use a system where it is not.
3. Install the package (section 3), and put `nerofs.toml` in its place: from the backup or from the old disk. Change addresses that are different. Do not start the server.
4. The data: restore (section 7, for encrypted datasets section 6.2), **or** mount the old disks at the same places (section 5.2).
5. What section 6.3 lists, as far as you have it. `state` belongs in `/var/lib/nerofs/` and to `nerofs` (`sudo chown -R nerofs: /var/lib/nerofs/state`), `/var/lib/nerofs-console` to
   `nerofs-console`.
6. `sudo systemctl enable --now nerofs`, then `sudo nerofs status`.
7. The bridge: `sudo nerofs-smb-bridge install` with your networks, `add-user` for each person, `space-password` for each space, `start` ([`SMB_BRIDGE.md`](SMB_BRIDGE.md)).
8. NeroNet: make a **new** token for this file server there and `sudo nerofs-spaces connect` with it. A token belongs to one machine.
9. Let the names that people use lead to the new address, in your DNS or in NeroNet. After a restore every NFS client mounts again.
10. Turn on the nightly backup (section 6.1), and make one with its drill at once.

With `[audit]`: `sudo nerofs audit verify DATASET` shows the name of the record. It is the old one if `state` came along.

## 8. Upgrade

**Policy until the first release:** the on-disk format may change in any version, and there may be no
converter.

- A server refuses a dataset in a format it does not know, with a message that names the format. It
  does not guess and does not convert.
- Datasets made by the mini-beta branches (`mb-1-gate`, `mb-2-nfs`, `mb-3-vfs`) or by Phase 1 code
  are refused by current builds. Copy the files out over NFS with the old build and into a new
  dataset with the new one.
- Going back to an older version on a dataset that a newer one has opened is **not supported**,
  even if it seems to start. Go back by restoring the backup taken before the upgrade.

The policy after the first release is not decided yet; it will be written here before that release.

**Update if your data is on ext4 (fixed on 23 December 2026).** Builds made before commit `7f405d0` have a fault that
needs three things together: files stored in native mode (the default), a data disk with ext4, and a write error on
that disk followed by a restart of NeroFS. A part of a file written at that moment could then show what the disk held
there before, such as a piece of a deleted file, to anybody who may read that file. We found it with a test that
makes disks fail; we know of no case in use. XFS did not show it in the same test. We have not
tested other file systems.

- Stop the service cleanly, update, and start it again. Without a disk error in the past there is nothing else to
  do. A clean stop matters because the journal of an older build does not hold what a full repair needs. The
  restart in the steps below is a clean stop too.
- If the data disk had write errors before the update, compare the files written around that time with a backup.
  Updating does not correct files that are already wrong.
- Do not go back to an older build with this dataset, which is not supported anyway (above). Restore the backup from
  before the update instead. An older build may refuse the journal.
- What remains: after such an error, a read can show old contents for a short time, until the error is noticed at the next
  checkpoint (30 seconds by default) and the dataset stops.

To upgrade:

```sh
sudo nerofs-backup create --to /mnt/backup --service nerofs     # 1. back up
sudo nerofs-backup drill --from /mnt/backup/nerofs-... --workdir /mnt/scratch
sudo apt install ./nerofs_NEW_amd64.deb                          # 2. install; the old server keeps running
sudo systemctl restart nerofs                                    # 3. switch over
journalctl -u nerofs -n 20                                       # 4. look for "nerofs-server ready"
```

Anything written between steps 1 and 3 is not in the backup. If `apt` says that `/etc/nerofs/nerofs.toml` was changed by you and
by the new package, keep yours (the default); new settings are in `/usr/share/doc/nerofs/nerofs.example.toml`. A script
does the same with `apt-get -o Dpkg::Options::=--force-confold install`.

To go back: stop the service, remove settings the old version does not know from `/etc/nerofs/nerofs.toml` (such as `[admin]`), move `/var/lib/nerofs` away, install the old package
(`sudo apt install --allow-downgrades ./nerofs_OLD_amd64.deb`), then restore (section 7) and bring `state` back as it says there.

## 9. Remove

```sh
sudo apt remove nerofs      # stops the service; keeps configuration and data
sudo apt purge nerofs       # also removes /etc/nerofs/nerofs.toml and the web console's accounts; still keeps the data
```

Neither deletes a dataset. When you are sure, delete `/var/lib/nerofs` yourself.

## 10. What was checked

`packaging/test/package-test.sh` runs in CI for every change, on clean Ubuntu 24.04 machines, x86_64
and aarch64, with the package built on Debian 12. 17 of 17 checks passed on both on 2026-12-22:
[run 51060160533](https://github.com/Mohamed-DN/NeroFs/actions/runs/51060160533), commit `27acad1`. The
same 17 checks passed on the project's lab VM on the same commit.

| Checked there | Not checked |
|---|---|
| install, sandboxed service, sections 4 and 6 to 9 with server and client on one machine | Debian itself, other distributions, the archive of section 3.2 |
| a killed server restarts and keeps acknowledged files; a crashed dataset can be backed up | loss of power |
| restore gives back identical contents, names, owners, modes, times and links | datasets larger than about 70 MB, separate disks (5.2), port 111 (5.4), a full disk (5.3) |
| the drill fails when one data file, or all of them, are missing | bytes that changed on disk before the backup |
| installing a package over a running service, and removing it | an upgrade that changes the on-disk format, and going back to an older version |
