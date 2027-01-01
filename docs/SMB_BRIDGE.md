# Open NeroFS from an iPhone: the SMB bridge

> Status: **Experimental**. Section 9 says what was tested and what was not.
>
> **NeroFS is beta software. Never keep the only copy of your data in it**, and that includes photos
> you delete from the phone after copying them here.

NeroFS speaks NFS, which an iPhone does not. The Files app of iPhone and iPad connects to file servers
over SMB. The bridge is Samba, configured to do one thing: offer one NeroFS export over encrypted SMB.
Macs and Windows PCs can use it too.

```text
iPhone ── SMB 3.1.1, encrypted ──> Samba (user nerosmb) ── NFS inside the machine ──> NeroFS
```

1. [What you get, and what you do not](#1-what-you-get-and-what-you-do-not)
2. [Install](#2-install)
3. [Connect it to NeroFS](#3-connect-it-to-nerofs)
4. [Add a user](#4-add-a-user)
5. [On the iPhone](#5-on-the-iphone)
6. [Away from home](#6-away-from-home)
7. [Security](#7-security)
8. [Problems](#8-problems)
9. [What was checked](#9-what-was-checked)
10. [A space for each person](#10-a-space-for-each-person)

## 1. What you get, and what you do not

You can browse, open, copy, rename, move and delete files in the Files app, and other apps can open and
save there. It is a network drive, not a sync service:

| Works | Does not |
|---|---|
| Two or more devices at once: Samba keeps their locks and tells one that the other has a file open | Files are not kept on the phone: without a connection to the server there is nothing to open |
| Accents, emoji, long names, tags | A copy that is cut off must be started again; the unfinished file stays and can be deleted |
| A file deleted by mistake can be taken back for 30 days ([below](#files-you-deleted)) | An older version of a file that was changed or replaced is not kept |
| A file is safe on the server's disk once the copy has ended, also if the server then crashes | Photos are not uploaded by themselves: you choose them and use *Save to Files* |

**Do not change the same files over NFS at the same time.** The locks exist only inside the bridge. An
NFS client that writes to a file which a phone holds open is not stopped, and one of the two changes is
lost. Reading over NFS is fine; changes appear within about a second.

**Watch the free space.** A phone full of videos can fill the disk, and deleted files use space too. Deleted files
then go first ([below](#files-you-deleted)); when nothing else helps, new files are refused
([OPERATIONS.md](OPERATIONS.md#53-watch-the-free-space)). Give the dataset its own disk if you can.

## 2. Install

You need NeroFS installed from its package ([OPERATIONS.md](OPERATIONS.md)), on the same machine, and no
other Samba server there: both would need port 445. Then, with your own home network in place of
`192.168.1.0/24`:

```sh
sudo apt install --no-install-recommends samba samba-vfs-modules nfs-common nftables
sudo systemctl disable --now smbd nmbd          # the bridge has its own service
sudo nerofs-smb-bridge install --allow 192.168.1.0/24
```

The last command creates the user `nerosmb`, the services `nerosmb`, `nerosmb-files`, `nerosmb-firewall`,
`nerosmb-wait` and `var-lib-nerosmb-share.mount`, and `/etc/nerosmb/`. It starts nothing.

After an upgrade of the `nerofs` package, run the same `install` command again and then
`sudo nerofs-smb-bridge start`: the package does not touch an installed bridge. Users, `share.conf` and
`firewall.nft` are kept, but a `share.conf` that nobody changed is replaced by the new one.

If the server has more than one address, IPv6 included, add the one that your devices use:
`--address 192.168.1.10`. Otherwise the server tells them all of its addresses, for faster copies over several
connections, and a phone behind a VPN may reach only one. The address must stay the same: give the server a fixed lease
in your router. It has to be repeated at every `install`, like `--allow`.

The package `nfs-common` also starts `rpcbind`, which listens on port 111 on every address. The bridge
does not need it. If nothing else on the machine does: `sudo systemctl disable --now rpcbind.socket rpcbind`.

## 3. Connect it to NeroFS

The install command prints the lines to add to `/etc/nerofs/nerofs.toml`: a listener that only this
machine can reach, a dataset called `phone`, and its export. Copy them, then:

```sh
sudo -u nerofs nerofs-server check --config /etc/nerofs/nerofs.toml
sudo systemctl restart nerofs
sudo nerofs-smb-bridge start
```

If the file already has a listener on port 2049 for your network, use another port for the bridge, for
example 2050, there, in `/etc/nerosmb/firewall.nft` (`nfs_port`) and in both places of
`/etc/systemd/system/var-lib-nerosmb-share.mount` (`port=`, `mountport=`), with spaces (section 10) also in both places of
`/etc/systemd/system/nerosmb-space@.service`, and run `sudo systemctl daemon-reload`. Change these units again after each `install`.

The files in the share must belong to `nerosmb`. That is why a new dataset is the easy way. To show an
existing dataset instead, export it to the bridge and first give its files to `nerosmb`, from an NFS
client that may (`root_squash = false`): `sudo chown -R UID:GID /mnt/share`, with the numbers the install
command printed. Your other NFS clients then need `all_squash` with the same numbers.

The phone sees only the folder `files` of the dataset, which the bridge creates. Move into it, over NFS, what the phone
should see; it must be a real folder, not a link. Beside it, `.nerosmb-streams` holds the tags and other extra data that
Apple devices attach to files, and inside `files`, `.nerosmb-deleted` holds deleted files: leave both alone.

## 4. Add a user

```sh
sudo nerofs-smb-bridge add-user anna
```

It prints a random password once. Use one name for each device, so that a lost phone can be shut out
alone: `remove-user anna` also ends its open connections. Running `add-user` again gives a new password.
Both commands interrupt the other users for a moment; their devices connect again by themselves, but a
copy that is running may stop. All users see the same files. For files that only one person sees, with a limit, read
[section 10](#10-a-space-for-each-person).

## 5. On the iPhone

The phone must be on the home network, or connected to it as in section 6.

1. Open **Files**, tap **Browse**, then the **⋯** button at the top, then **Connect to Server**.
2. Server: `smb://192.168.1.10/NeroFS`, with your server's address. The name of the share is needed: the
   bridge does not list it. Tap **Connect**.
3. Choose **Registered User**, type the name and the password from section 4, tap **Next**.
4. The share opens, and stands under **Shared** in Browse.

To check that it works: long-press an empty place, **New Folder**, then save a photo there from the Photos
app with **Share > Save to Files**, and open it again. If *New Folder* is missing, the phone sees the
share as read-only: see section 8.

**Save the server only once.** At home and away, use the same address if you can. On 2026-12-24 an iPhone that had this
server saved under several addresses, one of them out of reach, opened folders without ever loading the photos.

### Files you deleted

The Files app has no "Recently Deleted" for a file server. The bridge keeps what you delete for **30 days**:

1. In Files, use **Connect to Server** again, with your own name in the address: `smb://192.168.1.10/anna-deleted`
   for the user `anna`, with the same password.
2. The file is in the folder where it was. Touch and hold it, choose **Copy**, go to the ordinary share `NeroFS`, touch
   and hold an empty place, and choose **Paste**.

This share is only for looking and copying out: nothing can be put, moved or deleted there, so nothing gets lost by
mistake. The deleted copy stays until its time is over or its room is needed. To try the bin, delete a file in `NeroFS`,
not here.

Two deleted files with the same name are both kept, one as `Copy #1 of ...`. Each user finds only their own. If somebody
else has the file open at that moment, for example a video that is playing, it goes to the bin of the one who closes it
last. If it is still open on your own Apple device, the device changes its name before it deletes it; the bin then calls
it `Deleted`, with the date and time, for example `Deleted 2026-12-23 10.49.55.jpg`. The ending is a guess from the
content: a Word file becomes `.zip`. If such a file is not there yet, disconnect from `anna-deleted` and connect again.

**A deleted file is not gone, and still uses space**, until the 30 days are over. When less than a tenth of the disk (at
most 20 GiB) is free, deleted files go earlier, to make room: the oldest of the user with the most in the bin first. The
bridge looks every five minutes, and `status` says when this happens. On the server:

```sh
sudo nerofs-smb-bridge empty-deleted anna     # remove for good what anna deleted, now
sudo nerofs-smb-bridge keep-deleted 7         # keep deleted files for 7 days
sudo nerofs-smb-bridge keep-deleted off       # from now on, deleted means gone
```

What it does not do:

- **Tags are not kept.** Samba removes them before it moves the file. The file itself comes back unchanged.
- Files that are changed, replaced by another one, or deleted over NFS are not kept. Empty files, `.DS_Store` and
  `._` files are not either.
- In rare cases a delete is final, without a message: when the bin already holds a *file* with the name of the deleted
  file's folder, or a *folder* with the name of the file; for a second file with a name of more than about 240
  characters; and when the bin cannot be written.
- A user who made a second name (a hard link) for a file before it was deleted can still change it through that name.
- It is not a backup. `nerofs-backup` copies deleted files too, and old backups keep them after they are gone here.
  Secure erase is not offered for the bridge's dataset yet; when it is, it must cover `.nerosmb-deleted` as well.
- Whoever administers the server, or can read the dataset over NFS, can read the deleted files.

## 6. Away from home

**Never forward port 445 on your router.** Use a VPN that ends in your home network.

With **Tailscale**, nothing has to be installed on the NeroFS server if a machine at home is already a
[subnet router](https://tailscale.com/docs/features/subnet-routers) for the home network. The iPhone uses
its routes by itself. Turn Tailscale on and use the same `smb://` address as at home.

- With the default settings, the server sees the subnet router's own home address, so `--allow` needs
  only the home network. If you turned that off (`--snat-subnet-routes=false`), run `install` again with
  `--allow 100.64.0.0/10` added, then `start`.
- The server's log then shows the address of the subnet router, not of the phone. The user name still
  tells the devices apart.
- By default a subnet route is open to whatever your tailnet's access rules allow. If other people are
  in your tailnet, limit port 445 of the server to your own devices in those rules.
- Do not use Tailscale Funnel for this. It publishes to the Internet.

With **NeroNet**, the phone uses the ordinary WireGuard app and a profile from the NeroNet console; no port is opened at
home if NeroNet's gateway has a public address. Tried only in a simulation so far (section 9).

- Run a NeroNet node on the machine of the bridge, and `install` again with `--allow 100.64.0.0/10` added, then `start`.
  Do not run Tailscale on the same machine: both use that range.
- The address on the phone is the machine's NeroNet address: `smb://100.64.x.y/NeroFS`.
- Write one NeroNet rule: from the phone to that machine, TCP port 445. **Without any rule, NeroNet lets every device
  reach every other one**, and with the first one it closes everything that no rule allows, also between your other
  devices.
- If copies hardly move on mobile data, add `MTU = 1200` under `[Interface]` in the phone's profile.

When the phone moves between Wi-Fi and mobile data, an open copy may stop. Start it again.

## 7. Security

| Protection | How |
|---|---|
| The server never speaks unencrypted | SMB 3.1.1 only, encryption and signing required; older versions and unencrypted clients are refused |
| Nobody without a password gets in | No guest access; passwords have about 99 random bits |
| Other networks cannot even connect | The service's firewall (systemd `IPAddressAllow`) and Samba's `hosts allow` both admit only `--allow` networks |
| A user cannot administer the server | Samba's remote administration services are off, and the list of accounts can be changed only by root |
| One address cannot use up all the connections | At most 32 of 256 from one address; dead ones are closed after about two minutes |
| A hole in Samba does not give the machine away | Samba runs as `nerosmb`, not as root, with one capability (port 445) and a read-only system, cannot open network connections and does not see D-Bus or the name service |
| A link planted in the dataset does not lead out of it | Samba follows no links, and the shared folder and the folder of the tags are attached so that the kernel follows none either |
| Nobody sees what another user deleted | The place is hidden from the shared folder, and each user's share of deleted files admits only that user, and only for reading. The exception: a file goes to the user who had it open last |
| ... nor the other NeroFS datasets | The NFS listener is on 127.0.0.1, takes root-only ports, and its export maps every request to one user in one dataset. Another program that took NeroFS's port while it is stopped would not be heard |
| You can see who came in | `journalctl -u nerosmb --grep Auth`: every login, accepted or refused, with name and address |

What remains:

- SMB proves the server to the phone only through the password. Somebody who controls your network can
  pretend to be the server; they do not learn the password, but can record the login and try to guess it.
  The random passwords are what makes that hopeless, so do not replace them with ones of your own.
- A hostile device inside an `--allow` network that takes many addresses can use up the connections and
  keep the others out until it is gone. It does not get in.
- All users share one set of files, and a taken-over Samba could read and change all of them. That includes the spaces
  of section 10: between them stand only Samba's own rules.
- `nft flush ruleset`, typed by hand or by another firewall program, removes the bridge's rules too.
  `sudo nft list table inet nerosmb` shows them; `sudo nerofs-smb-bridge start` loads them again.

Files are stored unencrypted on the server's disk, as everywhere in NeroFS today. Whoever
has a phone that remembers the password has the share, so keep the phone locked.

**Keep Samba up to date.** Your distribution updates it, but the bridge uses a new version only after
`sudo systemctl restart nerosmb`; `sudo nerofs-smb-bridge status` says when that is still to do. Have at least
`2:4.22.11+dfsg-0+deb13u3` on Debian 13 or `2:4.19.5+dfsg-4ubuntu9.12` on Ubuntu 24.04 (`dpkg -l samba`): they fix,
among others, CVE-2026-120972, with which somebody inside your network could act as another user. The settings of the
bridge make that harder, but do not prevent it.

Names and passwords live in `/etc/nerosmb/private` and are **not** part of `nerofs-backup`. After a
restore on a new machine, install the bridge and add the users again. The files, with their tags, are in
the dataset and in its backup.

## 8. Problems

| You see | Do |
|---|---|
| The phone cannot connect | Is `/NeroFS` at the end of the address? `sudo nerofs-smb-bridge status`; check that the phone's address is inside an `--allow` network |
| Files on the iPhone loads for ever, or saving never ends | Remove every entry of this server under **Shared** (the eject sign), restart the phone, and add the server once, with one address. This has helped; why the phone gets stuck is not known |
| Wrong name or password | `sudo journalctl -u nerosmb --grep Auth -n 5` says why; `add-user` gives a new password |
| The share is there, but read-only | Check `/etc/nerosmb/share.conf` against the original: Apple devices need the `vfs objects` line |
| Copies fail after the disk was full | Free some space, then `sudo systemctl restart nerofs` |
| After a stop or crash NeroFS does not come back, and `systemctl` does not answer | Only with a bridge installed before 2026-12-25: its clean-up of deleted files, every five minutes, could make systemd itself wait for NeroFS. Restart the machine, then run `install` and `start` of this version. Until then, before you restart NeroFS: `sudo systemctl stop nerosmb-deleted.timer`, and start it again afterwards |
| `nerosmb` does not start | It never starts without the NeroFS mount: `systemctl status var-lib-nerosmb-share.mount nerosmb-files nerofs`. Nor without the folder `files`: if somebody renamed it over NFS, give it its name back |
| `start` says that a file is missing or damaged | Run `install` again, with the same networks, and then `start`. Users and files stay |
| After the start of the machine the bridge is not there yet | It waits until NeroFS answers, which can take minutes after a power cut: `systemctl status nerosmb-wait nerofs` |
| A deleted file still uses space | It is kept for 30 days: section 5, *Files you deleted* |
| Names look strange on Linux | Apple devices send `:` and other characters that SMB forbids as substitutes; Apple and Windows clients show them correctly |

`sudo nerofs-smb-bridge uninstall` removes the bridge and its users, and prints what to take out of
`nerofs.toml`. The files stay in NeroFS.

## 9. What was checked

On 2026-12-22, on Ubuntu 24.04 with Samba 4.19.5 and on Debian 13 with Samba 4.22.11: in GitHub's CI
([run 51190051556](https://github.com/Mohamed-DN/NeroFs/actions/runs/51190051556)) and, where the table says VM,
in an emulated virtual machine with Ubuntu. Everything in `packaging/smb-bridge/test/`.

| Checked there | Result |
|---|---|
| `bridge_test.py`, two SMB clients: old dialects, unencrypted clients, guests, wrong passwords and remote administration refused; names, tags, locks, rename and delete of open files, replace, folders, 300 files in one folder, a file beyond 4 GiB | 20 of 20 tests passed on each system; in an earlier run a 1 GiB file was written at 77 and read at 298 MiB/s on the CI machine, with client and server on one machine |
| `confinement-test.sh`: Samba without root, without a way out over the network and without access to the accounts; a removed user is out; a false NeroFS is not heard; links planted in the dataset lead nowhere; one address cannot take every connection; the firewall rules come back; the operator sees who is connected | 12 of 12 passed on each system |
| `macos-client.sh`, the SMB client of macOS 26.7: mount, encryption, names, tags, a 200 MiB file, folders, a restart of the bridge during a copy | 13 of 13 passed, with the bridge on Ubuntu |
| NeroFS killed three times during a copy | the client waited and carried on; 1292 acknowledged files on Ubuntu and 1241 on Debian, none damaged |
| NeroFS killed while a client saves more than fits in memory, and just before the clean-up of deleted files (VM, 2026-12-24, Ubuntu 24.04) | it came back both times and the 256 MiB copy was completed; the bridge before this change stayed stuck in both tests |
| Samba killed during a copy | the client had to connect again; 262 and 229 acknowledged files, none damaged |
| The whole machine killed during a copy (VM, an earlier version of the bridge) | 27 acknowledged files, none damaged; one unfinished file left behind |
| A client outside the `--allow` networks (VM, earlier version) | cannot connect; also refused by Samba alone with the firewall removed |
| NeroFS's disk full (VM, earlier version) | the write fails, and the dataset refuses writes until `nerofs` is restarted |
| An NFS client writes to a file that an SMB client holds open for itself (VM, earlier version) | **not stopped**, see section 1 |

On the same day the owner's lab ran the bridge on Debian 13 in a virtual machine on real hardware (commit `609e5fa`,
before the last change to the status command). The tests that existed then passed: 20 of 20 and 11 of 11, with a 4 GiB
file written at 59 and read at 88 MiB/s; no acknowledged file was damaged when NeroFS and Samba were killed (594 files)
or when the machine was cut off while another one wrote (483 files).

**A real iPhone** connected there over Wi-Fi, although the server does not list its shares, with SMB 3.1.1, AES-128-GCM
and AES-128-CMAC, created a folder and saved a photo. Not yet tried with it: videos and tags. The way through Tailscale
is **not confirmed**: the owner had trouble with the Tailscale app on the phone.

**Through NeroNet, simulated** (NeroNet `54d8cb9`; the bridge with NeroFS in an emulated machine behind NAT; a plain
WireGuard client with the profile the console issues, behind the NAT of two carriers): a photo-sized and a 30 MiB file
came back identical; a copy went on after a change of carrier and after 20 seconds without network; a phone without
permission did not reach the bridge, and a revoked one was cut off during a copy. With a carrier MTU below 1340 copies
almost stopped until the profile said `MTU = 1200`. This shows nothing about the Files app, the WireGuard app or real
mobile data.

**The bin for deleted files** was added after those runs, on 2026-12-23. `bridge_test.py` (7 more tests) and
`confinement-test.sh` (5 more) cover it: files, folders and files that somebody still has open come back whole; nobody
sees what another user deleted; old files go, and the oldest first when room is needed; folders damaged over NFS stop
nothing; it can be switched off. Not tried with an iPhone.

**Loading and saving photos**, 2026-12-24. The owner's iPhone hung with the bridge on Debian 13: it opened photos but
never read them, and later asked whether a new name was free and never created the file, while the server had answered
everything. With all entries removed, the phone restarted and the server added once, saving 67 MB took about 3.5 s on
Wi-Fi and about 15 s on 5G through NeroNet. SMB multichannel had been switched off for a while and was on again by
then, so what exactly cured it is not proven. The SMB client of macOS 26.7 did not show the fault, over a line with
60 ms delay: photos of 26 MB arrived whole with multichannel on and off, with and without leases and `vfs_fruit`, and
after a restart of Samba, with the share open once or twice, it signed in once for each and went on.

**How fast a phone can save**, 2027-01-01. `save-speed.sh` saves the way an iPhone does, with NeroFS on the disk and on a disk in memory. On 5G the network
decides; on Wi-Fi the disk costs about half a second for a video of 67 MB. The numbers, and why NeroFS still confirms nothing from memory: [ADR-0024](adr/0024-no-confirmation-from-memory.md).

Not checked: other Samba versions, loss of power of the physical machine, and a phone that changes network during a
copy.

## 10. A space for each person

**Status: Experimental.** Besides the shared folder, the bridge serves the spaces that `nerofs space` makes
([OPERATIONS.md](OPERATIONS.md#511-spaces-for-single-persons)): `smb://192.168.1.10/anna` for the space `anna`, with an account of the same name that opens
nothing else. The limit of the space is the size of the disk that the device shows. A new space interrupts nobody.

1. Set up `[spaces]` as in OPERATIONS.md, with the two lines `shown_uid` and `shown_gid` that `nerofs-smb-bridge install` prints. Then
   `sudo systemctl restart nerofs` and `sudo nerofs-smb-bridge start`.
2. `sudo nerofs space create anna --size 100GiB`. The bridge sees it within a minute.
3. `sudo nerofs-smb-bridge space-password anna` prints the password once. The same command later gives a new one and ends the sessions with the old one.

| You want | Do |
|---|---|
| To end the access of a person | `sudo nerofs space close anna`. Their open connections end within a minute, those of the others go on. The files stay |
| To let them in again | `sudo nerofs space open anna`, then `space-password anna`: the old password does not come back |
| To know who has a password, since when and from whom | `sudo nerofs-smb-bridge status` |
| New passwords for everybody who got one after a certain moment | `sudo nerofs-smb-bridge replace-space-passwords --since "2026-12-24 18:00"` |

Deleted files work as in section 5, with the address `smb://192.168.1.10/anna-deleted`. They count for the limit of the space, and go earlier when less than a tenth of it is
free. `empty-deleted anna` removes them now, and `keep-deleted` holds for all spaces and the shared folder together.

What people save in their spaces and NeroFS does not have yet, waits in memory: at most two fifths of the kernel's limit for all spaces together, in equal parts. The more spaces are
open, the sooner a device waits for the disk.

A space is not served when its name already belongs to a user or group of the machine, a user of the bridge, or a share in `share.conf`; `status` says so. Close it and make one
with another name.

**When `[spaces]` gets another dataset, or an older copy of it comes back,** numbers can begin again. Raise `first_id` as in OPERATIONS.md, section 5.12. Before you make a space, run
`sudo systemctl start nerosmb-spaces-sync`: it ends every account whose space is not there any more. Otherwise the next space with the same name and number would open with the old
password.

**For a program that brings the orders of others.** `/run/nerosmb-spaces.sock`, for the group `nerofs-spaces`, takes one line of JSON for each connection and answers with one:

| Request | Answer |
|---|---|
| `{"word": "status"}` | `{"ok": true, "spaces": [{"name": "anna", "id": 1900000000, "ready": true, "reason": null, "password": "none"}]}` |
| `{"word": "sync"}` | The same, after the bridge was made to fit the list of NeroFS |
| `{"word": "first-password", "name": "anna", "id": 1900000000, "order": "any-id"}` | `{"ok": true, "password": "..."}`, or `{"ok": false, "reason": "used"}` |

A password is always five groups of four characters out of `abcdefghjkmnpqrstuvwxyz23456789`, with `-` between them. Refuse anything else.

`password` in the list is `none`, `first` (from an order) or `later` (from root). Reasons are `bad_request`, `busy`, `no_spaces`, `not_found`, `not_ready`, `name_taken`, `used`, `not_empty` and `failed`; the log
says more about the last one: `journalctl -u 'nerosmb-spaces*'`.

What that program can and cannot do:

- It cannot say which spaces exist: the bridge asks NeroFS.
- It gets **one** password for each space, and only while nothing is in it. That is written down by name and number before the password leaves, in `/etc/nerosmb/private/spaces.json`, with the time
  and the order. It can never get into a space that somebody already uses by asking for a password.
- **It does see the first password, and that one goes on working.** Whoever took that program over at that moment can read later what the person stores. Once it is safe again, use
  `replace-space-passwords --since` with the moment before the takeover, and give each person the new password yourself.
- An account belongs to the number of a space, not to its name. If `anna` is closed and another `anna` is made, or an old backup comes back, the old account ends.
