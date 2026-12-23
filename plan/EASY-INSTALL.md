# Easy installation for everybody

> Status: **Planned**, except the first piece (section 4), which is **Experimental** and on a branch. Written 2026-12-23.
> Useful functions and security come first (owner, 2026-12-23): nothing below starts before they allow it.
> The NeroNet side is in `docs/EASY_INSTALL.md` of its repository. The way for experts (`docs/OPERATIONS.md`) stays as it is.

## 1. The idea

One ready-made system, "the box": Debian with NeroFS, encrypted file sharing (SMB) and, later, a NeroNet server. The same disk image
is used everywhere, so one thing is tested and everybody gets the same result. A person answers a few questions in the
browser and sees no command, script or key.

Containers alone are not enough for NeroFS. It must know that a confirmed file is on the disk, and it needs a disk of its own, NFS
inside the machine and port 445. On Windows and macOS a container runs in a hidden virtual machine whose disk we do not control, and Windows
normally uses port 445 itself. For NeroNet alone containers stay the right way: `neronet-server` does that.

## 2. What each platform gets

"Files" says whether we may promise that a confirmed file survives a power cut. Nothing here is tested with a real power cut yet; the
sources are what the makers say.

| Where | How it is installed | NeroNet server | Files | Order |
|---|---|---|---|---|
| Proxmox | The installer makes the virtual machine: image, UEFI, separate disks, `cache=none` | Yes | Yes, after the test in section 5 | 1 |
| A PC of its own, mini PC | USB stick made by the installer | Yes | Yes: NeroFS uses the disk directly | 2 |
| Debian or Ubuntu server that already exists | The `nerofs` package, with the same guide in the browser; NeroNet with `neronet-server` | Yes | Yes | 3 |
| Other Linux with KVM (libvirt) | The same image as a virtual machine | Yes | Yes with `cache=none`, after the test | 4 |
| VMware ESXi | The same image as an OVA | Yes | Expected: ESXi [confirms a write only when the storage did](https://www.yellow-bricks.com/2011/04/07/mythbusters-esxesxi-caching-io) | 4 |
| Windows Pro, Hyper-V | The installer makes the virtual machine | While the PC is awake | Trial only: Microsoft [does not promise it on common disks](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/windows-server/hyper-v-storage-caching-layers-data-consistency-requirements) | 5 |
| Windows Home; Windows and Linux with VMware Workstation | VMware Workstation, which is [free for everybody](https://www.computerworld.com/article/3604503/vmware-makes-workstation-and-fusion-free-for-everyone.html), with the OVA | While the PC is awake | Trial only: UNVERIFIED how it treats flushes | 5 |
| VirtualBox | The OVA | While the PC is awake | Trial only: it [ignores flushes unless told otherwise](https://docs.oracle.com/en/virtualization/virtualbox/6.0/admin/ts_general.html), which the installer would have to change | 5 |
| Mac | A virtual machine. Apple silicon needs an arm64 image, which does not exist yet | While the Mac is awake | Trial only: UNVERIFIED | 6 |

Every Windows PC, Mac, phone and Linux computer can **use** the files and the network in all these cases. The table is only about
the machine that keeps them.

On a computer for everyday use, files and network stop while it sleeps. The installer says so before it starts, and calls it a trial.

## 3. What the person sees

1. Where to put it (section 2, as three choices: a PC of its own, my server, this computer to try it).
2. The machine starts and shows an address and a one-time code, so that only somebody in front of it can set it up.
3. One account; the disk for the files; another disk for the nightly copy; only at home or also away from home.
4. A test file is written and read back, the first copy is made and opened again. Then the recovery sheet, and how to connect a phone.
5. Every day one page: files, copies, network, update. Moving and removing are there too. Before removing, the files are copied to an
   ordinary disk and compared.

Rules that do not bend: a disk with something on it is erased only after its name and content were shown and confirmed; a disk of a NeroFS is never erased by
the guide; nothing is open to the Internet unless chosen; no default password and no remote sign-in; the first page says that this is a beta,
that files are not encrypted on the disk yet, and never to keep the only copy here.

## 4. Order of work

| Step | What | State |
|---|---|---|
| 1 | The image, and the program that checks and prepares the disks (`packaging/box`, `docs/BOX.md`) | **Experimental**, on a branch |
| 2 | The guide in the browser, joined with the one of `neronet-server`: one account, one recovery sheet | Planned |
| 3 | The NeroNet server inside the image | Planned |
| 4 | Old copies removed when the disk fills, never the newest proven one; taking back a single file; the export before removal | Planned |
| 5 | Encryption of the whole data disk below NeroFS, opened by the TPM or the recovery sheet | Planned; compare with the encryption of NeroFS first |
| 6 | Files and system on one disk, for a PC that has only one | Planned |
| 7 | Updates of the box, signed, after a copy, with a way back | Planned; needs the owner's yes to publish |
| 8 | The installer for Windows, macOS and Linux: writes the stick, or makes the machine on Proxmox | Planned. Study [the one of Home Assistant](https://www.home-assistant.io/blog/2026/12/21/meet-the-home-assistant-installer/) (Apache-2.0) |
| 9 | OVA for VMware and VirtualBox, Hyper-V, arm64 | Planned |

Away from home stays the hardest step: a name on the Internet and three ports in the router. The guide can only explain it.

## 5. What has to be proven before anybody is told to use it

- A real power cut, or a virtual disk that forgets what was not flushed, on Proxmox with the settings the installer makes.
- A start on real PCs with Secure Boot, among them old ones.
- An update from one version to the next, and the way back.
- A person who is not technical does it alone, from the download to a photo saved from the phone.
