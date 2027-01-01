# ADR-0024: Nothing is confirmed from memory

- Status: Proposed (2027-01-01)
- Deciders: owner (Mohamed-DN)
- Phase: 3

## Context
The owner asked whether photos should land in memory first, perhaps in Redis, and be written to the disk calmly afterwards, so that saving from a
phone feels fast. His own condition: it makes no sense if the network is what limits.

What a confirmation means today. NFS has two kinds: a write may be confirmed as *unstable*, and the client keeps its copy until COMMIT says that the data is on
the disk. SMB clients send a flush or close the file, and the bridge passes that on (`strict sync = yes`). NeroFS answers COMMIT only after the disk has
confirmed. So a buffer in memory exists already, and it is safe: the client still has the data until the disk has it. What the owner asked about is
the next step, a confirmation while the data is only in memory. A phone then shows the photo as saved and may delete its own.

## What was measured
An iPhone sends 1 MiB, waits for the answer, and sends the next. In the owner's log of 24 December 2026, with a file of 67 MB, the server was busy for 0.9 of 16.0 s over 5G
and for 1.6 of 3.3 s over Wi-Fi.

`packaging/smb-bridge/test/save-speed.sh` saves the same way, on a machine of GitHub's CI (2027-01-01, run of commit `f7591ac`; medians; the disk twice, client and server on
one machine, the network simulated). NeroFS on a disk in memory is faster than any buffer in memory could be:

| Save | NeroFS on the disk | NeroFS in memory |
|---|---|---|
| video of 67 MiB, Wi-Fi (25 ms for each MiB) | 2.57 and 2.65 s | 2.02 s |
| video of 67 MiB, 5G (200 ms for each MiB) | 14.02 and 14.29 s | 13.73 s |
| 20 photos of 3 MiB, Wi-Fi | 2.81 and 3.06 s | 1.88 s |

This is a hint for other disks, not a promise. Enterprise SSDs confirm a write faster than the disk of a rented machine, which makes the gain smaller.

The same on two mirrored SSDs of a server at home (2027-01-01, the disk in two rounds, the network simulated again):

| Save | NeroFS on the disk | NeroFS in memory |
|---|---|---|
| video of 67 MiB, Wi-Fi | 2.68 and 2.72 s | 2.61 s |
| video of 67 MiB, 5G | 14.60 and 14.50 s | 14.41 s |
| 20 photos of 3 MiB, Wi-Fi | 3.50 and 3.63 s | 2.71 s |

There a video gains a tenth of a second from any buffer, and a photo about 40 ms. The longest single wait for the disk was 0.55 s.

## Options considered
1. *As it is.* A confirmed file survives a power cut.
2. *A buffer in NeroFS that confirms at once.* At best what the table shows: nothing to notice on 5G, about half a second for a video on Wi-Fi, a third of the
   time for many photos. A power cut loses what was confirmed and not yet written, and the order in which files and folders appear. The memory it takes
   is missing for reading.
3. *Redis.* All of 2, one more program, another copy of each byte through a socket, and a second truth about what is stored. Its own guide says for the usual setting
   (`appendfsync everysec`) "you may lose 1 second of data if there is a disaster"; `always` waits for the disk as NeroFS does.
4. *The journal on a fast disk.* Safe if the disk keeps its promise, and it exists: `journal_dir` may be on a disk of its own (OPERATIONS.md, section 5.2). The journal must be as safe as
   the data: one disk without a mirror in place of a mirrored pair makes the dataset weaker. Useful with slow hard disks.
5. *A cache for reading photos and thumbnails.* The kernel does it with all memory that is free, for NeroFS's files and again for the bridge's mount, and gives it back when a
   program needs it. A second one in NeroFS would hold the same bytes twice.
6. *The kernel passes on each piece at once* (`write=eager` of the bridge's mount). Safe. For an iPhone the wait for the server fell from 0.89 and 0.96 to 0.60 and 0.54 s for a video,
   and not at all while the phone also looks at the file. But a program that writes 64 KiB at a time sent 4116 requests instead of 282 for 256 MiB and took two to four times as long in an emulated
   machine, and after a kill of NeroFS the copy was not done within the 90 s that the test allows. Rejected.

## Decision
Option 1. NeroFS confirms nothing that is only in memory, and there is no switch for it: a switch that loses photos in silence is a trap for whoever did not read this.
Option 4 is there for who has slow disks.

## Consequences
- To be faster, NeroFS has to need fewer and smaller waits for the disk, above all when many small files are saved one after the other. That helps without a risk.
- To look at again if somebody saves over a network that is much faster than the disks, with a power supply that lets the machine stop in order.
- `save-speed.sh` is to be run on the disks that one has before money is spent on others.
