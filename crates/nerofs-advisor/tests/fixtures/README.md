# Fixtures for the probe tests

- Directory names that contain a colon (`sys/dev/block/8:1`) are stored with `%3A` instead, because Windows cannot create them; the test helper restores the colon when it copies a tree.
- `lab/`: real files captured on the NeroFS lab VM (QEMU guest, 8 vCPUs, four virtio-scsi disks,
  one virtio NIC with no reported link speed, kernel 6.12) on 2026-12-03, in the layout of `/proc`
  and `/sys` (`lab/proc`, `lab/sys`). `lab/samples/{0,1,2}` are three snapshots of the counter
  files taken about two seconds apart, with the uptime in `t_secs`. Scrubbed: no host name, user
  name, IP or MAC address and no serial number was captured.
- `synthetic/`: hand-written edge cases, see its README. They are not captures.
