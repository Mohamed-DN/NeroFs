# Synthetic fixtures

Hand-written edge cases for the probe parsers. They are **not** captures: the values are invented
to exercise a layout the lab VM does not have. The real captures are in `../lab`.

- `aarch64/proc/cpuinfo`: the layout of a 64-bit Arm `/proc/cpuinfo` (`Features`, `CPU
  architecture: 8`, no `model name`).
- `noqueue/sys`: a device-mapper device (`dm-0`) with no `queue/` directory, and an NVMe disk with
  a partition (`nvme0n1p2`) whose queue lives on the parent disk.
- `nic/sys/class/net`: a NIC with four queue pairs and a 10 Gbit/s speed, and a bond with no
  `speed` file at all.
- `empty`: an empty tree: every probe must be skipped, none may panic.
