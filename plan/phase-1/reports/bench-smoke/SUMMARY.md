## Runs

| result | scenario | op | IOPS | MiB/s | clat p50 (us) | clat p99 (us) | clat p99.9 (us) | fsync p99 (us) | fs | measured runtime (s) | commit |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| rr4k-q1 | rand-read-4k-qd1 | read | 9385 | 36.7 | 85.5 | 569.3 | 700.4 | n/a | ext4 | 10.0 | 586dd3f45306 |
| rr4k-q32 | rand-read-4k-qd32 | read | 113196 | 442.2 | 268.3 | 497.7 | 667.6 | n/a | ext4 | 10.0 | 586dd3f45306 |
| rw4k-f | rand-write-4k-fsync | write | 754 | 2.9 | 15.3 | 51.5 | 288.8 | 2965.5 | ext4 | 10.0 | 586dd3f45306 |
| rw4k-g16 | rand-write-4k-group16 | write | 6650 | 26.0 | 5.2 | 33.0 | 220.2 | 4489.2 | ext4 | 10.0 | 586dd3f45306 |
| sr1m | seq-read-1m | read | 3006 | 3006.6 | 1253.4 | 1843.2 | 4816.9 | n/a | ext4 | 10.0 | 586dd3f45306 |
| sw1m | seq-write-1m | write | 371 | 371.1 | 692.2 | 2834.4 | 23724.0 | n/a | ext4 | 16.4 | 586dd3f45306 |
| sw4k-f | seq-write-4k-fsync | write | 809 | 3.2 | 12.9 | 44.8 | 78.3 | 1843.2 | ext4 | 10.0 | 586dd3f45306 |
| sw4k-g16 | seq-write-4k-group16 | write | 11415 | 44.6 | 3.2 | 21.9 | 53.5 | 1925.1 | ext4 | 10.0 | 586dd3f45306 |

## Per configuration (median and spread over runs)

Runs are grouped by scenario, filesystem, kernel, requested runtime and commit.

| scenario | fs | kernel | runtime (s) | commit | runs | IOPS median | IOPS min | IOPS max | MiB/s median | clat p99 median (us) |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| rand-read-4k-qd1 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 9385 | 9385 | 9385 | 36.7 | 569.3 |
| rand-read-4k-qd32 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 113196 | 113196 | 113196 | 442.2 | 497.7 |
| rand-write-4k-fsync | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 754 | 754 | 754 | 2.9 | 51.5 |
| rand-write-4k-group16 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 6650 | 6650 | 6650 | 26.0 | 33.0 |
| seq-read-1m | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 3006 | 3006 | 3006 | 3006.6 | 1843.2 |
| seq-write-1m | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 371 | 371 | 371 | 371.1 | 2834.4 |
| seq-write-4k-fsync | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 809 | 809 | 809 | 3.2 | 44.8 |
| seq-write-4k-group16 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | 586dd3f45306 | 1 | 11415 | 11415 | 11415 | 44.6 | 21.9 |

Note: fewer than 5 runs for some scenarios; BENCHMARK_STRATEGY.md section 1 requires at least 5 before publishing.
