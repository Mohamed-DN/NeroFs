## Runs

| result | scenario | op | IOPS | MiB/s | clat p50 (us) | clat p99 (us) | clat p99.9 (us) | fsync p99 (us) | fs | measured runtime (s) | commit |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| rr4k-q1 | rand-read-4k-qd1 | read | 5026 | 19.6 | 109.1 | 782.3 | 1351.7 | n/a | ext4 | 10.0 | b76c0b0c3869 |
| rr4k-q32 | rand-read-4k-qd32 | read | 116240 | 454.1 | 252.9 | 501.8 | 749.6 | n/a | ext4 | 10.0 | b76c0b0c3869 |
| rw4k-f | rand-write-4k-fsync | write | 709 | 2.8 | 24.4 | 60.7 | 90.6 | 2670.6 | ext4 | 10.0 | b76c0b0c3869 |
| rw4k-g16 | rand-write-4k-group16 | write | 6456 | 25.2 | 8.2 | 42.2 | 171.0 | 4620.3 | ext4 | 10.0 | b76c0b0c3869 |
| sr1m | seq-read-1m | read | 3060 | 3060.0 | 1237.0 | 1908.7 | 2506.8 | n/a | ext4 | 10.0 | b76c0b0c3869 |
| sw1m | seq-write-1m | write | 233 | 233.2 | 659.5 | 15401.0 | 15925.2 | n/a | ext4 | 13.8 | b76c0b0c3869 |
| sw4k-f | seq-write-4k-fsync | write | 685 | 2.7 | 13.6 | 43.8 | 110.1 | 3489.8 | ext4 | 10.0 | b76c0b0c3869 |
| sw4k-g16 | seq-write-4k-group16 | write | 8444 | 33.0 | 6.2 | 35.1 | 75.3 | 3817.5 | ext4 | 10.0 | b76c0b0c3869 |

## Per configuration (median and spread over runs)

Runs are grouped by scenario, filesystem, kernel, requested runtime and commit.

| scenario | fs | kernel | runtime (s) | commit | runs | IOPS median | IOPS min | IOPS max | MiB/s median | clat p99 median (us) |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| rand-read-4k-qd1 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 5026 | 5026 | 5026 | 19.6 | 782.3 |
| rand-read-4k-qd32 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 116240 | 116240 | 116240 | 454.1 | 501.8 |
| rand-write-4k-fsync | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 709 | 709 | 709 | 2.8 | 60.7 |
| rand-write-4k-group16 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 6456 | 6456 | 6456 | 25.2 | 42.2 |
| seq-read-1m | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 3060 | 3060 | 3060 | 3060.0 | 1908.7 |
| seq-write-1m | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 233 | 233 | 233 | 233.2 | 15401.0 |
| seq-write-4k-fsync | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 685 | 685 | 685 | 2.7 | 43.8 |
| seq-write-4k-group16 | ext4 | 6.12.90+deb13.1-cloud-amd64 | 10 | b76c0b0c3869 | 1 | 8444 | 8444 | 8444 | 33.0 | 35.1 |

Note: fewer than 5 runs for some scenarios; BENCHMARK_STRATEGY.md section 1 requires at least 5 before publishing.
