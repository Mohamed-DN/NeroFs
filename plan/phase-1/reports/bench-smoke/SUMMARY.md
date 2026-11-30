## Runs

| result | scenario | op | IOPS | MiB/s | clat p50 (us) | clat p99 (us) | clat p99.9 (us) | fsync p99 (us) | fs | runtime (s) | commit |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|
| rr4k-q1 | rand-read-4k-qd1 | read | 5506 | 21.5 | 108.0 | 725.0 | 905.2 | n/a | ext4 | 10 | n/a |
| rr4k-q32 | rand-read-4k-qd32 | read | 125639 | 490.8 | 228.4 | 489.5 | 675.8 | n/a | ext4 | 10 | n/a |
| rw4k-f | rand-write-4k-fsync | write | 703 | 2.7 | 24.7 | 63.2 | 197.6 | 2932.7 | ext4 | 10 | n/a |
| rw4k-g16 | rand-write-4k-group16 | write | 6767 | 26.4 | 7.8 | 37.6 | 169.0 | 4882.4 | ext4 | 10 | n/a |
| sr1m | seq-read-1m | read | 3289 | 3289.3 | 1138.7 | 1876.0 | 4620.3 | n/a | ext4 | 10 | n/a |
| sw1m | seq-write-1m | write | 258 | 257.9 | 610.3 | 21889.0 | 22675.5 | n/a | ext4 | 10 | n/a |
| sw4k-f | seq-write-4k-fsync | write | 823 | 3.2 | 13.9 | 35.1 | 69.1 | 1974.3 | ext4 | 10 | n/a |
| sw4k-g16 | seq-write-4k-group16 | write | 10695 | 41.8 | 3.1 | 22.4 | 51.5 | 2506.8 | ext4 | 10 | n/a |

## Per scenario (median and spread over runs)

| scenario | runs | IOPS median | IOPS min | IOPS max | MiB/s median | clat p99 median (us) |
|---|---:|---:|---:|---:|---:|---:|
| rand-read-4k-qd1 | 1 | 5506 | 5506 | 5506 | 21.5 | 725.0 |
| rand-read-4k-qd32 | 1 | 125639 | 125639 | 125639 | 490.8 | 489.5 |
| rand-write-4k-fsync | 1 | 703 | 703 | 703 | 2.7 | 63.2 |
| rand-write-4k-group16 | 1 | 6767 | 6767 | 6767 | 26.4 | 37.6 |
| seq-read-1m | 1 | 3289 | 3289 | 3289 | 3289.3 | 1876.0 |
| seq-write-1m | 1 | 258 | 258 | 258 | 257.9 | 21889.0 |
| seq-write-4k-fsync | 1 | 823 | 823 | 823 | 3.2 | 35.1 |
| seq-write-4k-group16 | 1 | 10695 | 10695 | 10695 | 41.8 | 22.4 |

Note: fewer than 5 runs for some scenarios; BENCHMARK_STRATEGY.md section 1 requires at least 5 before publishing.
