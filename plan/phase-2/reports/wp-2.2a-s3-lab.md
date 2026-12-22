# WP-2.2a — Live S3 Lab Verification (`Q2-22`)

- **Date:** 2026-12-21
- **Work package:** `WP-2.2a` (`plan/phase-2/WP-2.2a.md`)
- **Branch:** `wp-2.2a-remote-tier`
- **Server:** `rustfs 1.1.0` (`rustc 1.100.1`, commit `6fcef9a75995e4e97ac5c65b07c06ab853b0b8af`, build `2026-12-18 14:42:11 +00:00`, `x86_64-unknown-linux-gnu`)
- **Endpoint:** loopback `http://127.0.0.1:9000` (path-style, `allow_insecure_http_lab = true`, bucket `nerofs-lab-test`, ephemeral credentials redacted)
- **Test target:** `crates/nerofs-storage/tests/s3_lab.rs` (`--features s3`)

> **Correction, 2026-12-22:** in the 100 cycles below, no kill landed during an upload. The test was
> split in two and its kills now cut uploads. See `test-evidence.md`.

## Command

```bash
NEROFS_LAB_S3_ENDPOINT="http://127.0.0.1:9000" \
NEROFS_LAB_S3_BUCKET="nerofs-lab-test" \
NEROFS_LAB_S3_ACCESS_KEY="<redacted>" \
NEROFS_LAB_S3_SECRET_KEY="<redacted>" \
cargo test -p nerofs-storage --features s3 --test s3_lab --locked -- \
  --ignored --nocapture --exact \
  s3_lab_round_trip_ciphertext_scan_and_100_sigkill_drain_cycles
```

## Scrubbed Output

```text
rustfs 1.1.0
build time   : 2026-12-18 14:42:11 +00:00
build profile: release
build os     : linux-x86_64
build target : x86_64-unknown-linux-gnu
rust version : rustc 1.100.1 (20ddd0171 2026-11-25)
rust channel : stable-x86_64-unknown-linux-gnu
git branch   : main
git commit   : 6fcef9a75995e4e97ac5c65b07c06ab853b0b8af

=== S3 server: rustfs (loopback 127.0.0.1:9000) ===
CREATE BUCKET HTTP 200
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.33s
     Running tests/s3_lab.rs
...
(100/100 subprocess child workers ran and exited cleanly; middle lines elided)
...
s3_lab PASS: round-trip, ciphertext scan, 100/100 drain cycles verified
test s3_lab_round_trip_ciphertext_scan_and_100_sigkill_drain_cycles ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 5.59s

=== DONE S3 LAB (rustfs) ===
```

## Result Summary

- **Round-trip (`NFRO` footer, `I-04`):** PASS
- **Ciphertext scan (`sec_remote_ciphertext`, `TM-CX-02`):** PASS (zero canary filename, plaintext, or unkeyed hash in bucket objects)
- **Drain subprocess + `SIGKILL` cycles:** **100/100** verified in **5.59 s**
- **Cleanup:** trap stopped RustFS and removed temporary workdir `/tmp/s3-lab`.
