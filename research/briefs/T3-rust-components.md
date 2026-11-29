# T3 — Reusable Rust (and native) components evaluation (judgment)

Read COMMON.md in this folder first. Output: <root>\research\raw\T3-rust-components.md
You may download source zips to <research-download-dir>\ (one subfolder per repo).

Part A — Candidate projects. For each of: rustfs/rustfs, huggingface/nfsserve, glennswest/rocketsmbd,
chimera-nas/chimera (C, LGPL-2.1), and any Rust SMB server/client crate you discover (search crates.io:
https://crates.io/api/v1/crates?q=smb&per_page=20 and q=nfs, q=webdav, q=sftp, q=s3 server):
- Verified license (from LICENSE file, not just API), latest version/commit, last activity.
- What protocols/features are ACTUALLY implemented (cite source files), test coverage evidence.
- Architecture summary (async runtime, I/O model, VFS abstraction if any).
- Code quality signals: unsafe usage count (grep "unsafe "), test count, CI presence.
- Reuse verdict for NeroFS: depend as crate | fork | study only | avoid — with reasoning, including license
  implications for a possibly proprietary/open-core product (LGPL/GPL/AGPL obligations).
For nfsserve specifically: which NFSv3 procedures and MOUNT/portmap it supports, whether NFSv4 exists.
For rocketsmbd: which SMB dialects and commands, signing/encryption, auth (NTLM/Kerberos).
For RustFS: is it usable as an embedded S3 server library or only as a service; license of all crates.

Part B — Rust building blocks. Verify via crates.io API (https://crates.io/api/v1/crates/<name>) the
current version, last release date, downloads and license for: tokio, monoio, glommio, compio,
io-uring, tokio-uring, redb, rusqlite, sqlx, sled, fjall, rocksdb, heed (LMDB), openraft, raft-rs (raft),
rustls, ring, aws-lc-rs, kerberos crates (e.g. libgssapi, sspi, picky-krb), ldap3, opendal, object_store,
aws-sdk-s3, s3s, dav-server, russh, axum, tonic, tracing, opentelemetry, prometheus-client, blake3, xxhash-rust,
zstd, lz4_flex, reed-solomon-erasure / reed-solomon-simd, fastcdc, proptest, cargo-fuzz (libfuzzer-sys), loom, turmoil.
Table: crate | version | last release | license | maintained? | role in NeroFS | notes/risks.
Note glommio/monoio platform limits (Linux-only, io_uring kernel versions) with evidence.

Part C — Your recommendation (clearly marked as opinion): runtime choice for (a) protocol servers
(b) storage I/O path; metadata engine shortlist; crypto provider; and the top 5 technical risks.
Do NOT claim performance numbers you did not measure; cite published benchmarks with URL if you use any.
