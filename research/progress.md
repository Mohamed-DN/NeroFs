# SDD ledger — plan: NeroFS Phase 0 (research and architecture), spec = user's Master Project Specification (pasted 2026-11-29)

Note: no git/cargo on this machine; no implementation in Phase 0, so per-task code review is replaced
by controller review of each research report for evidence and unverified claims.

Ruling: research tasks T1–T5 run in parallel — they are read-only and each writes its own file — cost if wrong: duplicated GitHub API quota.
Ruling: models — T1, T2 haiku (mechanical extraction); T3, T4, T5 sonnet (judgment); synthesis and architecture docs by controller (opus) — cost if wrong: weaker reports needing a re-run.
Ruling: the attached NeroFS_Architecture_and_Vision.pdf was not provided; proceed from the pasted spec and record it as missing information — cost if wrong: decisions may conflict with the PDF and need revisiting.
Ruling: user said to stay away from Proxmox for now; nothing is deployed there in Phase 0.

## Tasks
- T1 DittoFS source inventory — haiku — research/raw/T1-dittofs-source-inventory.md
- T2 DittoFS release history — haiku — research/raw/T2-dittofs-history.md
- T3 Rust components — sonnet — research/raw/T3-rust-components.md
- T4 Competitor matrix — sonnet — research/raw/T4-competitor-matrix.md
- T5 DittoFS architecture + product spec — sonnet — research/raw/T5-dittofs-architecture.md, research/reverse-specs/dittofs-product-spec.md
- S  Synthesis into docs/ — controller (opus)

## Log
- T4: DONE_WITH_CONCERNS — many cells marked † (background knowledge, unverified); DittoFS column README-level only.
- T2: DONE_WITH_CONCERNS — metadata backup removed v0.15 then restored v0.16; Postgres/SQLite/memory metadata stores removed v0.35.0; no S3/WebDAV/SFTP frontends found; CHANGELOG gap 0.14–0.33.
- rust-anything skill (erkamyaman/rust-anything, Apache-2.0) text installed to ~/.claude/skills/rust-anything after audit; CLI not installed (no cargo).
- T1: DONE_WITH_CONCERNS — NFSv3/v4.x + NLM/NSM + SMB2/3 only; no S3/WebDAV/SFTP server; SMB max-dialect defaults conflict across files; no tracing; 31 metrics.
- T5: DONE_WITH_CONCERNS — default acks local journal fsync; data/metadata non-atomic (io.go:221); NFSv3 I/O not checked against SMB locks; single node.
- T6: DONE_WITH_CONCERNS — docs/DITTOFS_FEATURE_INVENTORY.md written; corrected T2: metadata backup NOT present in v0.37.0 (T2's "restored in v0.16" is wrong or later removed) → ruling Restore.
- Reference: v0.37.0 = commit 2ba702e3; GitHub default branch feat/storage-v2 diverged (+1233/−628) → design input only.
- Owner (chat): loop = haiku searches more projects, sonnet generates ideas, haiku verifies ideas; repeat. T7 (haiku), T8 (sonnet) dispatched; T9 (haiku idea verification) after T8.
- T3, T7, T8, T9, T10–T13 DONE_WITH_CONCERNS (see reports). Controller accepted THREAT_MODEL's 4 ARCH disagreements.
- T14 BACKLOG + round-2 ideas; T16 round-2 verification; T15 review: 27 contradictions.
Ruling: SMB min dialect 3.0.2, 2.1 opt-in, 2.0.2/SMB1 never — security driver outranks client reach — cost if wrong: old clients need per-share opt-in.
Ruling: network gate in Phase 3 before first listener — deny-by-default must hold from the first exposed port — cost: Phase 3 slightly larger.
Ruling: one ordered journal per dataset (no log sharding) — removes cross-shard rename atomicity gap — cost if wrong: lower single-dataset write parallelism, revisit by ADR after benchmark.
Ruling: SMB durable handles/dir leases/CHANGE_NOTIFY/multichannel Phase 5; PostgreSQL/SQLite engines Phase 6.
- T17 (sonnet) applying fixes with rulings R1–R11.
Ruling: rust-anything methodology (record → port → diff → gate, MAP/DECISIONS/GLOSSARY/RULES) is adopted for behavioral parity, but NOT its line-by-line unit porting for the protocol/storage core — the spec forbids mechanical translation and its whole-app recorder covers CLI/HTTP, not NFS/SMB wire protocols — cost if wrong: we write our own protocol record/replay harness that the tool might partly have provided.
- T20/T21 (Feature Finder Round 3, 2026-12-20): `R3-01..R3-12` ideas and primary-source license/prior-art verification recorded (`research/raw/T20-round3-ideas.md`, `research/raw/T21-round3-prior-art.md`). Clean crates verified: `s3s 0.17.0`, `opendal 0.59.5`, `quinn 0.11.12`, `ktls 6.0.2`, `foyer 0.22.3`, `io-uring 0.7.17` (already in `Cargo.lock`), `hdrhistogram 7.6.0`, `huggingface/xet-core`, `deepseek-ai/3FS`. Explicitly excluded: `treeverse/lakeFS >= v1.87.0` (`BUSL-1.1`), `lxin/quic` (`LGPL-2.1` libquic / out-of-tree kernel module). Immediate adoptions: `R3-08` (`HdrHistogram` in `nerofs-advisor`) and `R3-11` (`io_uring` registered buffers + `opcode::Fallocate` in `nerofs-storage`).
