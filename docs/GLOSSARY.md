# Glossary

One name per concept across docs and code. Add terms as they appear; never reuse a name for a
different concept.

| Term | Meaning | Rust name (planned) | DittoFS equivalent |
|---|---|---|---|
| Share | An administrator-defined, policy-bearing view of a dataset exposed over one or more protocols | `Share` | share |
| Dataset | The namespace and data a share exposes; owns one metadata namespace and one data plane | `Dataset` | metadata store + block store binding |
| Semantic profile | Per-share setting fixing case rules, ACL authority and writable protocols (`posix`, `windows`, `object`, `mixed`) | `SemanticProfile` | none |
| Inode | Stable, never-reused file identity inside a dataset (64-bit id + generation) | `InodeId` | FileID / file handle payload |
| File handle | Protocol-visible opaque token mapping to (dataset, inode, generation) | `FileHandle` | NFS FH, SMB FileId |
| Data plane | Where file bytes live: Native File Mode or Virtual Object Mode | `DataPlane` | block store |
| Native File Mode | Bytes stored as ordinary files on a host filesystem | `NativePlane` | removed fs payload store (v0.9.0) |
| Virtual Object Mode | Bytes stored as content-addressed chunks in local and/or remote stores | `ObjectPlane` | block store (local + remote) |
| Chunk | Immutable, checksummed unit of file content in Virtual Object Mode | `Chunk` | block |
| Journal | Write-ahead log that makes acknowledged writes durable before they reach their final store | `Journal` | journal / append log |
| Durability class | The promise a successful reply makes (`volatile`, `local-durable`, `replicated-durable`, `remote-durable`) | `Durability` | per-store durability (v0.20.0) |
| Lease / oplock / delegation | Client caching grant that the server must break before conflicting access | `CacheGrant` | unified locking |
| Principal | Authenticated identity (user, group, service, device) | `Principal` | user / identity |
| Policy decision | Result of evaluating principal + device + network + share policy for one operation | `Decision` | permission check |
| Capability (backend) | A feature a data plane can provide (snapshots, reflink, checksums…), negotiated per dataset | `BackendCaps` | none |
| Feature status label | Status of a NeroFS feature: Planned · Researching · Experimental · Implemented · Tested · Production-ready (the `AGENTS.md` set). Nothing is Production-ready before Phase 7 sign-off | — | — |
| Upstream classification | Status of a competitor or DittoFS feature in research documents: Production-ready \| Experimental \| Planned \| Abandoned/Removed \| Unsupported \| Unknown (the research `COMMON.md` set). `Unsupported` in NeroFS design docs means "refused by design", not a maturity label | — | — |
| Document status | Status of a document or ADR: Draft · Proposed · Accepted · Superseded (ADRs may also be Rejected). Not a feature label | — | — |
