# ADR-0006: Per-share semantic profiles for cross-protocol behavior

- Status: Proposed (2026-11-29) — needs owner approval (challenges spec §8 wording)
- Phase: 2

## Context
SMB, NFS and S3 semantics are not equivalent (case, locks, rename atomicity, ACLs). DittoFS emulates SMB case-insensitivity with directory scans and leaves NFS-created case-colliding names ambiguous.

## Decision
Each share has a profile: `posix`, `windows`, `object`, `mixed`. The profile fixes case handling (casefold index), ACL authority, writable protocols and the refusal rules. NeroFS refuses an operation rather than silently degrading.

## Acceptance criteria
`PROTOCOL_COMPATIBILITY.md` guarantee table implemented as tests; cross-protocol matrix tests pass per profile.
