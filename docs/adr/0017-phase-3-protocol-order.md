# ADR-0017: Phase 3 protocol order — NFSv4.1, then SMB 3.1.1, then NLM/NSM

- Status: Accepted (2026-12-22, owner decision "Linux first, then Windows")
- Phase: 3
- Amends: ADR-0007 (order after NFSv3 only; its choice of NFSv3 as the first wire protocol stands)

## Context
ADR-0007 set the order NFSv3, NLM, SMB 3.1.1, NFSv4.1. NFSv3 is delivered. It has no locks, and the state
manager keeps locks in memory only (Q2-19). `plan/phase-3/PHASE-3-PROPOSAL.md` compared three orders; the
owner chose Linux first.

## Decision
1. No new protocol starts before stage 3A of the plan (a server whose finished features users can reach).
2. The order is NFSv4.1 with persisted locks and RPCSEC_GSS, then SMB 3.1.1, then NLM/NSM.
3. The authentication spike S-03 and a new NFSv4.1 session spike S-09 run first.
4. Until RPCSEC_GSS or NFS-over-TLS passes its tests, NFSv4.1 listeners stay in trusted zones, as NFSv3 does.

## Alternatives
- **SMB first:** serves more desktops, but accounts, signing, security descriptors and leases arrive together.
- **Both in parallel:** both change the state manager and the same VFS files, and one lab is available.

## Consequences
Windows and most Mac users wait longer. The built-in Windows NFS client supports NFSv2 and NFSv3 only
(<https://learn.microsoft.com/windows-server/storage/nfs/nfs-overview>), so it gets no locking until NLM.
Persisted state and restart recovery are proven before SMB relies on them. No planned feature is removed.
This order rests on risk and code reuse; no survey comparing NFS and SMB demand was found.

## Acceptance criteria
The exit criteria of stages 3B and 3C in `plan/phase-3/PHASE-3-PROPOSAL.md`.
