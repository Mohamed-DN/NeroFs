# ADR-0007: NFSv3 is the first wire protocol; SMB 3.1.1 is the first product protocol

- Status: Accepted (2026-11-29, owner review); order after NFSv3 amended by ADR-0017 (2026-12-22)
- Phase: 3

## Context
The core (journal, metadata, VFS, locks) must be proven before protocol complexity. NFSv3 is small, mostly stateless, has strong external test suites (pjdfstest via Linux client, Connectathon) and Rust references (nfsserve, BSD-3). SMB 3.1.1 is what Windows users need but carries authentication (NTLM/Kerberos), signing, encryption, leases and durable handles — the highest-risk area (T3 risk 1).

## Decision
Phase 3 order: NFSv3 (+MOUNT, then NLM) to validate the core → SMB 3.1.1 (signing, encryption, NTLM behind a feature, Kerberos after the GSS ADR) → NFSv4.1. S3, WebDAV and SFTP in Phase 5 using s3s, dav-server and russh.

## Consequences
Windows users wait until SMB is Experimental. The Kerberos/GSS spike starts early in Phase 3, in parallel with NFSv3.

## Acceptance criteria
NFSv3 Experimental = pjdfstest pass rate recorded through a Linux client, no data-integrity failures in the crash harness, parity cases for NFSv3 recorded from DittoFS.
