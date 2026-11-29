# T5 — DittoFS architecture deep dive + product spec (judgment)

Read COMMON.md in this folder first. Two outputs:
- <root>\research\raw\T5-dittofs-architecture.md (technical analysis)
- <root>\research\reverse-specs\dittofs-product-spec.md (product-level spec)

Part A — Technical analysis of DittoFS v0.37.0 (read the code, not only docs). Answer with file:line evidence:
1. Layering: how a protocol request flows from the wire to storage (draw a Mermaid sequence diagram for
   an NFS WRITE and an SMB2 WRITE, and for a READ).
2. The core abstractions (VFS / metadata store / content or block store interfaces): their exact contracts,
   who owns state, concurrency model (goroutines, locks, channels).
3. File handle design (NFS file handles, SMB FileIds): encoding, stability across restarts.
4. Durability semantics: when does a WRITE/COMMIT/FLUSH reply happen relative to data reaching disk/object store?
   Is there a WAL? fsync usage? What is lost on crash? Cite code.
5. Locking: NLM / NFSv4 locks / SMB byte-range locks, leases, oplocks — what exists and how it is shared across protocols.
6. Cross-protocol consistency: can the same share be exposed over NFS and SMB at once? How are permissions,
   case sensitivity, and ACLs reconciled?
7. Caching and offload to object storage: chunking, block size, eviction, consistency.
8. Identity mapping: UID/GID/SID handling.
9. Weak points: data-integrity risks, missing tests, TODO/FIXME hotspots (count and list the top 20 with paths),
   security concerns, scalability limits (single node? HA?).
10. Port-vs-reimplement assessment: which parts are good designs worth preserving behaviorally, which are
    accidental, and which Go idioms would map badly to Rust.

Part B — Product spec. Follow the "reverse" skill method, available at
~/.claude/skills\reverse\SKILL.md and its references\rubric.md — read them first.
Write the product-level spec (problem, actors, capabilities, observable behaviors, failure behavior,
non-functional constraints, non-goals, Implementation Leakage section). Keep it implementation-agnostic:
it becomes the NeroFS feature-parity acceptance baseline.
