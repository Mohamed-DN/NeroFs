# T1 — DittoFS v0.37.0 source inventory (mechanical)

Read COMMON.md in this folder first. Output: <root>\research\raw\T1-dittofs-source-inventory.md

Goal: a complete, evidence-backed inventory of what the DittoFS v0.37.0 source tree actually contains.
Walk the tree (cmd/, pkg/, internal/, docs/, k8s/, docker/, test/, bench/, Makefile, go.mod, Dockerfile*,
docker-compose.yml, .goreleaser.yml, .github/workflows). Skip .claude/, .pi/, .planning/ except to note they exist.

Produce these sections, each a table with columns: Item | What it does (1 line) | Source path(s) | Evidence of tests (test file path or "none found") | Status label

1. Protocol implementations (NFS versions, SMB versions, S3, WebDAV, SFTP, other) — include which
   procedures/commands are implemented (list NFS procedures / SMB commands you find handlers for).
2. Virtual filesystem / core abstractions (interfaces: list the Go interface names and their methods count).
3. Metadata stores (each backend: memory, badger, postgres, etc. — whatever exists).
4. Data / block / payload storage backends (local fs, S3, memory, cache layers).
5. Caching (read cache, write-back, WAL, offloader — whatever exists).
6. Authentication (AUTH_UNIX, Kerberos, NTLM, SPNEGO, JWT, API tokens, LDAP...).
7. Authorization (share permissions, ACLs, identity mapping, squash).
8. Share / export management.
9. CLI commands: list every command and subcommand of every binary under cmd/ (look for cobra commands).
10. Management / control-plane API: list every REST route (method + path) you can find.
11. Configuration: config file format and the top-level config keys with an example path.
12. Deployment: Docker, compose, Helm, k8s operator/CRDs, systemd, goreleaser targets (OS/arch).
13. Observability: metrics (Prometheus metric names if defined), tracing, logging, health endpoints.
14. Security mechanisms (TLS, encryption at rest, gitleaks, secret handling).
15. Testing infrastructure: test types present (unit, e2e, pjdfstest, conformance, fuzz, benchmarks) with paths.
16. Direct Go dependencies from go.mod (module + version) — full list.

Also count Go files and lines per top-level directory (approximate is fine; say how you measured).
This is mechanical extraction: be exhaustive, do not interpret or design.
