# NeroFS — Management Plane

> Document status: **Proposed** (Phase 0, 2026-11-29). This is the plan. Of it exist today
> the admin socket with the command `nerofs`, and a web console that only shows (`OPERATIONS.md`, section 5.8); the rest is **Planned**. Closes the spec §13 gap found in the consistency review (T15 §5). Inputs:
> `MASTER_SPECIFICATION.md` §13, `ARCHITECTURE.md` (control plane, `nerofs-api`), `SECURITY_ARCHITECTURE.md`
> (RBAC roles, audit), `ROADMAP.md` (Phase 4 management, Phase 6 CSI/Operator), `BACKLOG.md` I-24.
> Details that need measurement or an ADR are marked `UNVERIFIED` or listed in section 8.

> **First part (ADR-0020, stage 3A.2):** a local socket for root with the command `nerofs`, before the API of this document. There the path is `/v1/`,
> the command is built with the server, and destructive actions ask for the name of the thing instead of `--yes`. See `plan/phase-3/WP-3A.2.md`.

## 1. Scope and principles

The management plane is everything an administrator or automation does to configure and observe NeroFS:
users, groups, shares, permissions, network policies, backends, quotas, sessions, replication, snapshots,
backups, metrics, audit, health and upgrades (spec §13).

1. **One API, many front ends.** The REST/OpenAPI API of `nerofs-api` is the only way to change state. The CLI,
   web dashboard, declarative config applier, Terraform provider, Ansible module, CSI driver and Operator are
   clients of that API. No front end has a private path into the catalog.
2. **Authenticated, authorized, audited.** Every call is authenticated, passes the policy engine (RBAC roles of
   `SECURITY_ARCHITECTURE.md` §3: owner, admin, operator, auditor, share-admin) and produces an audit record, including
   denied calls and dry-runs.
3. **Idempotent where appropriate.** Creating, updating and deleting declared objects can be repeated safely
   (section 3).
4. **The management listener is separate** from data-protocol listeners and bound to a management zone
   (`DEPLOYMENT_ARCHITECTURE.md` §9, ADR-0008).
5. **NeroFS runs without any external orchestrator.** NeroCloud, Terraform, Kubernetes are optional.

## 2. CLI surface (outline)

Binary `nerofs` (`apps/nerofs-cli`), a thin client of the REST API plus local commands that work without a running
server (offline config validation, `audit verify`, format checks). Output: human text by default, `--output json`
for CI/CD; stable exit codes; no interactive prompt unless a TTY is present and `--yes` is absent for destructive
operations. Command groups (names are proposals):

| Group | Examples |
|---|---|
| `nerofs server` | `status`, `version`, `health`, `reload`, `drain` |
| `nerofs share` | `create`, `list`, `show`, `set`, `delete`, `profile-check` (semantic-profile pre-flight, PC-14/PC-88) |
| `nerofs dataset` / `pool` | `create`, `list`, `quota set`, `scrub start|status`, `migrate` |
| `nerofs user` / `group` / `role` | `create`, `list`, `grant`, `revoke`, `token create` |
| `nerofs policy` | `show`, `explain` (why a decision was made), `replay` (Planned, BACKLOG I-11) |
| `nerofs backend` | `add`, `list`, `test`, `remove` |
| `nerofs snapshot` | `create`, `list`, `restore`, `hold` |
| `nerofs session` | `list`, `evict`, `locks list`, `locks break` (Planned, BACKLOG I-19) |
| `nerofs audit` | `tail`, `export`, `verify` |
| `nerofs config` | `validate`, `diff`, `apply`, `export` (section 4) |
| `nerofs device` / `cert` | `enrol`, `revoke`, `list` (`SECURITY_ARCHITECTURE.md` §11) |
| `nerofs backup` / `upgrade` | `server-state backup|restore`, `upgrade plan|apply|rollback` (`DEPLOYMENT_ARCHITECTURE.md` §12–13) |

Acceptance for Phase 4: every REST route has a CLI command; verified by a CI script that diffs the OpenAPI
document against the command list.

## 3. REST and OpenAPI conventions

| Topic | Convention (proposed) |
|---|---|
| Specification | OpenAPI 3.x document generated from the code and published with every release; the CLI client and test suite are checked against it. |
| Versioning | Major version in the path (`/api/v1/...`). Additive changes inside a version; breaking changes need `/api/v2` and a deprecation period stated in the release notes. The version is also returned in a response header. |
| Resources | Plural nouns; standard verbs (`GET` list/read, `POST` create, `PUT` replace, `PATCH` merge, `DELETE`). Long operations (scrub, migration, backup) return `202 Accepted` with a job resource. |
| Idempotency | Every mutating `POST` accepts an `Idempotency-Key` header; the server stores the key and result for a bounded window and replays the original result on retry; reuse of a key with a different body is rejected. `PUT` and `DELETE` are idempotent by definition. Window length: `UNVERIFIED`, to be set in the Phase 4 plan. |
| Concurrency | `ETag`/`If-Match` on updates to reject lost updates. |
| Errors | One structured error body with a stable machine-readable code, a human message and a request id that is also the audit id. |
| Pagination and filtering | Cursor-based pagination; documented filter parameters. |
| Authentication | Short-lived bearer tokens (local, OIDC) and mTLS for services (`THREAT_MODEL.md` TM-CR-06); no tokens in URLs; secrets are write-only fields and are never returned. |
| Authorization | RBAC role check, then object-level policy (tenant, share). Denials never reveal more than "forbidden" to the caller; the reason goes to the audit record (`nerofs policy explain`). |
| Audit | Every admin operation (success, failure, denied, dry-run) writes a hash-chained audit record with principal, role, source zone, request id, resource and the before/after hash. Coverage is tested by enumerating all routes (ROADMAP Phase 4 exit criteria). |
| Rate limits | Per principal and per source; admin API is not exposed on public zones. |
| Events | Server-sent events or a webhook feed of admin and health events for NeroCloud and monitoring (`PRODUCT_VISION.md` ecosystem section); retention is bounded (BACKLOG R2-03). |

## 4. Declarative configuration (TOML)

- Format: TOML (YAML may be added later as a second syntax for the same schema). The schema is validated; unknown
  keys are rejected (ROADMAP M1 scope item 2, BACKLOG B-M1-06).
- The config describes desired state for catalog objects (shares, datasets, backends, users/groups where locally managed,
  policies, quotas, network zones and listener bindings). Secrets are referenced, never inlined (`SECURITY_ARCHITECTURE.md` §11).
- Workflow: `nerofs config validate` (schema and cross-references), `nerofs config diff` (**dry-run**: shows
  create/update/delete per object and flags destructive or reduced-guarantee changes), `nerofs config apply`
  (transactional per object; re-running with unchanged input changes nothing; each applied change is an audited API call).
- Drift: `diff` also reports objects present on the server but absent from the file; deletion happens only with an
  explicit `--prune` flag.
- Pre-flight reports of the profile and durability checks (PC-14, PC-88, ADR-0006) are part of `diff`.

## 5. Infrastructure-as-code targets

| Target | Status | Notes |
|---|---|---|
| Terraform provider | Planned | Thin wrapper over the REST API (resources: share, dataset, user, group, policy, backend, quota). Language and framework chosen in Phase 6; provider license must be compatible with the project license (`LICENSE_COMPLIANCE.md`). |
| Ansible module/collection | Planned | Installs the binary and applies a config; idempotent `changed` reporting from the same diff as section 4. |
| Pulumi | Researching | Possible via the Terraform provider bridge; not promised. `UNVERIFIED`. |
| NeroCloud | Planned | Uses the REST API and the event feed; NeroFS runs without it. |

## 6. Kubernetes: CSI driver and Operator (Phase 6)

| Component | Status | Notes |
|---|---|---|
| CSI driver | Planned (Phase 6) | Provisions and mounts shares over NFS (and SMB for Windows nodes where relevant) using the management API; must pass the Kubernetes CSI sanity tests (ROADMAP Phase 6 exit criteria). |
| Operator (CRD) | Planned (Phase 6) | Reconciles `NeroFSCluster`/`Share` custom resources into API calls, manages upgrades and certificate rotation. DittoFS has an operator and Helm chart (`DITTOFS_FEATURE_INVENTORY.md` §3.13, BACKLOG Phase 6); behavior is a parity reference only. |
| Helm chart | Planned (Phase 6) | Standalone and cluster values. |

Kubernetes is never required for a single-node deployment (spec §12).

## 7. Web dashboard scope

Phase 4, served by the management listener only, as a client of the REST API (no private endpoints).

A first part exists before Phase 4 (ADR-0022): `nerofs-console`, a process of its own that only shows, over the view socket of the server. It speaks the same `/v1/` paths.

In scope: server and dataset health; shares, users, groups, roles, policies and device list; semantic-profile and
reduced-guarantee display per share (`ARCHITECTURE.md` §4.1); quotas and usage; snapshots; sessions and locks
(read-only first); audit viewer with chain verification status; metrics overview and links to Prometheus/OTel;
certificate and key status (`SECURITY_ARCHITECTURE.md` §11); upgrade status.

Out of scope for the first dashboard: file browsing and sharing links for end users, content search, document editing.
Security requirements: CSP, `HttpOnly; Secure; SameSite` cookies, no tokens in URLs, OIDC with MFA recommended
(`THREAT_MODEL.md` TM-CR-06). Mobile apps do not use the dashboard (`CROSS_PLATFORM_STRATEGY.md`).

## 8. Open items

1. Idempotency-key retention window and storage (catalog vs memory).
2. Event feed transport (SSE vs webhook vs both) and delivery guarantees.
3. Whether `nerofs config apply` runs client-side (many API calls) or via one server-side bulk endpoint.
4. Terraform provider implementation language and framework; license check.
5. Which RBAC permissions each role holds per resource (a table is needed before Phase 4).
