# ADR-0020: Local admin channel

- Status: Proposed (2026-12-23)
- Deciders: owner (Mohamed-DN)
- Phase: 3 (stage 3A.2)

## Context
Quotas, snapshots and erase exist as library calls only. `MANAGEMENT_PLANE.md` plans one REST API for all of management in Phase 4,
with logins, roles and a network listener. An owner needs a few commands now, and a small page before Phase 4 (`plan/ROADMAP-REVIEW-2026-12.md`,
item 8). The first administrative entrance is also a new trust boundary: whoever passes it can change limits today, and later
delete snapshots and erase data.

## Options considered
1. **A program that opens the dataset files itself.** No new entrance. The server must be stopped for each command, because one process owns a
   dataset. Useless for looking at a running server.
2. **The REST API of Phase 4 now**, on a network port. Needs logins, roles, TLS and token storage first.
3. **A Unix socket with a private binary protocol.** Small, but the page and any script need our decoder.
4. **A Unix socket that speaks HTTP and JSON.** The kernel names the caller, no password exists that could leak, and nothing is reachable from the
   network. The requests are the start of the Phase 4 API.

## Decision
Option 4.
- One socket, off unless `[admin]` names it. No TCP address can be configured for it.
- Only uid 0 and the account of the server are served, by the credentials the kernel reports for the connection. Headers and bodies never
  say who is calling.
- The server checks everything. `nerofs` is one client without private rights.
- Actions that destroy something need the exact name of the thing in the request, checked by the server.
- Every change is in the audit log before it starts and after it ends.
- Paths start with `/v1/`. Fields are added, never changed or removed, within a version. `v1` is not promised before the first release.

- Work that may take long answers `202` with a job, as `MANAGEMENT_PLANE.md` section 3 plans.

It differs from `MANAGEMENT_PLANE.md` in three points, which that document now names: the path is `/v1/` and not `/api/v1/`, because nothing else is served
there; `nerofs` is built with the server and not in `apps/nerofs-cli`; destructive actions ask for a name, and `--yes` is not enough for them.

## Consequences
- Root on the server is the administrator, as for every other file of the service. A compromised process that runs as the server account
  can use the socket; it can already change the dataset files.
- The Phase 4 API adds logins, roles and a network listener in front of the same requests. It must not make this socket reachable from the
  network as it is.
- The page for the owner must not run as root. It needs an account and a role of its own; that is decided with the page.
- If two administrators with different rights are needed on one server before Phase 4, this decision has to be opened again.

## Acceptance criteria
- A caller with another uid gets no data and changes nothing (test).
- No configuration makes the channel listen on a network address (the key is a path, checked by `Config::validate`).
- Each change leaves two audit lines with the uid (test).
