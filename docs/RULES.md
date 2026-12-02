# Rules from owner corrections

Each line is a behavior the owner corrected or confirmed. Agents read this before porting or
implementing a unit and keep every rule. Format: `YYYY-MM-DD — rule — source`.

- 2026-11-29 — Do not deploy or modify anything on the Proxmox host (<proxmox-host>) until the owner says so. Superseded 2026-11-30: the owner authorized NeroFS lab VMs and containers; the hypervisor and other guests stay untouched (PROJECT_STATUS §6, R-P-3). — owner, chat
- 2026-11-29 — Prefer an isolated Linux VM for the first server deployment, never the hypervisor itself. — master spec §12
- 2026-11-29 — Work is split across agents: cheap model for mechanical work, mid model for logic, top model for architecture. — owner, chat
