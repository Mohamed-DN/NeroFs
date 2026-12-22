# G2 review: package, offline backup and operations guide (PR 5)

- Reviewer: independent review agent (integrity and security), read-only, 2026-12-22, three rounds.
- Scope: `packaging/`, `.github/workflows/package.yml`, `nerofs-server verify-copy`, `docs/OPERATIONS.md`,
  `docs/USER_GUIDE.md`, `README.md`, `SECURITY.md`.
- Method: code reading; the tool run with the server binary, a userspace NFSv3 client and a stub
  `systemctl`. Not a systemd host: that part is covered by the CI package test.
- Verdict: round 1 (`4e5fff6`) and round 2 (`0608302`) changes required; round 3 (`2937ea3`) **approved**.
- Second review, of the changes made while merging PR 8 (security hardening) and PR 7 (health and
  metrics), at `27acad1`, by another independent review agent: **approved**, no findings. It ran create, drill and restore on datasets closed cleanly
  and killed, before and after the owner files existed, and all 7 combinations of missing journal, metadata
  and data directories. Not covered: systemd, real separate disks, power loss, large datasets.
- Lab VM at `27acad1`: package test 17/17, workspace tests 953/953. Merged as `36126ec`.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| C-1 | Critical | A backup whose data files were missing passed `create`, `verify` and `drill` | The drill reads the end of every file with `nerofs-server verify-copy`; the package test drills backups with one and with all data files missing |
| I-1 | Important | A closed output pipe left the service stopped | The service starts before anything is printed; output errors are ignored |
| I-2 | Important | A hang-up left the service stopped and a partial copy behind | SIGHUP handled like SIGTERM |
| I-3 | Important | The package test could not detect C-1, I-1 or I-2 | Cases added |
| N-1 | Important | The first version of the check, run on a live dataset with its data disk missing, replayed the journal into the wrong directory and lost the last acknowledged writes | The command checks copies only and refuses a configuration with a listener |
| N-2 | Important | SIGHUP and SIGTERM together still left the service stopped | The handler ignores further signals first |
| M-1..M-5, N-3..N-6 | Minor | needrestart, late start failure, root in the drill and restore, unreported write errors, recreated metadata, `nohup`, configuration path in the drill, relative `--workdir` | All fixed |

## Still open, outside this change

- `serve` had the weakness of N-1 when the data disk is missing after a crash. Closed by the owner
  marker of the security hardening (PR 8), which this branch now contains; a start with all three
  directories on missing disks still cannot be noticed (`docs/OPERATIONS.md` §5.2).
- `verify-copy` recognises a live dataset only by a configuration with a listener.
