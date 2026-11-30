# WP-1.7a smoke run (dev VM, not the lab VM)

These are raw results of a **smoke run of the benchmark harness on the development VM**, an
ext4 root disk of a KVM guest. They show that `tools/bench/run.sh` and
`tools/bench/summarize.py` work end to end. They are **not** lab-VM results, not a NeroFS
measurement, and not publishable numbers: 1 run per scenario, 10 s each, hypervisor cache mode
unknown (UNVERIFIED), no comparison system.

- Produced on 2026-11-30 with `tools/bench/run.sh -t 10` for every `fio` scenario
  (`mdtest-small` was not run: `mdtest` is not installed).
- The result directories were renamed from `<scenario>-<UTC stamp>` to short names (for example
  `rw4k-g16`) only to keep checkout paths under the Windows path limit; `meta.json` in each holds
  the real scenario name and the UTC time, and nothing inside was edited except by the scrub.
- The harness was copied to the VM as a tarball of a clean checkout without `.git`; the commit under test was passed as `NEROFS_COMMIT` and is recorded in each `meta.json` (source `env`): it is the harness commit `586dd3f45306fc514f211ebb82935dfa26d9ad22`, which precedes the commit that added these files.
- `tools/bench/scrub.sh` replaced the home directory, host name and user name with `<home>`,
  `<host>` and `<user>` and checked that no IP address or identifier remains. fio ran inside a relative scratch directory, so no path appears in the results.
- `SUMMARY.md` is the output of `python3 -I tools/bench/summarize.py` over these directories.
