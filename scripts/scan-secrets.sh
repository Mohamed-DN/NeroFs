#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Reads every commit behind the given revisions for secrets, merged branches included.
#
#   bash scripts/scan-secrets.sh <gitleaks binary> [revisions, default HEAD]
#
# `--diff-merges=remerge` also shows what a merge commit adds by itself (a conflict resolution, a
# file added while merging), which plain `git log -p` leaves out, without showing the merged work a
# second time. Before the real scan, the same command must find two fake keys in a scratch
# repository: one behind a merge, removed again before it, and one that exists only in a merge.
set -euo pipefail

gitleaks="$(realpath "${1:?usage: scan-secrets.sh <gitleaks binary> [revisions]}")"
revs="${2:-HEAD}"
cd "$(dirname "$0")/.."

scan() { # <repository> <revisions>
    "$gitleaks" git --redact --no-banner --verbose --log-opts="$2 --diff-merges=remerge" "$1"
}

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fake_key() { # made at run time, so that this file holds nothing that looks like one
    printf 'key = "AKIA%s"\n' "$(head -c 400 /dev/urandom | base32 -w0 | tr -d '=' | cut -c1-16)"
}
commit() { git -C "$scratch" -c user.name=scan -c user.email=scan@example.invalid commit -q "$@"; }
git init -q -b main "$scratch"
commit --allow-empty -m start
git -C "$scratch" checkout -q -b side
fake_key > "$scratch/behind-a-merge"
git -C "$scratch" add .
commit -m "add the first key"
git -C "$scratch" rm -q behind-a-merge
commit -m "remove it"
git -C "$scratch" checkout -q main
commit --allow-empty -m main
git -C "$scratch" -c user.name=scan -c user.email=scan@example.invalid \
    merge -q --no-ff --no-commit side >/dev/null 2>&1
fake_key > "$scratch/only-in-the-merge"
git -C "$scratch" add .
commit -m "merge, and add the second key"

planted="$(cd "$scratch" && scan . HEAD 2>&1)" && planted_status=0 || planted_status=$?
for file in behind-a-merge only-in-the-merge; do
    if (( planted_status != 1 )) || [[ "$planted" != *"$file"* ]]; then
        echo "scan-secrets: the scan does not find the planted key in $file"
        exit 1
    fi
done
echo "scan-secrets: both planted keys found"

# Every commit that changes a file must have been read. Several revisions may be given: split them.
read -ra split <<< "$revs"
want="$(git rev-list --count --no-merges --full-history "${split[@]}" -- .)"
log="$scratch.log"
trap 'rm -rf "$scratch" "$log"' EXIT
scan . "$revs" 2>&1 | tee "$log"
got="$(sed -nE 's/.* ([0-9]+) commits scanned.*/\1/p' <(sed 's/\x1b\[[0-9;]*m/ /g' "$log"))"
if (( want == 0 || ${got:-0} < want )); then
    echo "scan-secrets: ${got:-0} commits read, at least $want expected"
    exit 1
fi
echo "scan-secrets: $got commits read, $want of them outside merges"
