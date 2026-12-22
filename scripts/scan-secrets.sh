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
# second time. `--text` shows files that git takes for binary. Commit messages are read too. The only
# way to accept a finding is `.gitleaksignore`: `gitleaks:allow` comments and a `.gitleaks.toml` do
# not count. Not read: the inside of compressed files, and files gitleaks skips by name (images, PDF).
#
# Before the real scan, the same command must find the fake keys of a scratch repository.
set -euo pipefail

gitleaks="$(realpath "${1:?usage: scan-secrets.sh <gitleaks binary> [revisions]}")"
revs="${2:-HEAD}"
cd "$(dirname "$0")/.."

log_options="--text --diff-merges=remerge"
unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
if [[ -e .gitleaks.toml ]]; then
    echo "scan-secrets: .gitleaks.toml would change what is found; use .gitleaksignore"
    exit 1
fi

scan() { # <repository> <revisions>
    "$gitleaks" git --redact --no-banner --no-color --ignore-gitleaks-allow --verbose \
        --log-opts="$2 $log_options" "$1"
}

scan_messages() { # <repository> <revisions...>
    git -C "$1" log --format=%B "${@:2}" |
        "$gitleaks" stdin --redact --no-banner --no-color --ignore-gitleaks-allow --verbose
}

scratch="$(mktemp -d)"
log="$scratch.log"
trap 'rm -rf "$scratch" "$log"' EXIT
fake_key() { # made at run time, so that this file holds nothing that looks like one
    printf 'key = "AKIA%s"' "$(head -c 400 /dev/urandom | base32 -w0 | tr -d '=' | cut -c1-16)"
}
in_scratch() { git -C "$scratch" -c user.name=scan -c user.email=scan@example.invalid "$@"; }
git init -q -b main "$scratch"
in_scratch commit -q --allow-empty -m start
in_scratch checkout -q -b side
fake_key > "$scratch/behind-a-merge"
{ fake_key; printf '\n\0\n'; } > "$scratch/binary"
{ fake_key; echo " # gitleaks:allow"; } > "$scratch/with-an-allow-comment"
in_scratch add .
in_scratch commit -q -m "add keys"
in_scratch rm -q behind-a-merge binary with-an-allow-comment
in_scratch commit -q -m "remove them"
in_scratch checkout -q main
in_scratch commit -q --allow-empty -m "$(fake_key)"
in_scratch merge -q --no-ff --no-commit side >/dev/null 2>&1
fake_key > "$scratch/only-in-the-merge"
in_scratch add .
in_scratch commit -q -m "merge, and add one more key"

planted="$(scan "$scratch" HEAD 2>&1)" && planted_status=0 || planted_status=$?
for file in behind-a-merge binary with-an-allow-comment only-in-the-merge; do
    if (( planted_status != 1 )) || [[ "$planted" != *"File:"*"$file"* ]]; then
        echo "scan-secrets: the scan does not find the planted key in $file"
        exit 1
    fi
done
planted="$(scan_messages "$scratch" HEAD 2>&1)" && planted_status=0 || planted_status=$?
if (( planted_status != 1 )) || [[ "$planted" != *"Finding:"* ]]; then
    echo "scan-secrets: the scan does not find the planted key in a commit message"
    exit 1
fi
echo "scan-secrets: all planted keys found"

# Several revisions may be given: split them.
read -ra split <<< "$revs"
octopus="$(git rev-list --count --min-parents=3 "${split[@]}")"
if (( octopus != 0 )); then
    echo "scan-secrets: $octopus merges have three or more parents; git cannot show what they add"
    exit 1
fi
# gitleaks counts the commits that change a line. Count them here too, from the same git output: a
# file content cannot look like a hunk header or a commit line, because its lines start with +, - or
# a space, and the lines of a message are indented.
# shellcheck disable=SC2086 # fixed options, split on purpose
want="$(git log -p --no-color --no-ext-diff $log_options "${split[@]}" |
    LC_ALL=C awk '/^commit [0-9a-f]+/ { new = 1 } /^@@ / && new { n++; new = 0 } END { print n + 0 }')"
scan . "$revs" 2>&1 | tee "$log"
got="$(LC_ALL=C sed -nE 's/^[0-9:]+[AP]M INF ([0-9]+) commits scanned\.$/\1/p' "$log")"
if [[ "$want" == 0 || "$got" != "$want" ]]; then
    echo "scan-secrets: gitleaks says it read '$got' commits, git shows $want"
    exit 1
fi
scan_messages . "${split[@]}"
echo "scan-secrets: $got commits and their messages read"
