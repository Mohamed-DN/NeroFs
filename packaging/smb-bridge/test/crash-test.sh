#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# For a throwaway test machine only (after server.sh): kills NeroFS, then Samba, while a client copies
# files, and checks that every file whose close was acknowledged is complete.
# Usage (root): crash-test.sh PYTHON USERS_FILE
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python="$1" users="$2"
client=("$python" "$here/bridge_test.py" --server 127.0.0.1 --user "$(sed -n 1p "$users")")
failed=0

for unit in nerofs nerosmb; do
    ledger="$(mktemp)"
    "${client[@]}" load "crash-$unit" "$ledger" > "$ledger.log" 2>&1 &
    load=$!
    for round in 1 2 3; do
        sleep 4
        before="$(wc -l < "$ledger")"
        systemctl kill --kill-whom=main --signal=KILL "$unit"
        # RestartSec is 5 s. A client of NeroFS waits; a client of Samba has to connect again.
        sleep 9
        echo "$unit, kill $round: $before files acknowledged before it, $(wc -l < "$ledger") nine seconds later"
        [[ "$unit" == nerofs ]] || break
    done
    if [[ "$unit" == nerofs ]] && ! kill -0 "$load" 2>/dev/null; then
        echo "FAIL: the client did not survive a restart of NeroFS"
        tail -n 3 "$ledger.log"
        failed=1
    fi
    kill "$load" 2>/dev/null || true
    wait "$load" 2>/dev/null || true
    "${client[@]}" verify "crash-$unit" "$ledger" || failed=1
done
exit "$failed"
