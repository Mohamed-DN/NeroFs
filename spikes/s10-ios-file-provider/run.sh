#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# Builds the spike and runs it in the iOS simulator. Needs macOS, Xcode and xcodegen.
set -euo pipefail
cd "$(dirname "$0")"
xcodebuild -version
xcodegen generate --quiet
xcodebuild -project Spike.xcodeproj -scheme Spike -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
    -derivedDataPath build -quiet build
app=build/Build/Products/Debug-iphonesimulator/Spike.app
ls "$app/PlugIns"
plutil -p "$app/PlugIns/Provider.appex/Info.plist"

device="$(xcrun simctl list devices available --json | python3 -c '
import json, sys
found = [d["udid"] for runtime, ds in json.load(sys.stdin)["devices"].items() if "iOS" in runtime
         for d in ds if d["name"].startswith("iPhone")]
print(found[-1])')"
xcrun simctl boot "$device" || true
xcrun simctl bootstatus "$device" -b
python3 server.py > server.log 2>&1 &
trap 'kill %1' EXIT
xcrun simctl install "$device" "$app"
xcrun simctl launch --console-pty "$device" org.nerofs.spike > app.log 2>&1 &
for _ in $(seq 240); do
    grep -q 'SPIKE done' app.log && break
    sleep 1
done
xcrun simctl spawn "$device" pluginkit -m -v -p com.apple.fileprovider-nonui || true
grep SPIKE app.log || tail -n 40 app.log
xcrun simctl io "$device" screenshot screen.png || true
echo '--- requests the system made'; grep -c . server.log || true; tail -n 25 server.log
xcrun simctl spawn "$device" log show --last 5m --style compact \
    --predicate 'process == "Provider" OR (process IN {"fileproviderd", "pkd"} AND messageType == error) OR eventMessage CONTAINS "org.nerofs.spike.provider"' 2>/dev/null | cut -c1-600 | tail -n 60 || true
grep -q 'SPIKE done, 0 failed' app.log
