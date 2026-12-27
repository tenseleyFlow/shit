#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")"
out=${1:?absolute output directory}
app="$out/M7Save.app/Contents"
mkdir -p "$app/MacOS"
cat > "$app/Info.plist" <<'PLIST'
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>M7Save</string>
<key>CFBundleIdentifier</key><string>local.m7.Save</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
PLIST
floor() {
    df -h /
    df -k / | awk 'NR==2 {exit ($4 < 12582912)}'
}
floor
MACOSX_DEPLOYMENT_TARGET=15.0 clang -fobjc-arc -framework AppKit save.m -o "$app/MacOS/M7Save"
codesign -f -s - "$out/M7Save.app"
floor
CGO_ENABLED=0 go build -trimpath -o "$out/rewrite" rewrite.go
otool -L "$out/rewrite"
