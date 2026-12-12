#!/bin/bash
# Repack Filza.app with the Filza-27 tweak, re-sign it and install on the device.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
DEVICE="E12BBBE3-8B32-5902-9ED4-DDAE5E3ABC9F"
BUNDLE_ID="com.ahmedm.filza27"
IDENTITY="Apple Development: aldeab2010@icloud.com (MPVJ3KDUF7)"
PROFILE="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/69f890a7-90bd-4b3d-9539-4057f5756fdc.mobileprovision"
DYLIB="$ROOT/Filza27Tweak/.theos/obj/debug/FilzaApplySandboxExt.dylib"

[ -f "$DYLIB" ] || { echo "missing dylib: $DYLIB"; exit 1; }

rm -rf "$HERE/Build"
mkdir -p "$HERE/Build"
cp -R "$HERE/FilzaOrig/Payload/Filza.app" "$HERE/Build/Filza.app"

# The share extension is signed separately and is not needed for file browsing.
rm -rf "$HERE/Build/Filza.app/PlugIns"

APP="$HERE/Build/Filza.app"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID" "$APP/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName Filza-27" "$APP/Info.plist"

cp "$DYLIB" "$APP/Frameworks/FilzaApplySandboxExt.dylib"
cp "$PROFILE" "$APP/embedded.mobileprovision"
security cms -D -i "$PROFILE" > /tmp/f27prof.plist
plutil -extract Entitlements xml1 -o /tmp/f27ent.plist /tmp/f27prof.plist

cd "$HERE/Build"
find Filza.app -type f -exec sh -c 'file -b "$1" | grep -q "Mach-O" && printf "%s\n" "$1"' _ {} \; | sort -u > /tmp/f27macho.txt

while IFS= read -r f; do
  [ "$f" = "Filza.app/Filza" ] && continue
  codesign --force --sign "$IDENTITY" --timestamp=none "$f" >/dev/null 2>&1 || {
    echo "sign failed: $f"; exit 1; }
done < /tmp/f27macho.txt

[ -d Filza.app/dylibs/SwiftTerm.framework ] && \
  codesign --force --sign "$IDENTITY" --timestamp=none Filza.app/dylibs/SwiftTerm.framework >/dev/null 2>&1

codesign --force --sign "$IDENTITY" --timestamp=none --entitlements /tmp/f27ent.plist Filza.app >/dev/null 2>&1
codesign --verify --deep --strict Filza.app
echo "signed ok"

xcrun devicectl device install app --device "$DEVICE" Filza.app 2>&1 | grep -E "bundleID|installationURL|error|ERROR" || true
