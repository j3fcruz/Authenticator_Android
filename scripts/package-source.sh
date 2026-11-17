#!/usr/bin/env bash
# Creates the versioned source archive: patronhubdevs-authenticator-v<versionName>-build<versionCode>.zip
# The version is read from gradle.properties (phd.versionName / phd.versionCode), the same source the app and the About screen use.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=$(grep '^phd.versionName=' "$ROOT/gradle.properties" | cut -d= -f2)
CODE=$(grep '^phd.versionCode=' "$ROOT/gradle.properties" | cut -d= -f2)
OUT="${1:-$ROOT/..}/patronhubdevs-authenticator-v${NAME}-build${CODE}.zip"
cd "$ROOT/.."
rm -f "$OUT"
zip -qr "$OUT" "$(basename "$ROOT")" -x "*/.gradle/*" "*/build/*" "*/build-sandbox/*" "*/__pycache__/*" "*.jks" "*.keystore" "*/local.properties"
echo "$OUT"
