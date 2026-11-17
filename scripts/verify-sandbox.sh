#!/usr/bin/env bash
# SANDBOX-ONLY verification harness (used when Gradle cannot reach Maven Central / the Gradle plugin portal).
# Compiles each module with kotlinc 2.2.20 (-Werror, JVM 17 target — same flags as the Gradle build) and runs the
# JUnit Platform console launcher with the module directory as working dir (as Gradle does).
# It does NOT replace `./gradlew test` (see BUILD_STATUS.md).
#
# Usage: scripts/verify-sandbox.sh [otp] [crypto] [backup] [vault] [auth] [qr] [aegis] [presentation] [audit]      (default: all, in dependency order)
# Env:   KOTLINC, BC_CLASSES (Bouncy Castle 1.82 lightweight API classes dir/jar), JUNIT_JAR (console-standalone)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KOTLINC="${KOTLINC:-/opt/tc/kotlinc/bin/kotlinc}"
STDLIB="$(dirname "$KOTLINC")/../lib/kotlin-stdlib.jar"
BC="${BC_CLASSES:-/opt/tc/bc182-classes}"
ZX="${ZXING_JAR:-/opt/tc/deb-zxing/usr/share/java/core-3.4.1.jar}"
JUNIT="${JUNIT_JAR:-/opt/tc/deb-junit5/usr/share/java/junit-platform-console-standalone.jar}"
OUT="$ROOT/build-sandbox"
MODULES=("$@")
if [ ${#MODULES[@]} -eq 0 ]; then MODULES=(otp crypto backup vault auth qr aegis presentation audit); rm -rf "$OUT"; fi   # explicit module list = incremental (reuses previously built deps)
mkdir -p "$OUT"
moddir() { case "$1" in audit) echo "$ROOT/tools/manifest-audit";; *) echo "$ROOT/core/$1";; esac; }

dep_cp() { case "$1" in otp) echo "";; crypto) echo "$BC";; backup) echo "$OUT/crypto/main:$BC";; vault) echo "$OUT/otp/main:$OUT/crypto/main:$OUT/backup/main:$BC";; auth) echo "$OUT/otp/main:$OUT/crypto/main:$OUT/backup/main:$OUT/vault/main:$BC";; qr) echo "$OUT/otp/main:$ZX";; aegis) echo "$OUT/otp/main:$OUT/crypto/main:$OUT/backup/main:$OUT/vault/main:$BC";; presentation) echo "$OUT/otp/main:$OUT/crypto/main:$OUT/backup/main:$OUT/vault/main:$OUT/auth/main:$OUT/qr/main:$OUT/aegis/main:$BC:$ZX";; audit) echo "";; esac; }
rc=0
for m in "${MODULES[@]}"; do
  echo "================ core:$m ================"
  mkdir -p "$OUT/$m/main" "$OUT/$m/test"
  DEPS="$(dep_cp "$m")"
  CP="$STDLIB${DEPS:+:$DEPS}"
  "$KOTLINC" -Werror -jvm-target 17 -no-stdlib -cp "$CP" -d "$OUT/$m/main" $(find "$(moddir $m)/src/main" -name '*.kt') || { echo "MAIN COMPILE FAILED: $m"; exit 1; }
  "$KOTLINC" -Werror -jvm-target 17 -no-stdlib -cp "$CP:$JUNIT:$OUT/$m/main" -Xfriend-paths="$OUT/$m/main" -d "$OUT/$m/test" $(find "$(moddir $m)/src/test" -name '*.kt') || { echo "TEST COMPILE FAILED: $m"; exit 1; }
  (cd "$(moddir $m)" && PHD_TEST_CLASSPATH="$OUT/$m/main:$OUT/$m/test:$CP" java -jar "$JUNIT" execute --disable-banner --details="${DETAILS:-summary}" --disable-ansi-colors --fail-if-no-tests \
      --class-path "$OUT/$m/main:$OUT/$m/test:$CP" --scan-classpath "$OUT/$m/test") || rc=1
done
exit $rc
