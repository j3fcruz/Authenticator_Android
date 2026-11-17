# BUILD_STATUS — 1.0.0-rc2 (versionCode 6)

Last verified: 2026-11-16 · history: `docs/history/`

**WRITTEN** source exists · **TESTED** test executed and passing here · **BUILD VERIFIED** real Gradle build succeeded · **DEVICE VERIFIED** run on a real device ·
**BLOCKED** verification impossible here. **BUILD VERIFIED: `gradlew assembleDebug` succeeded on the developer machine (2026-11-16, third run). Nothing is DEVICE VERIFIED yet. No release APK/AAB has been built.**

## Environment (re-checked in Phase 5)
Android SDK: absent · Google Maven, Maven Central, Gradle plugin portal: unreachable · JDK 21 runtime, kotlinc 2.2.20, Gradle 8.14.3 distribution available.
Real `gradle` parses the settings and fails at plugin resolution (network). ⇒ Every Gradle build, Android compilation, lint, R8, instrumented test, packaging and
install step is **BLOCKED**. Tests run in `scripts/verify-sandbox.sh` (kotlinc `-Werror`, JUnit Platform console, Bouncy Castle 1.82 built from source, ZXing 3.4.1).

## First real build on the developer machine (Windows, `gradlew assembleDebug`, 2026-11-16) — evidence supplied by the user
| Step | Result |
|---|---|
| Gradle configuration of all modules incl. `:app` (AGP, Kotlin, KSP, Compose compiler plugins) | **succeeded** |
| Resolution of `:app:debugRuntimeClasspath` | **succeeded** — Compose BOM 2025.08.00 → ui/foundation 1.9.0, material3 1.3.2, icons 1.7.8; activity 1.10.1; navigation 2.9.3; lifecycle 2.9.2; CameraX 1.4.2; Room 2.7.2; biometric 1.1.0; core 1.16.0; fragment 1.8.9. The previously UNVERIFIED pins are now confirmed to exist |
| `:app:checkDebugAarMetadata` | **FAILED** — `android.useAndroidX` not set. **Fixed** in `gradle.properties` (+ `android.nonTransitiveRClass=true`) |
| Second run (`gradlew assembleDebug`, user-supplied log) | pure modules `core:otp, crypto, backup, vault, auth, qr, aegis, presentation` — **compileKotlin succeeded under Gradle**; `:app:kspDebugKotlin` (Room) **succeeded**; resources, manifest merge, dexing of libraries **succeeded** |
| `:app:compileDebugKotlin` (second run) | FAILED with 2 errors (DashboardScreen used `SettingsState` as if it were `AppSettings`) — fixed |
| **Third run: `gradlew assembleDebug`** | **BUILD SUCCESSFUL in 35s** — KSP, Kotlin/Compose compilation, dexing, packaging. One deprecation warning (`Icons.Filled.Sort`), since fixed. Output: `app/build/outputs/apk/debug/app-debug.apk` (on the developer machine only) |
| Not yet run under Gradle | `gradlew test` (the 460 JUnit tests so far ran only in the sandbox harness), `lintDebug`/`lintRelease`, `connectedDebugAndroidTest`, `assembleRelease`/`bundleRelease` (R8), install & launch |

Pre-emptive fixes made while waiting (found by reviewing the never-compiled Android code against the resolved versions, NOT by a compiler):
`runInTransaction` lambda ambiguity (Runnable vs Callable) in `RoomVaultStore` and its instrumented test; a non-composable `supportingText` lambda in
`AccountScreens`; deprecated `ui.platform.LocalLifecycleOwner` → `lifecycle.compose.LocalLifecycleOwner`; CameraX `setSurfaceProvider`; unqualified
`JournalMode`; NavHost helper named `protected` (a Kotlin modifier keyword) → `guardedRoute`; removed opt-in `testTagsAsResourceId`.

## 1.0.0-rc2 — About signature (2026-11-17)
| Item | Status |
|---|---|
| About logic (identity, exact-version changelog, HTTPS allowlist, offline presenter, version ⇄ changelog sync with gradle.properties) | **TESTED** (sandbox, 7 new tests; presentation 108/108) |
| About screen, Settings row, PackageManager/BuildConfig/SQLite readers, browser intents | **WRITTEN** — needs `gradlew assembleDebug` again (BuildConfig is now enabled) |
| About instrumented tests (`AboutScreenUiTest`, 2) | WRITTEN · BLOCKED here |
| rc1 debug build | BUILD VERIFIED earlier; **rc2 not yet built** |

## Executed (full regression)
| Suite | Tests | Result |
|---|---|---|
| core:otp | 66 | pass |
| core:crypto | 30 | pass |
| core:backup | 32 | pass |
| core:vault | 97 | pass |
| core:auth | 52 | pass |
| core:qr | 15 | pass |
| core:aegis (real Aegis fixtures) | 18 | pass |
| core:presentation | 108 | pass |
| tools:manifest-audit | 49 | pass |
| tools/test_vault_sql.py (real SQLite, SIGKILL) | 20 | pass |
| **Total** | **487** | **0 failures** |
Mutation testing: 24 deliberate defects attempted across all phases, 23 caught, 1 never completed (Phase 1).

## Component status
| Component | Status |
|---|---|
| TOTP/HOTP, Base32, otpauth parser | TESTED |
| AES-256-GCM, Argon2id, secure random | TESTED |
| Backup format v1 (+ independent Python implementation) | TESTED |
| Vault: key hierarchy, sealed file, payload v1/v2, revision contract, rollback witness, atomic stores, imports | TESTED |
| Unlock coordinator, PIN lockout, biometric protocol, encrypted state files | TESTED (Keystore replaced by a software stand-in) |
| Offline QR decoding | TESTED (real ZXing-generated images) |
| Aegis import (vault v1 / content v1, plain + encrypted) | TESTED with real Aegis fixtures; content v2/v3 TESTED with synthetic data only |
| All screen logic (presenters, navigation rules, settings, design tokens, accessibility text) | TESTED |
| Room schema guards & DAO SQL | TESTED on real SQLite; Room code WRITTEN |
| Manifest/source/Gradle security audit | TESTED (source manifest) · merged manifest BLOCKED |
| Android Keystore, BiometricPrompt, Room, lifecycle lock, clipboard, FLAG_SECURE glue | WRITTEN · BLOCKED |
| Jetpack Compose UI (all screens, NavHost, CameraX scanner, SAF backup/import) | WRITTEN · BLOCKED |
| Instrumented tests (Keystore, Room, migrations, components, lock, UI flows) — 42 | WRITTEN · BLOCKED |
| Release config: signing from env, AAB splits, R8 rules, debug suffix, no dependency metadata | WRITTEN · BLOCKED |
| Gradle wrapper checksum (`bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531`) | WRITTEN (computed from the official GitHub distribution mirror; confirm at gradle.org/release-checksums) |
| Dependency verification metadata | BLOCKED |
| Debug APK | **BUILD VERIFIED** (developer machine) · install/launch not yet reported |
| Release APK, AAB | not built yet (R8 rules unverified) |

## Reproducible build — Windows (JDK 17+; Android SDK 36; internet on first run)
```bat
:: 1. pure modules + security audit (no Android SDK needed)
gradlew.bat clean test
py -3 tools\test_vault_sql.py

:: 2. pin dependency checksums once, review, then commit gradle\verification-metadata.xml
gradlew.bat --write-verification-metadata sha256 help

:: 3. Android (enables :app)
set ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk
gradlew.bat :app:dependencies --configuration releaseRuntimeClasspath
gradlew.bat :app:assembleDebug :app:lintRelease
gradlew.bat :app:connectedDebugAndroidTest            :: device/emulator with a screen lock
adb install -r app\build\outputs\apk\debug\app-debug.apk

:: 4. release (credentials only from the environment — never commit them)
set PHD_KEYSTORE_FILE=C:\secure\patronhubdevs-release.jks
set PHD_KEYSTORE_PASSWORD=...
set PHD_KEY_ALIAS=patronhubdevs
set PHD_KEY_PASSWORD=...
gradlew.bat :app:assembleRelease :app:bundleRelease
```
Then run `tools:manifest-audit` logic against `app\build\intermediates\merged_manifests\release\...\AndroidManifest.xml` and the instrumented suite against the
**minified** release build (R8 rules are unverified). Keep `mapping.txt` with each release. Create a key store with
`keytool -genkeypair -v -keystore patronhubdevs-release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias patronhubdevs` — store it and its passwords outside the repository.

## What I need from you
The first output of `gradlew.bat :app:assembleDebug`. The Android/Compose layer has never met a compiler; errors are expected and will be fixed against real output.
