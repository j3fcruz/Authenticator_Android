# BUILD_STATUS — Phases 1–4 (cumulative)

Last verified: 2026-11-16. Statuses come from evidence only. **TESTED** = executed here and passing · **WRITTEN** = source exists, not compiled/run ·
**BLOCKED** = cannot run here (reason given).

## Environment (unchanged)
No Android SDK; Google Maven, Maven Central and the Gradle plugin portal unreachable ⇒ **AGP, Compose, Navigation, CameraX, Room/KSP, AndroidX cannot be
resolved; `:app` cannot be compiled, linted, packaged or run.** Real Gradle 8.14.3 parses the settings and stops at plugin resolution.
**No Android compilation has succeeded. No APK/AAB exists.**

## Evidence executed for this delivery (full regression, 2026-11-16)

| Suite (kotlinc 2.2.20 `-Werror`, JUnit Platform console) | Result |
|---|---|
| `core:otp` | 66 / 66 |
| `core:crypto` | 30 / 30 |
| `core:backup` | 32 / 32 |
| `core:vault` (incl. payload v2, caching store, SIGKILL tests) | 91 / 91 |
| `core:auth` | 51 / 51 |
| `core:qr` (real ZXing-generated QR codes: noise, blur, rotation, inversion, stride padding, busy background) | 15 / 15 |
| `core:presentation` (all screen logic: dashboard, accounts, scanner, setup, lock, PIN change, recovery, security status, backup/restore, navigation, settings, WCAG contrast, accessibility text, licences, string resources) | 96 / 96 |
| `tools:manifest-audit` (real app + mutated copies, incl. CAMERA/feature rule, FLAG_SECURE-first rule) | 47 / 47 |
| `tools/test_vault_sql.py` (real SQLite) | 20 / 20 |
| **Total** | **448 passing, 0 failing** |
| Mutation checks, Phase 4 | lock screen bypass in navigation, dashboard rendering after lock, replace-restore without typed phrase: **3 / 3 caught**. (Phase 3: 6/6, Phases 1–2: 11 of 12 caught, one never completed.) |
| Defects found by Phase 4 tests and fixed | (1) dashboard could keep showing cached codes after the session locked underneath it; (2) weak-secret warning lost after saving; (3) dark-theme expiry colour indistinguishable in luminance (colour-blind users); (4) auditor FLAG_SECURE rule satisfied by a mere mention — tightened to "first statement of onCreate"; (5) auditor flagged user-facing "SHA-1" text — narrowed to algorithm literals; (6) Room forbids main-thread reads that the unlock screen needed → write-through `CachingVaultStore` |

## Phase 4 status

| Feature | Status | Evidence / blocker |
|---|---|---|
| Screen logic for every screen (presenters, state, validation, flows) | **TESTED** | `core:presentation` 96 tests, real vault/coordinator/backup underneath |
| Dashboard: codes, 6/7/8-digit grouping, countdown, refresh at period boundary, search, filters, categories, sort, favourites, copy (+clear delay), tap-to-reveal, HOTP generate-after-persist, empty/no-results states, lock clearing | **TESTED** (logic, RFC vectors through the UI model) / Compose rendering WRITTEN | |
| QR enrolment: offline decoding, payload classification, scanner→inbox→form hand-over (no secrets in navigation), image import | decoding & hand-over **TESTED** with real QR images; CameraX/picker glue WRITTEN | |
| Manual enrolment, TOTP/HOTP, algorithms, duplicates, custom icons (payload v2, v1 still readable), edit, delete with confirmation & rollback | **TESTED** / Compose WRITTEN | |
| Setup (PIN/passphrase policy, confirm, biometric offer), unlock (PIN, biometric, lockout countdown, recovery), PIN change, recovery wipe, security status | **TESTED** (logic, software key stand-in for Keystore) / Compose + BiometricPrompt WRITTEN | |
| Backup create (verify before save, read-back after SAF write), restore (inspect, password retry, preview, merge, typed-phrase replace, failure leaves vault untouched) | **TESTED** / SAF glue WRITTEN | |
| Settings (theme, lock timeouts, clipboard, screenshot protection with confirmation, account prefs) persisted encrypted, safe defaults on tamper | **TESTED** / Compose WRITTEN | |
| Navigation rules (no duplicates, back behaviour, lock priority, UUID-only arguments, safe restore after process death) | **TESTED** (`NavStack`) / NavHost wiring WRITTEN (mirrors the rules; not executed) | |
| Theme: light/dark contrast (WCAG ≥4.5 text, ≥3 UI), touch targets ≥48 dp, responsive columns, screen-reader text | tokens & text **TESTED**; Compose application WRITTEN | |
| Compose UI instrumentation tests (`ComponentUiTest` 6, `AppFlowUiTest` 5) + Phase 3 instrumented tests (31) | WRITTEN, **BLOCKED** | need SDK + device |
| Android lint, merged-manifest audit, APK/AAB | **BLOCKED** | |
| Android dependency versions (Compose BOM 2025.08.00, Navigation 2.9.3, CameraX 1.4.2, Activity 1.10.1, coroutines 1.10.2, orchestrator 1.5.1, AGP 8.12.0, KSP 2.2.20-2.0.2, Room 2.7.2, …) | **UNVERIFIED pins** | resolve with `gradlew.bat :app:dependencies` |

### Commands (Windows)
```bat
gradlew.bat clean test                                   :: all pure modules + audit (needs internet, not the Android SDK)
set ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk
gradlew.bat :app:dependencies --configuration releaseRuntimeClasspath
gradlew.bat :app:lintRelease :app:assembleDebug :app:assembleRelease
gradlew.bat :app:connectedDebugAndroidTest               :: device/emulator with a screen lock
py -3 tools\test_vault_sql.py
```
Please send the first failing output: the Compose/Android code has never been through a compiler, so compile errors are expected and will be fixed against real output.

## Phase 3 record (Android security integration)

Last verified: 2026-11-16. Statuses come from evidence only.

* **TESTED** — executed here and passing (harness or real engine named in the evidence column).
* **WRITTEN** — source exists; either compiled-and-reviewed only in part or not compiled at all (stated per row). **Not evidence that it works.**
* **BLOCKED** — cannot run in this environment; reason and the command to run elsewhere given.

## Environment inspection (requirement 6)

| Item | Finding |
|---|---|
| JDK | OpenJDK 21 runtime (no `javac`; the `jdk.compiler` module is used for the Bouncy Castle source build) |
| Kotlin | 2.2.20 compiler downloaded from GitHub releases (works) |
| Gradle | 8.14.3 distribution downloaded from GitHub releases; wrapper (`gradlew`, **`gradlew.bat`**) generated by it |
| Android SDK / `ANDROID_HOME` / `sdkmanager` / `adb` / emulator | **absent** |
| Google Maven (`dl.google.com`, `maven.google.com`), Maven Central, Gradle plugin portal | **unreachable** |
| Therefore | AGP, AndroidX (Room, Biometric, Lifecycle, Fragment, test libs) and KSP **cannot be resolved**; `:app` **cannot be compiled, linted, packaged or run here** |
| Real `gradle :core:otp:test` | parses `settings.gradle.kts` (conditional `:app` include evaluated; Google repo with content filters listed) then **fails at plugin resolution** — network, not code |

## Evidence executed in this environment

| Check | Result |
|---|---|
| `scripts/verify-sandbox.sh` (kotlinc 2.2.20 `-Werror`, JUnit Platform console, BC 1.82 built from source) | **301 / 301 JUnit tests pass**: `core:otp` 66 · `core:crypto` 30 · `core:backup` 32 · `core:vault` 81 · `core:auth` 50 · `tools:manifest-audit` 42 |
| `python3 tools/test_vault_sql.py` (real SQLite 3.x; production trigger script + DAO SQL parsed from `VaultDao.kt`) | **20 / 20 pass**, incl. rollback, journal modes DELETE+WAL, SIGKILL mid-transaction / after commit, corruption detection |
| Real process-kill of a JVM mid-save (`ProcessKillTest`, vault) | **2 / 2 pass** (old revision intact before rename; new revision after commit) |
| Mutation checks (deliberately broken code must fail tests) | Phase 3: **6 / 6 caught** — prompt-result replay, wrong-mode cipher accepted (first run **survived** → direct tests added → caught), PIN-age window ignored, tampered lockout state resets, stale biometric slot never cleaned, biometric misses never counted. Earlier phases: 11 / 12 caught (one never run to completion; documented in Phase 1). |
| Real bugs found by running the production artifacts | (1) SQL guard script split on a marker mentioned in its own comment → bogus statement (would have crashed DB creation) — fixed; (2) wrong-mode cipher produced an unrelated exception instead of a clean rejection — fixed; (3) a used biometric cipher could be re-submitted — replay guard added |
| Android compile, Room/KSP processing, AGP lint, `processReleaseManifest`, unit tests under `:app`, instrumented tests, APK | **BLOCKED** — no SDK and no dependency access. `:app` has no JVM unit tests (its logic lives in tested pure-Kotlin modules). |

**Test substitutions, stated plainly:** pure-Kotlin tests of the biometric/Keystore *protocol* use an in-memory AES-GCM key behind the `DeviceKeyProvider` interface (`SoftwareDeviceKeys`). That proves the wrapping, rejection, invalidation and recovery logic. It proves **nothing** about hardware protection or per-use biometric gating — only `KeystoreInstrumentedTest` on a real device can (WRITTEN, BLOCKED).

## Requirement-by-requirement status

### 1. Android Keystore
| Feature | Status | Evidence / blocker |
|---|---|---|
| Keystore-backed AES-256-GCM key (`AndroidKeystoreDeviceKeys`): non-exportable, per-use auth, invalidated by enrolment, unlocked-device-required, StrongBox-then-TEE | WRITTEN (not compiled) | needs Android SDK; `KeystoreInstrumentedTest` (9 tests) BLOCKED |
| Device-bound state cipher (`KeystoreStateCipher`) | WRITTEN (not compiled) | instrumented tests BLOCKED |
| Integration with the vault key hierarchy (external slot: install / replace / remove without rotating the DEK; unwrap via authenticated cipher) | **TESTED** | `ExternalSlotAndWipeTest`, `AuthenticatedCipherWrapperTest`, `UnlockCoordinatorTest` (software key stand-in) |
| Key invalidation & recovery (PIN fallback → stale slot+key cleanup → re-enrol; old key never opens the new slot) | **TESTED** (logic) / device behaviour BLOCKED | `UnlockCoordinatorTest`; manual B1–B5 in `docs/DEVICE_TEST_PLAN.md` |
| Forgot PIN + key lost → explicit typed wipe, then restore a backup | **TESTED** | `ExternalSlotAndWipeTest` |
| No master key in Room / SharedPreferences / plaintext files | **TESTED** statically + by content search | `ManifestAuditor` forbids prefs/external storage; vault/backups/state files searched for plaintext/DEK; Room DB content test BLOCKED |
| Portable backup independent of device keys | **TESTED** | `core:backup` has no dependency on `auth`/Keystore; restore tests; instrumented independence test BLOCKED |

### 2. Room
| Feature | Status | Evidence / blocker |
|---|---|---|
| Entities, DAO, `PhdDatabase`, `RoomVaultStore`, guard callback, `DatabaseIntegrity`, `Migrations` | WRITTEN (not compiled; Room/KSP unavailable) | `RoomVaultStoreInstrumentedTest` (9), `MigrationInstrumentedTest` (2) BLOCKED |
| Guard SQL (single row, revision +1 only, delete only inside explicit wipe, permanent guard row) and the DAO queries | **TESTED** on real SQLite | `tools/test_vault_sql.py` |
| Transactional update / rollback | **TESTED** at SQL level; Room-level BLOCKED | python tests |
| Prevent accidental vault replacement | **TESTED** (`VaultStoreContract` in pure Kotlin + SQL triggers); Room-level BLOCKED | |
| Integrity validation (`PRAGMA integrity_check`, triggers present, guard row, row checksum, header revision = column revision) | SQL-level checks **TESTED** (truncation, header overwrite, silent bit-rot caught by checksum); Kotlin `DatabaseIntegrity` WRITTEN | `CorruptionTests` |
| Persistence after process termination | **TESTED** (file store, JVM SIGKILL; SQLite, Python SIGKILL); Room/device BLOCKED | `ProcessKillTest`, `ProcessKillTests` |
| **Migrations** | Policy + chain-invariant test WRITTEN. **No migration exists**: schema version 1 is the first schema. `fallbackToDestructiveMigration` is forbidden and **TESTED** as absent. | honest gap: no v1→v2 migration has been run |
| Schema export (`app/schemas/1.json`) | BLOCKED — produced by the first real KSP build; `tools/sql/vault_tables_v1.sql` is only a hand-written mirror for the SQL tests | |

### 3. Biometric and PIN
| Feature | Status | Evidence / blocker |
|---|---|---|
| `BiometricPrompt` adapter (`BiometricAuthenticator`): BIOMETRIC_STRONG, CryptoObject, success only with *our* cipher | WRITTEN (not compiled) | BLOCKED; manual A1–A9 |
| Unlock coordinator: biometric + PIN fallback, cancellation (no penalty), non-match counting, temporary/permanent lockout, 72 h PIN-age window, clock-rollback guard | **TESTED** (logic) | `UnlockCoordinatorTest` |
| PIN lockout (5 free tries, 30 s doubling to 1 h; checked before KDF; independent of the biometric factor) | **TESTED** | `PinLockoutTest`, `UnlockCoordinatorTest` |
| Bypass protection: callback "success" with wrong/forged/replayed/wrong-mode cipher never opens the vault; tampered slot rejected | **TESTED** | `UnlockCoordinatorTest`, `AuthenticatedCipherWrapperTest` |
| Enrolment-change / invalidation handling | **TESTED** (logic) / real enrolment BLOCKED | manual B1 |
| Biometric never replaces key protection | **TESTED** by design: only a successful unwrap yields a session | |
| Error-code mapping | **TESTED** against literals; pinned to real androidx constants by an instrumented test BLOCKED | |

### 4. Application security
| Feature | Status | Evidence / blocker |
|---|---|---|
| FLAG_SECURE on every activity (`SecureActivity`; auditor requires every manifest activity to extend it) | WRITTEN; static rule **TESTED**; runtime check BLOCKED | `ManifestAuditorTest`; `SecureWindowAndLockInstrumentedTest` |
| Auto-Backup and device-transfer exclusion | static audit of source XML + manifest **TESTED**; installed-package check BLOCKED | |
| Least-privilege permissions (only `USE_BIOMETRIC`; no INTERNET) | **TESTED** on the *source* manifest; **merged manifest BLOCKED** | |
| Exported components / intents / providers review | static **TESTED** (only the launcher is exported; no services, receivers, providers); installed-package test BLOCKED | |
| Network security config (cleartext off, system CAs only) | static **TESTED** | |
| Lifecycle auto-lock (background, screen off, inactivity, deep-sleep-safe clock) | decision logic **TESTED** (`AppLockTracker`, `VaultSession`); Android glue (`AppLockObserver`, `AppContainer`) WRITTEN | instrumented test BLOCKED |
| Clear sensitive state on lock (key zeroed, secrets closed, clipboard) | key/secrets **TESTED**; clipboard + UI-listener glue WRITTEN | |
| No logging of sensitive data | **TESTED** (auditor over `app/`, module source scans) | |
| No network dependencies | **TESTED** (Gradle dependency deny-list) | resolved dependency tree BLOCKED |

### 5. Required test list
Keystore generation/retrieval — WRITTEN/BLOCKED · key invalidation — logic TESTED, device BLOCKED · biometric cancellation/failure — logic TESTED, device BLOCKED · PIN fallback — TESTED · lockout — TESTED · migrations — see above · transaction rollback — SQL TESTED, Room BLOCKED · persistence after termination — TESTED (file + SQLite), Room BLOCKED · automatic locking — logic TESTED, device BLOCKED · backup exclusion — static TESTED, device BLOCKED · unauthorised component access — static TESTED, device BLOCKED.

## Commands

**Windows (PowerShell / cmd), JDK 17+:**
```bat
gradlew.bat clean test                         :: pure-Kotlin modules + manifest audit; needs internet, NOT an Android SDK
set ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk    :: enables :app (or put sdk.dir in local.properties, or -Pphd.android=true)
gradlew.bat :app:dependencies --configuration releaseRuntimeClasspath    :: confirm the pinned Android versions resolve; fix any that do not
gradlew.bat :app:lintRelease :app:assembleDebug
gradlew.bat :app:processReleaseManifest        :: then audit the merged manifest (see docs/DEVICE_TEST_PLAN.md)
gradlew.bat :app:connectedDebugAndroidTest     :: device/emulator with a secure lock screen
py -3 tools\test_vault_sql.py                  :: real-SQLite guard/rollback/kill tests
```
macOS/Linux: same with `./gradlew`. Sandbox-only harness: `scripts/verify-sandbox.sh [module...]`.

Android dependency versions (AGP 8.12.0, KSP 2.2.20-2.0.2, Room 2.7.2, Biometric 1.1.0, …) were chosen from memory and are **unverified**; Gradle will say if one does not exist. Please paste any failure back.

## Not started
Phase 4 (Compose UI) and Phase 5 (Aegis import with real fixtures, audit, final verification, APK). **No APK exists; no Android compilation has succeeded.**
