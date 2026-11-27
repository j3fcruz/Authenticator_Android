# PHASE 1 — Android & Gradle Enterprise Audit (READ-ONLY)

**Subject:** PatronHubDevs Authenticator **1.0.0-rc2 (versionCode 6)**, source archive `patronhubdevs-authenticator-v1.0.0-rc2-build6.zip`
**Date:** 2026-11-17 · **Mode:** read-only — no source, build, dependency, signing or device changes were made
**Evidence labels:** **VERIFIED** (executed here or shown in a user-supplied build log) · **OBSERVED** (seen directly in source/config) · **INFERRED** (reasoned from code + platform behaviour, not reproduced) · **NOT TESTED**

---

## A. Scope and executive summary

Scope: all tracked files of the rc2 tree (10 Gradle modules, docs, tools, scripts). Excluded: generated `build/` outputs, `.gradle/`, the sandbox build directory.

The security design is strong for an offline authenticator:
* There is no network access, no WebView, no logging, no reflection, no PendingIntents, and only one exported activity.
* The vault is encrypted at rest, with an Argon2id PIN slot and a Keystore biometric slot.
* Backups use authenticated encryption, and rollback protection is in place.
* Signing is externalised.
* The pure Kotlin core is well tested (480 sandbox tests plus mutation checks).

However, **two HIGH findings make it unsafe to store real accounts yet**:
1. **F-01:** the default "lock immediately when backgrounded" policy fires when the system file picker opens. Backup, restore, Aegis import and scan-from-image are therefore expected to break on the default settings.
2. **F-02:** the UI thread can zero the vault key while a background save is encrypting. The vault could then be stored under an all-zero key and be unreadable on next unlock. This is unlikely but catastrophic, and is statically inferred.

Release engineering is early:
* Only `assembleDebug` has succeeded on a real machine (user log).
* Unit tests have never run under Gradle.
* Lint, R8, release and AAB builds, instrumented tests and device tests have not been executed.
* There is no CI, dependency locking or verification metadata.

**Release decision: NOT READY** for any distribution. Use is suitable only for developer testing on test devices with throw-away accounts.

## B. Environment and toolchain inventory

| Item | Value | Evidence |
|---|---|---|
| Audit host | Ubuntu sandbox, OpenJDK 21.0.12.1, kotlinc 2.2.20; **no Android SDK, no Google Maven** | VERIFIED (`java -version`, `kotlinc -version`, 2026-11-17T02:39Z) |
| Developer machine | Windows, `G:\My-Workspace\Android\…`, Android SDK present | VERIFIED (user logs) |
| Gradle wrapper | 8.14.3 bin, `distributionSha256Sum` pinned (`bd711022…3531`); wrapper jar SHA-256 `7d3a4ac4…6172` (not compared with gradle.org) | OBSERVED |
| AGP / Kotlin / KSP | 8.12.0 / 2.2.20 / 2.2.20-2.0.2 | OBSERVED (`libs.versions.toml`) + VERIFIED resolved (user log) |
| Java toolchain | `JavaVersion.VERSION_17`, `jvmTarget 17`; **no `jvmToolchain`** (the JDK running Gradle is used) | OBSERVED |
| SDK levels | compileSdk 36 · minSdk 26 · targetSdk 35 | OBSERVED (`app/build.gradle.kts:12,16,17`) |
| NDK/CMake | none (prebuilt `.so` only come from CameraX/Compose) | OBSERVED + user log (`stripDebugDebugSymbols`) |
| UI | 100 % Jetpack Compose (BOM 2025.08.00 → ui 1.9.0, material3 1.3.2), Navigation-Compose 2.9.3; no XML layouts | VERIFIED resolved (user log) |
| DSL / build logic | Kotlin DSL, version catalog; no `buildSrc`/convention plugins; **no dependency locking** | OBSERVED |
| Libraries present | Room 2.7.2 (KSP), Biometric 1.1.0, CameraX 1.4.2, Lifecycle 2.9.2, Coroutines 1.10.2, Bouncy Castle 1.82, ZXing 3.5.3 | OBSERVED / VERIFIED resolved |
| Not present | DataStore, WorkManager, Hilt/Dagger/Koin (manual container), Retrofit/OkHttp, serialization libs, Firebase, Play services, analytics, ads | OBSERVED (catalog + grep) |
| Build types / flavours | debug (`.debug` suffix, debuggable), release (minify + shrinkResources, external signing); no flavours | OBSERVED |
| Distribution channel | not defined (Play target-API policy relevant only if Play is used) | — |

## C. Module / dependency / build graph

```
:app ──► :core:presentation ──► :core:auth ──► :core:vault ──► :core:backup ──► :core:crypto (BC)
  │              │                                   └──► :core:otp
  │              ├──► :core:qr (ZXing)
  │              └──► :core:aegis (BC scrypt) ──► :core:vault, :core:crypto, :core:otp
  └──► (all core modules explicitly)          :tools:manifest-audit (pure JDK, no deps)
```
* The graph is acyclic, with the dependency direction UI → domain → data.
* The pure modules are Android-free, which makes them JVM-testable. This is a strong point.
* Main / test Kotlin LOC (OBSERVED, `wc -l`):

| Module | Main | Test |
|---|---|---|
| app | 2,624 | 781 (instrumented) |
| presentation | 2,413 | 1,603 |
| vault | 1,092 | 1,533 |
| otp | 560 | 877 |
| auth | 544 | 810 |
| aegis | 342 | 254 |
| backup | 256 | 440 |
| crypto | 232 | 403 |
| manifest-audit | 206 | 140 |
| qr | 87 | 197 |

* There is no dependency injection framework. `AppContainer` acts as a manual service locator, and presenters get dependencies as constructor parameters/lambdas. This is testable and simple, and appropriate at this size.

## D. Android component and permission inventory

| Component (source manifest) | Exported | Protection | Evidence |
|---|---|---|---|
| `.MainActivity` (MAIN/LAUNCHER, singleTask, empty taskAffinity) | yes | launcher only; FLAG_SECURE set first in `onCreate` | OBSERVED (`AndroidManifest.xml:30-41`), auditor VERIFIED |
| Services / receivers / providers declared by the app | none | — | OBSERVED (grep empty) |
| Library-contributed (merged manifest) | **NOT TESTED**: expected `androidx.startup.InitializationProvider` (not exported), `ProfileInstallReceiver` (exported, `DUMP` permission), CameraX metadata service (not exported) | — | INFERRED from the resolved dependency list (user log) |

| Permission | Use | Justification |
|---|---|---|
| `USE_BIOMETRIC` | BiometricPrompt unlock | required |
| `CAMERA` (runtime; `uses-feature camera required=false`) | QR scanner only | required, optional hardware |
| `USE_FINGERPRINT` | merged by androidx.biometric for API < 28 | library |
| `INTERNET` | **absent** | — |

* Backup and transfer: `allowBackup=false`, with data-extraction and full-backup rules excluding all domains, and data kept in `noBackupFilesDir`. OBSERVED; the auditor's tests VERIFIED.
* Dynamic receiver: `ACTION_SCREEN_OFF`, registered `RECEIVER_NOT_EXPORTED` (`AppLockObserver.kt:37`). OBSERVED.

## E. Findings register (ordered by risk)

### F-01 · HIGH · Background auto-lock interrupts every system-picker flow (backup, restore, Aegis import, scan from image)
* **Confidence:** Medium-High. **Status:** INFERRED (not reproduced on a device).
* **Location:**
  * `app/.../core/security/AppLockObserver.kt:40-43`: `onStop` → `due == 0L` → `container.lockVault()`.
  * `AppSettings.backgroundLockSeconds = 0` (the default).
  * `ui/PhdApp.kt:71`: the lock listener calls `nav.resetTo(Route.Lock)`.
  * Picker launchers: `ui/screens/BackupScreen.kt:72,80,155` and `ui/screens/ScannerScreen.kt:64`.
* **Root cause:** the system document picker (DocumentsUI) is a separate, full-screen activity. When it opens, every activity of the app is stopped. `ProcessLifecycleOwner` then dispatches `ON_STOP` (after its ~700 ms debounce), and the vault locks immediately.
* **Failure scenario:**
  1. The user taps *Create backup*, and the picker opens.
  2. The vault locks and navigation resets to the Lock screen, which disposes `BackupScreen` and its result callback.
  3. The user chooses a location. The picker creates an empty `.phdbackup` file, but no bytes are ever written.
  4. Restore, Aegis import and "scan from image" lose their result the same way.
* **Impact:**
  * Core recovery features are unusable on default settings.
  * Users may keep an empty file they believe is a backup.
  * Confidentiality is not affected (the failure is closed).
* **Mapping:** MASVS-RESILIENCE (functional) / reliability; no CWE.
* **Fix:**
  * Add a time-boxed "expected external activity" grace in `AppLockTracker`, armed just before `launch()` and cleared on result (for example, at most 120 s). The screen-off lock still applies.
  * Move pending backup bytes and picker state from `remember` into the presenter/ViewModel.
* **Regression test:**
  * JVM: `AppLockTracker` grace semantics (armed, expiry, screen-off override).
  * UiAutomator: open the backup picker, return, and assert the vault is still unlocked and the file size is greater than 0.

### F-02 · HIGH · UI-thread lock can zero the vault key during a background save (vault sealed under an all-zero key)
* **Confidence:** Medium. **Status:** INFERRED (static; race not reproduced).
* **Location:**
  * `core/vault/.../VaultSession.kt:21`, documented "Not thread-safe"; `:70-71`, where `lock()` does `dek?.fill(0)`.
  * `VaultManager.kt:146-214`: `persist` calls `session.entries()` and uses `dek` in `VaultFile.write`.
  * `AesGcm.kt:58`: the key bytes are copied only at `SecretKeySpec` creation.
* **Callers:** saves run on the `phd-vault-io` thread (`Bridge.kt:23`) from:
  * `DashboardPresenter.kt:160`
  * `AddAccountPresenter.kt:144`
  * `AccountEditorPresenter.kt:81,106`
  * `BackupPresenter.kt:198`
  * `AegisImportPresenter.kt:105`

  Meanwhile `lockVault()` runs on the main thread from the screen-off receiver (`AppLockObserver.kt:30`), background lock (`:43`) and the inactivity loop (`PhdApp.kt:75`).
* **Failure scenario:**
  1. The user adds an account and immediately presses the power button.
  2. `lock()` zeroes the shared DEK array after `persist` obtained the reference, but before the cipher copied it.
  3. The payload is encrypted with an all-zero key, while the slot still wraps the real DEK.
  4. The next unlock fails payload authentication and reports "vault damaged".
* **Impact:** permanent loss of all accounts unless a backup exists. The atomic store replaced the good copy, and the rollback witness blocks the older revision. The same race affects the `entries` `LinkedHashMap` (inconsistent snapshot or `ConcurrentModificationException`) and biometric slot creation.
* **Mapping:** CWE-362 (race condition), CWE-667; MASVS-STORAGE (integrity/availability).
* **Fix:**
  * Confine every `VaultSession` access to one executor (a vault "actor"), or synchronise all session methods on one monitor.
  * Have `withDek` work on a private copy wiped afterwards, so `lock()` cannot mutate an in-flight key.
  * Optionally verify-after-write: decrypt the freshly written payload before replacing the stored copy.
* **Regression test:** a deterministic JVM test that uses a hook in `VaultFile.write` to call `lock()` mid-save, then asserts that the stored vault still opens with the PIN. Add a stress test with 10k save/lock interleavings.

### F-03 · MEDIUM · Keystore + file I/O on the main thread (startup and lock screen)
* **Confidence:** High for the occurrence; the impact is unmeasured. **Status:** OBSERVED/INFERRED.
* **Location:**
  * `AppContainer.kt:48`: `SettingsPresenter(EncryptedSettingsStore(...))` is built in `PhdApplication.onCreate` (`PhdApplication.kt:12`), and the presenter calls `store.load()` at construction (`SettingsPresenter … :107`).
  * `LockPresenter.kt:62-65`: `refresh()` calls `coordinator.biometricBlockedReason()` (`UnlockCoordinator.kt:106` → `stateStore.load()`) and `manager.lockoutRemainingSeconds()` (`VaultManager.kt:89` → encrypted lockout file).
  * `LockScreen.kt:61` ticks this every second during a lockout.
* **Impact:** a disk read plus an AES-GCM decrypt through the Keystore/TEE on the UI thread. This risks jank, StrictMode violations and ANRs on slow storage or TEEs, and is worst at cold start.
* **Mapping:** Android vitals (ANR).
* **Fix:** load these stores once on the I/O runner, keep write-through in-memory caches, and make `refresh()` read the cache only.
* **Test:** an instrumented test with `StrictMode.ThreadPolicy.detectDiskReads().penaltyDeath()` around app start and the lock screen.

### F-04 · MEDIUM · Edge-to-edge (targetSdk 35) not handled; IME can cover the credential fields on Android 15+
* **Confidence:** Medium. **Status:** INFERRED.
* **Location:**
  * No `enableEdgeToEdge` or `*InsetsPadding` anywhere (grep empty).
  * `SetupScreen.kt:57`, `LockScreen.kt:63` and `RecoveryScreen.kt:40` use bare `Column(fillMaxSize)` outside a `Scaffold`.
  * Manifest `windowSoftInputMode="adjustResize"` (`AndroidManifest.xml:35`).
* **Scenario:** on Android 15+, apps targeting 35 are drawn edge-to-edge. Content then sits under the status and navigation bars, and `adjustResize` no longer protects the passphrase field from the keyboard. The target device (Android 11–13) is unaffected.
* **Fix:** call `enableEdgeToEdge()`, add `safeDrawingPadding()`/`imePadding()` on non-Scaffold roots, and verify screenshots on API 35/36 emulators.

### F-05 · MEDIUM · Play target-API policy likely not met (only if distributed via Google Play)
* **Confidence:** Low-Medium. **Status:** INFERRED; **verify against the current Play policy.**
* **Location:** `app/build.gradle.kts:17` (`targetSdk = 35`).
* **Root cause:** Play's annual requirement usually moves to the newest API level each August, which would require 36 by November 2026.
* **Fix:** raise to 36 after a behaviour-change review and the F-04 fix.

### F-06 · MEDIUM · Supply-chain controls incomplete
* **Status:** OBSERVED.
* **Findings:**
  * No `gradle/verification-metadata.xml`, no lockfiles or `dependencyLocking`, no CI (`.github` absent).
  * The `google()` content filter (`settings.gradle.kts:4-8,19-23`) includes `com\.google.*`, and `exclusiveContent` is not used.
  * The wrapper distribution checksum was computed from the GitHub mirror, and the wrapper jar hash is not validated against gradle.org.
* **Abuse scenario:** a compromised or confused repository serves a tampered artifact that nothing would detect.
* **Mapping:** MASVS-CODE-3 / CWE-494.
* **Fix:**
  * Run `gradlew --write-verification-metadata sha256 help` and review the result.
  * Add `dependencyLocking { lockAllConfigurations() }`.
  * Use `exclusiveContent` for the Google groups.
  * Run CI with wrapper validation.

### F-07 · MEDIUM · Release pipeline never executed; R8 heap and rules unverified
* **Status:** OBSERVED / NOT TESTED.
* **Location:**
  * `app/build.gradle.kts:49-53`: minify and shrinkResources with unverified rules in `proguard-rules.pro`.
  * `:77-80`: lint `abortOnError` and `warningsAsErrors` have never run.
  * `gradle.properties:1`: `-Xmx1g` is likely too small for R8 on a Compose app (INFERRED).
* **Missing:** no mapping-file retention procedure, and no instrumented run against the minified build.
* **Fix:**
  * Run `lintRelease`, `assembleRelease` and `bundleRelease`, and raise the daemon heap to 3–4 GiB.
  * Run the instrumented suite with `testBuildType` set to a minified variant.
  * Archive `mapping.txt` with each build.

### F-08 · MEDIUM (test correctness) · Instrumented export assertion will fail on the real merged manifest
* **Confidence:** Medium-High. **Status:** INFERRED.
* **Location:** `app/src/androidTest/.../ComponentSecurityInstrumentedTest.kt:34` asserts that no receiver is exported.
* **Root cause:** `androidx.profileinstaller:1.4.0` (resolved via fragment 1.8.9, per the user log) contributes `ProfileInstallReceiver`. It is exported but guarded by `android.permission.DUMP` (signature/privileged).
* **Related:** the source-manifest comment at `AndroidManifest.xml:28` ("no services, receivers or providers exist") does not hold for the merged manifest.
* **Security impact:** Informational, since only shell/privileged callers can trigger profile installation.
* **Fix:** assert on the merged manifest with an allow-list (component and required permission), or remove the receiver with `tools:node="remove"`. Removing it costs baseline-profile installation.

### F-09 · MEDIUM (test evidence) · Executed tests ≠ shipped configuration
* **Status:** OBSERVED.
* **Gaps:**
  * The 460 JUnit tests ran only in the sandbox harness, never under Gradle (`gradlew test` not yet reported).
  * The sandbox used **ZXing 3.4.1 and JUnit 5.10.1**, while the catalog pins **3.5.3 and 5.13.4**.
  * The 44 instrumented tests and the device test plan have never executed.
  * There is no API matrix.
* **Fix:** run `gradlew test` and `connectedDebugAndroidTest` on API 26/30/33/35 and the Redmi Note 11.

### F-10 · LOW · Non-lifecycle-aware 1 s loops keep running in the background
* `DashboardScreen.kt:102` (code refresh) and `PhdApp.kt:75` (inactivity check) use `LaunchedEffect(Unit) { while(true) … }`. While the process is alive and the composition exists, they keep ticking in the background. This is worse when the background lock is above 0 s.
* Battery impact is small but avoidable.
* **Fix:** use `LifecycleStartEffect` / `repeatOnLifecycle(STARTED)`. INFERRED.

### F-11 · LOW · 16 MiB sentinel allocation
* `BackupScreen.kt:51`: `readCapped` returns `ByteArray(limit + 1)` to signal "too large".
* This allocates over 16 MiB for nothing, an OOM risk on small heaps.
* **Fix:** return a sealed result. OBSERVED.

### F-12 · LOW · Picker state lost on configuration change or process death
* `BackupScreen.kt:69`: `pendingBytes` lives in `remember`. Rotating the device or the process dying while the picker is open cancels the backup.
* **Fix:** keep it in the presenter (`SavedStateHandle` is not appropriate for secrets). OBSERVED. Related to F-01.

### F-13 · LOW · Per-frame allocation in the QR analyzer
* `ScannerScreen.kt:113` allocates a full Y-plane copy per frame, causing GC churn while scanning.
* **Fix:** reuse one buffer. OBSERVED.

### F-14 · LOW · Argon2id memory/time on low-end devices unmeasured
* The pure-Java Argon2id (64 MiB, t=3, p=4) runs at each PIN unlock. Devices at minSdk 26 with small heaps may OOM or take many seconds.
* **Fix:** measure on the device, then use calibration or `largeHeap` only if needed. NOT TESTED.

### F-15 · LOW · Localization readiness
* There are about 82 hard-coded English `Text("…")` literals in Compose, versus 83 string resources.
* This blocks translation and is inconsistent with the generated message resources. OBSERVED (grep count).

### F-16 · INFORMATIONAL items
* **Accepted residual risks:** a rooted attacker can delete the lockout and rollback-witness files. Clipboard sensitivity marking exists only on API 33+, with a timed clear on older versions.
* **Dependencies:** Biometric 1.1.0 pulls AppCompat 1.2.0 (2020) transitively; no known issue is claimed.
* **Build settings:** no Java toolchain pinning, and the configuration cache is not enabled.

**Verified positives:**
* no INTERNET permission
* no WebView, logging, reflection or PendingIntents
* no secrets or key stores in the tree (redacting scan: 0 hits; 0 key-store files)
* one exported component
* backup exclusions present
* signing credentials only from the environment

## F. Data-flow and threat assessment

* **Enrolment:**
  1. CameraX analyzer (camera thread) → `QrFrameDecoder` → main thread → `ScannerPresenter` → `EnrollmentInbox` (UUID only)
  2. → `AddAccountPresenter` (validation, duplicates) → `session.add` (**main**)
  3. → `manager.save` (**phd-vault-io**) → `VaultFile.write` (AES-256-GCM with DEK)
  4. → `CachingVaultStore` → `RoomVaultStore` (transaction + SQL guard triggers) → SQLite in `noBackupFilesDir`

  The boundary crossing at step 2→3 is where F-02 occurs.
* **PIN unlock:**
  1. `LockScreen` → `LockPresenter` → runner: `UnlockCoordinator.unlockWithPin`
  2. → lockout check → Argon2id → slot unwrap → payload decrypt → rollback witness
  3. → session → `container.onUnlocked` (main)
* **Biometric unlock:** auth-per-use Keystore key → `BiometricPrompt` CryptoObject → external slot unwrap. The prompt result alone never opens the vault (sandbox-tested protocol; hardware NOT TESTED).
* **Backup:** session snapshot → Argon2id + AES-GCM (runner) → SAF write → read-back verify. F-01 and F-12 apply here.
* **Threat model:** `THREAT_MODEL.md` remains accurate. F-02 adds a non-adversarial integrity threat (self-inflicted data loss). F-01 is a safety and usability issue, not an attacker capability. No new attacker-reachable surface was found.

## G. Gradle / build reproducibility and supply chain

| Control | State |
|---|---|
| Wrapper version and distribution checksum | pinned (checksum source: GitHub mirror) |
| Wrapper jar validation | not done |
| Version catalog | yes |
| Dynamic or SNAPSHOT versions | none (grep) |
| Dependency locking | **absent** |
| Verification metadata | **absent** |
| Repository content filtering | partial (no `exclusiveContent`) |
| Build cache / parallel | on |
| Configuration cache | off |
| Toolchain pinning | **absent** |
| CI | **absent** |
| Reproducible outputs | `dependenciesInfo` and `vcsInfo` disabled; otherwise unverified (no double-build comparison) |
| Real build evidence | debug configuration, resolution, KSP and packaging **VERIFIED** (user logs, 3rd run `BUILD SUCCESSFUL`); release NOT TESTED |

## H. Testing / device / API compatibility gaps

| Area | State |
|---|---|
| JVM unit and security tests | 480 pass in the sandbox (re-run this session: SQLite 20/20, audit 49/49); **0 under Gradle** |
| Mutation testing | 24 attempted, 23 caught |
| Compose UI tests (13), instrumented security/Room/Keystore tests (31) | NOT TESTED |
| Migration tests | none possible yet (schema v1; `app/schemas` not committed until a build generates `1.json`) |
| Device matrix | **none**. API 26, 28 (fingerprint path), 30, 33, 35/36, StrongBox vs TEE, MIUI background restrictions on the Redmi Note 11 — all untested |
| Accessibility | contrast and touch targets unit-tested; TalkBack NOT TESTED |
| Flakiness / CI | not measurable without CI |

## I. Proposed target architecture (incremental, no rewrite)

1. **Vault actor:** one `VaultEngine` owning `VaultSession` on a single dispatcher. The UI receives immutable snapshots and sends commands (add, save, lock). This fixes F-02 by construction.
2. **Cached security state:** settings, lockout and auth state are loaded once off-thread, with write-through in-memory copies (F-03).
3. **Lock policy service:** `AppLockTracker` gains an external-activity grace and screen-off override. Picker state is held in presenters (F-01, F-12).
4. **Lifecycle-aware tickers** and edge-to-edge-aware screen roots (F-10, F-04).
5. **Build logic:** a small convention plugin for the eight pure modules, toolchain pinning, locking and verification metadata, and CI covering wrapper validation, `test`, `lint`, `assembleRelease`/`bundleRelease`, and an emulator matrix (F-06, F-07, F-09).

## J. Prioritized remediation roadmap

| Priority | Items | Exit criterion |
|---|---|---|
| **P0 — before any real account** | F-02, F-01 (+F-12) | regression tests green; on-device backup → restore round-trip on the Redmi Note 11 |
| **P1 — before beta** | F-03, F-04, F-08, F-09: `gradlew test`, `connectedDebugAndroidTest`, `lintDebug` | all suites green under Gradle; StrictMode clean |
| **P2 — before release** | F-07 (release/AAB + minified instrumented run), F-06 (locking, verification, CI), F-05 (if Play) | reproducible signed AAB; CI evidence |
| **P3 — hardening and polish** | F-10, F-11, F-13, F-14, F-15 | measured unlock time and memory on device; localisable strings |

## K. Evidence-based scorecard (assessment, not certification)

| Domain (weight) | Score | Basis |
|---|---|---|
| Architecture (15) | **12** | clean acyclic modules, pure testable core; weak session threading model |
| Build integrity (15) | **8** | real debug build succeeded; catalog; no locking, verification, CI, toolchain; release unrun |
| Security (20) | **15** | strong offline design, minimal surface, verified static controls; F-02 integrity race; no penetration test |
| Data protection (15) | **10** | encryption at rest, authenticated backups, rollback protection; F-02 and F-01 undermine availability and recoverability |
| Reliability (10) | **5** | F-01, F-02, F-12 |
| Performance (5) | **3** | main-thread Keystore I/O; allocations; unmeasured KDF cost |
| Test quality (10) | **6** | extensive JVM and mutation testing; zero Gradle, device and instrumented execution |
| Release readiness (10) | **2** | debug APK only |
| **Total** | **61 / 100** | |

## L. Release decision

**NOT READY.** Do not store real accounts until P0 (F-02, F-01) is fixed and verified on a device. The current build is acceptable only for developer testing with disposable test accounts.

---
*Phase 1 changed nothing in the project; the current source archive remains `patronhubdevs-authenticator-v1.0.0-rc2-build6.zip`. Commands executed here: `tools/test_vault_sql.py` (exit 0), `scripts/verify-sandbox.sh audit` (exit 0), redacting secret scan, key-store search, network/IPC/logging/reflection grep, inventory/LOC/version greps. Not executed (unavailable here): any `gradlew` task, lint, device or emulator operations.*

---

## Remediation status — 1.0.0-rc3 (build 7), 2026-11-17

Legend:
* **FIXED**: implemented, and the fix is exercised by tests that ran and passed here (plus mutation checks where noted).
* **PARTIALLY FIXED**: implemented, but part of the fix lives in Android code that has not been compiled or run on a device, or part of the work needs a network/SDK.
* **BLOCKED**: cannot be done in this environment.
* **OPEN**: not addressed in rc3.

No item below is DEVICE VERIFIED.

| ID | Status | What changed | Evidence |
|---|---|---|---|
| F-01 | **PARTIALLY FIXED** | Lock and picker logic FIXED. Android integration WRITTEN, not compiled. | See below. |
| F-02 | **FIXED** | Concurrency fix entirely in pure Kotlin. | See below. |
| F-03 | **PARTIALLY FIXED** | Cached state stores and asynchronous settings TESTED; Android wiring WRITTEN. | See below. |
| F-04 | **PARTIALLY FIXED** | `enableEdgeToEdge()`, safe-drawing padding on Setup/Lock/Recovery, `consumeWindowInsets` + `imePadding()` in the guarded Scaffold | WRITTEN only. Needs a compile and API 35/36 screenshots (BLOCKED). |
| F-05 | **BLOCKED** | targetSdk unchanged (35) | Raising it needs the current Play policy confirmed and API 36 behaviour testing on a device or emulator. Neither is possible here. |
| F-06 | **PARTIALLY FIXED** | See below. | See below. |
| F-07 | **PARTIALLY FIXED** | Gradle heap 1 → 3 GiB (+ metaspace cap, Kotlin daemon 2 GiB), with rationale in `gradle.properties`; CI builds release + AAB and keeps `mapping.txt` | Release, R8 and lint have still never run (BLOCKED). The heap value is a reasoned default, not a measurement. |
| F-08 | **PARTIALLY FIXED** | The instrumented test now checks the installed (merged) manifest: the app's own components are never exported; a library component may be exported only behind a signature-level permission. The manifest comment is corrected. | WRITTEN; the instrumented run is BLOCKED. |
| F-09 | **PARTIALLY FIXED** | CI runs `gradlew test` (real catalog versions) and an emulator matrix | The CI has not run. The sandbox still uses ZXing 3.4.1 / JUnit 5.10.1. |
| F-12 | **FIXED (logic) / WRITTEN (Android)** | The pending export lives in the presenter; results route through the root host | Covered by the F-01 tests. |
| F-10, F-11, F-13, F-14, F-15 | **OPEN** (P3) | not in rc3 scope | — |
| F-16 | informational | — | — |

### F-01: picker locking

**Changes:**
* `AppLockTracker` gained a bounded (120 s, maximum 600 s), single-use external-activity grace. It is consumed on return, expires on its own, and is overridden by screen-off.
* A new `PickerCoordinator` buffers results until their screen re-registers and reports orphans.
* `BackupSaveFlow` deletes the created document when an export was lost, the write failed, or the read-back did not match.
* The Android side has a root `ExternalPickerHost` (launchers survive navigation resets and recreation; unclaimed CREATE_BACKUP documents are deleted), and the backup, Aegis and scan-from-image screens moved onto it.
* A new auditor rule, `SRC-PICKER`, forbids launching pickers anywhere else.

**Evidence:**
* 9 `ExternalPickerFlowTest` tests: launch, cancel, success, export, import, Aegis, image, genuine background, grace expiry, screen-off, write failure, process recreation.
* 9 `ExternalActivityGraceTest` tests.
* Auditor test.
* Mutants G1, G2a, G2b, G3 and G4 caught (3/1/3/1/1 failing tests).
* The Android integration has not been compiled or tried on a device.

### F-02: lock during save

**Changes:**
* `VaultSession` is fully monitor-guarded.
* Writes use an atomic `WriteSnapshot` (encoded payload plus a private DEK copy), so `lock()` never waits and never zeroes a key in use.
* `VaultManager` serialises snapshot → encrypt → store → commit under one write lock.
* A commit after lock never resurrects the session.
* The REPLACE confirmation is re-checked under the lock.
* A zero-key guard is in place.
* The concurrency contract is documented on `VaultSession`.

**Evidence:**
* 11 `VaultConcurrencyTest` tests: lock during encryption and save at every pipeline point; concurrent save + lock with real threads and latches; restore + lock in every phase and mode; key invalidation; interrupted operations; four threads × 25 serialised saves; stale-session overwrite refused; edits during a write kept; every operation × every lock point leaves an openable vault.
* Mutants M1 (the original bug: 61 failing tests), M2 (4), M3 (3) and M4 (2) caught.

### F-03: main-thread state I/O

**Changes:**
* `CachingLockoutStore` / `CachingAuthStateStore` are write-through caches, preloaded on the I/O thread in `initialize()`.
* `SettingsPresenter` loads asynchronously (strictest defaults until loaded) and saves through the runner, reverting on failure.

**Evidence:**
* 3 caching-store tests and the asynchronous-settings test.
* The StrictMode instrumented check is not written and not run.

### F-06: supply chain

**Done:** dependency locking enabled (DEFAULT mode, no lockfiles yet); CI with Gradle wrapper validation.

**BLOCKED** (needs network): lockfiles (`gradlew dependencies --write-locks`), `gradle/verification-metadata.xml` (`gradlew --write-verification-metadata sha256 help`), and SHA-pinning of the GitHub Actions.

### Verification run (sandbox, 2026-11-17, from a clean build directory)

| Suite | Result |
|---|---|
| otp | 66 |
| crypto | 30 |
| backup | 32 |
| vault | 108 |
| auth | 64 |
| qr | 15 |
| aegis | 18 |
| presentation | 120 |
| manifest audit | 50 |
| SQLite | 20 |
| **Total** | **523, 0 failures** |

**Mutation checks:** 9 valid rc3 mutants, all caught. One extra G1 attempt did not compile and was discarded, not counted.

**Not run (BLOCKED):** `gradlew test`, `assembleDebug`, lint, release/AAB, instrumented tests, device testing.

**Release decision unchanged: NOT READY** until rc3 is compiled, the instrumented suite passes, and a backup → restore round trip is device-verified on the Redmi Note 11.

### Update — device evidence, 2026-11-17 (rc3 debug on the Redmi Note 11, reported by the developer)
The developer reported all four on-device F-01 scenarios passing on the rc3 debug build. Logs for `gradlew test` and `connectedDebugAndroidTest` were not supplied.
1. Backup through the system picker: the vault stayed unlocked and the saved file was larger than 0 bytes.
2. Merge restore of that backup.
3. Aegis import, and QR scan from an image.
4. Picker open + power button: the vault was locked on return.

| ID | Status | Evidence |
|---|---|---|
| F-01 | **FIXED** | The logic is tested and mutation-checked, and the four scenarios above are **DEVICE VERIFIED** (user-reported). Process-recreation cleanup on the device and the instrumented suite are still unverified. |
| F-02 | FIXED | Unchanged (pure-code fix). |

A device cannot reproduce the F-02 race deterministically; the JVM suite covers it.
