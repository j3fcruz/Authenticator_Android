# PHASE 4 CHANGELOG — Jetpack Compose UI/UX

Cumulative on top of `patronhubdevs-authenticator-phase1-3.zip`. Phases 1–3 behaviour preserved; all earlier suites still pass (now 448 tests in total).

## New modules
* **`core:qr`** (15 tests) — offline QR decoding with ZXing core (`QrFrameDecoder`: camera Y-planes with row-stride padding, inverted codes, ARGB still images) and
  `QrPayloadClassifier` (otpauth / Google migration / other). Tests decode real ZXing-generated codes under noise, blur, rotation, uneven light, busy backgrounds.
* **`core:presentation`** (96 tests) — platform-free screen logic: `StateHolder`/`Effects`/`AsyncRunner`, `SettingsPresenter` + encrypted `AppSettings`,
  `DashboardPresenter`, `AddAccountPresenter`, `AccountEditorPresenter`, `EnrollmentInbox`, `ScannerPresenter`, `CredentialPolicy`, `VaultSetupPresenter`,
  `LockPresenter`, `ChangePinPresenter`, `RecoveryPresenter`, `SecurityStatusPresenter`, `BackupPresenter`, `Route`/`NavStack`, `PhdPalette`+`WcagContrast`,
  `Dimens`, `Accessibility`, `IconCatalog`, `OtpFormat`, `OpenSourceLicenses`, `TextKey` messages.

## Changed (additive) in earlier modules
* `core:vault`: `VaultEntry.iconKey` (payload format v2; v1 vaults/backups still decode and restore — tested); `CachingVaultStore` (write-through; keeps Room
  queries off the UI thread). 91 tests.
* `core:auth`: `UnlockCoordinator.markPinVerified()` (biometric enrolment right after vault creation / PIN change). 51 tests.
* `tools:manifest-audit`: CAMERA allowed only with `<uses-feature camera required="false">`; FLAG_SECURE must be the first statement of `SecureActivity.onCreate`;
  crypto deny-list matches algorithm literals (not prose). 47 tests.

## Android app (WRITTEN — never compiled)
* Compose UI: `PhdApp` (NavHost, lock priority, guarded destinations, inactivity enforcement), theme from tested tokens, components (countdown ring, avatar,
  in-app PIN pad, secret fields, typed-confirmation dialog), screens: Setup, Lock, Recovery, Dashboard, Scanner (CameraX + image import), Add account,
  Account details/edit, Settings, Security status, Change PIN, Backup & restore (SAF with read-back verification), About, Privacy, Licences.
* `PresenterViewModel` (presenter state → `StateFlow`, collected with `collectAsStateWithLifecycle`), `AndroidAsyncRunner` (single background thread).
* `AppContainer`: background initialisation (integrity check + cache warm-up), phase, settings-driven timeouts, `touch()` on user interaction, wipe hook.
* `MainActivity` hosts Compose; screenshot protection follows the (confirmed) user setting; `SensitiveClipboard` per-copy delay.
* Manifest: `CAMERA` (runtime, scanner only) + optional camera feature; `adjustResize`. Generated `strings_messages.xml` (68 messages) + exhaustive mapping.
* Gradle: Compose compiler plugin, Compose BOM, Navigation, Lifecycle Compose, CameraX, coroutines, Test Orchestrator with `clearPackageData`.
* Instrumented UI tests: `ComponentUiTest` (6), `AppFlowUiTest` (5).

## Defects found by tests in this phase (fixed)
1. Dashboard could render cached codes after the session locked without a lock event → now re-checks the session on every tick/rebuild.
2. Weak-secret warning lost when the form cleared after saving.
3. Dark theme: expiry amber nearly identical in luminance to the normal ring → deeper amber (contrast-checked).
4. Auditor's FLAG_SECURE rule was satisfied by any mention → now requires it as the first statement of `onCreate` (new mutation test).
5. Auditor flagged user-facing "SHA-1" text as weak crypto → narrowed to algorithm string literals (new MD5/SHA-1 digest tests).
6. Room main-thread queries from the unlock path would have crashed → `CachingVaultStore`.

## Honest gaps
* No Compose/Android code has been compiled; compile errors are expected on first build and must be fixed against real output.
* No instrumented/UI test, lint run or APK. Phase 5 (Aegis assessment, audits, release config, packaging) not started.
