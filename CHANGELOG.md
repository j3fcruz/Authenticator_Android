# CHANGELOG

Version source: `gradle.properties` (`phd.versionName`, `phd.versionCode`). The in-app *What's new* (`core/presentation/.../about/About.kt`) must contain the
same version, which a unit test enforces. Source archives are named `patronhubdevs-authenticator-v<version>-build<code>.zip` (`scripts/package-source.sh`).

## 1.0.0-rc12 (build 16) — 2026-11-23 — Lock screen rebuilt after the reference mock-up
* `LockScreen.kt` follows the mock-up: top bar with the real app name, rounded logo tile (real launcher logo), "Unlock Vault" heading, read-only "Local Vault: This device" line, ONE password-style field (lock icon + Show/Hide eye) for BOTH PIN (numeric keyboard, label "Master PIN") and passphrase, "Forgot master PIN/passphrase?" link (-> backup-code recovery, 10 single-use codes), blue "Unlock Vault" button, "Unlock with Biometrics" button, offline and secured-by footers.
* The PIN pad is no longer used on the lock screen (still used in setup and recovery). The field is rebuilt after every submit so a wrong entry disappears from the screen. PIN submission is by button/keyboard Done (the pad's behaviour was also explicit submit).
* NOT added, deliberately: vault dropdown and "Remember vault selection" (one vault only: they would do nothing), back arrow (root screen).
* `AppFlowUiTest` updated (`unlockWith`, `testTag("unlock")`). Not compiled, linted or run.
* Rollback: restore `LockScreen.kt`, the `SecretField` keyboardType parameter and the test from rc11.

## 1.0.0-rc11 (build 15) — 2026-11-23 — login-screen polish against the reference mock-up (lintfix5)
* Already present from rc8 and unchanged: the "Unlock Vault" screen with the real launcher logo and app name, offline/secured footers, biometric button, and the "Forgot PIN/passphrase?" path where ONE of the 10 single-use backup codes sets a new PIN/passphrase (`RecoveryCodes.COUNT = 10`, `CodeRecoveryPresenter`).
* `SecretField` (all password/passphrase/backup-code fields): leading lock icon and a Show/Hide eye toggle (starts hidden, not persisted; screens remain FLAG_SECURE).
* Recovery screen copy now states that the vault came with 10 backup codes, that any one works once, and that the others stay valid.
* NOT added on purpose: vault selector and "Remember vault selection" (the app has a single vault; those controls would be non-functional) and the mock-up's back arrow (the lock screen is the root).
* Version bumped: `phd.versionName` 1.0.0-rc10 -> 1.0.0-rc11, `phd.versionCode` 14 -> 15 (still a release CANDIDATE: no real-device verification yet, so not labelled stable). In-app What's new entry added.
* Not compiled, linted or run. Rollback: revert Components.kt `SecretField` and the two strings in RecoveryScreen.kt.

## 1.0.0-rc11 (build 15), earlier same-day iterations — lint fixes (OldTargetApi, ContextCastToActivity, UseKtx)
Reported by a real `lintDebug` run on rc10 (8 errors; only the first was printed).
* `app/build.gradle.kts`: `targetSdk` 35 → 36 (equal to `compileSdk`). Fixes `OldTargetApi` (warnings are errors in this project).
* `AndroidManifest.xml`: `tools:targetApi` 34 → 36.
* Static review for API 36 behaviour changes: edge-to-edge already enforced (`enableEdgeToEdge()`, `safeDrawingPadding`/`imePadding`); no `onBackPressed`/`KEYCODE_BACK` use (predictive back); no `screenOrientation`/`resizeableActivity` restrictions; no JobScheduler/native code. **Not verified on a device or emulator.**
* Rebuilt on the user's machine: `OldTargetApi` STILL fired at targetSdk 36 (lint compares with the newest installed SDK platform; AGP 8.12 cannot compile above 36). Now disabled explicitly in `app/build.gradle.kts` (`lint { disable += "OldTargetApi" }`) with the reason documented; targetSdk stays 36.
* `lint { textReport = true; textOutput = file("stdout") }`: all findings are printed to the console on the next run.
* lintfix2 run: `OldTargetApi` cleared, 7 errors remained. First: `Bridge.kt:65` `ContextCastToActivity` -> `hostActivity()` now uses `androidx.activity.compose.LocalActivity` (safe cast + explicit error). `CameraPreview` `modifier` parameter given a default (Compose `ModifierParameter` convention).
* Static scan of the source for other likely lint triggers (NewApi guards, Cipher/KeyGenerator, clipboard, unused resources, Log calls, DefaultLocale, CameraX opt-ins, launcher icons) found nothing else; the full list of the remaining errors is written to `app\stdout` by the lint config and was not available to the author.
* lintfix3 run: 6 errors left, all `UseKtx` (`Uri.parse(x)`). Replaced with `x.toUri()` (`androidx.core.net.toUri`, core-ktx already a dependency) in AboutScreen, ScannerScreen, BackupScreen (x3) and AppContainer. Behaviour identical. Not re-linted.
* (obsolete) The remaining lint errors remain UNKNOWN (need `app/build/reports/lint-results-debug.txt`). Lint NOT re-run.
* Rollback: set `targetSdk = 35` (this reintroduces OldTargetApi).

## 1.0.0-rc10 (build 14) — 2026-11-23 — Lint fixes
Reported by a real `lintDebug` run on rc9 (compile of all modules succeeded).
**Fixed**
* `app/lint.xml`: removed `ExportedActivity`, which is not a lint issue id (`UnknownIssueId`; warnings are errors in this project). Exported components remain enforced by `tools/manifest-audit`.
* rc7 icon resources: `mipmap-anydpi-v26` renamed to `mipmap-anydpi` (minSdk is 26, so a `-v26` folder is obsolete: `ObsoleteSdkInt`), and the launcher foreground/monochrome PNGs moved from `drawable-*dpi` to `mipmap-*dpi` (launcher icons belong in mipmap).

**Evidence / open**
* The rc9 log showed "Lint found 15 errors" but printed only the first. The other 14 are UNKNOWN to the author. rc10 fixes the three causes identified by inspection; lint has NOT been re-run.
* `testDebugUnitTest` ran no core-module tests (only `:app`, no sources). The core suites, including the new backup-code tests, run with `gradlew test` and have still never been executed.

## 1.0.0-rc9 (build 13) — 2026-11-23 — Build fix
**Fixed**
* `VaultManager.recoveryCodesRemaining()` used `return` inside an expression-bodied function, which Kotlin rejects (`:core:vault:compileKotlin` failed on the rc8 build). It is now a block-bodied function. No behaviour change.

**Evidence**
* The failing compile step was reported by a real `testDebugUnitTest` run on the rc8 source. After this fix NOTHING has been re-run: later modules and all tests are still unverified, and further compile errors in the rc8 code are possible.

## 1.0.0-rc8 (build 12) — 2026-11-23 — Backup codes (forgot-PIN recovery) and lock-screen redesign
**New**
* **Backup codes.** Ten single-use, 100-bit codes are created at setup (new step "Save your backup codes", with a confirmation checkbox) or in Settings › Backup codes. On the lock screen, *Forgot PIN?* › *Recovery* accepts one code, then asks for a new PIN/passphrase and unlocks. A code is spent when used; the others stay valid; the biometric slot is removed (re-enable it afterwards).
  * Vault format: new slot type 3 (`SLOT_RECOVERY`, `RecoveryCodes.kt`), recovery key wrapped per code, DEK wrapped by it and by the DEK so PIN changes keep the codes valid. Old vaults still open; they simply have no codes.
  * `VaultManager`: `generateRecoveryCodes`, `verifyRecoveryCode`, `recoverWithCode` (one atomic write), `recoveryCodesRemaining`; `rotateCredentials` re-wraps the recovery slot. `UnlockCoordinator`: `checkRecoveryCode`, `recoverWithCode`.
  * Wrong codes share the PIN lockout. Creating a new set needs the current PIN. The codes dialog is FLAG_SECURE.
  * See SECURITY.md › Backup codes for the design and residual risks.
* **Lock screen redesign** from the supplied reference: "Unlock Vault" title, subtitle, *Forgot PIN?* link, outlined biometric button, offline note and "Secured by PatronHubDevs" footer. The reference's multi-vault selector and "remember vault selection" were NOT added: the app has one vault.

**Tests**
* Added `RecoveryCodesTest` (vault) and `RecoveryCodesFlowTest` (presenters). Updated `SecurityFlowsTest` (setup now has the codes step) and `AppFlowUiTest`.

**Evidence**
* **WRITTEN ONLY.** No Kotlin compiler, Gradle or device was available: nothing in this release has been compiled, linted or run, including the new tests.

## 1.0.0-rc7 (build 11) — 2026-11-21 — App icon and branding
**New**
* **App icon.** The placeholder system padlock is replaced by the PatronHubDevs shield.
  * Adaptive launcher icon (`mipmap-anydpi-v26/ic_launcher.xml`, `ic_launcher_round.xml`) with a navy background (`@color/ic_launcher_background`) and a per-density foreground.
  * Themed (monochrome) icon for Android 13+.
  * `AndroidManifest.xml` now sets `android:icon` and `android:roundIcon`. No permission, component or export changes.
* **Branding in the app.** The lock screen and Settings › About show the shield (`drawable-nodpi/brand_logo.png`). The logo is decorative (no content description).
* **Splash screen (Android 12+).** `values-v31/themes.xml` sets the splash background to `brand_navy` and the animated icon to the shield foreground.

**Process**
* Source archives are now delivered as `patronhubdevs-authenticator-v1.0.0-rc7-build11.zip` (`scripts/package-source.sh`), and every release adds a *What's new* entry shown in Settings › About.

**Evidence**
* All of the above is **WRITTEN** only: no Gradle build, lint or device run was possible in this sandbox. The Play Store icon (512 × 512) is delivered separately and is not part of the build.

## 1.0.0-rc6 (build 10) — 2026-11-17 — PIN required to delete an account
**Security**
* **Deleting an account is now confirm → PIN/passphrase → delete.**
  * Verification runs off the UI thread with the lock screen's lockout, so wrong entries count and a lockout blocks deletion.
  * Cancelling, locking or leaving during verification deletes nothing.
  * The delete-and-save rollback on a failed write is unchanged.
* **New `UnlockCoordinator.verifyPin()`** for re-authentication while unlocked. It is used by delete, the transfer QR and change-PIN.
  * Same lockout and KDF as the lock screen; the PIN proof is recorded.
  * Unlike `unlockWithPin()`, it **never writes the vault**.
  * This fixes a latent bug: when fingerprint was paused (invalidated, rejected or unreadable state), re-authenticating through `unlockWithPin()` repaired the enrolment by writing a revision from a temporary session. The live session's next save would then fail with a revision conflict. That repair is now left to the next real login.
* Help text on the account details screen now mentions the transfer QR.

**Evidence**
* 2 `verifyPin` tests: no vault write in the recovery case, the live session saves afterwards, lockout enforced.
* Delete tests: PIN required, wrong PIN plus lockout, cancel/lock during verification, passphrase vaults, and rollback updated to the new flow.
* Mutants D1 (a wrong PIN still deletes), D2 (confirming deletes without a PIN, the old behaviour) and D3 (`verifyPin` writes the vault) caught.
* The Android dialog is WRITTEN and not yet compiled.

## 1.0.0-rc5 (build 9) — 2026-11-17 — fingerprint bug fix
**Bug (reported on the Redmi Note 11):** fingerprint unlock vanished from the lock screen after a successful login, although biometric unlock was enabled.

**Root cause (Android layer; the vault and coordinator were verified unaffected by a new end-to-end JVM reproduction):**
1. `AppContainer.lockVault()` notified its listeners on every call, even when already locked.
2. Returning to the app locks at `onStop` and again at `onStart`, so navigation rebuilt the Lock screen twice.
3. Each Lock screen auto-starts a fingerprint prompt, and androidx `BiometricPrompt` keeps one callback per activity.
4. The successful fingerprint on the visible prompt was therefore delivered to the replacing screen with the other prompt's cipher.
5. That was reported as `ERROR`, which hid the fingerprint button ("biometrics unavailable").

**Fix:**
* `lockVault()` is idempotent: navigation resets only on a real unlocked → locked transition.
* `LockPresenter` tracks the one prompt it launched. Results or misses from any other prompt are ignored, neither hiding fingerprint nor counting as failures, and never reach the vault. The fingerprint button always starts a fresh prompt.
* `BiometricAuthenticator` reports a cipher mismatch as `CANCELLED` (no unlock, no penalty) instead of `ERROR`.

**Evidence:**
* New `BiometricPersistenceTest` (auth): enrolment survives fingerprint and PIN logins, saves, backups and re-authentication.
* 3 new `LockPresenter` regression tests, plus the forged-cipher test updated to the stricter contract (a foreign cipher is never tried and no longer causes a persistent block).
* Instrumented test (WRITTEN): locking an already-locked vault does not rebuild the Lock screen.
* Mutants B1 (stale results accepted, i.e. the original bug) and B1b (stale misses counted) caught.
* **Not yet verified on the device.**

## 1.0.0-rc4 (build 8) — 2026-11-17 — transfer to another authenticator
**New**
* Long-press an account to show its standard `otpauth://` QR code and scan it with another authenticator app (Google Authenticator, Aegis, …).
  Account details moved from long-press to a new ⓘ button on each account.

**Security of the transfer QR**
* An explicit warning (the QR is the permanent secret) must be confirmed.
* The vault PIN or passphrase must be entered again. Wrong entries count towards the normal lockout, and verification runs off the UI thread.
* The QR is shown for at most 60 s, then its modules are wiped. It also disappears immediately when the vault locks or the account no longer exists.
* The dialog window is always FLAG_SECURE, even if screenshot protection is turned off elsewhere.
* Compatibility notes appear when another app may not support the account:
  * SHA-256/512
  * 7–8 digits
  * non-30 s periods
  * HOTP: use only one app afterwards, or the counters drift apart

**Evidence**
* New `OtpAuthUriBuilder` (Google Key-URI format). Its output round-trips through the strict parser for every parameter combination, special and Unicode characters, and Aegis's own `plain.txt` URIs.
* New `QrEncoder` (ZXing): encodes, then decodes back to the identical text with the app's real decoder.
* The presenter's shown QR is decoded and parsed back to the exact secret.
* 15 new tests. Mutants T1 (wrong PIN still shows the QR), T2 (QR never expires) and T3 (QR survives a lock) are all caught.

**rc3 device verification (user-reported, Redmi Note 11):**
1. Backup through the picker (vault stayed unlocked, file > 0 bytes).
2. Merge restore of that backup.
3. Aegis import, and QR scan from an image.
4. Picker open + power button → locked on return.

## 1.0.0-rc3 (build 7) — 2026-11-17 — audit P0 remediation
**Security / data integrity**
* F-02 fixed. Locking the app while a save, restore, import, credential change or biometric enrolment is running can no longer damage the vault:
  * Every write works on an atomic snapshot with a private key copy.
  * Writes are serialised.
  * A commit after lock never resurrects the session.
  * The all-zero key is refused.
* F-01. Opening the system file picker no longer locks the vault (bounded 120 s single-use grace; screen-off and genuine backgrounding still lock).
  * Picker results survive screen teardown and process recreation.
  * Interrupted or failed backups delete the file they created.
* New static rule `SRC-PICKER`: system pickers may only be launched by the root picker host.

**Improvements**
* Lockout, auth and settings state are no longer decrypted on the UI thread (F-03).
* Edge-to-edge and keyboard insets for Android 15+ (F-04).
* Gradle heap raised to 3 GiB for release/R8 builds.
* Dependency locking enabled (lockfiles still to be generated).
* GitHub Actions CI added: wrapper validation, tests, SQLite tests, debug/release/AAB build, lint, emulator matrix API 26/30/33/35.
* The instrumented manifest test now checks the real merged manifest (allows signature-protected library receivers).

**Status:** 523 tests pass in the sandbox. Mutants: 9 of 9 caught (1 invalid attempt discarded). rc3 is **not yet compiled**; nothing is device-verified.

## 1.0.0-rc2 (build 6) — 2026-11-17
* Official PatronHubDevs About screen (About Signature v1.1).
* Single version source in `gradle.properties`; versioned source archives.
* Fixes from the first real Android build: AndroidX flag, Room transaction ambiguity, Compose `supportingText`, dashboard settings state, auto-mirrored icon.
* rc1 → rc2 debug build was BUILD VERIFIED on the developer machine.

## 1.0.0-rc1 (build 5) — 2026-11-16
* Aegis import (fixture-verified for vault v1 / content v1, plain and encrypted).
* Rollback protection.
* Release signing from external credentials, AAB configuration, R8 rules.
* Gradle wrapper checksum.
* Phase 5 audit documents.
