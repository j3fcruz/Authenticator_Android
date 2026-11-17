# PHASE 3 CHANGELOG — Android security integration

Cumulative: Phases 1–2 source is unchanged except the additive items marked **(vault)**. All earlier tests still pass.

## Added modules
* **`core:auth`** (pure Kotlin, 50 tests): `UnlockCoordinator` (PIN + biometric + invalidation/recovery + enrolment management), `DeviceKeyProvider` abstraction,
  `AuthenticatedCipherWrapper` (single-use `KeyWrapper` over an authenticated JCA cipher), `AuthState` (+ strict codec), `EncryptedStateFile`,
  `EncryptedLockoutStore` / `EncryptedAuthStateStore` (fail closed), `BiometricOutcome` / `BiometricErrorMapper`, `AppLockTracker`.
* **`tools:manifest-audit`** (pure JDK, 42 tests): static audit of manifest, backup/extraction/network XML, activity base class, forbidden APIs and dependencies.
* **`app`** (Android; WRITTEN, not compiled): `AndroidKeystoreDeviceKeys`, `KeystoreStateCipher`, `BiometricAuthenticator`, `SecureActivity`, `AppLockObserver`,
  `SensitiveClipboard`, `AndroidVaultClock`, `AppContainer`, `PhdApplication`, `MainActivity` (Phase-3 host only), Room (`PhdDatabase`, entities, `VaultDao`, `RoomVaultStore`,
  `VaultGuardCallback`, `DatabaseIntegrity`, `Migrations`), `assets/db/vault_guards_v1.sql`, manifest, backup/extraction/network rules, Gradle/lint/proguard, 31 instrumented tests.
* **`tools/test_vault_sql.py`** (20 real-SQLite tests) and `tools/sql/vault_tables_v1.sql` (mirror DDL for those tests).
* **`docs/DEVICE_TEST_PLAN.md`** — manual and instrumented device checks (NOT executed).

## Changed in `core:vault` (additive)
* `VaultManager.installExternalSlot / removeExternalSlot / externalSlotWrapped` — manage the Keystore slot without rotating the DEK; atomic; failing wrappers/disks change nothing.
* `VaultManager.wipe(WipeConfirmation)` + `VaultStore.wipe()` — explicit, typed-phrase (`ERASE VAULT`), irreversible; resets lockout. **Breaking for custom `VaultStore` implementations: add `wipe()`.**
* `VaultStoreContract` (public) — the revision rules shared by all stores, now also used by the Room store; `peekRevision`.
* `ExternalSlotAndWipeTest` (9) and `ProcessKillTest` (2, real SIGKILL of a child JVM) added; vault suite 70 → 81.

## Build
* `settings.gradle.kts`: `google()` restricted by content filters; `:app` is included only when an Android SDK is configured (`ANDROID_HOME`, `local.properties`, or `-Pphd.android=true`), so pure-Kotlin modules build anywhere.
* `scripts/verify-sandbox.sh`: incremental module builds, `auth` and `audit` modules, classpath hand-off for child-JVM tests.

## Bugs found by executing the real artifacts (and fixed)
1. `vault_guards_v1.sql`: the statement splitter matched the separator text inside the file's own header comment → a bogus statement that would have failed database creation on first run. Separator is now matched only as a whole line (Kotlin and Python mirror).
2. `AuthenticatedCipherWrapper.unwrap`: an encryption-mode cipher returned wrong-length garbage that escaped as `IllegalArgumentException`; it now fails cleanly with `AuthenticationFailedException`. Found by a test, survived a mutation until direct tests were added.
3. `UnlockCoordinator.completeBiometricUnlock`: a consumed authenticated cipher could be submitted again; now single-use per process.
4. `completeBiometricUnlock` swallowed `VaultNotFoundException` as a rejected key; now reported as `NoVault`.

## Honest gaps
* No Android code has been compiled; Android dependency versions are unverified pins.
* No Room migration exists (schema v1); the invariant test and policy are in place.
* No installed-package, merged-manifest, lint or device test has run.
* Phase 4 (Compose UI) and Phase 5 are not started.
