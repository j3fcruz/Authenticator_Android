# PatronHubDevs Authenticator — 1.0.0-rc12 (source release)

Publisher: **PatronHubDevs IT Services** · https://patronhubdevs.com · Product: https://authenticator.patronhubdevs.com

Offline, open-source TOTP/HOTP authenticator for Android by PatronHubDevs IT Services. Encrypted vault, Android Keystore + biometrics, PIN with lockout,
offline QR enrolment, encrypted backups, Aegis import, Jetpack Compose UI. **No internet permission.**

> **Status:** 547 tests pass in the sandbox (rc6). rc3 debug was DEVICE VERIFIED on a Redmi Note 11 for the picker/lock scenarios (user-reported).
> rc4–rc8 changes are not yet verified on a device (rc7 branding and rc8 backup codes are also not yet compiled). **Not production-ready.** Read **BUILD_STATUS.md** and **CHANGELOG.md** first.

## Architecture
```
app ──► presentation ──► auth ──► vault ──► backup ──► crypto
 │          │            │         └──► otp
 │          ├──► qr (ZXing, offline)
 │          └──► aegis (importer, scrypt + AES-GCM, strict JSON)
 └── Android: Compose UI, NavHost, CameraX, SAF, BiometricPrompt, Keystore, Room, lifecycle lock
tools/manifest-audit  static Android security audit (manifest, rules, sources, Gradle)
```
| Module | Responsibility |
|---|---|
| core:otp | RFC 4226/6238, Base32, `otpauth://` parsing |
| core:crypto | AES-256-GCM (JCA), Argon2id (Bouncy Castle), randomness |
| core:backup | versioned password-protected backup container |
| core:vault | key hierarchy, sealed vault, sessions, lockout, restore/import, rollback witness |
| core:auth | PIN/biometric coordinator, device-key protocol, encrypted state |
| core:qr | offline QR decoding |
| core:aegis | Aegis export import |
| core:presentation | presenters/state/navigation rules/settings/design tokens for every screen |
| app | Android integration and Compose UI |

## Supported Android & permissions
minSdk 26 (Android 8.0), targetSdk 36, compileSdk 36. Permissions: `USE_BIOMETRIC`, `CAMERA` (runtime, scanner only, optional hardware); `USE_FINGERPRINT` merged for Android 8.x.

## Build & release
See **BUILD_STATUS.md** (exact Windows commands, signing from environment variables, AAB). Sandbox harness: `scripts/verify-sandbox.sh`.

## Documents
CHANGELOG.md · SECURITY.md · THREAT_MODEL.md · docs/audits/ (Phase 1 enterprise audit + remediation status) · · FINAL_AUDIT_REPORT.md · COMPATIBILITY.md · RECOVERY_GUIDE.md · RELEASE_NOTES.md · THIRD_PARTY_LICENSES.md ·
docs/BACKUP_FORMAT.md · docs/VAULT_FORMAT.md · docs/DEVICE_TEST_PLAN.md · docs/history/
