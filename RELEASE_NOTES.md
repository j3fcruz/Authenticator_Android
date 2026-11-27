# RELEASE NOTES

> Superseded from 1.0.0-rc3 on by **CHANGELOG.md** (kept for history).

## 1.0.0-rc2 (versionCode 6) — 2026-11-17
* **New:** Settings › About implements the PatronHubDevs Android About Signature v1.1 — application name, version, build number, build type, application ID,
  publisher (PatronHubDevs IT Services), Android version, bundled engine versions (Kotlin runtime, Bouncy Castle, ZXing, SQLite read from the running engine),
  version-specific What's New, Official Product Website https://authenticator.patronhubdevs.com, Official Website https://patronhubdevs.com, dynamic copyright year.
  Works offline; links open in the default browser (HTTPS, patronhubdevs.com domains only). The Settings row shows the installed version.
* **Versioning:** `gradle.properties` (`phd.versionName`, `phd.versionCode`) is the single source; source archives are named
  `patronhubdevs-authenticator-v<version>-build<code>.zip` by `scripts/package-source.sh`.
* **Fixes from the first real build:** AndroidX flag, Room transaction ambiguity, account-form error text, dashboard settings state, auto-mirrored sort icon.
* The product website is displayed as assigned by PatronHubDevs; the app does not check or claim that it is online.

## 1.0.0-rc1 (versionCode 5)

**Release candidate in source form only.** No APK or AAB has been built: the authoring environment had no Android SDK and no access to Google Maven. The first real build
must happen on a developer machine (see BUILD_STATUS.md); expect to fix compile errors in the Android/Compose layer against real compiler output before release.

## Features
* TOTP (RFC 6238) and HOTP (RFC 4226), SHA-1/256/512, 6–8 digits, custom periods and counters.
* Offline QR enrolment (camera or image), manual enrolment, duplicate detection, categories, favourites, built-in icons, search, sorting, tap-to-reveal.
* AES-256-GCM vault; key hierarchy with PIN/passphrase (Argon2id) and Android Keystore biometric slot; PIN lockout; automatic locking; rollback detection.
* Password-protected backups (Argon2id + AES-256-GCM) with verification, preview, merge and confirmed replace.
* **New in rc1:** import from Aegis exports (plain and encrypted, fixture-verified); rollback protection; release signing from external credentials; AAB splits; R8 rules; wrapper checksum.
* Jetpack Compose Material 3 UI, light/dark themes, accessibility (WCAG-checked colours, 48 dp targets, screen-reader text).

## Permissions
`USE_BIOMETRIC` (biometric unlock), `CAMERA` (QR scanner, requested only when scanning; camera optional). `USE_FINGERPRINT` is merged in by androidx.biometric for Android 8.x.
**No INTERNET permission.**

## Known limitations
See SECURITY.md and FINAL_AUDIT_REPORT.md: unbuilt Android layer, unverified dependency pins, no dependency checksum metadata, offline PIN brute-force risk, no
Google Authenticator migration import, Aegis content v2/v3 verified only with synthetic data.
