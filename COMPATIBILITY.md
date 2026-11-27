# COMPATIBILITY

## Aegis Authenticator — import (export from Aegis → import here)
| Aegis format | Status | Evidence |
|---|---|---|
| Vault file format **version 1**, **unencrypted** export, content version **1** | **TESTED** (fixture-verified) | `aegis_plain.json` from Aegis' own test suite: all 6 TOTP/HOTP records match Aegis' `plain.txt` vectors and generate the codes computed by an independent Python oracle |
| Vault format **version 1**, **password-encrypted** export (scrypt N=2^15 r=8 p=1, AES-256-GCM), content version **1** | **TESTED** (fixture-verified) | `aegis_encrypted.json` (password `test`), cross-checked with Aegis' `docs/decrypt.py` |
| Content versions **2** (`group` name) and **3** (`groups` UUIDs) | WRITTEN + tested with **synthetic** data only (format per Aegis `docs/vault.md`) | no real Aegis v2/v3 fixture was available |
| Biometric-only slots (type 2) | not usable off the original phone → precise error | tested |
| Very old exports with un-"repaired" password slots | the correct password still works; a failure gets a specific "export again from a current Aegis" message | tested by fixture mutation |
| Steam, mOTP, Yandex entries | **not imported** — each is listed in the preview with its reason (never silently dropped) | tested |
| Notes, custom icons | not imported (counted in the preview) | tested |
Preserved per record: issuer, account name, type (TOTP/HOTP), algorithm (SHA1/256/512), digits (6–8), period, counter, favourite, first group → category.
Imports **merge only**: they never replace or remove existing accounts; duplicates (same credential) are skipped; atomic; explicit confirmation after a preview.
Fixtures: Aegis repository commit d6f4e5925a97e4e91593f1542085eae03432a759 (GPL-3.0, test data only, not shipped).

Export **to** Aegis: not implemented. Use `otpauth://` re-enrolment if you migrate away.

## PatronHubDevs backups
| Format | Status |
|---|---|
| Backup container v1 (`PHDABKUP`, Argon2id + AES-256-GCM) | TESTED; byte-identical with an independent Python implementation |
| Payload v1 (Phase 2) and v2 (adds icon key) | both restore — TESTED |
| Newer versions | refused with "made by a newer version" — TESTED |

## Not supported (by decision)
Google Authenticator `otpauth-migration://` exports (proprietary protobuf, no verified documentation/fixtures here): recognised and refused with an explanation.
Other apps' formats (2FAS, andOTP, Authy, FreeOTP, Bitwarden…): not implemented.

## Android
minSdk **26** (Android 8.0) · targetSdk **36** · compileSdk **36**. Target device: Redmi Note 11 (Android 11–13). Biometric unlock requires a Class 3 (strong) biometric and a secure lock screen.
targetSdk 36 is the ceiling of AGP 8.12 (compileSdk <= 36); targetSdk 37 requires an AGP upgrade and device testing first (lint `OldTargetApi` is disabled for that reason).
**No version has been run on any device yet.**
