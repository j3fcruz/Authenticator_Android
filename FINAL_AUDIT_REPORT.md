# FINAL AUDIT REPORT — PatronHubDevs Authenticator

> **Update 1.0.0-rc3 (2026-11-17):**
> * The later Phase 1 enterprise audit (`docs/audits/`) found two HIGH issues: F-01 (pickers locked the vault) and F-02 (lock-during-save could seal the vault under a wiped key).
> * rc3 FIXES F-02 (tested and mutation-checked) and PARTIALLY FIXES F-01 (logic tested; Android integration not yet compiled). The table there lists every finding's status.
> * Current regression: 523 passing (sandbox).
> * The release decision remains **NOT READY**. The Phase 5 report below is kept as the historical record.

# Phase 5 report (2026-11-16)

Date: 2026-11-16. Scope: the complete cumulative source tree (`core:otp, crypto, backup, vault, auth, qr, aegis, presentation`, `tools:manifest-audit`, `app`).
Method: source review, executed unit/security tests, mutation tests, real-SQLite tests, real third-party fixtures (Aegis), independent oracles
(Python stdlib HMAC, libargon2, OpenSSL, Aegis' own decrypt.py). **No penetration test was performed. No Android build, device or emulator test was possible.**

## Status vocabulary
**WRITTEN** source exists · **TESTED** executed and passing here · **BUILD VERIFIED** a real Gradle build succeeded · **DEVICE VERIFIED** exercised on a real
device · **BLOCKED** could not be verified here. Nothing in this project is BUILD VERIFIED or DEVICE VERIFIED.

## 1. Integration audit
| Check | Result |
|---|---|
| Module graph (Gradle `project()` deps vs. what the harness compiled against) | consistent; one implicit dependency made explicit (`app → core:aegis`) |
| Duplicate implementations | removed `AppContainer.verifyDatabase()` (duplicate of `initialize()`); restore-merge and import now share one `mergeCandidates` |
| Obsolete / abandoned code | removed a dead, filtered-out auditor rule ("SRC-KEYS"); Phase-3 placeholder screen was replaced in Phase 4 |
| Placeholders / fake functionality | none found in main sources (search for TODO/FIXME/placeholder/NotImplemented: only Compose's `placeholder` parameter) |
| Data-model consistency | vault payload v2 (icon key) still reads v1; backup container v1 unchanged; Aegis entries map onto the same `VaultEntry` validation |
| Regression | full re-run of every suite (below); all green |

## 2. Security findings (this audit)
| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | MEDIUM | Whole-vault rollback to an older copy was not detected | **FIXED** — `RevisionWitness` (device-key-encrypted highest revision); older vault ⇒ treated as damaged. Tested + mutation-checked |
| F2 | MEDIUM | Gradle wrapper distribution not checksum-pinned | **FIXED** — `distributionSha256Sum=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531` (computed from the official gradle/gradle-distributions release; compare with gradle.org/release-checksums before relying on it) |
| F3 | MEDIUM | No dependency verification metadata; Android dependency versions unverified pins | **OPEN / BLOCKED** — needs a networked build: `gradlew.bat --write-verification-metadata sha256 help` |
| F4 | MEDIUM | Android/Compose code, R8 rules and merged manifest never compiled or checked | **OPEN / BLOCKED** — no Android SDK / Google Maven |
| F5 | LOW | No release signing configuration | **FIXED** — credentials only from env/Gradle properties, v1 signing off; auditor fails on hard-coded passwords or committed key stores (tested) |
| F6 | LOW | APK/AAB would embed Google-encrypted dependency metadata and VCS info | **FIXED** — `dependenciesInfo` and `vcsInfo` disabled |
| F7 | LOW | Debug and release shared one application id (a debug build could touch the release vault) | **FIXED** — `.debug` suffix |
| F8 | LOW | Lockout state / revision witness can be reset by deleting app files (root or physical extraction) | **ACCEPTED** — tampering fails closed; deletion needs root; documented in THREAT_MODEL.md |
| F9 | LOW | A 6–8 digit PIN can be brute-forced offline from a copied vault despite Argon2id | **MITIGATED** — common/weak PINs blocked, passphrase option, Keystore slot, guidance; residual risk documented |
| F10 | LOW | Passphrases typed into Compose text fields live in immutable Strings | **ACCEPTED** — PIN uses an in-app keypad with wipeable buffers |
| F11 | INFO | Compose dialogs/popups: rely on `SecureFlagPolicy.Inherit` (Compose default) to inherit FLAG_SECURE | not device-verified (BLOCKED) |
| F12 | INFO | Argon2id (64 MiB, t=3, p=4, pure Java) cost on the target phone not measured | BLOCKED |
| F13 | INFO | Clipboard auto-clear may clear another app's clip when the clipboard is unreadable from the background | ACCEPTED (privacy-favouring) |
No CRITICAL or HIGH findings were identified in this audit. Earlier phases fixed, among others: SQL guard splitter bug (would crash DB creation), wrong-mode/replayed
biometric cipher acceptance, dashboard rendering cached codes after lock, Room main-thread reads on the unlock path.

## 3. Area-by-area review (evidence)
| Area | Verdict | Evidence |
|---|---|---|
| TOTP/HOTP | RFC-conformant | RFC 4226/6238 vectors, independent Python oracle, boundary + mutation tests |
| AES-256-GCM | correct use; random 96-bit nonces; per-backup keys | NIST/McGrew–Viega KATs (OpenSSL cross-check), bit-flip/truncation sweeps |
| Argon2id | BC 1.82; limits on untrusted params | 4 vectors vs libargon2 |
| Key hierarchy | DEK + PIN slot (Argon2id) + Keystore slot; slots AAD-bound to vault | vault/auth tests; Keystore itself BLOCKED |
| Android Keystore / BiometricPrompt | per-use auth, invalidation on enrolment, StrongBox fallback; prompt never substitutes the key | protocol TESTED with a software stand-in; hardware BLOCKED |
| PIN & lockout | checked before KDF; fails closed on tamper | tested |
| Vault persistence | sealed file, revision contract, SQL triggers, row checksum, rollback witness, crash-safe writes | JVM + SQLite SIGKILL tests; Room BLOCKED |
| Sessions & auto-lock | key zeroing, secrets closed, inactivity, background, screen-off, lock-priority navigation | logic tested; lifecycle glue BLOCKED |
| Memory | best effort (JVM copies, Strings) | documented |
| Backups | Argon2id + GCM, versioned, verified before and after writing | tested |
| Restore | preview, merge, typed REPLACE, atomic, rollback-protected | tested |
| QR / URI | strict parser; offline ZXing; no secrets in navigation | tested with real QR images |
| Aegis import | fixture-verified (Aegis vault v1, content v1, plain + encrypted) | 18 + 5 tests; see COMPATIBILITY.md |
| Manifest / exported components / backup exclusion | only launcher exported; USE_BIOMETRIC + CAMERA (optional feature); no INTERNET; backup/transfer excluded | static audit TESTED (49 tests); merged manifest BLOCKED |
| Clipboard / screenshots | sensitive flag, timed clear; FLAG_SECURE first in onCreate, opt-out needs confirmation | static rules TESTED; runtime BLOCKED |
| Supply chain | deny-listed network/analytics libs; wrapper pinned; metadata missing | see F2/F3 |

## 4. Verification evidence (full regression, 2026-11-16)
| Suite | Result |
|---|---|
| core:otp / crypto / backup | 66 / 30 / 32 — all pass |
| core:vault | 97 pass |
| core:auth | 52 pass |
| core:qr | 15 pass |
| core:aegis (real Aegis fixtures) | 18 pass |
| core:presentation | 101 pass |
| tools:manifest-audit | 49 pass |
| tools/test_vault_sql.py | 20 pass |
| **Total** | **480 passing, 0 failing** |
| Mutation checks (all phases) | 24 deliberate defects attempted: 23 caught, 1 (Phase 1, "parser ignores KDF limits") never run to completion. One Phase-3 mutant survived its first run and was caught only after direct tests were added |
| Android compilation, lint, R8, instrumented tests, APK/AAB, install/launch | **BLOCKED** |
