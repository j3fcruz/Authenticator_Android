# SECURITY — 1.0.0-rc6

## Scope
Pure Kotlin/JVM libraries: OTP generation, otpauth parsing, AES-256-GCM, Argon2id, encrypted backup container. They do **no I/O,
no logging, no networking**; persistence, Android Keystore, biometrics and UI arrive in later phases.

## Cryptographic choices (nothing homemade)
| Purpose | Primitive | Implementation |
|---|---|---|
| HOTP/TOTP | HMAC-SHA1/256/512 | platform JCA `Mac` |
| Authenticated encryption | AES-256-GCM, 96-bit random nonce, 128-bit tag | platform JCA `AES/GCM/NoPadding` |
| Password KDF | Argon2id v1.3 (RFC 9106), default t=3, m=64 MiB, p=4 | Bouncy Castle `Argon2BytesGenerator` (1.82, MIT licence) |
| Randomness | CSPRNG | `java.security.SecureRandom` |
A test scans main sources and fails on DES/RC4/ECB/CBC/MD5/SHA-1-as-a-hash, `java.util.Random`, `Math.random`.

## Properties enforced (and tested)
* Secrets are held in `OtpSecret`: constant `toString`, constant-time equality, copy-in/copy-out, `close()` zeroes the backing array.
* No secret, password, key or plaintext appears in `toString`, exception messages, parse errors or backup files.
* Backup: fresh salt **and** fresh nonce per file; header fields authenticated as AAD; every single-bit modification, truncation
  and trailing byte is rejected; plaintext is released only after the GCM tag verifies.
* Untrusted-file hardening: header validated before any KDF work; KDF cost bounded (floor 19 MiB/t=2 against downgrade, ceiling
  128 MiB/t=10/p=8 against resource exhaustion); payload ≤ 16 MiB; no allocation from unvalidated lengths.
* Passwords: NFKC-normalised UTF-8 (so equivalent Unicode forms match); lone surrogates rejected; min 8 chars to *create* a backup.
* otpauth parsing rejects duplicates, MD5/SHA-224, out-of-range values, HOTP without counter, control/bidi-override characters
  in labels, and URIs > 2048 chars. Errors are codes only.

## Vault properties (Phase 2, tested)
* Two-level keys: random 256-bit DEK encrypts the payload; slots wrap it under PIN-derived (Argon2id) and/or external (Keystore, Phase 3) KEKs.
  Header, slots and revision are authenticated; slots are bound to their vault.
* Nothing sensitive on disk in plaintext — secrets, labels, PIN, DEK (searched for in vault files and backups).
* `create` refuses to replace any existing data; saves/restores are all-or-nothing (temp file + fsync + atomic rename) and conflict-checked by revision.
* Restore decrypts and validates fully in memory first; `REPLACE` needs a `RestoreConfirmation` bound to the exact vault revision.
* Session: `lock()` and inactivity zero the DEK and close every secret; entries handed out become unusable.
* PIN lockout is checked *before* key derivation, so refused attempts cost nothing and cannot be used as an oracle.

## Android security design (Phase 3)

**Key hierarchy on the device.** `DEK` (random 256-bit) encrypts the vault. It is wrapped by (a) an Argon2id key derived from the PIN/passphrase and (b) a
non-exportable Android Keystore AES-256-GCM key gated by BiometricPrompt. Only wrapped (ciphertext) DEKs are stored — inside the sealed vault blob in Room.
No master key is ever written to Room, SharedPreferences or a plaintext file. Portable backups use only the backup password (Argon2id + AES-GCM) and never
the Keystore, so a lost/invalidated device key does not affect them.

**Biometrics are a gate in front of a key, not a replacement for it.** The Keystore key requires user authentication for *every* use; the prompt is bound
to the cipher through a CryptoObject. The vault opens only if that cipher successfully unwraps the DEK. A "success" callback alone, a forged/wrong/replayed/
wrong-mode cipher, or edited app state cannot produce a session (tested). Biometric availability is only a persisted *hint*: PIN-age window (72 h), consecutive
miss counter, platform lockout, key invalidation. Editing or deleting that state can only disable biometrics.

**Invalidation and recovery.** New biometric enrolment, removal of the screen lock, or key loss makes the key unusable. The app falls back to the PIN; on the next
PIN unlock the stale slot and key are removed and biometrics can be re-enrolled. If the PIN is also lost, the only path is a typed-confirmation wipe followed by a
restore from a password backup — there is no hidden back door. The one deliberate recovery path is the ten one-time backup codes (rc8): see "Backup codes" below.

**PIN lockout.** 5 free attempts, then 30 s doubling to 1 h, checked *before* any key derivation, persisted in an encrypted state file that **fails closed**
(tampered/unreadable ⇒ maximum lockout, never a reset).

**Room.** Stores one row: the sealed vault, a SHA-256 integrity checksum and a revision. Triggers forbid a second vault, revision skips/rollbacks and deletion outside
an explicit wipe transaction; the database lives in `noBackupFilesDir`; there is no destructive-migration fallback; integrity (SQLite check, triggers, guard row, row checksum,
header-vs-column revision) is verified before unlock is offered and never triggers automatic deletion.

**App hardening.** `FLAG_SECURE` on every activity (base class enforced by the auditor), recents screenshots disabled (API 33+), `allowBackup=false` plus full exclusion
rules for cloud backup and device transfer, only `USE_BIOMETRIC` requested, no INTERNET, cleartext off and system-CA-only network config, no logging, no SharedPreferences,
no external storage, lifecycle-aware locking (background / screen off / inactivity, clock that counts deep sleep), clipboard marked sensitive and auto-cleared.

### Exported-surface review (source manifest)
| Component | Exported | Why |
|---|---|---|
| `MainActivity` | yes (MAIN/LAUNCHER only) | launcher entry; shows only a locked screen; `singleTask`, empty `taskAffinity`; extends `SecureActivity` |
| services / receivers / content providers | none declared | screen-off receiver is registered at runtime, not exported |
| implicit intent filters | none besides MAIN/LAUNCHER | no VIEW/SEND/otpauth handler yet. Phase 4 must keep QR scanning in-app (no external intent surface) or add an explicitly reviewed filter |
The merged manifest (library-contributed components, e.g. androidx startup) has **not** been reviewed — BLOCKED.

## User interface security (Phase 4)
* All screen logic lives in plain-Kotlin presenters (`core:presentation`, tested). PINs/passwords are held in wipeable buffers; observable UI state only
  ever contains their *length*. OTP secrets never appear in UI state, navigation arguments, saved instance state or messages (tested by toString/route checks).
* Navigation arguments are limited to random account UUIDs (parser rejects anything else). Scanned accounts reach the form through an in-memory
  inbox that wipes the secret when consumed, replaced, or when the vault locks.
* Lock priority: any lock (manual, inactivity, background, screen off) replaces the entire back stack with the lock screen; protected destinations
  refuse to render without an unlocked session, so a stack restored after process death always yields to the lock screen.
* The dashboard re-checks the session on every tick and never renders cached codes after a lock (found and fixed by a test).
* Destructive actions need typed confirmation (`REPLACE` for restore-replace, `ERASE VAULT` for wipe); deletion needs a confirmation step; disabling
  screenshot protection needs an explicit confirmation and is reported as a warning in Security status.
* Backups are verified (decrypt + authenticate) before being offered for saving, and read back byte-for-byte after the system picker wrote them.
* PIN entry uses an in-app keypad (no IME). Passphrase/backup-password fields necessarily pass through Compose `String`s, which cannot be wiped
  (documented limitation); they are never `rememberSaveable`.
* The setup key of an account is never shown after enrolment (no "reveal secret" feature, by design).
* CAMERA is requested only when the scanner opens; frames are decoded in-process by ZXing (no network, no ML model download) and never stored.
  Image import uses the system picker (no storage permission).
* Settings are encrypted with the device-bound state key; tampered settings fall back to the SAFE defaults.

## Phase 5 additions
* **Rollback protection:** the highest vault revision ever opened/written is kept in a device-key-encrypted file; an older vault (restored copy) is refused as damaged.
* **Aegis import:** strict bounded JSON parser (no third-party JSON library), scrypt parameter caps (≤128 MiB), every record validated individually and every rejection
  reported; merge-only import after preview and confirmation; password used exactly as Aegis does (UTF-8, not normalised); secrets wiped on cancel.
* **Release engineering:** signing credentials only from the environment; auditor fails the build check on hard-coded signing passwords or committed key stores;
  debug builds use a separate application id; dependency metadata and VCS info are not embedded; Gradle wrapper checksum pinned.
* Full audit and per-finding status: **FINAL_AUDIT_REPORT.md**; attacker model: **THREAT_MODEL.md**; recovery: **RECOVERY_GUIDE.md**.
* **Not penetration-tested.** No Android build, device or emulator verification has been possible.

## rc3: concurrency and lifecycle hardening (audit P0)
* **Vault concurrency contract** (`VaultSession` KDoc):
  * Every session method is thread-safe.
  * `lock()` wipes the key immediately and never waits.
  * Each write works on an atomic snapshot holding a private copy of the key, so a concurrent lock can no longer seal the vault under a wiped key. That was F-02, potential permanent data loss.
  * Writes are serialised, so a newer revision is never overwritten.
  * An operation started after a lock is rejected before anything is written.
  * Encryption with an all-zero key is refused outright.
* **System pickers** (F-01):
  * Opening a file picker arms a single-use grace, at most 120 s. The vault is not locked by the picker itself.
  * It still locks when the grace ends, even if the user never returns, and screen-off always locks immediately.
  * Picker results are owned by an app-level host.
  * An interrupted or failed backup deletes the document it created, so no empty or invalid backup file is left behind.
* **No state decryption on the UI thread** (F-03): lockout and auth state are cached after an off-thread preload; settings load and save off the UI thread, with the strictest defaults until they are loaded.
* Status: the pure logic is TESTED and mutation-checked; the Android integration is WRITTEN. Neither is BUILD VERIFIED nor DEVICE VERIFIED for rc3.

## rc4: transfer QR (export one account to another authenticator)
The QR encodes the account's **permanent shared secret** (standard `otpauth://` URI).

**Safeguards (TESTED in the presenter; the Android dialog is WRITTEN):**
* An explicit warning must be confirmed.
* The vault PIN or passphrase must be re-entered, under the same lockout as the lock screen. Biometrics alone are not accepted for export.
* The QR is shown for at most 60 s; its modules are then wiped.
* It is hidden at once on vault lock or if the account is deleted.
* The dialog is always FLAG_SECURE, even when screenshot protection is off.
* No secret appears in UI state or `toString()`.

**Limits:**
* The URI is a JVM String while being encoded, so it cannot be wiped.
* Anyone who photographs the screen with another camera gets the secret. The warning tells the user to do this in private.
* Exporting an HOTP account duplicates its counter: using both apps makes them drift.

## rc6: re-authentication for destructive or sensitive actions
* Deleting an account, showing a transfer QR and changing the PIN all require the vault PIN/passphrase again, via `UnlockCoordinator.verifyPin()`.
* `verifyPin()` uses the same lockout and Argon2id as the lock screen, never writes the vault, and runs off the UI thread.
* Restoring a backup in REPLACE mode and erasing the vault still use typed confirmation phrases ("REPLACE", "ERASE VAULT"), not the PIN.
  * Erase is the forgotten-PIN path, so it cannot require the PIN.
  * REPLACE could be moved to the PIN as well if wanted.

## Known limitations (be aware)
0. **Phase 2 caveats.** (a) A 6-digit PIN is brute-forceable offline from a copy of the vault file even with Argon2id; the lockout only
   throttles the app. Real protection comes from the Keystore-held KEK (Phase 3) or a long passphrase. (b) Lockout state and the
   last-seen revision must live in storage the file-holder cannot reset (Phase 3: Keystore/EncryptedFile); the in-memory stores here are
   not that. (c) Whole-file rollback to an older valid revision is only detectable if the app remembers the highest revision. (d) Rotating
   credentials protects *future* saves; older copies of the vault stay decryptable with the old PIN. (e) `FileVaultStore` cannot fsync the
   directory from the JVM and was only exercised on one Linux filesystem. (f) Plaintext serialisation buffers exist in memory while saving.
1. **Memory hygiene is best effort.** The JVM/JCA copies keys (`SecretKeySpec`), `String`s are immutable (password NFKC step,
   URI text) and the GC may move objects. We zero what we own; we cannot guarantee a memory dump is clean. Android hardening
   (Keystore-held keys, `FLAG_SECURE`, clipboard clearing) is Phase 3.
2. **Backup security = password strength + Argon2id cost.** An attacker with the file can guess offline. Use a long passphrase.
   There is no rate limiting at this layer; the app layer must handle UI attempt limits.
3. **Wrong password and tampering are indistinguishable** (inherent to AEAD) — reported as one error.
4. **Random 96-bit nonces** are safe below ~2^32 messages per key. Backups use one key per file. Long-lived vault keys must stay
   within that bound or use Keystore-generated IVs (Phase 2/3).
5. Bouncy Castle's Argon2 is single-threaded pure Java: default parameters may take a few seconds on a mid-range phone
   (not yet measured on the Redmi Note 11 target — Phase 5).
6. `otpauth-migration://` (Google Authenticator export) is rejected, not supported.
7. Secrets shorter than 80 bits are accepted (some services issue them); callers may warn.
8. Dependency integrity not yet pinned by checksums (see BUILD_STATUS.md).

## Reporting
Open an issue / contact PatronHubDevs IT Services privately for vulnerabilities.

### Phase 3 limitations
* **Nothing Android-specific has run.** Keystore, BiometricPrompt, Room, lifecycle and manifest behaviour are unverified on a device (see BUILD_STATUS.md, docs/DEVICE_TEST_PLAN.md).
* **Root / physical-access attacker.** Deleting the lockout state file resets PIN throttling (a *tampered* file locks out; a *missing* one reads as clear). A copied vault file can be attacked
  offline: cost is Argon2id (64 MiB, t=3) and PIN/passphrase strength. Prefer a long passphrase; the Keystore slot only helps while the device key is intact. Android may behave
  differently across OEMs for key invalidation and StrongBox; B1–B3 must be executed on the target device (Redmi Note 11).
* **FLAG_SECURE** does not stop a camera, shoulder surfing, accessibility services or a rooted device. Clipboard clearing is best-effort (background clipboard reads are restricted by the OS).
* `setUnlockedDeviceRequired(true)` means biometric unlock is unavailable while the device is locked; the PIN path is independent of the Keystore.
* Biometric-key-protected unlock depends on the PIN-age window using wall-clock time; a large clock rollback is refused, a forward change only forces a PIN.
* Argon2id memory (64 MiB in Bouncy Castle's pure-Java implementation) has not been measured on a phone; low-memory devices may need smaller parameters (the limits are configurable).
* The state-file key (`KeystoreStateCipher`) is device-bound: restoring app data on another device makes state unreadable (fails closed) — but no app data is ever backed up anyway.

### Phase 4 limitations
* The Compose layer, CameraX, SAF and BiometricPrompt glue have never been compiled or run (no Android toolchain here).
* Strings typed into passphrase/password text fields live in immutable `String`s inside Compose until garbage-collected.
* Custom icons are a built-in glyph set; arbitrary image icons are not supported (they would need image storage inside the vault).
* Google Authenticator export QR codes (`otpauth-migration://`) are recognised and refused with an explanation, not imported.

## Backup codes (rc8)
* **What they are.** Ten random 100-bit codes (`XXXXX-XXXXX-XXXXX-XXXXX`), created at setup or in Settings › Backup codes and shown once. Each lets the owner set a new PIN/passphrase after forgetting it, exactly once.
* **How they work.** A third vault slot (type 3) holds a random recovery key wrapped once per code (key = SHA-256 of domain, slot id, index and code; 100 random bits need no slow KDF), the vault key wrapped by the recovery key, and the recovery key wrapped by the vault key. The last item lets a PIN change re-wrap the slot without knowing the codes, so the codes survive PIN changes. Using a code deletes only its own entry. Nothing about a code is stored in readable form.
* **Recovery is one atomic write**: open with the code, fresh vault key, new PIN slot, biometric slot removed, spent code removed. A failure changes nothing.
* **Abuse limits.** Wrong codes share the PIN lockout; creating a new set needs the current PIN and replaces the old set; the codes dialog is FLAG_SECURE and wiped on close or lock.
* **Residual risk.** Someone who holds the phone AND one unused code can reset the PIN. A copy of the vault file made before a code was spent still opens with that code (the same is true of any old copy and the old PIN). Store codes away from the phone.
* **Status.** Written in rc8 and NOT yet compiled or run (no Kotlin toolchain in the authoring environment); run `./gradlew test` and the device plan before relying on it.
