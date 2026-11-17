# THREAT MODEL

## Assets
OTP shared secrets (the vault), the vault data-encryption key (DEK), the PIN/passphrase, backup files and their passwords, account labels (privacy).

## Trust assumptions
* The Android OS, its Keystore/TEE (or StrongBox) and BiometricPrompt behave as documented; the device is not rooted while the vault is unlocked.
* The user keeps their backup password and PIN secret; the device clock is roughly correct (TOTP depends on it).
* Bouncy Castle 1.82, the JDK/Android JCA (AES-GCM, HMAC), SQLite, ZXing and AndroidX are not malicious.

## Attackers considered
| Attacker | Capability | Mitigations | Residual risk |
|---|---|---|---|
| A1 Thief with a **locked** phone | physical device, no unlock | vault encrypted at rest; Keystore key requires unlocked device + biometric; app locks on background/screen-off | none beyond OS compromise |
| A2 Person handed an **unlocked** phone briefly | can open the app | app locked (immediate on background by default); PIN lockout (5 tries, then 30 s doubling to 1 h); biometrics need the owner's finger | if the app is open and unlocked, codes are visible until inactivity lock (default 2 min) |
| A3 **Offline attacker with a copy of the vault file / backup** (root, forensic extraction, leaked backup file) | unlimited offline guessing | Argon2id (64 MiB, t=3, p=4); PIN policy blocks common values; passphrase option; backups need their own password (min 8, strength meter) | a 6-digit PIN is brute-forceable offline in hours–days of GPU/CPU time; use a passphrase or long PIN |
| A4 **Root / malware on the device** | reads/writes app files, memory | Keystore keys are non-exportable; tampered state fails closed; rollback witness | can delete lockout/witness files (resets them), read memory while unlocked, keylog passphrases typed via IME; out of scope |
| A5 **Malicious other app** (no root) | intents, content URIs, clipboard reads, screen capture | only the launcher is exported; no providers/services/receivers; FLAG_SECURE; sensitive clipboard + auto-clear | clipboard readers on old Android versions during the clear delay |
| A6 **Malicious QR code / import file** | crafted otpauth, Aegis or backup files | strict bounded parsers (URI, JSON, binary), KDF parameter caps, every invalid record reported, fuzz tests | parser bugs not found by fuzzing |
| A7 **Network attacker** | n/a | no INTERNET permission, no network code, cleartext disabled | none |
| A8 **Supply-chain** | compromised dependency/build tool | minimal deps, deny-list, wrapper checksum pinned | dependency checksums not yet pinned (BLOCKED) |
| A9 **Cloud/backup operator** | Android Auto Backup / device transfer | allowBackup=false + exclusion of every domain; data in noBackupFilesDir | none |

## Out of scope
Rooted devices during use, hardware attacks on the TEE, shoulder surfing/cameras, a user disabling screenshot protection, compromised OS builds.
