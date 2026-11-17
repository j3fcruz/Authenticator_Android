# RECOVERY GUIDE — lost, broken or replaced phone

The vault never leaves the phone on its own (no cloud, no Android backup, no device transfer). **Your encrypted backup file is the only way to move or recover
your accounts.** Keep at least one recent backup somewhere safe (another device, a USB drive, an encrypted cloud folder of your choice) and remember its password.

## Before anything happens
1. Settings › Backup & restore › create a backup (password ≥ 8 characters; a passphrase is best). The app verifies the file after saving it.
2. Store the file off the phone. Re-create it after adding accounts.
3. Keep each service's own recovery codes as a last resort.

## New or replacement phone
1. Install PatronHubDevs Authenticator and create a new vault (new PIN).
2. Copy your backup file to the phone (or open it from a cloud provider through the system file picker).
3. Settings › Backup & restore › **Choose backup file** › enter the backup password › check the preview › **Merge**.
4. Optionally turn on biometric unlock (Settings › Security status). Biometric keys are never transferred; they are created fresh on each phone.
5. Check a few codes against the services, then delete the backup copy from places you do not trust.

## Forgot the PIN
There is no back door. On the lock screen choose **Forgot PIN? › Recovery options › Erase this vault…**, type `ERASE VAULT`, create a new vault, then restore your backup (steps 3–5 above).

## "Vault damaged" / rollback detected
The app refuses to open a damaged or older copy of the vault rather than guessing. Use Recovery to erase, create a new vault, and restore your latest backup.

## Biometric unlock stopped working
Adding a new fingerprint/face or removing the screen lock invalidates the biometric key by design. Unlock with your PIN — the app cleans up — then turn biometric unlock on again.

## Coming from Aegis
Aegis › Settings › Import & Export › Export (encrypted recommended). Here: Settings › Backup & restore › **Import from Aegis** › password › review the preview
(Steam/mOTP/Yandex entries are listed as not importable) › **Import**. Your existing accounts are kept.

## Without any backup
The accounts cannot be recovered from this app. Use each service's recovery codes or account-recovery process, then enrol the new phone.
