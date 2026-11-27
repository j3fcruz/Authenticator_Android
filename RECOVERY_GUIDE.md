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
**With a backup code (rc8+).** When you created the vault you were shown ten one-time backup codes. On the lock screen choose **Forgot PIN?**, enter any ONE unused code, then choose and confirm a new PIN or passphrase. Your accounts are intact, the code you used is spent, the other codes stay valid, and biometric unlock must be turned on again. Create a fresh set any time in Settings › Backup codes (this needs your current PIN and cancels the old set). A vault created before rc8 has no codes until you create them there.

**Without a code.** Choose **Forgot PIN? › Erase this vault…**, type `ERASE VAULT`, create a new vault, then restore your backup (steps 3–5 above). Without a code or a backup file the accounts cannot be recovered.

Keep the codes OFF the phone (paper, or a password manager): anyone holding a code and the phone can reset the PIN.

## "Vault damaged" / rollback detected
The app refuses to open a damaged or older copy of the vault rather than guessing. Use Recovery to erase, create a new vault, and restore your latest backup.

## Biometric unlock stopped working
Adding a new fingerprint/face or removing the screen lock invalidates the biometric key by design. Unlock with your PIN — the app cleans up — then turn biometric unlock on again.

## Coming from Aegis
Aegis › Settings › Import & Export › Export (encrypted recommended). Here: Settings › Backup & restore › **Import from Aegis** › password › review the preview
(Steam/mOTP/Yandex entries are listed as not importable) › **Import**. Your existing accounts are kept.

## Without any backup
The accounts cannot be recovered from this app. Use each service's recovery codes or account-recovery process, then enrol the new phone.
