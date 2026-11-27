# Device security & UI test plan (manual + instrumented) — Phases 3–4

Status: **NOT EXECUTED** — no Android device, emulator or SDK was available when this was written. The instrumented tests under
`app/src/androidTest` automate what can be automated; everything biometric needs a human at a real device. Record results in BUILD_STATUS.md.

Run the automated suite (Windows): `gradlew.bat :app:connectedDebugAndroidTest`   (macOS/Linux: `./gradlew ...`)
Static/security checks: `gradlew.bat :app:lintRelease :app:processReleaseManifest` then re-run `tools/manifest-audit` against the *merged* manifest
(`app/build/intermediates/merged_manifests/release/processReleaseManifest/AndroidManifest.xml`).

## A. Biometric prompt behaviour (physical device with a screen lock and ≥1 enrolled fingerprint/face)
| # | Step | Expected |
|---|------|----------|
| A1 | Create vault with PIN, enable biometrics (prompt appears, authenticate) | enabled; `externalSlot` present; no PIN asked again until needed |
| A2 | Lock, tap "Unlock with biometrics", **cancel** (back / Use PIN) | no penalty, PIN screen offered, counters unchanged |
| A3 | Wrong finger ×1…4 | prompt stays; our counter increments (visible only via behaviour below) |
| A4 | Wrong finger until the platform locks biometrics (~5×) | platform lockout message; biometric button disabled; PIN works |
| A5 | Keep failing until *permanent* lockout (if the device allows) | biometrics blocked until PIN; after PIN unlock they re-enable |
| A6 | Our 5th consecutive miss across prompts | biometrics blocked until a successful PIN unlock |
| A7 | Background app during the prompt | prompt dismissed → treated as cancel; vault stays locked |
| A8 | Reboot, open app | PIN required? (biometric key is `setUnlockedDeviceRequired`; confirm prompt works after first unlock) |
| A9 | Do not enter the PIN for > 72 h (set the device clock +73 h) | biometric button hidden; PIN required; clock rolled back −10 days also blocks biometrics |

## B. Keystore invalidation and recovery
| # | Step | Expected |
|---|------|----------|
| B1 | With biometrics enabled, **enrol an additional fingerprint** in system settings | key permanently invalidated; next unlock offers PIN only (`KEY_INVALIDATED`) |
| B2 | Unlock with PIN | success; stale slot+key removed; UI offers to re-enable biometrics; re-enabling works |
| B3 | Remove the device screen lock (auth-bound keys are deleted by the platform) | same as B1/B2 |
| B4 | Uninstall/reinstall | vault gone (no-backup dir); restore from the password backup file works on a fresh vault |
| B5a | Forgot PIN, backup codes saved | lock screen › Forgot PIN? › enter one code › set a new PIN: accounts intact, old PIN rejected, same code rejected, another code works, biometrics off until re-enabled |
| B5b | Backup codes after a PIN change | change PIN, then recover with a code written down BEFORE the change: works |
| B5c | Settings › Backup codes | needs the PIN; shows ten codes once; the old set stops working; dialog blocks screenshots |
| B5 | Forgot PIN, no backup codes (or all spent) | only path: wipe (type `ERASE VAULT`) then restore a backup; verify no other path exists |

## C. Application security
| # | Step | Expected |
|---|------|----------|
| C1 | Screenshot / screen-record on any screen | black or blocked |
| C2 | Open Recents | no content thumbnail |
| C3 | Background the app (default: lock immediately) and return | locked; PIN/biometric required; clipboard cleared if it held our code |
| C4 | Screen off / on | locked |
| C5 | Copy a code, wait 30 s | clipboard cleared (Android 13+: preview shows no content) |
| C6 | `adb shell bmgr backupnow dev.patronhubdevs.authenticator` and `adb backup`/transfer | nothing from the app is included |
| C7 | `adb shell am start -n dev.patronhubdevs.authenticator/.SomeInternal` | not found / not exported |
| C8 | `adb shell run-as dev.patronhubdevs.authenticator.debug strings no_backup/vault.db*` (debug build) | no issuer/account/secret/PIN strings |
| C9 | Force-stop mid-save (`am force-stop` while saving repeatedly) then reopen | vault opens at the previous or the new revision, never corrupt |
| C10 | Airplane mode irrelevance: `adb shell dumpsys package dev.patronhubdevs.authenticator | grep INTERNET` | permission absent |

## D. User interface (Phase 4)
| # | Step | Expected |
|---|------|----------|
| D1 | Fresh install → setup with `123456` | refused ("most commonly used"); `958314` accepted after confirmation |
| D2 | Add account by scanning a QR on another screen; by screenshot via "Scan from an image"; manually with spaces in the key | all three save; code equals the service's |
| D3 | Add the same key again under another name | "already in your vault" + link to the existing account |
| D4 | Watch a code across a period boundary; last 5 s | changes exactly at :00/:30; ring turns amber, number counts down |
| D5 | Tap card / copy button; wait the clipboard delay | snackbar "Code copied"; clipboard cleared; Android 13+ preview hides the code |
| D6 | Rotate the device, use split screen / tablet | no data loss, no second unlock prompt, 1/2/3 columns by width |
| D7 | Lock from the toolbar, then press Back repeatedly | never returns to vault screens |
| D8 | Settings → Screenshot protection off → cancel / confirm | cancel keeps protection; confirm allows screenshots and Security status shows a warning |
| D9 | Backup → save to Downloads → restore it on a second device (merge, then replace with REPLACE) | counts correct; replace removes old accounts |
| D10 | TalkBack on every screen | every control announced; codes read digit by digit; hidden codes not announced |
| D11 | Font size 200 %, dark mode, display size largest | no clipped text or overlapping controls |
| D12 | Kill the app from recents while on Settings, reopen | lock screen first, then Dashboard (no deep screen restored while locked) |
