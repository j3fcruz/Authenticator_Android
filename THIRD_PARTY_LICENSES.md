# THIRD-PARTY LICENSES

## Shipped in the application
| Component | Version (pinned) | Licence |
|---|---|---|
| Kotlin standard library | 2.2.20 | Apache-2.0 |
| kotlinx.coroutines | 1.10.2 | Apache-2.0 |
| Bouncy Castle `bcprov-jdk18on` (Argon2id, scrypt — lightweight API) | 1.82 | Bouncy Castle Licence (MIT-style) |
| ZXing core | 3.5.3 | Apache-2.0 |
| AndroidX Core, Fragment, Lifecycle, Activity, Biometric, Room, Navigation, CameraX | see `gradle/libs.versions.toml` | Apache-2.0 |
| Jetpack Compose (BOM 2025.08.00), Material 3, Material Icons Extended | BOM | Apache-2.0 |
The in-app "Open-source licences" screen lists the same entries (a unit test keeps it in sync with the version catalog).
Android pins are **unverified** until a real build resolves them; versions may need adjusting.

## Build/test only (not shipped)
| Component | Licence |
|---|---|
| Gradle 8.14.3, Android Gradle Plugin, KSP, Kotlin compiler | Apache-2.0 |
| JUnit 5 | EPL-2.0 |
| AndroidX Test, UI Automator, Test Orchestrator, Compose UI test | Apache-2.0 |
| Aegis Authenticator test fixtures (`core/aegis/src/test/resources/aegis/`) | **GPL-3.0** — copied unmodified from github.com/beemdevelopment/Aegis for compatibility tests; never packaged into the app (see that folder's NOTICE.md). Remove them if your distribution policy forbids GPL test data; the Aegis tests will then fail to find their inputs. |
| Python oracles: argon2-cffi (MIT), pyca/cryptography (Apache-2.0/BSD) | dev machines only |

## Bouncy Castle licence (summary)
Copyright (c) 2000–2025 The Legion of the Bouncy Castle Inc. Permission is hereby granted, free of charge, to any person obtaining a copy of this software… (MIT terms).
Full text: https://www.bouncycastle.org/licence.html
