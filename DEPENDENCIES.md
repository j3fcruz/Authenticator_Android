# Dependencies and licences (Phase 1)

| Dependency | Version | Used by | Licence |
|---|---|---|---|
| Kotlin Gradle plugin / compiler | 2.2.20 | build | Apache-2.0 |
| Kotlin stdlib | 2.2.20 | runtime (all modules) | Apache-2.0 |
| Gradle (wrapper) | 8.14.3 | build | Apache-2.0 |
| `org.bouncycastle:bcprov-jdk18on` | 1.82 | `core:crypto` runtime (Argon2id only) | Bouncy Castle Licence (MIT-style) |
| JUnit 5 (BOM `5.13.4`: jupiter + platform-launcher) | 5.13.4 | tests only | EPL-2.0 |

Android (Phase 3, `:app` only) — **versions unverified** (Google Maven unreachable when written):

| Dependency | Pinned | Licence |
|---|---|---|
| Android Gradle Plugin | 8.12.0 | Apache-2.0 |
| KSP (`com.google.devtools.ksp`) | 2.2.20-2.0.2 | Apache-2.0 |
| androidx.room (runtime, ktx, compiler, testing) | 2.7.2 | Apache-2.0 |
| androidx.biometric | 1.1.0 | Apache-2.0 |
| androidx.core-ktx / fragment-ktx / lifecycle-process | 1.16.0 / 1.8.9 / 2.9.2 | Apache-2.0 |
| androidx.test (core, ext:junit, runner, rules) / uiautomator | 1.6.1 / 1.2.1 / 1.6.2 / 1.6.1 / 2.3.0 | Apache-2.0 |

| Compose BOM (ui, material3, material-icons-extended, tooling, ui-test) | 2025.08.00 | Apache-2.0 |
| androidx.activity:activity-compose | 1.10.1 | Apache-2.0 |
| androidx.lifecycle runtime-compose / viewmodel-compose | 2.9.2 | Apache-2.0 |
| androidx.navigation:navigation-compose | 2.9.3 | Apache-2.0 |
| androidx.camera (core, camera2, lifecycle, view) | 1.4.2 | Apache-2.0 |
| org.jetbrains.kotlinx:kotlinx-coroutines-android | 1.10.2 | Apache-2.0 |
| com.google.zxing:core (offline QR) — tested here with 3.4.1 | 3.5.3 | Apache-2.0 |
| androidx.test:orchestrator (tests only) | 1.5.1 | Apache-2.0 |

No network, analytics, crash-reporting or image-loading libraries; `tools/manifest-audit` enforces a deny-list.

Dev tooling (not shipped): argon2-cffi 25.1 (MIT), pyca/cryptography (Apache-2.0/BSD) for the independent test oracles.
Newer releases of Kotlin (2.4.x) and Gradle (9.x) exist; 2.2.20 + 8.14.3 are pinned as a mutually compatible pair — upgrade deliberately.
The project's own licence is not yet chosen.
