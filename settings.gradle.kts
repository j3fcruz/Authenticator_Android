pluginManagement {
    repositories {
        // Google's repo is restricted to Android/AndroidX/Google-KSP artifacts; everything else comes from the portal / Maven Central.
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "patronhubdevs-authenticator"

include(":core:otp")
include(":core:crypto")
include(":core:backup")
include(":core:vault")
include(":core:auth")
include(":core:qr")
include(":core:aegis")
include(":core:presentation")
include(":tools:manifest-audit")

// The Android application needs an Android SDK. Include it only when one is configured, so the pure-Kotlin modules above can still be
// built and tested on machines without Android tooling:  ANDROID_HOME / ANDROID_SDK_ROOT, a local.properties with sdk.dir, or -Pphd.android=true.
val hasAndroidSdk = System.getenv("ANDROID_HOME") != null || System.getenv("ANDROID_SDK_ROOT") != null ||
    file("local.properties").takeIf { it.exists() }?.readText()?.contains("sdk.dir") == true ||
    providers.gradleProperty("phd.android").orNull == "true"
if (hasAndroidSdk) include(":app")
