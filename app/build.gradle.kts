import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.ksp)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "dev.patronhubdevs.authenticator"
    compileSdk = 36

    defaultConfig {
        applicationId = "dev.patronhubdevs.authenticator"
        minSdk = 26          // Redmi Note 11 (target device) ships Android 11-13; 26 keeps Keystore AES-GCM + BiometricPrompt fallbacks
        targetSdk = 36
        versionCode = providers.gradleProperty("phd.versionCode").get().toInt()
        versionName = providers.gradleProperty("phd.versionName").get()
        // Bundled engine versions shown in Settings › About (taken from the version catalog = what is actually packaged)
        buildConfigField("String", "BOUNCY_CASTLE_VERSION", "\"${libs.versions.bouncycastle.get()}\"")
        buildConfigField("String", "ZXING_VERSION", "\"${libs.versions.zxing.get()}\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // every instrumented test starts from a freshly cleared app (no vault, no keys, no settings)
        testInstrumentationRunnerArguments["clearPackageData"] = "true"
        ksp { arg("room.schemaLocation", "$projectDir/schemas") }
    }

    // Release signing comes ONLY from outside the repository (environment variables or ~/.gradle/gradle.properties). Nothing is committed.
    // Without all four values, assembleRelease/bundleRelease still build, but the outputs are unsigned and cannot be installed.
    val signingValues = listOf("PHD_KEYSTORE_FILE", "PHD_KEYSTORE_PASSWORD", "PHD_KEY_ALIAS", "PHD_KEY_PASSWORD")
        .associateWith { providers.environmentVariable(it).orElse(providers.gradleProperty(it)).orNull }
    val canSign = signingValues.values.all { !it.isNullOrBlank() }
    signingConfigs {
        if (canSign) create("release") {
            storeFile = file(signingValues.getValue("PHD_KEYSTORE_FILE")!!)
            storePassword = signingValues.getValue("PHD_KEYSTORE_PASSWORD")
            keyAlias = signingValues.getValue("PHD_KEY_ALIAS")
            keyPassword = signingValues.getValue("PHD_KEY_PASSWORD")
            enableV1Signing = false   // minSdk 26: v2+ only
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        release {
            if (canSign) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            vcsInfo.include = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug {
            isDebuggable = true
            applicationIdSuffix = ".debug"   // debug and release can be installed side by side; debug never touches the release vault
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        // Room's exported schemas feed MigrationTestHelper
        getByName("androidTest").assets.srcDir("$projectDir/schemas")
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    lint {
        abortOnError = true
        warningsAsErrors = true
        checkReleaseBuilds = true
        lintConfig = file("lint.xml")
        // OldTargetApi compares targetSdk with the NEWEST SDK platform installed on the build machine, not with what the pinned AGP supports.
        // AGP 8.12 supports compileSdk <= 36, so targetSdk 36 is the highest this toolchain can build and test. Raising it needs an AGP upgrade
        // plus device testing (tracked in COMPATIBILITY.md). Decision, not suppression of a defect.
        disable += "OldTargetApi"
        // Print EVERY finding to the console (Gradle only prints the first failure), so one run shows the whole list.
        textReport = true
        textOutput = file("stdout")
    }

    testOptions {
        execution = "ANDROIDX_TEST_ORCHESTRATOR"
        animationsDisabled = true
    }

    // No Google-encrypted dependency metadata blob and no VCS info in the outputs (privacy + reproducibility).
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    bundle {
        language { enableSplit = true }
        density { enableSplit = true }
        abi { enableSplit = true }
    }

    packaging {
        resources.excludes += setOf("/META-INF/{AL2.0,LGPL2.1}")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        // Pure security modules compile with -Werror; :app does not, because Compose/AndroidX deprecations change between releases.
        allWarningsAsErrors.set(false)
    }
}

dependencies {
    implementation(project(":core:otp"))
    implementation(project(":core:crypto"))
    implementation(project(":core:backup"))
    implementation(project(":core:vault"))
    implementation(project(":core:auth"))
    implementation(project(":core:qr"))
    implementation(project(":core:aegis"))
    implementation(project(":core:presentation"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.fragment.ktx)        // FragmentActivity: required by BiometricPrompt (ComponentActivity-based, so Compose works in Phase 4)
    implementation(libs.androidx.lifecycle.process)   // ProcessLifecycleOwner for lifecycle-aware locking
    implementation(libs.androidx.biometric)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.ui.tooling.preview)
    debugImplementation(libs.androidx.compose.ui.tooling)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.rules)
    androidTestImplementation(libs.androidx.room.testing)
    androidTestImplementation(libs.androidx.test.uiautomator)
    androidTestUtil(libs.androidx.test.orchestrator)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}
