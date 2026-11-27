package dev.patronhubdevs.authenticator.tools.audit

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files

class ManifestAuditorTest {
    private val realApp = File("../../app")

    private fun errors(f: List<Finding>) = f.filter { it.severity == Severity.ERROR }

    @Test
    fun theRealAppHasNoFindingsAtAll() {
        assertTrue(File(realApp, "src/main/AndroidManifest.xml").isFile, "run from tools/manifest-audit (cwd=${File(".").absoluteFile})")
        val findings = ManifestAuditor.audit(realApp)
        assertEquals(emptyList<Finding>(), findings, "real app must be clean: $findings")
    }

    // ---------------------------------------------------------------- the auditor must actually catch violations

    private inline fun withMutatedCopy(mutate: (File) -> Unit, check: (List<Finding>) -> Unit) {
        val tmp = Files.createTempDirectory("phd-audit").toFile()
        try {
            realApp.copyRecursively(File(tmp, "app"))
            val app = File(tmp, "app")
            mutate(app)
            check(ManifestAuditor.audit(app))
        } finally { tmp.deleteRecursively() }
    }

    private fun File.manifest() = File(this, "src/main/AndroidManifest.xml")
    private fun File.edit(relative: String, from: String, to: String) {
        val f = File(this, relative); val text = f.readText()
        check(text.contains(from)) { "pattern not found in $relative: $from" }
        f.writeText(text.replace(from, to))
    }
    private fun File.addToManifestApplication(xml: String) = edit("src/main/AndroidManifest.xml", "    </application>", "$xml\n    </application>")
    private fun File.kotlinFile(name: String, body: String) = File(this, "src/main/kotlin/dev/patronhubdevs/authenticator/$name.kt").also { it.parentFile.mkdirs() }.writeText(body)

    private fun expectRule(rule: String, mutate: (File) -> Unit) = withMutatedCopy(mutate) { findings ->
        assertTrue(errors(findings).any { it.rule == rule }, "expected an ERROR for $rule, got $findings")
    }

    @Test fun internetPermission() = expectRule("PERM-ALLOWLIST") { it.edit("src/main/AndroidManifest.xml", "<uses-permission android:name=\"android.permission.USE_BIOMETRIC\" />", "<uses-permission android:name=\"android.permission.USE_BIOMETRIC\" />\n<uses-permission android:name=\"android.permission.INTERNET\" />") }
    @Test fun anyOtherPermission() = expectRule("PERM-ALLOWLIST") { it.edit("src/main/AndroidManifest.xml", "<uses-permission android:name=\"android.permission.USE_BIOMETRIC\" />", "<uses-permission android:name=\"android.permission.READ_EXTERNAL_STORAGE\" />") }
    @Test fun cameraWithoutOptionalFeature() = expectRule("PERM-CAMERA-FEATURE") { it.edit("src/main/AndroidManifest.xml", "<uses-feature android:name=\"android.hardware.camera\" android:required=\"false\" />", "") }
    @Test fun cameraFeatureMarkedRequired() = expectRule("PERM-CAMERA-FEATURE") { it.edit("src/main/AndroidManifest.xml", "android:required=\"false\"", "android:required=\"true\"") }
    @Test fun allowBackupTrue() = expectRule("APP-BACKUP") { it.edit("src/main/AndroidManifest.xml", "android:allowBackup=\"false\"", "android:allowBackup=\"true\"") }
    @Test fun allowBackupMissing() = expectRule("APP-BACKUP") { it.edit("src/main/AndroidManifest.xml", "        android:allowBackup=\"false\"\n", "") }
    @Test fun debuggableInManifest() = expectRule("APP-DEBUGGABLE") { it.edit("src/main/AndroidManifest.xml", "android:allowBackup=\"false\"", "android:allowBackup=\"false\" android:debuggable=\"true\"") }
    @Test fun cleartextEnabled() = expectRule("APP-CLEARTEXT") { it.edit("src/main/AndroidManifest.xml", "android:usesCleartextTraffic=\"false\"", "android:usesCleartextTraffic=\"true\"") }
    @Test fun networkConfigMissing() = expectRule("APP-CLEARTEXT") { it.edit("src/main/AndroidManifest.xml", "        android:networkSecurityConfig=\"@xml/network_security_config\"\n", "") }
    @Test fun networkConfigTrustsUserCertificates() = expectRule("APP-CLEARTEXT") { it.edit("src/main/res/xml/network_security_config.xml", "<certificates src=\"system\" />", "<certificates src=\"system\" /><certificates src=\"user\" />") }
    @Test fun networkConfigPermitsCleartextForADomain() = expectRule("APP-CLEARTEXT") { it.edit("src/main/res/xml/network_security_config.xml", "</network-security-config>", "<domain-config cleartextTrafficPermitted=\"true\"><domain>example.com</domain></domain-config></network-security-config>") }
    @Test fun networkConfigDebugOverrides() = expectRule("APP-CLEARTEXT") { it.edit("src/main/res/xml/network_security_config.xml", "</network-security-config>", "<debug-overrides><trust-anchors><certificates src=\"system\"/></trust-anchors></debug-overrides></network-security-config>") }
    @Test fun extractionRulesMissing() = expectRule("APP-EXTRACTION") { it.edit("src/main/AndroidManifest.xml", "        android:dataExtractionRules=\"@xml/data_extraction_rules\"\n", "") }
    @Test fun deviceTransferNotExcluded() = expectRule("APP-EXTRACTION") { File(it, "src/main/res/xml/data_extraction_rules.xml").writeText("<data-extraction-rules><cloud-backup><exclude domain=\"root\" path=\".\"/><exclude domain=\"file\" path=\".\"/><exclude domain=\"database\" path=\".\"/><exclude domain=\"sharedpref\" path=\".\"/><exclude domain=\"external\" path=\".\"/><exclude domain=\"device_root\" path=\".\"/><exclude domain=\"device_file\" path=\".\"/><exclude domain=\"device_database\" path=\".\"/><exclude domain=\"device_sharedpref\" path=\".\"/></cloud-backup><device-transfer></device-transfer></data-extraction-rules>") }
    @Test fun databaseDomainNotExcluded() = expectRule("APP-EXTRACTION") { it.edit("src/main/res/xml/data_extraction_rules.xml", "<exclude domain=\"database\" path=\".\" />", "") }
    @Test fun extractionRulesIncludeSomething() = expectRule("APP-EXTRACTION") { it.edit("src/main/res/xml/data_extraction_rules.xml", "<cloud-backup>", "<cloud-backup><include domain=\"file\" path=\"keep\" />") }
    @Test fun fullBackupContentMissing() = expectRule("APP-FULLBACKUP") { it.edit("src/main/AndroidManifest.xml", "        android:fullBackupContent=\"@xml/backup_rules\"\n", "") }
    @Test fun fullBackupContentIncomplete() = expectRule("APP-FULLBACKUP") { it.edit("src/main/res/xml/backup_rules.xml", "<exclude domain=\"database\" path=\".\" />", "") }

    @Test fun exportedProvider() = expectRule("COMP-EXPORT") { it.addToManifestApplication("<provider android:name=\".P\" android:authorities=\"x.y\" android:exported=\"true\" />") }
    @Test fun providerGrantingUriPermissions() = expectRule("COMP-EXPORT") { it.addToManifestApplication("<provider android:name=\".P\" android:authorities=\"x.y\" android:exported=\"false\" android:grantUriPermissions=\"true\" />") }
    @Test fun exportedService() = expectRule("COMP-EXPORT") { it.addToManifestApplication("<service android:name=\".S\" android:exported=\"true\" />") }
    @Test fun exportedReceiver() = expectRule("COMP-EXPORT") { it.addToManifestApplication("<receiver android:name=\".R\" android:exported=\"true\" />") }
    @Test fun secondExportedActivity() = expectRule("COMP-EXPORT") { it.addToManifestApplication("<activity android:name=\".Other\" android:exported=\"true\" />") }
    @Test fun implicitExportViaIntentFilter() = expectRule("COMP-EXPORT") { it.addToManifestApplication("<receiver android:name=\".R\"><intent-filter><action android:name=\"x.Y\"/></intent-filter></receiver>") }
    @Test fun exportedActivityThatIsNotALauncher() = expectRule("COMP-EXPORT") { it.edit("src/main/AndroidManifest.xml", "<action android:name=\"android.intent.action.MAIN\" />", "<action android:name=\"android.intent.action.VIEW\" />") }

    @Test fun activityNotExtendingSecureActivity() = expectRule("COMP-SECURE") { it.edit("src/main/kotlin/dev/patronhubdevs/authenticator/MainActivity.kt", "class MainActivity : SecureActivity()", "class MainActivity : androidx.fragment.app.FragmentActivity()") }
    @Test fun secureActivityWithoutFlagSecure() = expectRule("SRC-SCREENSHOT") { it.edit("src/main/kotlin/dev/patronhubdevs/authenticator/core/security/SecureActivity.kt", "window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)", "") ; it.edit("src/main/kotlin/dev/patronhubdevs/authenticator/core/security/SecureActivity.kt", "FLAG_SECURE is applied", "the flag is applied") }
    @Test fun flagSecureSetTooLate() = expectRule("SRC-SCREENSHOT") {
        it.edit("src/main/kotlin/dev/patronhubdevs/authenticator/core/security/SecureActivity.kt",
            "        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)\n        super.onCreate(savedInstanceState)",
            "        super.onCreate(savedInstanceState)\n        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)")
    }
    @Test fun undeclaredActivitySource() = expectRule("COMP-SECURE") { it.addToManifestApplication("<activity android:name=\".Ghost\" android:exported=\"false\" android:taskAffinity=\"\" />") }

    @Test fun pickersOutsideTheRootHostAreForbidden() = expectRule("SRC-PICKER") { it.kotlinFile("Rogue", "package dev.patronhubdevs.authenticator\nobject Rogue { val c = androidx.activity.result.contract.ActivityResultContracts.OpenDocument() }") }
    @Test fun loggingIsForbidden() = expectRule("SRC-LOGGING") { it.kotlinFile("Leak", "package dev.patronhubdevs.authenticator\nobject Leak { fun f(s: String) { android.util.Log.d(\"x\", s) } }") }
    @Test fun printlnIsForbidden() = expectRule("SRC-LOGGING") { it.kotlinFile("Leak", "package dev.patronhubdevs.authenticator\nobject Leak { fun f(s: String) { println(s) } }") }
    @Test fun sharedPreferencesAreForbidden() = expectRule("SRC-PREFS") { it.kotlinFile("Prefs", "package dev.patronhubdevs.authenticator\nobject Prefs { fun f(c: android.content.Context) = c.getSharedPreferences(\"x\", 0) }") }
    @Test fun externalStorageIsForbidden() = expectRule("SRC-PREFS") { it.kotlinFile("Ext", "package dev.patronhubdevs.authenticator\nobject Ext { fun f(c: android.content.Context) = c.getExternalFilesDir(null) }") }
    @Test fun destructiveMigrationIsForbidden() = expectRule("SRC-DESTRUCTIVE") { it.kotlinFile("Bad", "package dev.patronhubdevs.authenticator\nobject Bad { fun f(b: androidx.room.RoomDatabase.Builder<*>) = b.fallbackToDestructiveMigration() }") }
    @Test fun networkApisAreForbidden() = expectRule("SRC-NETWORK") { it.kotlinFile("Net", "package dev.patronhubdevs.authenticator\nobject Net { fun f() = java.net.URL(\"http://example.com\").openStream() }") }
    @Test fun md5DigestIsForbidden() = expectRule("SRC-CRYPTO") { it.kotlinFile("Md5", "package dev.patronhubdevs.authenticator\nobject Md5 { fun f() = java.security.MessageDigest.getInstance(\"MD5\") }") }
    @Test fun sha1DigestIsForbidden() = expectRule("SRC-CRYPTO") { it.kotlinFile("Sha", "package dev.patronhubdevs.authenticator\nobject Sha { fun f() = java.security.MessageDigest.getInstance(\"SHA-1\") }") }
    @Test fun weakCryptoIsForbidden() = expectRule("SRC-CRYPTO") { it.kotlinFile("Weak", "package dev.patronhubdevs.authenticator\nobject Weak { fun f() = javax.crypto.Cipher.getInstance(\"AES/ECB/PKCS5Padding\") }") }

    @Test
    fun mentionsInCommentsAreNotFindings() = withMutatedCopy({ it.kotlinFile("Doc", "package dev.patronhubdevs.authenticator\n// never call fallbackToDestructiveMigration, Log.d or println(x)\n/* getSharedPreferences is banned too */\nobject Doc") }) {
        assertEquals(emptyList<Finding>(), it)
    }

    @Test fun networkLibraryDependency() = expectRule("GRADLE-DEPS") { it.edit("build.gradle.kts", "    implementation(libs.androidx.biometric)", "    implementation(libs.androidx.biometric)\n    implementation(\"com.squareup.okhttp3:okhttp:4.12.0\")") }
    @Test fun analyticsDependency() = expectRule("GRADLE-DEPS") { it.edit("build.gradle.kts", "    implementation(libs.androidx.biometric)", "    implementation(\"com.google.firebase:firebase-analytics:22.0.0\")\n    implementation(libs.androidx.biometric)") }
    @Test fun hardCodedSigningPassword() = expectRule("SIGNING-SECRET") { it.edit("build.gradle.kts", "storePassword = signingValues.getValue(\"PHD_KEYSTORE_PASSWORD\")", "storePassword = \"hunter2\"") }
    @Test fun committedKeystore() = expectRule("SIGNING-SECRET") { java.io.File(it, "release.jks").writeBytes(byteArrayOf(1, 2, 3)) }
    @Test fun debuggableRelease() = expectRule("APP-DEBUGGABLE") { it.edit("build.gradle.kts", "isDebuggable = false", "isDebuggable = true") }

    @Test
    fun unminifiedReleaseIsAWarning() = withMutatedCopy({ it.edit("build.gradle.kts", "isMinifyEnabled = true", "isMinifyEnabled = false") }) {
        assertTrue(it.any { f -> f.rule == "GRADLE-MINIFY" && f.severity == Severity.WARNING }, "$it")
    }

    @Test
    fun missingTaskAffinityIsAWarning() = withMutatedCopy({
        it.edit("src/main/AndroidManifest.xml", "        android:taskAffinity=\"\"\n", "")
    }) { assertTrue(it.any { f -> f.rule == "COMP-TASK" }, "$it") }

    // ---------------------------------------------------------------- robustness

    @Test
    fun missingOrMalformedManifestIsReportedNotThrown() {
        val tmp = Files.createTempDirectory("phd-audit").toFile()
        try {
            assertEquals("MANIFEST-PARSE", ManifestAuditor.audit(tmp).single().rule)
            File(tmp, "src/main").mkdirs()
            File(tmp, "src/main/AndroidManifest.xml").writeText("<manifest><application></manifest>")
            assertEquals("MANIFEST-PARSE", ManifestAuditor.audit(tmp).single().rule)
        } finally { tmp.deleteRecursively() }
    }

    @Test
    fun xmlEntityExpansionAndExternalEntitiesAreRefused() {
        val tmp = Files.createTempDirectory("phd-audit").toFile()
        try {
            File(tmp, "src/main").mkdirs()
            val secret = File(tmp, "secret.txt").also { it.writeText("TOP-SECRET") }
            File(tmp, "src/main/AndroidManifest.xml").writeText(
                "<?xml version=\"1.0\"?><!DOCTYPE m [<!ENTITY x SYSTEM \"file://${secret.absolutePath}\">]><manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">&x;<application/></manifest>",
            )
            val findings = ManifestAuditor.audit(tmp)
            assertEquals("MANIFEST-PARSE", findings.single().rule, "DOCTYPE must be refused (XXE)")
            assertTrue(findings.none { it.message.contains("TOP-SECRET") })
        } finally { tmp.deleteRecursively() }
    }
}
