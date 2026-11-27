package dev.patronhubdevs.authenticator.tools.audit

import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.NodeList
import java.io.File
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

enum class Severity { ERROR, WARNING }

data class Finding(val severity: Severity, val rule: String, val message: String)

data class AuditConfig(
    /** Permissions the app may request. Anything else (notably INTERNET) is an ERROR. */
    val allowedPermissions: Set<String> = setOf(
        "android.permission.USE_BIOMETRIC",
        "android.permission.USE_FINGERPRINT", // merged in by androidx.biometric for API < 28
        "android.permission.CAMERA",          // QR scanner; must be paired with <uses-feature camera required="false"> (checked)
    ),
    /** The only components allowed to be exported (and they must be MAIN/LAUNCHER). */
    val allowedExportedComponents: Set<String> = setOf(".MainActivity"),
    val forbiddenDependencySubstrings: List<String> = listOf(
        "okhttp", "retrofit", "volley", "ktor", "firebase", "play-services", "crashlytics", "analytics", "sentry", "appcenter", "mixpanel",
        "amplitude", "segment", "facebook", "branch.io", "adjust", "appsflyer", "glide", "picasso", "coil", "apollo", "grpc", "webkit",
    ),
)

/**
 * Static security audit of the Android app *sources* (no Android SDK needed): manifest, backup/network XML resources, activity base
 * classes, forbidden API usage in Kotlin sources, and forbidden dependencies in Gradle. It audits the SOURCE manifest; the MERGED manifest
 * (library contributions) must additionally be checked after `:app:processReleaseManifest` (BLOCKED here — see BUILD_STATUS.md).
 */
object ManifestAuditor {
    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    private val REQUIRED_EXTRACTION_DOMAINS = setOf("root", "file", "database", "sharedpref", "external", "device_root", "device_file", "device_database", "device_sharedpref")
    private val REQUIRED_FULL_BACKUP_DOMAINS = setOf("root", "file", "database", "sharedpref", "external")

    fun audit(appDir: File, config: AuditConfig = AuditConfig()): List<Finding> {
        val findings = ArrayList<Finding>()
        fun add(sev: Severity, rule: String, msg: String) { findings += Finding(sev, rule, msg) }

        val main = File(appDir, "src/main")
        val manifestFile = File(main, "AndroidManifest.xml")
        val manifest = parse(manifestFile) ?: return listOf(Finding(Severity.ERROR, "MANIFEST-PARSE", "AndroidManifest.xml missing or not parseable"))
        val root = manifest.documentElement

        // ---- permissions
        for (tag in listOf("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m")) {
            for (e in elements(root.getElementsByTagName(tag))) {
                val name = attr(e, "name")
                if (name !in config.allowedPermissions) {
                    val extra = if (name == "android.permission.INTERNET") " (the app must be fully offline)" else ""
                    add(Severity.ERROR, "PERM-ALLOWLIST", "permission '$name' is not on the allow-list$extra")
                }
            }
        }

        val requested = (listOf("uses-permission", "uses-permission-sdk-23").flatMap { elements(root.getElementsByTagName(it)) }).mapNotNull { attr(it, "name") }.toSet()
        if ("android.permission.CAMERA" in requested) {
            val cameraFeature = elements(root.getElementsByTagName("uses-feature")).firstOrNull { attr(it, "name") == "android.hardware.camera" }
            if (cameraFeature == null || attr(cameraFeature, "required") != "false") add(Severity.ERROR, "PERM-CAMERA-FEATURE", "CAMERA requires <uses-feature android:name=\"android.hardware.camera\" android:required=\"false\"/>")
        }

        val app = elements(root.getElementsByTagName("application")).firstOrNull()
        if (app == null) { add(Severity.ERROR, "MANIFEST-PARSE", "no <application>"); return findings }

        // ---- application flags
        if (attr(app, "allowBackup") != "false") add(Severity.ERROR, "APP-BACKUP", "android:allowBackup must be \"false\"")
        if (attr(app, "debuggable") == "true") add(Severity.ERROR, "APP-DEBUGGABLE", "android:debuggable=\"true\" must not be set in the manifest")
        if (attr(app, "usesCleartextTraffic") != "false") add(Severity.ERROR, "APP-CLEARTEXT", "android:usesCleartextTraffic must be \"false\"")
        if (attr(app, "requestLegacyExternalStorage") == "true") add(Severity.ERROR, "APP-STORAGE", "legacy external storage must not be requested")

        checkExtractionRules(main, attr(app, "dataExtractionRules"), ::add)
        checkFullBackup(main, attr(app, "fullBackupContent"), ::add)
        checkNetworkConfig(main, attr(app, "networkSecurityConfig"), ::add)

        // ---- components
        val appAffinity = app.hasAttributeNS(ANDROID_NS, "taskAffinity")
        val activityNames = ArrayList<String>()
        for (tag in listOf("activity", "activity-alias", "service", "receiver", "provider")) {
            for (c in elements(app.getElementsByTagName(tag))) {
                val name = attr(c, "name") ?: "?"
                val exported = attr(c, "exported")
                val filters = elements(c.getElementsByTagName("intent-filter"))
                if (filters.isNotEmpty() && exported == null) add(Severity.ERROR, "COMP-EXPORT", "$tag $name has an intent-filter but no explicit android:exported")
                if (exported == "true") {
                    val allowed = name in config.allowedExportedComponents && tag == "activity" && filters.any { f -> isLauncherFilter(f) }
                    if (!allowed) add(Severity.ERROR, "COMP-EXPORT", "$tag $name is exported but is not the allow-listed launcher activity")
                }
                if (tag == "provider") {
                    add(Severity.WARNING, "COMP-PROVIDER", "content provider $name present: the app is designed to have none")
                    if (attr(c, "grantUriPermissions") == "true") add(Severity.ERROR, "COMP-EXPORT", "provider $name grants URI permissions")
                }
                if (tag == "activity") {
                    activityNames += name
                    if (!appAffinity && attr(c, "taskAffinity") == null) add(Severity.WARNING, "COMP-TASK", "activity $name does not clear taskAffinity (task hijacking hardening)")
                }
            }
        }
        for (e in elements(root.getElementsByTagName("queries"))) add(Severity.WARNING, "MANIFEST-QUERIES", "<queries> present (package visibility): ${e.tagName}")

        // ---- activities must extend SecureActivity (FLAG_SECURE everywhere)
        val sources = main.walkTopDown().filter { it.isFile && (it.extension == "kt" || it.extension == "java") }.toList()
        val stripped = sources.associateWith { stripComments(it.readText()) }
        val pkg = attr(root, "package")
        for (name in activityNames) {
            val simple = name.substringAfterLast('.')
            val declaration = stripped.values.firstNotNullOfOrNull { Regex("""class\s+$simple\b[^{]*?:\s*([^{]*)""").find(it)?.groupValues?.get(1) }
            if (declaration == null) add(Severity.ERROR, "COMP-SECURE", "source of activity $name ($pkg) not found, cannot verify SecureActivity")
            else if (!Regex("""\bSecureActivity\b""").containsMatchIn(declaration)) add(Severity.ERROR, "COMP-SECURE", "activity $name does not extend SecureActivity (FLAG_SECURE)")
        }
        val secureActivity = stripped.entries.firstOrNull { Regex("""class\s+SecureActivity\b""").containsMatchIn(it.value) }
        // FLAG_SECURE must be the FIRST statement of onCreate (before any window content exists), not merely mentioned somewhere.
        val setsFlagFirst = secureActivity != null && Regex("""override\s+fun\s+onCreate\([^)]*\)\s*\{\s*window\.setFlags\(\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*,\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*\)""").containsMatchIn(secureActivity.value)
        if (!setsFlagFirst) add(Severity.ERROR, "SRC-SCREENSHOT", "SecureActivity missing, or onCreate does not set FLAG_SECURE as its first statement")

        // ---- forbidden API usage in sources (comments stripped first)
        val sourceRules = listOf(
            Triple("SRC-LOGGING", listOf("Log.", "println(", "print(", "Timber", "printStackTrace", "System.out", "System.err", "java.util.logging"), "logging can leak sensitive data"),
            Triple("SRC-PREFS", listOf("getSharedPreferences", "SharedPreferences", "PreferenceManager", "DataStore", "MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE", "openFileOutput", "getExternalFilesDir", "getExternalStorage", "createTempFile", "externalCacheDir"), "persisting outside the vault/state stores"),
            Triple("SRC-DESTRUCTIVE", listOf("fallbackToDestructiveMigration"), "would silently erase the encrypted vault on a schema mismatch"),
            Triple("SRC-NETWORK", listOf("java.net.URL", "HttpURLConnection", "okhttp", "java.net.Socket", "WebView", "HttpsURLConnection", "DownloadManager"), "network access in an offline app"),
            Triple("SRC-CRYPTO", listOf("\"DES", "DESede", "RC4", "AES/ECB", "AES/CBC", "\"MD5\"", "\"SHA-1\"", "\"SHA1\"", "java.util.Random", "Math.random"), "weak or non-approved primitive"),
        )
        for ((file, text) in stripped) for ((rule, tokens, why) in sourceRules) for (token in tokens) {
            if (text.contains(token)) add(Severity.ERROR, rule, "${file.name} uses '$token' ($why)")
        }

        // ---- F-01: system pickers leave the app; they may only be launched by the root ExternalPickerHost (lock grace + recreation-safe results)
        val pickerContracts = listOf("CreateDocument(", "OpenDocument(", "OpenMultipleDocuments(", "GetContent(", "PickVisualMedia(", "OpenDocumentTree(")
        for ((file, text) in stripped) if (file.name != "ExternalPickers.kt") for (token in pickerContracts) {
            if (text.contains("ActivityResultContracts.$token")) add(Severity.ERROR, "SRC-PICKER", "${file.name} launches a system picker directly ('$token'); use AppContainer.launchPicker")
        }

        // ---- Gradle
        val gradle = File(appDir, "build.gradle.kts")
        if (gradle.exists()) {
            val text = stripComments(gradle.readText())
            for (bad in config.forbiddenDependencySubstrings) {
                val inDeps = Regex("""(implementation|api|ksp|kapt|compileOnly|runtimeOnly|androidTestImplementation|testImplementation)\s*\([^)]*${Regex.escape(bad)}""", RegexOption.IGNORE_CASE)
                if (inDeps.containsMatchIn(text)) add(Severity.ERROR, "GRADLE-DEPS", "forbidden dependency matching '$bad'")
            }
            if (!Regex("""release\s*\{[^}]*isMinifyEnabled\s*=\s*true""", RegexOption.DOT_MATCHES_ALL).containsMatchIn(text)) add(Severity.WARNING, "GRADLE-MINIFY", "release build is not minified")
            if (Regex("""release\s*\{[^}]*isDebuggable\s*=\s*true""", RegexOption.DOT_MATCHES_ALL).containsMatchIn(text)) add(Severity.ERROR, "APP-DEBUGGABLE", "release build is debuggable")
            if (Regex("""(storePassword|keyPassword)\s*=\s*"[^"]+"""").containsMatchIn(text)) add(Severity.ERROR, "SIGNING-SECRET", "a signing password is hard-coded in build.gradle.kts")
        } else add(Severity.ERROR, "GRADLE-MISSING", "app/build.gradle.kts not found")
        appDir.walkTopDown().filter { it.isFile && it.extension.lowercase() in setOf("jks", "keystore", "p12", "pfx") }.forEach {
            add(Severity.ERROR, "SIGNING-SECRET", "key store file committed: ${it.name}")
        }
        return findings
    }

    // ------------------------------------------------------------------ helpers

    private fun checkExtractionRules(main: File, ref: String?, add: (Severity, String, String) -> Unit) {
        val doc = resource(main, ref) ?: return add(Severity.ERROR, "APP-EXTRACTION", "android:dataExtractionRules missing or its resource not found")
        for (section in listOf("cloud-backup", "device-transfer")) {
            val sec = elements(doc.getElementsByTagName(section)).firstOrNull() ?: run { add(Severity.ERROR, "APP-EXTRACTION", "<$section> section missing"); return@run null } ?: continue
            if (elements(sec.getElementsByTagName("include")).isNotEmpty()) add(Severity.ERROR, "APP-EXTRACTION", "<$section> must not <include> anything")
            val excluded = elements(sec.getElementsByTagName("exclude")).filter { (attr(it, "path") ?: ".") == "." }.mapNotNull { it.getAttribute("domain").ifEmpty { null } }.toSet()
            val missing = REQUIRED_EXTRACTION_DOMAINS - excluded
            if (missing.isNotEmpty()) add(Severity.ERROR, "APP-EXTRACTION", "<$section> does not exclude domains: ${missing.sorted()}")
        }
    }

    private fun checkFullBackup(main: File, ref: String?, add: (Severity, String, String) -> Unit) {
        val doc = resource(main, ref) ?: return add(Severity.ERROR, "APP-FULLBACKUP", "android:fullBackupContent missing or its resource not found")
        if (elements(doc.getElementsByTagName("include")).isNotEmpty()) add(Severity.ERROR, "APP-FULLBACKUP", "full-backup-content must not <include> anything")
        val excluded = elements(doc.getElementsByTagName("exclude")).filter { (attr(it, "path") ?: ".") == "." }.map { it.getAttribute("domain") }.toSet()
        val missing = REQUIRED_FULL_BACKUP_DOMAINS - excluded
        if (missing.isNotEmpty()) add(Severity.ERROR, "APP-FULLBACKUP", "full-backup-content does not exclude domains: ${missing.sorted()}")
    }

    private fun checkNetworkConfig(main: File, ref: String?, add: (Severity, String, String) -> Unit) {
        val doc = resource(main, ref) ?: return add(Severity.ERROR, "APP-CLEARTEXT", "android:networkSecurityConfig missing or its resource not found")
        val base = elements(doc.getElementsByTagName("base-config")).firstOrNull()
        if (base == null || base.getAttribute("cleartextTrafficPermitted") != "false") add(Severity.ERROR, "APP-CLEARTEXT", "<base-config cleartextTrafficPermitted=\"false\"> required")
        for (e in elements(doc.getElementsByTagName("domain-config"))) if (e.getAttribute("cleartextTrafficPermitted") == "true") add(Severity.ERROR, "APP-CLEARTEXT", "a <domain-config> permits cleartext")
        for (e in elements(doc.getElementsByTagName("certificates"))) if (e.getAttribute("src") != "system") add(Severity.ERROR, "APP-CLEARTEXT", "trust anchor '${e.getAttribute("src")}' is not the system store")
        if (elements(doc.getElementsByTagName("debug-overrides")).isNotEmpty()) add(Severity.ERROR, "APP-CLEARTEXT", "<debug-overrides> present")
    }

    private fun isLauncherFilter(filter: Element): Boolean =
        elements(filter.getElementsByTagName("action")).any { attr(it, "name") == "android.intent.action.MAIN" } &&
            elements(filter.getElementsByTagName("category")).any { attr(it, "name") == "android.intent.category.LAUNCHER" }

    private fun attr(e: Element, name: String): String? = if (e.hasAttributeNS(ANDROID_NS, name)) e.getAttributeNS(ANDROID_NS, name) else if (name == "package" && e.hasAttribute("package")) e.getAttribute("package") else null

    private fun elements(list: NodeList): List<Element> = (0 until list.length).mapNotNull { list.item(it) as? Element }

    /** `@xml/name` -> src/main/res/xml/name.xml, parsed. Null if the reference or file is missing. */
    private fun resource(main: File, ref: String?): Document? {
        if (ref == null || !ref.startsWith("@xml/")) return null
        return parse(File(main, "res/xml/${ref.removePrefix("@xml/")}.xml"))
    }

    /** XXE-safe parse: DOCTYPE declarations are refused outright. Returns null if the file is missing or invalid. */
    private fun parse(file: File): Document? = try {
        if (!file.isFile) null else DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            isXIncludeAware = false
            isExpandEntityReferences = false
        }.newDocumentBuilder().parse(file)
    } catch (_: Exception) { null }

    /** Removes // line comments and block comments (not string-aware: good enough to ignore commentary in audited sources). */
    internal fun stripComments(source: String): String =
        source.replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), "").replace(Regex("(?m)^\\s*//.*$|(?<=[;{}\\s])//[^\\n]*"), "")
}
