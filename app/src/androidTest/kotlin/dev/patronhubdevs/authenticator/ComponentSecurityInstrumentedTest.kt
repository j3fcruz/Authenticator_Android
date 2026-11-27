package dev.patronhubdevs.authenticator

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Status: WRITTEN, BLOCKED (needs a device/emulator). Verifies the INSTALLED (merged) package, which the source-manifest audit cannot see. */
@RunWith(AndroidJUnit4::class)
class ComponentSecurityInstrumentedTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val pkg = context.packageName

    @Suppress("DEPRECATION")
    private val info = context.packageManager.getPackageInfo(
        pkg, PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or PackageManager.GET_PERMISSIONS,
    )

    @Test
    fun onlyTheLauncherActivityIsExported() {
        val exportedActivities = info.activities.orEmpty().filter { it.exported }.map { it.name }
        assertEquals(listOf("$pkg.MainActivity"), exportedActivities.filter { it.startsWith(pkg) })
        // F-08: checked against the INSTALLED (merged) manifest. The app's own components are never exported; a library component may be
        // exported only if callers need a signature-level permission (e.g. androidx.profileinstaller.ProfileInstallReceiver with DUMP).
        fun guardedBySignaturePermission(permission: String?): Boolean {
            if (permission == null) return false
            val p = runCatching { context.packageManager.getPermissionInfo(permission, 0) }.getOrNull() ?: return false
            @Suppress("DEPRECATION") val base = p.protectionLevel and android.content.pm.PermissionInfo.PROTECTION_MASK_BASE
            return base == android.content.pm.PermissionInfo.PROTECTION_SIGNATURE
        }
        val exported = info.services.orEmpty().filter { it.exported }.map { it.name to it.permission } +
            info.receivers.orEmpty().filter { it.exported }.map { it.name to it.permission } +
            info.providers.orEmpty().filter { it.exported }.map { it.name to (it.readPermission ?: it.permission) }
        assertTrue("the app's own services/receivers/providers are never exported", exported.none { it.first.startsWith(pkg) })
        val unguarded = exported.filterNot { guardedBySignaturePermission(it.second) }
        assertTrue("exported library components without a signature permission: $unguarded", unguarded.isEmpty())
    }

    @Test
    fun noInternetOrOtherUnnecessaryPermissions() {
        val requested = info.requestedPermissions.orEmpty().toSet()
        assertFalse(requested.contains("android.permission.INTERNET"))
        assertFalse(requested.contains("android.permission.ACCESS_NETWORK_STATE"))
        assertEquals(PackageManager.PERMISSION_DENIED, context.checkSelfPermission("android.permission.INTERNET"))
        val allowed = setOf("android.permission.USE_BIOMETRIC", "android.permission.USE_FINGERPRINT", "android.permission.CAMERA")
        val unexpected = requested.filterNot { it in allowed || it.startsWith("$pkg.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION") }
        assertEquals("merged manifest requests unexpected permissions: $unexpected", emptyList<String>(), unexpected)
    }

    @Test
    fun backupIsDisabledForTheInstalledApplication() {
        assertEquals("FLAG_ALLOW_BACKUP must be off", 0, context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
    }

    @Test
    fun dataExtractionAndBackupRulesExcludeEveryDomain() {
        for (resName in listOf("data_extraction_rules", "backup_rules")) {
            val id = context.resources.getIdentifier(resName, "xml", pkg)
            assertTrue("$resName must exist", id != 0)
            val parser = context.resources.getXml(id)
            var excludes = 0
            var includes = 0
            while (parser.eventType != android.content.res.XmlResourceParser.END_DOCUMENT) {
                if (parser.eventType == android.content.res.XmlResourceParser.START_TAG) {
                    if (parser.name == "exclude") excludes++
                    if (parser.name == "include") includes++
                }
                parser.next()
            }
            assertEquals("$resName must not include anything", 0, includes)
            assertTrue("$resName must exclude domains (found $excludes)", excludes >= 5)
        }
    }

    // ---- unauthorized component access: everything except the launcher must be unreachable from another app (this test app has a different UID)

    @Test
    fun nonExistentOrInternalComponentsCannotBeStarted() {
        val application = Intent().setComponent(ComponentName(pkg, "$pkg.PhdApplication")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        assertTrue("Application class is not a component", runCatching { context.startActivity(application) }.isFailure)
        val service = Intent().setComponent(ComponentName(pkg, "$pkg.AnyService"))
        assertNull("no such service exists", runCatching { context.startService(service) }.getOrNull())
        val resolver = context.contentResolver
        for (uri in listOf("content://$pkg.provider/vault", "content://$pkg.fileprovider/files", "content://$pkg/vault")) {
            val cursor = runCatching { resolver.query(Uri.parse(uri), null, null, null, null) }.getOrNull()
            assertNull("no content provider may answer for $uri", cursor)
        }
    }

    @Test
    fun noImplicitIntentResolvesToTheApplicationExceptTheLauncher() {
        val pm = context.packageManager
        for (action in listOf(Intent.ACTION_VIEW, Intent.ACTION_SEND, Intent.ACTION_SENDTO, Intent.ACTION_EDIT, Intent.ACTION_PICK, Intent.ACTION_SEARCH)) {
            val resolved = pm.queryIntentActivities(Intent(action).setPackage(pkg), 0)
            assertTrue("$action must not resolve to the app", resolved.isEmpty())
        }
        assertEquals(1, pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(pkg), 0).size)
    }
}
