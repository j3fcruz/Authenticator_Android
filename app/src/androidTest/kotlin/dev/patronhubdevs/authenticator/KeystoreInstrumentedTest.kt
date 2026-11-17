package dev.patronhubdevs.authenticator

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.patronhubdevs.authenticator.core.auth.DeviceKeyInvalidatedException
import dev.patronhubdevs.authenticator.core.auth.KeyProtection
import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.security.AndroidKeystoreDeviceKeys
import dev.patronhubdevs.authenticator.core.security.KeystoreStateCipher
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.util.UUID
import javax.crypto.SecretKey

/**
 * REAL Android Keystore tests. Status in this repository's environment: WRITTEN, BLOCKED (no Android SDK, device or emulator).
 * Run: gradlew.bat :app:connectedDebugAndroidTest  (Windows)  /  ./gradlew :app:connectedDebugAndroidTest
 * The biometric-bound key requires a device with a secure lock screen; tests that need it skip themselves otherwise.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreInstrumentedTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val alias = "phd.test.biometric.${UUID.randomUUID()}"
    private val keys = AndroidKeystoreDeviceKeys(alias)
    private val stateAlias = "phd.test.state.${UUID.randomUUID()}"

    @Before
    fun requireSecureLockScreen() {
        assumeTrue("auth-bound Keystore keys need a secure lock screen", context.getSystemService(KeyguardManager::class.java).isDeviceSecure)
    }

    @After
    fun cleanUp() {
        keys.delete()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(stateAlias)
    }

    private fun keystoreKey(alias: String): SecretKey = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as SecretKey

    @Test
    fun generatedKeyExistsAndIsNonExportable() {
        assertFalse(keys.exists())
        keys.generate()
        assertTrue(keys.exists())
        val key = keystoreKey(alias)
        assertEquals("AES", key.algorithm)
        assertNull("key material must never be extractable", key.encoded)
    }

    @Test
    fun regeneratingReplacesTheKey() {
        keys.generate()
        val first = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCreationDate(alias)
        Thread.sleep(1100)
        keys.generate()
        val second = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCreationDate(alias)
        assertTrue(second.after(first))
    }

    @Test
    fun theKeyCannotBeUsedWithoutAUserAuthentication() {
        keys.generate()
        val cipher = keys.newEncryptCipher() // init succeeds; per-use authentication is enforced when the operation runs
        val failure = runCatching { cipher.doFinal(ByteArray(32)) }.exceptionOrNull()
        assertNotNull("an auth-bound key must refuse to encrypt without a successful BiometricPrompt", failure)
        assertTrue("unexpected failure type: $failure", failure is GeneralSecurityException)
    }

    @Test
    fun deletingTheKeyMakesItUnavailableAndReportsInvalidation() {
        keys.generate()
        keys.delete()
        assertFalse(keys.exists())
        assertThrows(DeviceKeyInvalidatedException::class.java) { keys.newDecryptCipher(ByteArray(12)) }
        assertThrows(DeviceKeyInvalidatedException::class.java) { keys.newEncryptCipher() }
    }

    @Test
    fun hardwareBackingIsReportedAndNotSoftwareOnRealDevices() {
        keys.generate()
        val level = keys.protection()
        assertNotNull(level)
        val emulator = Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("Emulator")
        if (!emulator) assertTrue("expected TEE or StrongBox on a physical device, got $level", level == KeyProtection.TRUSTED_ENVIRONMENT || level == KeyProtection.STRONGBOX)
    }

    // ---- device-bound state cipher (no user authentication, so it can run unattended)

    @Test
    fun stateCipherRoundTripsAndBindsAad() {
        val cipher = KeystoreStateCipher(stateAlias)
        val aad = "PHDSTATE|test".toByteArray()
        val blob = cipher.encrypt("lockout=3".toByteArray(), aad)
        assertArrayEquals("lockout=3".toByteArray(), cipher.decrypt(blob, aad))
        assertThrows(AuthenticationFailedException::class.java) { cipher.decrypt(blob, "PHDSTATE|other".toByteArray()) }
        assertEquals(-1, String(blob, Charsets.ISO_8859_1).indexOf("lockout"))
    }

    @Test
    fun stateCipherDetectsEveryTamperedByteAndSurvivesNewInstances() {
        val aad = "PHDSTATE|test".toByteArray()
        val blob = KeystoreStateCipher(stateAlias).encrypt(ByteArray(24) { it.toByte() }, aad)
        val again = KeystoreStateCipher(stateAlias) // key is found in the Keystore by alias
        for (i in blob.indices) {
            val tampered = blob.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertThrows("byte $i", AuthenticationFailedException::class.java) { again.decrypt(tampered, aad) }
        }
        assertArrayEquals(ByteArray(24) { it.toByte() }, again.decrypt(blob, aad))
        assertNull(keystoreKey(stateAlias).encoded)
    }

    @Test
    fun stateCipherFailsClosedWhenItsKeyIsGone() {
        val cipher = KeystoreStateCipher(stateAlias)
        val blob = cipher.encrypt("x".toByteArray(), "a".toByteArray())
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(stateAlias)
        assertThrows(AuthenticationFailedException::class.java) { KeystoreStateCipher(stateAlias).decrypt(blob, "a".toByteArray()) }
    }

    @Test
    fun keystoreKeysAreIndependentOfPortableBackupEncryption() {
        // Portable backups use Argon2id(password) + AES-GCM and never touch the Keystore: a backup made now opens with the password alone.
        val key = AesGcm.generateKey()
        val box = AesGcm.encrypt(key, "payload".toByteArray())
        keys.generate(); keys.delete() // device key churn has no effect on password-based material
        assertArrayEquals("payload".toByteArray(), AesGcm.decrypt(key, box.nonce, box.ciphertextAndTag))
    }
}
