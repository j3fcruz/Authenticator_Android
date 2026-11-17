package dev.patronhubdevs.authenticator.core.auth

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class AuthSecurityTest {
    @Test
    fun mainSourcesNeverLogUseWeakCryptoOrTouchFilesOutsideTheStateFile() {
        val noLogging = listOf("println(", "print(", "printStackTrace", "System.out", "System.err", "java.util.logging", "android.util.Log", "SharedPreferences")
        val weak = listOf("java.util.Random", "kotlin.random.Random", "Math.random", "AES/ECB", "AES/CBC", "MD5", "SHA-1", "DES")
        val fileApis = listOf("java.io.File", "FileOutputStream", "Files.", "java.nio.file")
        for (file in mainSources()) {
            val text = file.readText()
            for (t in noLogging) assertFalse(text.contains(t), "${file.name} contains '$t'")
            for (t in weak.filter { it != "DES" }) assertFalse(text.contains(t), "${file.name} contains '$t'")
            if (file.name != "EncryptedStateFile.kt") for (t in fileApis) assertFalse(text.contains(t), "${file.name} must not do file I/O ('$t')")
        }
    }

    @Test
    fun exceptionsAndResultsAreDetailFree() {
        for (message in listOf(DeviceKeyInvalidatedException().message, StateUnreadableException().message, AuthStateFormatException().message)) {
            assertFalse(message.orEmpty().any { it.isDigit() }, "no data in messages: $message")
        }
        assertFalse(UnlockResult.WrongPin(5).toString().contains("246810"))
    }
}
