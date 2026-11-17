package dev.patronhubdevs.authenticator.core.qr

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import java.io.File

class QrSecurityTest {
    @Test
    fun mainSourcesNeverLogPersistOrUseTheNetwork() {
        val dir = File("src/main"); check(dir.isDirectory)
        val forbidden = listOf("println(", "print(", "printStackTrace", "System.out", "System.err", "android.util.Log", "java.io.File", "FileOutputStream", "java.net.", "SharedPreferences")
        for (file in dir.walkTopDown().filter { it.isFile && it.extension == "kt" }) {
            val text = file.readText()
            for (t in forbidden) assertFalse(text.contains(t), "${file.name} contains '$t'")
        }
    }
}
