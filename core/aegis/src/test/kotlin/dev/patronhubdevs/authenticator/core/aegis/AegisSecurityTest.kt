package dev.patronhubdevs.authenticator.core.aegis

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import java.io.File

class AegisSecurityTest {
    @Test
    fun mainSourcesNeverLogPersistOrUseTheNetwork() {
        val forbidden = listOf("println(", "print(", "printStackTrace", "System.out", "System.err", "android.", "java.io.File", "FileOutputStream", "java.net.", "java.util.Random", "kotlin.random")
        for (f in File("src/main").walkTopDown().filter { it.isFile && it.extension == "kt" }) { val t = f.readText(); for (tok in forbidden) assertFalse(t.contains(tok), "${f.name}: $tok") }
    }
}
