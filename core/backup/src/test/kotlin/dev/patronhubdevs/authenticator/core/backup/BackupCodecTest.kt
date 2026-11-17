package dev.patronhubdevs.authenticator.core.backup

import dev.patronhubdevs.authenticator.core.crypto.Argon2idLimits
import dev.patronhubdevs.authenticator.core.crypto.Argon2idParams
import dev.patronhubdevs.authenticator.core.crypto.RandomSource
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.random.Random

class BackupCodecTest {

    @Test
    fun roundTrip() {
        assertSuccess(PAYLOAD, decrypt(backup()))
    }

    @Test
    fun roundTripForAssortedPayloadSizes() {
        val random = Random(9)
        for (size in listOf(0, 1, 15, 16, 17, 1000, 1_000_000)) {
            val payload = random.nextBytes(size)
            assertSuccess(payload, decrypt(backup(payload)), "size $size")
        }
    }

    @Test
    fun maximumPayloadIsAcceptedAndOneByteMoreIsRejected() {
        val max = ByteArray(BackupCodec.MAX_PAYLOAD_BYTES) { it.toByte() }
        assertSuccess(max, decrypt(backup(max)))
        assertRejects(IllegalArgumentException::class.java, "max + 1") { backup(ByteArray(BackupCodec.MAX_PAYLOAD_BYTES + 1)) }
    }

    @Test
    fun productionDefaultParametersRoundTrip() {
        val file = BackupCodec.encrypt(PAYLOAD, PASSWORD.toCharArray())
        val header = (BackupCodec.inspect(file) as BackupInspection.Valid).header
        assertEquals(Argon2idParams.DEFAULT, header.kdfParams)
        assertSuccess(PAYLOAD, BackupCodec.decrypt(file, PASSWORD.toCharArray()))
        assertNull(BackupCodec.verify(file, PASSWORD.toCharArray()))
        assertEquals(BackupError.WRONG_PASSWORD_OR_TAMPERED, BackupCodec.verify(file, "wrong-password".toCharArray()))
    }

    @Test
    fun headerIsReadableWithoutPassword() {
        val header = (BackupCodec.inspect(backup(), TEST_LIMITS) as BackupInspection.Valid).header
        assertEquals(BackupCodec.FORMAT_VERSION, header.version)
        assertEquals(TEST_PARAMS, header.kdfParams)
        assertEquals(16, header.salt.size)
        assertEquals(12, header.nonce.size)
    }

    @Test
    fun fileLayoutMatchesTheSpecification() {
        val file = backup()
        assertEquals("PHDABKUP", String(file, 0, 8, Charsets.US_ASCII))
        assertEquals(1, file[Offsets.VERSION + 1].toInt())
        assertEquals(0, file[Offsets.VERSION].toInt())
        assertEquals(1, file[Offsets.KDF_ID].toInt())
        assertEquals(0x13, file[Offsets.ARGON_VERSION].toInt())
        assertEquals(16, file[Offsets.SALT_LENGTH].toInt())
        assertEquals(1, file[Offsets.CIPHER_ID].toInt())
        assertEquals(12, file[Offsets.NONCE_LENGTH].toInt())
        assertEquals(Offsets.CIPHERTEXT + PAYLOAD.size + 16, file.size)
        val declared = ((file[Offsets.CIPHERTEXT_LENGTH].toInt() and 0xFF) shl 24) or ((file[Offsets.CIPHERTEXT_LENGTH + 1].toInt() and 0xFF) shl 16) or
            ((file[Offsets.CIPHERTEXT_LENGTH + 2].toInt() and 0xFF) shl 8) or (file[Offsets.CIPHERTEXT_LENGTH + 3].toInt() and 0xFF)
        assertEquals(PAYLOAD.size + 16, declared)
    }

    // ------------------------------------------------------------------ passwords

    @Test
    fun wrongPasswordsAreRejected() {
        val file = backup()
        for (wrong in listOf("wrong-password", "Correct-horse-battery", "correct-horse-battery ", " correct-horse-battery", "correct-horse-batter", "")) {
            assertFailure(BackupError.WRONG_PASSWORD_OR_TAMPERED, decrypt(file, wrong), "password '$wrong'")
        }
        assertSuccess(PAYLOAD, decrypt(file), "correct password still works after failures")
    }

    @Test
    fun passwordsAreNormalisedSoEquivalentUnicodeFormsMatch() {
        val file = backup(password = "p\u00e4ssword-123") // composed
        assertSuccess(PAYLOAD, decrypt(file, "pa\u0308ssword-123")) // decomposed
        assertSuccess(PAYLOAD, decrypt(backup(password = "\uFB01nal-password"), "final-password")) // ligature compatibility form
    }

    @Test
    fun passwordPolicyIsEnforcedWhenCreatingBackups() {
        assertRejects(IllegalArgumentException::class.java, "empty") { backup(password = "") }
        assertRejects(IllegalArgumentException::class.java, "7 chars") { backup(password = "1234567") }
        assertSuccess(PAYLOAD, decrypt(backup(password = "12345678"), "12345678"))
    }

    @Test
    fun unusableDecryptionPasswordsFailGracefully() {
        val file = backup()
        assertFailure(BackupError.WRONG_PASSWORD_OR_TAMPERED, BackupCodec.decrypt(file, CharArray(0), TEST_LIMITS))
        assertFailure(BackupError.WRONG_PASSWORD_OR_TAMPERED, BackupCodec.decrypt(file, charArrayOf('a', '\uD800'), TEST_LIMITS))
        assertFailure(BackupError.WRONG_PASSWORD_OR_TAMPERED, BackupCodec.decrypt(file, CharArray(5000) { 'a' }, TEST_LIMITS))
    }

    // ------------------------------------------------------------------ tamper detection

    @Test
    fun everySingleBitFlipAnywhereInTheFileIsDetected() {
        val file = backup()
        for (index in file.indices) for (bit in 0..7) {
            val tampered = file.copyOf().also { it[index] = (it[index].toInt() xor (1 shl bit)).toByte() }
            val result = decrypt(tampered)
            assertTrue(result is BackupDecryptResult.Failure, "bit flip at byte $index bit $bit was accepted: $result")
        }
    }

    @Test
    fun truncationAtEveryLengthIsRejected() {
        val file = backup()
        for (length in 0 until file.size) {
            val result = decrypt(file.copyOf(length))
            assertTrue(result is BackupDecryptResult.Failure, "truncation to $length bytes was accepted")
        }
    }

    @Test
    fun trailingDataIsRejected() {
        assertFailure(BackupError.MALFORMED, decrypt(backup() + byteArrayOf(0)))
        assertFailure(BackupError.MALFORMED, decrypt(backup() + ByteArray(100)))
    }

    @Test
    fun swappingCiphertextBetweenBackupsIsRejected() {
        val a = backup(PAYLOAD)
        val b = backup("another payload".toByteArray())
        val spliced = a.copyOf(Offsets.CIPHERTEXT) + b.copyOfRange(Offsets.CIPHERTEXT, b.size)
        assertTrue(decrypt(spliced) is BackupDecryptResult.Failure)
    }

    @Test
    fun headerSwappedFromAnotherBackupWithTheSamePasswordIsRejected() {
        val a = backup(PAYLOAD)
        val b = backup(PAYLOAD)
        // same payload/password, different salt+nonce: header of b with ciphertext of a
        val spliced = b.copyOf(Offsets.CIPHERTEXT) + a.copyOfRange(Offsets.CIPHERTEXT, a.size)
        assertTrue(decrypt(spliced) is BackupDecryptResult.Failure)
    }

    // ------------------------------------------------------------------ format validation

    @Test
    fun notABackup() {
        assertEquals(BackupInspection.Failure(BackupError.NOT_A_BACKUP), BackupCodec.inspect(ByteArray(0)))
        assertEquals(BackupInspection.Failure(BackupError.NOT_A_BACKUP), BackupCodec.inspect("PHDABKU".toByteArray()))
        assertEquals(BackupInspection.Failure(BackupError.NOT_A_BACKUP), BackupCodec.inspect(Random(1).nextBytes(500)))
        assertEquals(BackupInspection.Failure(BackupError.NOT_A_BACKUP), BackupCodec.inspect("""{"accounts":[]}""".toByteArray()))
        assertFailure(BackupError.NOT_A_BACKUP, decrypt(backup().withByte(0, 'X'.code)))
        assertFailure(BackupError.NOT_A_BACKUP, decrypt(backup().withByte(7, 0)))
    }

    @Test
    fun unsupportedVersions() {
        for (version in listOf(0, 2, 3, 255)) {
            assertFailure(BackupError.UNSUPPORTED_VERSION, decrypt(backup().withByte(Offsets.VERSION + 1, version)), "version $version")
        }
        assertFailure(BackupError.UNSUPPORTED_VERSION, decrypt(backup().withByte(Offsets.VERSION, 1)), "version 0x0101")
    }

    @Test
    fun unsupportedAlgorithmIdentifiers() {
        val file = backup()
        for (id in listOf(0, 2, 255)) {
            assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withByte(Offsets.KDF_ID, id)), "kdf $id")
            assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withByte(Offsets.CIPHER_ID, id)), "cipher $id")
        }
        for (v in listOf(0x10, 0x12, 0x14)) assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withByte(Offsets.ARGON_VERSION, v)), "argon2 version $v")
        for (n in listOf(0, 8, 11, 13, 16)) assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withByte(Offsets.NONCE_LENGTH, n)), "nonce length $n")
    }

    @Test
    fun invalidSaltLengthIsMalformed() {
        for (n in listOf(0, 1, 15, 65, 255)) assertFailure(BackupError.MALFORMED, decrypt(backup().withByte(Offsets.SALT_LENGTH, n)), "salt length $n")
    }

    @Test
    fun ciphertextLengthMustMatchTheFileExactly() {
        val file = backup()
        val actual = (PAYLOAD.size + 16).toLong()
        for (declared in listOf(0L, 15L, actual - 1, actual + 1, 0xFFFFFFFFL, 0x7FFFFFFFL, 16L * 1024 * 1024 + 17)) {
            assertFailure(BackupError.MALFORMED, decrypt(file.withInt(Offsets.CIPHERTEXT_LENGTH, declared)), "declared $declared")
        }
    }

    // ------------------------------------------------------------------ KDF parameter safety

    @Test
    fun maliciousCostParametersAreRejectedBeforeAnyKdfWork() {
        val file = backup()
        val started = System.nanoTime()
        for (value in listOf(0x7FFFFFFFL, 0xFFFFFFFFL, 0x80000000L, 1_000_000L)) {
            assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withInt(Offsets.MEMORY, value)), "memory $value")
        }
        for (value in listOf(0L, 11L, 0x7FFFFFFFL, 0xFFFFFFFFL)) {
            assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withInt(Offsets.ITERATIONS, value)), "iterations $value")
        }
        for (value in listOf(0L, 9L, 0xFFFFFFFFL)) {
            assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withInt(Offsets.PARALLELISM, value)), "parallelism $value")
        }
        assertFailure(BackupError.UNSUPPORTED_PARAMETERS, decrypt(file.withInt(Offsets.MEMORY, 8).withInt(Offsets.PARALLELISM, 2)), "m < 8p")
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue(elapsedMs < 2_000, "rejection must be immediate, took $elapsedMs ms")
    }

    @Test
    fun weakParametersAreRejectedByProductionLimits() {
        val weak = backup() // created with m=64 KiB, t=1: far below the production floor
        assertEquals(BackupInspection.Failure(BackupError.UNSUPPORTED_PARAMETERS), BackupCodec.inspect(weak))
        assertFailure(BackupError.UNSUPPORTED_PARAMETERS, BackupCodec.decrypt(weak, PASSWORD.toCharArray()))
        assertRejects(IllegalArgumentException::class.java, "encrypting below the floor") {
            BackupCodec.encrypt(PAYLOAD, PASSWORD.toCharArray(), TEST_PARAMS)
        }
    }

    @Test
    fun customLimitsAllowDeliberateOverrides() {
        val limits = Argon2idLimits(minMemoryKiB = 8, maxMemoryKiB = 256, minIterations = 1, maxIterations = 2, minParallelism = 1, maxParallelism = 2)
        val file = BackupCodec.encrypt(PAYLOAD, PASSWORD.toCharArray(), Argon2idParams(128, 2, 2), limits)
        assertSuccess(PAYLOAD, BackupCodec.decrypt(file, PASSWORD.toCharArray(), limits))
        assertFailure(BackupError.UNSUPPORTED_PARAMETERS, BackupCodec.decrypt(file, PASSWORD.toCharArray(), TEST_LIMITS.copy(maxMemoryKiB = 64)))
    }

    // ------------------------------------------------------------------ uniqueness

    @Test
    fun saltNonceAndCiphertextAreFreshForEveryBackup() {
        val salts = HashSet<String>()
        val nonces = HashSet<String>()
        val files = HashSet<String>()
        repeat(300) {
            val file = backup()
            assertTrue(salts.add(file.copyOfRange(Offsets.SALT, Offsets.SALT + 16).toHex()), "salt repeated")
            assertTrue(nonces.add(file.copyOfRange(Offsets.NONCE, Offsets.NONCE + 12).toHex()), "nonce repeated")
            assertTrue(files.add(file.toHex()), "identical backup bytes for identical input")
        }
    }

    // ------------------------------------------------------------------ independent implementation (Python)

    @Test
    fun decryptsAFileProducedByTheIndependentPythonImplementation() {
        val file = PythonFixture.FILE_HEX.hexToBytes()
        assertSuccess(PythonFixture.PAYLOAD_UTF8.toByteArray(), decrypt(file, PythonFixture.PASSWORD))
        assertFailure(BackupError.WRONG_PASSWORD_OR_TAMPERED, decrypt(file, PythonFixture.PASSWORD + "x"))
    }

    @Test
    fun producesByteIdenticalOutputToThePythonImplementationForTheSameInputs() {
        val script = ArrayDeque(listOf(PythonFixture.SALT_HEX.hexToBytes(), PythonFixture.NONCE_HEX.hexToBytes()))
        val scripted = RandomSource { size -> script.removeFirst().also { check(it.size == size) { "unexpected request for $size bytes" } } }
        val params = Argon2idParams(PythonFixture.MEMORY_KIB, PythonFixture.ITERATIONS, PythonFixture.PARALLELISM)
        val ours = BackupCodec.encrypt(PythonFixture.PAYLOAD_UTF8.toByteArray(), PythonFixture.PASSWORD.toCharArray(), params, TEST_LIMITS, scripted)
        assertEquals(PythonFixture.FILE_HEX, ours.toHex())
        assertTrue(script.isEmpty(), "salt and nonce are the only random draws")
    }

    @Test
    fun formatVersionOneIsFrozen() {
        // If this fails the on-disk format changed: bump BackupCodec.FORMAT_VERSION instead of editing the fixture.
        assertEquals(1, BackupCodec.FORMAT_VERSION)
        assertArrayEquals("PHDABKUP".toByteArray(), PythonFixture.FILE_HEX.hexToBytes().copyOf(8))
    }
}
