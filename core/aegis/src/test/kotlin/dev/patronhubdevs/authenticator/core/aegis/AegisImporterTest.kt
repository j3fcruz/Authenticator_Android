package dev.patronhubdevs.authenticator.core.aegis

import dev.patronhubdevs.authenticator.core.otp.Base32
import dev.patronhubdevs.authenticator.core.otp.OtpGenerator
import dev.patronhubdevs.authenticator.core.otp.OtpType
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import kotlin.random.Random

/** Fixture-based compatibility tests: the inputs were produced by Aegis itself (see src/test/resources/aegis/NOTICE.md). */
class AegisImporterTest {
    private val now = 1_800_000_000L
    private val plain = File("src/test/resources/aegis/aegis_plain.json").readBytes()
    private val encrypted = File("src/test/resources/aegis/aegis_encrypted.json").readBytes()

    private fun ok(r: AegisResult): AegisImport { assertTrue(r is AegisResult.Success, "$r"); return (r as AegisResult.Success).import }

    private fun assertMatchesAegisVectors(imp: AegisImport) {
        val rfc = AegisOracle.VECTORS.filter { it.type != "steam" }
        assertEquals(rfc.size, imp.entries.size)
        for (v in rfc) {
            val e = imp.entries.single { it.issuer == v.issuer && it.accountName == v.name }
            assertEquals(if (v.type == "totp") OtpType.TOTP else OtpType.HOTP, e.parameters.type, v.issuer)
            assertEquals(v.algorithm, e.parameters.algorithm.uriName, v.issuer); assertEquals(v.digits, e.parameters.digits, v.issuer)
            if (v.type == "totp") assertEquals(v.periodOrCounter.toInt(), e.parameters.periodSeconds, v.issuer) else assertEquals(v.periodOrCounter, e.parameters.counter, v.issuer)
            assertArrayEquals(Base32.decode(v.secretBase32), e.parameters.secret.copyBytes(), v.issuer)
            assertEquals(v.expectedCode, OtpGenerator.generate(e.parameters, AegisOracle.TOTP_TIME), "code for ${v.issuer} (Python stdlib oracle)")
            assertEquals(now, e.createdAtEpochSeconds)
        }
        val steam = imp.rejected.single()
        assertEquals(RejectReason.UNSUPPORTED_TYPE_STEAM, steam.reason); assertEquals("Boeing", steam.issuer); assertEquals("Sophia", steam.name); assertEquals(6, steam.index)
        assertEquals(7, imp.entries.size + imp.rejected.size, "every record is either imported or reported")
    }

    @Test fun plainAegisExportImportsEveryRfcAccountAndReportsTheSteamOne() = assertMatchesAegisVectors(ok(AegisImporter.importPlain(plain, now)))

    @Test fun encryptedAegisExportDecryptsWithItsPasswordAndMatches() = assertMatchesAegisVectors(ok(AegisImporter.importEncrypted(encrypted, "test".toCharArray(), now)))

    @Test
    fun inspectionRecognisesBothFixturesAndRejectsOtherFiles() {
        assertEquals(AegisInspection.Plain, AegisImporter.inspect(plain))
        assertEquals(AegisInspection.Encrypted(1), AegisImporter.inspect(encrypted))
        for (bad in listOf("PHDABKUP".toByteArray() + ByteArray(80), "{}".toByteArray(), "[1,2]".toByteArray(), ByteArray(0), "not json".toByteArray(), byteArrayOf(0xFF.toByte(), 0xFE.toByte())))
            assertEquals(AegisInspection.Invalid(AegisFileError.NOT_AEGIS), AegisImporter.inspect(bad))
        val v2 = String(plain).replaceFirst("\"version\": 1", "\"version\": 2").toByteArray()
        assertEquals(AegisInspection.Invalid(AegisFileError.UNSUPPORTED_VAULT_VERSION), AegisImporter.inspect(v2))
        assertEquals(AegisInspection.Invalid(AegisFileError.TOO_LARGE), AegisImporter.inspect(ByteArray(AegisImporter.MAX_FILE_BYTES + 1)))
    }

    @Test
    fun wrongPasswordsAreRejected() {
        for (pw in listOf("", "Test", "test ", " test", "tes", "testtest", "tëst")) {
            assertEquals(AegisResult.Failure(AegisFileError.WRONG_PASSWORD_OR_TAMPERED), AegisImporter.importEncrypted(encrypted, pw.toCharArray(), now), "password '$pw'")
        }
        val password = "test".toCharArray(); AegisImporter.importEncrypted(encrypted, password, now)
        assertArrayEquals("test".toCharArray(), password, "the caller's password array is not modified")
    }

    private fun mutateJson(transform: (String) -> String) = transform(String(encrypted)).toByteArray()

    @Test
    fun tamperingWithCiphertextKeysNoncesOrTagsIsDetected() {
        val text = String(encrypted)
        val db = Regex("\"db\": \"([^\"]+)\"").find(text)!!.groupValues[1]
        val flipped = db.toCharArray().also { val i = 40; it[i] = if (it[i] == 'A') 'B' else 'A' }.concatToString()
        val cases = mapOf(
            "db ciphertext" to text.replace(db, flipped),
            "slot key" to text.replace("491d44550430ba24", "591d44550430ba24"),
            "slot nonce" to text.replace("e9705513ba4951fa7a0608d2", "e9705513ba4951fa7a0608d3"),
            "slot tag" to text.replace("931237af257b83c693ddb8f9a7eddaf0", "931237af257b83c693ddb8f9a7eddaf1"),
            "db nonce" to text.replace("095fd13dee336fa56b4634ff", "095fd13dee336fa56b4634fe"),
            "db tag" to text.replace("5db2470edf2d12f82a89ae7f48ccd50c", "5db2470edf2d12f82a89ae7f48ccd50d"),
            "salt" to text.replace("27ea9ae53fa2f08a", "27ea9ae53fa2f08b"),
        )
        for ((what, mutated) in cases) {
            assertTrue(mutated != text, what)
            val r = AegisImporter.importEncrypted(mutated.toByteArray(), "test".toCharArray(), now)
            assertTrue(r is AegisResult.Failure, "$what accepted: $r")
        }
    }

    @Test
    fun hostileScryptParametersAreRefusedWithoutWork() {
        val started = System.nanoTime()
        for ((label, json) in listOf("N=2^30" to "\"n\": 1073741824", "N not power of two" to "\"n\": 30000", "r huge" to "\"n\": 32768, \"r\": 65536".let { "\"n\": 32768" }, "p huge" to "\"p\": 1")) {
            val mutated = when (label) {
                "r huge" -> mutateJson { it.replace("\"r\": 8", "\"r\": 1000") }
                "p huge" -> mutateJson { it.replace("\"p\": 1", "\"p\": 1000") }
                else -> mutateJson { it.replace("\"n\": 32768", json) }
            }
            assertEquals(AegisResult.Failure(AegisFileError.UNSUPPORTED_PARAMETERS), AegisImporter.importEncrypted(mutated, "test".toCharArray(), now), label)
        }
        assertTrue((System.nanoTime() - started) / 1_000_000 < 3000, "refused before deriving")
    }

    @Test
    fun biometricOnlyAndLegacyUnrepairedSlotsGetPreciseErrors() {
        assertEquals(AegisInspection.Invalid(AegisFileError.NO_PASSWORD_SLOT), AegisImporter.inspect(mutateJson { it.replace("\"type\": 1,", "\"type\": 2,") }))
        val unrepaired = mutateJson { it.replace(",\n                \"repaired\": true", "") }
        assertEquals(AegisResult.Failure(AegisFileError.LEGACY_UNREPAIRED_SLOT), AegisImporter.importEncrypted(unrepaired, "wrong".toCharArray(), now))
        assertTrue(AegisImporter.importEncrypted(unrepaired, "test".toCharArray(), now) is AegisResult.Success, "an unrepaired slot with the right password still opens")
    }

    @Test
    fun randomCorruptionNeverThrows() {
        val random = Random(17)
        repeat(60) {
            val bytes = encrypted.copyOf().also { b -> repeat(random.nextInt(1, 6)) { b[random.nextInt(b.size)] = random.nextInt(32, 127).toByte() } }
            val r = runCatching { AegisImporter.importEncrypted(bytes, "test".toCharArray(), now) }
            assertTrue(r.isSuccess, "threw ${r.exceptionOrNull()}")
        }
        repeat(300) {
            val bytes = plain.copyOf().also { b -> repeat(random.nextInt(1, 6)) { b[random.nextInt(b.size)] = random.nextInt().toByte() } }
            assertTrue(runCatching { AegisImporter.importPlain(bytes, now); AegisImporter.inspect(bytes) }.isSuccess)
        }
    }

    // ------------------------------------------------------------------ content versions 2/3 and record validation (documented format, synthetic data)

    private fun content(version: Int, entries: String, groups: String = "[]") = JsonParser.parse("""{"version": $version, "entries": [$entries], "groups": $groups}""") as Json.Obj

    private fun e(type: String = "totp", issuer: String = "Example", name: String = "alice", info: String = """{"secret":"JBSWY3DPEHPK3PXP","algo":"SHA1","digits":6,"period":30}""", extra: String = "") =
        """{"type":"$type","uuid":"00000000-0000-4000-8000-000000000000","name":"$name","issuer":"$issuer","note":"","favorite":false,"icon":null,"info":$info$extra}"""

    @Test
    fun groupsMapToCategoriesInContentVersions2And3() {
        val v2 = ok(AegisImporter.parseContent(content(2, e(extra = ""","group":"Work"""")), now))
        assertEquals("Work", v2.entries.single().category)
        val v3 = ok(AegisImporter.parseContent(content(3, e(extra = ""","groups":["g1","g2"]"""), """[{"uuid":"g1","name":"Finance"},{"uuid":"g2","name":"Other"}]"""), now))
        assertEquals("Finance", v3.entries.single().category)
        assertEquals(AegisResult.Failure(AegisFileError.UNSUPPORTED_CONTENT_VERSION), AegisImporter.parseContent(content(4, e()), now))
    }

    @Test
    fun everyInvalidRecordIsReportedWithAReasonAndValidOnesAreKept() {
        val records = listOf(
            e() to null,
            e(type = "motp") to RejectReason.UNSUPPORTED_TYPE_MOTP,
            e(type = "yandex") to RejectReason.UNSUPPORTED_TYPE_YANDEX,
            e(type = "foo") to RejectReason.UNSUPPORTED_TYPE_OTHER,
            e(info = """{"secret":"not base32!","algo":"SHA1","digits":6,"period":30}""") to RejectReason.INVALID_SECRET,
            e(info = """{"secret":"JBSWY3DPEHPK3PXQ","algo":"MD5","digits":6,"period":30}""") to RejectReason.UNSUPPORTED_ALGORITHM,
            e(info = """{"secret":"JBSWY3DPEHPK3PXR","algo":"SHA1","digits":10,"period":30}""") to RejectReason.UNSUPPORTED_DIGITS,
            e(info = """{"secret":"JBSWY3DPEHPK3PXS","algo":"SHA1","digits":6,"period":0}""") to RejectReason.INVALID_PERIOD,
            e(type = "hotp", info = """{"secret":"JBSWY3DPEHPK3PXT","algo":"SHA1","digits":6}""") to RejectReason.INVALID_COUNTER,
            e(issuer = "", name = "") to RejectReason.MISSING_FIELD,
            e(name = "a\\u202Eb", info = """{"secret":"MZXW6YTB","algo":"SHA1","digits":6,"period":30}""") to RejectReason.INVALID_TEXT,
            """{"type":"totp"}""" to RejectReason.MISSING_FIELD,
            "42" to RejectReason.MISSING_FIELD,
        )
        val imp = ok(AegisImporter.parseContent(content(1, records.joinToString(",") { it.first }), now))
        assertEquals(1, imp.entries.size)
        assertEquals(records.mapIndexedNotNull { i, r -> r.second?.let { i to it } }, imp.rejected.map { it.index to it.reason })
        assertEquals(records.size, imp.entries.size + imp.rejected.size, "nothing dropped silently")
    }

    @Test
    fun issuerOnlyRecordsUseTheIssuerAsAccountAndNotesIconsAreCounted() {
        val imp = ok(AegisImporter.parseContent(content(1, e(name = "") + "," + e(issuer = "X", name = "y", info = """{"secret":"MZXW6YTB","algo":"SHA1","digits":6,"period":30}""", extra = ""","note2":1""").replace("\"note\":\"\"", "\"note\":\"keep me\"").replace("\"icon\":null", "\"icon\":\"AAAA\"")), now))
        assertEquals("Example", imp.entries.first().accountName)
        assertEquals(1, imp.notesNotImported); assertEquals(1, imp.iconsNotImported)
    }

    @Test
    fun resultsNeverPrintSecrets() {
        val imp = ok(AegisImporter.importPlain(plain, now))
        val text = imp.toString() + AegisResult.Success(imp).toString() + imp.rejected.toString() + imp.entries.toString()
        for (v in AegisOracle.VECTORS) assertTrue(!text.contains(v.secretBase32), "leaks ${v.issuer}")
    }
}
