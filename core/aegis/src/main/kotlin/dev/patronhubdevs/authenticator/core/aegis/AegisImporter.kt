package dev.patronhubdevs.authenticator.core.aegis

import dev.patronhubdevs.authenticator.core.crypto.AesGcm
import dev.patronhubdevs.authenticator.core.crypto.AuthenticationFailedException
import dev.patronhubdevs.authenticator.core.otp.OtpAlgorithm
import dev.patronhubdevs.authenticator.core.otp.OtpParameters
import dev.patronhubdevs.authenticator.core.otp.OtpSecret
import dev.patronhubdevs.authenticator.core.otp.OtpType
import dev.patronhubdevs.authenticator.core.vault.VaultEntry
import org.bouncycastle.crypto.generators.SCrypt
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.Base64
import java.util.UUID

/** Why an Aegis file cannot be used at all (nothing is imported). */
enum class AegisFileError { NOT_AEGIS, UNSUPPORTED_VAULT_VERSION, UNSUPPORTED_CONTENT_VERSION, MALFORMED, NO_PASSWORD_SLOT, UNSUPPORTED_PARAMETERS, LEGACY_UNREPAIRED_SLOT, WRONG_PASSWORD_OR_TAMPERED, TOO_LARGE }

/** Why one record was not imported. Every such record is listed in the preview — nothing is dropped silently. */
enum class RejectReason { UNSUPPORTED_TYPE_STEAM, UNSUPPORTED_TYPE_MOTP, UNSUPPORTED_TYPE_YANDEX, UNSUPPORTED_TYPE_OTHER, INVALID_SECRET, UNSUPPORTED_ALGORITHM, UNSUPPORTED_DIGITS, INVALID_PERIOD, INVALID_COUNTER, MISSING_FIELD, INVALID_TEXT }

data class RejectedRecord(val index: Int, val issuer: String?, val name: String?, val reason: RejectReason)

/** Parsed import. [entries] own their secrets (close them if not imported). */
class AegisImport(val entries: List<VaultEntry>, val rejected: List<RejectedRecord>, val notesNotImported: Int, val iconsNotImported: Int, val contentVersion: Int) {
    override fun toString() = "AegisImport(${entries.size} entries, ${rejected.size} rejected)"
    fun close() = entries.forEach { it.parameters.secret.close() }
}

sealed interface AegisInspection {
    data object Plain : AegisInspection
    data class Encrypted(val passwordSlots: Int) : AegisInspection
    data class Invalid(val error: AegisFileError) : AegisInspection
}

sealed interface AegisResult {
    class Success(val import: AegisImport) : AegisResult { override fun toString() = "Success($import)" }
    data class Failure(val error: AegisFileError) : AegisResult
}

/**
 * Importer for Aegis Authenticator vault exports, implemented from Aegis' docs/vault.md (vault format version 1; content versions 1–3) and verified
 * against Aegis' own test fixtures (plain + encrypted, content version 1). Encrypted: scrypt(password UTF-8, salt, N, r, p) → 256-bit key unwraps the
 * master key (AES-256-GCM, slot nonce/tag) → master key decrypts the Base64 `db` (AES-256-GCM, header nonce/tag). Only password slots (type 1) can be used.
 *
 * Importing never touches the vault: callers show the preview and merge with [dev.patronhubdevs.authenticator.core.vault.VaultManager.importEntries].
 */
object AegisImporter {
    const val MAX_FILE_BYTES = 20 * 1024 * 1024
    const val MAX_ENTRIES = 100_000
    /** scrypt memory = 128·N·r bytes; capped at 128 MiB so a crafted file cannot exhaust the heap. Aegis uses N=2^15, r=8, p=1 (32 MiB). */
    private const val MAX_SCRYPT_MEMORY = 128L * 1024 * 1024
    private const val MAX_SCRYPT_P = 16

    private fun parseRoot(bytes: ByteArray): Json.Obj? {
        if (bytes.size > MAX_FILE_BYTES) return null
        val text = try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) { return null }
        return try { JsonParser.parse(text.removePrefix("\uFEFF")) as? Json.Obj } catch (_: JsonFormatException) { null }
    }

    fun inspect(bytes: ByteArray): AegisInspection {
        if (bytes.size > MAX_FILE_BYTES) return AegisInspection.Invalid(AegisFileError.TOO_LARGE)
        val root = parseRoot(bytes) ?: return AegisInspection.Invalid(AegisFileError.NOT_AEGIS)
        if (root["version"] == null || root["header"] !is Json.Obj || root["db"] == null) return AegisInspection.Invalid(AegisFileError.NOT_AEGIS)
        if ((root["version"] as? Json.Num)?.toLongOrNull() != 1L) return AegisInspection.Invalid(AegisFileError.UNSUPPORTED_VAULT_VERSION)
        val header = root["header"] as Json.Obj
        return when {
            header["slots"] == Json.Null && header["params"] == Json.Null && root["db"] is Json.Obj -> AegisInspection.Plain
            header["slots"] is Json.Arr && root["db"] is Json.Str -> {
                val n = (header["slots"] as Json.Arr).items.count { (it as? Json.Obj)?.get("type")?.let { t -> (t as? Json.Num)?.toLongOrNull() } == 1L }
                if (n == 0) AegisInspection.Invalid(AegisFileError.NO_PASSWORD_SLOT) else AegisInspection.Encrypted(n)
            }
            else -> AegisInspection.Invalid(AegisFileError.MALFORMED)
        }
    }

    /** For plain (unencrypted) exports. */
    fun importPlain(bytes: ByteArray, nowEpochSeconds: Long): AegisResult {
        if (inspect(bytes) != AegisInspection.Plain) return AegisResult.Failure((inspect(bytes) as? AegisInspection.Invalid)?.error ?: AegisFileError.MALFORMED)
        return parseContent(parseRoot(bytes)!!["db"] as Json.Obj, nowEpochSeconds)
    }

    /** For encrypted exports. Tries every password slot; the password is never normalised (Aegis uses plain UTF-8). [password] is not modified. */
    fun importEncrypted(bytes: ByteArray, password: CharArray, nowEpochSeconds: Long): AegisResult {
        when (val inspection = inspect(bytes)) {
            is AegisInspection.Encrypted -> Unit
            is AegisInspection.Invalid -> return AegisResult.Failure(inspection.error)
            AegisInspection.Plain -> return AegisResult.Failure(AegisFileError.MALFORMED)
        }
        val root = parseRoot(bytes)!!
        val header = root["header"] as Json.Obj
        val params = header["params"] as? Json.Obj ?: return AegisResult.Failure(AegisFileError.MALFORMED)
        val dbNonce = hex(params["nonce"], 12) ?: return AegisResult.Failure(AegisFileError.MALFORMED)
        val dbTag = hex(params["tag"], 16) ?: return AegisResult.Failure(AegisFileError.MALFORMED)
        val dbCipher = try { Base64.getMimeDecoder().decode((root["db"] as Json.Str).value) } catch (_: IllegalArgumentException) { return AegisResult.Failure(AegisFileError.MALFORMED) }
        val passwordBytes = utf8(password) ?: return AegisResult.Failure(AegisFileError.WRONG_PASSWORD_OR_TAMPERED)
        try {
            var sawUnrepaired = false
            var sawSupported = false
            for (slot in (header["slots"] as Json.Arr).items.mapNotNull { it as? Json.Obj }) {
                if ((slot["type"] as? Json.Num)?.toLongOrNull() != 1L) continue
                val n = (slot["n"] as? Json.Num)?.toLongOrNull(); val r = (slot["r"] as? Json.Num)?.toLongOrNull(); val p = (slot["p"] as? Json.Num)?.toLongOrNull()
                val salt = hexAny(slot["salt"]); val wrapped = hex(slot["key"], 32)
                val kp = slot["key_params"] as? Json.Obj
                val nonce = hex(kp?.get("nonce"), 12); val tag = hex(kp?.get("tag"), 16)
                if (n == null || r == null || p == null || salt == null || salt.size !in 8..64 || wrapped == null || nonce == null || tag == null) return AegisResult.Failure(AegisFileError.MALFORMED)
                if (n < 2 || n > Int.MAX_VALUE || (n and (n - 1)) != 0L || r !in 1..64 || p !in 1..MAX_SCRYPT_P || 128L * n * r > MAX_SCRYPT_MEMORY) return AegisResult.Failure(AegisFileError.UNSUPPORTED_PARAMETERS)
                sawSupported = true
                if (slot["repaired"] != Json.Bool(true)) sawUnrepaired = true
                val kek = SCrypt.generate(passwordBytes, salt, n.toInt(), r.toInt(), p.toInt(), 32)
                val master = try { AesGcm.decrypt(kek, nonce, wrapped + tag) } catch (_: AuthenticationFailedException) { null } finally { kek.fill(0) }
                if (master == null) continue
                try {
                    val plain = try { AesGcm.decrypt(master, dbNonce, dbCipher + dbTag) } catch (_: AuthenticationFailedException) { return AegisResult.Failure(AegisFileError.WRONG_PASSWORD_OR_TAMPERED) }
                    try {
                        val content = parseRoot(plain) ?: return AegisResult.Failure(AegisFileError.MALFORMED)
                        return parseContent(content, nowEpochSeconds)
                    } finally { plain.fill(0) }
                } finally { master.fill(0) }
            }
            if (!sawSupported) return AegisResult.Failure(AegisFileError.NO_PASSWORD_SLOT)
            // Very old Aegis versions derived slot keys with a since-fixed password encoding bug; such slots carry no "repaired": true.
            return AegisResult.Failure(if (sawUnrepaired) AegisFileError.LEGACY_UNREPAIRED_SLOT else AegisFileError.WRONG_PASSWORD_OR_TAMPERED)
        } finally { passwordBytes.fill(0) }
    }

    /** Vault content (versions 1–3). Each record is validated on its own; invalid records are reported, valid ones kept. */
    fun parseContent(content: Json.Obj, nowEpochSeconds: Long): AegisResult {
        val version = (content["version"] as? Json.Num)?.toLongOrNull()?.toInt() ?: return AegisResult.Failure(AegisFileError.MALFORMED)
        if (version !in 1..3) return AegisResult.Failure(AegisFileError.UNSUPPORTED_CONTENT_VERSION)
        val items = (content["entries"] as? Json.Arr)?.items ?: return AegisResult.Failure(AegisFileError.MALFORMED)
        if (items.size > MAX_ENTRIES) return AegisResult.Failure(AegisFileError.TOO_LARGE)
        val groupNames = HashMap<String, String>()
        (content["groups"] as? Json.Arr)?.items?.forEach { g -> val o = g as? Json.Obj; val id = (o?.get("uuid") as? Json.Str)?.value; val nm = (o?.get("name") as? Json.Str)?.value; if (id != null && nm != null) groupNames[id] = nm }
        val entries = ArrayList<VaultEntry>(); val rejected = ArrayList<RejectedRecord>()
        var notes = 0; var icons = 0
        items.forEachIndexed { index, item ->
            val o = item as? Json.Obj
            val issuer = (o?.get("issuer") as? Json.Str)?.value
            val name = (o?.get("name") as? Json.Str)?.value
            fun reject(reason: RejectReason) { rejected += RejectedRecord(index, issuer?.take(64), name?.take(64), reason) }
            if (o == null) { reject(RejectReason.MISSING_FIELD); return@forEachIndexed }
            val type = (o["type"] as? Json.Str)?.value?.lowercase()
            val otpType = when (type) {
                "totp" -> OtpType.TOTP; "hotp" -> OtpType.HOTP
                "steam" -> { reject(RejectReason.UNSUPPORTED_TYPE_STEAM); return@forEachIndexed }
                "motp" -> { reject(RejectReason.UNSUPPORTED_TYPE_MOTP); return@forEachIndexed }
                "yandex" -> { reject(RejectReason.UNSUPPORTED_TYPE_YANDEX); return@forEachIndexed }
                null -> { reject(RejectReason.MISSING_FIELD); return@forEachIndexed }
                else -> { reject(RejectReason.UNSUPPORTED_TYPE_OTHER); return@forEachIndexed }
            }
            val info = o["info"] as? Json.Obj ?: run { reject(RejectReason.MISSING_FIELD); return@forEachIndexed }
            val algorithm = (info["algo"] as? Json.Str)?.value?.let { OtpAlgorithm.fromUriName(it) } ?: run { reject(RejectReason.UNSUPPORTED_ALGORITHM); return@forEachIndexed }
            val digits = (info["digits"] as? Json.Num)?.toLongOrNull()
            if (digits == null || digits !in OtpParameters.MIN_DIGITS.toLong()..OtpParameters.MAX_DIGITS.toLong()) { reject(RejectReason.UNSUPPORTED_DIGITS); return@forEachIndexed }
            var period = OtpParameters.DEFAULT_PERIOD_SECONDS; var counter = 0L
            if (otpType == OtpType.TOTP) {
                val pv = (info["period"] as? Json.Num)?.toLongOrNull()
                if (pv == null || pv !in OtpParameters.MIN_PERIOD_SECONDS.toLong()..OtpParameters.MAX_PERIOD_SECONDS.toLong()) { reject(RejectReason.INVALID_PERIOD); return@forEachIndexed }
                period = pv.toInt()
            } else {
                counter = (info["counter"] as? Json.Num)?.toLongOrNull()?.takeIf { it >= 0 } ?: run { reject(RejectReason.INVALID_COUNTER); return@forEachIndexed }
            }
            val secretText = (info["secret"] as? Json.Str)?.value ?: run { reject(RejectReason.MISSING_FIELD); return@forEachIndexed }
            val account = name?.trim().orEmpty().ifEmpty { issuer?.trim().orEmpty() }
            val cleanIssuer = issuer?.trim()?.ifEmpty { null }
            val category = categoryOf(o, version, groupNames)
            if (account.isEmpty()) { reject(RejectReason.MISSING_FIELD); return@forEachIndexed }
            if (listOfNotNull(account, cleanIssuer, category).any { it.length > VaultEntry.MAX_TEXT_CHARS || unsafe(it) }) { reject(RejectReason.INVALID_TEXT); return@forEachIndexed }
            val secret = OtpSecret.fromBase32(secretText) ?: run { reject(RejectReason.INVALID_SECRET); return@forEachIndexed }
            try {
                entries += VaultEntry(UUID.randomUUID(), cleanIssuer, account, OtpParameters(otpType, secret, algorithm, digits.toInt(), period, counter),
                    favorite = o["favorite"] == Json.Bool(true), category = category, createdAtEpochSeconds = nowEpochSeconds)
            } catch (_: IllegalArgumentException) { secret.close(); reject(RejectReason.INVALID_TEXT); return@forEachIndexed }
            if ((o["note"] as? Json.Str)?.value?.isNotBlank() == true) notes++
            if (o["icon"] is Json.Str) icons++
        }
        return AegisResult.Success(AegisImport(entries, rejected, notes, icons, version))
    }

    /** v2: "group" is a name; v3: "groups" is a list of group UUIDs resolved through content.groups. The first group becomes the category. */
    private fun categoryOf(o: Json.Obj, version: Int, groups: Map<String, String>): String? = when {
        version >= 3 -> (o["groups"] as? Json.Arr)?.items?.firstNotNullOfOrNull { (it as? Json.Str)?.value?.let { id -> groups[id] } }
        else -> (o["group"] as? Json.Str)?.value
    }?.trim()?.ifEmpty { null }

    private fun unsafe(text: String) = text.any { Character.isISOControl(it) || it in '\u202A'..'\u202E' || it in '\u2066'..'\u2069' }

    private fun hex(v: Json?, size: Int): ByteArray? = hexAny(v)?.takeIf { it.size == size }

    private fun hexAny(v: Json?): ByteArray? {
        val s = (v as? Json.Str)?.value ?: return null
        if (s.length % 2 != 0 || s.length > 256) return null
        return try { ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() } } catch (_: NumberFormatException) { null }
    }

    private fun utf8(password: CharArray): ByteArray? = try {
        val bb = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(password))
        ByteArray(bb.remaining()).also { bb.get(it); if (bb.hasArray()) bb.array().fill(0) }
    } catch (_: CharacterCodingException) { null }
}
