package dev.patronhubdevs.authenticator.feature.onboarding

import dev.patronhubdevs.authenticator.feature.common.TextKey
import dev.patronhubdevs.authenticator.feature.settings.CredentialKind
import java.util.Locale

enum class CredentialIssue(val text: TextKey) {
    TOO_SHORT(TextKey.CREDENTIAL_TOO_SHORT), TOO_LONG(TextKey.CREDENTIAL_TOO_LONG), NOT_DIGITS(TextKey.CREDENTIAL_NOT_DIGITS),
    ALL_SAME(TextKey.CREDENTIAL_ALL_SAME), SEQUENTIAL(TextKey.CREDENTIAL_SEQUENTIAL), REPEATED_PATTERN(TextKey.CREDENTIAL_PATTERN), COMMON(TextKey.CREDENTIAL_COMMON),
}

enum class Strength { WEAK, FAIR, STRONG }

/**
 * Rules for the vault PIN / passphrase. Every issue is blocking: the vault key is derived from this secret (Argon2id), so trivially guessable
 * values are refused rather than merely flagged. A PIN is brute-forceable offline from a stolen vault file even with Argon2id; the UI therefore
 * recommends 10+ digits or a passphrase, and never labels a short PIN "strong".
 */
object CredentialPolicy {
    const val PIN_MIN = 6
    const val PIN_MAX = 16
    const val PASSPHRASE_MIN = 10
    const val PASSPHRASE_MAX = 128

    private val COMMON_PINS = setOf(
        "123456", "654321", "000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777", "888888", "999999", "121212", "123123", "112233",
        "123321", "159753", "696969", "131313", "101010", "202020", "007007", "520520", "789456", "123654", "112211", "1234567", "12345678", "123456789",
        "1234567890", "987654321", "0123456789", "147258369", "12341234", "11111111", "00000000", "1111111111", "0000000000", "1122334455",
    )
    private val COMMON_PASSPHRASES = setOf(
        "password", "password1", "password12", "password123", "passw0rd123", "qwertyuiop", "qwerty1234", "qwertyuiop1", "letmein123", "iloveyou123", "welcome123",
        "welcome1234", "admin12345", "administrator", "abcdefghij", "abc1234567", "1q2w3e4r5t", "1qaz2wsx3e", "trustno1234", "changeme123", "monkey12345", "dragon12345",
    )

    fun evaluate(kind: CredentialKind, chars: CharArray): List<CredentialIssue> {
        val issues = ArrayList<CredentialIssue>()
        val min = if (kind == CredentialKind.PIN) PIN_MIN else PASSPHRASE_MIN
        val max = if (kind == CredentialKind.PIN) PIN_MAX else PASSPHRASE_MAX
        if (chars.size < min) issues += CredentialIssue.TOO_SHORT
        if (chars.size > max) issues += CredentialIssue.TOO_LONG
        if (kind == CredentialKind.PIN && chars.any { it !in '0'..'9' }) issues += CredentialIssue.NOT_DIGITS
        if (chars.size >= 2 && chars.all { it == chars[0] }) issues += CredentialIssue.ALL_SAME
        if (chars.size >= 4 && isStep(chars)) issues += CredentialIssue.SEQUENTIAL
        if (chars.size >= 4 && isRepeatedBlock(chars)) issues += CredentialIssue.REPEATED_PATTERN
        val text = String(chars)
        val common = if (kind == CredentialKind.PIN) text in COMMON_PINS else text.lowercase(Locale.ROOT) in COMMON_PASSPHRASES
        if (common) issues += CredentialIssue.COMMON
        return issues
    }

    fun strength(kind: CredentialKind, chars: CharArray): Strength {
        if (evaluate(kind, chars).isNotEmpty()) return Strength.WEAK
        return if (kind == CredentialKind.PIN) {
            if (chars.size >= 10) Strength.STRONG else Strength.FAIR
        } else {
            val classes = listOf(chars.any { it.isLowerCase() }, chars.any { it.isUpperCase() }, chars.any { it.isDigit() }, chars.any { !it.isLetterOrDigit() }).count { it }
            when {
                chars.size >= 16 || (chars.size >= 12 && classes >= 3) -> Strength.STRONG
                chars.size >= 12 || classes >= 3 -> Strength.FAIR
                else -> Strength.WEAK
            }
        }
    }

    /** Every character is the previous one +1 or every one is the previous -1 (1234, 9876, abcd). */
    private fun isStep(c: CharArray): Boolean = (1 until c.size).all { c[it] - c[it - 1] == 1 } || (1 until c.size).all { c[it - 1] - c[it] == 1 }

    /** The whole value is one block of 2 or 3 characters repeated (121212, 123123, abab). */
    private fun isRepeatedBlock(c: CharArray): Boolean = listOf(2, 3).any { n -> c.size % n == 0 && c.size / n >= 2 && (n until c.size).all { c[it] == c[it - n] } }
}
