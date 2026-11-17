package dev.patronhubdevs.authenticator.core.otp

/**
 * RFC 4648 section 6 Base32 (the encoding used for OTP secrets).
 *
 * Decoding is deliberately tolerant of how humans copy secrets: case-insensitive, ignores spaces,
 * tabs, line breaks and `-`, and accepts missing or present `=` padding. It is strict about
 * everything that could change the decoded value: any other character, data after padding and
 * impossible lengths are rejected. Non-zero trailing bits are tolerated (Google Authenticator does
 * the same), so secrets that work elsewhere can be enrolled here.
 */
object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val DECODE_TABLE = IntArray(128) { -1 }.also { table ->
        ALPHABET.forEachIndexed { index, c ->
            table[c.code] = index
            table[c.lowercaseChar().code] = index
        }
    }

    fun encode(data: ByteArray, padding: Boolean = false): String {
        val out = StringBuilder((data.size * 8 + 4) / 5 + 8)
        var buffer = 0
        var bits = 0
        for (byte in data) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                out.append(ALPHABET[(buffer shr (bits - 5)) and 0x1F])
                bits -= 5
            }
            buffer = buffer and ((1 shl bits) - 1)
        }
        if (bits > 0) out.append(ALPHABET[(buffer shl (5 - bits)) and 0x1F])
        if (padding) while (out.length % 8 != 0) out.append('=')
        return out.toString()
    }

    /** Returns the decoded bytes, or null if [input] is not valid Base32. The caller owns (and should wipe) the result. */
    fun decode(input: CharSequence): ByteArray? {
        val scratch = ByteArray(input.length * 5 / 8 + 1)
        try {
            var outLen = 0
            var buffer = 0
            var bits = 0
            var dataChars = 0
            var padChars = 0
            for (i in input.indices) {
                val c = input[i]
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '-') continue
                if (c == '=') {
                    padChars++
                    continue
                }
                if (padChars > 0) return null // data after padding
                val value = if (c.code < DECODE_TABLE.size) DECODE_TABLE[c.code] else -1
                if (value < 0) return null
                buffer = (buffer shl 5) or value
                bits += 5
                dataChars++
                if (bits >= 8) {
                    scratch[outLen++] = (buffer shr (bits - 8)).toByte()
                    bits -= 8
                    buffer = buffer and ((1 shl bits) - 1)
                }
            }
            if (padChars > 6) return null
            when (dataChars % 8) {
                1, 3, 6 -> return null // cannot be produced by any byte string
            }
            if (padChars > 0 && (dataChars + padChars) % 8 != 0) return null
            return scratch.copyOf(outLen)
        } finally {
            scratch.fill(0)
        }
    }
}
