package dev.patronhubdevs.authenticator.core.otp

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Strict RFC 3986 percent-decoding to UTF-8. Returns null on any malformed escape or invalid UTF-8. */
internal object PercentDecoder {

    fun decode(input: String, plusAsSpace: Boolean): String? {
        if (input.indexOf('%') < 0 && !(plusAsSpace && input.indexOf('+') >= 0) && input.all { it.code < 0x80 }) {
            return input
        }
        val bytes = ByteArrayOutputStream(input.length)
        var i = 0
        while (i < input.length) {
            val c = input[i]
            when {
                c == '%' -> {
                    if (i + 2 >= input.length) return null
                    val hi = hexValue(input[i + 1])
                    val lo = hexValue(input[i + 2])
                    if (hi < 0 || lo < 0) return null
                    bytes.write((hi shl 4) or lo)
                    i += 3
                }
                c == '+' && plusAsSpace -> {
                    bytes.write(' '.code)
                    i++
                }
                c.code < 0x80 -> {
                    bytes.write(c.code)
                    i++
                }
                else -> {
                    val codePoint = input.codePointAt(i)
                    val count = Character.charCount(codePoint)
                    bytes.write(input.substring(i, i + count).toByteArray(Charsets.UTF_8))
                    i += count
                }
            }
        }
        return try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes.toByteArray()))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun hexValue(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }
}
