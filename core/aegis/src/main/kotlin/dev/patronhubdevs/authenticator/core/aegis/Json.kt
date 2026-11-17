package dev.patronhubdevs.authenticator.core.aegis

/** Minimal JSON model for importing untrusted files. */
sealed interface Json {
    data class Obj(val fields: Map<String, Json>) : Json { operator fun get(key: String): Json? = fields[key] }
    data class Arr(val items: List<Json>) : Json
    data class Str(val value: String) : Json
    /** Integers are kept exact; anything with a fraction/exponent is [Num.isInteger] = false. */
    data class Num(val text: String) : Json {
        val isInteger: Boolean get() = text.none { it == '.' || it == 'e' || it == 'E' }
        fun toLongOrNull(): Long? = if (isInteger) text.toLongOrNull() else null
    }
    data class Bool(val value: Boolean) : Json
    data object Null : Json
}

class JsonFormatException(message: String) : Exception(message)

/**
 * Strict RFC 8259 parser for untrusted input: bounded size and nesting, duplicate keys rejected (ambiguous), no trailing data, invalid escapes and
 * lone surrogates rejected. Error messages carry only a position, never content.
 */
object JsonParser {
    const val MAX_INPUT_CHARS = 32 * 1024 * 1024
    const val MAX_DEPTH = 64

    fun parse(text: String): Json {
        if (text.length > MAX_INPUT_CHARS) throw JsonFormatException("input too large")
        val p = P(text)
        p.ws()
        val v = p.value(0)
        p.ws()
        if (p.i != text.length) p.fail("trailing data")
        return v
    }

    private class P(val s: String) {
        var i = 0

        fun fail(what: String): Nothing = throw JsonFormatException("$what at offset $i")

        fun ws() { while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++ }

        fun value(depth: Int): Json {
            if (depth > MAX_DEPTH) fail("nesting too deep")
            if (i >= s.length) fail("unexpected end")
            return when (s[i]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> Json.Str(str())
                't' -> lit("true", Json.Bool(true))
                'f' -> lit("false", Json.Bool(false))
                'n' -> lit("null", Json.Null)
                else -> num()
            }
        }

        fun lit(word: String, v: Json): Json { if (!s.startsWith(word, i)) fail("invalid literal"); i += word.length; return v }

        fun obj(depth: Int): Json {
            i++; ws()
            val map = LinkedHashMap<String, Json>()
            if (i < s.length && s[i] == '}') { i++; return Json.Obj(map) }
            while (true) {
                ws(); if (i >= s.length || s[i] != '"') fail("expected key")
                val key = str()
                ws(); if (i >= s.length || s[i] != ':') fail("expected ':'")
                i++; ws()
                if (map.put(key, value(depth + 1)) != null) fail("duplicate key")
                ws()
                if (i >= s.length) fail("unexpected end")
                when (s[i]) { ',' -> i++; '}' -> { i++; return Json.Obj(map) }; else -> fail("expected ',' or '}'") }
            }
        }

        fun arr(depth: Int): Json {
            i++; ws()
            val list = ArrayList<Json>()
            if (i < s.length && s[i] == ']') { i++; return Json.Arr(list) }
            while (true) {
                ws(); list += value(depth + 1); ws()
                if (i >= s.length) fail("unexpected end")
                when (s[i]) { ',' -> i++; ']' -> { i++; return Json.Arr(list) }; else -> fail("expected ',' or ']'") }
            }
        }

        fun str(): String {
            i++
            val sb = StringBuilder()
            while (true) {
                if (i >= s.length) fail("unterminated string")
                val c = s[i++]
                when {
                    c == '"' -> break
                    c == '\\' -> {
                        if (i >= s.length) fail("bad escape")
                        when (val e = s[i++]) {
                            '"' -> sb.append('"'); '\\' -> sb.append('\\'); '/' -> sb.append('/'); 'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C'); 'n' -> sb.append('\n'); 'r' -> sb.append('\r'); 't' -> sb.append('\t')
                            'u' -> sb.append(hex4())
                            else -> { i--; fail("bad escape '${if (e.isLetterOrDigit()) e else '?'}'") }
                        }
                    }
                    c.code < 0x20 -> fail("control character in string")
                    else -> sb.append(c)
                }
            }
            // reject lone surrogates (invalid Unicode)
            var k = 0
            while (k < sb.length) {
                val ch = sb[k]
                if (Character.isHighSurrogate(ch)) { if (k + 1 >= sb.length || !Character.isLowSurrogate(sb[k + 1])) fail("lone surrogate"); k += 2; continue }
                if (Character.isLowSurrogate(ch)) fail("lone surrogate")
                k++
            }
            return sb.toString()
        }

        fun hex4(): Char {
            if (i + 4 > s.length) fail("bad unicode escape")
            var v = 0
            repeat(4) { val d = Character.digit(s[i], 16); if (d < 0 || s[i].code > 0x7F) fail("bad unicode escape"); v = v * 16 + d; i++ }
            return v.toChar()
        }

        fun num(): Json {
            val start = i
            if (i < s.length && s[i] == '-') i++
            if (i >= s.length) fail("bad number")
            if (s[i] == '0') i++ else if (s[i] in '1'..'9') { while (i < s.length && s[i] in '0'..'9') i++ } else fail("unexpected character")
            if (i < s.length && s[i] == '.') { i++; val d = i; while (i < s.length && s[i] in '0'..'9') i++; if (i == d) fail("bad number") }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) { i++; if (i < s.length && (s[i] == '+' || s[i] == '-')) i++; val d = i; while (i < s.length && s[i] in '0'..'9') i++; if (i == d) fail("bad number") }
            if (i - start > 40) fail("number too long")
            return Json.Num(s.substring(start, i))
        }
    }
}
