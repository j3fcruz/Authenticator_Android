package dev.patronhubdevs.authenticator.core.aegis

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.random.Random

class JsonParserTest {
    private fun bad(text: String) = assertThrows(JsonFormatException::class.java, { JsonParser.parse(text) }, text.take(40))

    @Test
    fun parsesAllValueKinds() {
        val v = JsonParser.parse(""" { "a": [1, -2, 3.5, 1e3, true, false, null, "x\"\\\/\b\f\n\r\t\u00e9\ud83d\udd11"], "b": {} } """) as Json.Obj
        val a = (v["a"] as Json.Arr).items
        assertEquals(Json.Num("1"), a[0]); assertEquals(-2L, (a[1] as Json.Num).toLongOrNull()); assertEquals(null, (a[2] as Json.Num).toLongOrNull())
        assertEquals(Json.Bool(true), a[4]); assertEquals(Json.Null, a[6])
        assertEquals("x\"\\/\b\u000C\n\r\t\u00e9\uD83D\uDD11", (a[7] as Json.Str).value)
        assertEquals(Json.Obj(emptyMap()), v["b"])
    }

    @Test
    fun rejectsMalformedAndAmbiguousInput() {
        for (t in listOf("", "{", "{\"a\":1,}", "[1,]", "{\"a\" 1}", "{\"a\":1}x", "{'a':1}", "[01]", "[1.]", "[.5]", "[1e]", "[-]", "[tru]", "\"abc", "\"a\u0001b\"",
            "\"\\x\"", "\"\\u12G4\"", "\"\\ud800\"", "\"\\udc00x\"", "{\"a\":1,\"a\":2}", "[" + "1".repeat(50) + "]", "NaN", "[Infinity]")) bad(t)
    }

    @Test
    fun nestingAndSizeAreBounded() {
        JsonParser.parse("[".repeat(JsonParser.MAX_DEPTH) + "]".repeat(JsonParser.MAX_DEPTH))
        bad("[".repeat(JsonParser.MAX_DEPTH + 2) + "]".repeat(JsonParser.MAX_DEPTH + 2))
        bad(" ".repeat(JsonParser.MAX_INPUT_CHARS + 1))
    }

    @Test
    fun errorMessagesNeverContainInput() {
        val e = assertThrows(JsonFormatException::class.java) { JsonParser.parse("{\"secret\": JBSWY3DP}") }
        assertTrue(!e.message!!.contains("JBSWY3DP"))
    }

    @Test
    fun fuzzingOnlyEverYieldsAValueOrJsonFormatException() {
        val random = Random(4)
        val alphabet = "{}[]:,\"\\ ntruefalsel0123456789.-eE+u"
        repeat(5000) {
            val t = String(CharArray(random.nextInt(0, 40)) { alphabet[random.nextInt(alphabet.length)] })
            runCatching { JsonParser.parse(t) }.exceptionOrNull()?.let { assertTrue(it is JsonFormatException, "$it for $t") }
        }
    }
}
