package io.github.sc8z35a.daytool.cashdrive

/**
 * Minimal, strict, pure-Kotlin RFC 8259 JSON serializer and bounded parser for
 * Cash Drive security-critical policies (`CashDriveGatePolicy`,
 * `CashDriveFailureCapsulePolicy`, `CashDriveSnapshotCodec`).
 *
 * Advantages over `android.jar` `org.json`:
 * - Works identically on Android runtime and pure JVM unit tests with zero external deps.
 * - Enforces strict nesting depth (<= 8) and rejects trailing garbage / unquoted keys.
 * - Produces deterministic escaped UTF-8 strings.
 */
internal object CashDriveJson {

    private const val MAX_DEPTH = 8

    fun escapeString(s: String): String {
        val sb = StringBuilder(s.length + 2)
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u%04x".format(ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    @Suppress("UNCHECKED_CAST")
    fun parseObject(raw: String): Map<String, Any?> {
        val p = Parser(raw)
        val v = p.parseValue(0)
        p.skipWs()
        if (!p.isEof()) throw IllegalArgumentException("Trailing JSON content")
        return v as? Map<String, Any?> ?: throw IllegalArgumentException("Root must be JSON object")
    }

    private class Parser(private val s: String) {
        private var pos = 0

        fun isEof(): Boolean = pos >= s.length

        fun skipWs() {
            while (pos < s.length && s[pos] in charArrayOf(' ', '\t', '\r', '\n')) {
                pos++
            }
        }

        fun parseValue(depth: Int): Any? {
            if (depth > MAX_DEPTH) throw IllegalArgumentException("JSON nesting too deep")
            skipWs()
            if (isEof()) throw IllegalArgumentException("Unexpected EOF")
            return when (s[pos]) {
                '{' -> parseObj(depth + 1)
                '[' -> parseArr(depth + 1)
                '"' -> parseStr()
                't' -> expectLiteral("true", true)
                'f' -> expectLiteral("false", false)
                'n' -> expectLiteral("null", null)
                '-', in '0'..'9' -> parseNum()
                else -> throw IllegalArgumentException("Unexpected char at $pos")
            }
        }

        private fun expectLiteral(lit: String, value: Any?): Any? {
            if (!s.startsWith(lit, pos)) throw IllegalArgumentException("Invalid literal at $pos")
            pos += lit.length
            return value
        }

        private fun parseObj(depth: Int): Map<String, Any?> {
            pos++ // '{'
            val map = linkedMapOf<String, Any?>()
            skipWs()
            if (!isEof() && s[pos] == '}') {
                pos++
                return map
            }
            while (true) {
                skipWs()
                if (isEof() || s[pos] != '"') throw IllegalArgumentException("Expected key string")
                val key = parseStr()
                skipWs()
                if (isEof() || s[pos] != ':') throw IllegalArgumentException("Expected ':'")
                pos++
                val value = parseValue(depth)
                map[key] = value
                skipWs()
                if (isEof()) throw IllegalArgumentException("Unterminated object")
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("Expected ',' or '}'")
                }
            }
        }

        private fun parseArr(depth: Int): List<Any?> {
            pos++ // '['
            val list = mutableListOf<Any?>()
            skipWs()
            if (!isEof() && s[pos] == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(parseValue(depth))
                skipWs()
                if (isEof()) throw IllegalArgumentException("Unterminated array")
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("Expected ',' or ']'")
                }
            }
        }

        private fun parseStr(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (pos >= s.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = s[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) throw IllegalArgumentException("Short unicode escape")
                                val hex = s.substring(pos, pos + 4)
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> throw IllegalArgumentException("Invalid escape \\$esc")
                        }
                    }
                    c.code < 0x20 -> throw IllegalArgumentException("Unescaped control char")
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun parseNum(): Number {
            val start = pos
            if (s[pos] == '-') pos++
            while (pos < s.length && s[pos] in '0'..'9') pos++
            var isFloat = false
            if (pos < s.length && s[pos] == '.') {
                isFloat = true
                pos++
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            val token = s.substring(start, pos)
            return if (isFloat) token.toDouble() else token.toLong()
        }
    }
}
