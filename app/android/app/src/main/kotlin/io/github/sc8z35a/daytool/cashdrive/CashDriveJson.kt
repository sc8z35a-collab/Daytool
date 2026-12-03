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
    private const val MAX_CONTAINER_ELEMENTS = 4096
    private const val MAX_JSON_CHARS = 64 * 1024 * 1024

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
                '\u2028' -> sb.append("\\u2028")
                '\u2029' -> sb.append("\\u2029")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u%04x".format(java.util.Locale.ROOT, ch.code))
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
        if (raw.length > MAX_JSON_CHARS) {
            throw IllegalArgumentException("JSON payload exceeds size limit")
        }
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
            while (pos < s.length) {
                when (s[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> break
                }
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
                if (map.size >= MAX_CONTAINER_ELEMENTS) {
                    throw IllegalArgumentException("JSON object too large")
                }
                skipWs()
                if (isEof() || s[pos] != '"') throw IllegalArgumentException("Expected key string")
                val key = parseStr()
                if (map.containsKey(key)) {
                    throw IllegalArgumentException("Duplicate JSON key")
                }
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
                if (list.size >= MAX_CONTAINER_ELEMENTS) {
                    throw IllegalArgumentException("JSON array too large")
                }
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
                                var codePoint = 0
                                for (k in 0 until 4) {
                                    val digit = Character.digit(s[pos + k], 16)
                                    if (digit < 0) throw IllegalArgumentException("Invalid unicode hex escape")
                                    codePoint = (codePoint shl 4) or digit
                                }
                                pos += 4
                                sb.append(codePoint.toChar())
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
            if (isEof() || s[pos] !in '0'..'9') {
                throw IllegalArgumentException("Invalid number at $start")
            }
            if (s[pos] == '0') {
                pos++
                if (!isEof() && s[pos] in '0'..'9') {
                    throw IllegalArgumentException("Leading zero in JSON number")
                }
            } else {
                while (pos < s.length && s[pos] in '0'..'9') pos++
            }
            var isFloat = false
            if (pos < s.length && s[pos] == '.') {
                isFloat = true
                pos++
                val fracStart = pos
                while (pos < s.length && s[pos] in '0'..'9') pos++
                if (pos == fracStart) throw IllegalArgumentException("Expected fraction digits")
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                val expStart = pos
                while (pos < s.length && s[pos] in '0'..'9') pos++
                if (pos == expStart) throw IllegalArgumentException("Expected exponent digits")
            }
            val token = s.substring(start, pos)
            return if (isFloat) {
                val d = token.toDouble()
                if (!d.isFinite()) throw IllegalArgumentException("Non-finite JSON number")
                d
            } else {
                token.toLong()
            }
        }
    }
}
