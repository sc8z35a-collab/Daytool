package io.github.sc8z35a.daytool.diagnostics

/**
 * Pure-Kotlin deterministic PII & secret redactor for diagnostic/crash logs (Secua Z2 L22).
 *
 * No Android framework imports so this runs directly in JVM unit tests and can be applied
 * to every write path inside [CrashRecorder].
 */
object CrashRedactor {

    private val AUTH_HEADER_REGEX = Regex(
        """(?i)(authorization["']?\s*[:=]\s*["']?)(bearer|dpop|basic)\s+[A-Za-z0-9._~+/=-]+""",
    )
    private val TOKEN_SCHEME_REGEX = Regex(
        """(?i)\b(bearer|dpop|basic)\s+[A-Za-z0-9._~+/=-]{12,}""",
    )
    private val JWT_REGEX = Regex(
        """\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])""",
    )
    private val EMAIL_REGEX = Regex(
        """\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b""",
    )
    private val SECRET_KV_REGEX = Regex(
        """(?i)\b(password|passphrase|secret|access_token|refresh_token|id_token|api_key|brave_api_key|private_key|hmac_key|master_key|recovery_key|dpop_jkt|token|client_secret|session_token|recovery_code)((?:\\?["'])?\s*[:=]\s*)(\[REDACTED_SECRET\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\\"(?:\\\\.|[^"\\\r\n])*?\\"|[^\s,;\]}"'&]+)""",
    )
    private val LONG_HEX_REGEX = Regex(
        """\b[0-9a-fA-F]{48,}\b""",
    )
    private val PASS_VAULT_PATH_REGEX = Regex(
        """/[^\s,;\]}"']*pass_vault[^\s,;\]}"']*""",
    )

    fun redact(input: String): String {
        if (input.isEmpty()) return input
        var out = input
        out = AUTH_HEADER_REGEX.replace(out) { "${it.groupValues[1]}${it.groupValues[2]} [REDACTED_TOKEN]" }
        out = TOKEN_SCHEME_REGEX.replace(out) { "${it.groupValues[1]} [REDACTED_TOKEN]" }
        out = JWT_REGEX.replace(out, "[REDACTED_JWT]")
        out = EMAIL_REGEX.replace(out, "[REDACTED_EMAIL]")
        out = SECRET_KV_REGEX.replace(out) { match ->
            val rawValue = match.groupValues[3]
            val redactedValue = when {
                rawValue == "[REDACTED_SECRET]" -> "[REDACTED_SECRET]"
                rawValue.startsWith("\\\"") && rawValue.endsWith("\\\"") -> "\\\"[REDACTED_SECRET]\\\""
                rawValue.startsWith("\"") && rawValue.endsWith("\"") -> "\"[REDACTED_SECRET]\""
                rawValue.startsWith("'") && rawValue.endsWith("'") -> "'[REDACTED_SECRET]'"
                else -> "[REDACTED_SECRET]"
            }
            "${match.groupValues[1]}${match.groupValues[2]}$redactedValue"
        }
        out = PASS_VAULT_PATH_REGEX.replace(out, "/[REDACTED_PASS_PATH]")
        out = LONG_HEX_REGEX.replace(out, "[REDACTED_HEX]")
        return out
    }
}
