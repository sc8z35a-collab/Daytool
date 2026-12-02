package io.github.sc8z35a.daytool.diagnostics

/**
 * Pure-Kotlin deterministic PII & secret redactor for diagnostic/crash logs (Secua Z2 L22).
 *
 * No Android framework imports so this runs directly in JVM unit tests and can be applied
 * to every write path inside [CrashRecorder].
 */
object CrashRedactor {

    private const val MAX_REDACT_INPUT_CHARS = 512 * 1024

    private val PEM_PRIVATE_KEY_REGEX = Regex(
        """-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----""",
    )
    private val AUTH_HEADER_REGEX = Regex(
        """(?i)((?:proxy-)?authorization(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?)(bearer|dpop|basic)\s+[A-Za-z0-9._~+/=-]+""",
    )
    private val SENSITIVE_HEADER_REGEX = Regex(
        """(?i)\b(x-api-key|set-cookie|cookie)((?:\\?["'])?\s*[:=]\s*)(\[REDACTED_SECRET\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\\"(?:\\\\.|[^"\\\r\n])*\\"|[^\r\n;,}]+)""",
    )
    private val TOKEN_SCHEME_REGEX = Regex(
        """(?i)\b(bearer|dpop|basic)\s+[A-Za-z0-9._~+/=-]{12,}""",
    )
    private val JWT_REGEX = Regex(
        """(?<![A-Za-z0-9-])eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}|\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,})(?![A-Za-z0-9_-])""",
    )
    private val EMAIL_REGEX = Regex(
        """\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b""",
    )
    private val SECRET_KV_REGEX = Regex(
        """(?i)\b(password|passphrase|secret|secret_key|secretkey|access_token|accesstoken|refresh_token|refreshtoken|id_token|idtoken|auth_token|authtoken|api_key|apikey|brave_api_key|braveapikey|private_key|privatekey|hmac_key|hmackey|master_key|masterkey|recovery_key|recoverykey|dpop_jkt|dpopjkt|token|client_secret|clientsecret|session_token|sessiontoken|recovery_code|recoverycode|ikm_hex|ikmhex)((?:\\?["'])?\s*[:=]\s*)(\[REDACTED_SECRET\]|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\\"(?:\\\\.|[^"\\\r\n])*\\"|[^\s,;\]}"'&]+)""",
    )
    private val LONG_HEX_REGEX = Regex(
        """\b[0-9a-fA-F]{48,}\b""",
    )
    private val PASS_VAULT_PATH_REGEX = Regex(
        """(?i)/[^\s,;\]}"']*(?:pass_vault|pass_capsules|\.bpass26|secua_z2_audit|daytool_local_enc\.sqlite)[^\s,;\]}"']*""",
    )

    private fun redactQuotedValue(rawValue: String): String = when {
        rawValue == "[REDACTED_SECRET]" -> "[REDACTED_SECRET]"
        rawValue.startsWith("\\\"") && rawValue.endsWith("\\\"") -> "\\\"[REDACTED_SECRET]\\\""
        rawValue.startsWith("\"") && rawValue.endsWith("\"") -> "\"[REDACTED_SECRET]\""
        rawValue.startsWith("'") && rawValue.endsWith("'") -> "'[REDACTED_SECRET]'"
        else -> "[REDACTED_SECRET]"
    }

    fun redact(input: String): String {
        if (input.isEmpty()) return input
        var out = if (input.length > MAX_REDACT_INPUT_CHARS) {
            var cut = MAX_REDACT_INPUT_CHARS
            if (cut > 0 && Character.isHighSurrogate(input[cut - 1])) cut--
            input.substring(0, cut) + "\n...[TRUNCATED]"
        } else {
            input
        }
        out = PEM_PRIVATE_KEY_REGEX.replace(out, "[REDACTED_PRIVATE_KEY]")
        out = AUTH_HEADER_REGEX.replace(out) { "${it.groupValues[1]}${it.groupValues[2]} [REDACTED_TOKEN]" }
        out = SENSITIVE_HEADER_REGEX.replace(out) { match ->
            "${match.groupValues[1]}${match.groupValues[2]}${redactQuotedValue(match.groupValues[3])}"
        }
        out = TOKEN_SCHEME_REGEX.replace(out) { "${it.groupValues[1]} [REDACTED_TOKEN]" }
        out = JWT_REGEX.replace(out, "[REDACTED_JWT]")
        out = EMAIL_REGEX.replace(out, "[REDACTED_EMAIL]")
        out = SECRET_KV_REGEX.replace(out) { match ->
            "${match.groupValues[1]}${match.groupValues[2]}${redactQuotedValue(match.groupValues[3])}"
        }
        out = PASS_VAULT_PATH_REGEX.replace(out, "/[REDACTED_PASS_PATH]")
        out = LONG_HEX_REGEX.replace(out, "[REDACTED_HEX]")
        return out
    }
}
