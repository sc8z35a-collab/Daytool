package io.github.sc8z35a.daytool.mangan

import org.json.JSONArray
import org.json.JSONObject

/**
 * JNI bridge to the independent Rust core `libmangan_core.so` (Q17:A, Q23:A).
 *
 * Wire framing: `[statusByte][payloadBytes]` where status 0 = success, 1 = zero-PII error JSON.
 */
object SsManganNativeBridge {

    @Volatile
    var isAvailable: Boolean = false
        private set

    init {
        isAvailable = try {
            System.loadLibrary("mangan_core")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    @JvmStatic
    private external fun nativeInvoke(method: String, json: String, payload: ByteArray): ByteArray?

    data class NativeReply(
        val ok: Boolean,
        val bytes: ByteArray,
    ) {
        fun asJson(): JSONObject =
            if (bytes.isEmpty()) JSONObject() else JSONObject(String(bytes, Charsets.UTF_8))
    }

    fun invoke(method: String, args: JSONObject = JSONObject(), payload: ByteArray = ByteArray(0)): NativeReply {
        if (!isAvailable) {
            return NativeReply(
                ok = false,
                bytes = """{"code":"native_unavailable","reason":"libmangan_core_not_loaded"}"""
                    .toByteArray(Charsets.UTF_8),
            )
        }
        val raw = try {
            nativeInvoke(method, args.toString(), payload)
        } catch (_: Throwable) {
            return NativeReply(
                ok = false,
                bytes = """{"code":"jni_error","reason":"invoke_failed"}""".toByteArray(Charsets.UTF_8),
            )
        }
        if (raw == null || raw.isEmpty()) {
            return NativeReply(
                ok = false,
                bytes = """{"code":"empty_reply","reason":"null_response"}""".toByteArray(Charsets.UTF_8),
            )
        }
        val status = raw[0].toInt() and 0xFF
        val body = raw.copyOfRange(1, raw.size)
        return NativeReply(ok = status == 0, bytes = body)
    }

    fun checkRequest(url: String, sourceUrl: String = "", requestType: String = "document"): JSONObject? {
        val res = invoke(
            "checkRequest",
            JSONObject()
                .put("url", url)
                .put("source_url", sourceUrl)
                .put("request_type", requestType),
        )
        return if (res.ok) runCatching { res.asJson() }.getOrNull() else null
    }

    fun sanitizeAirlock(sourceUrl: String, htmlBytes: ByteArray): JSONObject? {
        val res = invoke(
            "sanitizeAirlock",
            JSONObject().put("source_url", sourceUrl),
            htmlBytes,
        )
        return if (res.ok) runCatching { res.asJson() }.getOrNull() else null
    }

    fun rerankResults(rawResults: JSONArray, uBlacklistRules: String, hideBlocked: Boolean = true): JSONObject? {
        val res = invoke(
            "rerankResults",
            JSONObject()
                .put("results", rawResults)
                .put("ublacklist_rules", uBlacklistRules)
                .put("hide_blocked", hideBlocked),
        )
        return if (res.ok) runCatching { res.asJson() }.getOrNull() else null
    }

    fun startLoopbackProxy(mode: String, proxyHost: String = "", proxyPort: Int = 0): Int? {
        val res = invoke(
            "startLoopbackProxy",
            JSONObject()
                .put("mode", mode)
                .put("proxy_host", proxyHost)
                .put("proxy_port", proxyPort),
        )
        if (!res.ok) return null
        val port = runCatching { res.asJson().optInt("port", 0) }.getOrDefault(0)
        return port.takeIf { it in 1..65535 }
    }

    fun stopProxyAndWipe() {
        if (!isAvailable) return
        runCatching { invoke("stopProxyAndWipe") }
    }

    fun proxyStats(): JSONObject? {
        val res = invoke("proxyStats")
        return if (res.ok) runCatching { res.asJson() }.getOrNull() else null
    }

    fun buildDnsQuery(host: String, aaaa: Boolean = false): ByteArray? {
        val res = invoke(
            "buildDnsQuery",
            JSONObject().put("host", host).put("aaaa", aaaa),
        )
        return if (res.ok && res.bytes.isNotEmpty()) res.bytes else null
    }

    fun parseDnsResponse(wireResponse: ByteArray): List<String> {
        val res = invoke("parseDnsResponse", JSONObject(), wireResponse)
        if (!res.ok) return emptyList()
        val arr = runCatching { res.asJson().optJSONArray("ips") }.getOrNull() ?: return emptyList()
        val out = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val ip = arr.optString(i, "")
            if (ip.isNotEmpty()) out.add(ip)
        }
        return out
    }

    fun putDohIps(host: String, ips: List<String>) {
        if (ips.isEmpty()) return
        val arr = JSONArray()
        ips.forEach(arr::put)
        runCatching {
            invoke(
                "putDohIps",
                JSONObject().put("host", host).put("ips", arr),
            )
        }
    }

    fun loadExtraFilters(rulesBytes: ByteArray): Int? {
        val res = invoke("loadExtraFilters", JSONObject(), rulesBytes)
        return if (res.ok) runCatching { res.asJson().optInt("ruleCount", 0) }.getOrNull() else null
    }

    fun loadThreatFeed(feedBytes: ByteArray): Int? {
        val res = invoke("loadThreatFeed", JSONObject(), feedBytes)
        return if (res.ok) runCatching { res.asJson().optInt("total", 0) }.getOrNull() else null
    }
}
