package io.github.sc8z35a.daytool.cashdrive

import android.annotation.SuppressLint
import android.content.Context
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.RenderProcessGoneDetail
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewAssetLoader
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream

/**
 * Hardened offline WebView container running strictly inside `:cash_drive` (Q16:A, Q18:A, Q26:A, Q27:A).
 *
 * Security invariants:
 * - ZERO calls to `addJavascriptInterface` (verified by CI static test).
 * - `allowFileAccess = false`, `allowContentAccess = false`, `blockNetworkLoads = true`,
 *   `blockNetworkImage = true`, `domStorageEnabled = false`, `databaseEnabled = false`.
 * - Per-entry virtual HTTPS origin `https://<entry-id>.cashdrive.invalid/` served exclusively
 *   from SHA-256 verified `.cdpak` assets with strict CSP (`wasm-unsafe-eval` opt-in only).
 * - Origin-pinned `WebViewCompat.addWebMessageListener` (main frame + exact virtual origin).
 * - Novel Idea #2 (`Q26:A`): Ephemeral per-session `ProfileStore` profile deleted on teardown,
 *   falling back cleanly to single-profile full wipe when `MULTI_PROFILE` is unsupported.
 * - Novel Idea #4 (`Q27:A`): `WebViewCompat.addDocumentStartJavaScript` pacing shim without
 *   relaxing CSP.
 * - Mandatory `onRenderProcessGone` cleanup returning `true` without infinite auto-reload.
 */
class SandboxedWebRunner(
    private val context: Context,
    private val entryId: String,
    private val entrypoint: String,
    private val cdpakAssetPath: String,
    private val expectedCdpakSha256: String,
    private val needsWasm: Boolean,
    private val effectiveFps: Int,
    private val onRpcRequest: (method: String, key: String, value: String, reply: (String) -> Unit) -> Unit,
    private val onRendererTerminated: (didCrash: Boolean) -> Unit,
) {
    private var webView: WebView? = null
    private var ephemeralProfileName: String? = null
    private val verifiedFiles = linkedMapOf<String, ByteArray>()

    /** Loads and SHA-256 verifies the single `.cdpak` archive into read-only memory map. */
    private fun loadAndVerifyCdpak() {
        val raw = context.assets.open("flutter_assets/$cdpakAssetPath").use(InputStream::readBytes)
        val actualSha = sha256Hex(raw)
        if (!MessageDigest.isEqual(
                actualSha.toByteArray(Charsets.US_ASCII),
                expectedCdpakSha256.lowercase().toByteArray(Charsets.US_ASCII),
            )
        ) {
            throw SecurityException("CDPAK_SHA256_MISMATCH")
        }
        val indexDigests = mutableMapOf<String, String>()
        val rawEntries = linkedMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(raw)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                if (!entry.isDirectory) {
                    val name = entry.name
                    if (name.contains("..") || name.startsWith("/") || name.contains("\\")) {
                        throw SecurityException("CDPAK_UNSAFE_PATH")
                    }
                    val bytes = zis.readBytes()
                    if (name == "__cdpak_index.json") {
                        val idx = JSONObject(String(bytes, Charsets.UTF_8))
                        val arr = idx.optJSONArray("files")
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val f = arr.getJSONObject(i)
                                indexDigests[f.getString("path")] = f.getString("sha256")
                            }
                        }
                    } else {
                        rawEntries[name] = bytes
                    }
                }
                entry = zis.nextEntry
            }
        }
        for ((path, data) in rawEntries) {
            val expected = indexDigests[path]
                ?: throw SecurityException("CDPAK_UNINDEXED_FILE:$path")
            if (sha256Hex(data) != expected) {
                throw SecurityException("CDPAK_FILE_DIGEST_MISMATCH:$path")
            }
            verifiedFiles[path] = data
        }
        if (!verifiedFiles.containsKey(entrypoint)) {
            throw SecurityException("CDPAK_ENTRYPOINT_MISSING:$entrypoint")
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    fun createView(): WebView {
        loadAndVerifyCdpak()

        val wv = WebView(context)
        webView = wv

        // Novel Idea #2 (Q26:A): Ephemeral ProfileStore profile when supported; fallback wipe otherwise.
        if (WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
            runCatching {
                val profName = "cd_ephemeral_${entryId}_${System.nanoTime()}"
                WebViewCompat.setProfile(wv, profName)
                ephemeralProfileName = profName
            }
        } else {
            wipeSingleProfileState(wv)
        }

        // Strict hardened WebSettings (OWASP MASTG-KNOW-0018 / Q16:A)
        wv.settings.apply {
            javaScriptEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            @Suppress("DEPRECATION")
            allowFileAccessFromFileURLs = false
            @Suppress("DEPRECATION")
            allowUniversalAccessFromFileURLs = false
            blockNetworkLoads = true
            blockNetworkImage = true
            domStorageEnabled = false
            @Suppress("DEPRECATION")
            databaseEnabled = false
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
            cacheMode = WebSettings.LOAD_NO_CACHE
            mediaPlaybackRequiresUserGesture = false
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                safeBrowsingEnabled = false
            }
        }
        CookieManager.getInstance().setAcceptCookie(false)
        CookieManager.getInstance().setAcceptThirdPartyCookies(wv, false)

        val origin = CashDriveGatePolicy.virtualOriginFor(entryId)
        val host = CashDriveGatePolicy.virtualHostFor(entryId)
        val csp = CashDriveGatePolicy.buildStrictCsp(needsWasm)

        val assetLoader = WebViewAssetLoader.Builder()
            .setDomain(host)
            .setHttpAllowed(false)
            .addPathHandler("/") { relPath ->
                val clean = relPath.trimStart('/').ifEmpty { entrypoint }
                val bytes = verifiedFiles[clean] ?: return@addPathHandler forbiddenResponse()
                val headers = mutableMapOf(
                    "Content-Security-Policy" to csp,
                    "X-Content-Type-Options" to "nosniff",
                    "Referrer-Policy" to "no-referrer",
                    "Cache-Control" to "no-store",
                )
                if (needsWasm) {
                    headers["Cross-Origin-Opener-Policy"] = "same-origin"
                    headers["Cross-Origin-Embedder-Policy"] = "require-corp"
                }
                WebResourceResponse(
                    mimeTypeFor(clean),
                    if (isTextMime(clean)) "UTF-8" else null,
                    200,
                    "OK",
                    headers,
                    ByteArrayInputStream(bytes),
                )
            }
            .build()

        // Origin-pinned WebMessageListener JSON-RPC broker (Q16:A)
        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(
                wv,
                "cashDriveBridge",
                setOf(origin),
            ) { _, message, sourceOrigin, isMainFrame, replyProxy ->
                val raw = message.data ?: return@addWebMessageListener
                val validation = CashDriveGatePolicy.validateWebMessageRpc(
                    entryId = entryId,
                    sourceOrigin = sourceOrigin.toString(),
                    isMainFrame = isMainFrame,
                    rawJson = raw,
                )
                if (!validation.allowed) {
                    replyProxy.postMessage(
                        JSONObject().put("ok", false).put("error", validation.errorCode).toString(),
                    )
                    return@addWebMessageListener
                }
                val parsed = JSONObject(raw)
                val value = parsed.optString("value", "")
                onRpcRequest(validation.method, validation.key, value) { responseJson ->
                    runCatching { replyProxy.postMessage(responseJson) }
                }
            }
        }

        // Novel Idea #4 (Q27:A): Origin-pinned document-start rAF pacing shim (keeps strict CSP)
        val pacingScript = CashDriveFrameGovernor.buildDocumentStartPacingScript(effectiveFps)
        if (pacingScript != null && WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
            WebViewCompat.addDocumentStartJavaScript(wv, pacingScript, setOf(origin))
        }

        wv.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest,
            ): WebResourceResponse {
                val url = request.url.toString()
                if (!CashDriveGatePolicy.isAllowedVirtualRequest(entryId, url)) {
                    return forbiddenResponse()
                }
                return assetLoader.shouldInterceptRequest(request.url) ?: forbiddenResponse()
            }

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest,
            ): Boolean {
                return !CashDriveGatePolicy.isAllowedVirtualRequest(entryId, request.url.toString())
            }

            override fun onRenderProcessGone(
                view: WebView,
                detail: RenderProcessGoneDetail,
            ): Boolean {
                // Mandatory safe teardown returning true without infinite auto-reload.
                val didCrash = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                    detail.didCrash()
                } else {
                    true
                }
                destroy()
                onRendererTerminated(didCrash)
                return true
            }
        }

        wv.loadUrl("$origin/$entrypoint")
        return wv
    }

    fun onPause() {
        webView?.onPause()
        webView?.pauseTimers()
    }

    fun onResume() {
        webView?.resumeTimers()
        webView?.onResume()
    }

    fun destroy() {
        val wv = webView
        webView = null
        if (wv != null) {
            runCatching {
                wv.stopLoading()
                wv.loadUrl("about:blank")
                wv.clearHistory()
                wv.clearCache(true)
                wv.removeAllViews()
                wv.destroy()
            }
        }
        val prof = ephemeralProfileName
        ephemeralProfileName = null
        if (prof != null && WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
            runCatching { ProfileStore.getInstance().deleteProfile(prof) }
        } else {
            runCatching {
                WebStorage.getInstance().deleteAllData()
                CookieManager.getInstance().removeAllCookies(null)
            }
        }
        verifiedFiles.clear()
    }

    private fun wipeSingleProfileState(wv: WebView) {
        runCatching {
            wv.clearCache(true)
            wv.clearFormData()
            wv.clearHistory()
            WebStorage.getInstance().deleteAllData()
            CookieManager.getInstance().removeAllCookies(null)
        }
    }

    private fun forbiddenResponse(): WebResourceResponse =
        WebResourceResponse(
            "text/plain",
            "UTF-8",
            403,
            "Forbidden",
            mapOf("Cache-Control" to "no-store"),
            ByteArrayInputStream(ByteArray(0)),
        )

    private fun mimeTypeFor(path: String): String = when (path.substringAfterLast('.', "").lowercase()) {
        "html", "htm" -> "text/html"
        "js", "mjs" -> "application/javascript"
        "css" -> "text/css"
        "wasm" -> "application/wasm"
        "json" -> "application/json"
        "svg" -> "image/svg+xml"
        "png" -> "image/png"
        "jpg", "jpeg" -> "image/jpeg"
        "webp" -> "image/webp"
        "ogg" -> "audio/ogg"
        "wav" -> "audio/wav"
        "mp3" -> "audio/mpeg"
        else -> "application/octet-stream"
    }

    private fun isTextMime(path: String): Boolean =
        path.substringAfterLast('.', "").lowercase() in setOf("html", "htm", "js", "mjs", "css", "json", "svg")

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
