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
    companion object {
        private const val MAX_CDPAK_ARCHIVE_BYTES = 64 * 1024 * 1024 // 64 MiB
        private const val MAX_CDPAK_UNCOMPRESSED_BYTES = 128 * 1024 * 1024 // 128 MiB
        private const val MAX_CDPAK_ENTRY_BYTES = 32 * 1024 * 1024 // 32 MiB
        private const val MAX_CDPAK_ENTRIES = 4096
    }

    private var webView: WebView? = null
    private var ephemeralProfileName: String? = null
    @Volatile
    private var destroyed = false
    @Volatile
    private var verifiedFiles: Map<String, ByteArray> = emptyMap()

    private fun readBoundedStream(input: InputStream, maxBytes: Int, errCode: String): ByteArray {
        val bos = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var total = 0L
        try {
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                total += n
                if (total > maxBytes.toLong()) {
                    throw SecurityException(errCode)
                }
                bos.write(buf, 0, n)
            }
        } finally {
            buf.fill(0)
        }
        return bos.toByteArray()
    }

    private fun isSafeRelativeAssetPath(path: String): Boolean {
        if (path.isEmpty() || path.length > 512) return false
        if (path != path.trim()) return false
        if (path.any { it.code < 0x20 || it.code == 0x7F }) return false
        if (path.startsWith("/") || path.contains("..") || path.contains("\\")) {
            return false
        }
        if (path.split('/').any { it.isEmpty() || it == "." || it == ".." }) {
            return false
        }
        return true
    }

    @Volatile
    private var assetsPrepared = false

    /**
     * Loads and SHA-256 verifies the single `.cdpak` archive into the read-only memory map.
     * Safe to invoke on a background worker thread prior to [createView] on the main thread.
     */
    fun prepareAssets() {
        if (assetsPrepared) return
        loadAndVerifyCdpak()
        assetsPrepared = true
    }

    /** Loads and SHA-256 verifies the single `.cdpak` archive into read-only memory map. */
    private fun loadAndVerifyCdpak() {
        if (!CashDriveGatePolicy.isValidEntryId(entryId)) {
            throw SecurityException("CDPAK_INVALID_ENTRY_ID")
        }
        if (!isSafeRelativeAssetPath(cdpakAssetPath) || !isSafeRelativeAssetPath(entrypoint)) {
            throw SecurityException("CDPAK_UNSAFE_ASSET_PATH")
        }
        val expectedArchiveSha = expectedCdpakSha256.trim().lowercase(java.util.Locale.ROOT)
        if (expectedArchiveSha.length != 64 || !expectedArchiveSha.all { it in '0'..'9' || it in 'a'..'f' }) {
            throw SecurityException("CDPAK_INVALID_EXPECTED_SHA256")
        }
        val raw = context.assets.open("flutter_assets/$cdpakAssetPath").use { stream ->
            readBoundedStream(stream, MAX_CDPAK_ARCHIVE_BYTES, "CDPAK_ARCHIVE_TOO_LARGE")
        }
        val indexDigests = mutableMapOf<String, String>()
        val rawEntries = linkedMapOf<String, ByteArray>()
        try {
            val actualSha = sha256Hex(raw)
            if (!MessageDigest.isEqual(
                    actualSha.toByteArray(Charsets.US_ASCII),
                    expectedArchiveSha.toByteArray(Charsets.US_ASCII),
                )
            ) {
                throw SecurityException("CDPAK_SHA256_MISMATCH")
            }
            var totalUncompressed = 0L
            var entryCount = 0
            var seenIndex = false
            ZipInputStream(ByteArrayInputStream(raw)).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    entryCount++
                    if (entryCount > MAX_CDPAK_ENTRIES) {
                        throw SecurityException("CDPAK_TOO_MANY_ENTRIES")
                    }
                    if (!entry.isDirectory) {
                        val name = entry.name
                        if (!isSafeRelativeAssetPath(name)) {
                            throw SecurityException("CDPAK_UNSAFE_PATH")
                        }
                        val remaining = (MAX_CDPAK_UNCOMPRESSED_BYTES.toLong() - totalUncompressed)
                            .coerceAtMost(MAX_CDPAK_ENTRY_BYTES.toLong())
                            .toInt()
                        if (remaining < 0) {
                            throw SecurityException("CDPAK_UNCOMPRESSED_TOO_LARGE")
                        }
                        val bytes = readBoundedStream(zis, remaining, "CDPAK_ENTRY_TOO_LARGE")
                        totalUncompressed += bytes.size.toLong()
                        if (totalUncompressed > MAX_CDPAK_UNCOMPRESSED_BYTES.toLong()) {
                            throw SecurityException("CDPAK_UNCOMPRESSED_TOO_LARGE")
                        }
                        if (name == "__cdpak_index.json") {
                            if (seenIndex) {
                                throw SecurityException("CDPAK_DUPLICATE_INDEX")
                            }
                            seenIndex = true
                            val idx = JSONObject(String(bytes, Charsets.UTF_8))
                            val arr = idx.optJSONArray("files")
                            if (arr != null) {
                                for (i in 0 until arr.length()) {
                                    val f = arr.getJSONObject(i)
                                    val p = f.getString("path")
                                    if (!isSafeRelativeAssetPath(p)) {
                                        throw SecurityException("CDPAK_INDEX_UNSAFE_PATH")
                                    }
                                    val digest = f.getString("sha256").trim().lowercase(java.util.Locale.ROOT)
                                    if (digest.length != 64 || !digest.all { it in '0'..'9' || it in 'a'..'f' }) {
                                        throw SecurityException("CDPAK_INDEX_INVALID_DIGEST:$p")
                                    }
                                    if (indexDigests.put(p, digest) != null) {
                                        throw SecurityException("CDPAK_INDEX_DUPLICATE_PATH:$p")
                                    }
                                }
                            }
                        } else {
                            if (rawEntries.containsKey(name)) {
                                throw SecurityException("CDPAK_DUPLICATE_ENTRY:$name")
                            }
                            rawEntries[name] = bytes
                        }
                    }
                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }
        } finally {
            raw.fill(0)
        }
        if (indexDigests.isEmpty()) {
            throw SecurityException("CDPAK_INDEX_MISSING")
        }
        if (rawEntries.size != indexDigests.size) {
            throw SecurityException("CDPAK_INDEX_COMPLETENESS_MISMATCH")
        }
        val verified = linkedMapOf<String, ByteArray>()
        for ((path, data) in rawEntries) {
            val expected = indexDigests[path]
                ?: throw SecurityException("CDPAK_UNINDEXED_FILE:$path")
            val actualFileSha = sha256Hex(data)
            if (!MessageDigest.isEqual(
                    actualFileSha.toByteArray(Charsets.US_ASCII),
                    expected.toByteArray(Charsets.US_ASCII),
                )
            ) {
                throw SecurityException("CDPAK_FILE_DIGEST_MISMATCH:$path")
            }
            verified[path] = data
        }
        if (!verified.containsKey(entrypoint)) {
            throw SecurityException("CDPAK_ENTRYPOINT_MISSING:$entrypoint")
        }
        verifiedFiles = verified
    }

    private fun hardenServiceWorkersForProfile(profile: androidx.webkit.Profile?) {
        // Harden the ephemeral profile's own ServiceWorkerController (when MULTI_PROFILE is active)
        if (profile != null) {
            runCatching {
                val swc = profile.serviceWorkerController
                swc.serviceWorkerWebSettings.apply {
                    allowFileAccess = false
                    allowContentAccess = false
                    blockNetworkLoads = true
                    cacheMode = WebSettings.LOAD_NO_CACHE
                }
                swc.setServiceWorkerClient(object : android.webkit.ServiceWorkerClient() {
                    override fun shouldInterceptRequest(request: WebResourceRequest): WebResourceResponse =
                        forbiddenResponse()
                })
            }
        }
        // Also harden default ServiceWorkerControllerCompat for single-profile fallback
        if (WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_BASIC_USAGE)) {
            runCatching {
                val swc = androidx.webkit.ServiceWorkerControllerCompat.getInstance()
                swc.serviceWorkerWebSettings.apply {
                    if (WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_FILE_ACCESS)) {
                        allowFileAccess = false
                    }
                    if (WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_CONTENT_ACCESS)) {
                        allowContentAccess = false
                    }
                    if (WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_BLOCK_NETWORK_LOADS)) {
                        blockNetworkLoads = true
                    }
                    if (WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_CACHE_MODE)) {
                        cacheMode = WebSettings.LOAD_NO_CACHE
                    }
                }
                swc.setServiceWorkerClient(object : androidx.webkit.ServiceWorkerClientCompat() {
                    override fun shouldInterceptRequest(request: WebResourceRequest): WebResourceResponse =
                        forbiddenResponse()
                })
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    fun createView(): WebView {
        if (!assetsPrepared) {
            prepareAssets()
        }

        val wv = WebView(context)
        webView = wv

        try {
            // Novel Idea #2 (Q26:A): Ephemeral ProfileStore profile when supported; fallback wipe otherwise.
            var activeProfile: androidx.webkit.Profile? = null
            if (WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                runCatching {
                    val profName = "cd_ephemeral_${entryId}_${System.nanoTime()}"
                    WebViewCompat.setProfile(wv, profName)
                    ephemeralProfileName = profName
                    activeProfile = ProfileStore.getInstance().getProfile(profName)
                }
            }
            if (ephemeralProfileName == null) {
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
                setGeolocationEnabled(false)
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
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
            activeProfile?.let { prof ->
                runCatching {
                    prof.cookieManager.setAcceptCookie(false)
                    prof.cookieManager.setAcceptThirdPartyCookies(wv, false)
                }
            }
            hardenServiceWorkersForProfile(activeProfile)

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
                    if (destroyed) return@addWebMessageListener
                    val raw = message.data ?: return@addWebMessageListener
                    val validation = CashDriveGatePolicy.validateWebMessageRpc(
                        entryId = entryId,
                        sourceOrigin = sourceOrigin.toString(),
                        isMainFrame = isMainFrame,
                        rawJson = raw,
                    )
                    if (!validation.allowed) {
                        runCatching {
                            replyProxy.postMessage(
                                JSONObject().put("ok", false).put("error", validation.errorCode).toString(),
                            )
                        }
                        return@addWebMessageListener
                    }
                    val value = runCatching {
                        val parsed = CashDriveJson.parseObject(raw)
                        parsed["value"] as? String ?: ""
                    }.getOrNull()
                    if (value == null) {
                        runCatching {
                            replyProxy.postMessage(
                                JSONObject().put("ok", false).put("error", "INVALID_JSON").toString(),
                            )
                        }
                        return@addWebMessageListener
                    }
                    onRpcRequest(validation.method, validation.key, value) { responseJson ->
                        if (!destroyed) {
                            runCatching { replyProxy.postMessage(responseJson) }
                        }
                    }
                }
            }

            // Novel Idea #4 (Q27:A): Origin-pinned document-start rAF pacing shim (keeps strict CSP)
            val pacingScript = CashDriveFrameGovernor.buildDocumentStartPacingScript(effectiveFps)
            if (pacingScript != null && WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                WebViewCompat.addDocumentStartJavaScript(wv, pacingScript, setOf(origin))
            }

            // Fail-closed WebChromeClient: deny permissions, geolocation, file chooser, popups, and JS dialogs.
            wv.webChromeClient = object : android.webkit.WebChromeClient() {
                override fun onPermissionRequest(request: android.webkit.PermissionRequest?) {
                    runCatching { request?.deny() }
                }

                override fun onGeolocationPermissionsShowPrompt(
                    originArg: String?,
                    callback: android.webkit.GeolocationPermissions.Callback?,
                ) {
                    runCatching { callback?.invoke(originArg, false, false) }
                }

                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: android.webkit.ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?,
                ): Boolean {
                    runCatching { filePathCallback?.onReceiveValue(null) }
                    return true
                }

                override fun onCreateWindow(
                    view: WebView?,
                    isDialog: Boolean,
                    isUserGesture: Boolean,
                    resultMsg: android.os.Message?,
                ): Boolean = false

                override fun onJsAlert(
                    view: WebView?,
                    url: String?,
                    message: String?,
                    result: android.webkit.JsResult?,
                ): Boolean {
                    result?.cancel()
                    return true
                }

                override fun onJsConfirm(
                    view: WebView?,
                    url: String?,
                    message: String?,
                    result: android.webkit.JsResult?,
                ): Boolean {
                    result?.cancel()
                    return true
                }

                override fun onJsPrompt(
                    view: WebView?,
                    url: String?,
                    message: String?,
                    defaultValue: String?,
                    result: android.webkit.JsPromptResult?,
                ): Boolean {
                    result?.cancel()
                    return true
                }
            }

            wv.webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(
                    view: WebView,
                    request: WebResourceRequest,
                ): WebResourceResponse {
                    val method = request.method?.uppercase(java.util.Locale.ROOT).orEmpty()
                    if (method != "GET" && method != "HEAD") {
                        return forbiddenResponse()
                    }
                    val url = request.url?.toString().orEmpty()
                    if (!CashDriveGatePolicy.isAllowedVirtualRequest(entryId, url)) {
                        return forbiddenResponse()
                    }
                    return assetLoader.shouldInterceptRequest(request.url) ?: forbiddenResponse()
                }

                override fun shouldOverrideUrlLoading(
                    view: WebView,
                    request: WebResourceRequest,
                ): Boolean {
                    return !CashDriveGatePolicy.isAllowedVirtualRequest(entryId, request.url?.toString().orEmpty())
                }

                override fun onReceivedSslError(
                    view: WebView?,
                    handler: android.webkit.SslErrorHandler?,
                    error: android.net.http.SslError?,
                ) {
                    handler?.cancel()
                }

                override fun onReceivedHttpAuthRequest(
                    view: WebView?,
                    handler: android.webkit.HttpAuthHandler?,
                    hostArg: String?,
                    realm: String?,
                ) {
                    handler?.cancel()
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
        } catch (t: Throwable) {
            destroy()
            throw t
        }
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
        destroyed = true
        val wv = webView
        webView = null
        if (wv != null) {
            if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
                runCatching { WebViewCompat.removeWebMessageListener(wv, "cashDriveBridge") }
            }
            runCatching { wv.webChromeClient = null }
            runCatching { wv.webViewClient = WebViewClient() }
            runCatching { wv.stopLoading() }
            runCatching { wv.loadUrl("about:blank") }
            runCatching { wv.clearHistory() }
            runCatching { wv.clearCache(true) }
            runCatching { (wv.parent as? android.view.ViewGroup)?.removeView(wv) }
            runCatching { wv.removeAllViews() }
            runCatching { wv.destroy() }
        }
        val prof = ephemeralProfileName
        ephemeralProfileName = null
        if (prof != null && WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
            runCatching {
                val p = ProfileStore.getInstance().getProfile(prof)
                p?.webStorage?.deleteAllData()
                p?.cookieManager?.removeAllCookies(null)
            }
            runCatching { ProfileStore.getInstance().deleteProfile(prof) }
        } else {
            runCatching {
                WebStorage.getInstance().deleteAllData()
                CookieManager.getInstance().removeAllCookies(null)
            }
        }
        val oldFiles = verifiedFiles
        verifiedFiles = emptyMap()
        oldFiles.values.forEach { it.fill(0) }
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

    private fun mimeTypeFor(path: String): String = when (path.substringAfterLast('.', "").lowercase(java.util.Locale.ROOT)) {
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
        path.substringAfterLast('.', "").lowercase(java.util.Locale.ROOT) in setOf("html", "htm", "js", "mjs", "css", "json", "svg")

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
}
