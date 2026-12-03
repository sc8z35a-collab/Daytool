package com.example.forge.security

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewAssetLoader
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.util.Locale

/**
 * Native Enterprise Shell for Web games / WebGL / WebGPU / WASM simulators (domain 2).
 *
 *  - The original web build is bundled 100% offline in assets/www/ and served from
 *    https://appassets.androidplatform.net via WebViewAssetLoader (never file://, never remote JS).
 *  - Subresource requests (`<script>`, `fetch`, `<img>`, `<iframe>`) to any origin outside APP_HOST
 *    (and explicitly allowlisted `allowedExternalApiOrigins`) are blocked with HTTP 403 in
 *    `shouldInterceptRequest` AND constrained by a strict `Content-Security-Policy` header.
 *  - JS ⇄ Kotlin only through WebMessageListener restricted to the app origin (no addJavascriptInterface).
 *  - COOP/COEP headers enable SharedArrayBuffer / WASM threads; explicit MIME types cover
 *    `.wasm`, `.mjs`, `.glb`, `.ktx2`, `.wgsl`, fonts, and media.
 *  - Range request limitation: `WebViewAssetLoader.AssetsPathHandler` does not synthesize HTTP 206
 *    byte-range responses. For large seekable audio/video streams, decode via Web Audio / Media3.
 *  - Gameplay screens stay screenshot/recording friendly (no FLAG_SECURE). Call setSensitive(true)
 *    only around sign-in / payment overlays.
 */
open class NativeAssetShellActivity : ComponentActivity() {

    companion object {
        const val APP_HOST = "appassets.androidplatform.net"
        const val APP_ORIGIN = "https://$APP_HOST"
        const val ENTRY_URL = "$APP_ORIGIN/assets/www/index.html"

        private const val MAX_BRIDGE_MESSAGE_CHARS = 64 * 1024
        private val SAFE_HOST_RE = Regex("^[a-z0-9.-]+$")

        private val MIME_BY_EXT = mapOf(
            "html" to "text/html",
            "htm" to "text/html",
            "js" to "text/javascript",
            "mjs" to "text/javascript",
            "cjs" to "text/javascript",
            "css" to "text/css",
            "json" to "application/json",
            "wasm" to "application/wasm",
            "svg" to "image/svg+xml",
            "png" to "image/png",
            "jpg" to "image/jpeg",
            "jpeg" to "image/jpeg",
            "webp" to "image/webp",
            "ktx2" to "image/ktx2",
            "glb" to "model/gltf-binary",
            "gltf" to "model/gltf+json",
            "wgsl" to "text/wgsl",
            "ogg" to "audio/ogg",
            "mp3" to "audio/mpeg",
            "wav" to "audio/wav",
            "mp4" to "video/mp4",
            "webm" to "video/webm",
            "woff2" to "font/woff2",
        )
    }

    protected lateinit var webView: WebView
        private set

    /** Override to false for non-game content that should keep system bars. */
    protected open val immersive: Boolean = true

    /**
     * Explicit HTTPS API origins that bundled JS is allowed to call via fetch/XHR (default: empty = 100% offline).
     * Example: setOf("https://api.example.com"). Remote script loading is NEVER allowed.
     */
    protected open val allowedExternalApiOrigins: Set<String> = emptySet()

    private val normalizedApiOrigins: Set<String> by lazy {
        allowedExternalApiOrigins.mapNotNull { raw ->
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() || it == ';' || it == ',' }) return@mapNotNull null
            val parsed = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return@mapNotNull null
            if (!parsed.scheme.equals("https", ignoreCase = true)) return@mapNotNull null
            if (!parsed.userInfo.isNullOrEmpty() || !parsed.query.isNullOrEmpty() || !parsed.fragment.isNullOrEmpty()) return@mapNotNull null
            if (!parsed.path.isNullOrEmpty() && parsed.path != "/") return@mapNotNull null
            val host = parsed.host?.lowercase(Locale.ROOT) ?: return@mapNotNull null
            if (!SAFE_HOST_RE.matches(host)) return@mapNotNull null
            originOf(parsed)
        }.toSet()
    }

    private val assetLoader by lazy {
        WebViewAssetLoader.Builder()
            .setDomain(APP_HOST)
            .addPathHandler(
                "/assets/",
                IsolationHeadersPathHandler(WebViewAssetLoader.AssetsPathHandler(this), buildCspHeader()),
            )
            .build()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WebView.setWebContentsDebuggingEnabled(com.example.forge.BuildConfig.DEBUG)
        webView = WebView(this)
        setContentView(webView)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            @Suppress("DEPRECATION")
            allowFileAccessFromFileURLs = false
            @Suppress("DEPRECATION")
            allowUniversalAccessFromFileURLs = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
            mediaPlaybackRequiresUserGesture = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                safeBrowsingEnabled = true
            }
        }
        webView.webViewClient = ShellWebViewClient()

        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            WebViewCompat.addWebMessageListener(webView, "ForgeBridge", setOf(APP_ORIGIN), ::onBridgeMessage)
        }

        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (webView.canGoBack()) webView.goBack() else finish()
                }
            },
        )

        if (immersive) enterImmersiveMode()
        if (savedInstanceState == null) webView.loadUrl(ENTRY_URL) else webView.restoreState(savedInstanceState)
    }

    override fun onResume() {
        super.onResume()
        if (::webView.isInitialized) webView.onResume()
    }

    override fun onPause() {
        if (::webView.isInitialized) webView.onPause()
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (::webView.isInitialized) webView.saveState(outState)
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
                runCatching { WebViewCompat.removeWebMessageListener(webView, "ForgeBridge") }
            }
            webView.stopLoading()
            (webView.parent as? android.view.ViewGroup)?.removeView(webView)
            webView.removeAllViews()
            webView.destroy()
        }
        super.onDestroy()
    }

    /** FLAG_SECURE only for sensitive overlays (sign-in, payment, secrets). */
    fun setSensitive(enabled: Boolean) {
        if (enabled) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    /**
     * Messages from the bundled web app: {"type":"haptic"} | {"type":"ping"} ...
     * Extend with save/load (encrypted with StrongBoxCryptoStore DATA_WRAP_ALIAS), purchases, sign-in.
     */
    protected open fun onBridgeMessage(view: WebView, message: WebMessageCompat, sourceOrigin: Uri, isMainFrame: Boolean, reply: JavaScriptReplyProxy) {
        if (!isMainFrame || originOf(sourceOrigin) != APP_ORIGIN) return
        val raw = message.data ?: return
        if (raw.length > MAX_BRIDGE_MESSAGE_CHARS) return
        val json = runCatching { JSONObject(raw) }.getOrNull() ?: return
        when (json.optString("type")) {
            "haptic" -> view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
            "ping" -> reply.postMessage(JSONObject().put("type", "pong").toString())
        }
    }

    private fun buildCspHeader(): String {
        val connectSources = (listOf("'self'", "blob:", "data:") + normalizedApiOrigins).joinToString(" ")
        return listOf(
            "default-src 'self'",
            "script-src 'self' 'wasm-unsafe-eval'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: blob:",
            "media-src 'self' data: blob:",
            "font-src 'self' data:",
            "worker-src 'self' blob:",
            "connect-src $connectSources",
            "object-src 'none'",
            "frame-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'self'",
        ).joinToString("; ")
    }

    private fun enterImmersiveMode() {
        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowInsetsControllerCompat(window, window.decorView).apply {
            hide(WindowInsetsCompat.Type.systemBars())
            systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        }
    }

    private fun originOf(uri: Uri): String? {
        val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
        val host = uri.host?.lowercase(Locale.ROOT) ?: return null
        val portPart = if (uri.port != -1 && !((scheme == "https" && uri.port == 443) || (scheme == "http" && uri.port == 80))) ":${uri.port}" else ""
        return "$scheme://$host$portPart"
    }

    private fun emptyResponse(statusCode: Int, reason: String): WebResourceResponse =
        WebResourceResponse(
            "text/plain",
            "UTF-8",
            statusCode,
            reason,
            mapOf("Cache-Control" to "no-store", "X-Content-Type-Options" to "nosniff"),
            ByteArrayInputStream(ByteArray(0)),
        )

    private inner class ShellWebViewClient : WebViewClient() {
        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
            val url = request.url
            if (url.userInfo != null) {
                return emptyResponse(403, "Forbidden")
            }
            val origin = originOf(url)
            if (origin == APP_ORIGIN) {
                return assetLoader.shouldInterceptRequest(url) ?: emptyResponse(404, "Not Found")
            }
            if (origin != null && origin in normalizedApiOrigins) {
                return null // Allow explicitly whitelisted HTTPS API origin only.
            }
            // Block all other network subresources (<script>, fetch, <img>, <iframe>) fail-closed.
            return emptyResponse(403, "Forbidden")
        }

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val url = request.url
            if (url.userInfo != null) return true
            if (originOf(url) == APP_ORIGIN) return false
            if (url.scheme.equals("https", ignoreCase = true)) {
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, url).addCategory(Intent.CATEGORY_BROWSABLE)) }
            }
            return true // block everything else (http, intent:, javascript:, other origins)
        }
    }

    /** Adds cross-origin isolation, strict CSP, and explicit MIME types to bundled assets. */
    private class IsolationHeadersPathHandler(
        private val delegate: WebViewAssetLoader.PathHandler,
        private val cspHeader: String,
    ) : WebViewAssetLoader.PathHandler {
        override fun handle(path: String): WebResourceResponse? {
            val response = delegate.handle(path) ?: return null
            val fileName = path.substringAfterLast('/')
            val ext = if ('.' in fileName) fileName.substringAfterLast('.').lowercase(Locale.ROOT) else ""
            MIME_BY_EXT[ext]?.let { response.mimeType = it }
            response.responseHeaders = (response.responseHeaders ?: emptyMap()) + mapOf(
                "Content-Security-Policy" to cspHeader,
                "Cross-Origin-Opener-Policy" to "same-origin",
                "Cross-Origin-Embedder-Policy" to "require-corp",
                "Cross-Origin-Resource-Policy" to "same-origin",
                "X-Content-Type-Options" to "nosniff",
            )
            return response
        }
    }
}
