package com.example.forge.security

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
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

/**
 * Native Enterprise Shell for Web games / WebGL / WebGPU / WASM simulators (domain 2).
 *
 *  - The original web build is bundled 100% offline in assets/www/ and served from
 *    https://appassets.androidplatform.net via WebViewAssetLoader (never file://, never remote JS).
 *  - JS ⇄ Kotlin only through WebMessageListener restricted to the app origin
 *    (no addJavascriptInterface).
 *  - Navigation to any other origin is blocked; https links open in the external browser.
 *  - COOP/COEP headers enable SharedArrayBuffer / WASM threads; .wasm gets application/wasm.
 *  - Gameplay screens stay screenshot/recording friendly (no FLAG_SECURE). Call setSensitive(true)
 *    only around sign-in / payment overlays.
 */
open class NativeAssetShellActivity : ComponentActivity() {

    companion object {
        const val APP_HOST = "appassets.androidplatform.net"
        const val APP_ORIGIN = "https://$APP_HOST"
        const val ENTRY_URL = "$APP_ORIGIN/assets/www/index.html"
    }

    protected lateinit var webView: WebView
        private set

    /** Override to false for non-game content that should keep system bars. */
    protected open val immersive: Boolean = true

    private val assetLoader by lazy {
        WebViewAssetLoader.Builder()
            .setDomain(APP_HOST)
            .addPathHandler("/assets/", IsolationHeadersPathHandler(WebViewAssetLoader.AssetsPathHandler(this)))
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
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
            mediaPlaybackRequiresUserGesture = false
            safeBrowsingEnabled = true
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

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        webView.saveState(outState)
    }

    override fun onDestroy() {
        webView.destroy()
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
        if (!isMainFrame || sourceOrigin.toString().trimEnd('/') != APP_ORIGIN) return
        val json = runCatching { JSONObject(message.data ?: return) }.getOrNull() ?: return
        when (json.optString("type")) {
            "haptic" -> view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
            "ping" -> reply.postMessage(JSONObject().put("type", "pong").toString())
        }
    }

    private fun enterImmersiveMode() {
        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowInsetsControllerCompat(window, window.decorView).apply {
            hide(WindowInsetsCompat.Type.systemBars())
            systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        }
    }

    private inner class ShellWebViewClient : WebViewClient() {
        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
            assetLoader.shouldInterceptRequest(request.url)

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val url = request.url
            if (url.host == APP_HOST && url.scheme == "https") return false
            if (url.scheme == "https") {
                runCatching { startActivity(Intent(Intent.ACTION_VIEW, url).addCategory(Intent.CATEGORY_BROWSABLE)) }
            }
            return true // block everything else (http, intent:, javascript:, other origins)
        }
    }

    /** Adds cross-origin isolation headers and correct WASM MIME type to bundled assets. */
    private class IsolationHeadersPathHandler(private val delegate: WebViewAssetLoader.PathHandler) : WebViewAssetLoader.PathHandler {
        override fun handle(path: String): WebResourceResponse? {
            val response = delegate.handle(path) ?: return null
            if (path.endsWith(".wasm")) response.mimeType = "application/wasm"
            response.responseHeaders = (response.responseHeaders ?: emptyMap()) + mapOf(
                "Cross-Origin-Opener-Policy" to "same-origin",
                "Cross-Origin-Embedder-Policy" to "require-corp",
                "Cross-Origin-Resource-Policy" to "same-origin",
                "X-Content-Type-Options" to "nosniff",
            )
            return response
        }
    }
}
