package io.github.sc8z35a.daytool.mangan

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.ProfileStore
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.ServiceWorkerClientCompat
import androidx.webkit.ServiceWorkerControllerCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import java.io.ByteArrayInputStream
import java.util.concurrent.Executor

/**
 * Hardened ephemeral Android System WebView host running strictly inside `:ss_mangan`
 * (Q4:A, Q5:A, Q7:A, Q8:A, Q15:A, Idea #2).
 *
 * Security invariants:
 * - ZERO calls to `addJavascriptInterface` (verified by CI static test).
 * - ZERO calls to `ProxyConfig.Builder.addDirect()` (Fail-Close: WebView traffic can ONLY
 *   exit through the short-lived Rust loopback CONNECT proxy).
 * - Ephemeral per-tab `ProfileStore` profile deleted on teardown AND auto-rotated whenever
 *   Idea #2 Privacy Leakage Budget exhausts or root domain changes.
 * - `ServiceWorkerControllerCompat` intercepts SW subresources through Rust adblock/threat rules.
 * - `addDocumentStartJavaScript` disables WebRTC/mediaDevices and reports numeric-only
 *   fingerprint API hits (`1..3`) via `WebViewCompat.addWebMessageListener`.
 * - Denies all `PermissionRequest` prompts (camera, mic, protected media, geolocation).
 * - Blocks `/favicon.ico` automatic fetches and non-HTTPS/Intent navigations.
 * - Safe `onRenderProcessGone` cleanup returning `true` without infinite auto-reload.
 */
class SsManganWebViewHost(
    private val context: Context,
    private val localProxyPort: Int,
    private val enableFingerprintObserver: Boolean,
    private val initialJavaScriptEnabled: Boolean,
    private val onLeakageBudgetChanged: (SsManganGatePolicy.LeakageBudgetState, String, String?) -> Unit,
    private val onDiag: (SsManganGatePolicy.DiagEventCode, Int, Int) -> Unit,
    private val onNavigationChanged: (url: String, title: String) -> Unit,
    private val onRendererGone: (didCrash: Boolean) -> Unit,
    private val isEgressAllowed: () -> Boolean = { true },
) {
    companion object {
        private const val MAX_CONSECUTIVE_SAME_URL_BUDGET_BURNS = 1
    }

    private val leakageLock = Any()
    private var webView: WebView? = null
    private var activeProfileName: String? = null
    private var leakageState = SsManganGatePolicy.LeakageBudgetState()
    private var lastBudgetBurnUrl: String = ""
    private var consecutiveBudgetBurnsOnSameUrl: Int = 0
    @Volatile
    private var pendingAutoBurn: Boolean = false
    @Volatile
    private var destroyed: Boolean = false
    @Volatile
    private var jsEnabled: Boolean = initialJavaScriptEnabled
    @Volatile
    private var lastKnownMainUrl: String = ""

    /** Configures process-wide WebView proxy strictly to Rust `127.0.0.1:<port>` (NO direct or implicit bypass). */
    fun applyStrictProxyOverride(mainExecutor: Executor, onApplied: () -> Unit, onUnsupported: () -> Unit) {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE) || localProxyPort !in 1..65535) {
            onUnsupported()
            return
        }
        try {
            val proxyConfig = ProxyConfig.Builder()
                .addProxyRule("http://127.0.0.1:$localProxyPort")
                .removeImplicitRules()
                .build()
            ProxyController.getInstance().setProxyOverride(proxyConfig, mainExecutor, onApplied)
        } catch (_: Exception) {
            onUnsupported()
        }
    }

    private fun interceptServiceWorkerRequest(request: WebResourceRequest): WebResourceResponse? {
        if (destroyed || !isEgressAllowed()) return blockedEmptyResponse()
        val url = request.url?.toString().orEmpty()
        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(url)) return blockedEmptyResponse()
        val verdict = SsManganNativeBridge.checkRequest(url, lastKnownMainUrl.ifEmpty { url }, "other")
        if (SsManganNativeBridge.isAvailable && verdict == null) {
            return blockedEmptyResponse()
        }
        if (verdict != null && !verdict.optBoolean("allowed", false)) {
            onDiag(SsManganGatePolicy.DiagEventCode.TRACKER_BLOCKED, 0, 1)
            return blockedEmptyResponse()
        }
        return null
    }

    fun installServiceWorkerFilter() {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_BASIC_USAGE)) return
        runCatching {
            val swCtrl = ServiceWorkerControllerCompat.getInstance()
            runCatching {
                swCtrl.serviceWorkerWebSettings.apply {
                    allowFileAccess = false
                    allowContentAccess = false
                    cacheMode = WebSettings.LOAD_NO_CACHE
                }
            }
            swCtrl.setServiceWorkerClient(object : ServiceWorkerClientCompat() {
                override fun shouldInterceptRequest(request: WebResourceRequest): WebResourceResponse? {
                    return interceptServiceWorkerRequest(request)
                }
            })
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    fun createOrRotateView(urlToLoad: String): WebView {
        destroyed = false
        pendingAutoBurn = false
        destroyViewOnly()
        val wv = WebView(context)
        webView = wv

        try {
            if (WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                runCatching {
                    val prof = "mangan_ep_${System.nanoTime()}"
                    WebViewCompat.setProfile(wv, prof)
                    activeProfileName = prof
                    ProfileStore.getInstance().getProfile(prof)?.let { profile ->
                        runCatching { profile.cookieManager.setAcceptCookie(false) }
                        runCatching { profile.cookieManager.setAcceptThirdPartyCookies(wv, false) }
                        runCatching {
                            val profileSw = profile.serviceWorkerController
                            profileSw.serviceWorkerWebSettings.apply {
                                allowFileAccess = false
                                allowContentAccess = false
                                cacheMode = WebSettings.LOAD_NO_CACHE
                            }
                            profileSw.setServiceWorkerClient(object : android.webkit.ServiceWorkerClient() {
                                override fun shouldInterceptRequest(request: WebResourceRequest): WebResourceResponse? {
                                    return interceptServiceWorkerRequest(request)
                                }
                            })
                        }
                    }
                }
            }
            if (activeProfileName == null) {
                wipeSingleProfile(wv)
            }

            wv.settings.apply {
                javaScriptEnabled = jsEnabled
                allowFileAccess = false
                allowContentAccess = false
                @Suppress("DEPRECATION")
                allowFileAccessFromFileURLs = false
                @Suppress("DEPRECATION")
                allowUniversalAccessFromFileURLs = false
                domStorageEnabled = false
                @Suppress("DEPRECATION")
                databaseEnabled = false
                setGeolocationEnabled(false)
                javaScriptCanOpenWindowsAutomatically = false
                setSupportMultipleWindows(false)
                cacheMode = WebSettings.LOAD_NO_CACHE
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                mediaPlaybackRequiresUserGesture = true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    safeBrowsingEnabled = false // Q8:A: local offline hash matching instead of sending URLs to Google
                }
            }

            CookieManager.getInstance().setAcceptCookie(false)
            CookieManager.getInstance().setAcceptThirdPartyCookies(wv, false)

            // Document-start WebRTC disable + optional Idea #2 numeric-only fingerprint counter
            val script = SsManganGatePolicy.buildDocumentStartHardeningScript(enableFingerprintObserver)
            if (WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)) {
                WebViewCompat.addDocumentStartJavaScript(wv, script, setOf("*"))
            }
            if (enableFingerprintObserver && WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
                WebViewCompat.addWebMessageListener(
                    wv,
                    "ssManganTelemetry",
                    setOf("*"),
                ) { _, message, _, isMainFrame, _ ->
                    if (destroyed || !isMainFrame || pendingAutoBurn) return@addWebMessageListener
                    // Accept ONLY single-digit numeric category codes ("1".."4"); discard everything else.
                    val code = message.data?.trim()?.toIntOrNull()
                    if (code != null && code in 1..4) {
                        onDiag(SsManganGatePolicy.DiagEventCode.FINGERPRINT_API_DETECTED, 0, code)
                        applyLeakageSignal(fingerprintDelta = 1, reloadUrl = lastKnownMainUrl)
                    }
                }
            }

            wv.webChromeClient = object : WebChromeClient() {
                override fun onPermissionRequest(request: PermissionRequest) {
                    // Unconditionally deny camera, microphone, protected media ID, and MIDI prompts.
                    request.deny()
                }

                override fun onGeolocationPermissionsShowPrompt(
                    origin: String?,
                    callback: android.webkit.GeolocationPermissions.Callback?,
                ) {
                    callback?.invoke(origin, false, false)
                }

                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: android.webkit.ValueCallback<Array<android.net.Uri>>?,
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

                override fun onReceivedTitle(view: WebView?, title: String?) {
                    if (!destroyed) {
                        onNavigationChanged(view?.url.orEmpty(), title.orEmpty())
                    }
                }
            }

            wv.webViewClient = object : WebViewClient() {
                override fun onReceivedSslError(
                    view: WebView?,
                    handler: android.webkit.SslErrorHandler?,
                    error: android.net.http.SslError?,
                ) {
                    // Strict fail-closed TLS: never proceed past certificate errors.
                    handler?.cancel()
                }

                override fun onReceivedHttpAuthRequest(
                    view: WebView?,
                    handler: android.webkit.HttpAuthHandler?,
                    host: String?,
                    realm: String?,
                ) {
                    handler?.cancel()
                }

                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    if (destroyed || !isEgressAllowed()) return true
                    val target = request.url?.toString().orEmpty()
                    if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(target)) {
                        // Block http://, intent://, tel:, file://, javascript:, local IPs
                        return true
                    }
                    val verdict = SsManganNativeBridge.checkRequest(target, view.url.orEmpty(), "document")
                    if (SsManganNativeBridge.isAvailable && verdict == null) {
                        return true
                    }
                    if (verdict != null && !verdict.optBoolean("allowed", false)) {
                        val reason = verdict.optString("reason", "blocked")
                        if (reason.startsWith("threat:")) {
                            onDiag(SsManganGatePolicy.DiagEventCode.THREAT_BLOCKED, 0, 1)
                        } else {
                            onDiag(SsManganGatePolicy.DiagEventCode.TRACKER_BLOCKED, 0, 1)
                        }
                        return true
                    }
                    if (request.isForMainFrame) {
                        val newRoot = verdict?.optString("registrable_domain", "").orEmpty()
                            .ifBlank { runCatching { java.net.URI(target).host?.lowercase(java.util.Locale.ROOT).orEmpty() }.getOrDefault("") }
                        if (newRoot.isNotEmpty()) {
                            val transition = synchronized(leakageLock) {
                                val tr = SsManganGatePolicy.onNavigateDomain(leakageState, newRoot)
                                leakageState = tr.nextState
                                if (tr.rotateAndBurnOldProfile) {
                                    lastBudgetBurnUrl = ""
                                    consecutiveBudgetBurnsOnSameUrl = 0
                                }
                                tr
                            }
                            if (transition.rotateAndBurnOldProfile) {
                                pendingAutoBurn = true
                                onDiag(
                                    SsManganGatePolicy.DiagEventCode.PROFILE_AUTO_BURNED,
                                    0,
                                    transition.nextState.rotationsPerformed,
                                )
                                onLeakageBudgetChanged(transition.nextState, transition.reasonCode, target)
                                return true // Host Activity rotates to fresh ephemeral profile and loads `target`
                            }
                            onLeakageBudgetChanged(transition.nextState, transition.reasonCode, null)
                        }
                        lastKnownMainUrl = target
                    }
                    return false
                }

                override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                    if (destroyed || !isEgressAllowed()) return blockedEmptyResponse()
                    val reqUrl = request.url?.toString().orEmpty()
                    if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(reqUrl)) {
                        return blockedEmptyResponse()
                    }
                    // Block automatic favicon tracking requests (Q15:A)
                    val lowerPath = request.url?.path?.lowercase(java.util.Locale.ROOT).orEmpty()
                    if (lowerPath.endsWith("/favicon.ico") || lowerPath == "favicon.ico") {
                        return blockedEmptyResponse()
                    }
                    val reqType = if (request.isForMainFrame) "document" else "script"
                    val verdict = SsManganNativeBridge.checkRequest(reqUrl, lastKnownMainUrl, reqType)
                    if (SsManganNativeBridge.isAvailable && verdict == null) {
                        return blockedEmptyResponse()
                    }
                    if (verdict != null && !verdict.optBoolean("allowed", false)) {
                        val reason = verdict.optString("reason", "blocked")
                        if (reason.startsWith("threat:")) {
                            onDiag(SsManganGatePolicy.DiagEventCode.THREAT_BLOCKED, 0, 1)
                        } else {
                            onDiag(SsManganGatePolicy.DiagEventCode.TRACKER_BLOCKED, 0, 1)
                            applyLeakageSignal(blockedTrackerDelta = 1, reloadUrl = lastKnownMainUrl)
                        }
                        return blockedEmptyResponse()
                    }
                    return null
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    if (destroyed) return
                    val u = url.orEmpty()
                    if (SsManganGatePolicy.isAllowedWebViewNavigationUrl(u)) {
                        lastKnownMainUrl = u
                    }
                    onNavigationChanged(u, view?.title.orEmpty())
                }

                override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                    val didCrash = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) detail.didCrash() else true
                    onDiag(SsManganGatePolicy.DiagEventCode.RENDERER_GONE, 0, if (didCrash) 1 else 0)
                    destroyAll()
                    onRendererGone(didCrash)
                    return true
                }
            }

            if (isEgressAllowed() && SsManganGatePolicy.isAllowedWebViewNavigationUrl(urlToLoad)) {
                val seedRoot = SsManganNativeBridge.checkRequest(urlToLoad, urlToLoad, "document")
                    ?.optString("registrable_domain", "")
                    .orEmpty()
                    .ifBlank { runCatching { java.net.URI(urlToLoad).host?.lowercase(java.util.Locale.ROOT).orEmpty() }.getOrDefault("") }
                synchronized(leakageLock) {
                    if (leakageState.currentRootDomain.isEmpty() && seedRoot.isNotEmpty()) {
                        leakageState = leakageState.copy(currentRootDomain = seedRoot)
                    }
                    if (lastBudgetBurnUrl.isNotEmpty() && lastBudgetBurnUrl != urlToLoad) {
                        lastBudgetBurnUrl = ""
                        consecutiveBudgetBurnsOnSameUrl = 0
                    }
                }
                lastKnownMainUrl = urlToLoad
                wv.loadUrl(urlToLoad)
            }
            return wv
        } catch (t: Throwable) {
            destroyViewOnly()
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

    @SuppressLint("SetJavaScriptEnabled")
    fun setJavaScriptEnabled(enabled: Boolean) {
        jsEnabled = enabled
        webView?.settings?.javaScriptEnabled = enabled
    }

    fun isJavaScriptEnabled(): Boolean = jsEnabled

    fun findInPage(query: String) {
        val wv = webView ?: return
        if (query.isBlank()) {
            wv.clearMatches()
        } else {
            wv.findAllAsync(query)
        }
    }

    fun findNext(forward: Boolean) {
        webView?.findNext(forward)
    }

    fun currentLeakageState(): SsManganGatePolicy.LeakageBudgetState =
        synchronized(leakageLock) { leakageState }

    private fun applyLeakageSignal(
        fingerprintDelta: Int = 0,
        blockedTrackerDelta: Int = 0,
        reloadUrl: String,
    ) {
        if (destroyed || pendingAutoBurn) return
        val (transition, nextReloadUrl) = synchronized(leakageLock) {
            if (pendingAutoBurn) return
            val tr = SsManganGatePolicy.onLeakageSignal(
                leakageState,
                fingerprintDelta = fingerprintDelta,
                blockedTrackerDelta = blockedTrackerDelta,
            )
            leakageState = tr.nextState
            val resolvedReload = if (tr.rotateAndBurnOldProfile) {
                pendingAutoBurn = true
                if (SsManganGatePolicy.isAllowedWebViewNavigationUrl(reloadUrl)) {
                    if (lastBudgetBurnUrl == reloadUrl) {
                        consecutiveBudgetBurnsOnSameUrl++
                    } else {
                        lastBudgetBurnUrl = reloadUrl
                        consecutiveBudgetBurnsOnSameUrl = 1
                    }
                    if (consecutiveBudgetBurnsOnSameUrl <= MAX_CONSECUTIVE_SAME_URL_BUDGET_BURNS) {
                        reloadUrl
                    } else {
                        null // Prevent infinite auto-burn reload loop on hostile fingerprinting pages
                    }
                } else {
                    null
                }
            } else {
                null
            }
            tr to resolvedReload
        }
        if (transition.rotateAndBurnOldProfile) {
            onDiag(
                SsManganGatePolicy.DiagEventCode.PROFILE_AUTO_BURNED,
                0,
                transition.nextState.rotationsPerformed,
            )
        }
        onLeakageBudgetChanged(
            transition.nextState,
            transition.reasonCode,
            nextReloadUrl,
        )
    }

    fun destroyViewOnly() {
        val wv = webView
        webView = null
        if (wv != null) {
            if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
                runCatching { WebViewCompat.removeWebMessageListener(wv, "ssManganTelemetry") }
            }
            runCatching { wv.webChromeClient = null }
            runCatching { wv.webViewClient = WebViewClient() }
            runCatching { wv.stopLoading() }
            runCatching { wv.loadUrl("about:blank") }
            runCatching { wv.clearFormData() }
            runCatching { wv.clearHistory() }
            runCatching { wv.clearCache(true) }
            runCatching { (wv.parent as? android.view.ViewGroup)?.removeView(wv) }
            runCatching { wv.removeAllViews() }
            runCatching { wv.destroy() }
        }
        val prof = activeProfileName
        activeProfileName = null
        if (prof != null && WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
            runCatching {
                val store = ProfileStore.getInstance()
                store.getProfile(prof)?.let { profile ->
                    runCatching { profile.webStorage.deleteAllData() }
                    runCatching { profile.cookieManager.removeAllCookies(null) }
                    runCatching { profile.cookieManager.flush() }
                }
                store.deleteProfile(prof)
            }
        } else {
            runCatching { WebStorage.getInstance().deleteAllData() }
            runCatching { CookieManager.getInstance().removeAllCookies(null) }
        }
    }

    fun destroyAll() {
        destroyed = true
        pendingAutoBurn = false
        destroyViewOnly()
        lastKnownMainUrl = ""
        synchronized(leakageLock) {
            leakageState = SsManganGatePolicy.LeakageBudgetState()
            lastBudgetBurnUrl = ""
            consecutiveBudgetBurnsOnSameUrl = 0
        }
        runCatching { WebStorage.getInstance().deleteAllData() }
        runCatching { CookieManager.getInstance().removeAllCookies(null) }
        runCatching { CookieManager.getInstance().flush() }
    }

    private fun wipeSingleProfile(wv: WebView) {
        runCatching { wv.clearCache(true) }
        runCatching { wv.clearFormData() }
        runCatching { wv.clearHistory() }
        runCatching { WebStorage.getInstance().deleteAllData() }
        runCatching { CookieManager.getInstance().removeAllCookies(null) }
    }

    private fun blockedEmptyResponse(): WebResourceResponse = WebResourceResponse(
        "text/plain",
        "UTF-8",
        403,
        "Blocked by SS Mangan",
        mapOf("Cache-Control" to "no-store"),
        ByteArrayInputStream(ByteArray(0)),
    )
}
