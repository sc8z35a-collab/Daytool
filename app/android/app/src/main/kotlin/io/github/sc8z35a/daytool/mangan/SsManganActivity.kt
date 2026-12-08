package io.github.sc8z35a.daytool.mangan

import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Color
import android.graphics.Typeface
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import io.github.sc8z35a.daytool.pass.internal.PassImeGuard
import io.github.sc8z35a.daytool.pass.internal.PassSecureClipboard
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONArray
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Isolated ephemeral search & browsing Activity running strictly in `android:process=":ss_mangan"`
 * (`exported="false"`, `excludeFromRecents="true"`).
 *
 * Implements all confirmed SS Mangan requirements (Q1–Q24 all A + Ideas #1–#4):
 * - `FLAG_SECURE` (also disables Android 17 Content Capture), `HIDE_OVERLAY_WINDOWS`,
 *   `filterTouchesWhenObscured`, `ALLOW_CAPTURE_BY_NONE`.
 * - Single-use 15s 128-bit `session_nonce` handshake with main-process [SsManganBrokerService].
 * - Q21:A strict fail-closed egress check (blocks ALL network activity without VPN or external proxy).
 * - Q20:A hybrid search (JSON meta-search with Idea #3 uBlacklist reranking + Idea #4 quarantine,
 *   plus ToS-compliant Startpage / DuckDuckGo Lite / Brave Web interactive view).
 * - Idea #1 Airlock Zero-JS sanitized preview first -> explicit WebView elevation.
 * - Idea #2 live Privacy Leakage Budget meter + automatic `ProfileStore` rotation & burn.
 * - Q5:A Zero-Persistence: Panic Wipe button + immediate full wipe & `Process.killProcess` on `onStop()`.
 * - Q9:A `IME_FLAG_NO_PERSONALIZED_LEARNING` + [PassImeGuard] + optional built-in simple keypad +
 *   [PassSecureClipboard] 30s auto-clear.
 */
class SsManganActivity : Activity() {

    companion object {
        const val EXTRA_SESSION_NONCE = "mangan_session_nonce"
        private const val MAX_EPHEMERAL_TABS = 16
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ss-mangan-io").apply { isDaemon = true }
    }
    private val terminated = AtomicBoolean(false)
    private val handshakeCompleted = AtomicBoolean(false)
    private val navGeneration = java.util.concurrent.atomic.AtomicLong(0L)
    private var handshakeTimeoutRunnable: Runnable? = null

    private var sessionNonce: String = ""
    private var config = SsManganConfigStore.Config()
    @Volatile
    private var brokerMessenger: Messenger? = null
    private var brokerBindAttempted = false
    @Volatile
    private var localProxyPort: Int = 0
    @Volatile
    private var proxyOverrideApplied: Boolean = false
    private var vpnNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var activeDialog: AlertDialog? = null

    private var transport: SsManganTransportClient? = null
    private var webViewHost: SsManganWebViewHost? = null
    private var airlockView: SsManganAirlockView? = null
    private var secureClipboard: PassSecureClipboard? = null
    private var imeGuard: PassImeGuard? = null
    private var backCallback: OnBackInvokedCallback? = null

    // UI references
    private lateinit var queryInput: EditText
    private lateinit var statusStrip: TextView
    private lateinit var budgetBadge: TextView
    private lateinit var contentHost: FrameLayout
    private lateinit var simpleKeypad: SsManganSimpleKeypadView
    private lateinit var jsToggleBtn: Button
    private lateinit var modeToggleBtn: Button
    private lateinit var tabStrip: LinearLayout

    private var useSimpleKeypad = false
    private var searchModeJson = true
    private var currentCategory = "web"

    private data class EphemeralTab(
        val id: Int,
        var title: String,
        var url: String,
        var isElevatedWebView: Boolean = false,
    )

    private val tabs = mutableListOf<EphemeralTab>()
    private var nextTabId = 1
    private var activeTabId = 0

    private fun runWorker(block: () -> Unit) {
        if (terminated.get()) return
        try {
            worker.execute {
                if (terminated.get()) return@execute
                runCatching(block)
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            // Worker already shut down during panicWipeAndKill / onDestroy.
        }
    }

    private fun postUi(block: () -> Unit) {
        if (terminated.get()) return
        mainHandler.post {
            if (terminated.get() || isFinishing || isDestroyed) return@post
            block()
        }
    }

    private val clientMessenger = Messenger(
        object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) {
                val payload = msg.peekData() ?: Bundle()
                when (msg.what) {
                    SsManganBrokerService.MSG_HANDSHAKE -> {
                        handshakeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
                        handshakeTimeoutRunnable = null
                        val ok = payload.getBoolean(SsManganBrokerService.KEY_OK, false)
                        if (!ok) {
                            panicWipeAndKill("HANDSHAKE_REJECTED")
                            return
                        }
                        if (!handshakeCompleted.compareAndSet(false, true)) return
                        config = SsManganConfigStore.Config(
                            webSearchPresetId = payload.getString(SsManganBrokerService.KEY_CFG_WEB_PRESET, "startpage"),
                            dohResolverId = payload.getString(SsManganBrokerService.KEY_CFG_DOH_PRESET, "cloudflare_odoh"),
                            braveApiKey = payload.getString(SsManganBrokerService.KEY_CFG_BRAVE_KEY, ""),
                            customSearxngUrl = payload.getString(SsManganBrokerService.KEY_CFG_SEARXNG_URL, ""),
                            externalProxyType = payload.getString(SsManganBrokerService.KEY_CFG_PROXY_TYPE, "none"),
                            externalProxyHost = payload.getString(SsManganBrokerService.KEY_CFG_PROXY_HOST, ""),
                            externalProxyPort = payload.getInt(SsManganBrokerService.KEY_CFG_PROXY_PORT, 0),
                            airlockDefaultEnabled = payload.getBoolean(SsManganBrokerService.KEY_CFG_AIRLOCK, true),
                            fingerprintObserverEnabled = payload.getBoolean(SsManganBrokerService.KEY_CFG_FP_OBSERVER, true),
                            uBlacklistRules = payload.getString(
                                SsManganBrokerService.KEY_CFG_UBLACKLIST,
                                SsManganConfigStore.DEFAULT_UBLACKLIST_RULES,
                            ),
                        )
                        // Default to JSON mode only when BYOK Brave or custom SearXNG is configured; else Startpage Web mode.
                        searchModeJson = config.hasBraveByok || config.hasCustomSearxng
                        updateModeButtonLabel()
                        bootstrapSecureRuntime()
                    }

                    SsManganBrokerService.MSG_FORCE_TERMINATE -> {
                        val reason = payload.getString(SsManganBrokerService.KEY_REASON, "security_lockdown")
                        panicWipeAndKill("L21_KILL:$reason")
                    }
                }
            }
        },
    )

    private val brokerConn = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val messenger = service?.let { Messenger(it) }
            brokerMessenger = messenger
            if (messenger == null) {
                panicWipeAndKill("BROKER_NULL_BINDER")
                return
            }
            val handshake = Message.obtain(null, SsManganBrokerService.MSG_HANDSHAKE).apply {
                data = Bundle().apply {
                    putString(SsManganBrokerService.KEY_NONCE, sessionNonce)
                }
                replyTo = clientMessenger
            }
            runCatching { messenger.send(handshake) }.onFailure {
                panicWipeAndKill("HANDSHAKE_SEND_FAILED")
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            brokerMessenger = null
        }

        override fun onBindingDied(name: ComponentName?) {
            brokerMessenger = null
            panicWipeAndKill("BROKER_BINDING_DIED")
        }

        override fun onNullBinding(name: ComponentName?) {
            brokerMessenger = null
            panicWipeAndKill("BROKER_NULL_BINDING")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Secua Z2 L16 + Android 17 Content Capture block + tapjacking + overlay hiding
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        SecurityEngine.applyTapjackingDefense(this)
        SecurityEngine.applyOverlayHiding(this)

        sessionNonce = intent.getStringExtra(EXTRA_SESSION_NONCE).orEmpty()
        if (sessionNonce.length < 32) {
            finish()
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                am?.setProcessStateSummary("ss_mangan_ephemeral".toByteArray(Charsets.UTF_8))
            }
        }

        secureClipboard = PassSecureClipboard(applicationContext)
        imeGuard = PassImeGuard(applicationContext)
        buildMinimalistUi()
        registerBackGuard()

        val brokerIntent = Intent(this, SsManganBrokerService::class.java)
        val bound = runCatching {
            bindService(brokerIntent, brokerConn, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)
        brokerBindAttempted = bound
        if (!bound) {
            panicWipeAndKill("BROKER_BIND_FAILED")
            return
        }
        val timeout = Runnable {
            if (!handshakeCompleted.get() && !terminated.get()) {
                panicWipeAndKill("HANDSHAKE_TIMEOUT")
            }
        }
        handshakeTimeoutRunnable = timeout
        mainHandler.postDelayed(timeout, 5_000L)
    }

    private fun buildMinimalistUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.WHITE)
            fitsSystemWindows = true
        }

        // Top security & Panic Wipe bar
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.parseColor("#F7F7F7"))
            setPadding(dp(10), dp(8), dp(10), dp(8))
        }
        val titleTv = TextView(this).apply {
            text = "SS Mangan"
            textSize = 14f
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#111111"))
        }
        budgetBadge = TextView(this).apply {
            text = "劣化 0/100"
            textSize = 11f
            setTextColor(Color.parseColor("#0F5132"))
            setPadding(dp(8), dp(3), dp(8), dp(3))
            setBackgroundColor(Color.parseColor("#EDF7F1"))
        }
        val panicBtn = Button(this).apply {
            text = "焼却終了"
            textSize = 11.5f
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#B91C1C"))
            setPadding(dp(10), dp(4), dp(10), dp(4))
            minHeight = dp(34)
            minimumHeight = dp(34)
            setOnClickListener {
                reportDiag(SsManganGatePolicy.DiagEventCode.PANIC_WIPE_EXECUTED, 0, 1)
                panicWipeAndKill("USER_PANIC_WIPE")
            }
        }
        topBar.addView(titleTv)
        topBar.addView(
            View(this),
            LinearLayout.LayoutParams(0, 1, 1f),
        )
        topBar.addView(budgetBadge)
        topBar.addView(
            panicBtn,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { leftMargin = dp(8) },
        )
        root.addView(topBar)

        // Search input bar (Q9:A IME_FLAG_NO_PERSONALIZED_LEARNING + NO_SUGGESTIONS)
        val searchBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(10), dp(6), dp(10), dp(6))
        }
        queryInput = EditText(this).apply {
            hint = "匿名検索または https:// URL（履歴非保存）"
            textSize = 13.5f
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            imeOptions = EditorInfo.IME_ACTION_SEARCH or
                EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                EditorInfo.IME_FLAG_NO_EXTRACT_UI
            setTextColor(Color.parseColor("#111111"))
            setHintTextColor(Color.parseColor("#888888"))
            setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_SEARCH) {
                    executeSearchOrNavigate()
                    true
                } else {
                    false
                }
            }
        }
        val goBtn = Button(this).apply {
            text = "検索"
            textSize = 12f
            minWidth = dp(52)
            minimumWidth = dp(52)
            setOnClickListener { executeSearchOrNavigate() }
        }
        val keypadBtn = Button(this).apply {
            text = "鍵盤"
            textSize = 11.5f
            minWidth = dp(48)
            minimumWidth = dp(48)
            setOnClickListener { toggleSimpleKeypad() }
        }
        searchBar.addView(queryInput, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        searchBar.addView(keypadBtn)
        searchBar.addView(goBtn)
        root.addView(searchBar)

        // Control strip: Mode (JSON / Web), JS site toggle, Find-in-page, New ephemeral tab
        val ctrlRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(10), dp(2), dp(10), dp(6))
        }
        modeToggleBtn = Button(this).apply {
            text = "Web検索"
            textSize = 11f
            minHeight = dp(32)
            minimumHeight = dp(32)
            setOnClickListener {
                searchModeJson = !searchModeJson
                updateModeButtonLabel()
            }
        }
        jsToggleBtn = Button(this).apply {
            text = "JS:ON"
            textSize = 11f
            minHeight = dp(32)
            minimumHeight = dp(32)
            setOnClickListener {
                val host = webViewHost ?: return@setOnClickListener
                val next = !host.isJavaScriptEnabled()
                host.setJavaScriptEnabled(next)
                jsToggleBtn.text = if (next) "JS:ON" else "JS:OFF"
            }
        }
        val findBtn = Button(this).apply {
            text = "ページ内検索"
            textSize = 11f
            minHeight = dp(32)
            minimumHeight = dp(32)
            setOnClickListener { promptFindInPage() }
        }
        val newTabBtn = Button(this).apply {
            text = "+揮発タブ"
            textSize = 11f
            minHeight = dp(32)
            minimumHeight = dp(32)
            setOnClickListener { createNewEphemeralTab() }
        }
        ctrlRow.addView(modeToggleBtn)
        ctrlRow.addView(jsToggleBtn)
        ctrlRow.addView(findBtn)
        ctrlRow.addView(newTabBtn)
        root.addView(ctrlRow)

        // Ephemeral tab strip
        tabStrip = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(10), dp(2), dp(10), dp(4))
        }
        root.addView(tabStrip)

        // Status strip
        statusStrip = TextView(this).apply {
            text = "匿名出口・隔離プロキシを検証中..."
            textSize = 11.5f
            setTextColor(Color.parseColor("#333333"))
            setBackgroundColor(Color.parseColor("#F7F7F7"))
            setPadding(dp(12), dp(6), dp(12), dp(6))
        }
        root.addView(statusStrip)

        // Main content host (Search results / Airlock View / Elevated WebView)
        contentHost = FrameLayout(this).apply {
            setBackgroundColor(Color.WHITE)
        }
        root.addView(
            contentHost,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f),
        )

        // Optional built-in simple keypad (Q9:A)
        simpleKeypad = SsManganSimpleKeypadView(
            context = this,
            onAppendChar = { ch -> queryInput.append(ch) },
            onBackspace = {
                val cur = queryInput.text
                if (cur != null && cur.isNotEmpty()) {
                    cur.delete(cur.length - 1, cur.length)
                }
            },
            onSubmit = { executeSearchOrNavigate() },
        ).apply {
            visibility = View.GONE
        }
        root.addView(
            simpleKeypad,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT),
        )

        setContentView(root)
        createNewEphemeralTab()
    }

    private fun updateModeButtonLabel() {
        modeToggleBtn.text = if (searchModeJson) "JSON統合" else "正規Web検索"
    }

    private fun toggleSimpleKeypad() {
        useSimpleKeypad = !useSimpleKeypad
        if (useSimpleKeypad) {
            queryInput.showSoftInputOnFocus = false
            val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.hideSoftInputFromWindow(queryInput.windowToken, 0)
            simpleKeypad.visibility = View.VISIBLE
        } else {
            queryInput.showSoftInputOnFocus = true
            simpleKeypad.visibility = View.GONE
        }
    }

    private fun registerVpnDropMonitor() {
        if (config.hasExternalProxy || vpnNetworkCallback != null) return
        val cm = applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (terminated.get()) return
                val allowed = transport?.probeEgress()?.allowed == true
                if (!allowed) {
                    onVpnEgressLost()
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (terminated.get()) return
                if (!networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    val allowed = transport?.probeEgress()?.allowed == true
                    if (!allowed) {
                        onVpnEgressLost()
                    }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            vpnNetworkCallback = cb
        }
    }

    private fun unregisterVpnDropMonitor() {
        val cb = vpnNetworkCallback ?: return
        vpnNetworkCallback = null
        val cm = applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun onVpnEgressLost() {
        reportDiag(SsManganGatePolicy.DiagEventCode.EGRESS_BLOCKED_FAIL_CLOSED, 0, 1)
        localProxyPort = 0
        proxyOverrideApplied = false
        runCatching { SsManganNativeBridge.stopProxyAndWipe() }
        postUi {
            statusStrip.text = "純フェイルクローズ：VPN 切断を検知したためプロキシと WebView を即時遮断しました"
            statusStrip.setTextColor(Color.parseColor("#B91C1C"))
            webViewHost?.destroyAll()
            webViewHost = null
            showFailClosedPlaceholder()
        }
    }

    private fun bootstrapSecureRuntime() {
        runWorker {
            val client = SsManganTransportClient(applicationContext, config, ::reportDiag)
            transport = client
            val egress = client.probeEgress()
            if (!egress.allowed) {
                reportDiag(SsManganGatePolicy.DiagEventCode.EGRESS_BLOCKED_FAIL_CLOSED, 0, 1)
                postUi {
                    statusStrip.text = "純フェイルクローズ遮断：VPN または外部プロキシを接続してください"
                    statusStrip.setTextColor(Color.parseColor("#B91C1C"))
                    showFailClosedPlaceholder()
                }
                return@runWorker
            }

            val proxyMode = when {
                config.hasExternalProxy -> config.externalProxyType
                egress.vpnActive -> "vpn"
                else -> "fail_closed"
            }
            val startedPort = SsManganNativeBridge.startLoopbackProxy(
                mode = proxyMode,
                proxyHost = config.externalProxyHost,
                proxyPort = config.externalProxyPort,
            ) ?: 0

            val imeStatus = imeGuard?.current()
            postUi {
                localProxyPort = startedPort
                proxyOverrideApplied = false
                if (!config.hasExternalProxy) {
                    registerVpnDropMonitor()
                }
                val egressLabel = if (config.hasExternalProxy) {
                    "外部プロキシ(${config.externalProxyType})"
                } else {
                    "システムVPN検証済"
                }
                val imeWarn = if (imeStatus != null && !imeStatus.allowed) " · IME注意(簡易鍵盤推奨)" else ""
                if (startedPort > 0) {
                    val host = SsManganWebViewHost(
                        context = this,
                        localProxyPort = startedPort,
                        enableFingerprintObserver = config.fingerprintObserverEnabled,
                        initialJavaScriptEnabled = true,
                        onLeakageBudgetChanged = { state, reason, nextUrl ->
                            postUi {
                                budgetBadge.text = "劣化 ${state.score}/100"
                                if (state.score >= 70) {
                                    budgetBadge.setTextColor(Color.parseColor("#B91C1C"))
                                    budgetBadge.setBackgroundColor(Color.parseColor("#FEE2E2"))
                                } else {
                                    budgetBadge.setTextColor(Color.parseColor("#0F5132"))
                                    budgetBadge.setBackgroundColor(Color.parseColor("#EDF7F1"))
                                }
                                if (reason.endsWith("_auto_burn")) {
                                    if (!nextUrl.isNullOrBlank() && SsManganGatePolicy.isAllowedWebViewNavigationUrl(nextUrl)) {
                                        statusStrip.text = "匿名性自動焼却を実行しました（ローテーション ${state.rotationsPerformed}回）"
                                        elevateUrlToWebView(nextUrl)
                                    } else {
                                        webViewHost?.destroyViewOnly()
                                        contentHost.removeAllViews()
                                        statusStrip.text = "匿名性自動焼却により WebView を安全破棄しました（ローテーション ${state.rotationsPerformed}回）"
                                    }
                                }
                            }
                        },
                        onDiag = ::reportDiag,
                        onNavigationChanged = { url, title ->
                            postUi {
                                updateActiveTab(title.ifBlank { url }, url, elevated = true)
                            }
                        },
                        onRendererGone = { didCrash ->
                            postUi {
                                statusStrip.text = if (didCrash) {
                                    "WebView レンダラが異常終了したため安全破棄しました"
                                } else {
                                    "OS メモリ制限によりレンダラが終了しました（再読み込み可）"
                                }
                                contentHost.removeAllViews()
                            }
                        },
                        isEgressAllowed = {
                            !terminated.get() && (transport?.probeEgress()?.allowed == true)
                        },
                    )
                    webViewHost = host
                    host.installServiceWorkerFilter()
                    host.applyStrictProxyOverride(
                        mainExecutor = mainExecutor,
                        onApplied = {
                            if (terminated.get() || isFinishing || isDestroyed) return@applyStrictProxyOverride
                            proxyOverrideApplied = true
                            statusStrip.text = "$egressLabel · ループバック保護稼働 · Airlock優先$imeWarn"
                        },
                        onUnsupported = {
                            if (terminated.get() || isFinishing || isDestroyed) return@applyStrictProxyOverride
                            proxyOverrideApplied = false
                            statusStrip.text = "ProxyOverride 非対応 WebView のため Airlock のみ稼働（フェイルクローズ）"
                            webViewHost?.destroyAll()
                            webViewHost = null
                        },
                    )
                } else {
                    statusStrip.text = "$egressLabel · Rust コア未読込（Airlock/WebView 制限モード）$imeWarn"
                }
            }
        }
    }

    private fun executeSearchOrNavigate() {
        val raw = queryInput.text?.toString()?.trim().orEmpty()
        if (raw.isEmpty()) return

        val client = transport
        if (client == null || !client.probeEgress().allowed) {
            reportDiag(SsManganGatePolicy.DiagEventCode.EGRESS_BLOCKED_FAIL_CLOSED, 0, 1)
            statusStrip.text = "純フェイルクローズ：匿名出口が切断されたため通信を遮断しました"
            showFailClosedPlaceholder()
            return
        }

        if (raw.startsWith("https://", ignoreCase = true) ||
            raw.startsWith("http://", ignoreCase = true) ||
            raw.startsWith("file:", ignoreCase = true) ||
            raw.startsWith("javascript:", ignoreCase = true) ||
            raw.startsWith("intent:", ignoreCase = true)
        ) {
            openTargetUrl(raw)
            return
        }

        if (searchModeJson && (config.hasBraveByok || config.hasCustomSearxng)) {
            val gen = navGeneration.incrementAndGet()
            statusStrip.text = "隔離メタ検索を実行中（isolatedProcess検疫 + uBlacklist再ランク）..."
            runWorker {
                try {
                    val out = client.executeJsonMetaSearch(raw, currentCategory)
                    postUi {
                        if (navGeneration.get() != gen) return@postUi
                        renderJsonSearchResults(out.resultsJson, out.activeEngines, out.latencyMs)
                    }
                } catch (t: Exception) {
                    postUi {
                        if (navGeneration.get() != gen) return@postUi
                        statusStrip.text = "JSON検索失敗（フェイルクローズ）：${t.message ?: "unknown"}"
                    }
                }
            }
        } else {
            val preset = SsManganGatePolicy.WebSearchPreset.fromId(config.webSearchPresetId)
            val encoded = java.net.URLEncoder.encode(raw, "UTF-8")
            val searchUrl = when (preset) {
                SsManganGatePolicy.WebSearchPreset.STARTPAGE ->
                    "https://www.startpage.com/do/search?query=$encoded&language=nihongo"
                SsManganGatePolicy.WebSearchPreset.DUCKDUCKGO_LITE ->
                    "https://lite.duckduckgo.com/lite/?q=$encoded&kl=jp-jp"
                SsManganGatePolicy.WebSearchPreset.BRAVE_WEB ->
                    "https://search.brave.com/search?q=$encoded&country=jp&lang=ja"
            }
            if (preset == SsManganGatePolicy.WebSearchPreset.DUCKDUCKGO_LITE && config.airlockDefaultEnabled) {
                openTargetUrl(searchUrl)
            } else {
                elevateUrlToWebView(searchUrl)
            }
        }
    }

    private fun openTargetUrl(rawUrl: String) {
        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(rawUrl)) {
            statusStrip.text = "非HTTPS・ローカルIP・危険スキームのため通信を遮断しました（フェイルクローズ）"
            return
        }
        if (!config.airlockDefaultEnabled) {
            elevateUrlToWebView(rawUrl)
            return
        }
        val client = transport ?: return
        val gen = navGeneration.incrementAndGet()
        statusStrip.text = "Airlock ゼロJS検疫取得中（スクリプト・画像・X-Requested-With ゼロ）..."
        runWorker {
            try {
                val doc = client.fetchAndSanitizeAirlock(rawUrl)
                postUi {
                    if (navGeneration.get() != gen) return@postUi
                    webViewHost?.destroyViewOnly()
                    val av = airlockView ?: SsManganAirlockView(
                        context = this,
                        onLinkClicked = { nextUrl -> openTargetUrl(nextUrl) },
                        onElevateToWebView = { url -> confirmAndElevateToWebView(url) },
                        onCopyUrl = { url ->
                            secureClipboard?.copy(url, "SS Mangan URL")
                            statusStrip.text = "URLを機密コピーしました（30秒後に自動消去）"
                        },
                    ).also { airlockView = it }
                    av.renderDocument(doc)
                    contentHost.removeAllViews()
                    contentHost.addView(
                        av,
                        FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT,
                        ),
                    )
                    val title = doc.optString("title", rawUrl)
                    val finalUrl = doc.optString("source_url", rawUrl)
                    updateActiveTab(title, finalUrl, elevated = false)
                    statusStrip.text = "Airlock ゼロJS表示中 · 外部通信停止済"
                }
            } catch (t: Exception) {
                postUi {
                    if (navGeneration.get() != gen) return@postUi
                    statusStrip.text = "Airlock 取得失敗（遮断）：${t.message ?: "error"}"
                }
            }
        }
    }

    private fun confirmAndElevateToWebView(url: String) {
        if (terminated.get() || isFinishing || isDestroyed) return
        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(url)) {
            statusStrip.text = "許可されない URL のため WebView 昇格を拒否しました"
            return
        }
        runCatching { activeDialog?.dismiss() }
        activeDialog = AlertDialog.Builder(this)
            .setTitle("隔離 WebView へ昇格しますか？")
            .setMessage(
                "動的サイト表示のため Android System WebView へ昇格します。\n" +
                    "・Rust ループバックプロキシ＋WebRTC無効化＋劣化スコア自動焼却が適用されます。\n" +
                    "・注意：WebView 仕様上 X-Requested-With 露出および JS 実行リスクが伴います。",
            )
            .setNegativeButton("キャンセル", null)
            .setPositiveButton("昇格して開く") { _, _ -> elevateUrlToWebView(url) }
            .show()
    }

    private fun elevateUrlToWebView(url: String) {
        if (terminated.get() || isFinishing || isDestroyed) return
        if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(url)) {
            statusStrip.text = "非HTTPS・ローカルIP・危険スキームのため WebView 昇格を拒否しました（フェイルクローズ）"
            return
        }
        val host = webViewHost
        if (host == null || localProxyPort <= 0 || !proxyOverrideApplied) {
            statusStrip.text = "隔離プロキシ（ProxyOverride）未確立のため WebView 昇格を拒否しました（フェイルクローズ）"
            return
        }
        val client = transport
        if (client == null || !client.probeEgress().allowed) {
            statusStrip.text = "匿名出口未確立のため WebView 昇格を拒否しました（フェイルクローズ）"
            return
        }
        val gen = navGeneration.incrementAndGet()
        reportDiag(SsManganGatePolicy.DiagEventCode.WEBVIEW_ELEVATED, 0, 1)
        val hostName = runCatching { java.net.URI(url).host.orEmpty() }.getOrDefault("")
        statusStrip.text = "DoH 名前解決・隔離 WebView を起動中..."
        // Resolve host via DoH synchronously on worker (bounded timeout) BEFORE attaching WebView
        // so Rust loopback proxy's DoH cache is populated prior to the initial CONNECT.
        runWorker {
            if (hostName.isNotEmpty() && !SsManganGatePolicy.isPrivateOrLoopbackHost(hostName)) {
                runCatching { client.resolveHostViaDoh(hostName) }
            }
            postUi {
                if (navGeneration.get() != gen || terminated.get() || isFinishing || isDestroyed) return@postUi
                val activeHost = webViewHost
                if (activeHost == null || localProxyPort <= 0 || !proxyOverrideApplied) {
                    statusStrip.text = "隔離プロキシ（ProxyOverride）未確立のため WebView 昇格を拒否しました（フェイルクローズ）"
                    showFailClosedPlaceholder()
                    return@postUi
                }
                if (!client.probeEgress().allowed) {
                    statusStrip.text = "匿名出口が切断されたため WebView 昇格を中止しました（フェイルクローズ）"
                    showFailClosedPlaceholder()
                    return@postUi
                }
                try {
                    val wv = activeHost.createOrRotateView(url)
                    contentHost.removeAllViews()
                    contentHost.addView(
                        wv,
                        FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT,
                        ),
                    )
                    updateActiveTab(hostName.ifBlank { url }, url, elevated = true)
                    statusStrip.text = "隔離 WebView 表示中（プロファイル自動焼却監視）"
                } catch (t: Exception) {
                    statusStrip.text = "隔離 WebView 初期化失敗（遮断）：${t.javaClass.simpleName}"
                    showFailClosedPlaceholder()
                }
            }
        }
    }

    private fun renderJsonSearchResults(summary: org.json.JSONObject, engines: List<String>, latencyMs: Int) {
        webViewHost?.destroyViewOnly()
        val results: JSONArray = summary.optJSONArray("results") ?: JSONArray()
        val hidden = summary.optInt("hidden_count", 0)
        val dedup = summary.optInt("deduplicated_count", 0)
        val shownLimit = minOf(results.length(), 100)
        statusStrip.text = "検索完了 ${latencyMs}ms · ${results.length()}件（除外 $hidden · 重複統合 $dedup · ${engines.joinToString("+")}）"

        val list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(10), dp(14), dp(24))
            setBackgroundColor(Color.WHITE)
        }
        if (results.length() == 0) {
            list.addView(
                TextView(this).apply {
                    text = "条件に一致する検索結果がありませんでした。"
                    textSize = 13.5f
                    setTextColor(Color.parseColor("#555555"))
                },
            )
        }
        for (i in 0 until shownLimit) {
            val item = results.optJSONObject(i) ?: continue
            val title = item.optString("title", "").filter { it.code >= 0x20 && it.code != 0x7F }.take(200)
            val url = item.optString("url", "")
            if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(url)) continue
            val host = item.optString("host", "").filter { it.code >= 0x20 && it.code != 0x7F }.take(128)
            val snippet = item.optString("snippet", "").filter { it.code >= 0x20 && it.code != 0x7F }.take(400)
            val boosted = item.optBoolean("boosted", false)
            val idnWarn = item.optBoolean("idn_warning", false)

            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(Color.parseColor("#F9FAFB"))
                setPadding(dp(12), dp(10), dp(12), dp(10))
                setOnClickListener { openTargetUrl(url) }
            }
            card.addView(
                TextView(this).apply {
                    text = buildString {
                        if (boosted) append("[一次情報優先] ")
                        if (idnWarn) append("[IDN注意] ")
                        append(title.ifBlank { url })
                    }
                    textSize = 14.5f
                    setTypeface(Typeface.DEFAULT_BOLD)
                    setTextColor(Color.parseColor("#111111"))
                },
            )
            card.addView(
                TextView(this).apply {
                    text = host
                    textSize = 11f
                    setTextColor(Color.parseColor("#0F5132"))
                },
            )
            if (snippet.isNotBlank()) {
                card.addView(
                    TextView(this).apply {
                        text = snippet
                        textSize = 12.5f
                        setTextColor(Color.parseColor("#444444"))
                    },
                )
            }
            list.addView(
                card,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { bottomMargin = dp(8) },
            )
        }
        val scroll = ScrollView(this).apply { addView(list) }
        contentHost.removeAllViews()
        contentHost.addView(scroll)
    }

    private fun showFailClosedPlaceholder() {
        webViewHost?.destroyViewOnly()
        val tv = TextView(this).apply {
            text = "SS Mangan 純フェイルクローズ待機中（Q21:A）\n\n" +
                "システム VPN または設定済み外部プロキシが確認できないため、\n" +
                "実 IP アドレス漏洩防止のため通信を全面遮断しています。\n\n" +
                "VPN を有効化するか DAYTOOL の SS Mangan 設定で外部プロキシを指定して再起動してください。"
            textSize = 13.5f
            setTextColor(Color.parseColor("#B91C1C"))
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        contentHost.removeAllViews()
        contentHost.addView(tv)
    }

    private fun promptFindInPage() {
        if (terminated.get() || isFinishing || isDestroyed) return
        val input = EditText(this).apply {
            hint = "ページ内検索語句"
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                EditorInfo.IME_FLAG_NO_EXTRACT_UI
        }
        runCatching { activeDialog?.dismiss() }
        activeDialog = AlertDialog.Builder(this)
            .setTitle("ページ内検索")
            .setView(input)
            .setNegativeButton("解除") { _, _ -> webViewHost?.findInPage("") }
            .setPositiveButton("検索") { _, _ -> webViewHost?.findInPage(input.text?.toString().orEmpty()) }
            .show()
    }

    private fun createNewEphemeralTab() {
        if (tabs.size >= MAX_EPHEMERAL_TABS) {
            tabs.removeAt(0)
        }
        val tab = EphemeralTab(id = nextTabId++, title = "新規揮発", url = "")
        tabs.add(tab)
        activeTabId = tab.id
        rebuildTabStrip()
    }

    private fun updateActiveTab(title: String, url: String, elevated: Boolean) {
        val t = tabs.firstOrNull { it.id == activeTabId } ?: return
        t.title = title.take(14)
        t.url = url
        t.isElevatedWebView = elevated
        rebuildTabStrip()
    }

    private fun rebuildTabStrip() {
        tabStrip.removeAllViews()
        for (tab in tabs.toList()) {
            val btn = Button(this).apply {
                text = "${if (tab.id == activeTabId) "● " else ""}${tab.title} ×"
                textSize = 10.5f
                minHeight = dp(28)
                minimumHeight = dp(28)
                setPadding(dp(8), dp(2), dp(8), dp(2))
                setOnClickListener {
                    if (tab.id == activeTabId && tabs.size > 1) {
                        tabs.remove(tab)
                        activeTabId = tabs.last().id
                        webViewHost?.destroyAll()
                        contentHost.removeAllViews()
                        rebuildTabStrip()
                    } else {
                        activeTabId = tab.id
                        rebuildTabStrip()
                        if (SsManganGatePolicy.isAllowedWebViewNavigationUrl(tab.url)) {
                            openTargetUrl(tab.url)
                        }
                    }
                }
            }
            tabStrip.addView(btn)
        }
    }

    private fun reportDiag(code: SsManganGatePolicy.DiagEventCode, latencyMs: Int, metric: Int) {
        val msg = Message.obtain(null, SsManganBrokerService.MSG_REPORT_DIAG).apply {
            data = Bundle().apply {
                putString(SsManganBrokerService.KEY_NONCE, sessionNonce)
                putString(SsManganBrokerService.KEY_DIAG_CODE, code.name)
                putInt(SsManganBrokerService.KEY_DIAG_LATENCY_MS, latencyMs)
                putInt(SsManganBrokerService.KEY_DIAG_METRIC, metric)
            }
        }
        runCatching { brokerMessenger?.send(msg) }
    }

    private fun registerBackGuard() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val cb = OnBackInvokedCallback {
                panicWipeAndKill("BACK_EXIT")
            }
            backCallback = cb
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                cb,
            )
        }
    }

    @Suppress("OVERRIDE_DEPRECATION")
    override fun onBackPressed() {
        panicWipeAndKill("BACK_EXIT")
    }

    override fun onPause() {
        webViewHost?.onPause()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        webViewHost?.onResume()
    }

    /** Q5:A Zero-Persistence: background transition immediately wipes and terminates `:ss_mangan`. */
    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) {
            panicWipeAndKill("BACKGROUND_ZERO_PERSISTENCE")
        }
    }

    override fun onDestroy() {
        if (!terminated.get()) {
            releaseResourcesOnly()
        }
        super.onDestroy()
    }

    private fun releaseResourcesOnly(beforeBrokerUnbind: (() -> Unit)? = null) {
        unregisterVpnDropMonitor()
        proxyOverrideApplied = false
        localProxyPort = 0
        handshakeTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        handshakeTimeoutRunnable = null
        runCatching { activeDialog?.dismiss() }
        activeDialog = null
        runCatching { if (::queryInput.isInitialized) queryInput.text?.clear() }
        runCatching { secureClipboard?.clearIfOurs() }
        runCatching { secureClipboard?.release() }
        secureClipboard = null
        runCatching { webViewHost?.destroyAll() }
        webViewHost = null
        beforeBrokerUnbind?.invoke()
        if (brokerBindAttempted) {
            runCatching { unbindService(brokerConn) }
            brokerBindAttempted = false
        }
        brokerMessenger = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            backCallback?.let { runCatching { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it) } }
            backCallback = null
        }
        worker.shutdownNow()
        mainHandler.removeCallbacksAndMessages(null)
    }

    private fun panicWipeAndKill(reason: String) {
        if (!terminated.compareAndSet(false, true)) return
        val nonceToClose = sessionNonce
        sessionNonce = ""
        config = SsManganConfigStore.Config()
        tabs.clear()
        val broker = brokerMessenger
        runCatching { SsManganNativeBridge.stopProxyAndWipe() }
        // Destroy WebView & wipe profile BEFORE signaling MSG_SESSION_CLOSED so Chromium halts
        // writing to `app_webview_ss_mangan` prior to the broker's residual directory sweep.
        releaseResourcesOnly(
            beforeBrokerUnbind = {
                if (nonceToClose.isNotEmpty()) {
                    runCatching {
                        val closeMsg = Message.obtain(null, SsManganBrokerService.MSG_SESSION_CLOSED).apply {
                            data = Bundle().apply {
                                putString(SsManganBrokerService.KEY_NONCE, nonceToClose)
                                putString(SsManganBrokerService.KEY_REASON, reason)
                            }
                        }
                        broker?.send(closeMsg)
                    }
                }
            },
        )
        finishAndRemoveTask()
        // Kill isolated `:ss_mangan` process immediately so all RAM / Chromium pages vanish.
        mainHandler.postDelayed({ Process.killProcess(Process.myPid()) }, 120L)
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
