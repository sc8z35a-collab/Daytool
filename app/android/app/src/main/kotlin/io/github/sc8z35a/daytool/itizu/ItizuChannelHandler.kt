package io.github.sc8z35a.daytool.itizu

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.github.sc8z35a.daytool.pass.internal.PassMonotonicClock
import io.github.sc8z35a.daytool.security.SecurityEngine
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Flutter MethodChannel (`io.github.sc8z35a.daytool/itizu`) and EventChannel
 * (`io.github.sc8z35a.daytool/itizu_events`) bridge for **Country Itizu**.
 */
class ItizuChannelHandler(
    private val activity: Activity,
    messenger: BinaryMessenger,
    private val securityEngine: SecurityEngine,
) : MethodChannel.MethodCallHandler {

    companion object {
        const val CH_METHODS = "io.github.sc8z35a.daytool/itizu"
        const val CH_EVENTS = "io.github.sc8z35a.daytool/itizu_events"

        const val REQ_LOCATION_PERMS = 46101
        const val REQ_IMPORT_PACK_SAF = 46102
        const val REQ_CREATE_EXPORT_DOC = 46103

        private const val MAX_HORIZON_TABLE_BYTES = 32L * 1024L * 1024L
        private const val MAX_MANIFEST_BYTES = 4L * 1024L * 1024L
        private const val MAX_ROUTE_POINTS = 20_000

        internal fun sanitizeExportFileName(raw: String): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\').trim()
            if (base.isEmpty() || base == "." || base == "..") return "country_itizu_export.json"
            val cleaned = base
                .replace(Regex("[^A-Za-z0-9._-]"), "_")
                .replace("..", "_")
                .trimStart('.')
            if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") return "country_itizu_export.json"
            return cleaned.take(120)
        }

        internal fun validateAnchorCommitTransition(
            existingStatus: ItizuAnchorReadStatus,
            existing: ItizuAnchorSnapshot?,
            incoming: ItizuAnchorSnapshot,
        ) {
            if (existingStatus == ItizuAnchorReadStatus.INVALID) {
                throw IllegalStateException("Existing hardware anchor is corrupted; reconcile required")
            }
            if (existingStatus != ItizuAnchorReadStatus.OK || existing == null) return
            if (existing.tamperHalted && !incoming.tamperHalted) {
                throw SecurityException("Cannot clear persisted tamper halt via anchor commit")
            }
            if (incoming.stateSeq < existing.stateSeq) {
                throw SecurityException("Monotonic stateSeq rollback rejected (${incoming.stateSeq} < ${existing.stateSeq})")
            }
            if (incoming.stateSeq == existing.stateSeq) {
                val diverged = incoming.isLocked != existing.isLocked ||
                    incoming.missionId != existing.missionId ||
                    incoming.spotId != existing.spotId ||
                    incoming.season != existing.season ||
                    incoming.seasonCommitRoot != existing.seasonCommitRoot ||
                    incoming.spotIndex != existing.spotIndex ||
                    incoming.targetLat.toBits() != existing.targetLat.toBits() ||
                    incoming.targetLon.toBits() != existing.targetLon.toBits() ||
                    incoming.chainHeadSeq != existing.chainHeadSeq ||
                    incoming.chainHeadSha512 != existing.chainHeadSha512
                if (diverged) {
                    throw SecurityException("Core anchor state mutation without stateSeq increment rejected")
                }
            }
        }
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "itizu-channel-io").apply { isDaemon = true }
    }
    private val methodChannel = MethodChannel(messenger, CH_METHODS)
    private val eventChannel = EventChannel(messenger, CH_EVENTS)
    private val disposed = AtomicBoolean(false)
    private val keys = ItizuKeystoreManager()
    private val clock = PassMonotonicClock(context)
    private val anchorDir = File(context.filesDir, "itizu_vault")
    private val packRootDir = File(context.filesDir, "itizu_packs")
    private val activePackDir = File(packRootDir, "active")
    private val stagingPackDir = File(packRootDir, "staging")
    private val anchorStore = ItizuAnchorFileStore(anchorDir, keys)

    @Volatile
    private var eventSink: EventChannel.EventSink? = null
    private var pendingPermResult: MethodChannel.Result? = null
    private var pendingPackImportResult: MethodChannel.Result? = null
    private var pendingPackPubKeyHex: String = ""
    private var pendingExportResult: MethodChannel.Result? = null
    private var pendingExportContent: String = ""

    private val gnssController = ItizuGnssController(context, securityEngine) { payload ->
        if (!disposed.get()) {
            runCatching { eventSink?.success(payload) }
        }
    }

    init {
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                eventSink = if (disposed.get()) null else events
            }
            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
        runCatching {
            worker.execute {
                if (disposed.get()) return@execute
                runCatching { keys.ensureKeys() }
                loadHorizonTableIfPresent()
            }
        }
    }

    private fun singleShot(raw: MethodChannel.Result): MethodChannel.Result {
        val replied = AtomicBoolean(false)
        return object : MethodChannel.Result {
            override fun success(result: Any?) {
                if (replied.compareAndSet(false, true)) {
                    runCatching { raw.success(result) }
                }
            }
            override fun error(errorCode: String, errorMessage: String?, errorDetails: Any?) {
                if (replied.compareAndSet(false, true)) {
                    runCatching { raw.error(errorCode, errorMessage, errorDetails) }
                }
            }
            override fun notImplemented() {
                if (replied.compareAndSet(false, true)) {
                    runCatching { raw.notImplemented() }
                }
            }
        }
    }

    private fun safeInt(value: Any?, default: Int): Int {
        val n = value as? Number ?: return default
        val l = n.toLong()
        return if (l in Int.MIN_VALUE.toLong()..Int.MAX_VALUE.toLong()) l.toInt() else default
    }

    private fun loadHorizonTableIfPresent() {
        val f = File(activePackDir, "aichi_horizon_v1.bin")
        if (f.isFile && f.length() in 12L..MAX_HORIZON_TABLE_BYTES) {
            runCatching { gnssController.loadDemHorizonTable(f.readBytes()) }
        }
    }

    private fun runWorker(result: MethodChannel.Result, errorCode: String, block: () -> Any?) {
        if (disposed.get()) {
            main.post { result.error("DISPOSED", "Itizu handler disposed", null) }
            return
        }
        try {
            worker.execute {
                if (disposed.get()) {
                    main.post { result.error("DISPOSED", "Itizu handler disposed", null) }
                    return@execute
                }
                try {
                    val value = block()
                    main.post { result.success(value) }
                } catch (e: Exception) {
                    main.post { result.error(errorCode, e.message ?: e.javaClass.simpleName, null) }
                }
            }
        } catch (_: RejectedExecutionException) {
            main.post { result.error("DISPOSED", "Itizu handler disposed", null) }
        }
    }

    fun onCriticalSecurityDetected(reason: String) {
        gnssController.markSecuaTamperCritical()
        gnssController.stopTracking()
        if (disposed.get()) return
        main.post {
            if (!disposed.get()) {
                runCatching {
                    eventSink?.success(mapOf("type" to "security_critical", "reason" to reason))
                }
            }
        }
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
        eventSink = null
        val permCb = pendingPermResult
        pendingPermResult = null
        val packCb = pendingPackImportResult
        pendingPackImportResult = null
        pendingPackPubKeyHex = ""
        val expCb = pendingExportResult
        pendingExportResult = null
        pendingExportContent = ""
        main.removeCallbacksAndMessages(null)
        permCb?.let { main.post { it.success(false) } }
        packCb?.let { main.post { it.error("DISPOSED", "Itizu handler disposed", null) } }
        expCb?.let { main.post { it.error("DISPOSED", "Itizu handler disposed", null) } }
        gnssController.dispose()
        worker.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, rawResult: MethodChannel.Result) {
        val result = singleShot(rawResult)
        if (disposed.get()) {
            result.error("DISPOSED", "Itizu handler disposed", null)
            return
        }
        when (call.method) {
            "checkEnvironment" -> {
                runWorker(result, "ENV_CHECK_FAILED") {
                    val protection = runCatching { keys.ensureKeys() }.getOrDefault("AndroidKeyStore")
                    val caps = gnssController.probeCapabilities().toMutableMap()
                    caps["apiLevel"] = Build.VERSION.SDK_INT
                    caps["is64Bit"] = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        Process.is64Bit()
                    } else {
                        Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
                    }
                    caps["manufacturer"] = Build.MANUFACTURER ?: ""
                    caps["model"] = Build.MODEL ?: ""
                    caps["isXiaomiHyperOs"] = (Build.MANUFACTURER ?: "").lowercase(Locale.ROOT).let {
                        it.contains("xiaomi") || it.contains("poco") || it.contains("redmi")
                    }
                    caps["keystoreProtection"] = protection
                    caps["publicKeySpkiBase64"] = runCatching { keys.publicKeySpkiBase64() }.getOrDefault("")
                    caps["installedPack"] = inspectInstalledPack()
                    caps
                }
            }
            "requestLocationPermissions" -> handleLocationPermissions(result)
            "openHyperOsSettings" -> {
                val target = call.argument<String>("target") ?: "app_details"
                val opened = openDeviceSetting(target)
                result.success(opened)
            }
            "reconcileDualAnchor" -> {
                val dbStatusStr = call.argument<String>("dbStatus") ?: "MISSING"
                val dbMap = call.argument<Map<String, Any?>>("dbSnapshot")
                runWorker(result, "RECONCILE_FAILED") {
                    keys.ensureKeys()
                    val dbStatus = ItizuAnchorReadStatus.valueOf(dbStatusStr)
                    val dbSnap = dbMap?.let { snapshotFromMap(it) }
                    val (sealStatus, sealSnap) = anchorStore.read()
                    val nowClock = clock.now()
                    val res = ItizuDualAnchorPolicy.reconcile(
                        dbStatus = dbStatus,
                        dbState = dbSnap,
                        sealStatus = sealStatus,
                        sealState = sealSnap,
                        now = nowClock,
                    )
                    var sealMac = ""
                    var sealSig = ""
                    if (res.action == ItizuReconcileAction.HEAL_SEAL_FROM_DB ||
                        res.action == ItizuReconcileAction.TAMPER_HALT
                    ) {
                        val pair = anchorStore.write(res.authoritative)
                        sealMac = pair.first
                        sealSig = pair.second
                    }
                    if (res.auditCode != null) {
                        runCatching {
                            securityEngine.appendSecuaAuditEvent(
                                eventCode = res.auditCode,
                                severity = if (res.action == ItizuReconcileAction.TAMPER_HALT) "critical" else "warning",
                                layer = "L22",
                                detail = "country_itizu:${res.detail}",
                            )
                        }
                    }
                    mapOf(
                        "action" to res.action.name,
                        "auditCode" to res.auditCode,
                        "detail" to res.detail,
                        "snapshot" to snapshotToMap(res.authoritative),
                        "sealMacHex" to sealMac,
                        "sealEcdsaSigBase64" to sealSig,
                        "clockElapsedMs" to nowClock.elapsedMs,
                        "clockBootCount" to (nowClock.bootCount ?: -1),
                    )
                }
            }
            "commitAnchorState" -> {
                val snapMap = call.argument<Map<String, Any?>>("snapshot")
                if (snapMap == null) {
                    result.error("INVALID_ARG", "snapshot missing", null)
                    return
                }
                runWorker(result, "ANCHOR_COMMIT_FAILED") {
                    ItizuLocationForegroundService.withBoundedCommitWakeLock(context) {
                        keys.ensureKeys()
                        val (existingStatus, existingSnap) = anchorStore.read()
                        val nowClock = clock.now()
                        if (existingStatus == ItizuAnchorReadStatus.OK &&
                            existingSnap != null &&
                            ItizuDualAnchorPolicy.clockRolledBack(existingSnap, nowClock)
                        ) {
                            throw SecurityException("Monotonic clock rollback detected on hardware anchor; reconcile required")
                        }
                        val incoming = snapshotFromMap(snapMap)
                        validateAnchorCommitTransition(existingStatus, existingSnap, incoming)
                        val preservedBoot = nowClock.bootCount
                            ?: existingSnap?.lastBootCount
                            ?: incoming.lastBootCount
                        val snap = incoming.copy(
                            lastElapsedMs = nowClock.elapsedMs,
                            lastBootCount = preservedBoot,
                        )
                        val (macHex, ecdsaSig) = anchorStore.write(snap)
                        mapOf(
                            "sealMacHex" to macHex,
                            "sealEcdsaSigBase64" to ecdsaSig,
                            "clockElapsedMs" to nowClock.elapsedMs,
                            "clockBootCount" to preservedBoot,
                        )
                    }
                }
            }
            "generateSeasonCommitment" -> {
                val season = safeInt(call.argument<Any?>("season"), 1)
                val rawSpotIds = call.argument<List<*>>("spotIds") ?: emptyList<Any?>()
                val spotIds = rawSpotIds.mapNotNull { it as? String }
                if (spotIds.size != rawSpotIds.size) {
                    result.error("INVALID_ARG", "spotIds must contain only strings", null)
                    return
                }
                runWorker(result, "COMMIT_GEN_FAILED") {
                    val commit = ItizuCommitRevealEngine.generateSeasonCommitment(season, spotIds)
                    val itemsList = commit.items.map {
                        mapOf("index" to it.index, "spotId" to it.spotId, "saltHex" to it.saltHex)
                    }
                    mapOf(
                        "season" to commit.season,
                        "merkleRootHex" to commit.merkleRootHex,
                        "items" to itemsList,
                    )
                }
            }
            "generateMerkleProof" -> {
                val season = safeInt(call.argument<Any?>("season"), 1)
                val targetIndex = safeInt(call.argument<Any?>("targetIndex"), 0)
                val rawItems = call.argument<List<*>>("items") ?: emptyList<Any?>()
                runWorker(result, "MERKLE_PROOF_FAILED") {
                    val items = rawItems.map { entry ->
                        val m = entry as? Map<*, *> ?: throw IllegalArgumentException("Invalid commitment item")
                        val idx = (m["index"] as? Number)?.toInt()
                            ?: throw IllegalArgumentException("Missing item index")
                        val spotId = m["spotId"] as? String
                            ?: throw IllegalArgumentException("Missing spotId")
                        val saltHex = m["saltHex"] as? String
                            ?: throw IllegalArgumentException("Missing saltHex")
                        ItizuCommitRevealEngine.SeasonCommitmentItem(
                            index = idx,
                            spotId = spotId,
                            saltHex = saltHex,
                        )
                    }
                    val proof = ItizuCommitRevealEngine.generateMerkleProof(season, items, targetIndex)
                    proof.map {
                        mapOf("siblingHashHex" to it.siblingHashHex, "isRightSibling" to it.isRightSibling)
                    }
                }
            }
            "signArrivalRecord" -> {
                val prevHash = call.argument<String>("prevEntrySha512")
                    ?: ItizuHashChainAndProof.GENESIS_HASH_SHA512
                val canonicalPayload = call.argument<String>("canonicalPayloadJson") ?: "{}"
                runWorker(result, "SIGN_ARRIVAL_FAILED") {
                    keys.ensureKeys()
                    val entrySha512 = ItizuHashChainAndProof.computeEntrySha512(prevHash, canonicalPayload)
                    val sigBase64 = keys.signEcdsaP256Base64(entrySha512.toByteArray(Charsets.UTF_8))
                    val spkiBase64 = keys.publicKeySpkiBase64()
                    mapOf(
                        "entrySha512" to entrySha512,
                        "signatureBase64" to sigBase64,
                        "publicKeySpkiBase64" to spkiBase64,
                    )
                }
            }
            "computeGeodesicInverse" -> {
                val lat1 = call.argument<Number>("lat1")?.toDouble()
                val lon1 = call.argument<Number>("lon1")?.toDouble()
                val lat2 = call.argument<Number>("lat2")?.toDouble()
                val lon2 = call.argument<Number>("lon2")?.toDouble()
                if (lat1 == null || lon1 == null || lat2 == null || lon2 == null ||
                    !lat1.isFinite() || !lon1.isFinite() || !lat2.isFinite() || !lon2.isFinite() ||
                    lat1 !in -90.0..90.0 || lon1 !in -180.0..180.0 ||
                    lat2 !in -90.0..90.0 || lon2 !in -180.0..180.0
                ) {
                    result.error("INVALID_ARG", "Invalid coordinates", null)
                    return
                }
                val g = ItizuGeodesic.inverse(lat1, lon1, lat2, lon2)
                result.success(mapOf("distanceM" to g.distanceMeters, "bearingDeg" to g.initialBearingDeg))
            }
            "computeBicycleRoute" -> {
                val startLat = call.argument<Number>("startLat")?.toDouble() ?: 35.1709
                val startLon = call.argument<Number>("startLon")?.toDouble() ?: 136.8815
                val targetLat = call.argument<Number>("targetLat")?.toDouble() ?: 35.0912
                val targetLon = call.argument<Number>("targetLon")?.toDouble() ?: 137.5582
                if (!startLat.isFinite() || !startLon.isFinite() || !targetLat.isFinite() || !targetLon.isFinite() ||
                    startLat !in -90.0..90.0 || startLon !in -180.0..180.0 ||
                    targetLat !in -90.0..90.0 || targetLon !in -180.0..180.0
                ) {
                    result.error("INVALID_ARG", "Invalid route coordinates", null)
                    return
                }
                val targetElev = call.argument<Number>("targetElevationM")?.toDouble() ?: 200.0
                val profile = ItizuBicycleProfile.fromId(call.argument<String>("profile"))
                runWorker(result, "ROUTE_FAILED") {
                    val graphFile = File(activePackDir, "aichi_graph_v1.json")
                    val loaded = ItizuOfflineBicycleRouter.loadGraphFromFile(graphFile)
                    val route = if (loaded != null) {
                        ItizuOfflineBicycleRouter.routeOnGraph(
                            nodes = loaded.first,
                            edges = loaded.second,
                            startLat = startLat,
                            startLon = startLon,
                            goalLat = targetLat,
                            goalLon = targetLon,
                            profile = profile,
                        )
                    } else null
                    val finalRoute = route ?: ItizuOfflineBicycleRouter.buildCorridorFallback(
                        startLat = startLat,
                        startLon = startLon,
                        targetLat = targetLat,
                        targetLon = targetLon,
                        targetElevationM = targetElev,
                        profile = profile,
                    )
                    mapOf(
                        "points" to finalRoute.points.map { listOf(it.lat, it.lon) },
                        "totalDistanceM" to finalRoute.totalDistanceM,
                        "elevationGainM" to finalRoute.elevationGainM,
                        "elevationLossM" to finalRoute.elevationLossM,
                        "profile" to finalRoute.profile.id,
                        "engineMode" to finalRoute.engineMode,
                    )
                }
            }
            "startTrackingMission" -> {
                val spotName = call.argument<String>("spotName") ?: "愛知の田舎"
                val targetLat = call.argument<Number>("targetLat")?.toDouble()
                val targetLon = call.argument<Number>("targetLon")?.toDouble()
                if (targetLat == null || targetLon == null ||
                    !targetLat.isFinite() || !targetLon.isFinite() ||
                    targetLat !in -90.0..90.0 || targetLon !in -180.0..180.0
                ) {
                    result.success(false)
                    return
                }
                val targetElev = call.argument<Number>("targetElevationM")?.toDouble() ?: 0.0
                val rawHorizon = call.argument<List<*>>("horizonProfileDeg")
                val horizonArr = if (rawHorizon != null && rawHorizon.size == 36) {
                    DoubleArray(36) { idx ->
                        val v = (rawHorizon[idx] as? Number)?.toDouble() ?: 10.0
                        if (v.isFinite()) v.coerceIn(0.0, 90.0) else 10.0
                    }
                } else null
                val rawRoute = call.argument<List<*>>("routePoints") ?: emptyList<Any?>()
                val routePts = rawRoute.take(MAX_ROUTE_POINTS).mapNotNull { entry ->
                    val pair = entry as? List<*> ?: return@mapNotNull null
                    if (pair.size < 2) return@mapNotNull null
                    val lat = (pair[0] as? Number)?.toDouble() ?: return@mapNotNull null
                    val lon = (pair[1] as? Number)?.toDouble() ?: return@mapNotNull null
                    if (lat.isFinite() && lon.isFinite() && lat in -90.0..90.0 && lon in -180.0..180.0) {
                        ItizuHmmMapMatcher.LatLon(lat, lon)
                    } else null
                }
                val useFgs = call.argument<Boolean>("useForegroundService") ?: true
                val ok = gnssController.startMissionTracking(
                    spotName = spotName,
                    targetLat = targetLat,
                    targetLon = targetLon,
                    targetElevationM = targetElev,
                    spotHorizon36 = horizonArr,
                    route = routePts,
                    startForegroundService = useFgs,
                )
                result.success(ok)
            }
            "stopTrackingMission" -> {
                gnssController.stopTracking()
                result.success(true)
            }
            "triggerAgnssPrewarm" -> {
                result.success(gnssController.triggerAgnssPrewarm())
            }
            "importOfflinePackFromSaf" -> {
                if (activity.isFinishing || activity.isDestroyed) {
                    result.error("ACTIVITY_DESTROYED", "画面が終了しています", null)
                    return
                }
                val pubKeyHex = call.argument<String>("pinnedPubKeyHex") ?: ""
                if (pendingPackImportResult != null) {
                    result.error("BUSY", "パック読込処理が進行中です", null)
                    return
                }
                pendingPackImportResult = result
                pendingPackPubKeyHex = pubKeyHex
                val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "application/zip"
                }
                try {
                    @Suppress("DEPRECATION")
                    activity.startActivityForResult(intent, REQ_IMPORT_PACK_SAF)
                } catch (t: Exception) {
                    pendingPackImportResult = null
                    pendingPackPubKeyHex = ""
                    result.error("PACK_PICKER_FAILED", t.message ?: t.javaClass.simpleName, null)
                }
            }
            "exportTextToSaf" -> {
                if (activity.isFinishing || activity.isDestroyed) {
                    result.error("ACTIVITY_DESTROYED", "画面が終了しています", null)
                    return
                }
                val fileName = sanitizeExportFileName(call.argument<String>("fileName") ?: "country_itizu_export.json")
                val mimeType = call.argument<String>("mimeType") ?: "application/json"
                val content = call.argument<String>("content") ?: ""
                if (pendingExportResult != null) {
                    result.error("BUSY", "エクスポート処理が進行中です", null)
                    return
                }
                pendingExportResult = result
                pendingExportContent = content
                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = mimeType
                    putExtra(Intent.EXTRA_TITLE, fileName)
                }
                try {
                    @Suppress("DEPRECATION")
                    activity.startActivityForResult(intent, REQ_CREATE_EXPORT_DOC)
                } catch (t: Exception) {
                    pendingExportResult = null
                    pendingExportContent = ""
                    result.error("EXPORT_PICKER_FAILED", t.message ?: t.javaClass.simpleName, null)
                }
            }
            "shareTemporaryExport" -> {
                if (activity.isFinishing || activity.isDestroyed) {
                    result.error("ACTIVITY_DESTROYED", "画面が終了しています", null)
                    return
                }
                val safeName = sanitizeExportFileName(call.argument<String>("fileName") ?: "country_itizu_export.json")
                val mimeType = call.argument<String>("mimeType") ?: "application/json"
                val content = call.argument<String>("content") ?: ""
                try {
                    worker.execute {
                        var outFile: File? = null
                        try {
                            if (disposed.get()) {
                                main.post { result.error("DISPOSED", "Itizu handler disposed", null) }
                                return@execute
                            }
                            val exportDir = File(context.cacheDir, "itizu_exports").apply { mkdirs() }
                            // Sweep stale temporary exports
                            exportDir.listFiles()?.forEach { f ->
                                if (System.currentTimeMillis() - f.lastModified() > 3_600_000L) f.delete()
                            }
                            val dot = safeName.lastIndexOf('.')
                            val uniqueName = if (dot > 0) {
                                "${safeName.substring(0, dot)}_${System.nanoTime()}${safeName.substring(dot)}"
                            } else {
                                "${safeName}_${System.nanoTime()}"
                            }
                            val created = File(exportDir, uniqueName)
                            outFile = created
                            created.writeText(content, Charsets.UTF_8)
                            val uri = FileProvider.getUriForFile(
                                context,
                                "${context.packageName}.fileprovider",
                                created,
                            )
                            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                type = mimeType
                                putExtra(Intent.EXTRA_STREAM, uri)
                                clipData = ClipData.newRawUri("Country Itizu Export", uri)
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            }
                            val chooser = Intent.createChooser(shareIntent, "Country Itizu 記録を共有")
                            main.post {
                                if (disposed.get() || activity.isFinishing || activity.isDestroyed) {
                                    runCatching { created.delete() }
                                    result.error("ACTIVITY_DESTROYED", "画面が終了しています", null)
                                    return@post
                                }
                                try {
                                    activity.startActivity(chooser)
                                    result.success(true)
                                } catch (e: Exception) {
                                    runCatching { created.delete() }
                                    result.error("SHARE_FAILED", e.message ?: e.javaClass.simpleName, null)
                                }
                            }
                        } catch (e: Exception) {
                            runCatching { outFile?.delete() }
                            main.post { result.error("SHARE_FAILED", e.message ?: e.javaClass.simpleName, null) }
                        }
                    }
                } catch (_: RejectedExecutionException) {
                    main.post { result.error("DISPOSED", "Itizu handler disposed", null) }
                }
            }
            "launchExternalGoogleMaps" -> {
                val lat = call.argument<Number>("lat")?.toDouble()
                val lon = call.argument<Number>("lon")?.toDouble()
                if (lat == null || lon == null || !lat.isFinite() || !lon.isFinite() ||
                    lat !in -90.0..90.0 || lon !in -180.0..180.0 ||
                    activity.isFinishing || activity.isDestroyed
                ) {
                    result.success(false)
                    return
                }
                val latStr = java.lang.String.format(Locale.US, "%.6f", lat)
                val lonStr = java.lang.String.format(Locale.US, "%.6f", lon)
                val uri = Uri.parse(
                    "https://www.google.com/maps/dir/?api=1&destination=$latStr,$lonStr&travelmode=bicycling",
                )
                val opened = try {
                    val mapsIntent = Intent(Intent.ACTION_VIEW, uri).apply {
                        setPackage("com.google.android.apps.maps")
                    }
                    if (mapsIntent.resolveActivity(context.packageManager) != null) {
                        activity.startActivity(mapsIntent)
                    } else {
                        activity.startActivity(Intent(Intent.ACTION_VIEW, uri))
                    }
                    true
                } catch (_: Exception) {
                    false
                }
                result.success(opened)
            }
            else -> result.notImplemented()
        }
    }

    private fun handleLocationPermissions(result: MethodChannel.Result) {
        val needed = mutableListOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION,
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            needed.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        val allGranted = needed.all {
            ContextCompat.checkSelfPermission(activity, it) == PackageManager.PERMISSION_GRANTED
        }
        if (allGranted) {
            result.success(true)
            return
        }
        if (activity.isFinishing || activity.isDestroyed || pendingPermResult != null) {
            result.success(false)
            return
        }
        pendingPermResult = result
        try {
            ActivityCompat.requestPermissions(activity, needed.toTypedArray(), REQ_LOCATION_PERMS)
        } catch (_: Exception) {
            pendingPermResult = null
            result.success(false)
        }
    }

    fun onRequestPermissionsResult(requestCode: Int, grantResults: IntArray): Boolean {
        if (requestCode != REQ_LOCATION_PERMS) return false
        val cb = pendingPermResult
        pendingPermResult = null
        val fineGranted = ContextCompat.checkSelfPermission(
            activity,
            Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        cb?.success(fineGranted)
        return true
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        when (requestCode) {
            REQ_IMPORT_PACK_SAF -> {
                val cb = pendingPackImportResult ?: return true
                val pubHex = pendingPackPubKeyHex
                pendingPackImportResult = null
                pendingPackPubKeyHex = ""
                if (resultCode != Activity.RESULT_OK || data?.data == null) {
                    cb.success(null)
                    return true
                }
                val uri = data.data!!
                runWorker(cb, "PACK_VERIFY_FAILED") {
                    val verified = context.contentResolver.openInputStream(uri)?.use { stream ->
                        ItizuOfflinePackVerifier.verifyAndExtractZip(
                            zipStream = stream,
                            stagingDir = stagingPackDir,
                            activeDir = activePackDir,
                            pinnedPubKeyHex = pubHex,
                        )
                    } ?: error("選択されたファイルを開けませんでした")
                    loadHorizonTableIfPresent()
                    mapOf(
                        "packId" to verified.packId,
                        "packVersion" to verified.packVersion,
                        "osmSnapshotDate" to verified.osmSnapshotDate,
                        "attribution" to verified.attribution,
                        "fileCount" to verified.fileCount,
                        "totalBytes" to verified.totalBytes,
                        "pmtilesPath" to resolveInstalledPmtiles()?.absolutePath,
                    )
                }
                return true
            }
            REQ_CREATE_EXPORT_DOC -> {
                val cb = pendingExportResult ?: return true
                val content = pendingExportContent
                pendingExportResult = null
                pendingExportContent = ""
                if (resultCode != Activity.RESULT_OK || data?.data == null) {
                    cb.success(false)
                    return true
                }
                val uri = data.data!!
                runWorker(cb, "EXPORT_WRITE_FAILED") {
                    val outStream = runCatching { context.contentResolver.openOutputStream(uri, "wt") }.getOrNull()
                        ?: context.contentResolver.openOutputStream(uri, "w")
                        ?: error("出力先を開けませんでした")
                    outStream.use { out ->
                        out.write(content.toByteArray(Charsets.UTF_8))
                        out.flush()
                    }
                    true
                }
                return true
            }
            else -> return false
        }
    }

    private fun openDeviceSetting(target: String): Boolean {
        if (activity.isFinishing || activity.isDestroyed) return false
        val candidates = when (target) {
            "hyperos_autostart" -> listOf(
                Intent().setComponent(ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity")),
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}")),
            )
            "hyperos_battery" -> listOf(
                Intent().setComponent(ComponentName("com.miui.powerkeeper", "com.miui.powerkeeper.ui.HiddenAppsConfigActivity")).apply {
                    putExtra("package_name", context.packageName)
                    putExtra("package_label", "DAYTOOL")
                },
                Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}")),
            )
            else -> listOf(
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}")),
            )
        }
        for (i in candidates) {
            try {
                activity.startActivity(i)
                return true
            } catch (_: Exception) {}
        }
        return false
    }

    private fun resolveInstalledPmtiles(): File? =
        listOf("aichi_vector.pmtiles", "aichi.pmtiles")
            .map { File(activePackDir, it) }
            .firstOrNull { it.isFile }

    private fun inspectInstalledPack(): Map<String, Any?>? {
        val manifestFile = File(activePackDir, "pack_manifest.json")
        if (!manifestFile.isFile || manifestFile.length() > MAX_MANIFEST_BYTES) return null
        return runCatching {
            val m = JSONObject(manifestFile.readText(Charsets.UTF_8))
            val pmtiles = resolveInstalledPmtiles()
            val graph = File(activePackDir, "aichi_graph_v1.json")
            val horizon = File(activePackDir, "aichi_horizon_v1.bin")
            mapOf(
                "packId" to m.optString("packId"),
                "packVersion" to m.optString("packVersion"),
                "osmSnapshotDate" to m.optString("osmSnapshotDate"),
                "attribution" to (m.optJSONObject("license")?.optString("attribution") ?: "© OpenStreetMap contributors"),
                "pmtilesPath" to pmtiles?.absolutePath,
                "hasGraph" to graph.isFile,
                "hasHorizonTable" to horizon.isFile,
                "totalBytes" to m.optLong("totalUncompressedBytes"),
            )
        }.getOrNull()
    }

    private fun snapshotFromMap(m: Map<String, Any?>): ItizuAnchorSnapshot = ItizuAnchorSnapshot(
        stateSeq = (m["stateSeq"] as? Number)?.toLong() ?: 0L,
        isLocked = m["isLocked"] as? Boolean ?: false,
        tamperHalted = m["tamperHalted"] as? Boolean ?: false,
        tamperReason = m["tamperReason"] as? String ?: "",
        missionId = m["missionId"] as? String ?: "",
        season = safeInt(m["season"], 1),
        seasonCommitRoot = m["seasonCommitRoot"] as? String ?: "",
        spotIndex = safeInt(m["spotIndex"], 0),
        spotId = m["spotId"] as? String ?: "",
        spotName = m["spotName"] as? String ?: "",
        municipality = m["municipality"] as? String ?: "",
        areaGroup = m["areaGroup"] as? String ?: "",
        targetLat = ((m["targetLat"] as? Number)?.toDouble()?.takeIf { it.isFinite() && it in -90.0..90.0 }
            ?: if (m["targetLat"] != null) throw IllegalArgumentException("Invalid targetLat") else 0.0),
        targetLon = ((m["targetLon"] as? Number)?.toDouble()?.takeIf { it.isFinite() && it in -180.0..180.0 }
            ?: if (m["targetLon"] != null) throw IllegalArgumentException("Invalid targetLon") else 0.0),
        drawnAtUtcMs = (m["drawnAtUtcMs"] as? Number)?.toLong() ?: 0L,
        drawnElapsedMs = (m["drawnElapsedMs"] as? Number)?.toLong() ?: 0L,
        drawnBootCount = safeInt(m["drawnBootCount"], -1),
        chainHeadSeq = (m["chainHeadSeq"] as? Number)?.toLong() ?: 0L,
        chainHeadSha512 = m["chainHeadSha512"] as? String ?: ItizuHashChainAndProof.GENESIS_HASH_SHA512,
        lastElapsedMs = (m["lastElapsedMs"] as? Number)?.toLong() ?: 0L,
        lastBootCount = safeInt(m["lastBootCount"], -1),
    )

    private fun snapshotToMap(s: ItizuAnchorSnapshot): Map<String, Any?> = mapOf(
        "stateSeq" to s.stateSeq,
        "isLocked" to s.isLocked,
        "tamperHalted" to s.tamperHalted,
        "tamperReason" to s.tamperReason,
        "missionId" to s.missionId,
        "season" to s.season,
        "seasonCommitRoot" to s.seasonCommitRoot,
        "spotIndex" to s.spotIndex,
        "spotId" to s.spotId,
        "spotName" to s.spotName,
        "municipality" to s.municipality,
        "areaGroup" to s.areaGroup,
        "targetLat" to s.targetLat,
        "targetLon" to s.targetLon,
        "drawnAtUtcMs" to s.drawnAtUtcMs,
        "drawnElapsedMs" to s.drawnElapsedMs,
        "drawnBootCount" to s.drawnBootCount,
        "chainHeadSeq" to s.chainHeadSeq,
        "chainHeadSha512" to s.chainHeadSha512,
        "lastElapsedMs" to s.lastElapsedMs,
        "lastBootCount" to s.lastBootCount,
    )
}
