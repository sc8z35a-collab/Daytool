package io.github.sc8z35a.daytool.itizu

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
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

        private fun isValidLatLon(lat: Double, lon: Double): Boolean =
            lat.isFinite() && lon.isFinite() && lat in -90.0..90.0 && lon in -180.0..180.0

        internal fun sanitizeExportFileName(raw: String?): String {
            val cleaned = (raw ?: "country_itizu_export.json")
                .replace(Regex("[^A-Za-z0-9._-]"), "_")
                .trimStart('.')
                .take(128)
            return if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") {
                "country_itizu_export.json"
            } else {
                cleaned
            }
        }
    }

    private val context: Context = activity.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "itizu-channel-io") }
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
        runCatching { eventSink?.success(payload) }
    }

    init {
        MethodChannel(messenger, CH_METHODS).setMethodCallHandler(this)
        EventChannel(messenger, CH_EVENTS).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                eventSink = events
            }
            override fun onCancel(arguments: Any?) {
                eventSink = null
            }
        })
        runCatching {
            worker.execute {
                runCatching { keys.ensureKeys() }
                loadHorizonTableIfPresent()
            }
        }
    }

    private fun runWorker(result: MethodChannel.Result, errCode: String, block: () -> Unit) {
        try {
            worker.execute {
                try {
                    block()
                } catch (e: Throwable) {
                    main.post { result.error(errCode, e.message ?: errCode, null) }
                }
            }
        } catch (_: RejectedExecutionException) {
            result.error("DISPOSED", "Itizu channel disposed", null)
        }
    }

    private fun loadHorizonTableIfPresent() {
        val f = File(activePackDir, "aichi_horizon_v1.bin")
        if (f.isFile) {
            runCatching { gnssController.loadDemHorizonTable(f.readBytes()) }
        }
    }

    fun onCriticalSecurityDetected(reason: String) {
        gnssController.stopTracking()
        main.post {
            runCatching {
                eventSink?.success(mapOf("type" to "security_critical", "reason" to reason))
            }
        }
    }

    fun dispose() {
        eventSink = null
        pendingPermResult?.let { cb ->
            pendingPermResult = null
            runCatching { cb.error("DISPOSED", "Itizu channel disposed", null) }
        }
        pendingPackImportResult?.let { cb ->
            pendingPackImportResult = null
            pendingPackPubKeyHex = ""
            runCatching { cb.error("DISPOSED", "Itizu channel disposed", null) }
        }
        pendingExportResult?.let { cb ->
            pendingExportResult = null
            pendingExportContent = ""
            runCatching { cb.error("DISPOSED", "Itizu channel disposed", null) }
        }
        gnssController.dispose()
        worker.shutdownNow()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "checkEnvironment" -> {
                runWorker(result, "CHECK_ENV_FAILED") {
                    val protection = runCatching { keys.ensureKeys() }.getOrDefault("AndroidKeyStore")
                    val caps = gnssController.probeCapabilities().toMutableMap()
                    caps["apiLevel"] = Build.VERSION.SDK_INT
                    caps["is64Bit"] = Build.SUPPORTED_64_BIT_ABIS.isNotEmpty()
                    caps["manufacturer"] = Build.MANUFACTURER ?: ""
                    caps["model"] = Build.MODEL ?: ""
                    caps["isXiaomiHyperOs"] = (Build.MANUFACTURER ?: "").lowercase(Locale.US).let {
                        it.contains("xiaomi") || it.contains("poco") || it.contains("redmi")
                    }
                    caps["keystoreProtection"] = protection
                    caps["publicKeySpkiBase64"] = runCatching { keys.publicKeySpkiBase64() }.getOrDefault("")
                    caps["installedPack"] = inspectInstalledPack()
                    main.post { result.success(caps) }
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
                    main.post {
                        result.success(
                            mapOf(
                                "action" to res.action.name,
                                "auditCode" to res.auditCode,
                                "detail" to res.detail,
                                "snapshot" to snapshotToMap(res.authoritative),
                                "sealMacHex" to sealMac,
                                "sealEcdsaSigBase64" to sealSig,
                                "clockElapsedMs" to nowClock.elapsedMs,
                                "clockBootCount" to (nowClock.bootCount ?: -1),
                            ),
                        )
                    }
                }
            }
            "commitAnchorState" -> {
                val snapMap = call.argument<Map<String, Any?>>("snapshot")
                if (snapMap == null) {
                    result.error("INVALID_ARG", "snapshot missing", null)
                    return
                }
                runWorker(result, "ANCHOR_COMMIT_FAILED") {
                    val res = ItizuLocationForegroundService.withBoundedCommitWakeLock(context) {
                        keys.ensureKeys()
                        val nowClock = clock.now()
                        val snap = snapshotFromMap(snapMap).copy(
                            lastElapsedMs = nowClock.elapsedMs,
                            lastBootCount = nowClock.bootCount ?: -1,
                        )
                        val (macHex, ecdsaSig) = anchorStore.write(snap)
                        mapOf(
                            "sealMacHex" to macHex,
                            "sealEcdsaSigBase64" to ecdsaSig,
                            "clockElapsedMs" to nowClock.elapsedMs,
                            "clockBootCount" to (nowClock.bootCount ?: -1),
                        )
                    }
                    main.post { result.success(res) }
                }
            }
            "generateSeasonCommitment" -> {
                val season = call.argument<Int>("season") ?: 1
                val spotIds = call.argument<List<String>>("spotIds") ?: emptyList()
                runWorker(result, "COMMIT_GEN_FAILED") {
                    val commit = ItizuCommitRevealEngine.generateSeasonCommitment(season, spotIds)
                    val itemsList = commit.items.map {
                        mapOf("index" to it.index, "spotId" to it.spotId, "saltHex" to it.saltHex)
                    }
                    main.post {
                        result.success(
                            mapOf(
                                "season" to commit.season,
                                "merkleRootHex" to commit.merkleRootHex,
                                "items" to itemsList,
                            ),
                        )
                    }
                }
            }
            "generateMerkleProof" -> {
                val season = call.argument<Int>("season") ?: 1
                val targetIndex = call.argument<Int>("targetIndex") ?: 0
                val rawItems = call.argument<List<*>>("items") ?: emptyList<Any?>()
                runWorker(result, "MERKLE_PROOF_FAILED") {
                    val items = rawItems.map { raw ->
                        val map = raw as? Map<*, *>
                            ?: throw IllegalArgumentException("Invalid commitment item entry")
                        val index = (map["index"] as? Number)?.toInt()
                            ?: throw IllegalArgumentException("Missing item index")
                        val spotId = map["spotId"] as? String
                            ?: throw IllegalArgumentException("Missing item spotId")
                        val saltHex = map["saltHex"] as? String
                            ?: throw IllegalArgumentException("Missing item saltHex")
                        ItizuCommitRevealEngine.SeasonCommitmentItem(
                            index = index,
                            spotId = spotId,
                            saltHex = saltHex,
                        )
                    }
                    val proof = ItizuCommitRevealEngine.generateMerkleProof(season, items, targetIndex)
                    val list = proof.map {
                        mapOf("siblingHashHex" to it.siblingHashHex, "isRightSibling" to it.isRightSibling)
                    }
                    main.post { result.success(list) }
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
                    main.post {
                        result.success(
                            mapOf(
                                "entrySha512" to entrySha512,
                                "signatureBase64" to sigBase64,
                                "publicKeySpkiBase64" to spkiBase64,
                            ),
                        )
                    }
                }
            }
            "computeGeodesicInverse" -> {
                val lat1 = call.argument<Number>("lat1")?.toDouble() ?: 0.0
                val lon1 = call.argument<Number>("lon1")?.toDouble() ?: 0.0
                val lat2 = call.argument<Number>("lat2")?.toDouble() ?: 0.0
                val lon2 = call.argument<Number>("lon2")?.toDouble() ?: 0.0
                if (!isValidLatLon(lat1, lon1) || !isValidLatLon(lat2, lon2)) {
                    result.error("INVALID_COORD", "Coordinates must be finite and within valid WGS84 bounds", null)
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
                val rawElev = call.argument<Number>("targetElevationM")?.toDouble() ?: 200.0
                val targetElev = if (rawElev.isFinite()) rawElev else 200.0
                if (!isValidLatLon(startLat, startLon) || !isValidLatLon(targetLat, targetLon)) {
                    result.error("INVALID_COORD", "Route coordinates must be finite and within valid WGS84 bounds", null)
                    return
                }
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
                    main.post {
                        result.success(
                            mapOf(
                                "points" to finalRoute.points.map { listOf(it.lat, it.lon) },
                                "totalDistanceM" to finalRoute.totalDistanceM,
                                "elevationGainM" to finalRoute.elevationGainM,
                                "elevationLossM" to finalRoute.elevationLossM,
                                "profile" to finalRoute.profile.id,
                                "engineMode" to finalRoute.engineMode,
                            ),
                        )
                    }
                }
            }
            "startTrackingMission" -> {
                val spotName = call.argument<String>("spotName") ?: "愛知の田舎"
                val targetLat = call.argument<Number>("targetLat")?.toDouble() ?: 0.0
                val targetLon = call.argument<Number>("targetLon")?.toDouble() ?: 0.0
                val rawElev = call.argument<Number>("targetElevationM")?.toDouble() ?: 0.0
                val targetElev = if (rawElev.isFinite()) rawElev else 0.0
                if (!isValidLatLon(targetLat, targetLon)) {
                    result.error("INVALID_COORD", "Target coordinates must be finite and within valid WGS84 bounds", null)
                    return
                }
                val horizonList = call.argument<List<Number>>("horizonProfileDeg")
                val horizonArr = horizonList
                    ?.takeIf { list -> list.size == 36 && list.all { it.toDouble().isFinite() } }
                    ?.map { it.toDouble() }
                    ?.toDoubleArray()
                val rawRoute = call.argument<List<List<Number>>>("routePoints") ?: emptyList()
                val routePts = rawRoute.mapNotNull { pair ->
                    if (pair.size >= 2) {
                        val lat = pair[0].toDouble()
                        val lon = pair[1].toDouble()
                        if (isValidLatLon(lat, lon)) ItizuHmmMapMatcher.LatLon(lat, lon) else null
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
                val pubKeyHex = call.argument<String>("pinnedPubKeyHex") ?: ""
                if (pendingPackImportResult != null) {
                    result.error("BUSY", "パック読込処理が進行中です", null)
                    return
                }
                if (activity.isFinishing || activity.isDestroyed) {
                    result.error("ACTIVITY_UNAVAILABLE", "Activity is not active", null)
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
                } catch (e: Throwable) {
                    pendingPackImportResult = null
                    pendingPackPubKeyHex = ""
                    result.error("SAF_LAUNCH_FAILED", e.message ?: "Failed to open document picker", null)
                }
            }
            "exportTextToSaf" -> {
                val fileName = sanitizeExportFileName(call.argument<String>("fileName"))
                val mimeType = call.argument<String>("mimeType") ?: "application/json"
                val content = call.argument<String>("content") ?: ""
                if (pendingExportResult != null) {
                    result.error("BUSY", "エクスポート処理が進行中です", null)
                    return
                }
                if (activity.isFinishing || activity.isDestroyed) {
                    result.error("ACTIVITY_UNAVAILABLE", "Activity is not active", null)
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
                } catch (e: Throwable) {
                    pendingExportResult = null
                    pendingExportContent = ""
                    result.error("SAF_LAUNCH_FAILED", e.message ?: "Failed to open create-document picker", null)
                }
            }
            "shareTemporaryExport" -> {
                val fileName = sanitizeExportFileName(call.argument<String>("fileName"))
                val mimeType = call.argument<String>("mimeType") ?: "application/json"
                val content = call.argument<String>("content") ?: ""
                runWorker(result, "SHARE_FAILED") {
                    val exportDir = File(context.cacheDir, "itizu_exports").apply { mkdirs() }
                    val canonicalDir = exportDir.canonicalFile
                    // Sweep stale temporary exports
                    exportDir.listFiles()?.forEach { f ->
                        if (System.currentTimeMillis() - f.lastModified() > 3_600_000L) f.delete()
                    }
                    val outFile = File(canonicalDir, fileName).canonicalFile
                    require(outFile.path.startsWith(canonicalDir.path + File.separator)) {
                        "Invalid export filename"
                    }
                    outFile.writeText(content, Charsets.UTF_8)
                    val uri = FileProvider.getUriForFile(
                        context,
                        "${context.packageName}.fileprovider",
                        outFile,
                    )
                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                        type = mimeType
                        putExtra(Intent.EXTRA_STREAM, uri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    val chooser = Intent.createChooser(shareIntent, "Country Itizu 記録を共有")
                    main.post {
                        if (activity.isFinishing || activity.isDestroyed) {
                            result.error("ACTIVITY_UNAVAILABLE", "Activity is not active", null)
                            return@post
                        }
                        try {
                            activity.startActivity(chooser)
                            result.success(true)
                        } catch (e: Throwable) {
                            result.error("SHARE_FAILED", e.message ?: "Unable to start share chooser", null)
                        }
                    }
                }
            }
            "launchExternalGoogleMaps" -> {
                val lat = call.argument<Number>("lat")?.toDouble() ?: Double.NaN
                val lon = call.argument<Number>("lon")?.toDouble() ?: Double.NaN
                if (!isValidLatLon(lat, lon) || activity.isFinishing || activity.isDestroyed) {
                    result.success(false)
                    return
                }
                val uri = Uri.parse(
                    String.format(
                        Locale.US,
                        "https://www.google.com/maps/dir/?api=1&destination=%.6f,%.6f&travelmode=bicycling",
                        lat,
                        lon,
                    ),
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
                } catch (_: Throwable) {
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
        if (pendingPermResult != null || activity.isFinishing || activity.isDestroyed) {
            result.success(false)
            return
        }
        pendingPermResult = result
        try {
            ActivityCompat.requestPermissions(activity, needed.toTypedArray(), REQ_LOCATION_PERMS)
        } catch (e: Throwable) {
            pendingPermResult = null
            result.error("PERM_REQUEST_FAILED", e.message ?: "Failed to request permissions", null)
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
                    main.post {
                        cb.success(
                            mapOf(
                                "packId" to verified.packId,
                                "packVersion" to verified.packVersion,
                                "osmSnapshotDate" to verified.osmSnapshotDate,
                                "attribution" to verified.attribution,
                                "fileCount" to verified.fileCount,
                                "totalBytes" to verified.totalBytes,
                                "pmtilesPath" to resolveInstalledPmtiles()?.absolutePath,
                            ),
                        )
                    }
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
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(content.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } ?: error("出力先を開けませんでした")
                    main.post { cb.success(true) }
                }
                return true
            }
            else -> return false
        }
    }

    private fun openDeviceSetting(target: String): Boolean {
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
            } catch (_: Throwable) {}
        }
        return false
    }

    private fun resolveInstalledPmtiles(): File? =
        listOf("aichi_vector.pmtiles", "aichi.pmtiles")
            .map { File(activePackDir, it) }
            .firstOrNull { it.isFile }

    private fun inspectInstalledPack(): Map<String, Any?>? {
        val manifestFile = File(activePackDir, "pack_manifest.json")
        if (!manifestFile.isFile) return null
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

    private fun snapshotFromMap(m: Map<String, Any?>): ItizuAnchorSnapshot {
        val rawLat = (m["targetLat"] as? Number)?.toDouble() ?: 0.0
        val rawLon = (m["targetLon"] as? Number)?.toDouble() ?: 0.0
        return ItizuAnchorSnapshot(
            stateSeq = (m["stateSeq"] as? Number)?.toLong() ?: 0L,
            isLocked = m["isLocked"] as? Boolean ?: false,
            tamperHalted = m["tamperHalted"] as? Boolean ?: false,
            tamperReason = m["tamperReason"] as? String ?: "",
            missionId = m["missionId"] as? String ?: "",
            season = (m["season"] as? Number)?.toInt() ?: 1,
            seasonCommitRoot = m["seasonCommitRoot"] as? String ?: "",
            spotIndex = (m["spotIndex"] as? Number)?.toInt() ?: 0,
            spotId = m["spotId"] as? String ?: "",
            spotName = m["spotName"] as? String ?: "",
            municipality = m["municipality"] as? String ?: "",
            areaGroup = m["areaGroup"] as? String ?: "",
            targetLat = if (rawLat.isFinite()) rawLat else 0.0,
            targetLon = if (rawLon.isFinite()) rawLon else 0.0,
            drawnAtUtcMs = (m["drawnAtUtcMs"] as? Number)?.toLong() ?: 0L,
            drawnElapsedMs = (m["drawnElapsedMs"] as? Number)?.toLong() ?: 0L,
            drawnBootCount = (m["drawnBootCount"] as? Number)?.toInt() ?: -1,
            chainHeadSeq = (m["chainHeadSeq"] as? Number)?.toLong() ?: 0L,
            chainHeadSha512 = m["chainHeadSha512"] as? String ?: ItizuHashChainAndProof.GENESIS_HASH_SHA512,
            lastElapsedMs = (m["lastElapsedMs"] as? Number)?.toLong() ?: 0L,
            lastBootCount = (m["lastBootCount"] as? Number)?.toInt() ?: -1,
        )
    }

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
