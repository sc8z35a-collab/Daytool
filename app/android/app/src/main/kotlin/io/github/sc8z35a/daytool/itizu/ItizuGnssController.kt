package io.github.sc8z35a.daytool.itizu

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.location.GnssMeasurement
import android.location.GnssMeasurementRequest
import android.location.GnssMeasurementsEvent
import android.location.GnssStatus
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.content.ContextCompat
import io.github.sc8z35a.daytool.security.SecurityEngine
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.sin

/**
 * Pure-AOSP GNSS + Sensor Fusion + Thermal Guard + 15-Second Stall Watchdog Controller
 * implementing Q2:A, Q9:A, Q20:A, Q25:A–Q37:A with ZERO Google Play Services location dependency.
 */
class ItizuGnssController(
    private val context: Context,
    private val securityEngine: SecurityEngine,
    private val onEvent: (Map<String, Any?>) -> Unit,
) : SensorEventListener {

    private val locationManager = context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val connectivityManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val mainHandler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "itizu-gnss-exec") }
    private val watchdogExec = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "itizu-gnss-watchdog") }

    private val running = AtomicBoolean(false)
    private val stallRecoveries = AtomicInteger(0)

    @Volatile private var isOfflineNetwork: Boolean = true
    @Volatile private var thermalStatus: Int = PowerManager.THERMAL_STATUS_NONE
    @Volatile private var thermalHeadroom: Float = 0f
    @Volatile private var thermalHeadroomSupported: Boolean = false
    @Volatile private var fullTrackingEnabled: Boolean = false
    @Volatile private var currentTier: ItizuAdaptiveGnssTier = ItizuAdaptiveGnssTier.CRUISING_1HZ
    @Volatile private var lastGnssTickElapsedMs: Long = 0L
    @Volatile private var backoffSec: Long = 5L
    @Volatile private var nextRecoverAllowedMs: Long = 0L

    private var targetSpotName: String = ""
    private var targetLat: Double = 0.0
    private var targetLon: Double = 0.0
    private var targetElevationM: Double = 0.0
    private var routePolyline: List<ItizuHmmMapMatcher.LatLon> = emptyList()
    private var skyMask = ItizuDemSkyMask()
    private var evaluator: ItizuRobustUnlockEvaluator? = null
    private var ekf = ItizuEkf2D()
    private var elevFilter = ItizuElevationFilter(hasBarometer = false)
    private var maxSpeedKmh = 0.0
    private var latestSatellites: List<ItizuSatelliteSample> = emptyList()
    private val adrValidSvid = HashSet<String>()
    private var latestBaroHpa: Double? = null
    private var latestStationaryMs: Long = 0L
    private var latestImuHeadingRad: Double = 0.0
    private var latestImuSpeedEst: Double = 0.0
    private var unlockedTriggered = false
    private var watchdogTask: ScheduledFuture<*>? = null
    private var thermalListener: Any? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    val hasBarometer: Boolean
        get() = sensorManager.getDefaultSensor(Sensor.TYPE_PRESSURE) != null

    fun hasFineLocationPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED

    fun loadDemHorizonTable(bytes: ByteArray): Int = skyMask.loadBinaryTable(bytes)

    fun probeCapabilities(): Map<String, Any?> {
        val caps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { locationManager.gnssCapabilities }.getOrNull()
        } else {
            null
        }
        val hasMeas = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && caps != null) {
            caps.hasMeasurements()
        } else {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
        }
        val adrCap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && caps != null) {
            caps.hasAccumulatedDeltaRange()
        } else {
            -1
        }
        val locPowerMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { powerManager.locationPowerSaveMode }.getOrDefault(-1)
        } else {
            -1
        }
        val ignoringBattery = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            runCatching { powerManager.isIgnoringBatteryOptimizations(context.packageName) }.getOrDefault(false)
        } else {
            true
        }
        return mapOf(
            "hasFineLocation" to hasFineLocationPermission(),
            "gpsProviderEnabled" to runCatching { locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER) }.getOrDefault(false),
            "hasBarometer" to hasBarometer,
            "hasGnssMeasurements" to hasMeas,
            "adrCapability" to adrCap,
            "isOfflineNetwork" to checkNetworkOfflineNow(),
            "isIgnoringBatteryOptimizations" to ignoringBattery,
            "locationPowerSaverMode" to locPowerMode,
            "thermalStatus" to queryCurrentThermalStatus(),
            "thermalHeadroom" to queryThermalHeadroom(),
            "gnssHardwareModel" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching { locationManager.gnssHardwareModelName ?: "" }.getOrDefault("")
            } else "",
            "gnssYearOfHardware" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                runCatching { locationManager.gnssYearOfHardware }.getOrDefault(0)
            } else 0,
        )
    }

    /**
     * Q32:A: Best-effort pre-departure A-GNSS / PSDS ephemeris refresh when online.
     */
    @SuppressLint("MissingPermission")
    fun triggerAgnssPrewarm(): Map<String, Any> {
        val xtraOk = runCatching {
            locationManager.sendExtraCommand(LocationManager.GPS_PROVIDER, "force_xtra_injection", Bundle())
        }.getOrDefault(false)
        val timeOk = runCatching {
            locationManager.sendExtraCommand(LocationManager.GPS_PROVIDER, "force_time_injection", Bundle())
        }.getOrDefault(false)
        return mapOf("xtraRequested" to xtraOk, "timeRequested" to timeOk)
    }

    @SuppressLint("MissingPermission")
    fun startMissionTracking(
        spotName: String,
        targetLat: Double,
        targetLon: Double,
        targetElevationM: Double,
        spotHorizon36: DoubleArray?,
        route: List<ItizuHmmMapMatcher.LatLon>,
        startForegroundService: Boolean,
    ): Boolean {
        if (!hasFineLocationPermission()) return false
        stopTracking()

        this.targetSpotName = spotName
        this.targetLat = targetLat
        this.targetLon = targetLon
        this.targetElevationM = targetElevationM
        this.routePolyline = route
        this.evaluator = ItizuRobustUnlockEvaluator(
            targetLat = targetLat,
            targetLon = targetLon,
            skyMask = skyMask,
            spotHorizon36 = spotHorizon36,
        )
        this.ekf = ItizuEkf2D()
        this.elevFilter = ItizuElevationFilter(hasBarometer = hasBarometer)
        this.maxSpeedKmh = 0.0
        this.latestSatellites = emptyList()
        this.adrValidSvid.clear()
        this.unlockedTriggered = false
        this.stallRecoveries.set(0)
        this.backoffSec = 5L
        this.lastGnssTickElapsedMs = SystemClock.elapsedRealtime()
        this.isOfflineNetwork = checkNetworkOfflineNow()
        this.running.set(true)

        registerNetworkObserver()
        registerThermalObserver()
        registerSensors()
        registerGnssListeners(minTimeMs = 1_000L, fullTracking = false)
        startStallWatchdog()

        if (startForegroundService) {
            ItizuLocationForegroundService.startOrUpdateSafely(
                context = context,
                title = "Country Itizu: $spotName",
                subtitle = if (isOfflineNetwork) "OFFLINE GNSS 捕捉中..." else "ONLINE GNSS 捕捉中...",
            )
        }
        return true
    }

    fun stopTracking() {
        running.set(false)
        watchdogTask?.cancel(true)
        watchdogTask = null
        unregisterGnssListeners()
        unregisterSensors()
        unregisterThermalObserver()
        unregisterNetworkObserver()
        ItizuLocationForegroundService.stopSafely(context)
    }

    fun dispose() {
        stopTracking()
        watchdogExec.shutdownNow()
        executor.shutdownNow()
    }

    private val locationListener = object : LocationListener {
        override fun onLocationChanged(location: Location) {
            if (!running.get()) return
            handleLocation(location)
        }
        @Deprecated("Deprecated in Android API")
        override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
        override fun onProviderEnabled(provider: String) {}
        override fun onProviderDisabled(provider: String) {
            emitEvent(mapOf("type" to "provider_disabled", "provider" to provider))
        }
    }

    private val gnssStatusCallback = object : GnssStatus.Callback() {
        override fun onSatelliteStatusChanged(status: GnssStatus) {
            if (!running.get()) return
            lastGnssTickElapsedMs = SystemClock.elapsedRealtime()
            backoffSec = 5L
            val count = status.satelliteCount
            val list = ArrayList<ItizuSatelliteSample>(count)
            for (i in 0 until count) {
                val cType = status.getConstellationType(i)
                val svid = status.getSvid(i)
                val baseband = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && status.hasBasebandCn0DbHz(i)) {
                    status.getBasebandCn0DbHz(i).toDouble()
                } else null
                val carrierHz = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && status.hasCarrierFrequencyHz(i)) {
                    status.getCarrierFrequencyHz(i).toDouble()
                } else null
                list.add(
                    ItizuSatelliteSample(
                        constellation = cType,
                        svid = svid,
                        azimuthDeg = status.getAzimuthDegrees(i).toDouble(),
                        elevationDeg = status.getElevationDegrees(i).toDouble(),
                        cn0DbHz = status.getCn0DbHz(i).toDouble(),
                        basebandCn0DbHz = baseband,
                        carrierFrequencyHz = carrierHz,
                        usedInFix = status.usedInFix(i),
                        adrValid = "$cType:$svid" in adrValidSvid,
                    ),
                )
            }
            latestSatellites = list
        }
    }

    private val gnssMeasurementsCallback = object : GnssMeasurementsEvent.Callback() {
        override fun onGnssMeasurementsReceived(eventArgs: GnssMeasurementsEvent) {
            if (!running.get()) return
            lastGnssTickElapsedMs = SystemClock.elapsedRealtime()
            val validSet = HashSet<String>()
            for (m in eventArgs.measurements) {
                val state = m.accumulatedDeltaRangeState
                val isValid = (state and GnssMeasurement.ADR_STATE_VALID) != 0 &&
                    (state and GnssMeasurement.ADR_STATE_RESET) == 0 &&
                    (state and GnssMeasurement.ADR_STATE_CYCLE_SLIP) == 0
                if (isValid) {
                    validSet.add("${m.constellationType}:${m.svid}")
                }
            }
            adrValidSvid.clear()
            adrValidSvid.addAll(validSet)
        }
    }

    @SuppressLint("MissingPermission")
    private fun registerGnssListeners(minTimeMs: Long, fullTracking: Boolean) {
        if (!hasFineLocationPermission()) return
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                locationManager.requestLocationUpdates(
                    LocationManager.GPS_PROVIDER,
                    minTimeMs,
                    0f,
                    executor,
                    locationListener,
                )
                locationManager.registerGnssStatusCallback(executor, gnssStatusCallback)
            } else {
                locationManager.requestLocationUpdates(
                    LocationManager.GPS_PROVIDER,
                    minTimeMs,
                    0f,
                    locationListener,
                    Looper.getMainLooper(),
                )
                @Suppress("DEPRECATION")
                locationManager.registerGnssStatusCallback(gnssStatusCallback, mainHandler)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val req = GnssMeasurementRequest.Builder()
                    .setFullTracking(fullTracking)
                    .build()
                locationManager.registerGnssMeasurementsCallback(req, executor, gnssMeasurementsCallback)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                locationManager.registerGnssMeasurementsCallback(executor, gnssMeasurementsCallback)
            }
            fullTrackingEnabled = fullTracking
        } catch (_: Throwable) {}
    }

    private fun unregisterGnssListeners() {
        runCatching { locationManager.removeUpdates(locationListener) }
        runCatching { locationManager.unregisterGnssStatusCallback(gnssStatusCallback) }
        runCatching { locationManager.unregisterGnssMeasurementsCallback(gnssMeasurementsCallback) }
    }

    private fun handleLocation(loc: Location) {
        val nowElapsedMs = SystemClock.elapsedRealtime()
        lastGnssTickElapsedMs = nowElapsedMs
        backoffSec = 5L

        val isMock = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            loc.isMock
        } else {
            @Suppress("DEPRECATION")
            loc.isFromMockProvider
        }
        val secuaCritical = runCatching {
            val posture = securityEngine.getSecurityPostureSummary()
            posture["level"] == "critical"
        }.getOrDefault(false)

        val rawFix = ItizuRawGnssFix(
            lat = loc.latitude,
            lon = loc.longitude,
            altitudeM = if (loc.hasAltitude()) loc.altitude else null,
            accuracyM = if (loc.hasAccuracy()) loc.accuracy.toDouble() else 999.0,
            speedMps = if (loc.hasSpeed()) loc.speed.toDouble() else 0.0,
            bearingDeg = if (loc.hasBearing()) loc.bearing.toDouble() else 0.0,
            elapsedRealtimeNanos = loc.elapsedRealtimeNanos,
            utcTimeMs = loc.time,
            isMock = isMock,
            isOfflineGnss = isOfflineNetwork,
            satellites = latestSatellites,
            imuSpeedEstimateMps = latestImuSpeedEst,
            secuaTamperDetected = secuaCritical,
        )

        val eval = evaluator?.evaluate(rawFix) ?: return
        val ekfState = if (eval.accepted) {
            ekf.updateGnss(
                lat = loc.latitude,
                lon = loc.longitude,
                accuracyM = rawFix.accuracyM,
                speedMps = rawFix.speedMps,
                bearingDeg = rawFix.bearingDeg,
                nowMs = nowElapsedMs,
            )
        } else {
            ekf.predictImu(0.0, 0.0, nowElapsedMs)
        }

        val speedKmh = (ekfState?.speedMps ?: rawFix.speedMps) * 3.6
        if (speedKmh in 0.0..100.0 && speedKmh > maxSpeedKmh) maxSpeedKmh = speedKmh

        val elev = elevFilter.update(
            gnssEllipsoidalAltM = rawFix.altitudeM,
            demTerrainElevM = targetElevationM,
            barometerHpa = latestBaroHpa,
        )

        // Display-only HMM map matching (STRICTLY decoupled from `eval` raw 300m unlock!)
        val dispLat = ekfState?.lat ?: loc.latitude
        val dispLon = ekfState?.lon ?: loc.longitude
        val matched = ItizuHmmMapMatcher.snapToRoute(dispLat, dispLon, routePolyline)

        // Adaptive 3-tier GNSS control & thermal protection
        val isThermalThrottled = thermalStatus >= PowerManager.THERMAL_STATUS_MODERATE ||
            (thermalHeadroomSupported && thermalHeadroom >= 0.95f)
        val nextTier = ItizuAdaptiveGnssPolicy.selectTier(
            remainingDistanceM = eval.geodesicDistanceM,
            stationaryDurationMs = latestStationaryMs,
            meanCn0DbHz = eval.quality.meanBasebandCn0DbHz,
            thermalThrottled = isThermalThrottled,
        )
        if (nextTier != currentTier) {
            currentTier = nextTier
            val wantFull = nextTier == ItizuAdaptiveGnssTier.APPROACH_FULL_TRACKING
            val minTimeMs = if (nextTier == ItizuAdaptiveGnssTier.STATIONARY_WARM) 15_000L else 1_000L
            unregisterGnssListeners()
            registerGnssListeners(minTimeMs = minTimeMs, fullTracking = wantFull)
        }

        val modeLabel = if (isOfflineNetwork) "OFFLINE GNSS" else "ONLINE GNSS"
        ItizuLocationForegroundService.startOrUpdateSafely(
            context = context,
            title = "Country Itizu: $targetSpotName",
            subtitle = "$modeLabel · 残 ${eval.geodesicDistanceM.toInt()}m · ±${eval.weightedAccuracyM.toInt()}m · 衛星${eval.quality.satellitesUsed}",
        )

        val skyplotPayload = latestSatellites.take(48).map { s ->
            mapOf(
                "constellation" to s.constellation,
                "svid" to s.svid,
                "az" to s.azimuthDeg,
                "el" to s.elevationDeg,
                "cn0" to (s.basebandCn0DbHz ?: s.cn0DbHz),
                "l5" to s.isDualFrequencyL5Band,
                "used" to s.usedInFix,
                "adr" to s.adrValid,
            )
        }

        emitEvent(
            mapOf(
                "type" to "gnss_update",
                "accepted" to eval.accepted,
                "rejectionReason" to eval.rejectionReason.name,
                "unlocked" to eval.unlocked,
                "consecutiveInsideCount" to eval.consecutiveInsideCount,
                "geodesicDistanceM" to eval.geodesicDistanceM,
                "weightedAccuracyM" to eval.weightedAccuracyM,
                "rawLat" to eval.estimatedLat,
                "rawLon" to eval.estimatedLon,
                "displayLat" to matched.snappedLat,
                "displayLon" to matched.snappedLon,
                "isOffRoute" to matched.isOffRoute,
                "isDeadReckoning" to (ekfState?.isDeadReckoning ?: false),
                "isOfflineGnss" to isOfflineNetwork,
                "speedKmh" to speedKmh,
                "maxSpeedKmh" to maxSpeedKmh,
                "cumulativeDistanceM" to (ekfState?.cumulativeDistanceM ?: 0.0),
                "elevationM" to elev.elevationM,
                "elevationGainM" to elev.totalGainM,
                "elevationMode" to elev.sourceMode,
                "altitudeAnomaly" to elev.altitudeAnomaly,
                "satellitesUsed" to eval.quality.satellitesUsed,
                "l5LockCount" to eval.quality.l5LockCount,
                "qzssLockCount" to eval.quality.qzssLockCount,
                "nlosRejectedCount" to eval.quality.nlosRejectedCount,
                "meanBasebandCn0DbHz" to eval.quality.meanBasebandCn0DbHz,
                "spoofCheckScore" to eval.spoofCheckScore,
                "adaptiveTier" to currentTier.name,
                "fullTrackingActive" to fullTrackingEnabled,
                "thermalStatus" to thermalStatus,
                "thermalHeadroom" to thermalHeadroom.toDouble(),
                "thermalThrottled" to isThermalThrottled,
                "thermalSevere" to (thermalStatus >= PowerManager.THERMAL_STATUS_SEVERE || (thermalHeadroomSupported && thermalHeadroom >= 1.0f)),
                "stallRecoveries" to stallRecoveries.get(),
                "skyplot" to skyplotPayload,
                "utcTimeMs" to rawFix.utcTimeMs,
                "elapsedMs" to nowElapsedMs,
            ),
        )

        if (eval.unlocked && !unlockedTriggered) {
            unlockedTriggered = true
            ItizuLocationForegroundService.notifyArrivalUnlocked(
                context = context,
                spotName = targetSpotName,
                modeLabel = modeLabel,
                distM = eval.geodesicDistanceM,
            )
        }
    }

    /**
     * Q35:A: Native 15-second GNSS HAL stall watchdog with bounded exponential backoff (5s..60s).
     */
    private fun startStallWatchdog() {
        watchdogTask?.cancel(true)
        watchdogTask = watchdogExec.scheduleAtFixedRate({
            if (!running.get()) return@scheduleAtFixedRate
            val nowMs = SystemClock.elapsedRealtime()
            val silentMs = nowMs - lastGnssTickElapsedMs
            if (silentMs >= 15_000L && nowMs >= nextRecoverAllowedMs) {
                val count = stallRecoveries.incrementAndGet()
                nextRecoverAllowedMs = nowMs + backoffSec * 1_000L
                backoffSec = (backoffSec * 2L).coerceAtMost(60L)
                unregisterGnssListeners()
                val minTimeMs = if (currentTier == ItizuAdaptiveGnssTier.STATIONARY_WARM) 15_000L else 1_000L
                registerGnssListeners(minTimeMs = minTimeMs, fullTracking = fullTrackingEnabled)
                emitEvent(
                    mapOf(
                        "type" to "gnss_stall_recovering",
                        "silentMs" to silentMs,
                        "stallRecoveries" to count,
                    ),
                )
            }
            // Refresh thermal headroom periodically on supported API 30+ devices
            val h = queryThermalHeadroom()
            if (h > 0f && !h.isNaN()) {
                thermalHeadroomSupported = true
                thermalHeadroom = h
            }
        }, 5L, 5L, TimeUnit.SECONDS)
    }

    private fun registerSensors() {
        sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sensorManager.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION)?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sensorManager.getDefaultSensor(Sensor.TYPE_ROTATION_VECTOR)?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        // Null-safe: POCO F7 has no barometer; gracefully skipped without error.
        sensorManager.getDefaultSensor(Sensor.TYPE_PRESSURE)?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_NORMAL)
        }
    }

    private fun unregisterSensors() {
        runCatching { sensorManager.unregisterListener(this) }
    }

    override fun onSensorChanged(event: SensorEvent) {
        if (!running.get()) return
        val nowMs = SystemClock.elapsedRealtime()
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                val mag = hypot(hypot(event.values[0].toDouble(), event.values[1].toDouble()), event.values[2].toDouble())
                latestStationaryMs = ekf.observeAccelerometerMagnitude(mag, nowMs)
            }
            Sensor.TYPE_ROTATION_VECTOR -> {
                val r = FloatArray(9)
                val orient = FloatArray(3)
                SensorManager.getRotationMatrixFromVector(r, event.values)
                SensorManager.getOrientation(r, orient)
                latestImuHeadingRad = orient[0].toDouble()
            }
            Sensor.TYPE_LINEAR_ACCELERATION -> {
                val forward = event.values[1].toDouble()
                val east = forward * sin(latestImuHeadingRad)
                val north = forward * cos(latestImuHeadingRad)
                val st = ekf.predictImu(east, north, nowMs)
                if (st != null) {
                    latestImuSpeedEst = st.speedMps
                }
            }
            Sensor.TYPE_PRESSURE -> {
                latestBaroHpa = event.values[0].toDouble()
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}

    private fun registerThermalObserver() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val listener = PowerManager.OnThermalStatusChangedListener { status ->
                thermalStatus = status
                emitEvent(
                    mapOf(
                        "type" to "thermal_changed",
                        "thermalStatus" to status,
                        "thermalHeadroom" to thermalHeadroom.toDouble(),
                    ),
                )
            }
            thermalListener = listener
            runCatching { powerManager.addThermalStatusListener(executor, listener) }
            thermalStatus = queryCurrentThermalStatus()
            val h = queryThermalHeadroom()
            if (h > 0f && !h.isNaN()) {
                thermalHeadroomSupported = true
                thermalHeadroom = h
            }
        }
    }

    private fun unregisterThermalObserver() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val l = thermalListener as? PowerManager.OnThermalStatusChangedListener ?: return
            runCatching { powerManager.removeThermalStatusListener(l) }
            thermalListener = null
        }
    }

    private fun queryCurrentThermalStatus(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { powerManager.currentThermalStatus }.getOrDefault(PowerManager.THERMAL_STATUS_NONE)
        } else {
            PowerManager.THERMAL_STATUS_NONE
        }

    private fun queryThermalHeadroom(): Float =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching { powerManager.getThermalHeadroom(0) }.getOrDefault(0f)
        } else {
            0f
        }

    private fun checkNetworkOfflineNow(): Boolean {
        return try {
            val active = connectivityManager.activeNetwork ?: return true
            val caps = connectivityManager.getNetworkCapabilities(active) ?: return true
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        } catch (_: Throwable) {
            true
        }
    }

    private fun registerNetworkObserver() {
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                isOfflineNetwork = checkNetworkOfflineNow()
            }
            override fun onLost(network: Network) {
                isOfflineNetwork = checkNetworkOfflineNow()
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                isOfflineNetwork = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            }
        }
        networkCallback = cb
        runCatching { connectivityManager.registerDefaultNetworkCallback(cb) }
    }

    private fun unregisterNetworkObserver() {
        val cb = networkCallback ?: return
        runCatching { connectivityManager.unregisterNetworkCallback(cb) }
        networkCallback = null
    }

    private fun emitEvent(payload: Map<String, Any?>) {
        mainHandler.post { onEvent(payload) }
    }
}
