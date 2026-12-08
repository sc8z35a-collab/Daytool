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
import android.os.HandlerThread
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.content.ContextCompat
import io.github.sc8z35a.daytool.security.SecurityEngine
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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

    companion object {
        private const val POSTURE_CACHE_TTL_MS = 5_000L
        private const val THERMAL_HEADROOM_MIN_INTERVAL_MS = 15_000L
    }

    private val locationManager = context.getSystemService(Context.LOCATION_SERVICE) as LocationManager
    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val powerManager = context.getSystemService(Context.POWER_SERVICE) as PowerManager
    private val connectivityManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private val mainHandler = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "itizu-gnss-exec").apply { isDaemon = true }
    }
    private val watchdogExec = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "itizu-gnss-watchdog").apply { isDaemon = true }
    }
    private var sensorThread: HandlerThread? = null
    private var sensorHandler: Handler? = null

    private val running = AtomicBoolean(false)
    private val disposed = AtomicBoolean(false)
    private val sessionGen = AtomicLong(0L)
    private val unlockedTriggered = AtomicBoolean(false)
    private val stallRecoveries = AtomicInteger(0)
    private val gnssLock = Any()
    private val ekfLock = Any()

    @Volatile private var isOfflineNetwork: Boolean = true
    @Volatile private var thermalStatus: Int = PowerManager.THERMAL_STATUS_NONE
    @Volatile private var thermalHeadroom: Float = 0f
    @Volatile private var thermalHeadroomSupported: Boolean = false
    @Volatile private var lastThermalHeadroomPollMs: Long = 0L
    @Volatile private var fullTrackingEnabled: Boolean = false
    @Volatile private var currentTier: ItizuAdaptiveGnssTier = ItizuAdaptiveGnssTier.CRUISING_1HZ
    @Volatile private var lastGnssTickElapsedMs: Long = 0L
    @Volatile private var backoffSec: Long = 5L
    @Volatile private var nextRecoverAllowedMs: Long = 0L
    @Volatile private var fgsTrackingEnabled: Boolean = false
    @Volatile private var secuaTamperLatched: Boolean = false
    @Volatile private var cachedSecuaCritical: Boolean = false
    @Volatile private var lastSecuaCheckMs: Long = -POSTURE_CACHE_TTL_MS

    @Volatile private var targetSpotName: String = ""
    @Volatile private var targetLat: Double = 0.0
    @Volatile private var targetLon: Double = 0.0
    @Volatile private var targetElevationM: Double = 0.0
    @Volatile private var routePolyline: List<ItizuHmmMapMatcher.LatLon> = emptyList()
    private var skyMask = ItizuDemSkyMask()
    @Volatile private var evaluator: ItizuRobustUnlockEvaluator? = null
    private var ekf = ItizuEkf2D()
    private var elevFilter = ItizuElevationFilter(hasBarometer = false)
    @Volatile private var maxSpeedKmh = 0.0
    @Volatile private var latestSatellites: List<ItizuSatelliteSample> = emptyList()
    @Volatile private var adrValidSvid: Set<String> = emptySet()
    @Volatile private var latestBaroHpa: Double? = null
    @Volatile private var latestStationaryMs: Long = 0L
    @Volatile private var latestImuHeadingRad: Double = 0.0
    @Volatile private var latestRotationMatrix: FloatArray? = null
    @Volatile private var latestImuSpeedEst: Double? = null
    private val pureImuStillness = PureImuStillnessTracker()
    private var watchdogTask: ScheduledFuture<*>? = null
    private var thermalListener: Any? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    internal class PureImuStillnessTracker(
        private val gravityMps2: Double = 9.80665,
        private val stillToleranceMps2: Double = 0.35,
        private val minStillConfirmMs: Long = 2_500L,
    ) {
        private var stillStartMs: Long = -1L
        private var stillDurationMs: Long = 0L
        private var hasSample: Boolean = false

        @Synchronized
        fun reset() {
            stillStartMs = -1L
            stillDurationMs = 0L
            hasSample = false
        }

        @Synchronized
        fun observeAccelMagnitude(magMps2: Double, nowMs: Long): Long {
            if (!magMps2.isFinite()) return stillDurationMs
            hasSample = true
            if (kotlin.math.abs(magMps2 - gravityMps2) < stillToleranceMps2) {
                if (stillStartMs < 0L || nowMs < stillStartMs) {
                    stillStartMs = nowMs
                    stillDurationMs = 0L
                } else {
                    stillDurationMs = (nowMs - stillStartMs).coerceAtLeast(0L)
                }
            } else {
                stillStartMs = -1L
                stillDurationMs = 0L
            }
            return stillDurationMs
        }

        @Synchronized
        fun imuSpeedEstimateForAntiSpoof(): Double? =
            if (hasSample && stillDurationMs >= minStillConfirmMs) 0.0 else null
    }

    val hasBarometer: Boolean
        get() = sensorManager.getDefaultSensor(Sensor.TYPE_PRESSURE) != null

    fun hasFineLocationPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED

    fun loadDemHorizonTable(bytes: ByteArray): Int = skyMask.loadBinaryTable(bytes)

    fun markSecuaTamperCritical() {
        secuaTamperLatched = true
        cachedSecuaCritical = true
        lastSecuaCheckMs = SystemClock.elapsedRealtime()
    }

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
        if (disposed.get() || !hasFineLocationPermission()) return false
        if (!targetLat.isFinite() || !targetLon.isFinite() || targetLat !in -90.0..90.0 || targetLon !in -180.0..180.0) {
            return false
        }
        stopTracking()

        synchronized(gnssLock) {
            if (disposed.get()) return false
            val gen = sessionGen.incrementAndGet()
            this.targetSpotName = spotName
            this.targetLat = targetLat
            this.targetLon = targetLon
            this.targetElevationM = if (targetElevationM.isFinite()) targetElevationM else 0.0
            this.routePolyline = route
            val newEvaluator = ItizuRobustUnlockEvaluator(
                targetLat = targetLat,
                targetLon = targetLon,
                skyMask = skyMask,
                spotHorizon36 = spotHorizon36,
            )
            synchronized(ekfLock) {
                this.evaluator = newEvaluator
                this.ekf = ItizuEkf2D()
                this.elevFilter = ItizuElevationFilter(hasBarometer = hasBarometer)
                this.latestStationaryMs = 0L
                this.latestImuSpeedEst = null
                this.pureImuStillness.reset()
            }
            this.maxSpeedKmh = 0.0
            this.latestSatellites = emptyList()
            this.adrValidSvid = emptySet()
            this.latestBaroHpa = null
            this.latestImuHeadingRad = 0.0
            this.latestRotationMatrix = null
            this.unlockedTriggered.set(false)
            this.stallRecoveries.set(0)
            this.backoffSec = 5L
            this.nextRecoverAllowedMs = 0L
            this.lastSecuaCheckMs = -POSTURE_CACHE_TTL_MS
            this.currentTier = ItizuAdaptiveGnssTier.CRUISING_1HZ
            this.fullTrackingEnabled = false
            this.lastGnssTickElapsedMs = SystemClock.elapsedRealtime()
            this.isOfflineNetwork = checkNetworkOfflineNow()
            this.fgsTrackingEnabled = startForegroundService
            this.running.set(true)

            registerNetworkObserver()
            registerThermalObserver()
            registerSensorsLocked()
            val gnssRegistered = registerGnssListenersLocked(minTimeMs = 1_000L, fullTracking = false)
            if (!gnssRegistered) {
                running.set(false)
                fgsTrackingEnabled = false
                sessionGen.incrementAndGet()
                unregisterGnssListenersLocked()
                unregisterSensors()
                unregisterThermalObserver()
                unregisterNetworkObserver()
                return false
            }
            startStallWatchdogLocked(gen)

            if (startForegroundService) {
                val started = ItizuLocationForegroundService.startOrUpdateSafely(
                    context = context,
                    title = "Country Itizu: $spotName",
                    subtitle = if (isOfflineNetwork) "OFFLINE GNSS 捕捉中..." else "ONLINE GNSS 捕捉中...",
                )
                fgsTrackingEnabled = started
            }
        }
        return true
    }

    fun stopTracking() {
        synchronized(gnssLock) {
            sessionGen.incrementAndGet()
            running.set(false)
            fgsTrackingEnabled = false
            fullTrackingEnabled = false
            watchdogTask?.cancel(true)
            watchdogTask = null
            unregisterGnssListenersLocked()
            unregisterSensors()
            unregisterThermalObserver()
            unregisterNetworkObserver()
            ItizuLocationForegroundService.stopSafely(context)
        }
    }

    fun dispose() {
        disposed.set(true)
        stopTracking()
        synchronized(gnssLock) {
            sensorHandler?.removeCallbacksAndMessages(null)
            sensorHandler = null
            runCatching { sensorThread?.quitSafely() }
            sensorThread = null
        }
        mainHandler.removeCallbacksAndMessages(null)
        watchdogExec.shutdownNow()
        executor.shutdownNow()
    }

    private val locationListener = object : LocationListener {
        override fun onLocationChanged(location: Location) {
            if (!running.get() || disposed.get()) return
            val gen = sessionGen.get()
            if (Looper.myLooper() == Looper.getMainLooper()) {
                runCatching { executor.execute { handleLocation(location, gen) } }
            } else {
                handleLocation(location, gen)
            }
        }
        @Deprecated("Deprecated in Android API")
        override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
        override fun onProviderEnabled(provider: String) {}
        override fun onProviderDisabled(provider: String) {
            if (!running.get() || disposed.get()) return
            emitEvent(mapOf("type" to "provider_disabled", "provider" to provider))
        }
    }

    private val gnssStatusCallback = object : GnssStatus.Callback() {
        override fun onSatelliteStatusChanged(status: GnssStatus) {
            if (!running.get() || disposed.get()) return
            val adrSnapshot = adrValidSvid
            val count = status.satelliteCount
            val list = ArrayList<ItizuSatelliteSample>(count)
            var usedCount = 0
            for (i in 0 until count) {
                val cType = status.getConstellationType(i)
                val svid = status.getSvid(i)
                val baseband = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && status.hasBasebandCn0DbHz(i)) {
                    status.getBasebandCn0DbHz(i).toDouble()
                } else null
                val carrierHz = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && status.hasCarrierFrequencyHz(i)) {
                    status.getCarrierFrequencyHz(i).toDouble()
                } else null
                val used = status.usedInFix(i)
                if (used) usedCount++
                list.add(
                    ItizuSatelliteSample(
                        constellation = cType,
                        svid = svid,
                        azimuthDeg = status.getAzimuthDegrees(i).toDouble(),
                        elevationDeg = status.getElevationDegrees(i).toDouble(),
                        cn0DbHz = status.getCn0DbHz(i).toDouble(),
                        basebandCn0DbHz = baseband,
                        carrierFrequencyHz = carrierHz,
                        usedInFix = used,
                        adrValid = "$cType:$svid" in adrSnapshot,
                    ),
                )
            }
            latestSatellites = list
            // Only count as active GNSS progress when satellites are actually being used in a fix
            if (usedCount > 0) {
                lastGnssTickElapsedMs = SystemClock.elapsedRealtime()
                backoffSec = 5L
            }
        }
    }

    private val gnssMeasurementsCallback = object : GnssMeasurementsEvent.Callback() {
        override fun onGnssMeasurementsReceived(eventArgs: GnssMeasurementsEvent) {
            if (!running.get() || disposed.get()) return
            val measurements = eventArgs.measurements
            val validSet = HashSet<String>()
            for (m in measurements) {
                val state = m.accumulatedDeltaRangeState
                val isValid = (state and GnssMeasurement.ADR_STATE_VALID) != 0 &&
                    (state and GnssMeasurement.ADR_STATE_RESET) == 0 &&
                    (state and GnssMeasurement.ADR_STATE_CYCLE_SLIP) == 0
                if (isValid) {
                    validSet.add("${m.constellationType}:${m.svid}")
                }
            }
            adrValidSvid = validSet
        }
    }

    @SuppressLint("MissingPermission")
    private fun registerGnssListenersLocked(minTimeMs: Long, fullTracking: Boolean): Boolean {
        if (!hasFineLocationPermission() || !running.get() || disposed.get()) return false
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
        } catch (_: Exception) {
            unregisterGnssListenersLocked()
            return false
        }

        // Optional GnssMeasurements registration isolated from core GPS updates with fullTracking fallback
        var activeFullTracking = false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val primaryOk = runCatching {
                val req = GnssMeasurementRequest.Builder()
                    .setFullTracking(fullTracking)
                    .build()
                locationManager.registerGnssMeasurementsCallback(req, executor, gnssMeasurementsCallback)
            }.getOrDefault(false)
            if (primaryOk) {
                activeFullTracking = fullTracking
            } else if (fullTracking) {
                runCatching {
                    val fallbackReq = GnssMeasurementRequest.Builder()
                        .setFullTracking(false)
                        .build()
                    locationManager.registerGnssMeasurementsCallback(fallbackReq, executor, gnssMeasurementsCallback)
                }
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                locationManager.registerGnssMeasurementsCallback(executor, gnssMeasurementsCallback)
            }
        }
        fullTrackingEnabled = activeFullTracking
        return true
    }

    private fun unregisterGnssListenersLocked() {
        runCatching { locationManager.removeUpdates(locationListener) }
        runCatching { locationManager.unregisterGnssStatusCallback(gnssStatusCallback) }
        runCatching { locationManager.unregisterGnssMeasurementsCallback(gnssMeasurementsCallback) }
    }

    private fun isSecuaTamperCritical(nowElapsedMs: Long): Boolean {
        if (secuaTamperLatched) return true
        if ((nowElapsedMs - lastSecuaCheckMs) in 0L until POSTURE_CACHE_TTL_MS) {
            return cachedSecuaCritical
        }
        val critical = try {
            val posture = securityEngine.getSecurityPostureSummary()
            val severity = (posture["overallSeverity"] as? String)?.lowercase(Locale.ROOT)
            val tier = (posture["trustTier"] as? String)?.lowercase(Locale.ROOT)
            val blockSensitive = posture["shouldBlockSensitiveOps"] as? Boolean ?: false
            val pinConfigured = posture["signingPinConfigured"] as? Boolean ?: false
            val pinMatched = posture["signingPinMatched"] as? Boolean ?: true
            severity == "critical" ||
                tier == "tier_d" ||
                blockSensitive ||
                (pinConfigured && !pinMatched)
        } catch (_: Exception) {
            // Fail-closed: treat unreadable security posture as tampered
            true
        }
        cachedSecuaCritical = critical
        lastSecuaCheckMs = nowElapsedMs
        return critical
    }

    private fun handleLocation(loc: Location, expectedGen: Long) {
        if (!running.get() || disposed.get() || expectedGen != sessionGen.get()) return
        val nowElapsedMs = SystemClock.elapsedRealtime()
        lastGnssTickElapsedMs = nowElapsedMs
        backoffSec = 5L

        val isMock = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            loc.isMock
        } else {
            @Suppress("DEPRECATION")
            loc.isFromMockProvider
        }
        val secuaCritical = isSecuaTamperCritical(nowElapsedMs)
        val satSnapshot = latestSatellites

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
            satellites = satSnapshot,
            imuSpeedEstimateMps = latestImuSpeedEst,
            secuaTamperDetected = secuaCritical,
        )

        val (eval, ekfState, elev) = synchronized(ekfLock) {
            if (!running.get() || expectedGen != sessionGen.get()) return
            val currentEvaluator = evaluator ?: return
            val ev = currentEvaluator.evaluate(rawFix)
            val st = if (ev.accepted) {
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
            // Only supply destination elevation as DEM reference when actually near the destination.
            val localDemM = if (ev.geodesicDistanceM.isFinite() && ev.geodesicDistanceM <= 300.0) {
                targetElevationM
            } else {
                null
            }
            val el = elevFilter.update(
                gnssEllipsoidalAltM = rawFix.altitudeM,
                demTerrainElevM = localDemM,
                barometerHpa = latestBaroHpa,
            )
            Triple(ev, st, el)
        }

        if (!running.get() || disposed.get() || expectedGen != sessionGen.get()) return

        val speedKmh = ((ekfState?.speedMps ?: rawFix.speedMps).takeIf { it.isFinite() } ?: 0.0) * 3.6
        if (speedKmh in 0.0..100.0 && speedKmh > maxSpeedKmh) maxSpeedKmh = speedKmh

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
            synchronized(gnssLock) {
                if (running.get() && !disposed.get() && expectedGen == sessionGen.get() && nextTier != currentTier) {
                    currentTier = nextTier
                    val wantFull = nextTier == ItizuAdaptiveGnssTier.APPROACH_FULL_TRACKING
                    val minTimeMs = if (nextTier == ItizuAdaptiveGnssTier.STATIONARY_WARM) 15_000L else 1_000L
                    unregisterGnssListenersLocked()
                    registerGnssListenersLocked(minTimeMs = minTimeMs, fullTracking = wantFull)
                }
            }
        }

        if (!running.get() || disposed.get() || expectedGen != sessionGen.get()) return

        val modeLabel = if (isOfflineNetwork) "OFFLINE GNSS" else "ONLINE GNSS"
        val spotSnapshot = targetSpotName
        if (fgsTrackingEnabled) {
            val safeDist = if (eval.geodesicDistanceM.isFinite() && eval.geodesicDistanceM >= 0.0) eval.geodesicDistanceM.toInt() else 0
            val safeAcc = if (eval.weightedAccuracyM.isFinite() && eval.weightedAccuracyM >= 0.0) eval.weightedAccuracyM.toInt() else 999
            ItizuLocationForegroundService.updateNotificationIfActive(
                context = context,
                title = "Country Itizu: $spotSnapshot",
                subtitle = "$modeLabel · 残 ${safeDist}m · ±${safeAcc}m · 衛星${eval.quality.satellitesUsed}",
            )
        }

        val skyplotPayload = satSnapshot.take(48).map { s ->
            val rawCn0 = s.basebandCn0DbHz?.takeIf { it.isFinite() } ?: s.cn0DbHz
            mapOf(
                "constellation" to s.constellation,
                "svid" to s.svid,
                "az" to (s.azimuthDeg.takeIf { it.isFinite() } ?: 0.0),
                "el" to (s.elevationDeg.takeIf { it.isFinite() } ?: 0.0),
                "cn0" to (rawCn0.takeIf { it.isFinite() } ?: 0.0),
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

        if (eval.unlocked && expectedGen == sessionGen.get() && running.get() && unlockedTriggered.compareAndSet(false, true)) {
            ItizuLocationForegroundService.notifyArrivalUnlocked(
                context = context,
                spotName = spotSnapshot,
                modeLabel = modeLabel,
                distM = eval.geodesicDistanceM,
            )
        }
    }

    /**
     * Q35:A: Native 15-second GNSS HAL stall watchdog with bounded exponential backoff (5s..60s).
     */
    private fun startStallWatchdogLocked(expectedGen: Long) {
        watchdogTask?.cancel(true)
        if (disposed.get()) return
        watchdogTask = runCatching {
            watchdogExec.scheduleAtFixedRate({
                runCatching {
                    if (!running.get() || disposed.get() || expectedGen != sessionGen.get()) return@runCatching
                    val nowMs = SystemClock.elapsedRealtime()
                    val thresholdMs = if (currentTier == ItizuAdaptiveGnssTier.STATIONARY_WARM) 35_000L else 15_000L
                    val silentMs = nowMs - lastGnssTickElapsedMs
                    if (silentMs >= thresholdMs && nowMs >= nextRecoverAllowedMs) {
                        var recoveredCount = -1
                        var measuredSilentMs = silentMs
                        synchronized(gnssLock) {
                            val insideNowMs = SystemClock.elapsedRealtime()
                            val activeThresholdMs = if (currentTier == ItizuAdaptiveGnssTier.STATIONARY_WARM) 35_000L else 15_000L
                            measuredSilentMs = insideNowMs - lastGnssTickElapsedMs
                            if (running.get() &&
                                !disposed.get() &&
                                expectedGen == sessionGen.get() &&
                                measuredSilentMs >= activeThresholdMs &&
                                insideNowMs >= nextRecoverAllowedMs
                            ) {
                                recoveredCount = stallRecoveries.incrementAndGet()
                                nextRecoverAllowedMs = insideNowMs + backoffSec * 1_000L
                                backoffSec = (backoffSec * 2L).coerceAtMost(60L)
                                unregisterGnssListenersLocked()
                                val minTimeMs = if (currentTier == ItizuAdaptiveGnssTier.STATIONARY_WARM) 15_000L else 1_000L
                                registerGnssListenersLocked(minTimeMs = minTimeMs, fullTracking = fullTrackingEnabled)
                            }
                        }
                        if (recoveredCount > 0 && expectedGen == sessionGen.get()) {
                            emitEvent(
                                mapOf(
                                    "type" to "gnss_stall_recovering",
                                    "silentMs" to measuredSilentMs,
                                    "stallRecoveries" to recoveredCount,
                                ),
                            )
                        }
                    }
                    // Refresh thermal headroom at >= 15s cadence to avoid Android's 10s rate-limit NaN
                    if ((nowMs - lastThermalHeadroomPollMs) >= THERMAL_HEADROOM_MIN_INTERVAL_MS) {
                        lastThermalHeadroomPollMs = nowMs
                        val h = queryThermalHeadroom()
                        if (h > 0f && h.isFinite()) {
                            thermalHeadroomSupported = true
                            thermalHeadroom = h
                        }
                    }
                }
            }, 5L, 5L, TimeUnit.SECONDS)
        }.getOrNull()
    }

    private fun ensureSensorHandlerLocked(): Handler? {
        sensorHandler?.let { return it }
        return runCatching {
            val thread = HandlerThread("itizu-sensor-thread").apply {
                isDaemon = true
                start()
            }
            sensorThread = thread
            Handler(thread.looper).also { sensorHandler = it }
        }.getOrNull()
    }

    private fun registerSensorsLocked() {
        val h = ensureSensorHandlerLocked()
        sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
            if (h != null) sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI, h)
            else sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sensorManager.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION)?.let {
            if (h != null) sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI, h)
            else sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        sensorManager.getDefaultSensor(Sensor.TYPE_ROTATION_VECTOR)?.let {
            if (h != null) sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI, h)
            else sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        // Null-safe: POCO F7 has no barometer; gracefully skipped without error.
        sensorManager.getDefaultSensor(Sensor.TYPE_PRESSURE)?.let {
            if (h != null) sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_NORMAL, h)
            else sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_NORMAL)
        }
    }

    private fun unregisterSensors() {
        runCatching { sensorManager.unregisterListener(this) }
    }

    override fun onSensorChanged(event: SensorEvent) {
        if (!running.get() || disposed.get()) return
        val vals = event.values ?: return
        val nowMs = SystemClock.elapsedRealtime()
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                if (vals.size < 3) return
                val x = vals[0].toDouble()
                val y = vals[1].toDouble()
                val z = vals[2].toDouble()
                if (!x.isFinite() || !y.isFinite() || !z.isFinite()) return
                val mag = hypot(hypot(x, y), z)
                latestStationaryMs = synchronized(ekfLock) { ekf.observeAccelerometerMagnitude(mag, nowMs) }
                pureImuStillness.observeAccelMagnitude(mag, nowMs)
                latestImuSpeedEst = pureImuStillness.imuSpeedEstimateForAntiSpoof()
            }
            Sensor.TYPE_ROTATION_VECTOR -> {
                if (vals.size < 3) return
                if (!vals[0].isFinite() || !vals[1].isFinite() || !vals[2].isFinite()) return
                val r = FloatArray(9)
                val orient = FloatArray(3)
                runCatching {
                    SensorManager.getRotationMatrixFromVector(r, vals)
                    if (r.all { it.isFinite() }) {
                        latestRotationMatrix = r
                        SensorManager.getOrientation(r, orient)
                        val heading = orient[0].toDouble()
                        if (heading.isFinite()) latestImuHeadingRad = heading
                    }
                }
            }
            Sensor.TYPE_LINEAR_ACCELERATION -> {
                if (vals.size < 3) return
                val ax = vals[0].toDouble()
                val ay = vals[1].toDouble()
                val az = vals[2].toDouble()
                if (!ax.isFinite() || !ay.isFinite() || !az.isFinite()) return
                val r = latestRotationMatrix
                val east: Double
                val north: Double
                if (r != null && r.size == 9) {
                    // Full 3D device-to-world ENU projection (row 0 = East, row 1 = North)
                    east = r[0].toDouble() * ax + r[1].toDouble() * ay + r[2].toDouble() * az
                    north = r[3].toDouble() * ax + r[4].toDouble() * ay + r[5].toDouble() * az
                } else {
                    val heading = latestImuHeadingRad
                    east = ay * sin(heading)
                    north = ay * cos(heading)
                }
                if (!east.isFinite() || !north.isFinite()) return
                // Advance display EKF with IMU acceleration, but NEVER feed GNSS-updated EKF
                // velocity back into Layer 6 anti-spoofing (latestImuSpeedEst stays pure-IMU).
                synchronized(ekfLock) { ekf.predictImu(east, north, nowMs) }
            }
            Sensor.TYPE_PRESSURE -> {
                if (vals.isEmpty()) return
                val hpa = vals[0].toDouble()
                if (hpa.isFinite() && hpa in 700.0..1100.0) {
                    latestBaroHpa = hpa
                }
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}

    private fun registerThermalObserver() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val listener = PowerManager.OnThermalStatusChangedListener { status ->
                if (!running.get() || disposed.get()) return@OnThermalStatusChangedListener
                thermalStatus = status
                emitEvent(
                    mapOf(
                        "type" to "thermal_changed",
                        "thermalStatus" to status,
                        "thermalHeadroom" to thermalHeadroom.toDouble(),
                    ),
                )
            }
            val added = runCatching { powerManager.addThermalStatusListener(executor, listener) }.isSuccess
            if (added) {
                thermalListener = listener
            }
            thermalStatus = queryCurrentThermalStatus()
            lastThermalHeadroomPollMs = SystemClock.elapsedRealtime()
            val h = queryThermalHeadroom()
            if (h > 0f && h.isFinite()) {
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
            runCatching { powerManager.getThermalHeadroom(0) }.getOrNull()?.takeIf { it.isFinite() && it >= 0f } ?: 0f
        } else {
            0f
        }

    private fun checkNetworkOfflineNow(): Boolean {
        return try {
            val active = connectivityManager.activeNetwork ?: return true
            val caps = connectivityManager.getNetworkCapabilities(active) ?: return true
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        } catch (_: Exception) {
            true
        }
    }

    private fun registerNetworkObserver() {
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                isOfflineNetwork = checkNetworkOfflineNow()
            }
            override fun onLost(network: Network) {
                val active = runCatching { connectivityManager.activeNetwork }.getOrNull()
                isOfflineNetwork = if (active == null || active == network) {
                    true
                } else {
                    checkNetworkOfflineNow()
                }
            }
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val active = runCatching { connectivityManager.activeNetwork }.getOrNull()
                if (active == null || active == network) {
                    isOfflineNetwork = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                }
            }
        }
        val added = runCatching { connectivityManager.registerDefaultNetworkCallback(cb) }.isSuccess
        if (added) {
            networkCallback = cb
        }
    }

    private fun unregisterNetworkObserver() {
        val cb = networkCallback ?: return
        runCatching { connectivityManager.unregisterNetworkCallback(cb) }
        networkCallback = null
    }

    private fun emitEvent(payload: Map<String, Any?>) {
        if (disposed.get()) return
        mainHandler.post {
            if (!disposed.get()) {
                onEvent(payload)
            }
        }
    }
}
