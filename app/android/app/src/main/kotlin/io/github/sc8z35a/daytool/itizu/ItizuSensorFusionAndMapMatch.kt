package io.github.sc8z35a.daytool.itizu

import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Q33:A: 3-tier adaptive GNSS mode driven by remaining geodesic distance and IMU ZUPT.
 */
enum class ItizuAdaptiveGnssTier {
    STATIONARY_WARM,
    CRUISING_1HZ,
    APPROACH_FULL_TRACKING,
}

object ItizuAdaptiveGnssPolicy {
    const val APPROACH_DISTANCE_M = 2_000.0
    const val STATIONARY_THRESHOLD_MS = 60_000L

    fun selectTier(
        remainingDistanceM: Double,
        stationaryDurationMs: Long,
        meanCn0DbHz: Double,
        thermalThrottled: Boolean,
    ): ItizuAdaptiveGnssTier {
        if (stationaryDurationMs >= STATIONARY_THRESHOLD_MS && remainingDistanceM > 450.0) {
            return ItizuAdaptiveGnssTier.STATIONARY_WARM
        }
        val approachOrPoorSignal = remainingDistanceM <= APPROACH_DISTANCE_M || (meanCn0DbHz in 1.0..26.0)
        if (approachOrPoorSignal && !thermalThrottled) {
            return ItizuAdaptiveGnssTier.APPROACH_FULL_TRACKING
        }
        return ItizuAdaptiveGnssTier.CRUISING_1HZ
    }
}

/**
 * Q29:A: Loosely-coupled GNSS + IMU 2D Extended Kalman Filter for smooth tunnel/canopy
 * dead-reckoning display, multipath innovation gating, and ZUPT stationary detection.
 *
 * SECURITY INVARIANT: Dead-reckoned coordinates are NEVER passed to [ItizuRobustUnlockEvaluator];
 * 300m unlock requires verified real GNSS observations only.
 */
class ItizuEkf2D {
    data class State2D(
        val lat: Double,
        val lon: Double,
        val vxEastMps: Double,
        val vyNorthMps: Double,
        val speedMps: Double,
        val isDeadReckoning: Boolean,
        val cumulativeDistanceM: Double,
    )

    private var initialized = false
    private var refLat = 35.0
    private var refLon = 137.0
    private var xEast = 0.0
    private var yNorth = 0.0
    private var vx = 0.0
    private var vy = 0.0
    private var posVar = 100.0
    private var velVar = 25.0
    private var lastUpdateMs = -1L
    private var lastGnssMs = -1L
    private var cumulativeDistanceM = 0.0

    // Stationary ZUPT window (accelerometer magnitude variance)
    private var stationarySinceMs = -1L

    fun observeAccelerometerMagnitude(accelMagMps2: Double, nowMs: Long): Long {
        val dev = abs(accelMagMps2 - 9.80665)
        if (dev < 0.35 && hypot(vx, vy) < 0.4) {
            if (stationarySinceMs < 0L) stationarySinceMs = nowMs
            return nowMs - stationarySinceMs
        }
        stationarySinceMs = -1L
        return 0L
    }

    fun predictImu(accelEastMps2: Double, accelNorthMps2: Double, nowMs: Long): State2D? {
        if (!initialized) return null
        val dt = ((nowMs - lastUpdateMs).coerceIn(0L, 2_000L)) / 1000.0
        if (dt <= 0.0) return currentState(nowMs)

        // Cap dead-reckoning horizon at 12s to avoid unbounded IMU drift in long tunnels.
        val sinceGnssMs = (nowMs - lastGnssMs).coerceAtLeast(0L)
        if (sinceGnssMs > 12_000L) {
            vx *= 0.85
            vy *= 0.85
            lastUpdateMs = nowMs
            return currentState(nowMs)
        }

        val prevX = xEast
        val prevY = yNorth
        xEast += vx * dt + 0.5 * accelEastMps2 * dt * dt
        yNorth += vy * dt + 0.5 * accelNorthMps2 * dt * dt
        vx = (vx + accelEastMps2 * dt).coerceIn(-25.0, 25.0)
        vy = (vy + accelNorthMps2 * dt).coerceIn(-25.0, 25.0)
        posVar += 1.5 * dt + velVar * dt * dt
        velVar += 0.8 * dt
        lastUpdateMs = nowMs

        val step = hypot(xEast - prevX, yNorth - prevY)
        if (step in 0.2..40.0) cumulativeDistanceM += step
        return currentState(nowMs)
    }

    fun updateGnss(
        lat: Double,
        lon: Double,
        accuracyM: Double,
        speedMps: Double,
        bearingDeg: Double,
        nowMs: Long,
    ): State2D {
        if (!initialized) {
            initialized = true
            refLat = lat
            refLon = lon
            xEast = 0.0
            yNorth = 0.0
            val rad = Math.toRadians(bearingDeg)
            vx = speedMps * sin(rad)
            vy = speedMps * cos(rad)
            posVar = max(accuracyM * accuracyM, 9.0)
            velVar = 4.0
            lastUpdateMs = nowMs
            lastGnssMs = nowMs
            return currentState(nowMs)
        }

        val dt = ((nowMs - lastUpdateMs).coerceIn(0L, 15_000L)) / 1000.0
        val prevX = xEast
        val prevY = yNorth
        xEast += vx * dt
        yNorth += vy * dt
        posVar += 2.0 * dt + velVar * dt * dt
        velVar += 1.0 * dt

        val (measX, measY) = toLocalMeters(lat, lon)
        val measVar = max(accuracyM * accuracyM, 9.0)

        // Innovation gating: attenuate sudden >60m single-epoch multipath spikes
        val innov = hypot(measX - xEast, measY - yNorth)
        val effectiveMeasVar = if (innov > max(45.0, accuracyM * 3.0) && dt < 3.0) {
            measVar * 9.0
        } else {
            measVar
        }

        val kPos = posVar / (posVar + effectiveMeasVar)
        xEast += kPos * (measX - xEast)
        yNorth += kPos * (measY - yNorth)
        posVar = (1.0 - kPos) * posVar

        val rad = Math.toRadians(bearingDeg)
        val measVx = speedMps * sin(rad)
        val measVy = speedMps * cos(rad)
        val kVel = velVar / (velVar + 2.25)
        vx += kVel * (measVx - vx)
        vy += kVel * (measVy - vy)
        velVar = (1.0 - kVel) * velVar

        val step = hypot(xEast - prevX, yNorth - prevY)
        if (step in 0.5..350.0) {
            cumulativeDistanceM += step
        }
        lastUpdateMs = nowMs
        lastGnssMs = nowMs
        return currentState(nowMs)
    }

    private fun toLocalMeters(lat: Double, lon: Double): Pair<Double, Double> {
        val earthR = 6_371_008.8
        val north = Math.toRadians(lat - refLat) * earthR
        val east = Math.toRadians(lon - refLon) * earthR * max(0.1, cos(Math.toRadians(refLat)))
        return east to north
    }

    private fun currentState(nowMs: Long): State2D {
        val earthR = 6_371_008.8
        val lat = refLat + Math.toDegrees(yNorth / earthR)
        val lon = refLon + Math.toDegrees(xEast / (earthR * max(0.1, cos(Math.toRadians(refLat)))))
        return State2D(
            lat = lat,
            lon = lon,
            vxEastMps = vx,
            vyNorthMps = vy,
            speedMps = hypot(vx, vy),
            isDeadReckoning = (nowMs - lastGnssMs) > 2_500L,
            cumulativeDistanceM = cumulativeDistanceM,
        )
    }
}

/**
 * Q30:A: Complementary elevation filter integrating optional hardware barometer (`TYPE_PRESSURE`),
 * offline DEM terrain altitude, and GNSS ellipsoidal altitude (with Aichi EGM96/2008 geoid
 * undulation ~ +37.5m correction). On devices without a barometer (such as POCO F7), automatically
 * operates cleanly in DEM + GNSS mode.
 */
class ItizuElevationFilter(
    private val hasBarometer: Boolean,
    private val aichiGeoidUndulationM: Double = 37.5,
) {
    data class ElevationState(
        val elevationM: Double,
        val totalGainM: Double,
        val totalLossM: Double,
        val altitudeAnomaly: Boolean,
        val sourceMode: String,
    )

    private var initialized = false
    private var currentElevM = 0.0
    private var lastBaroHpa: Double? = null
    private var totalGainM = 0.0
    private var totalLossM = 0.0

    fun update(
        gnssEllipsoidalAltM: Double?,
        demTerrainElevM: Double?,
        barometerHpa: Double?,
    ): ElevationState {
        val gnssOrthometric = gnssEllipsoidalAltM?.minus(aichiGeoidUndulationM)
        val referenceElev = when {
            demTerrainElevM != null && gnssOrthometric != null -> 0.75 * demTerrainElevM + 0.25 * gnssOrthometric
            demTerrainElevM != null -> demTerrainElevM
            gnssOrthometric != null -> gnssOrthometric
            else -> currentElevM
        }

        val anomaly = demTerrainElevM != null &&
            gnssOrthometric != null &&
            abs(gnssOrthometric - demTerrainElevM) > 120.0

        val prevElev = currentElevM
        val mode: String

        if (!initialized) {
            initialized = true
            currentElevM = referenceElev
            lastBaroHpa = barometerHpa
            mode = if (hasBarometer && barometerHpa != null) "BARO_DEM_GNSS" else "DEM_GNSS"
            return ElevationState(currentElevM, 0.0, 0.0, anomaly, mode)
        }

        if (hasBarometer && barometerHpa != null && barometerHpa in 700.0..1100.0) {
            val prevHpa = lastBaroHpa
            lastBaroHpa = barometerHpa
            val baroDeltaM = if (prevHpa != null && prevHpa > 0.0) {
                // Hypsometric differential: dH ≈ 44330 * ((P0/P_ref)^0.1903 - (P1/P_ref)^0.1903)
                44330.0 * (
                    (prevHpa / 1013.25).pow(0.19029495) -
                        (barometerHpa / 1013.25).pow(0.19029495)
                    )
            } else {
                0.0
            }
            // High-pass barometer delta + low-pass DEM/GNSS weather drift correction
            currentElevM = 0.92 * (currentElevM + baroDeltaM) + 0.08 * referenceElev
            mode = "BARO_DEM_GNSS"
        } else {
            currentElevM = 0.65 * currentElevM + 0.35 * referenceElev
            mode = "DEM_GNSS"
        }

        val delta = currentElevM - prevElev
        if (delta > 1.5) totalGainM += delta
        else if (delta < -1.5) totalLossM += -delta

        return ElevationState(
            elevationM = currentElevM,
            totalGainM = totalGainM,
            totalLossM = totalLossM,
            altitudeAnomaly = anomaly,
            sourceMode = mode,
        )
    }
}

/**
 * Q31:A: Lightweight HMM-inspired road-segment matcher for UI display and off-route detection.
 * Strictly isolated from raw GNSS coordinates used for 300m unlock and hash-chained logs.
 */
object ItizuHmmMapMatcher {
    data class LatLon(val lat: Double, val lon: Double)

    data class MatchResult(
        val snappedLat: Double,
        val snappedLon: Double,
        val crossTrackDistanceM: Double,
        val isOffRoute: Boolean,
        val matchedSegmentIndex: Int,
    )

    fun snapToRoute(
        rawLat: Double,
        rawLon: Double,
        route: List<LatLon>,
        offRouteThresholdM: Double = 45.0,
    ): MatchResult {
        if (route.size < 2) {
            return MatchResult(rawLat, rawLon, 0.0, false, -1)
        }
        val earthR = 6_371_008.8
        val cosLat = max(0.1, cos(Math.toRadians(rawLat)))

        var bestDistM = Double.MAX_VALUE
        var bestLat = rawLat
        var bestLon = rawLon
        var bestIdx = 0

        for (i in 0 until route.size - 1) {
            val a = route[i]
            val b = route[i + 1]
            val ax = Math.toRadians(a.lon - rawLon) * earthR * cosLat
            val ay = Math.toRadians(a.lat - rawLat) * earthR
            val bx = Math.toRadians(b.lon - rawLon) * earthR * cosLat
            val by = Math.toRadians(b.lat - rawLat) * earthR
            val abx = bx - ax
            val aby = by - ay
            val abLenSq = abx * abx + aby * aby
            val t = if (abLenSq <= 1e-6) 0.0 else (-(ax * abx + ay * aby) / abLenSq).coerceIn(0.0, 1.0)
            val px = ax + t * abx
            val py = ay + t * aby
            val d = hypot(px, py)
            if (d < bestDistM) {
                bestDistM = d
                bestLat = a.lat + t * (b.lat - a.lat)
                bestLon = a.lon + t * (b.lon - a.lon)
                bestIdx = i
            }
        }

        val offRoute = bestDistM > offRouteThresholdM
        return if (offRoute) {
            MatchResult(rawLat, rawLon, bestDistM, true, bestIdx)
        } else {
            MatchResult(bestLat, bestLon, bestDistM, false, bestIdx)
        }
    }
}
