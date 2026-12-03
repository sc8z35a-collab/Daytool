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
        val validDist = remainingDistanceM.isFinite() && remainingDistanceM >= 0.0
        val safeCn0 = meanCn0DbHz.takeIf { it.isFinite() } ?: 0.0
        if (stationaryDurationMs >= STATIONARY_THRESHOLD_MS && (!validDist || remainingDistanceM > 450.0)) {
            return ItizuAdaptiveGnssTier.STATIONARY_WARM
        }
        val approachOrPoorSignal = (validDist && remainingDistanceM <= APPROACH_DISTANCE_M) || (safeCn0 in 1.0..26.0)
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
    companion object {
        private fun wrapLonDelta(dLon: Double): Double {
            if (!dLon.isFinite()) return 0.0
            var x = (dLon + 180.0) % 360.0
            if (x < 0.0) x += 360.0
            return x - 180.0
        }
    }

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
    private var lastOdometerX = 0.0
    private var lastOdometerY = 0.0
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
        if (!accelMagMps2.isFinite()) return 0L
        val dev = abs(accelMagMps2 - 9.80665)
        if (dev < 0.35 && hypot(vx, vy) < 0.4) {
            if (stationarySinceMs < 0L) stationarySinceMs = nowMs
            return (nowMs - stationarySinceMs).coerceAtLeast(0L)
        }
        stationarySinceMs = -1L
        return 0L
    }

    fun predictImu(accelEastMps2: Double, accelNorthMps2: Double, nowMs: Long): State2D? {
        if (!initialized) return null
        if (!accelEastMps2.isFinite() || !accelNorthMps2.isFinite()) return currentState(nowMs)
        if (nowMs <= lastUpdateMs) return currentState(lastUpdateMs)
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

        val clampedAe = accelEastMps2.coerceIn(-20.0, 20.0)
        val clampedAn = accelNorthMps2.coerceIn(-20.0, 20.0)
        xEast += vx * dt + 0.5 * clampedAe * dt * dt
        yNorth += vy * dt + 0.5 * clampedAn * dt * dt
        vx = (vx + clampedAe * dt).coerceIn(-25.0, 25.0)
        vy = (vy + clampedAn * dt).coerceIn(-25.0, 25.0)
        posVar = (posVar + 1.5 * dt + velVar * dt * dt).coerceAtMost(1e8)
        velVar = (velVar + 0.8 * dt).coerceAtMost(1e6)
        lastUpdateMs = nowMs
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
        if (!lat.isFinite() || !lon.isFinite() || lat !in -90.0..90.0 || lon !in -180.0..180.0) {
            return if (initialized) currentState(nowMs) else State2D(refLat, refLon, 0.0, 0.0, 0.0, false, 0.0)
        }
        val safeAcc = if (accuracyM.isFinite() && accuracyM > 0.0) accuracyM.coerceIn(1.0, 5_000.0) else 50.0
        val safeSpeed = if (speedMps.isFinite() && speedMps >= 0.0) speedMps.coerceAtMost(50.0) else 0.0
        val safeBearing = if (bearingDeg.isFinite()) bearingDeg else 0.0

        if (!initialized) {
            initialized = true
            refLat = lat
            refLon = lon
            xEast = 0.0
            yNorth = 0.0
            lastOdometerX = 0.0
            lastOdometerY = 0.0
            val rad = Math.toRadians(safeBearing)
            vx = safeSpeed * sin(rad)
            vy = safeSpeed * cos(rad)
            posVar = max(safeAcc * safeAcc, 9.0).coerceAtMost(1e8)
            velVar = 4.0
            lastUpdateMs = nowMs
            lastGnssMs = nowMs
            return currentState(nowMs)
        }

        val effectiveNowMs = max(nowMs, lastUpdateMs)
        val dt = ((effectiveNowMs - lastUpdateMs).coerceIn(0L, 15_000L)) / 1000.0
        xEast += vx * dt
        yNorth += vy * dt
        posVar = (posVar + 2.0 * dt + velVar * dt * dt).coerceAtMost(1e8)
        velVar = (velVar + 1.0 * dt).coerceAtMost(1e6)

        val (measX, measY) = toLocalMeters(lat, lon)
        val measVar = max(safeAcc * safeAcc, 9.0)

        // Innovation gating: attenuate sudden >60m single-epoch multipath spikes
        val innov = hypot(measX - xEast, measY - yNorth)
        val effectiveMeasVar = if (innov > max(45.0, safeAcc * 3.0) && dt < 3.0) {
            measVar * 9.0
        } else {
            measVar
        }

        val denomPos = posVar + effectiveMeasVar
        val kPos = if (denomPos > 0.0 && denomPos.isFinite()) posVar / denomPos else 0.0
        xEast += kPos * (measX - xEast)
        yNorth += kPos * (measY - yNorth)
        posVar = ((1.0 - kPos) * posVar).coerceIn(1.0, 1e8)

        val rad = Math.toRadians(safeBearing)
        val measVx = safeSpeed * sin(rad)
        val measVy = safeSpeed * cos(rad)
        val kVel = velVar / (velVar + 2.25)
        vx = (vx + kVel * (measVx - vx)).coerceIn(-50.0, 50.0)
        vy = (vy + kVel * (measVy - vy)).coerceIn(-50.0, 50.0)
        velVar = ((1.0 - kVel) * velVar).coerceIn(0.25, 1e6)

        val step = hypot(xEast - lastOdometerX, yNorth - lastOdometerY)
        if (step.isFinite() && step in 1.0..350.0) {
            cumulativeDistanceM += step
            lastOdometerX = xEast
            lastOdometerY = yNorth
        } else if (step.isFinite() && step > 350.0) {
            // Re-anchor odometer after large discontinuity without inflating distance
            lastOdometerX = xEast
            lastOdometerY = yNorth
        }
        lastUpdateMs = effectiveNowMs
        lastGnssMs = max(effectiveNowMs, lastGnssMs)
        return currentState(effectiveNowMs)
    }

    private fun toLocalMeters(lat: Double, lon: Double): Pair<Double, Double> {
        val earthR = 6_371_008.8
        val north = Math.toRadians(lat - refLat) * earthR
        val east = Math.toRadians(wrapLonDelta(lon - refLon)) * earthR * max(0.1, cos(Math.toRadians(refLat)))
        return east to north
    }

    private fun currentState(nowMs: Long): State2D {
        val earthR = 6_371_008.8
        val lat = (refLat + Math.toDegrees(yNorth / earthR)).coerceIn(-90.0, 90.0)
        val lon = wrapLonDelta(refLon + Math.toDegrees(xEast / (earthR * max(0.1, cos(Math.toRadians(refLat))))))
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
    private var gainAnchorElevM = 0.0
    private var lastBaroHpa: Double? = null
    private var totalGainM = 0.0
    private var totalLossM = 0.0

    fun update(
        gnssEllipsoidalAltM: Double?,
        demTerrainElevM: Double?,
        barometerHpa: Double?,
    ): ElevationState {
        val safeGnss = gnssEllipsoidalAltM?.takeIf { it.isFinite() }
        val safeDem = demTerrainElevM?.takeIf { it.isFinite() }
        val safeBaro = barometerHpa?.takeIf { it.isFinite() && it in 700.0..1100.0 }

        val gnssOrthometric = safeGnss?.minus(aichiGeoidUndulationM)
        val anomaly = safeDem != null &&
            gnssOrthometric != null &&
            abs(gnssOrthometric - safeDem) > 120.0

        val hasAltitudeRef = safeDem != null || gnssOrthometric != null
        val referenceElev = when {
            anomaly && safeDem != null -> safeDem
            safeDem != null && gnssOrthometric != null -> 0.75 * safeDem + 0.25 * gnssOrthometric
            safeDem != null -> safeDem
            gnssOrthometric != null -> gnssOrthometric
            else -> currentElevM
        }

        val mode: String

        if (!initialized) {
            mode = if (hasBarometer && safeBaro != null) "BARO_DEM_GNSS" else "DEM_GNSS"
            if (!hasAltitudeRef) {
                lastBaroHpa = safeBaro ?: lastBaroHpa
                return ElevationState(currentElevM, 0.0, 0.0, false, mode)
            }
            initialized = true
            currentElevM = referenceElev
            gainAnchorElevM = referenceElev
            lastBaroHpa = safeBaro
            return ElevationState(currentElevM, 0.0, 0.0, anomaly, mode)
        }

        if (hasBarometer && safeBaro != null) {
            val prevHpa = lastBaroHpa
            lastBaroHpa = safeBaro
            val baroDeltaM = if (prevHpa != null && prevHpa in 700.0..1100.0) {
                // Hypsometric differential: dH ≈ 44330 * ((P0/P_ref)^0.1903 - (P1/P_ref)^0.1903)
                44330.0 * (
                    (prevHpa / 1013.25).pow(0.19029495) -
                        (safeBaro / 1013.25).pow(0.19029495)
                    )
            } else {
                0.0
            }
            // High-pass barometer delta + low-pass DEM/GNSS weather drift correction
            currentElevM = if (hasAltitudeRef) {
                0.92 * (currentElevM + baroDeltaM) + 0.08 * referenceElev
            } else {
                currentElevM + baroDeltaM
            }
            mode = "BARO_DEM_GNSS"
        } else {
            if (hasAltitudeRef) {
                currentElevM = 0.65 * currentElevM + 0.35 * referenceElev
            }
            mode = "DEM_GNSS"
        }

        // Hysteresis anchor accumulates gradual climbs/descents while filtering < 1.5m jitter
        val deltaFromAnchor = currentElevM - gainAnchorElevM
        if (deltaFromAnchor.isFinite()) {
            if (deltaFromAnchor >= 1.5) {
                totalGainM += deltaFromAnchor
                gainAnchorElevM = currentElevM
            } else if (deltaFromAnchor <= -1.5) {
                totalLossM += -deltaFromAnchor
                gainAnchorElevM = currentElevM
            }
        }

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

    private fun wrapLonDelta(dLon: Double): Double {
        if (!dLon.isFinite()) return 0.0
        var x = (dLon + 180.0) % 360.0
        if (x < 0.0) x += 360.0
        return x - 180.0
    }

    fun snapToRoute(
        rawLat: Double,
        rawLon: Double,
        route: List<LatLon>,
        offRouteThresholdM: Double = 45.0,
    ): MatchResult {
        val validRaw = rawLat.isFinite() && rawLon.isFinite() &&
            rawLat in -90.0..90.0 && rawLon in -180.0..180.0
        if (route.size < 2 || !validRaw) {
            val safeLat = if (rawLat.isFinite()) rawLat.coerceIn(-90.0, 90.0) else 0.0
            val safeLon = if (rawLon.isFinite()) wrapLonDelta(rawLon) else 0.0
            return MatchResult(safeLat, safeLon, 0.0, false, -1)
        }
        val safeThreshold = if (offRouteThresholdM.isFinite() && offRouteThresholdM >= 0.0) {
            offRouteThresholdM
        } else {
            45.0
        }
        val earthR = 6_371_008.8
        val cosLat = max(0.1, cos(Math.toRadians(rawLat)))

        var bestDistM = Double.MAX_VALUE
        var bestLat = rawLat
        var bestLon = rawLon
        var bestIdx = -1

        for (i in 0 until route.size - 1) {
            val a = route[i]
            val b = route[i + 1]
            if (!a.lat.isFinite() || !a.lon.isFinite() || !b.lat.isFinite() || !b.lon.isFinite()) continue
            if (a.lat !in -90.0..90.0 || a.lon !in -180.0..180.0 || b.lat !in -90.0..90.0 || b.lon !in -180.0..180.0) continue
            val dLonA = wrapLonDelta(a.lon - rawLon)
            val dLonB = wrapLonDelta(b.lon - rawLon)
            val ax = Math.toRadians(dLonA) * earthR * cosLat
            val ay = Math.toRadians(a.lat - rawLat) * earthR
            val bx = Math.toRadians(dLonB) * earthR * cosLat
            val by = Math.toRadians(b.lat - rawLat) * earthR
            val abx = bx - ax
            val aby = by - ay
            val abLenSq = abx * abx + aby * aby
            val t = if (abLenSq <= 1e-6) 0.0 else (-(ax * abx + ay * aby) / abLenSq).coerceIn(0.0, 1.0)
            val px = ax + t * abx
            val py = ay + t * aby
            val d = hypot(px, py)
            if (d.isFinite() && d < bestDistM) {
                bestDistM = d
                bestLat = (a.lat + t * (b.lat - a.lat)).coerceIn(-90.0, 90.0)
                bestLon = wrapLonDelta(a.lon + t * wrapLonDelta(b.lon - a.lon))
                bestIdx = i
            }
        }

        if (bestIdx < 0) {
            return MatchResult(rawLat, rawLon, 0.0, false, -1)
        }

        val offRoute = bestDistM > safeThreshold
        return if (offRoute) {
            MatchResult(rawLat, rawLon, bestDistM, true, bestIdx)
        } else {
            MatchResult(bestLat, bestLon, bestDistM, false, bestIdx)
        }
    }
}
