package io.github.sc8z35a.daytool.itizu

import net.sf.geographiclib.Geodesic
import java.nio.ByteBuffer
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Karney (2013) WGS84 ellipsoidal geodesic solver backed by MIT-licensed GeographicLib-Java 2.1.
 */
object ItizuGeodesic {
    data class GeodesicResult(
        val distanceMeters: Double,
        val initialBearingDeg: Double,
    )

    fun inverse(lat1: Double, lon1: Double, lat2: Double, lon2: Double): GeodesicResult {
        if (!lat1.isFinite() || !lon1.isFinite() || !lat2.isFinite() || !lon2.isFinite() ||
            lat1 !in -90.0..90.0 || lon1 !in -180.0..180.0 ||
            lat2 !in -90.0..90.0 || lon2 !in -180.0..180.0
        ) {
            return GeodesicResult(distanceMeters = Double.MAX_VALUE, initialBearingDeg = 0.0)
        }
        val g = Geodesic.WGS84.Inverse(lat1, lon1, lat2, lon2)
        val dist = if (g.s12.isFinite() && g.s12 >= 0.0) g.s12 else Double.MAX_VALUE
        val bearing = if (g.azi1.isFinite()) ((g.azi1 % 360.0) + 360.0) % 360.0 else 0.0
        return GeodesicResult(
            distanceMeters = dist,
            initialBearingDeg = bearing,
        )
    }
}

/**
 * Snapshot of one tracked GNSS satellite from `GnssStatus` / `GnssMeasurements`.
 * Used both for NLOS Sky-Masking quality weighting and for the arrival Skyplot Fingerprint Art.
 */
data class ItizuSatelliteSample(
    val constellation: Int,
    val svid: Int,
    val azimuthDeg: Double,
    val elevationDeg: Double,
    val cn0DbHz: Double,
    val basebandCn0DbHz: Double?,
    val carrierFrequencyHz: Double?,
    val usedInFix: Boolean,
    val adrValid: Boolean = false,
) {
    /** Dual-frequency L5 / E5a / B2a (~1176.45 MHz) reduces mountain multipath error dramatically. */
    val isDualFrequencyL5Band: Boolean
        get() = carrierFrequencyHz != null && carrierFrequencyHz in 1_164_000_000.0..1_215_000_000.0

    /** Android GnssStatus.CONSTELLATION_QZSS == 4. */
    val isQzss: Boolean
        get() = constellation == CONSTELLATION_QZSS

    companion object {
        const val CONSTELLATION_GPS = 1
        const val CONSTELLATION_GLONASS = 3
        const val CONSTELLATION_QZSS = 4
        const val CONSTELLATION_BEIDOU = 5
        const val CONSTELLATION_GALILEO = 6
        const val CONSTELLATION_IRNSS = 7
    }
}

/**
 * Idea #1: DEM 36-azimuth (10-deg bin) offline Sky-Masking table (`ITZH0001`).
 * Satellites received below the physical mountain ridge horizon (`horizonDeg - 2.0`) are
 * physically blocked from Line-of-Sight and therefore NLOS mountain-wall reflections.
 */
class ItizuDemSkyMask(
    defaultHorizon36: DoubleArray = DoubleArray(36) { 10.0 },
) {
    companion object {
        private const val MAX_GRID_ENTRIES = 500_000
    }

    private val defaultHorizon36: DoubleArray =
        if (defaultHorizon36.size == 36) {
            DoubleArray(36) { i ->
                val v = defaultHorizon36[i]
                if (v.isFinite()) v.coerceIn(0.0, 90.0) else 10.0
            }
        } else {
            DoubleArray(36) { 10.0 }
        }

    data class HorizonGridEntry(val latE4: Int, val lonE4: Int, val horizon36: DoubleArray)

    @Volatile
    private var entries: List<HorizonGridEntry> = emptyList()

    fun loadBinaryTable(bytes: ByteArray): Int {
        if (bytes.size < 12) return 0
        val magic = String(bytes, 0, 8, Charsets.US_ASCII)
        require(magic == "ITZH0001") { "Invalid horizon binary magic: $magic" }
        val buf = ByteBuffer.wrap(bytes, 8, bytes.size - 8)
        val count = buf.int
        val expectedBytes = 12L + count.toLong() * 44L
        require(count in 0..MAX_GRID_ENTRIES && bytes.size.toLong() == expectedBytes) {
            "Corrupt horizon table length"
        }
        val parsed = ArrayList<HorizonGridEntry>(count)
        repeat(count) {
            val latE4 = buf.int
            val lonE4 = buf.int
            require(latE4 in -900_000..900_000 && lonE4 in -1_800_000..1_800_000) {
                "Out-of-range horizon grid coordinate: ($latE4, $lonE4)"
            }
            val angles = DoubleArray(36) { ((buf.get().toInt() and 0xFF) / 2.0).coerceIn(0.0, 90.0) }
            parsed.add(HorizonGridEntry(latE4, lonE4, angles))
        }
        entries = parsed
        return count
    }

    fun horizonAngleDeg(lat: Double, lon: Double, azimuthDeg: Double, spotHorizon36: DoubleArray? = null): Double {
        if (!azimuthDeg.isFinite()) return 10.0
        val bin = (((azimuthDeg % 360.0) + 360.0) % 360.0 / 10.0).toInt().coerceIn(0, 35)
        val nearest = findNearestGrid(lat, lon)
        if (nearest != null) return nearest.horizon36[bin]
        if (spotHorizon36 != null && spotHorizon36.size == 36 && spotHorizon36[bin].isFinite()) {
            return spotHorizon36[bin].coerceIn(0.0, 90.0)
        }
        return defaultHorizon36[bin]
    }

    private fun findNearestGrid(lat: Double, lon: Double): HorizonGridEntry? {
        val snap = entries
        if (snap.isEmpty() || !lat.isFinite() || !lon.isFinite()) return null
        if (lat !in -90.0..90.0 || lon !in -180.0..180.0) return null
        val latE4 = (lat * 10_000.0).roundToInt()
        val lonE4 = (lon * 10_000.0).roundToInt()
        var best: HorizonGridEntry? = null
        var bestDistSq = Long.MAX_VALUE
        for (e in snap) {
            val dLat = e.latE4.toLong() - latE4.toLong()
            var dLon = e.lonE4.toLong() - lonE4.toLong()
            if (dLon > 1_800_000L) dLon -= 3_600_000L
            else if (dLon < -1_800_000L) dLon += 3_600_000L
            val dSq = dLat * dLat + dLon * dLon
            if (dSq < bestDistSq) {
                bestDistSq = dSq
                best = e
            }
        }
        // Only apply grid entry if within ~2.5 km (0.025 deg -> 250 e4 units -> 62500 sq)
        return if (bestDistSq <= 62_500L) best else null
    }

    data class QualityEvaluation(
        val qualityWeight: Double,
        val satellitesUsed: Int,
        val l5LockCount: Int,
        val qzssLockCount: Int,
        val nlosRejectedCount: Int,
        val meanBasebandCn0DbHz: Double,
    )

    private data class MergedSv(
        val constellation: Int,
        val azimuthDeg: Double,
        val elevationDeg: Double,
        val maxCn0DbHz: Double,
        val hasL5: Boolean,
        val adrValid: Boolean,
        val isQzss: Boolean,
    )

    /**
     * Evaluates signal quality combining DEM Sky-Masking NLOS rejection, L5 dual-frequency lock,
     * high-elevation QZSS (Michibiki), Baseband C/N0, and ADR carrier-phase continuity.
     * Deduplicates dual-frequency (L1+L5 / E1+E5a) entries sharing `(constellation, svid)` so
     * fewer than 4 physical satellites can never pass the minimum-constellation check.
     */
    fun evaluateSatellites(
        lat: Double,
        lon: Double,
        satellites: List<ItizuSatelliteSample>,
        spotHorizon36: DoubleArray? = null,
    ): QualityEvaluation {
        if (satellites.isEmpty() || !lat.isFinite() || !lon.isFinite()) {
            return QualityEvaluation(0.0, 0, 0, 0, 0, 0.0)
        }
        val mergedBySv = LinkedHashMap<Long, MergedSv>(satellites.size)
        for (sat in satellites) {
            if (!sat.usedInFix) continue
            if (!sat.azimuthDeg.isFinite() || !sat.elevationDeg.isFinite()) continue
            val sigCn0 = sat.basebandCn0DbHz?.takeIf { it.isFinite() } ?: sat.cn0DbHz
            if (!sigCn0.isFinite()) continue
            val key = (sat.constellation.toLong() shl 32) xor (sat.svid.toLong() and 0xFFFFFFFFL)
            val prev = mergedBySv[key]
            if (prev == null) {
                mergedBySv[key] = MergedSv(
                    constellation = sat.constellation,
                    azimuthDeg = sat.azimuthDeg,
                    elevationDeg = sat.elevationDeg,
                    maxCn0DbHz = sigCn0,
                    hasL5 = sat.isDualFrequencyL5Band,
                    adrValid = sat.adrValid,
                    isQzss = sat.isQzss,
                )
            } else {
                mergedBySv[key] = prev.copy(
                    elevationDeg = max(prev.elevationDeg, sat.elevationDeg),
                    maxCn0DbHz = max(prev.maxCn0DbHz, sigCn0),
                    hasL5 = prev.hasL5 || sat.isDualFrequencyL5Band,
                    adrValid = prev.adrValid || sat.adrValid,
                )
            }
        }

        var used = 0
        var l5 = 0
        var qzss = 0
        var nlosRejected = 0
        var cn0Sum = 0.0
        var cn0Count = 0
        var scoreSum = 0.0

        for (sv in mergedBySv.values) {
            val horizon = horizonAngleDeg(lat, lon, sv.azimuthDeg, spotHorizon36)
            val effectiveMask = max(10.0, horizon - 2.0)
            if (sv.elevationDeg < effectiveMask) {
                // Satellite is below physical terrain ridge or low-elevation mask -> NLOS multipath candidate.
                nlosRejected++
                continue
            }
            used++
            cn0Sum += sv.maxCn0DbHz
            cn0Count++

            var w = ((sv.maxCn0DbHz - 18.0) / 22.0).coerceIn(0.15, 1.0)
            // High elevation weighting
            w *= (0.65 + 0.35 * sin(Math.toRadians(sv.elevationDeg.coerceIn(10.0, 90.0))))
            if (sv.hasL5) {
                l5++
                w *= 1.35
            }
            if (sv.isQzss && sv.elevationDeg >= 45.0) {
                qzss++
                w *= 1.25
            }
            if (sv.adrValid) {
                w *= 1.15
            }
            scoreSum += w
        }

        val meanCn0 = if (cn0Count > 0) cn0Sum / cn0Count else 0.0
        // Normalize total constellation weight into (0.05..1.0]
        val normalized = if (used < 4) {
            0.0
        } else {
            (scoreSum / 8.0).coerceIn(0.10, 1.0)
        }
        return QualityEvaluation(
            qualityWeight = normalized,
            satellitesUsed = used,
            l5LockCount = l5,
            qzssLockCount = qzss,
            nlosRejectedCount = nlosRejected,
            meanBasebandCn0DbHz = meanCn0,
        )
    }
}

/**
 * One raw (non-map-matched) GNSS observation entering the anti-spoofing and 300m unlock judge.
 */
data class ItizuRawGnssFix(
    val lat: Double,
    val lon: Double,
    val altitudeM: Double?,
    val accuracyM: Double,
    val speedMps: Double,
    val bearingDeg: Double,
    val elapsedRealtimeNanos: Long,
    val utcTimeMs: Long,
    val isMock: Boolean,
    val isOfflineGnss: Boolean,
    val satellites: List<ItizuSatelliteSample>,
    val imuSpeedEstimateMps: Double? = null,
    val secuaTamperDetected: Boolean = false,
)

enum class ItizuFixRejectionReason {
    NONE,
    MOCK_LOCATION,
    SECUA_TAMPER,
    MONOTONIC_CLOCK_ROLLBACK,
    INSUFFICIENT_SATELLITES,
    ACCURACY_TOO_POOR,
    IMPLAUSIBLE_SPEED_JUMP,
    IMU_VELOCITY_MISMATCH,
}

data class ItizuUnlockEvaluation(
    val accepted: Boolean,
    val rejectionReason: ItizuFixRejectionReason,
    val unlocked: Boolean,
    val consecutiveInsideCount: Int,
    val geodesicDistanceM: Double,
    val weightedAccuracyM: Double,
    val quality: ItizuDemSkyMask.QualityEvaluation,
    val spoofCheckScore: Double,
    val estimatedLat: Double,
    val estimatedLon: Double,
)

/**
 * Q2:A + Q9:A + Q25:A + Q28:A + Q31:A:
 * Strictly operates on raw (NEVER map-matched) verified GNSS coordinates.
 * Applies multi-layer anti-spoofing, DEM Sky-Masking quality weighting, 5-7s inverse-variance
 * trimmed statistical window, velocity latency compensation, Karney WGS84 geodesic distance,
 * and requires 3 consecutive verified epochs (spacing >= 2.5s) within 300.0m (`accuracy <= 50.0m`).
 */
class ItizuRobustUnlockEvaluator(
    private val targetLat: Double,
    private val targetLon: Double,
    private val skyMask: ItizuDemSkyMask = ItizuDemSkyMask(),
    spotHorizon36: DoubleArray? = null,
    val unlockRadiusMeters: Double = 300.0,
    val maxAccuracyMeters: Double = 50.0,
    val requiredConsecutiveSamples: Int = 3,
    val minEpochSpacingMs: Long = 2_500L,
    val windowDurationMs: Long = 7_000L,
) {
    companion object {
        private const val MAX_WINDOW_SAMPLES = 64

        private fun wrapLon(lon: Double): Double {
            if (!lon.isFinite()) return 0.0
            var x = (lon + 180.0) % 360.0
            if (x < 0.0) x += 360.0
            return x - 180.0
        }
    }

    private val targetValid = targetLat.isFinite() && targetLon.isFinite() &&
        targetLat in -90.0..90.0 && targetLon in -180.0..180.0
    private val spotHorizonCopy: DoubleArray? = spotHorizon36?.takeIf { it.size == 36 }?.copyOf()

    private data class WeightedFix(
        val fix: ItizuRawGnssFix,
        val weight: Double,
        val distanceM: Double,
    )

    private val window = ArrayDeque<WeightedFix>()
    private var lastElapsedNanos: Long = -1L
    private var lastAcceptedFix: ItizuRawGnssFix? = null
    private var lastInsideEpochElapsedMs: Long = -1L
    private var consecutiveInside: Int = 0
    private var imuMismatchStreak: Int = 0

    fun evaluate(fix: ItizuRawGnssFix): ItizuUnlockEvaluation {
        val validCoords = targetValid && fix.lat.isFinite() && fix.lon.isFinite() &&
            fix.lat in -90.0..90.0 && fix.lon in -180.0..180.0
        val safeLat = if (validCoords) fix.lat else 0.0
        val safeLon = if (validCoords) fix.lon else 0.0
        val rawDist = if (validCoords) {
            ItizuGeodesic.inverse(fix.lat, fix.lon, targetLat, targetLon).distanceMeters
        } else {
            Double.MAX_VALUE
        }
        val quality = skyMask.evaluateSatellites(safeLat, safeLon, fix.satellites, spotHorizonCopy)

        fun reject(reason: ItizuFixRejectionReason, spoofScore: Double): ItizuUnlockEvaluation {
            if (reason == ItizuFixRejectionReason.MOCK_LOCATION ||
                reason == ItizuFixRejectionReason.SECUA_TAMPER ||
                reason == ItizuFixRejectionReason.MONOTONIC_CLOCK_ROLLBACK ||
                reason == ItizuFixRejectionReason.IMPLAUSIBLE_SPEED_JUMP ||
                reason == ItizuFixRejectionReason.IMU_VELOCITY_MISMATCH
            ) {
                consecutiveInside = 0
                lastInsideEpochElapsedMs = -1L
                window.clear()
            }
            return ItizuUnlockEvaluation(
                accepted = false,
                rejectionReason = reason,
                unlocked = false,
                consecutiveInsideCount = consecutiveInside,
                geodesicDistanceM = rawDist,
                weightedAccuracyM = if (fix.accuracyM.isFinite()) fix.accuracyM else 999.0,
                quality = quality,
                spoofCheckScore = spoofScore,
                estimatedLat = safeLat,
                estimatedLon = safeLon,
            )
        }

        // Layer 1: Mock Location & Secua Z2 tamper fail-close
        if (fix.isMock) return reject(ItizuFixRejectionReason.MOCK_LOCATION, 0.0)
        if (fix.secuaTamperDetected) return reject(ItizuFixRejectionReason.SECUA_TAMPER, 0.0)

        // Reject NaN/Infinity/out-of-range coordinates or non-finite accuracy fail-closed
        if (!validCoords || !rawDist.isFinite()) {
            return reject(ItizuFixRejectionReason.ACCURACY_TOO_POOR, 0.0)
        }

        // Layer 2: Monotonic elapsedRealtimeNanos check (reject non-positive or non-advancing timestamps)
        if (fix.elapsedRealtimeNanos <= 0L || (lastElapsedNanos >= 0L && fix.elapsedRealtimeNanos <= lastElapsedNanos)) {
            return reject(ItizuFixRejectionReason.MONOTONIC_CLOCK_ROLLBACK, 0.05)
        }

        // Layer 3: Real satellite evidence check (blocks synthetic GPS injection lacking real satellites)
        if (quality.satellitesUsed < 4 || quality.qualityWeight <= 0.0) {
            return reject(ItizuFixRejectionReason.INSUFFICIENT_SATELLITES, 0.30)
        }

        // Layer 4: Horizontal accuracy ceiling (Q9:A: accuracy <= 50m; rejects NaN/Inf/<=0)
        if (!fix.accuracyM.isFinite() || fix.accuracyM <= 0.0 || fix.accuracyM > maxAccuracyMeters) {
            return reject(ItizuFixRejectionReason.ACCURACY_TOO_POOR, 0.65)
        }

        // Layer 5: Physical velocity / teleportation jump check (> 30 m/s == 108 km/h for cycling)
        // Always guard distance jumps > 60m even when dtSec <= 0.2s to block sub-200ms teleport bursts.
        val prev = lastAcceptedFix
        if (prev != null) {
            val dtSec = (fix.elapsedRealtimeNanos - prev.elapsedRealtimeNanos) / 1_000_000_000.0
            val stepDist = ItizuGeodesic.inverse(prev.lat, prev.lon, fix.lat, fix.lon).distanceMeters
            if (!stepDist.isFinite()) {
                return reject(ItizuFixRejectionReason.IMPLAUSIBLE_SPEED_JUMP, 0.10)
            }
            if (stepDist > 60.0) {
                val impliedSpeed = if (dtSec > 0.0) stepDist / dtSec else Double.POSITIVE_INFINITY
                if (dtSec <= 0.2 || !impliedSpeed.isFinite() || impliedSpeed > 30.0) {
                    return reject(ItizuFixRejectionReason.IMPLAUSIBLE_SPEED_JUMP, 0.10)
                }
            }
        }

        // Layer 6: IMU vs GNSS velocity coherence check (flags stationary spoofing playback)
        val safeSpeedMps = if (fix.speedMps.isFinite() && fix.speedMps >= 0.0) fix.speedMps else 0.0
        val safeBearingDeg = if (fix.bearingDeg.isFinite()) fix.bearingDeg else 0.0
        val imuSpeed = fix.imuSpeedEstimateMps?.takeIf { it.isFinite() }
        if (imuSpeed != null && safeSpeedMps > 5.0 && abs(safeSpeedMps - imuSpeed) > 8.0) {
            imuMismatchStreak++
            if (imuMismatchStreak >= 3) {
                return reject(ItizuFixRejectionReason.IMU_VELOCITY_MISMATCH, 0.15)
            }
        } else {
            imuMismatchStreak = 0
        }

        val cleanFix = if (safeSpeedMps == fix.speedMps && safeBearingDeg == fix.bearingDeg) {
            fix
        } else {
            fix.copy(speedMps = safeSpeedMps, bearingDeg = safeBearingDeg)
        }
        lastElapsedNanos = cleanFix.elapsedRealtimeNanos
        lastAcceptedFix = cleanFix

        // Rolling 5-7s window pruning with bounded sample capacity
        val nowMs = cleanFix.elapsedRealtimeNanos / 1_000_000L
        while (window.isNotEmpty() && (nowMs - (window.first().fix.elapsedRealtimeNanos / 1_000_000L)) > windowDurationMs) {
            window.removeFirst()
        }

        val sigma = max(cleanFix.accuracyM, 3.0)
        val invVarWeight = quality.qualityWeight / (sigma * sigma)
        if (window.size >= MAX_WINDOW_SAMPLES) {
            window.removeFirst()
        }
        window.addLast(WeightedFix(fix = cleanFix, weight = invVarWeight, distanceM = rawDist))

        // Robust trimmed inverse-variance centroid with velocity compensation to `nowMs`
        val sortedByDist = window.sortedBy { it.distanceM }
        val trimCount = if (sortedByDist.size >= 5) max(1, (sortedByDist.size * 0.15).toInt()) else 0
        val kept = sortedByDist.subList(trimCount, sortedByDist.size - trimCount)

        val refLon = cleanFix.lon
        var sumW = 0.0
        var sumLat = 0.0
        var sumLonDelta = 0.0
        var sumInvVar = 0.0

        for (wf in kept) {
            val ageSec = ((nowMs - (wf.fix.elapsedRealtimeNanos / 1_000_000L)).coerceAtLeast(0L)) / 1000.0
            // Velocity prediction compensation for riders moving rapidly past the 300m boundary
            val predLat: Double
            val predLon: Double
            if (ageSec > 0.05 && wf.fix.speedMps in 0.5..25.0) {
                val moveM = wf.fix.speedMps * ageSec
                val radBearing = Math.toRadians(wf.fix.bearingDeg)
                val dNorth = moveM * cos(radBearing)
                val dEast = moveM * sin(radBearing)
                val earthR = 6_371_008.8
                predLat = (wf.fix.lat + Math.toDegrees(dNorth / earthR)).coerceIn(-90.0, 90.0)
                predLon = wrapLon(wf.fix.lon + Math.toDegrees(dEast / (earthR * max(0.1, cos(Math.toRadians(wf.fix.lat))))))
            } else {
                predLat = wf.fix.lat
                predLon = wf.fix.lon
            }
            val dLon = wrapLon(predLon - refLon)
            sumW += wf.weight
            sumLat += predLat * wf.weight
            sumLonDelta += dLon * wf.weight
            val s = max(wf.fix.accuracyM, 3.0)
            sumInvVar += 1.0 / (s * s)
        }

        val estLat = if (sumW > 0.0) (sumLat / sumW).coerceIn(-90.0, 90.0) else cleanFix.lat
        val estLon = if (sumW > 0.0) wrapLon(refLon + sumLonDelta / sumW) else cleanFix.lon
        val combinedSigmaM = if (sumInvVar > 0.0) sqrt(1.0 / sumInvVar) else cleanFix.accuracyM
        val estDistM = ItizuGeodesic.inverse(estLat, estLon, targetLat, targetLon).distanceMeters

        // Spoofing cleanliness score (0.0..1.0)
        val l5Bonus = if (quality.l5LockCount > 0) 0.10 else 0.0
        val qzssBonus = if (quality.qzssLockCount > 0) 0.05 else 0.0
        val spoofScore = (0.85 + l5Bonus + qzssBonus).coerceAtMost(1.0)

        // Expire stale consecutiveInside streak across long GNSS blackouts
        val maxGapMs = max(30_000L, windowDurationMs * 4L)
        if (lastInsideEpochElapsedMs >= 0L && (nowMs - lastInsideEpochElapsedMs) > maxGapMs) {
            consecutiveInside = 0
            lastInsideEpochElapsedMs = -1L
        }

        // Check unlock condition: estimated center <= 300.0m and raw sample <= 300.0m + 0.5*sigma
        if (estDistM <= unlockRadiusMeters && rawDist <= unlockRadiusMeters + min(15.0, cleanFix.accuracyM * 0.5)) {
            if (lastInsideEpochElapsedMs < 0L || (nowMs - lastInsideEpochElapsedMs) >= minEpochSpacingMs) {
                consecutiveInside++
                lastInsideEpochElapsedMs = nowMs
            }
        } else if (estDistM > unlockRadiusMeters + 25.0) {
            consecutiveInside = 0
            lastInsideEpochElapsedMs = -1L
        }

        val unlocked = consecutiveInside >= requiredConsecutiveSamples
        return ItizuUnlockEvaluation(
            accepted = true,
            rejectionReason = ItizuFixRejectionReason.NONE,
            unlocked = unlocked,
            consecutiveInsideCount = consecutiveInside,
            geodesicDistanceM = estDistM,
            weightedAccuracyM = combinedSigmaM,
            quality = quality,
            spoofCheckScore = spoofScore,
            estimatedLat = estLat,
            estimatedLon = estLon,
        )
    }
}
