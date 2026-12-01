package io.github.sc8z35a.daytool.itizu

import io.github.sc8z35a.daytool.pass.internal.ClockReading
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ItizuEngineTest {

    private fun goodSatellites(): List<ItizuSatelliteSample> = listOf(
        ItizuSatelliteSample(ItizuSatelliteSample.CONSTELLATION_GPS, 1, 10.0, 62.0, 41.0, 38.0, 1_176_450_000.0, true, true),
        ItizuSatelliteSample(ItizuSatelliteSample.CONSTELLATION_QZSS, 193, 180.0, 78.0, 44.0, 41.0, 1_176_450_000.0, true, true),
        ItizuSatelliteSample(ItizuSatelliteSample.CONSTELLATION_GALILEO, 5, 95.0, 54.0, 39.0, 36.0, 1_176_450_000.0, true, true),
        ItizuSatelliteSample(ItizuSatelliteSample.CONSTELLATION_BEIDOU, 12, 260.0, 48.0, 37.0, 34.0, 1_561_098_000.0, true, false),
        ItizuSatelliteSample(ItizuSatelliteSample.CONSTELLATION_GPS, 18, 310.0, 35.0, 36.0, 33.0, 1_575_420_000.0, true, false),
    )

    @Test
    fun karneyGeodesicComputesAccurate300mAndLongRangeAichiDistances() {
        // Nagoya Station (35.1709, 136.8815) -> Michi-no-Eki Shitara (35.0912, 137.5582) ≈ 62.2 km
        val longDist = ItizuGeodesic.inverse(35.1709, 136.8815, 35.0912, 137.5582)
        assertTrue("Expected ~62.2km, got ${longDist.distanceMeters}", longDist.distanceMeters in 61_500.0..63_000.0)

        // ~200m north offset at 35.0912N (~0.00180 deg lat)
        val shortDist = ItizuGeodesic.inverse(35.0912, 137.5582, 35.0930, 137.5582)
        assertTrue("Expected ~200m, got ${shortDist.distanceMeters}", shortDist.distanceMeters in 195.0..205.0)
    }

    @Test
    fun demSkyMaskingRejectsMountainRidgeNlosReflections() {
        val horizon36 = DoubleArray(36) { 10.0 }
        horizon36[0] = 32.0 // Steep mountain wall directly to North (azimuth 0 deg)
        val mask = ItizuDemSkyMask()

        // Build binary ITZH0001 horizon table and reload it
        val buf = ByteBuffer.allocate(12 + 44)
        buf.put("ITZH0001".toByteArray(Charsets.US_ASCII))
        buf.putInt(1)
        buf.putInt(350912)
        buf.putInt(1375582)
        for (h in horizon36) buf.put((h * 2.0).toInt().toByte())
        assertEquals(1, mask.loadBinaryTable(buf.array()))

        val satsWithNlos = goodSatellites() + ItizuSatelliteSample(
            constellation = ItizuSatelliteSample.CONSTELLATION_GPS,
            svid = 27,
            azimuthDeg = 3.0, // North -> horizon 32 deg -> effective mask 30 deg
            elevationDeg = 22.0, // Below mountain ridge => physically impossible LOS => NLOS reflection!
            cn0DbHz = 34.0,
            basebandCn0DbHz = 31.0,
            carrierFrequencyHz = 1_575_420_000.0,
            usedInFix = true,
        )
        val eval = mask.evaluateSatellites(35.0912, 137.5582, satsWithNlos)
        assertEquals(1, eval.nlosRejectedCount)
        assertEquals(5, eval.satellitesUsed)
        assertEquals(3, eval.l5LockCount)
        assertEquals(1, eval.qzssLockCount)
        assertTrue(eval.qualityWeight > 0.5)
    }

    @Test
    fun robustUnlockEvaluatorBlocksSpoofingAndUnlocksOfflineWithin300mAfter3Epochs() {
        val targetLat = 35.0912
        val targetLon = 137.5582
        val eval = ItizuRobustUnlockEvaluator(targetLat = targetLat, targetLon = targetLon)

        // 1. Mock location strictly rejected
        val mockRes = eval.evaluate(
            ItizuRawGnssFix(
                lat = targetLat, lon = targetLon, altitudeM = 345.0, accuracyM = 5.0,
                speedMps = 4.0, bearingDeg = 90.0, elapsedRealtimeNanos = 10_000_000_000L,
                utcTimeMs = 1_796_000_000_000L, isMock = true, isOfflineGnss = true,
                satellites = goodSatellites(),
            ),
        )
        assertFalse(mockRes.accepted)
        assertEquals(ItizuFixRejectionReason.MOCK_LOCATION, mockRes.rejectionReason)
        assertFalse(mockRes.unlocked)

        // 2. Poor accuracy (>50m) strictly rejected
        val poorAcc = eval.evaluate(
            ItizuRawGnssFix(
                lat = targetLat, lon = targetLon, altitudeM = 345.0, accuracyM = 65.0,
                speedMps = 4.0, bearingDeg = 90.0, elapsedRealtimeNanos = 13_000_000_000L,
                utcTimeMs = 1_796_000_003_000L, isMock = false, isOfflineGnss = true,
                satellites = goodSatellites(),
            ),
        )
        assertFalse(poorAcc.accepted)
        assertEquals(ItizuFixRejectionReason.ACCURACY_TOO_POOR, poorAcc.rejectionReason)

        // 3. Three consecutive offline GNSS fixes inside 300m (~180m north) with >= 2.5s spacing -> UNLOCKED!
        val latInside = 35.0928
        var unlocked = false
        for (i in 0 until 3) {
            val res = eval.evaluate(
                ItizuRawGnssFix(
                    lat = latInside, lon = targetLon, altitudeM = 345.0, accuracyM = 6.0,
                    speedMps = 3.5, bearingDeg = 180.0,
                    elapsedRealtimeNanos = (20L + i * 3L) * 1_000_000_000L,
                    utcTimeMs = 1_796_000_010_000L + i * 3_000L,
                    isMock = false, isOfflineGnss = true, satellites = goodSatellites(),
                    imuSpeedEstimateMps = 3.4,
                ),
            )
            assertTrue("Sample $i should be accepted: ${res.rejectionReason}", res.accepted)
            assertTrue(res.geodesicDistanceM < 300.0)
            unlocked = res.unlocked
            if (i < 2) assertFalse(unlocked)
        }
        assertTrue("Expected offline 300m unlock on 3rd consecutive verified sample", unlocked)
    }

    @Test
    fun robustUnlockEvaluatorRejectsTeleportJumpAndSecuaTamper() {
        val eval = ItizuRobustUnlockEvaluator(targetLat = 35.0912, targetLon = 137.5582)
        val first = eval.evaluate(
            ItizuRawGnssFix(
                lat = 35.1709, lon = 136.8815, altitudeM = 20.0, accuracyM = 8.0,
                speedMps = 5.0, bearingDeg = 90.0, elapsedRealtimeNanos = 10_000_000_000L,
                utcTimeMs = 1_796_000_000_000L, isMock = false, isOfflineGnss = true,
                satellites = goodSatellites(),
            ),
        )
        assertTrue(first.accepted)

        // Teleport 62km in 2 seconds -> strictly rejected!
        val jump = eval.evaluate(
            ItizuRawGnssFix(
                lat = 35.0912, lon = 137.5582, altitudeM = 345.0, accuracyM = 5.0,
                speedMps = 5.0, bearingDeg = 90.0, elapsedRealtimeNanos = 12_000_000_000L,
                utcTimeMs = 1_796_000_002_000L, isMock = false, isOfflineGnss = true,
                satellites = goodSatellites(),
            ),
        )
        assertFalse(jump.accepted)
        assertEquals(ItizuFixRejectionReason.IMPLAUSIBLE_SPEED_JUMP, jump.rejectionReason)

        // Secua Z2 tamper active -> strictly rejected!
        val tamper = eval.evaluate(
            ItizuRawGnssFix(
                lat = 35.0912, lon = 137.5582, altitudeM = 345.0, accuracyM = 5.0,
                speedMps = 5.0, bearingDeg = 90.0, elapsedRealtimeNanos = 15_000_000_000L,
                utcTimeMs = 1_796_000_005_000L, isMock = false, isOfflineGnss = true,
                satellites = goodSatellites(), secuaTamperDetected = true,
            ),
        )
        assertEquals(ItizuFixRejectionReason.SECUA_TAMPER, tamper.rejectionReason)
    }

    @Test
    fun commitAndRevealMerkleTreeVerifiesAuthenticRevealAndRejectsTampering() {
        val spots = (1..120).map { "aichi_spot_%03d".format(it) }
        val commit = ItizuCommitRevealEngine.generateSeasonCommitment(1, spots, SecureRandom())
        assertEquals(120, commit.items.size)
        assertEquals(120, commit.items.map { it.spotId }.toSet().size)

        val item = commit.items[42]
        val proof = ItizuCommitRevealEngine.generateMerkleProof(1, commit.items, 42)
        assertTrue(
            ItizuCommitRevealEngine.verifyMerkleProof(
                season = 1,
                index = 42,
                spotId = item.spotId,
                saltHex = item.saltHex,
                proof = proof,
                expectedRootHex = commit.merkleRootHex,
            ),
        )
        // Tampered spotId MUST fail verification
        assertFalse(
            ItizuCommitRevealEngine.verifyMerkleProof(
                season = 1,
                index = 42,
                spotId = "aichi_forged_spot",
                saltHex = item.saltHex,
                proof = proof,
                expectedRootHex = commit.merkleRootHex,
            ),
        )
    }

    @Test
    fun dualAnchorPolicyPreventsDbDeletionRollbackAndFailClosesOnDualTamper() {
        val now = ClockReading(elapsedMs = 500_000L, bootCount = 12, wallMs = 1_796_000_000_000L)
        val locked = ItizuAnchorSnapshot(
            stateSeq = 5L,
            isLocked = true,
            missionId = "mission-5",
            spotId = "aichi_okumikawa_001",
            spotName = "道の駅 したら前公道",
            lastElapsedMs = 450_000L,
            lastBootCount = 12,
        )

        // 1. DB deleted while hardware seal intact -> HEAL_DB_FROM_SEAL (never resets!)
        val dbDeleted = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.MISSING,
            dbState = null,
            sealStatus = ItizuAnchorReadStatus.OK,
            sealState = locked,
            now = now,
        )
        assertEquals(ItizuReconcileAction.HEAL_DB_FROM_SEAL, dbDeleted.action)
        assertEquals("ITIZU_ROLLBACK_BLOCKED", dbDeleted.auditCode)
        assertTrue(dbDeleted.authoritative.isLocked)
        assertEquals("aichi_okumikawa_001", dbDeleted.authoritative.spotId)

        // 2. Old DB backup rolled back (seq 3 < seal seq 5) -> HEAL_DB_FROM_SEAL
        val staleDb = locked.copy(stateSeq = 3L, isLocked = false)
        val rolledBack = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.OK,
            dbState = staleDb,
            sealStatus = ItizuAnchorReadStatus.OK,
            sealState = locked,
            now = now,
        )
        assertEquals(ItizuReconcileAction.HEAL_DB_FROM_SEAL, rolledBack.action)
        assertTrue(rolledBack.authoritative.isLocked)

        // 3. Same-boot elapsedRealtime rollback -> TAMPER_HALT (fail-close)
        val backwardClock = ClockReading(elapsedMs = 100_000L, bootCount = 12, wallMs = 1_796_000_000_000L)
        val clockAttack = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.OK,
            dbState = locked,
            sealStatus = ItizuAnchorReadStatus.OK,
            sealState = locked,
            now = backwardClock,
        )
        assertEquals(ItizuReconcileAction.TAMPER_HALT, clockAttack.action)
        assertTrue(clockAttack.authoritative.tamperHalted)

        // 4. Both invalid -> TAMPER_HALT
        val bothBad = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.INVALID,
            dbState = null,
            sealStatus = ItizuAnchorReadStatus.INVALID,
            sealState = null,
            now = now,
        )
        assertEquals(ItizuReconcileAction.TAMPER_HALT, bothBad.action)
    }

    @Test
    fun sensorFusionBarometerFallbackAndDisplayMapMatchingWorkCleanly() {
        // POCO F7 has no barometer -> DEM_GNSS mode
        val elevPoco = ItizuElevationFilter(hasBarometer = false)
        val st1 = elevPoco.update(gnssEllipsoidalAltM = 382.5, demTerrainElevM = 345.0, barometerHpa = null)
        assertEquals("DEM_GNSS", st1.sourceMode)
        assertFalse(st1.altitudeAnomaly)

        // Flagship with barometer -> BARO_DEM_GNSS mode
        val elevBaro = ItizuElevationFilter(hasBarometer = true)
        val st2 = elevBaro.update(gnssEllipsoidalAltM = 382.5, demTerrainElevM = 345.0, barometerHpa = 975.0)
        assertEquals("BARO_DEM_GNSS", st2.sourceMode)

        // HMM map matcher snaps close point onto route and flags off-route > 45m
        val route = listOf(
            ItizuHmmMapMatcher.LatLon(35.0900, 137.5500),
            ItizuHmmMapMatcher.LatLon(35.0900, 137.5600),
        )
        val near = ItizuHmmMapMatcher.snapToRoute(35.0901, 137.5550, route)
        assertFalse(near.isOffRoute)
        assertEquals(35.0900, near.snappedLat, 1e-6)

        val far = ItizuHmmMapMatcher.snapToRoute(35.0920, 137.5550, route)
        assertTrue(far.isOffRoute)
    }

    @Test
    fun offlineBicycleRouterForbidsMotorwaysAndRespectsPavedVsGravelProfile() {
        val nodes = mapOf(
            1 to ItizuRoadNode(1, 35.0900, 137.5500, 300.0),
            2 to ItizuRoadNode(2, 35.0950, 137.5550, 320.0),
            3 to ItizuRoadNode(3, 35.0900, 137.5650, 310.0),
            4 to ItizuRoadNode(4, 35.1000, 137.5650, 330.0),
        )
        val edges = listOf(
            // Direct motorway: MUST be forbidden!
            ItizuRoadEdge(1, 4, "motorway", "asphalt", bicycleAllowed = false, motorroad = true, isFerry = false),
            // Shorter gravel track: 1 -> 2 -> 4
            ItizuRoadEdge(1, 2, "track", "gravel", bicycleAllowed = true, motorroad = false, isFerry = false),
            ItizuRoadEdge(2, 4, "track", "gravel", bicycleAllowed = true, motorroad = false, isFerry = false),
            // Slightly longer paved tertiary road: 1 -> 3 -> 4
            ItizuRoadEdge(1, 3, "tertiary", "asphalt", bicycleAllowed = true, motorroad = false, isFerry = false),
            ItizuRoadEdge(3, 4, "tertiary", "asphalt", bicycleAllowed = true, motorroad = false, isFerry = false),
        )

        assertNull(ItizuOfflineBicycleRouter.edgeCostFactor(edges[0], ItizuBicycleProfile.PAVED))
        assertNull(ItizuOfflineBicycleRouter.edgeCostFactor(edges[0], ItizuBicycleProfile.GRAVEL))

        val pavedRoute = ItizuOfflineBicycleRouter.routeOnGraph(nodes, edges, 35.0900, 137.5500, 35.1000, 137.5650, ItizuBicycleProfile.PAVED)
        assertNotNull(pavedRoute)
        assertEquals("OSM_OFFLINE_GRAPH", pavedRoute!!.engineMode)
        // Paved profile avoids gravel track node 2 and chooses paved node 3
        assertEquals(3, pavedRoute.points.size)
        assertEquals(35.0900, pavedRoute.points[1].lat, 1e-6)
        assertEquals(137.5650, pavedRoute.points[1].lon, 1e-6)

        val gravelRoute = ItizuOfflineBicycleRouter.routeOnGraph(nodes, edges, 35.0900, 137.5500, 35.1000, 137.5650, ItizuBicycleProfile.GRAVEL)
        assertNotNull(gravelRoute)
        // Gravel profile takes shorter gravel track via node 2
        assertEquals(35.0950, gravelRoute!!.points[1].lat, 1e-6)
    }

    @Test
    fun privacyExporterTrimsFirst500mAndZeroCoordProofOmitsCoordinates() {
        val pts = listOf(
            ItizuPrivacyExporter.TrackSample(1_796_000_000_000L, 35.1700, 136.8800, 10.0, 0.0),
            ItizuPrivacyExporter.TrackSample(1_796_000_060_000L, 35.1720, 136.8820, 12.0, 280.0),
            ItizuPrivacyExporter.TrackSample(1_796_000_120_000L, 35.1750, 136.8850, 15.0, 620.0),
            ItizuPrivacyExporter.TrackSample(1_796_000_180_000L, 35.1790, 136.8900, 18.0, 1150.0),
        )
        val trimmedGpx = ItizuPrivacyExporter.toGpx11("Shitara Ride", pts, applyPrivacyTrim = true)
        assertFalse("Start home lat must be trimmed", trimmedGpx.contains("35.170000"))
        assertFalse("280m point must be trimmed", trimmedGpx.contains("35.172000"))
        assertTrue("620m point must remain", trimmedGpx.contains("35.175000"))

        val proofJson = ItizuHashChainAndProof.buildZeroCoordinateProofJson(
            spotId = "aichi_okumikawa_001",
            spotName = "道の駅 したら前公道",
            municipality = "設楽町",
            areaGroup = "okumikawa",
            season = 1,
            completionNumber = 7,
            arrivedYearMonth = "2026-12",
            offlineGnssMode = true,
            l5Verified = true,
            qzssVerified = true,
            seasonCommitRoot = "abcd",
            merkleProofJson = "[]",
            prevChainSha512 = ItizuHashChainAndProof.GENESIS_HASH_SHA512,
            entrySha512 = "ef01",
            ecdsaSignatureBase64 = "c2ln",
            publicKeySpkiBase64 = "cHVi",
        )
        assertFalse("Zero-coord proof must never leak lat", proofJson.contains("35.0912"))
        assertFalse("Zero-coord proof must never leak startLat", proofJson.contains("startLat"))
        assertTrue(proofJson.contains("country_itizu_zero_coord_proof_v1"))
        assertTrue(proofJson.contains("\"arrivedYearMonth\": \"2026-12\""))
    }

    @Test
    fun ed25519OfflinePackVerifierAcceptsSignedZipAndBlocksTamperAndZipSlip() {
        val kpg = KeyPairGenerator.getInstance("Ed25519")
        val kp = kpg.generateKeyPair()
        val pubEncoded = kp.public.encoded
        // Raw 32-byte Ed25519 public key is the last 32 bytes of X.509 SPKI encoding
        val rawPubHex = pubEncoded.copyOfRange(pubEncoded.size - 32, pubEncoded.size)
            .joinToString("") { "%02x".format(it) }

        val graphBytes = """{"nodes":[],"edges":[]}""".toByteArray(Charsets.UTF_8)
        val graphSha = MessageDigest.getInstance("SHA-256").digest(graphBytes)
            .joinToString("") { "%02x".format(it) }
        val manifestJson = """{"schemaVersion":1,"packId":"aichi_offline_pack","packVersion":"2026.12.01","osmSnapshotDate":"2026-12-01","license":{"attribution":"© OpenStreetMap contributors"},"totalUncompressedBytes":${graphBytes.size},"files":[{"path":"aichi_graph_v1.json","sizeBytes":${graphBytes.size},"sha256":"$graphSha"}]}"""
        val manifestBytes = manifestJson.toByteArray(Charsets.UTF_8)
        val sigBytes = Signature.getInstance("Ed25519").run {
            initSign(kp.private)
            update(manifestBytes)
            sign()
        }

        fun makeZip(entries: List<Pair<String, ByteArray>>): ByteArray {
            val baos = ByteArrayOutputStream()
            ZipOutputStream(baos).use { zos ->
                for ((name, data) in entries) {
                    zos.putNextEntry(ZipEntry(name))
                    zos.write(data)
                    zos.closeEntry()
                }
            }
            return baos.toByteArray()
        }

        val tmpRoot = Files.createTempDirectory("itizu_pack_test").toFile()
        try {
            val goodZip = makeZip(
                listOf(
                    "pack_manifest.json" to manifestBytes,
                    "pack_manifest.sig" to sigBytes,
                    "aichi_graph_v1.json" to graphBytes,
                ),
            )
            val verified = ItizuOfflinePackVerifier.verifyAndExtractZip(
                zipStream = ByteArrayInputStream(goodZip),
                stagingDir = File(tmpRoot, "staging"),
                activeDir = File(tmpRoot, "active"),
                pinnedPubKeyHex = rawPubHex,
            )
            assertEquals("2026.12.01", verified.packVersion)
            assertTrue(File(tmpRoot, "active/aichi_graph_v1.json").isFile)

            // Tampered payload MUST throw
            val badZip = makeZip(
                listOf(
                    "pack_manifest.json" to manifestBytes,
                    "pack_manifest.sig" to sigBytes,
                    "aichi_graph_v1.json" to """{"evil":true}""".toByteArray(),
                ),
            )
            var tamperRejected = false
            try {
                ItizuOfflinePackVerifier.verifyAndExtractZip(
                    ByteArrayInputStream(badZip),
                    File(tmpRoot, "staging2"),
                    File(tmpRoot, "active2"),
                    rawPubHex,
                )
            } catch (_: Throwable) {
                tamperRejected = true
            }
            assertTrue("Tampered pack must be rejected", tamperRejected)

            // Zip-Slip path traversal MUST throw
            val slipZip = makeZip(
                listOf(
                    "pack_manifest.json" to manifestBytes,
                    "pack_manifest.sig" to sigBytes,
                    "aichi_graph_v1.json" to graphBytes,
                    "../pwn.txt" to "nope".toByteArray(),
                ),
            )
            var slipRejected = false
            try {
                ItizuOfflinePackVerifier.verifyAndExtractZip(
                    ByteArrayInputStream(slipZip),
                    File(tmpRoot, "staging3"),
                    File(tmpRoot, "active3"),
                    rawPubHex,
                )
            } catch (_: Throwable) {
                slipRejected = true
            }
            assertTrue("Zip-Slip pack must be rejected", slipRejected)
        } finally {
            tmpRoot.deleteRecursively()
        }
    }
}
