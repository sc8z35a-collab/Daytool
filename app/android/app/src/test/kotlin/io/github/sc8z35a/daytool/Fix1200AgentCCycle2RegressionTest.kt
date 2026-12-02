package io.github.sc8z35a.daytool

import io.github.sc8z35a.daytool.itizu.ItizuAdaptiveGnssPolicy
import io.github.sc8z35a.daytool.itizu.ItizuAdaptiveGnssTier
import io.github.sc8z35a.daytool.itizu.ItizuAnchorReadStatus
import io.github.sc8z35a.daytool.itizu.ItizuAnchorSnapshot
import io.github.sc8z35a.daytool.itizu.ItizuBicycleProfile
import io.github.sc8z35a.daytool.itizu.ItizuChannelHandler
import io.github.sc8z35a.daytool.itizu.ItizuCommitRevealEngine
import io.github.sc8z35a.daytool.itizu.ItizuDemSkyMask
import io.github.sc8z35a.daytool.itizu.ItizuDualAnchorPolicy
import io.github.sc8z35a.daytool.itizu.ItizuEkf2D
import io.github.sc8z35a.daytool.itizu.ItizuElevationFilter
import io.github.sc8z35a.daytool.itizu.ItizuFixRejectionReason
import io.github.sc8z35a.daytool.itizu.ItizuGeodesic
import io.github.sc8z35a.daytool.itizu.ItizuHmmMapMatcher
import io.github.sc8z35a.daytool.itizu.ItizuOfflineBicycleRouter
import io.github.sc8z35a.daytool.itizu.ItizuOfflinePackVerifier
import io.github.sc8z35a.daytool.itizu.ItizuPrivacyExporter
import io.github.sc8z35a.daytool.itizu.ItizuRawGnssFix
import io.github.sc8z35a.daytool.itizu.ItizuReconcileAction
import io.github.sc8z35a.daytool.itizu.ItizuRoadEdge
import io.github.sc8z35a.daytool.itizu.ItizuRoadNode
import io.github.sc8z35a.daytool.itizu.ItizuRobustUnlockEvaluator
import io.github.sc8z35a.daytool.itizu.ItizuSatelliteSample
import io.github.sc8z35a.daytool.pass.internal.ClockReading
import io.github.sc8z35a.daytool.pass.internal.GateFacts
import io.github.sc8z35a.daytool.pass.internal.LockoutPolicy
import io.github.sc8z35a.daytool.pass.internal.LockoutState
import io.github.sc8z35a.daytool.pass.internal.PassStrictGate
import io.github.sc8z35a.daytool.pass.internal.PathPolicy
import io.github.sc8z35a.daytool.radio.RadioGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeBeaconClient
import io.github.sc8z35a.daytool.rocintime.RocinTimeChannelHandler
import io.github.sc8z35a.daytool.rocintime.RocinTimeGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeStorageHelper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Pure-JVM regression suite for 1200 FIX Agent C Cycle 02 ([C-101]..[C-200]):
 * covers security, lifecycle, arithmetic, locale, and state invariants across
 * `pass`, `rocintime`, `itizu`, and `radio` packages.
 */
class Fix1200AgentCCycle2RegressionTest {

    // -------------------------------------------------------------------------
    // PASS regressions ([C-101]..[C-130])
    // -------------------------------------------------------------------------

    @Test
    fun passPathPolicy_isForbidden_andKindByExtension_safeUnderTurkishLocale() {
        val prev = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertTrue(PathPolicy.isForbidden("/storage/emulated/0", "/storage/emulated/0/ANDROID/data/com.example"))
            assertTrue(PathPolicy.isForbidden("/storage/emulated/0", "/storage/emulated/0/Android/obb/pkg"))
            assertEquals("jpeg", PathPolicy.kindByExtension("IMG_001.JPG"))
            assertEquals("text", PathPolicy.kindByExtension("README.MARKDOWN"))
        } finally {
            Locale.setDefault(prev)
        }
    }

    @Test
    fun passLockoutPolicy_handlesBootRollbackOverflowAndUnknownBootTransition() {
        val state = LockoutState(
            failCount = Int.MAX_VALUE - 1,
            lockouts = Int.MAX_VALUE,
            untilElapsedMs = 1_000_000L,
            lockoutBootCount = 5,
            remainingAtLastCheckMs = 600_000L,
            lastElapsedMs = 400_000L,
            lastBootCount = 5,
        )
        // Boot counter regression is flagged as clock rollback
        assertTrue(LockoutPolicy.clockRolledBack(state, ClockReading(elapsedMs = 500_000L, bootCount = 4, wallMs = 0L)))
        assertFalse(LockoutPolicy.clockRolledBack(state, ClockReading(elapsedMs = 500_000L, bootCount = 5, wallMs = 0L)))

        // Transition from known bootCount=5 to null bootCount is treated as rebooted (fail-closed re-anchor)
        val (left, next) = LockoutPolicy.remaining(state, ClockReading(elapsedMs = 10_000L, bootCount = null, wallMs = 0L))
        assertEquals(600_000L, left)
        assertEquals(5, next.lastBootCount) // preserves known lastBootCount

        // Saturating failure counter must not wrap negative
        val nearMax = LockoutState(failCount = Int.MAX_VALUE - 1, lockouts = Int.MAX_VALUE)
        val (afterFail, _) = LockoutPolicy.registerFailure(nearMax, ClockReading(elapsedMs = 10_000L, bootCount = 5, wallMs = 0L))
        assertTrue(afterFail.failCount > 0)
        assertTrue(afterFail.lockouts >= 0)
    }

    @Test
    fun passStrictGate_blocksUnknownVerifiedBootStateWhenAttestationAvailable() {
        val res = PassStrictGate.evaluate(
            GateFacts(
                isDebugBuild = false,
                attestationAvailable = true,
                attestedBootState = "UNKNOWN",
            ),
        )
        assertFalse("Attestation available with UNKNOWN boot state must fail-closed", res.allowed)
        assertTrue(res.reasons.any { it.contains("UNKNOWN") })
    }

    // -------------------------------------------------------------------------
    // RocinTime regressions ([C-131]..[C-152])
    // -------------------------------------------------------------------------

    @Test
    fun rocinTimeGatePolicy_blocksSsrfTrailingDotTraversalAndNonPublicIps() {
        val prev = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertTrue(RocinTimeGatePolicy.isAllowedRelayUrl("https://API.DRAND.SH"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://localhost./latest"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://foo.local./latest"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh:/latest"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh/../../etc/passwd"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh/%2e%2e/secret"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://0177.0.0.1/latest"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://127.1/latest"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://[0:0:0:0:0:ffff:127.0.0.1]/latest"))
            assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://[fe90::1]/latest"))
        } finally {
            Locale.setDefault(prev)
        }

        // Post-DNS IP checks
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("127.0.0.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("10.0.0.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("100.64.0.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("192.0.2.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("224.0.0.1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("fe80::1")))
        assertFalse(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("fd12:3456::1")))
        assertTrue(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("1.1.1.1")))
        assertTrue(RocinTimeGatePolicy.isPublicIpAddress(InetAddress.getByName("2606:4700:4700::1111")))
    }

    @Test
    fun rocinTimeBeaconClient_toleratesSingleByzantineRelayAndNormalizesOrigin() {
        val client = RocinTimeBeaconClient()
        assertEquals("https://api.drand.sh", client.normalizeRelayOrigin("https://API.DRAND.SH.:443/path"))

        val obs = listOf(
            RocinTimeBeaconClient.BeaconObservation("https://api.drand.sh", 1_000_000L, "aa"),
            RocinTimeBeaconClient.BeaconObservation("https://drand.cloudflare.com", 1_000_001L, "bb"),
            // Single malicious/stale relay far behind
            RocinTimeBeaconClient.BeaconObservation("https://evil.example", 500_000L, "cc"),
        )
        val agreeing = RocinTimeBeaconClient.selectAgreeingCluster(obs)
        assertEquals(2, agreeing.size)
        assertTrue(agreeing.all { it.round >= 1_000_000L })
    }

    @Test
    fun rocinTimeStorageHelper_sanitizesNamesBlocksInternalAuthorityAndDeduplicatesCaseInsensitive() {
        val longName = "a".repeat(200) + ".rtcap"
        val safe = RocinTimeStorageHelper.sanitizeLeafName(longName)
        assertTrue(safe.endsWith(".rtcap"))
        assertTrue(safe.length <= 120)

        assertEquals("DAYTOOL/RocinTime", RocinTimeStorageHelper.sanitizeSubFolder(""))
        var subFolderBlocked = false
        try {
            RocinTimeStorageHelper.sanitizeSubFolder("..")
        } catch (_: SecurityException) {
            subFolderBlocked = true
        }
        assertTrue(subFolderBlocked)
        assertTrue(RocinTimeStorageHelper.isForbiddenInternalAuthority("io.github.sc8z35a.daytool.fileprovider", "io.github.sc8z35a.daytool"))
        assertTrue(RocinTimeStorageHelper.isForbiddenInternalAuthority("io.github.sc8z35a.daytool.pass.capsuleprovider", "io.github.sc8z35a.daytool"))
        assertFalse(RocinTimeStorageHelper.isForbiddenInternalAuthority("com.android.externalstorage.documents", "io.github.sc8z35a.daytool"))

        val used = HashSet<String>()
        val first = RocinTimeChannelHandler.deduplicateEntryName("Photo.JPG", used)
        val second = RocinTimeChannelHandler.deduplicateEntryName("photo.jpg", used)
        assertEquals("Photo.JPG", first)
        assertEquals("photo_2.jpg", second)
    }

    // -------------------------------------------------------------------------
    // Itizu regressions ([C-153]..[C-178])
    // -------------------------------------------------------------------------

    @Test
    fun itizuDualAnchorPolicy_failClosesOnInvalidSealAndBootCountRollbackAndDivergentCoords() {
        val now = ClockReading(elapsedMs = 500_000L, bootCount = 10, wallMs = 0L)
        val db = ItizuAnchorSnapshot(
            stateSeq = 5L,
            isLocked = true,
            missionId = "m5",
            spotId = "spot1",
            targetLat = 35.1,
            targetLon = 137.5,
            lastElapsedMs = 450_000L,
            lastBootCount = 10,
        )

        // INVALID hardware seal MUST trigger TAMPER_HALT (never silently heal from DB!)
        val invalidSeal = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.OK,
            dbState = db,
            sealStatus = ItizuAnchorReadStatus.INVALID,
            sealState = null,
            now = now,
        )
        assertEquals(ItizuReconcileAction.TAMPER_HALT, invalidSeal.action)
        assertTrue(invalidSeal.authoritative.tamperHalted)

        // Boot counter regression triggers clock rollback
        assertTrue(ItizuDualAnchorPolicy.clockRolledBack(db, ClockReading(elapsedMs = 900_000L, bootCount = 9, wallMs = 0L)))

        // Equal stateSeq with mutated target coordinates triggers TAMPER_HALT
        val forgedTarget = db.copy(targetLat = 35.9999)
        val coordTamper = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.OK,
            dbState = forgedTarget,
            sealStatus = ItizuAnchorReadStatus.OK,
            sealState = db,
            now = now,
        )
        assertEquals(ItizuReconcileAction.TAMPER_HALT, coordTamper.action)

        // Commit transition validator rejects clearing tamperHalted or rolling back stateSeq
        val haltedExisting = db.copy(tamperHalted = true)
        var blockedClear = false
        try {
            ItizuChannelHandler.validateAnchorCommitTransition(
                ItizuAnchorReadStatus.OK,
                haltedExisting,
                db.copy(stateSeq = 6L, tamperHalted = false),
            )
        } catch (_: SecurityException) {
            blockedClear = true
        }
        assertTrue(blockedClear)
    }

    @Test
    fun itizuCommitReveal_rejectsDelimiterInjectionAndMismatchedMerkleDirection() {
        var threw = false
        try {
            ItizuCommitRevealEngine.leafHashHex(1, 0, "bad|spot", "abcd")
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)

        val commit = ItizuCommitRevealEngine.generateSeasonCommitment(1, listOf("s0", "s1", "s2", "s3"), SecureRandom())
        val proof = ItizuCommitRevealEngine.generateMerkleProof(1, commit.items, 1)
        assertTrue(
            ItizuCommitRevealEngine.verifyMerkleProof(
                1, 1, commit.items[1].spotId, commit.items[1].saltHex, proof, commit.merkleRootHex,
            ),
        )
        // Flipping sibling direction must fail even if sibling hashes were identical
        val flipped = proof.map { it.copy(isRightSibling = !it.isRightSibling) }
        assertFalse(
            ItizuCommitRevealEngine.verifyMerkleProof(
                1, 1, commit.items[1].spotId, commit.items[1].saltHex, flipped, commit.merkleRootHex,
            ),
        )
    }

    @Test
    fun itizuUnlockEngine_deduplicatesDualFreqSatellitesAndBlocksSub200msTeleport() {
        // Two physical satellites reported on both L1 and L5 = 4 samples, but only 2 physical SVs!
        val twoPhysicalDualFreq = listOf(
            ItizuSatelliteSample(1, 1, 10.0, 60.0, 40.0, 38.0, 1_575_420_000.0, true, true),
            ItizuSatelliteSample(1, 1, 10.0, 60.0, 41.0, 39.0, 1_176_450_000.0, true, true),
            ItizuSatelliteSample(6, 5, 120.0, 55.0, 39.0, 37.0, 1_575_420_000.0, true, true),
            ItizuSatelliteSample(6, 5, 120.0, 55.0, 40.0, 38.0, 1_176_450_000.0, true, true),
        )
        val q = ItizuDemSkyMask().evaluateSatellites(35.0912, 137.5582, twoPhysicalDualFreq)
        assertEquals(2, q.satellitesUsed)
        assertEquals(0.0, q.qualityWeight, 1e-9)

        val goodSats = (1..5).map { id ->
            ItizuSatelliteSample(1, id, id * 60.0, 55.0, 40.0, 38.0, 1_176_450_000.0, true, true)
        }
        val evaluator = ItizuRobustUnlockEvaluator(targetLat = 35.0912, targetLon = 137.5582)
        // Non-positive timestamp rejected
        val zeroTs = evaluator.evaluate(
            ItizuRawGnssFix(35.0912, 137.5582, 300.0, 5.0, 2.0, 0.0, 0L, 1_000L, false, true, goodSats),
        )
        assertEquals(ItizuFixRejectionReason.MONOTONIC_CLOCK_ROLLBACK, zeroTs.rejectionReason)

        // Sub-200ms teleport (10ms later, 60 km jump) MUST be rejected!
        val f1 = evaluator.evaluate(
            ItizuRawGnssFix(35.1709, 136.8815, 20.0, 5.0, 3.0, 90.0, 10_000_000_000L, 1_000L, false, true, goodSats),
        )
        assertTrue(f1.accepted)
        val f2 = evaluator.evaluate(
            ItizuRawGnssFix(35.0912, 137.5582, 345.0, 5.0, 3.0, 90.0, 10_010_000_000L, 1_010L, false, true, goodSats),
        )
        assertFalse(f2.accepted)
        assertEquals(ItizuFixRejectionReason.IMPLAUSIBLE_SPEED_JUMP, f2.rejectionReason)
        assertEquals(Double.MAX_VALUE, ItizuGeodesic.inverse(95.0, 0.0, 35.0, 137.0).distanceMeters, 0.0)
    }

    @Test
    fun itizuSensorFusion_accumulatesGradualClimbAndHandlesAnomalyAndAntimeridian() {
        val filter = ItizuElevationFilter(hasBarometer = false)
        // Pre-fix null altitude must not anchor at 0m
        filter.update(null, null, null)
        val init = filter.update(gnssEllipsoidalAltM = 337.5, demTerrainElevM = 300.0, barometerHpa = null)
        assertEquals(300.0, init.elevationM, 1e-6)
        assertEquals(0.0, init.totalGainM, 1e-6)

        // Gradual 0.3m/step climb over 40 steps = +12m total must accumulate totalGainM!
        var last = init
        for (step in 1..40) {
            val h = 300.0 + step * 0.3
            last = filter.update(gnssEllipsoidalAltM = h + 37.5, demTerrainElevM = h, barometerHpa = null)
        }
        assertTrue("Expected gradual climb gain > 8m, got ${last.totalGainM}", last.totalGainM > 8.0)

        // Altitude anomaly (>120m off from DEM) must rely on DEM rather than pulling toward corrupt GNSS
        val anom = filter.update(gnssEllipsoidalAltM = 1000.0, demTerrainElevM = 312.0, barometerHpa = null)
        assertTrue(anom.altitudeAnomaly)
        assertTrue(anom.elevationM < 320.0)

        // Adaptive GNSS rejects NaN distance cleanly
        assertEquals(
            ItizuAdaptiveGnssTier.STATIONARY_WARM,
            ItizuAdaptiveGnssPolicy.selectTier(Double.NaN, 120_000L, 35.0, false),
        )

        // Antimeridian route match works across +/-180 deg
        val route = listOf(
            ItizuHmmMapMatcher.LatLon(0.0, 179.9995),
            ItizuHmmMapMatcher.LatLon(0.0, -179.9995),
        )
        val matched = ItizuHmmMapMatcher.snapToRoute(0.0, 179.9999, route)
        assertFalse(matched.isOffRoute)

        // EKF odometer does not double-count with IMU drift
        val ekf = ItizuEkf2D()
        ekf.updateGnss(35.0, 137.0, 5.0, 5.0, 0.0, 1_000L)
        val dr = ekf.predictImu(0.0, 0.0, 2_000L)
        assertNotNull(dr)
        assertEquals(0.0, dr!!.cumulativeDistanceM, 1e-6)
    }

    @Test
    fun itizuOfflineRouterAndPack_pureKotlinEd25519AndMotorwayNearestNodeAndPrivacyRadius() {
        // Pure-Kotlin RFC 8032 Ed25519 verifier must match JCA Ed25519 signatures
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.copyOfRange(kp.public.encoded.size - 32, kp.public.encoded.size)
        val msg = "itizu-offline-pack-manifest-v1".toByteArray(Charsets.UTF_8)
        val sig = Signature.getInstance("Ed25519").run {
            initSign(kp.private)
            update(msg)
            sign()
        }
        assertTrue(ItizuOfflinePackVerifier.verifyEd25519PureKotlin(msg, sig, rawPub))
        val badSig = sig.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFalse(ItizuOfflinePackVerifier.verifyEd25519PureKotlin(msg, badSig, rawPub))

        // Nearest node selection skips motorway-only nodes
        val nodes = mapOf(
            1 to ItizuRoadNode(1, 35.0900, 137.5500, 300.0), // motorway only (closest to start)
            2 to ItizuRoadNode(2, 35.0905, 137.5500, 300.0), // bike legal start
            3 to ItizuRoadNode(3, 35.0950, 137.5500, 310.0), // bike legal goal
        )
        val edges = listOf(
            ItizuRoadEdge(1, 3, "motorway", "asphalt", bicycleAllowed = false, motorroad = true, isFerry = false),
            ItizuRoadEdge(2, 3, "tertiary", "asphalt", bicycleAllowed = true, motorroad = false, isFerry = false),
        )
        val route = ItizuOfflineBicycleRouter.routeOnGraph(
            nodes, edges, 35.0900, 137.5500, 35.0950, 137.5500, ItizuBicycleProfile.PAVED,
        )
        assertNotNull("Router should snap to nearest bike-legal node instead of motorway node", route)
        assertEquals(2, route!!.points.size)

        // Privacy trim blocks circling near home (cumulative >= 500m but geodesic distance only 20m!)
        val circlingNearHome = listOf(
            ItizuPrivacyExporter.TrackSample(1_000L, 35.1700, 136.8800, 10.0, 0.0),
            ItizuPrivacyExporter.TrackSample(2_000L, 35.1701, 136.8800, 10.0, 600.0), // 11m away from home!
            ItizuPrivacyExporter.TrackSample(3_000L, 35.1760, 136.8800, 12.0, 1200.0), // ~667m away
        )
        val trimmed = ItizuPrivacyExporter.trimStartZone(circlingNearHome, 500.0)
        assertEquals(1, trimmed.size)
        assertEquals(35.1760, trimmed[0].lat, 1e-6)

        // ZIP directory-entry DoS rejected
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            repeat(ItizuOfflinePackVerifier.MAX_ENTRIES * 2 + 5) { idx ->
                zos.putNextEntry(ZipEntry("dir_$idx/"))
                zos.closeEntry()
            }
        }
        val tmpDir = Files.createTempDirectory("itizu_zip_dos").toFile()
        try {
            var rejected = false
            try {
                ItizuOfflinePackVerifier.verifyAndExtractZip(
                    ByteArrayInputStream(baos.toByteArray()),
                    File(tmpDir, "staging"),
                    File(tmpDir, "active"),
                    rawPub.joinToString("") { "%02x".format(Locale.ROOT, it) },
                )
            } catch (_: IllegalArgumentException) {
                rejected = true
            }
            assertTrue(rejected)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    // -------------------------------------------------------------------------
    // Radio regressions ([C-179]..[C-200])
    // -------------------------------------------------------------------------

    @Test
    fun radioGatePolicy_blocksSsrfBypassVariantsNonAllowedHostsAndUntrimmedFilenames() {
        val prev = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertTrue(RadioGatePolicy.isAllowedPackUrl("https://GITHUB.COM/sc8z35a-collab/Daytool/releases/download/v1/p.rdpk"))
            assertTrue(RadioGatePolicy.isAllowedPackUrl("https://github.com:443/sc8z35a-collab/Daytool/releases/download/v1/p.rdpk"))
            assertFalse(RadioGatePolicy.isAllowedPackUrl("https://github.com:8443/pack.rdpk"))
            assertFalse(RadioGatePolicy.isAllowedPackUrl("https://evil.example.com/pack.rdpk"))
            assertTrue(RadioGatePolicy.isAllowedRedirectHost("GITHUB.COM."))
        } finally {
            Locale.setDefault(prev)
        }

        // Untrimmed pack filenames rejected so downstream File(dir, name) never mismatches
        assertFalse(RadioGatePolicy.isSafePackFileName(" station.rdpk"))
        assertFalse(RadioGatePolicy.isSafePackFileName("station.rdpk\n"))

        // IPv4/IPv6 SSRF bypass forms rejected
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("localhost."))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("0177.0.0.1"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("127.1"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("2130706433"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("0x7f.0.0.1"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("224.0.0.1"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("198.18.0.1"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("[0:0:0:0:0:ffff:127.0.0.1]"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("[::ffff:0a00:0001]"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("[fe90::1]"))
        assertTrue(RadioGatePolicy.isPrivateOrLoopbackHost("[ff02::1]"))
        assertFalse(RadioGatePolicy.isPrivateOrLoopbackHost("8.8.8.8"))
        assertFalse(RadioGatePolicy.isPrivateOrLoopbackHost("[2606:4700:4700::1111]"))
    }
}
