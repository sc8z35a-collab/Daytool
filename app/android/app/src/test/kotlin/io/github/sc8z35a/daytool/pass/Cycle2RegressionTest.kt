package io.github.sc8z35a.daytool.pass

import io.github.sc8z35a.daytool.itizu.ItizuAnchorReadStatus
import io.github.sc8z35a.daytool.itizu.ItizuBicycleProfile
import io.github.sc8z35a.daytool.itizu.ItizuChannelHandler
import io.github.sc8z35a.daytool.itizu.ItizuDemSkyMask
import io.github.sc8z35a.daytool.itizu.ItizuDualAnchorPolicy
import io.github.sc8z35a.daytool.itizu.ItizuEkf2D
import io.github.sc8z35a.daytool.itizu.ItizuElevationFilter
import io.github.sc8z35a.daytool.itizu.ItizuFixRejectionReason
import io.github.sc8z35a.daytool.itizu.ItizuHmmMapMatcher
import io.github.sc8z35a.daytool.itizu.ItizuOfflineBicycleRouter
import io.github.sc8z35a.daytool.itizu.ItizuOfflinePackVerifier
import io.github.sc8z35a.daytool.itizu.ItizuPrivacyExporter
import io.github.sc8z35a.daytool.itizu.ItizuRawGnssFix
import io.github.sc8z35a.daytool.itizu.ItizuReconcileAction
import io.github.sc8z35a.daytool.itizu.ItizuRoadEdge
import io.github.sc8z35a.daytool.itizu.ItizuRobustUnlockEvaluator
import io.github.sc8z35a.daytool.itizu.ItizuSatelliteSample
import io.github.sc8z35a.daytool.pass.internal.ClockReading
import io.github.sc8z35a.daytool.pass.internal.PassMediaService
import io.github.sc8z35a.daytool.pass.internal.PathPolicy
import io.github.sc8z35a.daytool.pass.jni.PassNative
import io.github.sc8z35a.daytool.pass.jni.PassNativeException
import io.github.sc8z35a.daytool.radio.RadioGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeBeaconClient
import io.github.sc8z35a.daytool.rocintime.RocinTimeGatePolicy
import io.github.sc8z35a.daytool.rocintime.RocinTimeStorageHelper
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNative
import io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Regression tests for BAG 500 FIX Agent C Cycle 2 (`pass`, `radio`, `rocintime`, `itizu`).
 */
class Cycle2RegressionTest {

    @Test
    fun passNativeUnwrapZeroesOnErrorAndHexToBytesRejectsInvalidInput() {
        val framedErr = byteArrayOf(1) + """{"code":"wrong_password","message":"bad"}""".toByteArray()
        try {
            PassNative.unwrap(framedErr)
            fail("Expected PassNativeException")
        } catch (e: PassNativeException) {
            assertEquals("wrong_password", e.code)
        }
        assertTrue("framed buffer must be zeroed on error", framedErr.all { it == 0.toByte() })

        for (badHex in listOf("abc", "zz", "0g", "12 34")) {
            try {
                PassNative.hexToBytes(badHex)
                fail("Expected IllegalArgumentException for '$badHex'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        assertTrue(byteArrayOf(0x0a, 0xff.toByte()).contentEquals(PassNative.hexToBytes("0aFF")))
    }

    @Test
    fun pathPolicyRejectsRootWildcardAndPassMediaSafeRequiredBytesPreventsOverflow() {
        assertFalse(PathPolicy.isWithin("/", "/etc/passwd"))
        assertFalse(PathPolicy.isWithin("///", "/etc/passwd"))
        assertEquals("a.jpg", PathPolicy.numberedName("a.jpg", -1))
        assertEquals(Long.MAX_VALUE, PassMediaService.safeRequiredBytes(Long.MAX_VALUE))
        assertEquals(PassMediaService.SPACE_MARGIN, PassMediaService.safeRequiredBytes(-100L))
    }

    @Test
    fun radioGatePolicyBlocksSsrfPrivateHostsAndIntOverflow() {
        assertTrue(RadioGatePolicy.isAllowedPackUrl("https://github.com/org/repo/releases/download/v1/p.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://127.0.0.1/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://localhost/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://169.254.169.254/latest/meta-data"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://10.0.0.1/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://[::1]/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://github.com\r\n/pack.rdpk"))
        assertFalse(RadioGatePolicy.isAllowedPackUrl("https://github.com\\@evil.com/pack.rdpk"))
        assertFalse(RadioGatePolicy.isSafePackFileName(".hidden.rdpk"))

        val hugeRam = RadioGatePolicy.memoryBudgetFor(RadioGatePolicy.QUALITY_ULTRA, Int.MAX_VALUE)
        assertTrue(hugeRam.maxAnonMb > 0)
        assertTrue(hugeRam.maxMmapWsMb > 0)
        assertTrue(hugeRam.maxAnonMb + hugeRam.maxMmapWsMb <= RadioGatePolicy.MAX_TOTAL_RAM_MB)
    }

    @Test
    fun rocinTimePolicyStorageAndBeaconQuorumEnforceHardening() {
        assertTrue(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh"))
        assertTrue(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.secureweb3.com:6875"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https:///empty-host"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh@evil.com"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://127.0.0.1:8080"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://192.168.1.5"))
        assertFalse(RocinTimeGatePolicy.isAllowedRelayUrl("https://api.drand.sh\t"))

        // avail == 0 must fail closed, and Long overflow must not bypass free-space check
        try {
            RocinTimeStorageHelper.checkFreeSpace(availableBytes = 0L, estimatedCapsuleBytes = 1024L)
            fail("Expected IllegalStateException when availableBytes == 0")
        } catch (_: IllegalStateException) {}

        try {
            RocinTimeStorageHelper.checkFreeSpace(availableBytes = 2L * 1024 * 1024 * 1024, estimatedCapsuleBytes = Long.MAX_VALUE)
            fail("Expected IllegalStateException on overflowing estimatedCapsuleBytes")
        } catch (_: IllegalStateException) {}

        // Dot-dot leaf sanitization
        assertEquals("capsule_item", RocinTimeStorageHelper.sanitizeLeafName(".."))
        assertEquals("capsule_item", RocinTimeStorageHelper.sanitizeLeafName("."))
        assertFalse(RocinTimeStorageHelper.sanitizeLeafName("../.secret").startsWith("."))
        assertFalse(RocinTimeStorageHelper.sanitizeLeafName("a..b.txt").contains(".."))

        // Single relay with uppercase/443 duplicate must not get 2 quorum votes
        val beacon = RocinTimeBeaconClient()
        val relays = beacon.buildRelayList("HTTPS://API.DRAND.SH:443/")
        assertEquals(RocinTimeBeaconClient.DEFAULT_RELAYS.size, relays.size)
        assertEquals(
            relays.size,
            relays.map { beacon.normalizeRelayOrigin(it) }.toSet().size,
        )

        // RocinTimeNative.unwrapJson zeroes framed buffer on error
        val errFramed = byteArrayOf(1) + """{"code":"bad","message":"err"}""".toByteArray()
        try {
            RocinTimeNative.unwrapJson(errFramed)
            fail("Expected RocinTimeNativeException")
        } catch (e: RocinTimeNativeException) {
            assertEquals("bad", e.code)
        }
        assertTrue(errFramed.all { it == 0.toByte() })
    }

    @Test
    fun itizuSkyMaskOverflowNaNGuardsRouterAndLocaleIndependentGpxAreFixed() {
        // 32-bit Int overflow attack: 97_612_894 * 44 wraps in Int32 to 24 (+ 12 = 36 bytes)
        val overflowCount = 97_612_894
        val overflowBuf = ByteBuffer.allocate(36).apply {
            put("ITZH0001".toByteArray(Charsets.US_ASCII))
            putInt(overflowCount)
            put(ByteArray(24))
        }.array()
        val mask = ItizuDemSkyMask()
        try {
            mask.loadBinaryTable(overflowBuf)
            fail("Expected IllegalArgumentException on Int32-overflow horizon table")
        } catch (_: IllegalArgumentException) {}

        // NaN accuracy must NOT bypass accuracy check in ItizuRobustUnlockEvaluator
        val sats = (1..5).map {
            ItizuSatelliteSample(1, it, it * 40.0, 60.0, 40.0, 38.0, 1_176_450_000.0, true, true)
        }
        val eval = ItizuRobustUnlockEvaluator(35.0912, 137.5582)
        val nanAccRes = eval.evaluate(
            ItizuRawGnssFix(
                lat = 35.0912, lon = 137.5582, altitudeM = 300.0, accuracyM = Double.NaN,
                speedMps = 3.0, bearingDeg = 0.0, elapsedRealtimeNanos = 10_000_000_000L,
                utcTimeMs = 1_796_000_000_000L, isMock = false, isOfflineGnss = true, satellites = sats,
            ),
        )
        assertFalse(nanAccRes.accepted)
        assertEquals(ItizuFixRejectionReason.ACCURACY_TOO_POOR, nanAccRes.rejectionReason)

        // EKF & Elevation filter resist NaN poisoning
        val ekf = ItizuEkf2D()
        val initSt = ekf.updateGnss(35.0912, 137.5582, 5.0, 4.0, 90.0, 1_000L)
        val afterNaN = ekf.predictImu(Double.NaN, Double.POSITIVE_INFINITY, 2_000L)!!
        assertTrue(afterNaN.lat.isFinite() && afterNaN.lon.isFinite())
        assertEquals(initSt.lat, afterNaN.lat, 1e-9)

        val elev = ItizuElevationFilter(hasBarometer = true)
        elev.update(382.5, 345.0, Double.NaN)
        val elev2 = elev.update(382.5, 345.0, 980.0)
        assertTrue(elev2.elevationM.isFinite())

        val snapped = ItizuHmmMapMatcher.snapToRoute(Double.NaN, 137.5, listOf(
            ItizuHmmMapMatcher.LatLon(35.0, 137.5),
            ItizuHmmMapMatcher.LatLon(35.1, 137.6),
        ))
        assertTrue(snapped.snappedLat.isFinite() && snapped.snappedLon.isFinite())

        // Case-insensitive forbidden highway enforcement
        val upperMotorway = ItizuRoadEdge(1, 2, "MOTORWAY", "asphalt", bicycleAllowed = true, motorroad = false, isFerry = false)
        assertNull(ItizuOfflineBicycleRouter.edgeCostFactor(upperMotorway, ItizuBicycleProfile.PAVED))
        assertNull(ItizuOfflineBicycleRouter.edgeCostFactor(upperMotorway, ItizuBicycleProfile.GRAVEL))

        // DualAnchor reconcile must never NPE when status == OK with null snapshot
        val now = ClockReading(10_000L, 1, 1_796_000_000_000L)
        val nullOk = ItizuDualAnchorPolicy.reconcile(
            dbStatus = ItizuAnchorReadStatus.OK,
            dbState = null,
            sealStatus = ItizuAnchorReadStatus.OK,
            sealState = null,
            now = now,
        )
        assertEquals(ItizuReconcileAction.TAMPER_HALT, nullOk.action)

        // Locale-independent GPX decimal dots & XML quote escaping
        val prevLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale.GERMANY)
            val gpx = ItizuPrivacyExporter.toGpx11(
                trackName = """Ride "A" & 'B'""",
                points = listOf(ItizuPrivacyExporter.TrackSample(1_796_000_000_000L, 35.175, 136.885, 15.2, 600.0)),
                applyPrivacyTrim = true,
            )
            assertTrue(gpx.contains("""lat="35.175000" lon="136.885000""""))
            assertTrue(gpx.contains("<ele>15.2</ele>"))
            assertTrue(gpx.contains("&quot;A&quot;"))
            assertTrue(gpx.contains("&apos;B&apos;"))
        } finally {
            Locale.setDefault(prevLocale)
        }

        // Export filename sanitizer blocks traversal
        assertEquals("country_itizu_export.json", ItizuChannelHandler.sanitizeExportFileName(".."))
        assertFalse(ItizuChannelHandler.sanitizeExportFileName("../evil.gpx").contains(".."))

        // Pack verifier cleans staging dir on failure
        val tmpRoot = Files.createTempDirectory("itizu_cleanup_test").toFile()
        try {
            val staging = File(tmpRoot, "staging")
            val active = File(tmpRoot, "active")
            val badBos = ByteArrayOutputStream()
            ZipOutputStream(badBos).use { zos ->
                zos.putNextEntry(ZipEntry("aichi_graph_v1.json"))
                zos.write("{}".toByteArray())
                zos.closeEntry()
            }
            try {
                ItizuOfflinePackVerifier.verifyAndExtractZip(
                    ByteArrayInputStream(badBos.toByteArray()),
                    staging,
                    active,
                    "0".repeat(64),
                )
                fail("Expected missing manifest error")
            } catch (_: Throwable) {}
            assertFalse("Staging dir must be cleaned up after failed verification", staging.exists())
        } finally {
            tmpRoot.deleteRecursively()
        }
    }
}
