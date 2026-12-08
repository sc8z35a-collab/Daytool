package io.github.sc8z35a.daytool

import io.github.sc8z35a.daytool.cashdrive.CashDriveChannelHandler
import io.github.sc8z35a.daytool.cashdrive.CashDriveSnapshotCodec
import io.github.sc8z35a.daytool.itizu.ItizuAnchorReadStatus
import io.github.sc8z35a.daytool.itizu.ItizuAnchorSnapshot
import io.github.sc8z35a.daytool.itizu.ItizuChannelHandler
import io.github.sc8z35a.daytool.itizu.ItizuGnssController
import io.github.sc8z35a.daytool.mangan.SsManganGatePolicy
import io.github.sc8z35a.daytool.mangan.SsManganTransportClient
import io.github.sc8z35a.daytool.media.MediaIsolationCoordinator
import io.github.sc8z35a.daytool.media.MediaPathPolicy
import io.github.sc8z35a.daytool.media.MediaStoreExporter
import io.github.sc8z35a.daytool.radio.RadioMediaService
import io.github.sc8z35a.daytool.simbench.SimNativeBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.URL
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-JVM regression suite for 800FIX Project — Agent C Cycle 2 ([C-052]..[C-080]).
 * Covers SS Mangan, Cash Drive, Media Isolation/Path/Store, Radio Media/Channel,
 * Country Itizu GNSS/Anchor, and SimBench quarantine/thermal/broker/FGS invariants.
 */
class Fix800AgentCCycle2RegressionTest {

    private fun findRepoRoot(): File {
        var dir: File? = File(".").canonicalFile
        while (dir != null) {
            if (File(dir, "app/android/app/src/main/AndroidManifest.xml").isFile) {
                return dir
            }
            dir = dir.parentFile
        }
        error("Could not locate DAYTOOL repository root from ${File(".").canonicalPath}")
    }

    // -------------------------------------------------------------------------
    // SS Mangan ([C-052], [C-053], [C-054], [C-056], [C-058], [C-059], [C-066])
    // -------------------------------------------------------------------------

    @Test
    fun `C-052 SsManganWebViewHost removes implicit proxy bypass rules and forbids addDirect`() {
        val src = File(
            findRepoRoot(),
            "app/android/app/src/main/kotlin/io/github/sc8z35a/daytool/mangan/SsManganWebViewHost.kt",
        ).readText(Charsets.UTF_8)
        assertTrue(
            "ProxyConfig.Builder must call removeImplicitRules() to prevent localhost/loopback bypass",
            src.contains(".removeImplicitRules()"),
        )
        val codeOnly = src
            .replace(Regex("""/\*[\s\S]*?\*/"""), "")
            .replace(Regex("""//[^\n]*"""), "")
        assertFalse("addDirect() is strictly forbidden", codeOnly.contains("addDirect("))
    }

    @Test
    fun `C-054 SsManganGatePolicy RFC 4291 IPv6 parser blocks all non-global and embedded private forms`() {
        val mustBlock = listOf(
            "::1",
            "::",
            "[::127.0.0.1]",
            "[0::ffff:127.0.0.1]",
            "[0000:0000:0000:0000:0000:ffff:7f00:0001]",
            "[0064:ff9b::127.0.0.1]",
            "[64:ff9b:1::10.0.0.1]",
            "[0100::1]",
            "[2002:7f00:0001::1]",
            "[2001::1]",
            "[2001:2::1]",
            "[2001:db8::1]",
            "[3fff::1]",
            "[fe80::1%eth0]",
            "[fc00::1]",
            "[fd12:3456::1]",
            "[ff02::1]",
            "[::ffff:192.168.1.1]",
            "[::1::2]", // Malformed double '::' -> fail-closed
            "[2606:4700:4700::zzzz]", // Malformed hex -> fail-closed
            "ip6-localhost",
            "ip6-loopback",
            "router.lan",
            "db.localdomain",
            "intranet.corp",
            "printer.home",
            "192.0.2.1",
            "198.51.100.42",
            "203.0.113.7",
            "192.0.0.1",
            "192.88.99.1",
        )
        for (host in mustBlock) {
            assertTrue(
                "Expected SSRF host '$host' to be blocked",
                SsManganGatePolicy.isPrivateOrLoopbackHost(host),
            )
        }

        val mustAllow = listOf(
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "2606:4700:4700::1111",
            "[2001:4860:4860::8888]",
            "2620:fe::fe",
            "www.startpage.com",
            "search.brave.com",
        )
        for (host in mustAllow) {
            assertFalse(
                "Expected public host '$host' to be allowed",
                SsManganGatePolicy.isPrivateOrLoopbackHost(host),
            )
        }
    }

    @Test
    fun `C-054 SsManganTransportClient rejects mixed public-and-private DNS answers and pins public IP`() {
        val pubV4 = InetAddress.getByName("93.184.216.34")
        val pubV6 = InetAddress.getByName("2606:4700:4700::1111")
        val loopbackV4 = InetAddress.getByName("127.0.0.1")
        val mappedV6 = InetAddress.getByName("::ffff:127.0.0.1")

        // Mixed DNS answer containing a loopback IP must fail closed
        val mixedFailed = runCatching {
            SsManganTransportClient.validateResolvedPublicAddresses(listOf(pubV4, loopbackV4))
        }.exceptionOrNull()
        assertTrue(mixedFailed is SecurityException)

        val mappedFailed = runCatching {
            SsManganTransportClient.validateResolvedPublicAddresses(listOf(mappedV6))
        }.exceptionOrNull()
        assertTrue(mappedFailed is SecurityException)

        val emptyFailed = runCatching {
            SsManganTransportClient.validateResolvedPublicAddresses(emptyList())
        }.exceptionOrNull()
        assertTrue(emptyFailed is SecurityException)

        // Valid public IPv6 + IPv4 returns IPv4 first
        val validated = SsManganTransportClient.validateResolvedPublicAddresses(listOf(pubV6, pubV4))
        assertEquals(2, validated.size)
        assertEquals("93.184.216.34", validated.first().hostAddress)

        // Pinned URL replaces host with IP literal while preserving path/query/port
        val orig = URL("https://example.org:8443/search?q=test")
        val pinnedV4 = SsManganTransportClient.buildPinnedIpUrl(orig, pubV4)
        assertEquals("https://93.184.216.34:8443/search?q=test", pinnedV4.toString())
        val pinnedV6 = SsManganTransportClient.buildPinnedIpUrl(orig, pubV6)
        assertTrue(pinnedV6.host.startsWith("[") && pinnedV6.host.endsWith("]"))
        assertEquals("/search?q=test", pinnedV6.file)
    }

    @Test
    fun `C-058 SsManganBrokerService sweeps WebView_ss_mangan cache directory instead of default WebView`() {
        val src = File(
            findRepoRoot(),
            "app/android/app/src/main/kotlin/io/github/sc8z35a/daytool/mangan/SsManganBrokerService.kt",
        ).readText(Charsets.UTF_8)
        assertTrue(src.contains("\"WebView_ss_mangan\""))
        assertFalse(src.contains("File(context.applicationContext.cacheDir, \"WebView\")"))
    }

    // -------------------------------------------------------------------------
    // Cash Drive ([C-055], [C-057], [C-062], [C-063], [C-064])
    // -------------------------------------------------------------------------

    @Test
    fun `C-055 CashDriveChannelHandler resolves pinned manifest entry and rejects privilege escalation`() {
        val shaA = "a".repeat(64)
        val shaB = "b".repeat(64)
        val manifest = """
            {
              "entries": [
                {
                  "id": "entry_alpha",
                  "title": "Alpha Game",
                  "runtime": "canvas",
                  "entrypoint": "index.html",
                  "capabilities": {
                    "wasm": false,
                    "failureCapsule": false,
                    "targetFps": 60
                  },
                  "package": {
                    "assetPath": "cash_drive/alpha.cdpak",
                    "sha256": "$shaA"
                  }
                },
                {
                  "id": "entry_beta",
                  "title": "Beta Game",
                  "runtime": "wasm",
                  "entrypoint": "boot.html",
                  "capabilities": {
                    "wasm": true,
                    "failureCapsule": true,
                    "targetFps": 120
                  },
                  "package": {
                    "assetPath": "cash_drive/beta.cdpak",
                    "sha256": "$shaB"
                  }
                }
              ]
            }
        """.trimIndent()

        // Exact match succeeds
        val ok = CashDriveChannelHandler.resolveVerifiedManifestEntry(
            manifestJson = manifest,
            entryId = "entry_alpha",
            requestedRuntime = "canvas",
            requestedEntrypoint = "index.html",
            requestedCdpakAsset = "cash_drive/alpha.cdpak",
            requestedCdpakSha256 = shaA.uppercase(),
            requestedNeedsWasm = false,
            requestedFailureCapsule = false,
        )
        assertNotNull(ok)
        assertEquals("entry_alpha", ok!!.id)
        assertFalse(ok.needsWasm)
        assertEquals(60, ok.targetFps)

        // Escalating needsWasm from false -> true rejected
        assertNull(
            CashDriveChannelHandler.resolveVerifiedManifestEntry(
                manifestJson = manifest,
                entryId = "entry_alpha",
                requestedRuntime = "canvas",
                requestedEntrypoint = "index.html",
                requestedCdpakAsset = "cash_drive/alpha.cdpak",
                requestedCdpakSha256 = shaA,
                requestedNeedsWasm = true,
                requestedFailureCapsule = false,
            ),
        )

        // Flipping failureCapsule rejected
        assertNull(
            CashDriveChannelHandler.resolveVerifiedManifestEntry(
                manifestJson = manifest,
                entryId = "entry_alpha",
                requestedRuntime = "canvas",
                requestedEntrypoint = "index.html",
                requestedCdpakAsset = "cash_drive/alpha.cdpak",
                requestedCdpakSha256 = shaA,
                requestedNeedsWasm = false,
                requestedFailureCapsule = true,
            ),
        )

        // Cross-entry package swap (alpha id with beta cdpak) rejected
        assertNull(
            CashDriveChannelHandler.resolveVerifiedManifestEntry(
                manifestJson = manifest,
                entryId = "entry_alpha",
                requestedRuntime = "canvas",
                requestedEntrypoint = "index.html",
                requestedCdpakAsset = "cash_drive/beta.cdpak",
                requestedCdpakSha256 = shaB,
                requestedNeedsWasm = false,
                requestedFailureCapsule = false,
            ),
        )

        // Unknown entryId rejected
        assertNull(
            CashDriveChannelHandler.resolveVerifiedManifestEntry(
                manifestJson = manifest,
                entryId = "entry_unknown",
                requestedRuntime = "canvas",
                requestedEntrypoint = "index.html",
                requestedCdpakAsset = "cash_drive/alpha.cdpak",
                requestedCdpakSha256 = shaA,
                requestedNeedsWasm = false,
                requestedFailureCapsule = false,
            ),
        )
    }

    @Test
    fun `C-057 CashDriveChannelHandler rejects user-prefixed and own-package SAF authorities`() {
        val ownPkg = "io.github.sc8z35a.daytool"
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority(null, ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority("", ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority(ownPkg, ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority("$ownPkg.passcapsule", ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority("0@$ownPkg.passcapsule", ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority("10@com.android.externalstorage.documents", ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority("com.example:8080", ownPkg))
        assertFalse(CashDriveChannelHandler.isSafeSafAuthority("com.example\n.evil", ownPkg))
        assertTrue(CashDriveChannelHandler.isSafeSafAuthority("com.android.externalstorage.documents", ownPkg))
        assertTrue(CashDriveChannelHandler.isSafeSafAuthority("com.android.providers.downloads.documents", ownPkg))
    }

    @Test
    fun `C-064 CashDriveSnapshotCodec validates header prefix in O(1) RAM and rejects oversized containers`() {
        val entryId = "alpha_01".toByteArray(Charsets.UTF_8)
        val header = ByteArray(52 + entryId.size)
        val bb = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        bb.put("CDSV1".toByteArray(Charsets.US_ASCII))
        bb.put(CashDriveSnapshotCodec.FORMAT_VERSION.toByte())
        bb.putInt(65536) // mKib
        bb.putInt(3) // tCost
        bb.putInt(1) // pLanes
        bb.position(50)
        bb.putShort(entryId.size.toShort())
        System.arraycopy(entryId, 0, header, 52, entryId.size)

        // Valid 1 MiB container verified using only the small 60-byte prefix
        val ok = CashDriveSnapshotCodec.inspectContainerHeaderPrefix(header, 1024 * 1024)
        assertTrue("Expected valid header inspection: ${ok.error}", ok.valid)
        assertEquals("alpha_01", ok.entryId)
        assertEquals(1024 * 1024 - header.size, ok.ciphertextBytes)

        // > 64 MiB rejected immediately
        val tooBig = CashDriveSnapshotCodec.inspectContainerHeaderPrefix(
            header,
            CashDriveSnapshotCodec.MAX_CONTAINER_BYTES + 1,
        )
        assertFalse(tooBig.valid)
        assertEquals("CONTAINER_EXCEEDS_64MIB", tooBig.error)

        // Truncated body (totalSize < header + dual GCM tags) rejected
        val truncated = CashDriveSnapshotCodec.inspectContainerHeaderPrefix(header, header.size + 16)
        assertFalse(truncated.valid)
    }

    // -------------------------------------------------------------------------
    // Media ([C-067], [C-072], [C-073])
    // -------------------------------------------------------------------------

    @Test
    fun `C-067 MediaIsolationCoordinator allows in-process fallback ONLY on BindUnavailable`() {
        assertTrue(MediaIsolationCoordinator.shouldAllowInProcessFallback(MediaIsolationCoordinator.IsolatedJobOutcome.BindUnavailable))
        assertFalse(MediaIsolationCoordinator.shouldAllowInProcessFallback(MediaIsolationCoordinator.IsolatedJobOutcome.WorkerCrashed))
        assertFalse(MediaIsolationCoordinator.shouldAllowInProcessFallback(MediaIsolationCoordinator.IsolatedJobOutcome.TimedOut))
        assertFalse(MediaIsolationCoordinator.shouldAllowInProcessFallback(MediaIsolationCoordinator.IsolatedJobOutcome.MainThreadBlocked))
        assertFalse(MediaIsolationCoordinator.shouldAllowInProcessFallback(MediaIsolationCoordinator.IsolatedJobOutcome.WorkerRejected("BAD_IMAGE")))
    }

    @Test
    fun `C-072 MediaPathPolicy blocks own-package and user-prefixed content authorities`() {
        val ownPkg = "io.github.sc8z35a.daytool"
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority(null, ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority("", ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority(ownPkg, ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority("$ownPkg.fileprovider", ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority("$ownPkg.passcapsule", ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority("0@$ownPkg.fileprovider", ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority("0@media", ownPkg))
        assertTrue(MediaPathPolicy.isForbiddenContentAuthority("media:443", ownPkg))
        assertFalse(MediaPathPolicy.isForbiddenContentAuthority("media", ownPkg))
        assertFalse(MediaPathPolicy.isForbiddenContentAuthority("com.android.providers.media.documents", ownPkg))
    }

    @Test
    fun `C-073 MediaStoreExporter sanitizeDisplayName bounds UTF-8 bytes safely for multi-byte names`() {
        // 100 Japanese characters = 300 UTF-8 bytes + ".mp4" -> must stay <= 180 UTF-8 bytes and keep ".mp4"
        val longJa = "あ".repeat(100) + ".mp4"
        val sanitized = MediaStoreExporter.sanitizeDisplayName(longJa)
        val utf8Bytes = sanitized.toByteArray(Charsets.UTF_8)
        assertTrue("UTF-8 length ${utf8Bytes.size} must be <= 180", utf8Bytes.size <= 180)
        assertTrue("Extension .mp4 must be preserved: $sanitized", sanitized.endsWith(".mp4"))
        // Must not contain broken surrogate pairs
        assertFalse(sanitized.any { Character.isHighSurrogate(it) || Character.isLowSurrogate(it) })

        // Surrogate-pair emoji name (4 bytes per emoji) must not split surrogates
        val longEmoji = "\uD83C\uDFAC".repeat(80) + ".mp4"
        val sanitizedEmoji = MediaStoreExporter.sanitizeDisplayName(longEmoji)
        assertTrue(sanitizedEmoji.toByteArray(Charsets.UTF_8).size <= 180)
        assertTrue(sanitizedEmoji.endsWith(".mp4"))
        assertEquals(sanitizedEmoji, String(sanitizedEmoji.toByteArray(Charsets.UTF_8), Charsets.UTF_8))
    }

    // -------------------------------------------------------------------------
    // Radio ([C-068])
    // -------------------------------------------------------------------------

    @Test
    fun `C-068 RadioMediaService reads native recordingActive telemetry key accurately`() {
        assertFalse(RadioMediaService.isNativeRecordingStillActive("""{"recordingActive":false,"recordedSeconds":12}"""))
        assertTrue(RadioMediaService.isNativeRecordingStillActive("""{"recordingActive":true,"recordedSeconds":12}"""))
        assertFalse(RadioMediaService.isNativeRecordingStillActive("""{"recording":false}"""))
        assertTrue(RadioMediaService.isNativeRecordingStillActive("""{"otherKey":1}"""))
    }

    // -------------------------------------------------------------------------
    // Country Itizu ([C-069], [C-071])
    // -------------------------------------------------------------------------

    @Test
    fun `C-069 PureImuStillnessTracker detects stillness strictly from raw accel independent of GNSS`() {
        val tracker = ItizuGnssController.PureImuStillnessTracker()
        // Before any sample -> null (no false lockout on sensor-less devices)
        assertNull(tracker.imuSpeedEstimateForAntiSpoof())

        // Moving accel -> stays null
        tracker.observeAccelMagnitude(11.4, 1_000L)
        tracker.observeAccelMagnitude(10.9, 4_000L)
        assertNull(tracker.imuSpeedEstimateForAntiSpoof())

        // Stillness shorter than 2500ms -> stays null
        tracker.observeAccelMagnitude(9.81, 5_000L)
        tracker.observeAccelMagnitude(9.79, 7_000L)
        assertNull(tracker.imuSpeedEstimateForAntiSpoof())

        // Continuous stillness >= 2500ms -> returns 0.0 m/s
        tracker.observeAccelMagnitude(9.80, 7_600L)
        assertEquals(0.0, tracker.imuSpeedEstimateForAntiSpoof())

        // Sudden motion resets stillness window immediately
        tracker.observeAccelMagnitude(11.2, 8_000L)
        assertNull(tracker.imuSpeedEstimateForAntiSpoof())
    }

    @Test
    fun `C-071 ItizuChannelHandler rejects targetLat or targetLon mutation at identical stateSeq`() {
        val existing = ItizuAnchorSnapshot(
            stateSeq = 5L,
            isLocked = true,
            missionId = "mission_1",
            season = 2,
            seasonCommitRoot = "root_abc",
            spotIndex = 3,
            spotId = "spot_3",
            targetLat = 35.681236,
            targetLon = 139.767125,
            chainHeadSeq = 10L,
        )

        // Identical snapshot at same stateSeq is allowed (idempotent)
        ItizuChannelHandler.validateAnchorCommitTransition(
            existingStatus = ItizuAnchorReadStatus.OK,
            existing = existing,
            incoming = existing.copy(),
        )

        // Mutating targetLat at same stateSeq must fail closed
        val latTampered = runCatching {
            ItizuChannelHandler.validateAnchorCommitTransition(
                existingStatus = ItizuAnchorReadStatus.OK,
                existing = existing,
                incoming = existing.copy(targetLat = 35.0),
            )
        }.exceptionOrNull()
        assertTrue(latTampered is SecurityException)

        // Mutating targetLon at same stateSeq must fail closed
        val lonTampered = runCatching {
            ItizuChannelHandler.validateAnchorCommitTransition(
                existingStatus = ItizuAnchorReadStatus.OK,
                existing = existing,
                incoming = existing.copy(targetLon = 140.0),
            )
        }.exceptionOrNull()
        assertTrue(lonTampered is SecurityException)
    }

    // -------------------------------------------------------------------------
    // SimBench ([C-078])
    // -------------------------------------------------------------------------

    @Test
    fun `C-078 SimNativeBridge clamps Android PowerManager thermal status 5 and 6 into native 0 to 4 range`() {
        assertEquals(0, SimNativeBridge.clampThermalStatusForNative(-3))
        assertEquals(0, SimNativeBridge.clampThermalStatusForNative(0))
        assertEquals(2, SimNativeBridge.clampThermalStatusForNative(2))
        assertEquals(4, SimNativeBridge.clampThermalStatusForNative(4))
        assertEquals(4, SimNativeBridge.clampThermalStatusForNative(5)) // THERMAL_STATUS_EMERGENCY
        assertEquals(4, SimNativeBridge.clampThermalStatusForNative(6)) // THERMAL_STATUS_SHUTDOWN
    }
}
