package io.github.sc8z35a.daytool.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Secua Z2 / TEPPEKI-24 L24 verification gate:
 * static & structural regression tests covering manifest hardening (L13, L14, L16, L23),
 * network/backup XML policies (L19, L23), CI supply-chain pinning & SCA gates (L1),
 * and engine metadata invariants (24 layers, 64 real checks).
 */
class SecuaZ2All24LayersNegativeTest {

    private fun findRepoRoot(): File {
        var dir: File? = File(".").canonicalFile
        while (dir != null) {
            if (File(dir, ".github/workflows/ci.yml").isFile &&
                File(dir, "app/android/app/src/main/AndroidManifest.xml").isFile
            ) {
                return dir
            }
            dir = dir.parentFile
        }
        error("Could not locate DAYTOOL repository root from ${File(".").canonicalPath}")
    }

    @Test
    fun `Secua Z2 metadata invariants match 24 layers and 64 real checks`() {
        assertEquals("Secua Z2", SecurityEngine.SYSTEM_NAME)
        assertEquals("テッペキ", SecurityEngine.DEFENSE_NAME)
        assertEquals(24, SecurityEngine.LAYER_COUNT)
        assertEquals(64, SecurityEngine.CHECKPOINT_COUNT)
    }

    @Test
    fun `L13 L16 L23 AndroidManifest enforces isolated media workers, no backup, no audio capture, non-exported components`() {
        val root = findRepoRoot()
        val manifest = File(root, "app/android/app/src/main/AndroidManifest.xml").readText()

        // L16: overlay hiding + screen capture detection + audio playback capture blocked
        assertTrue(manifest.contains("android.permission.HIDE_OVERLAY_WINDOWS"))
        assertTrue(manifest.contains("android.permission.DETECT_SCREEN_CAPTURE"))
        assertTrue(manifest.contains("""android:allowAudioPlaybackCapture="false""""))

        // L23: zero automatic backup
        assertTrue(manifest.contains("""android:allowBackup="false""""))
        assertTrue(manifest.contains("""android:fullBackupContent="@xml/backup_rules""""))
        assertTrue(manifest.contains("""android:dataExtractionRules="@xml/data_extraction_rules""""))

        // L13: 2-tier media process isolation services must both be non-exported
        assertTrue(
            Regex(
                """<service[^>]*android:name="\.media\.MediaIsolatedWorkerService"[^>]*android:exported="false"[^>]*android:isolatedProcess="true"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )
        assertTrue(
            Regex(
                """<service[^>]*android:name="\.media\.MediaHwWorkerService"[^>]*android:exported="false"[^>]*android:process=":media_worker"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )

        // Non-exported internal components (ExportForegroundService, ExportCancelReceiver, Providers)
        assertTrue(
            Regex(
                """<service[^>]*android:name="\.service\.ExportForegroundService"[^>]*android:exported="false"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )
        assertTrue(
            Regex(
                """<receiver[^>]*android:name="\.service\.ExportCancelReceiver"[^>]*android:exported="false"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )
        assertTrue(
            Regex(
                """<provider[^>]*android:name="\.plugin\.PluginFileProvider"[^>]*android:exported="false"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )
        assertTrue(
            Regex(
                """<provider[^>]*android:name="\.pass\.PassEncryptedCapsuleProvider"[^>]*android:exported="false"""",
                setOf(RegexOption.DOT_MATCHES_ALL),
            ).containsMatchIn(manifest),
        )

        // L7: modern root / hook manager package visibility queries
        for (pkg in listOf("me.weishu.kernelsu", "me.bmax.apatch", "org.lsposed.manager", "com.topjohnwu.magisk")) {
            assertTrue("Missing <queries> package $pkg", manifest.contains(pkg))
        }
    }

    @Test
    fun `L19 L23 XML security policies block cleartext, user CAs, cloud backup, and device transfer`() {
        val root = findRepoRoot()
        val nsc = File(root, "app/android/app/src/main/res/xml/network_security_config.xml").readText()
        val baseConfig = Regex(
            """<base-config\b[^>]*>.*?</base-config>""",
            setOf(RegexOption.DOT_MATCHES_ALL),
        ).find(nsc)?.value
        assertNotNull("network_security_config.xml missing <base-config>", baseConfig)
        assertTrue(baseConfig!!.contains("""cleartextTrafficPermitted="false""""))
        assertTrue(baseConfig.contains("""src="system""""))
        assertFalse("Release <base-config> must never trust user CAs", baseConfig.contains("""src="user""""))

        val backupRules = File(root, "app/android/app/src/main/res/xml/backup_rules.xml").readText()
        for (domain in listOf("root", "file", "database", "sharedpref")) {
            assertTrue("backup_rules.xml missing exclude for $domain", backupRules.contains("""domain="$domain""""))
        }

        val extraction = File(root, "app/android/app/src/main/res/xml/data_extraction_rules.xml").readText()
        assertTrue(extraction.contains("<cloud-backup>"))
        assertTrue(extraction.contains("<device-transfer>"))
        for (domain in listOf("root", "file", "database", "sharedpref")) {
            val matches = Regex("""domain="$domain"""").findAll(extraction).count()
            assertTrue(
                "data_extraction_rules.xml must exclude $domain in both cloud-backup and device-transfer (found $matches)",
                matches >= 2,
            )
        }
    }

    @Test
    fun `L1 GitHub Actions workflows pin every uses reference by 40-char commit SHA, enforce SCA, and fail AAB without Play signing pin`() {
        val root = findRepoRoot()
        val workflows = listOf(
            File(root, ".github/workflows/ci.yml"),
            File(root, ".github/workflows/build_android_release.yml"),
        )
        val shaRefPattern = Regex("""^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$""")
        for (wf in workflows) {
            assertTrue("Missing workflow ${wf.name}", wf.isFile)
            val lines = wf.readLines()
            val usesLines = lines.mapNotNull { line ->
                val m = Regex("""^\s*-?\s*uses:\s*([^\s#]+)""").find(line)
                m?.groupValues?.get(1)
            }
            assertTrue("Expected uses: entries in ${wf.name}", usesLines.isNotEmpty())
            for (ref in usesLines) {
                if (ref.startsWith("./")) continue
                assertTrue(
                    "Unpinned GitHub Action in ${wf.name}: $ref (must pin 40-char commit SHA)",
                    shaRefPattern.matches(ref),
                )
            }
        }

        val ciText = workflows[0].readText()
        assertTrue("ci.yml must run cargo deny", ciText.contains("cargo deny"))
        assertTrue("ci.yml must run npm audit --audit-level=high", ciText.contains("npm audit --audit-level=high"))

        val releaseText = workflows[1].readText()
        assertTrue(
            "build_android_release.yml must check GOOGLE_PLAY_APP_SIGNING_SHA256 for AAB builds",
            releaseText.contains("GOOGLE_PLAY_APP_SIGNING_SHA256"),
        )
        assertTrue(
            "build_android_release.yml must fail (exit 1) when Play App Signing SHA-256 is unset for AAB",
            releaseText.contains("exit 1"),
        )
        assertNotNull(File(root, "rust/pass_core/deny.toml").takeIf { it.isFile })
    }
}
