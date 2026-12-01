package io.github.sc8z35a.daytool.plugin

import org.junit.Assert.assertEquals
import org.junit.Test

class PluginPackageExporterPolicyTest {

    @Test
    fun allowsSafeZipAndMarkdownFileNamesWithExactMimeTypes() {
        assertEquals("muse-browser-plugin.md", PluginPackageExporter.sanitizeFileName("muse-browser-plugin.md"))
        assertEquals("muse-browser-plugin.zip", PluginPackageExporter.sanitizeFileName("muse-browser-plugin.zip"))
        assertEquals("android-play-forge-universal.zip", PluginPackageExporter.sanitizeFileName("android-play-forge-universal.zip"))

        assertEquals(PluginPackageExporter.MIME_MARKDOWN, PluginPackageExporter.mimeTypeFor("muse-browser-plugin.md"))
        assertEquals(PluginPackageExporter.MIME_ZIP, PluginPackageExporter.mimeTypeFor("muse-browser-plugin.zip"))
    }

    @Test
    fun rejectsTraversalAndForbiddenExtensionsFailClosed() {
        val badNames = listOf(
            "../evil.md",
            "..\\evil.zip",
            "payload.apk",
            "install.sh",
            "libnative.so",
            "dropper.exe",
            "evil..md",
            "with spaces.md",
            "",
        )
        for (bad in badNames) {
            assertEquals(
                "Expected fallback for unsafe name: $bad",
                "android-play-forge.zip",
                PluginPackageExporter.sanitizeFileName(bad),
            )
        }
    }
}
