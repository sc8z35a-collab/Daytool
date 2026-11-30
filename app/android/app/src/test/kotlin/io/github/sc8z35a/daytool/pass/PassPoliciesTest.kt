package io.github.sc8z35a.daytool.pass

import android.media.AudioDeviceInfo
import io.github.sc8z35a.daytool.pass.internal.AudioOutputPolicy
import io.github.sc8z35a.daytool.pass.internal.ClipboardClearPolicy
import io.github.sc8z35a.daytool.pass.internal.PathPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PassPoliciesTest {
    private val roots = listOf("/storage/emulated/0", "/storage/1A2B-3C4D")

    @Test
    fun pathsMustStayInsideAllowedVolumes() {
        assertEquals("/storage/emulated/0", PathPolicy.allowedRoot(roots, "/storage/emulated/0/DCIM/a.jpg"))
        assertEquals("/storage/1A2B-3C4D", PathPolicy.allowedRoot(roots, "/storage/1A2B-3C4D"))
        // canonicalPath already resolved "..": anything outside the roots is refused
        assertNull(PathPolicy.allowedRoot(roots, "/data/data/io.github.sc8z35a.daytool/files"))
        assertNull(PathPolicy.allowedRoot(roots, "/storage/emulated/00/evil"))
        assertNull(PathPolicy.allowedRoot(roots, "/storage/emulated/0/Android/data/x"))
        assertNull(PathPolicy.allowedRoot(roots, "/storage/emulated/0/android/OBB"))
        val deep = "/storage/emulated/0/" + (1..33).joinToString("/") { "d$it" }
        assertNull(PathPolicy.allowedRoot(roots, deep))
        val ok = "/storage/emulated/0/" + (1..32).joinToString("/") { "d$it" }
        assertEquals("/storage/emulated/0", PathPolicy.allowedRoot(roots, ok))
    }

    @Test
    fun exportNamesAreNumberedNeverOverwritten() {
        assertEquals("photo.jpg", PathPolicy.numberedName("photo.jpg", 0))
        assertEquals("photo (1).jpg", PathPolicy.numberedName("photo.jpg", 1))
        assertEquals("archive.tar (2).gz", PathPolicy.numberedName("archive.tar.gz", 2))
        assertEquals("README (3)", PathPolicy.numberedName("README", 3))
    }

    @Test
    fun magicBytesMustMatchTheExtension() {
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte())
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val mp4 = byteArrayOf(0, 0, 0, 24) + "ftypisom".toByteArray()
        assertEquals("jpeg", PathPolicy.kindByExtension("IMG_0001.JPG"))
        assertTrue(PathPolicy.magicMatches("jpeg", jpeg))
        assertFalse(PathPolicy.magicMatches("jpeg", png))
        assertTrue(PathPolicy.magicMatches("png", png))
        assertTrue(PathPolicy.magicMatches("mp4", mp4))
        assertTrue(PathPolicy.magicMatches("capsule", "BPASS26C\u0000\u0001".toByteArray()))
        assertFalse(PathPolicy.magicMatches("text", byteArrayOf(0x41, 0x00)))
        assertNull(PathPolicy.kindByExtension("setup.exe"))
    }

    @Test
    fun clipboardClearOnlyWhenStillOurs() {
        val ours = ClipboardClearPolicy.hash("P@ss-secret")
        assertTrue(ClipboardClearPolicy.shouldClear(ClipboardClearPolicy.hash("P@ss-secret"), ours, changedSinceCopy = false))
        assertFalse(ClipboardClearPolicy.shouldClear(ClipboardClearPolicy.hash("something else"), ours, changedSinceCopy = true))
        // Clipboard unreadable from the background (Android 10+): clear unless another copy was seen
        assertTrue(ClipboardClearPolicy.shouldClear(null, ours, changedSinceCopy = false))
        assertFalse(ClipboardClearPolicy.shouldClear(null, ours, changedSinceCopy = true))
    }

    @Test
    fun privateAudioOutputs() {
        assertTrue(AudioOutputPolicy.hasPrivateOutput(listOf(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER, AudioDeviceInfo.TYPE_WIRED_HEADPHONES)))
        assertTrue(AudioOutputPolicy.hasPrivateOutput(listOf(AudioDeviceInfo.TYPE_BLUETOOTH_A2DP)))
        assertFalse(AudioOutputPolicy.hasPrivateOutput(listOf(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER, AudioDeviceInfo.TYPE_BUILTIN_EARPIECE)))
        assertTrue(AudioOutputPolicy.unmuteNeedsConfirmation(listOf(AudioDeviceInfo.TYPE_BUILTIN_SPEAKER)))
        assertFalse(AudioOutputPolicy.unmuteNeedsConfirmation(listOf(AudioDeviceInfo.TYPE_USB_HEADSET)))
    }
}
