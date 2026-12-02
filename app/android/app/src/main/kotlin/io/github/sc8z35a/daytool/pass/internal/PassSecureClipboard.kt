package io.github.sc8z35a.daytool.pass.internal

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.security.MessageDigest

/**
 * Decision of the 30-second clear (pure, unit-tested): clear when the clipboard still holds
 * what PASS copied, or — when Android hides the clipboard from background apps (10+) —
 * when no other copy was seen since ours.
 */
object ClipboardClearPolicy {
    fun shouldClear(currentHash: ByteArray?, ourHash: ByteArray, changedSinceCopy: Boolean): Boolean =
        if (currentHash != null) MessageDigest.isEqual(currentHash, ourHash) else !changedSinceCopy

    fun hash(text: CharSequence): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(text.toString().toByteArray(Charsets.UTF_8))
}

/**
 * Sensitive copy for PASS: `ClipDescription.EXTRA_IS_SENSITIVE` (hidden from the Android
 * 13+ clipboard preview) and an automatic clear exactly 30 s later, only if the clipboard
 * still holds this copy. Only a hash of the text is kept for the comparison.
 */
class PassSecureClipboard(private val context: Context) {

    companion object {
        const val CLEAR_AFTER_MS = 30_000L
    }

    private val handler = Handler(Looper.getMainLooper())
    private val lock = Any()
    private var pendingClear: Runnable? = null
    private var ourHash: ByteArray? = null
    @Volatile
    private var changedSinceCopy = false
    private var listener: ClipboardManager.OnPrimaryClipChangedListener? = null
    private var ignoreNextChange = false

    private val clipboard: ClipboardManager?
        get() = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager

    fun copy(text: CharSequence, label: String = "PASS"): Boolean {
        val cm = clipboard ?: return false
        val newHash = ClipboardClearPolicy.hash(text)
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    ClipDescription.EXTRA_IS_SENSITIVE
                } else {
                    "android.content.extra.IS_SENSITIVE"
                },
                true,
            )
        }
        synchronized(lock) {
            try {
                ensureListenerLocked(cm)
                changedSinceCopy = false
                ignoreNextChange = true
                cm.setPrimaryClip(clip)
            } catch (_: Throwable) {
                ignoreNextChange = false
                newHash.fill(0)
                return false
            }
            ourHash?.fill(0)
            ourHash = newHash
            scheduleLocked()
        }
        return true
    }

    private fun ensureListenerLocked(cm: ClipboardManager) {
        if (listener != null) return
        val l = ClipboardManager.OnPrimaryClipChangedListener {
            synchronized(lock) {
                if (ignoreNextChange) {
                    ignoreNextChange = false
                } else {
                    changedSinceCopy = true
                }
            }
        }
        cm.addPrimaryClipChangedListener(l)
        listener = l
    }

    private fun scheduleLocked() {
        pendingClear?.let { handler.removeCallbacks(it) }
        val r = Runnable { clearIfOurs() }
        pendingClear = r
        handler.postDelayed(r, CLEAR_AFTER_MS)
    }

    /** Runs the 30 s check now (also used when the vault locks). */
    fun clearIfOurs() {
        val hash: ByteArray
        val changed: Boolean
        synchronized(lock) {
            pendingClear?.let { handler.removeCallbacks(it) }
            pendingClear = null
            val existing = ourHash ?: return
            hash = existing.copyOf()
            existing.fill(0)
            ourHash = null
            changed = changedSinceCopy
        }
        val cm = clipboard ?: run {
            hash.fill(0)
            return
        }
        var currentHash: ByteArray? = null
        try {
            val current = try {
                cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)
            } catch (_: Throwable) {
                null
            }
            currentHash = current?.let { ClipboardClearPolicy.hash(it) }
            if (ClipboardClearPolicy.shouldClear(currentHash, hash, changed)) {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                } catch (_: Throwable) {}
            }
        } finally {
            hash.fill(0)
            currentHash?.fill(0)
        }
    }

    fun pendingClearScheduled(): Boolean = synchronized(lock) { pendingClear != null }

    fun release() {
        val oldListener = synchronized(lock) {
            pendingClear?.let { handler.removeCallbacks(it) }
            pendingClear = null
            ourHash?.fill(0)
            ourHash = null
            ignoreNextChange = false
            listener.also { listener = null }
        }
        oldListener?.let { l ->
            try {
                clipboard?.removePrimaryClipChangedListener(l)
            } catch (_: Throwable) {}
        }
    }
}
