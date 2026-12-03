package io.github.sc8z35a.daytool.cashdrive

import android.app.Activity
import android.os.Build
import android.os.PowerManager
import android.view.Surface

/**
 * Novel Idea #4 (Q27:A): Retro Frame-Pacing Governor for high-refresh phones (e.g., POCO F7 120 Hz).
 *
 * Combines:
 * 1. Native refresh-rate hint (`Surface.setFrameRate()` / window `preferredRefreshRate`) with
 *    automatic thermal throttling downgrade (`THERMAL_STATUS_MODERATE` -> 60 Hz, `SEVERE` -> 30 Hz).
 * 2. Optional `WebViewCompat.addDocumentStartJavaScript` `requestAnimationFrame` pacing shim
 *    that preserves strict CSP (`script-src 'self'`, zero `unsafe-inline`).
 */
object CashDriveFrameGovernor {

    enum class PacingMode(val id: String, val targetFps: Int, val labelJa: String) {
        AUTO("auto", 0, "自動（OS/作品既定）"),
        FPS_120("fps_120", 120, "120 Hz（高性能解放）"),
        FPS_60("fps_60", 60, "60 Hz（標準ペース補正）"),
        FPS_30("fps_30", 30, "30 Hz（レトロ低速補正）");

        companion object {
            fun fromId(raw: String?): PacingMode =
                entries.firstOrNull { it.id == raw } ?: AUTO
        }
    }

    /**
     * Resolves effective FPS ceiling given user pacing mode, entry default FPS, and
     * current Android `PowerManager` thermal status.
     */
    fun resolveEffectiveFps(
        mode: PacingMode,
        entryDefaultFps: Int,
        thermalStatus: Int,
    ): Int {
        val requested = when (mode) {
            PacingMode.AUTO -> entryDefaultFps.coerceIn(30, 120)
            else -> mode.targetFps
        }
        val thermalCap = when {
            thermalStatus >= PowerManager.THERMAL_STATUS_SEVERE -> 30
            thermalStatus >= PowerManager.THERMAL_STATUS_MODERATE -> 60
            else -> 120
        }
        return minOf(requested, thermalCap)
    }

    /**
     * Returns an origin-scoped JavaScript shim for `WebViewCompat.addDocumentStartJavaScript`
     * when pacing below 120 Hz (30 or 60 FPS), or `null` when no JS pacing shim is needed.
     * Uses only pure standard JS without `eval` / `Function`, keeping strict CSP intact.
     */
    fun buildDocumentStartPacingScript(effectiveFps: Int): String? {
        if (effectiveFps !in listOf(30, 60)) return null
        val minIntervalMs = if (effectiveFps == 30) 33.333 else 16.666
        return """
            (function() {
              'use strict';
              if (window.__cashDriveFrameGovernorInstalled) return;
              Object.defineProperty(window, '__cashDriveFrameGovernorInstalled', {
                value: true, configurable: false, writable: false
              });
              var origRaf = window.requestAnimationFrame.bind(window);
              var origCancel = window.cancelAnimationFrame.bind(window);
              var minInterval = $minIntervalMs;
              var lastDispatched = 0;
              var nextId = 1;
              var handles = new Map();
              var MAX_HANDLES = 2048;
              window.requestAnimationFrame = function(cb) {
                if (typeof cb !== 'function') return 0;
                if (handles.size >= MAX_HANDLES) return 0;
                var id = nextId++;
                function step(ts) {
                  if (!handles.has(id)) return;
                  if (ts < lastDispatched) {
                    lastDispatched = 0;
                  }
                  if (lastDispatched === 0 || (ts - lastDispatched) >= (minInterval - 0.5)) {
                    handles.delete(id);
                    lastDispatched = ts;
                    cb(ts);
                  } else {
                    handles.set(id, origRaf(step));
                  }
                }
                handles.set(id, origRaf(step));
                return id;
              };
              window.cancelAnimationFrame = function(id) {
                var realId = handles.get(id);
                if (realId !== undefined) {
                  handles.delete(id);
                  origCancel(realId);
                }
              };
            })();
        """.trimIndent()
    }

    /** Applies preferred refresh rate hint to the runner window and optional Surface. */
    fun applyNativeFrameRateHint(activity: Activity, surface: Surface?, effectiveFps: Int) {
        if (activity.isFinishing || activity.isDestroyed) return
        val fpsFloat = effectiveFps.coerceIn(30, 120).toFloat()
        runCatching {
            val win = activity.window ?: return@runCatching
            val lp = win.attributes
            lp.preferredRefreshRate = fpsFloat
            win.attributes = lp
        }
        if (surface != null && surface.isValid) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runCatching {
                    surface.setFrameRate(
                        fpsFloat,
                        Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE,
                        Surface.CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS,
                    )
                }
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                runCatching {
                    surface.setFrameRate(fpsFloat, Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE)
                }
            }
        }
    }
}
