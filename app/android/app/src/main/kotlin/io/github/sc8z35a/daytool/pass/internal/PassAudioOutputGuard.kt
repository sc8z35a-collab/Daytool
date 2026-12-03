package io.github.sc8z35a.daytool.pass.internal

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioDeviceCallback
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.ContextCompat

/** Which outputs count as private (pure, unit-tested). */
object AudioOutputPolicy {
    val PRIVATE_TYPES: Set<Int> = buildSet {
        add(AudioDeviceInfo.TYPE_WIRED_HEADPHONES)
        add(AudioDeviceInfo.TYPE_WIRED_HEADSET)
        add(AudioDeviceInfo.TYPE_USB_HEADSET)
        add(AudioDeviceInfo.TYPE_BLUETOOTH_A2DP)
        add(AudioDeviceInfo.TYPE_BLUETOOTH_SCO)
        add(AudioDeviceInfo.TYPE_HEARING_AID)
        add(AudioDeviceInfo.TYPE_BLE_HEADSET)
    }

    fun hasPrivateOutput(types: Collection<Int>): Boolean = types.any { it in PRIVATE_TYPES }

    /** Unmuting through the speaker needs an explicit confirmation. */
    fun unmuteNeedsConfirmation(types: Collection<Int>): Boolean = !hasPrivateOutput(types)
}

/**
 * Idea 切り口2: watches the audio outputs while an encrypted video plays.
 * - `AudioManager.getDevices(GET_DEVICES_OUTPUTS)`: wired / USB / Bluetooth / BLE headsets;
 * - `AudioDeviceCallback`: a headset removed while playing → pause + mute at once;
 * - `ACTION_AUDIO_BECOMING_NOISY`: Android's own "audio is about to leak" broadcast.
 */
class PassAudioOutputGuard(
    private val context: Context,
    private val onLeakRisk: (reason: String) -> Unit,
    private val onOutputsChanged: (privateConnected: Boolean) -> Unit,
) {
    private val audio = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val handler = Handler(Looper.getMainLooper())
    @Volatile
    private var started = false
    private var deviceCallbackRegistered = false
    private var receiverRegistered = false

    private val deviceCallback = object : AudioDeviceCallback() {
        override fun onAudioDevicesAdded(addedDevices: Array<out AudioDeviceInfo>) {
            if (!started) return
            onOutputsChanged(privateOutputConnected())
        }

        override fun onAudioDevicesRemoved(removedDevices: Array<out AudioDeviceInfo>) {
            if (!started) return
            val lostPrivate = removedDevices.any { it.isSink && it.type in AudioOutputPolicy.PRIVATE_TYPES }
            val stillPrivate = privateOutputConnected()
            onOutputsChanged(stillPrivate)
            if (lostPrivate && !stillPrivate) onLeakRisk("headset_removed")
        }
    }

    private val noisyReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (!started) return
            if (intent.action == AudioManager.ACTION_AUDIO_BECOMING_NOISY) onLeakRisk("becoming_noisy")
        }
    }

    fun outputTypes(): List<Int> = try {
        audio?.getDevices(AudioManager.GET_DEVICES_OUTPUTS)?.map { it.type } ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }

    fun privateOutputConnected(): Boolean = AudioOutputPolicy.hasPrivateOutput(outputTypes())

    fun outputNames(): List<String> = try {
        audio?.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
            ?.filter { it.type in AudioOutputPolicy.PRIVATE_TYPES }
            ?.map { it.productName?.toString().orEmpty().ifBlank { "イヤホン" } }
            ?: emptyList()
    } catch (_: Throwable) {
        emptyList()
    }

    @Synchronized
    fun start() {
        if (started) return
        val am = audio ?: return
        try {
            started = true
            am.registerAudioDeviceCallback(deviceCallback, handler)
            deviceCallbackRegistered = true
            val filter = IntentFilter(AudioManager.ACTION_AUDIO_BECOMING_NOISY)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(noisyReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                ContextCompat.registerReceiver(context, noisyReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
            }
            receiverRegistered = true
        } catch (t: Throwable) {
            started = false
            handler.removeCallbacksAndMessages(null)
            if (deviceCallbackRegistered) {
                try {
                    am.unregisterAudioDeviceCallback(deviceCallback)
                } catch (_: Throwable) {}
                deviceCallbackRegistered = false
            }
            receiverRegistered = false
            throw t
        }
    }

    @Synchronized
    fun stop() {
        started = false
        handler.removeCallbacksAndMessages(null)
        if (deviceCallbackRegistered) {
            deviceCallbackRegistered = false
            try {
                audio?.unregisterAudioDeviceCallback(deviceCallback)
            } catch (_: Throwable) {}
        }
        if (receiverRegistered) {
            receiverRegistered = false
            try {
                context.unregisterReceiver(noisyReceiver)
            } catch (_: Throwable) {}
        }
    }
}
