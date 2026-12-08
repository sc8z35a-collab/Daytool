package io.github.sc8z35a.experttool

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import java.util.Random
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.PI
import kotlin.math.ln
import kotlin.math.pow
import kotlin.math.sin

/**
 * Real-time 48 kHz 16-bit stereo PCM audio function generator backed by Android AudioTrack.
 * Supports Sine, Square, Triangle, Sawtooth, White Noise, Pink Noise (Voss-McCartney / Kellet),
 * and logarithmic frequency sweep with click-free live frequency/gain/pan/phase-invert updates.
 */
class SignalGeneratorEngine {

    companion object {
        const val SAMPLE_RATE = 48000
        private const val FRAMES_PER_CHUNK = 1024
    }

    private val running = AtomicBoolean(false)
    @Volatile private var waveform: String = "sine"
    @Volatile private var frequencyHz: Double = 440.0
    @Volatile private var gainDb: Double = -12.0
    @Volatile private var pan: Double = 0.0 // -1.0 (L) .. +1.0 (R)
    @Volatile private var invertRightPhase: Boolean = false
    @Volatile private var sweepStartHz: Double = 100.0
    @Volatile private var sweepEndHz: Double = 4000.0
    @Volatile private var sweepDurationSec: Double = 5.0

    private var workerThread: Thread? = null

    fun start(
        waveform: String,
        frequencyHz: Double,
        gainDb: Double,
        pan: Double,
        invertRightPhase: Boolean,
        sweepStartHz: Double,
        sweepEndHz: Double,
        sweepDurationSec: Double,
    ) {
        update(waveform, frequencyHz, gainDb, pan, invertRightPhase, sweepStartHz, sweepEndHz, sweepDurationSec)
        if (!running.compareAndSet(false, true)) return

        val thread = Thread({ renderLoop() }, "expert-signal-gen").apply {
            priority = Thread.MAX_PRIORITY
            start()
        }
        workerThread = thread
    }

    fun update(
        waveform: String,
        frequencyHz: Double,
        gainDb: Double,
        pan: Double,
        invertRightPhase: Boolean,
        sweepStartHz: Double,
        sweepEndHz: Double,
        sweepDurationSec: Double,
    ) {
        this.waveform = waveform
        this.frequencyHz = frequencyHz.coerceIn(20.0, 20000.0)
        this.gainDb = gainDb.coerceIn(-60.0, 0.0)
        this.pan = pan.coerceIn(-1.0, 1.0)
        this.invertRightPhase = invertRightPhase
        this.sweepStartHz = sweepStartHz.coerceIn(20.0, 20000.0)
        this.sweepEndHz = sweepEndHz.coerceIn(20.0, 20000.0)
        this.sweepDurationSec = sweepDurationSec.coerceIn(0.5, 60.0)
    }

    fun stop() {
        running.set(false)
        workerThread?.let { t ->
            try {
                t.join(400L)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        workerThread = null
    }

    fun status(): Map<String, Any> = mapOf(
        "running" to running.get(),
        "sampleRate" to SAMPLE_RATE,
        "waveform" to waveform,
        "frequencyHz" to frequencyHz,
        "gainDb" to gainDb,
        "pan" to pan,
        "invertRightPhase" to invertRightPhase,
    )

    private fun renderLoop() {
        val minBuf = AudioTrack.getMinBufferSize(
            SAMPLE_RATE,
            AudioFormat.CHANNEL_OUT_STEREO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(FRAMES_PER_CHUNK * 4)

        val track = AudioTrack.Builder()
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                    .build(),
            )
            .setAudioFormat(
                AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(SAMPLE_RATE)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                    .build(),
            )
            .setBufferSizeInBytes(minBuf * 2)
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()

        val pcm = ShortArray(FRAMES_PER_CHUNK * 2)
        val rng = Random()
        var phase = 0.0
        var smoothGain = 0.0
        var smoothFreq = frequencyHz
        var sweepElapsed = 0.0

        // Paul Kellet pink noise filter state
        var b0 = 0.0
        var b1 = 0.0
        var b2 = 0.0
        var b3 = 0.0
        var b4 = 0.0
        var b5 = 0.0
        var b6 = 0.0

        try {
            track.play()
            while (running.get()) {
                val targetGain = 10.0.pow(gainDb / 20.0).coerceIn(0.0, 1.0)
                val targetFreq = frequencyHz
                val wf = waveform
                val p = pan
                val invR = invertRightPhase
                val leftPan = ((1.0 - p) * 0.5).coerceIn(0.0, 1.0)
                val rightPan = ((1.0 + p) * 0.5).coerceIn(0.0, 1.0)
                // Equal-power stereo pan
                val leftScale = kotlin.math.sqrt(leftPan * 2.0).coerceAtMost(1.0)
                val rightScale = kotlin.math.sqrt(rightPan * 2.0).coerceAtMost(1.0)

                val fStart = sweepStartHz
                val fEnd = sweepEndHz
                val dur = sweepDurationSec
                val logRatio = ln((fEnd / fStart).coerceAtLeast(1e-6))

                for (i in 0 until FRAMES_PER_CHUNK) {
                    smoothGain += (targetGain - smoothGain) * 0.005
                    val instFreq = if (wf == "sweep") {
                        sweepElapsed += 1.0 / SAMPLE_RATE
                        if (sweepElapsed >= dur) sweepElapsed -= dur
                        val frac = (sweepElapsed / dur).coerceIn(0.0, 1.0)
                        fStart * kotlin.math.exp(logRatio * frac)
                    } else {
                        smoothFreq += (targetFreq - smoothFreq) * 0.005
                        smoothFreq
                    }

                    val sample: Double = when (wf) {
                        "square" -> if (phase < 0.5) 1.0 else -1.0
                        "triangle" -> 4.0 * kotlin.math.abs(phase - 0.5) - 1.0
                        "sawtooth" -> 2.0 * phase - 1.0
                        "white_noise" -> rng.nextDouble() * 2.0 - 1.0
                        "pink_noise" -> {
                            val w = rng.nextDouble() * 2.0 - 1.0
                            b0 = 0.99886 * b0 + w * 0.0555179
                            b1 = 0.99332 * b1 + w * 0.0750759
                            b2 = 0.96900 * b2 + w * 0.1538520
                            b3 = 0.86650 * b3 + w * 0.3104856
                            b4 = 0.55000 * b4 + w * 0.5329522
                            b5 = -0.7616 * b5 - w * 0.0168980
                            val pink = (b0 + b1 + b2 + b3 + b4 + b5 + b6 + w * 0.5362) * 0.11
                            b6 = w * 0.115926
                            pink.coerceIn(-1.0, 1.0)
                        }
                        else -> sin(2.0 * PI * phase)
                    }

                    phase += instFreq / SAMPLE_RATE
                    if (phase >= 1.0) phase -= 1.0

                    val base = sample * smoothGain
                    val lVal = (base * leftScale * 32767.0).toInt().coerceIn(-32767, 32767).toShort()
                    val rSign = if (invR) -1.0 else 1.0
                    val rVal = (base * rightScale * rSign * 32767.0).toInt().coerceIn(-32767, 32767).toShort()
                    pcm[i * 2] = lVal
                    pcm[i * 2 + 1] = rVal
                }
                track.write(pcm, 0, pcm.size)
            }
        } catch (_: Throwable) {
            // AudioTrack stop/release handled in finally
        } finally {
            running.set(false)
            try {
                track.pause()
                track.flush()
                track.stop()
            } catch (_: Throwable) {}
            try {
                track.release()
            } catch (_: Throwable) {}
        }
    }
}
