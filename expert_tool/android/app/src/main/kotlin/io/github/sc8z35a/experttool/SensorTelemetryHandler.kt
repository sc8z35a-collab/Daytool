package io.github.sc8z35a.experttool

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.EventChannel
import kotlin.math.sqrt

class SensorTelemetryHandler(context: Context) : EventChannel.StreamHandler, SensorEventListener {

    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val mainHandler = Handler(Looper.getMainLooper())
    private var sink: EventChannel.EventSink? = null

    private val lastAccel = FloatArray(3)
    private val lastMag = FloatArray(3)
    private var hasAccel = false
    private var hasMag = false
    private var lastEmitMs = 0L

    private val latestReadings = LinkedHashMap<String, Map<String, Any>>()

    fun listSensors(): List<Map<String, Any>> {
        return sensorManager.getSensorList(Sensor.TYPE_ALL).map { s ->
            mapOf(
                "name" to s.name,
                "vendor" to s.vendor,
                "type" to s.type,
                "typeLabel" to sensorTypeLabel(s.type),
                "maxRange" to s.maximumRange.toDouble(),
                "resolution" to s.resolution.toDouble(),
                "powerMa" to s.power.toDouble(),
                "minDelayUs" to s.minDelay,
                "isWakeUp" to s.isWakeUpSensor,
            )
        }
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        sink = events
        latestReadings.clear()
        hasAccel = false
        hasMag = false
        val targets = listOf(
            Sensor.TYPE_ACCELEROMETER,
            Sensor.TYPE_GYROSCOPE,
            Sensor.TYPE_MAGNETIC_FIELD,
            Sensor.TYPE_PRESSURE,
            Sensor.TYPE_LIGHT,
            Sensor.TYPE_PROXIMITY,
            Sensor.TYPE_GRAVITY,
            Sensor.TYPE_LINEAR_ACCELERATION,
        )
        for (type in targets) {
            sensorManager.getDefaultSensor(type)?.let { sensor ->
                sensorManager.registerListener(this, sensor, SensorManager.SENSOR_DELAY_UI)
            }
        }
    }

    override fun onCancel(arguments: Any?) {
        sink = null
        try {
            sensorManager.unregisterListener(this)
        } catch (_: Throwable) {}
    }

    fun dispose() {
        onCancel(null)
    }

    override fun onSensorChanged(event: SensorEvent) {
        val values = event.values
        when (event.sensor.type) {
            Sensor.TYPE_ACCELEROMETER -> {
                System.arraycopy(values, 0, lastAccel, 0, minOf(3, values.size))
                hasAccel = true
                val mag = sqrt(values[0] * values[0] + values[1] * values[1] + values[2] * values[2]).toDouble()
                latestReadings["accel"] = mapOf(
                    "x" to values[0].toDouble(),
                    "y" to values[1].toDouble(),
                    "z" to values[2].toDouble(),
                    "magnitude" to mag,
                )
            }
            Sensor.TYPE_GYROSCOPE -> {
                val mag = sqrt(values[0] * values[0] + values[1] * values[1] + values[2] * values[2]).toDouble()
                latestReadings["gyro"] = mapOf(
                    "x" to values[0].toDouble(),
                    "y" to values[1].toDouble(),
                    "z" to values[2].toDouble(),
                    "magnitude" to mag,
                )
            }
            Sensor.TYPE_MAGNETIC_FIELD -> {
                System.arraycopy(values, 0, lastMag, 0, minOf(3, values.size))
                hasMag = true
                val mag = sqrt(values[0] * values[0] + values[1] * values[1] + values[2] * values[2]).toDouble()
                latestReadings["mag"] = mapOf(
                    "x" to values[0].toDouble(),
                    "y" to values[1].toDouble(),
                    "z" to values[2].toDouble(),
                    "magnitude" to mag,
                )
            }
            Sensor.TYPE_PRESSURE -> {
                val hpa = values[0].toDouble()
                val altitudeM = SensorManager.getAltitude(SensorManager.PRESSURE_STANDARD_ATMOSPHERE, values[0]).toDouble()
                latestReadings["pressure"] = mapOf("hPa" to hpa, "altitudeM" to altitudeM)
            }
            Sensor.TYPE_LIGHT -> {
                latestReadings["light"] = mapOf("lux" to values[0].toDouble())
            }
            Sensor.TYPE_PROXIMITY -> {
                latestReadings["proximity"] = mapOf("cm" to values[0].toDouble())
            }
            Sensor.TYPE_GRAVITY -> {
                latestReadings["gravity"] = mapOf(
                    "x" to values[0].toDouble(),
                    "y" to values[1].toDouble(),
                    "z" to values[2].toDouble(),
                )
            }
            Sensor.TYPE_LINEAR_ACCELERATION -> {
                latestReadings["linearAccel"] = mapOf(
                    "x" to values[0].toDouble(),
                    "y" to values[1].toDouble(),
                    "z" to values[2].toDouble(),
                )
            }
        }

        if (hasAccel && hasMag) {
            val r = FloatArray(9)
            val i = FloatArray(9)
            if (SensorManager.getRotationMatrix(r, i, lastAccel, lastMag)) {
                val orient = FloatArray(3)
                SensorManager.getOrientation(r, orient)
                val azimuthDeg = ((Math.toDegrees(orient[0].toDouble()) + 360.0) % 360.0)
                val pitchDeg = Math.toDegrees(orient[1].toDouble())
                val rollDeg = Math.toDegrees(orient[2].toDouble())
                latestReadings["orientation"] = mapOf(
                    "azimuthDeg" to azimuthDeg,
                    "pitchDeg" to pitchDeg,
                    "rollDeg" to rollDeg,
                )
            }
        }

        val now = System.currentTimeMillis()
        if (now - lastEmitMs >= 50L) {
            lastEmitMs = now
            val snapshot = LinkedHashMap<String, Any>(latestReadings)
            snapshot["timestampMs"] = now
            mainHandler.post {
                try {
                    sink?.success(snapshot)
                } catch (_: Throwable) {}
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit

    private fun sensorTypeLabel(type: Int): String = when (type) {
        Sensor.TYPE_ACCELEROMETER -> "Accelerometer"
        Sensor.TYPE_MAGNETIC_FIELD -> "Magnetometer"
        Sensor.TYPE_GYROSCOPE -> "Gyroscope"
        Sensor.TYPE_LIGHT -> "Ambient Light"
        Sensor.TYPE_PRESSURE -> "Barometer"
        Sensor.TYPE_PROXIMITY -> "Proximity"
        Sensor.TYPE_GRAVITY -> "Gravity"
        Sensor.TYPE_LINEAR_ACCELERATION -> "Linear Acceleration"
        Sensor.TYPE_ROTATION_VECTOR -> "Rotation Vector"
        Sensor.TYPE_RELATIVE_HUMIDITY -> "Humidity"
        Sensor.TYPE_AMBIENT_TEMPERATURE -> "Ambient Temp"
        Sensor.TYPE_STEP_COUNTER -> "Step Counter"
        Sensor.TYPE_STEP_DETECTOR -> "Step Detector"
        Sensor.TYPE_GAME_ROTATION_VECTOR -> "Game Rotation Vector"
        Sensor.TYPE_GEOMAGNETIC_ROTATION_VECTOR -> "Geomagnetic Rotation"
        else -> "Type-$type"
    }
}
