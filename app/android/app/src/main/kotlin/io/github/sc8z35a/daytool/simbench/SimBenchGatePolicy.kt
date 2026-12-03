package io.github.sc8z35a.daytool.simbench

import java.security.MessageDigest
import java.util.ArrayDeque

/**
 * Pure JVM-testable security, quality-tier, thermal-downgrade, memory-cap,
 * and 30-preset policy core for **SimBench v1.0** (`docs/SIMBENCH_SPEC_V1_JA.md`).
 *
 * Zero Android framework imports so JUnit tests verify every invariant on host JVM.
 */
object SimBenchGatePolicy {

    const val MIN_RELEASE_SDK_INT = 36 // Android 16 (POCO F7 / HyperOS 3+)
    const val SOFT_RAM_BYTES = 448L * 1024L * 1024L
    const val HARD_RAM_BYTES = 512L * 1024L * 1024L

    const val MAX_BLUEPRINT_JSON_BYTES = 2 * 1024 * 1024 // 2 MiB
    const val MAX_JSON_NESTING_DEPTH = 24
    const val SESSION_NONCE_TTL_MS = 15_000L

    enum class QualityTier(
        val code: Int,
        val id: String,
        val targetFps: Int,
        val labelJa: String,
        val summaryJa: String,
        val renderScale: Float,
        val msaaSamples: Int,
        val maxBodies: Int,
        val substeps: Int,
        val maxParticles: Int,
        val rcCascades: Int,
        val maxAudioVoices: Int,
    ) {
        CINEMA_ULTRA_24(
            code = 0,
            id = "cinema_ultra_24",
            targetFps = 24,
            labelJa = "24 Hz 最高画質 (Cinema Ultra)",
            summaryJa = "画質最優先・1.5× SSAA + 4× MSAA・6段 2D GI・RGB分光・65,536粒子",
            renderScale = 1.50f,
            msaaSamples = 4,
            maxBodies = 2048,
            substeps = 8,
            maxParticles = 65536,
            rcCascades = 6,
            maxAudioVoices = 16,
        ),
        STUDIO_HIGH_30(
            code = 1,
            id = "studio_high_30",
            targetFps = 30,
            labelJa = "30 Hz 高画質 (Studio High)",
            summaryJa = "画質優先・1.0× + 4× MSAA・5段 2D GI・スネル屈折・40,960粒子",
            renderScale = 1.00f,
            msaaSamples = 4,
            maxBodies = 1536,
            substeps = 6,
            maxParticles = 40960,
            rcCascades = 5,
            maxAudioVoices = 12,
        ),
        BALANCED_60(
            code = 2,
            id = "balanced_60",
            targetFps = 60,
            labelJa = "60 Hz FPS優先 (Balanced)",
            summaryJa = "フレームレート優先・0.85×・4段 2D GI・16,384粒子",
            renderScale = 0.85f,
            msaaSamples = 1,
            maxBodies = 1024,
            substeps = 4,
            maxParticles = 16384,
            rcCascades = 4,
            maxAudioVoices = 8,
        ),
        FLUID_120(
            code = 3,
            id = "fluid_120",
            targetFps = 120,
            labelJa = "120 Hz FPS最優先 (Fluid)",
            summaryJa = "フレームレート最優先・0.75×・GI OFF・8,192粒子・低遅延タッチ",
            renderScale = 0.75f,
            msaaSamples = 1,
            maxBodies = 512,
            substeps = 2,
            maxParticles = 8192,
            rcCascades = 0,
            maxAudioVoices = 6,
        );

        companion object {
            fun fromId(id: String?): QualityTier =
                entries.firstOrNull { it.id == id } ?: BALANCED_60

            fun fromCode(code: Int): QualityTier =
                entries.firstOrNull { it.code == code } ?: BALANCED_60
        }
    }

    data class EffectiveTierResolution(
        val requested: QualityTier,
        val effective: QualityTier,
        val targetFps: Int,
        val renderScale: Float,
        val rcCascades: Int,
        val maxParticles: Int,
        val downgraded: Boolean,
        val reasonCode: String,
    )

    /**
     * `Q26:A` Thermal Headroom automatic downgrade policy matching `cpp/sim_core/src/core/sim_types.hpp`.
     * `thermalStatus`: 0=NONE, 1=LIGHT, 2=MODERATE, 3=SEVERE, 4+=CRITICAL/EMERGENCY.
     */
    fun resolveEffectiveTier(requested: QualityTier, thermalStatus: Int): EffectiveTierResolution {
        return when {
            thermalStatus >= 3 -> EffectiveTierResolution(
                requested = requested,
                effective = QualityTier.STUDIO_HIGH_30,
                targetFps = 30,
                renderScale = 0.75f,
                rcCascades = 0,
                maxParticles = QualityTier.STUDIO_HIGH_30.maxParticles / 2,
                downgraded = true,
                reasonCode = "THERMAL_SEVERE_30HZ_LIGHT",
            )
            thermalStatus == 2 -> {
                val eff = if (requested == QualityTier.FLUID_120) QualityTier.BALANCED_60 else requested
                val cascades = if (eff == QualityTier.BALANCED_60 && requested == QualityTier.FLUID_120) {
                    3
                } else {
                    (eff.rcCascades - 1).coerceAtLeast(0)
                }
                EffectiveTierResolution(
                    requested = requested,
                    effective = eff,
                    targetFps = eff.targetFps,
                    renderScale = minOf(eff.renderScale, 0.85f),
                    rcCascades = cascades,
                    maxParticles = eff.maxParticles,
                    downgraded = true,
                    reasonCode = "THERMAL_MODERATE_STEPDOWN",
                )
            }
            else -> EffectiveTierResolution(
                requested = requested,
                effective = requested,
                targetFps = requested.targetFps,
                renderScale = requested.renderScale,
                rcCascades = requested.rcCascades,
                maxParticles = requested.maxParticles,
                downgraded = false,
                reasonCode = "THERMAL_OK",
            )
        }
    }

    data class GateVerdict(
        val allowed: Boolean,
        val reasons: List<String>,
    )

    fun evaluateEnvironmentGate(
        sdkInt: Int,
        is64Bit: Boolean,
        trustTier: String,
        deviceSecure: Boolean,
        debugBuild: Boolean,
    ): GateVerdict {
        val reasons = mutableListOf<String>()
        if (!debugBuild && sdkInt < MIN_RELEASE_SDK_INT) {
            reasons += "REQUIRES_ANDROID_16_API_36"
        }
        if (!is64Bit) {
            reasons += "REQUIRES_64BIT_ABI"
        }
        val normalizedTier = trustTier.trim().lowercase(java.util.Locale.ROOT)
        if (normalizedTier == "tier_d") {
            reasons += "SECUA_Z2_TIER_D_LOCKDOWN"
        } else if (normalizedTier != "tier_a" && normalizedTier != "tier_b" && normalizedTier != "tier_c") {
            reasons += "SECUA_Z2_UNKNOWN_TIER"
        }
        if (!debugBuild && !deviceSecure) {
            reasons += "DEVICE_CREDENTIAL_REQUIRED"
        }
        return GateVerdict(allowed = reasons.isEmpty(), reasons = reasons)
    }

    data class MemoryCheck(
        val withinHardCap: Boolean,
        val softWarning: Boolean,
    )

    fun evaluateMemoryBudget(usedBytes: Long): MemoryCheck {
        // Negative byte counts indicate signed integer overflow or corrupted telemetry; fail closed.
        if (usedBytes < 0L) {
            return MemoryCheck(withinHardCap = false, softWarning = true)
        }
        return MemoryCheck(
            withinHardCap = usedBytes <= HARD_RAM_BYTES,
            softWarning = usedBytes >= SOFT_RAM_BYTES,
        )
    }

    data class QuarantineInspection(
        val valid: Boolean,
        val sha256Hex: String,
        val sizeBytes: Int,
        val errorCode: String,
    )

    /**
     * Pure-JVM blueprint pre-quarantine validator (defense-in-depth alongside Rust `sim_codec`).
     * Enforces size <= 2 MiB, zero NUL bytes, valid UTF-8, JSON nesting depth <= 24,
     * and rejects literal `NaN` / `Infinity` tokens or embedded `<script>` / SPIR-V injection keys.
     */
    fun inspectQuarantineBlueprint(rawBytes: ByteArray): QuarantineInspection {
        val sha = sha256Hex(rawBytes)
        if (rawBytes.isEmpty()) {
            return QuarantineInspection(false, sha, 0, "EMPTY_BLUEPRINT")
        }
        if (rawBytes.size > MAX_BLUEPRINT_JSON_BYTES) {
            return QuarantineInspection(false, sha, rawBytes.size, "BLUEPRINT_EXCEEDS_2MIB")
        }
        for (b in rawBytes) {
            if (b.toInt() == 0) {
                return QuarantineInspection(false, sha, rawBytes.size, "NUL_BYTE_REJECTED")
            }
        }
        val text = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(rawBytes))
                .toString()
        } catch (_: Exception) {
            return QuarantineInspection(false, sha, rawBytes.size, "INVALID_UTF8")
        }
        val trimmed = text.trim()
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
            return QuarantineInspection(false, sha, rawBytes.size, "ROOT_MUST_BE_JSON_OBJECT")
        }

        val stack = CharArray(MAX_JSON_NESTING_DEPTH)
        var depth = 0
        var rootClosed = false
        var inString = false
        var escaped = false
        val bareToken = StringBuilder()
        fun isForbiddenBareToken(): Boolean {
            if (bareToken.isEmpty()) return false
            val tok = bareToken.toString()
            bareToken.setLength(0)
            return tok.equals("NaN", ignoreCase = true) || tok.equals("Infinity", ignoreCase = true)
        }
        for (ch in trimmed) {
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    inString = false
                } else if (ch.code < 0x20) {
                    return QuarantineInspection(false, sha, rawBytes.size, "UNESCAPED_CONTROL_CHAR")
                }
                continue
            }
            if (rootClosed) {
                if (!ch.isWhitespace()) {
                    return QuarantineInspection(false, sha, rawBytes.size, "TRAILING_JSON_CONTENT")
                }
                continue
            }
            if (ch.isLetter()) {
                bareToken.append(ch)
            } else if (isForbiddenBareToken()) {
                return QuarantineInspection(false, sha, rawBytes.size, "NON_FINITE_NUMBER_FORBIDDEN")
            }
            when (ch) {
                '"' -> inString = true
                '{', '[' -> {
                    if (depth >= MAX_JSON_NESTING_DEPTH) {
                        return QuarantineInspection(false, sha, rawBytes.size, "JSON_DEPTH_EXCEEDED_24")
                    }
                    stack[depth] = if (ch == '{') '}' else ']'
                    depth += 1
                }
                '}', ']' -> {
                    if (depth <= 0 || stack[depth - 1] != ch) {
                        return QuarantineInspection(false, sha, rawBytes.size, "UNBALANCED_JSON")
                    }
                    depth -= 1
                    if (depth == 0) {
                        rootClosed = true
                    }
                }
            }
        }
        if (isForbiddenBareToken()) {
            return QuarantineInspection(false, sha, rawBytes.size, "NON_FINITE_NUMBER_FORBIDDEN")
        }
        if (depth != 0 || inString || !rootClosed) {
            return QuarantineInspection(false, sha, rawBytes.size, "TRUNCATED_JSON")
        }
        if (trimmed.contains("<script", ignoreCase = true)) {
            return QuarantineInspection(false, sha, rawBytes.size, "EMBEDDED_SCRIPT_FORBIDDEN")
        }
        if (trimmed.contains("glsl", ignoreCase = true) || trimmed.contains("spirv", ignoreCase = true)) {
            return QuarantineInspection(false, sha, rawBytes.size, "CUSTOM_SHADER_FORBIDDEN")
        }
        return QuarantineInspection(true, sha, rawBytes.size, "")
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format(java.util.Locale.ROOT, "%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun isLowerHexChar(ch: Char): Boolean =
        (ch in '0'..'9') || (ch in 'a'..'f')

    fun constantTimeSha256Equals(a: String, b: String): Boolean {
        val la = a.trim().lowercase(java.util.Locale.ROOT)
        val lb = b.trim().lowercase(java.util.Locale.ROOT)
        if (la.length != 64 || lb.length != 64) return false
        var diff = 0
        var invalidHex = 0
        for (i in 0 until 64) {
            val ca = la[i]
            val cb = lb[i]
            if (!isLowerHexChar(ca) || !isLowerHexChar(cb)) {
                invalidHex = 1
            }
            diff = diff or (ca.code xor cb.code)
        }
        return diff == 0 && invalidHex == 0
    }

    private val DIAG_CODE_SANITIZE_REGEX = Regex("[^A-Za-z0-9_:-]")
    private val DIAG_DETAIL_SANITIZE_REGEX = Regex("[^A-Za-z0-9_.:,=/-]")

    data class DiagEntry(
        val timestampMs: Long,
        val code: String,
        val detail: String,
    ) {
        fun toMap(): Map<String, Any> = mapOf(
            "timestampMs" to timestampMs,
            "code" to code,
            "detail" to detail,
        )
    }

    /** Zero-PII 256-entry ring buffer for SimBench operational diagnostics. */
    class ZeroPiiDiagBuffer(maxEntries: Int = 256) {
        private val safeMaxEntries = maxEntries.coerceAtLeast(1)
        private val deque = ArrayDeque<DiagEntry>(safeMaxEntries)

        @Synchronized
        fun record(code: String, detail: String = "") {
            val safeCode = code.replace(DIAG_CODE_SANITIZE_REGEX, "_").take(48)
            val safeDetail = detail.replace(DIAG_DETAIL_SANITIZE_REGEX, "_").take(96)
            while (deque.size >= safeMaxEntries) {
                deque.removeFirst()
            }
            deque.addLast(DiagEntry(System.currentTimeMillis(), safeCode, safeDetail))
        }

        @Synchronized
        fun snapshot(): List<DiagEntry> = deque.toList()

        @Synchronized
        fun clear() = deque.clear()
    }

    data class PresetInfo(
        val id: String,
        val category: String,
        val titleJa: String,
        val subtitleJa: String,
        val defaultTier: QualityTier,
        val optoThermal: Boolean,
        val modalAudio: Boolean,
    ) {
        fun toMap(): Map<String, Any> = mapOf(
            "id" to id,
            "category" to category,
            "titleJa" to titleJa,
            "subtitleJa" to subtitleJa,
            "defaultTierId" to defaultTier.id,
            "optoThermal" to optoThermal,
            "modalAudio" to modalAudio,
        )
    }

    val BUILTIN_PRESETS: List<PresetInfo> = listOf(
        // 1. Mechanics (6)
        PresetInfo("mech_planetary_gears", "mechanics", "遊星歯車機構", "モータ駆動の噛み合い剛体ギア", QualityTier.BALANCED_60, false, true),
        PresetInfo("mech_trebuchet_castle", "mechanics", "投石機と城壁破壊", "破断インパルス付き石積みの破壊実験", QualityTier.STUDIO_HIGH_30, false, true),
        PresetInfo("mech_newtons_cradle", "mechanics", "ニュートンのゆりかご", "120 Hz 高反発弾性衝突とモーダル金属音", QualityTier.FLUID_120, false, true),
        PresetInfo("mech_suspension_bridge", "mechanics", "懸垂橋の荷重破断", "可破断ジョイントの張力破壊テスト", QualityTier.STUDIO_HIGH_30, false, true),
        PresetInfo("mech_piston_engine", "mechanics", "ピストン内燃機関", "直動ピストン＋熱膨張連成クランク", QualityTier.BALANCED_60, true, true),
        PresetInfo("mech_rube_goldberg", "mechanics", "連鎖ピタゴラ装置", "複数剛体・ジョイントの連鎖機構", QualityTier.BALANCED_60, false, true),
        // 2. Fluid & Phase-Change (6)
        PresetInfo("fluid_dam_turbine", "fluid", "ダム決壊と水車", "大量流体と回転水車の双方向連成", QualityTier.CINEMA_ULTRA_24, false, true),
        PresetInfo("fluid_density_layers", "fluid", "油・水・水銀の密度層", "比重差による3相多層流体分離", QualityTier.STUDIO_HIGH_30, false, true),
        PresetInfo("fluid_lava_geyser", "fluid", "溶岩冷却と蒸気間欠泉", "高温溶岩＋水接触による蒸気爆発と固化", QualityTier.CINEMA_ULTRA_24, true, true),
        PresetInfo("fluid_hydraulic_press", "fluid", "パスカルの油圧プレス", "密閉流体圧と剛体ピストン圧縮", QualityTier.BALANCED_60, false, true),
        PresetInfo("fluid_tsunami_breakwater", "fluid", "津波防波堤試験", "高エネルギー波浪と堤防荷重評価", QualityTier.STUDIO_HIGH_30, false, true),
        PresetInfo("fluid_viscosity_drop", "fluid", "高粘性液 vs 水の落下", "粘性係数差の視覚・速度比較", QualityTier.BALANCED_60, false, true),
        // 3. Optics & 2D GI (6)
        PresetInfo("opt_prism_dispersion", "optics", "プリズム白色光分光", "コーシーRGB 3波長分光＋6段 Radiance Cascades", QualityTier.CINEMA_ULTRA_24, false, false),
        PresetInfo("opt_convex_lens_focus", "optics", "凸レンズ焦点と結像", "スネルの法則屈折と集光熱スポット", QualityTier.CINEMA_ULTRA_24, true, false),
        PresetInfo("opt_fiber_waveguide", "optics", "光ファイバー全反射", "臨界角を超える全反射導波路", QualityTier.STUDIO_HIGH_30, false, false),
        PresetInfo("opt_mirror_maze_gi", "optics", "鏡面迷路と 2D GI", "多段反射レーザー＋間接照明 GI", QualityTier.CINEMA_ULTRA_24, false, false),
        PresetInfo("opt_underwater_caustics", "optics", "水中レンズ屈折と集光", "水面・ガラス屈折によるコースティクス", QualityTier.CINEMA_ULTRA_24, true, true),
        PresetInfo("opt_neon_volumetric_cave", "optics", "ネオン洞窟ボリューム光", "HDR ACES トーンマップ＋多色 GI 散乱", QualityTier.CINEMA_ULTRA_24, false, false),
        // 4. Coupled Multiphysics (6)
        PresetInfo("cpl_solar_steam_turbine", "coupled", "案A：集光炉＋蒸気タービン", "レーザー集光→沸騰蒸気→タービン回転の閉ループ", QualityTier.CINEMA_ULTRA_24, true, true),
        PresetInfo("cpl_melting_ice_lens", "coupled", "案A：氷レンズの自己融解", "光エネルギー吸収で氷レンズが融け焦点が変化", QualityTier.CINEMA_ULTRA_24, true, true),
        PresetInfo("cpl_steam_locomotive", "coupled", "蒸気ボイラーとピストン", "熱源沸騰による蒸気圧シリンダ駆動", QualityTier.STUDIO_HIGH_30, true, true),
        PresetInfo("cpl_fluid_jet_rocket", "coupled", "流体ジェット推進", "高圧噴射反力と剛体推進ロケット", QualityTier.BALANCED_60, true, true),
        PresetInfo("cpl_glass_tank_shatter", "coupled", "破壊ガラス水槽と光屈折", "水槽破壊・流出・レーザー屈折変化の同時発生", QualityTier.CINEMA_ULTRA_24, true, true),
        PresetInfo("cpl_volcano_chain", "coupled", "火山噴火と落石・溶岩連鎖", "溶岩発光 GI＋落石モーダル音響＋熱伝導", QualityTier.CINEMA_ULTRA_24, true, true),
        // 5. STEM Quantitative (6)
        PresetInfo("stem_friction_slope", "stem", "斜面摩擦とエネルギー保存", "位置・運動エネルギー定量計測", QualityTier.FLUID_120, false, true),
        PresetInfo("stem_double_pendulum", "stem", "単振り子 vs 二重振り子カオス", "初期値鋭敏性とエネルギー軌跡比較", QualityTier.FLUID_120, false, true),
        PresetInfo("stem_drag_trajectory", "stem", "空気抗力と放物運動", "抗力あり／なし放物線の比較検証", QualityTier.FLUID_120, false, true),
        PresetInfo("stem_coupled_springs", "stem", "連成ばね共振", "ばね定数・減衰と固有振動数観察", QualityTier.FLUID_120, false, true),
        PresetInfo("stem_momentum_elastic", "stem", "運動量保存と反発係数", "完全弾性衝突の運動量保存検証", QualityTier.FLUID_120, false, true),
        PresetInfo("stem_thermal_conduction", "stem", "材質別熱伝導比較バー", "光学加熱による熱拡散速度の比較", QualityTier.BALANCED_60, true, false),
    )

    fun isKnownPresetId(id: String?): Boolean =
        id != null && BUILTIN_PRESETS.any { it.id == id }
}
