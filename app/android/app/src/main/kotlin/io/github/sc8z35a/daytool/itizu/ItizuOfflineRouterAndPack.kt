package io.github.sc8z35a.daytool.itizu

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.PriorityQueue
import java.util.zip.ZipInputStream
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/**
 * Q22:A + Q38:A: Pure-Kotlin offline bicycle routing engine supporting BRouter-style
 * safe paved-priority vs gravel-tolerant profiles (zero native .so, zero CI auth token).
 *
 * Strictly forbids motorways, motorroads, private ways, ferries, steps, and bicycle=no.
 */
enum class ItizuBicycleProfile(val id: String) {
    PAVED("paved"),
    GRAVEL("gravel");

    companion object {
        fun fromId(raw: String?): ItizuBicycleProfile =
            if (raw == "gravel") GRAVEL else PAVED
    }
}

data class ItizuRoadNode(
    val id: Int,
    val lat: Double,
    val lon: Double,
    val elevationM: Double,
)

data class ItizuRoadEdge(
    val fromId: Int,
    val toId: Int,
    val highway: String,
    val surface: String,
    val bicycleAllowed: Boolean,
    val motorroad: Boolean,
    val isFerry: Boolean,
)

data class ItizuComputedRoute(
    val points: List<ItizuHmmMapMatcher.LatLon>,
    val totalDistanceM: Double,
    val elevationGainM: Double,
    val elevationLossM: Double,
    val profile: ItizuBicycleProfile,
    val engineMode: String, // "OSM_OFFLINE_GRAPH" or "AICHI_CORRIDOR_FALLBACK"
)

object ItizuOfflineBicycleRouter {
    private val FORBIDDEN_HIGHWAYS = setOf("motorway", "motorway_link", "steps")
    private val UNPAVED_SURFACES = setOf("unpaved", "gravel", "dirt", "earth", "ground", "mud", "sand")
    private const val MAX_GRAPH_FILE_BYTES = 64L * 1024L * 1024L // 64 MiB

    /**
     * Evaluates BRouter-aligned bicycle traversal cost factor (`null` means strictly forbidden).
     */
    fun edgeCostFactor(edge: ItizuRoadEdge, profile: ItizuBicycleProfile): Double? {
        if (!edge.bicycleAllowed || edge.motorroad || edge.isFerry) return null
        val hw = edge.highway.trim().lowercase(java.util.Locale.US)
        if (hw in FORBIDDEN_HIGHWAYS) return null
        val isUnpaved = edge.surface.trim().lowercase(java.util.Locale.US) in UNPAVED_SURFACES

        return when (profile) {
            ItizuBicycleProfile.PAVED -> when (hw) {
                "cycleway" -> 1.0
                "tertiary", "tertiary_link", "unclassified", "residential" -> if (isUnpaved) 3.2 else 1.15
                "secondary", "secondary_link" -> if (isUnpaved) 3.5 else 1.35
                "primary", "primary_link" -> 1.85
                "trunk", "trunk_link" -> 4.5
                "track" -> if (isUnpaved) 4.2 else 1.6
                else -> 2.6
            }
            ItizuBicycleProfile.GRAVEL -> when (hw) {
                "cycleway" -> 1.0
                "tertiary", "tertiary_link", "unclassified", "residential" -> 1.1
                "track" -> if (isUnpaved) 1.45 else 1.25
                "secondary", "secondary_link" -> 1.4
                "primary", "primary_link" -> 2.0
                "trunk", "trunk_link" -> 4.5
                else -> 1.9
            }
        }
    }

    /**
     * A* shortest bicycle path over an offline OSM road graph loaded from the verified Aichi pack.
     * Incorporates Karney geodesic heuristic and uphill climb cost penalty.
     */
    fun routeOnGraph(
        nodes: Map<Int, ItizuRoadNode>,
        edges: List<ItizuRoadEdge>,
        startLat: Double,
        startLon: Double,
        goalLat: Double,
        goalLon: Double,
        profile: ItizuBicycleProfile,
    ): ItizuComputedRoute? {
        if (nodes.size < 2 || edges.isEmpty()) return null
        if (!startLat.isFinite() || !startLon.isFinite() || !goalLat.isFinite() || !goalLon.isFinite()) return null
        val startNode = nearestNode(nodes.values, startLat, startLon) ?: return null
        val goalNode = nearestNode(nodes.values, goalLat, goalLon) ?: return null

        val adj = HashMap<Int, MutableList<Pair<Int, ItizuRoadEdge>>>()
        for (e in edges) {
            adj.getOrPut(e.fromId) { mutableListOf() }.add(e.toId to e)
            adj.getOrPut(e.toId) { mutableListOf() }.add(e.fromId to e)
        }

        val uphillPenalty = if (profile == ItizuBicycleProfile.PAVED) 24.0 else 16.0
        val gScore = HashMap<Int, Double>().apply { put(startNode.id, 0.0) }
        val cameFrom = HashMap<Int, Int>()
        val open = PriorityQueue<Pair<Int, Double>>(compareBy { it.second })
        open.add(startNode.id to ItizuGeodesic.inverse(startNode.lat, startNode.lon, goalNode.lat, goalNode.lon).distanceMeters)

        val closed = HashSet<Int>()
        while (open.isNotEmpty()) {
            val (curId, _) = open.poll() ?: break
            if (curId == goalNode.id) {
                return reconstruct(nodes, cameFrom, goalNode.id, profile)
            }
            if (!closed.add(curId)) continue
            val curNode = nodes[curId] ?: continue
            val curG = gScore[curId] ?: continue

            for ((nextId, edge) in adj[curId].orEmpty()) {
                if (nextId in closed) continue
                val factor = edgeCostFactor(edge, profile) ?: continue
                val nextNode = nodes[nextId] ?: continue
                val segDist = ItizuGeodesic.inverse(curNode.lat, curNode.lon, nextNode.lat, nextNode.lon).distanceMeters
                val climb = max(0.0, nextNode.elevationM - curNode.elevationM)
                val tentativeG = curG + segDist * factor + climb * uphillPenalty
                if (tentativeG < (gScore[nextId] ?: Double.MAX_VALUE)) {
                    cameFrom[nextId] = curId
                    gScore[nextId] = tentativeG
                    val h = ItizuGeodesic.inverse(nextNode.lat, nextNode.lon, goalNode.lat, goalNode.lon).distanceMeters
                    open.add(nextId to (tentativeG + h))
                }
            }
        }
        return null
    }

    private fun nearestNode(nodes: Collection<ItizuRoadNode>, lat: Double, lon: Double): ItizuRoadNode? {
        var best: ItizuRoadNode? = null
        var bestD = Double.MAX_VALUE
        for (n in nodes) {
            val d = ItizuGeodesic.inverse(lat, lon, n.lat, n.lon).distanceMeters
            if (d < bestD) {
                bestD = d
                best = n
            }
        }
        return best
    }

    private fun reconstruct(
        nodes: Map<Int, ItizuRoadNode>,
        cameFrom: Map<Int, Int>,
        goalId: Int,
        profile: ItizuBicycleProfile,
    ): ItizuComputedRoute {
        val rev = mutableListOf<ItizuRoadNode>()
        val seen = HashSet<Int>()
        var cur: Int? = goalId
        while (cur != null && seen.add(cur)) {
            nodes[cur]?.let { rev.add(it) }
            cur = cameFrom[cur]
        }
        rev.reverse()
        var dist = 0.0
        var gain = 0.0
        var loss = 0.0
        for (i in 0 until rev.size - 1) {
            dist += ItizuGeodesic.inverse(rev[i].lat, rev[i].lon, rev[i + 1].lat, rev[i + 1].lon).distanceMeters
            val dh = rev[i + 1].elevationM - rev[i].elevationM
            if (dh > 0.0) gain += dh else loss += -dh
        }
        return ItizuComputedRoute(
            points = rev.map { ItizuHmmMapMatcher.LatLon(it.lat, it.lon) },
            totalDistanceM = dist,
            elevationGainM = gain,
            elevationLossM = loss,
            profile = profile,
            engineMode = "OSM_OFFLINE_GRAPH",
        )
    }

    /**
     * Loads a lightweight offline graph JSON (`aichi_graph_v1.json`) from the verified pack directory.
     */
    fun loadGraphFromFile(file: File): Pair<Map<Int, ItizuRoadNode>, List<ItizuRoadEdge>>? {
        if (!file.isFile || file.length() > MAX_GRAPH_FILE_BYTES) return null
        return try {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val nodesArr = root.optJSONArray("nodes") ?: return null
            val edgesArr = root.optJSONArray("edges") ?: return null
            val nodes = HashMap<Int, ItizuRoadNode>(nodesArr.length())
            for (i in 0 until nodesArr.length()) {
                val n = nodesArr.getJSONObject(i)
                val lat = n.getDouble("lat")
                val lon = n.getDouble("lon")
                val elev = n.optDouble("elev", 0.0)
                if (!lat.isFinite() || !lon.isFinite()) continue
                val node = ItizuRoadNode(
                    id = n.getInt("id"),
                    lat = lat,
                    lon = lon,
                    elevationM = if (elev.isFinite()) elev else 0.0,
                )
                nodes[node.id] = node
            }
            val edges = ArrayList<ItizuRoadEdge>(edgesArr.length())
            for (i in 0 until edgesArr.length()) {
                val e = edgesArr.getJSONObject(i)
                edges.add(
                    ItizuRoadEdge(
                        fromId = e.getInt("from"),
                        toId = e.getInt("to"),
                        highway = e.optString("highway", "tertiary"),
                        surface = e.optString("surface", "paved"),
                        bicycleAllowed = e.optBoolean("bicycleAllowed", true),
                        motorroad = e.optBoolean("motorroad", false),
                        isFerry = e.optBoolean("isFerry", false),
                    ),
                )
            }
            nodes to edges
        } catch (_: Throwable) {
            null
        }
    }

    /**
     * Deterministic corridor guide fallback when an offline pack does not yet include dense road
     * edges for the exact start-to-target segment (explicitly labeled `AICHI_CORRIDOR_FALLBACK`).
     */
    fun buildCorridorFallback(
        startLat: Double,
        startLon: Double,
        targetLat: Double,
        targetLon: Double,
        targetElevationM: Double,
        profile: ItizuBicycleProfile,
    ): ItizuComputedRoute {
        val geo = ItizuGeodesic.inverse(startLat, startLon, targetLat, targetLon)
        val steps = max(8, min(40, (geo.distanceMeters / 1200.0).toInt()))
        val pts = ArrayList<ItizuHmmMapMatcher.LatLon>(steps + 1)
        for (i in 0..steps) {
            val t = i.toDouble() / steps.toDouble()
            pts.add(
                ItizuHmmMapMatcher.LatLon(
                    lat = startLat + t * (targetLat - startLat),
                    lon = startLon + t * (targetLon - startLon),
                ),
            )
        }
        val detourFactor = if (profile == ItizuBicycleProfile.PAVED) 1.28 else 1.20
        return ItizuComputedRoute(
            points = pts,
            totalDistanceM = geo.distanceMeters * detourFactor,
            elevationGainM = max(0.0, if (targetElevationM.isFinite()) targetElevationM else 0.0),
            elevationLossM = 0.0,
            profile = profile,
            engineMode = "AICHI_CORRIDOR_FALLBACK",
        )
    }
}

/**
 * Q16:A + Secua Z2 L14: Fail-Close Ed25519 signature + SHA-256 + Zip-Slip offline pack verifier.
 */
object ItizuOfflinePackVerifier {
    const val MAX_ENTRIES = 64
    const val MAX_TOTAL_BYTES = 1024L * 1024L * 1024L // 1 GiB
    private const val MAX_MANIFEST_BYTES = 4L * 1024L * 1024L // 4 MiB
    private val ED25519_X509_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    data class VerifiedPackResult(
        val packId: String,
        val packVersion: String,
        val osmSnapshotDate: String,
        val attribution: String,
        val fileCount: Int,
        val totalBytes: Long,
    )

    fun validateSafeRelativePath(rawName: String): String {
        require(
            rawName.isNotEmpty() &&
                !rawName.startsWith("/") &&
                !rawName.contains("\\") &&
                rawName.none { it.code < 0x20 || it.code == 0x7F },
        ) {
            "Unsafe pack path: $rawName"
        }
        val parts = rawName.split("/")
        require(parts.none { it.isEmpty() || it == "." || it == ".." }) {
            "Path traversal rejected: $rawName"
        }
        return parts.joinToString("/")
    }

    fun verifyEd25519Signature(message: ByteArray, signature64: ByteArray, rawPubKeyHex: String): Boolean {
        if (signature64.size != 64 || rawPubKeyHex.length != 64) return false
        return try {
            val rawPub = rawPubKeyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val x509 = ED25519_X509_PREFIX + rawPub
            val pubKey = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(x509))
            Signature.getInstance("Ed25519").run {
                initVerify(pubKey)
                update(message)
                verify(signature64)
            }
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Streams a ZIP archive into [stagingDir], verifies Ed25519 manifest signature & per-file
     * SHA-256 against [pinnedPubKeyHex], rejects Zip-Slip / extra unsigned entries, and atomically
     * swaps into [activeDir].
     */
    fun verifyAndExtractZip(
        zipStream: InputStream,
        stagingDir: File,
        activeDir: File,
        pinnedPubKeyHex: String,
    ): VerifiedPackResult {
        stagingDir.deleteRecursively()
        stagingDir.mkdirs()

        val canonicalStaging = stagingDir.canonicalFile
        val stagingPrefix = if (canonicalStaging.path.endsWith(File.separator)) {
            canonicalStaging.path
        } else {
            canonicalStaging.path + File.separator
        }
        try {
            val extracted = HashMap<String, Pair<Long, String>>() // path -> (size, sha256)
            var entryCount = 0
            var totalBytes = 0L

            ZipInputStream(zipStream).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    if (!entry.isDirectory) {
                        entryCount++
                        require(entryCount <= MAX_ENTRIES) { "Too many entries in offline pack" }
                        val safeRel = validateSafeRelativePath(entry.name)
                        require(safeRel !in extracted) { "Duplicate pack entry: $safeRel" }

                        val dest = File(canonicalStaging, safeRel).canonicalFile
                        require(dest.path.startsWith(stagingPrefix)) {
                            "Zip-Slip traversal blocked: $safeRel"
                        }
                        dest.parentFile?.mkdirs()

                        val md = MessageDigest.getInstance("SHA-256")
                        var entrySize = 0L
                        dest.outputStream().use { out ->
                            val buf = ByteArray(16 * 1024)
                            while (true) {
                                val n = zis.read(buf)
                                if (n <= 0) break
                                entrySize += n
                                totalBytes += n
                                require(totalBytes <= MAX_TOTAL_BYTES) { "Offline pack size bomb rejected" }
                                md.update(buf, 0, n)
                                out.write(buf, 0, n)
                            }
                            out.fd.sync()
                        }
                        val sha = md.digest().joinToString("") { "%02x".format(it) }
                        extracted[safeRel] = entrySize to sha
                    }
                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }

            val manifestFile = File(canonicalStaging, "pack_manifest.json")
            val sigFile = File(canonicalStaging, "pack_manifest.sig")
            require(manifestFile.isFile && sigFile.isFile) { "Offline pack missing manifest or signature" }
            require(manifestFile.length() in 2L..MAX_MANIFEST_BYTES) { "Offline pack manifest size out of bounds" }
            require(sigFile.length() == 64L) { "Offline pack signature length invalid" }

            val manifestBytes = manifestFile.readBytes()
            val sigBytes = sigFile.readBytes()
            require(verifyEd25519Signature(manifestBytes, sigBytes, pinnedPubKeyHex)) {
                "Ed25519 offline pack signature verification failed"
            }

            val manifest = JSONObject(String(manifestBytes, Charsets.UTF_8))
            val filesArr = manifest.getJSONArray("files")
            val expectedSet = HashSet<String>().apply {
                add("pack_manifest.json")
                add("pack_manifest.sig")
            }
            var verifiedPayloadBytes = 0L
            for (i in 0 until filesArr.length()) {
                val item = filesArr.getJSONObject(i)
                val safePath = validateSafeRelativePath(item.getString("path"))
                val expectedSize = item.getLong("sizeBytes")
                val expectedSha = item.getString("sha256").trim().lowercase(java.util.Locale.US)
                expectedSet.add(safePath)
                val actual = extracted[safePath] ?: error("Manifest entry missing in archive: $safePath")
                require(actual.first == expectedSize) { "Size mismatch for $safePath" }
                require(
                    MessageDigest.isEqual(
                        actual.second.toByteArray(Charsets.US_ASCII),
                        expectedSha.toByteArray(Charsets.US_ASCII),
                    ),
                ) { "SHA-256 mismatch for $safePath" }
                verifiedPayloadBytes += actual.first
            }
            val extra = extracted.keys - expectedSet
            require(extra.isEmpty()) { "Unsigned extra files rejected: $extra" }

            // Atomic swap into active directory with rollback on activation failure
            activeDir.parentFile?.mkdirs()
            val backupDir = File(activeDir.parentFile, "${activeDir.name}.${System.nanoTime()}.old")
            backupDir.deleteRecursively()
            val hadExisting = activeDir.exists()
            if (hadExisting) {
                require(activeDir.renameTo(backupDir)) { "Failed to back up existing offline pack" }
            }
            if (!canonicalStaging.renameTo(activeDir)) {
                if (hadExisting) backupDir.renameTo(activeDir)
                throw IllegalStateException("Failed to activate verified offline pack")
            }
            backupDir.deleteRecursively()

            val license = manifest.optJSONObject("license")
            return VerifiedPackResult(
                packId = manifest.optString("packId", "aichi_offline_pack"),
                packVersion = manifest.optString("packVersion", "unknown"),
                osmSnapshotDate = manifest.optString("osmSnapshotDate", ""),
                attribution = license?.optString("attribution", "© OpenStreetMap contributors")
                    ?: "© OpenStreetMap contributors",
                fileCount = filesArr.length(),
                totalBytes = verifiedPayloadBytes,
            )
        } catch (t: Throwable) {
            runCatching { canonicalStaging.deleteRecursively() }
            throw t
        }
    }
}

/**
 * Q15:A + Q18:A: Privacy-preserving GPX 1.1 / CSV / JSON exporter with default 500m start-point trim.
 */
object ItizuPrivacyExporter {
    const val DEFAULT_START_PRIVACY_TRIM_M = 500.0

    data class TrackSample(
        val timestampUtcMs: Long,
        val lat: Double,
        val lon: Double,
        val elevationM: Double,
        val cumulativeDistanceM: Double,
    )

    fun trimStartZone(
        points: List<TrackSample>,
        trimMeters: Double = DEFAULT_START_PRIVACY_TRIM_M,
    ): List<TrackSample> {
        val safeTrim = if (trimMeters.isFinite()) trimMeters else DEFAULT_START_PRIVACY_TRIM_M
        if (safeTrim <= 0.0 || points.isEmpty()) return points
        return points.filter { it.cumulativeDistanceM.isFinite() && it.cumulativeDistanceM >= safeTrim }
    }

    private fun escapeXml(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&apos;")
                else -> if (ch == '\t' || ch == '\n' || ch == '\r' || ch.code >= 0x20) sb.append(ch)
            }
        }
        return sb.toString()
    }

    fun toGpx11(
        trackName: String,
        points: List<TrackSample>,
        applyPrivacyTrim: Boolean = true,
        trimMeters: Double = DEFAULT_START_PRIVACY_TRIM_M,
    ): String {
        val safeTrim = if (trimMeters.isFinite() && trimMeters >= 0.0) trimMeters else DEFAULT_START_PRIVACY_TRIM_M
        val kept = if (applyPrivacyTrim) trimStartZone(points, safeTrim) else points
        val escaped = escapeXml(trackName)
        val safeTrimInt = safeTrim.toInt()
        val sb = StringBuilder()
        sb.appendLine("""<?xml version="1.0" encoding="UTF-8"?>""")
        sb.appendLine("""<gpx version="1.1" creator="DAYTOOL Country Itizu" xmlns="http://www.topografix.com/GPX/1/1">""")
        sb.appendLine("  <metadata>")
        sb.appendLine("    <name>$escaped</name>")
        if (applyPrivacyTrim) {
            sb.appendLine("    <desc>Start privacy mask applied (${safeTrimInt}m trimmed)</desc>")
        }
        sb.appendLine("  </metadata>")
        sb.appendLine("  <trk>")
        sb.appendLine("    <name>$escaped</name>")
        sb.appendLine("    <trkseg>")
        val isoFmt = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", java.util.Locale.US).apply {
            timeZone = java.util.TimeZone.getTimeZone("UTC")
        }
        for (p in kept) {
            if (!p.lat.isFinite() || !p.lon.isFinite() || p.lat !in -90.0..90.0 || p.lon !in -180.0..180.0) continue
            val ele = if (p.elevationM.isFinite()) p.elevationM else 0.0
            val iso = isoFmt.format(java.util.Date(p.timestampUtcMs))
            val latStr = java.lang.String.format(java.util.Locale.US, "%.6f", p.lat)
            val lonStr = java.lang.String.format(java.util.Locale.US, "%.6f", p.lon)
            val eleStr = java.lang.String.format(java.util.Locale.US, "%.1f", ele)
            sb.appendLine("""      <trkpt lat="$latStr" lon="$lonStr">""")
            sb.appendLine("""        <ele>$eleStr</ele>""")
            sb.appendLine("""        <time>$iso</time>""")
            sb.appendLine("      </trkpt>")
        }
        sb.appendLine("    </trkseg>")
        sb.appendLine("  </trk>")
        sb.appendLine("</gpx>")
        return sb.toString()
    }
}
