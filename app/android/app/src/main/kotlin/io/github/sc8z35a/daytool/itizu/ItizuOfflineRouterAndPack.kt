package io.github.sc8z35a.daytool.itizu

import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.math.BigInteger
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Locale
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
    private const val MAX_GRAPH_NODES = 100_000
    private const val MAX_GRAPH_EDGES = 300_000
    private const val MAX_ASTAR_EXPANSIONS = 100_000

    private fun wrapLonDelta(dLon: Double): Double {
        if (!dLon.isFinite()) return 0.0
        var x = (dLon + 180.0) % 360.0
        if (x < 0.0) x += 360.0
        return x - 180.0
    }

    /**
     * Evaluates BRouter-aligned bicycle traversal cost factor (`null` means strictly forbidden).
     */
    fun edgeCostFactor(edge: ItizuRoadEdge, profile: ItizuBicycleProfile): Double? {
        if (!edge.bicycleAllowed || edge.motorroad || edge.isFerry) return null
        val hw = edge.highway.trim().lowercase(Locale.ROOT)
        if (hw in FORBIDDEN_HIGHWAYS) return null
        val isUnpaved = edge.surface.trim().lowercase(Locale.ROOT) in UNPAVED_SURFACES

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
        if (startLat !in -90.0..90.0 || startLon !in -180.0..180.0 || goalLat !in -90.0..90.0 || goalLon !in -180.0..180.0) {
            return null
        }

        // Build bike-legal adjacency first so nearestNode never snaps onto isolated/motorway-only nodes.
        val adj = HashMap<Int, MutableList<Pair<Int, Double>>>()
        for (e in edges) {
            if (e.fromId == e.toId) continue
            if (e.fromId !in nodes || e.toId !in nodes) continue
            val factor = edgeCostFactor(e, profile) ?: continue
            adj.getOrPut(e.fromId) { mutableListOf() }.add(e.toId to factor)
            adj.getOrPut(e.toId) { mutableListOf() }.add(e.fromId to factor)
        }
        if (adj.size < 2) return null

        val reachableNodes = adj.keys.mapNotNull { nodes[it] }
        val startNode = nearestNode(reachableNodes, startLat, startLon) ?: return null
        val goalNode = nearestNode(reachableNodes, goalLat, goalLon) ?: return null

        val uphillPenalty = if (profile == ItizuBicycleProfile.PAVED) 24.0 else 16.0
        val gScore = HashMap<Int, Double>().apply { put(startNode.id, 0.0) }
        val cameFrom = HashMap<Int, Int>()
        val open = PriorityQueue<Pair<Int, Double>>(compareBy { it.second })
        open.add(startNode.id to ItizuGeodesic.inverse(startNode.lat, startNode.lon, goalNode.lat, goalNode.lon).distanceMeters)

        val closed = HashSet<Int>()
        var expansions = 0
        while (open.isNotEmpty()) {
            val (curId, _) = open.poll() ?: break
            if (curId == goalNode.id) {
                return reconstruct(nodes, cameFrom, goalNode.id, profile)
            }
            if (!closed.add(curId)) continue
            expansions++
            if (expansions > MAX_ASTAR_EXPANSIONS) return null
            val curNode = nodes[curId] ?: continue
            val curG = gScore[curId] ?: continue

            for ((nextId, factor) in adj[curId].orEmpty()) {
                if (nextId in closed) continue
                val nextNode = nodes[nextId] ?: continue
                val segDist = ItizuGeodesic.inverse(curNode.lat, curNode.lon, nextNode.lat, nextNode.lon).distanceMeters
                if (!segDist.isFinite()) continue
                val climb = if (nextNode.elevationM.isFinite() && curNode.elevationM.isFinite()) {
                    max(0.0, nextNode.elevationM - curNode.elevationM)
                } else {
                    0.0
                }
                val tentativeG = curG + segDist * factor + climb * uphillPenalty
                if (tentativeG.isFinite() && tentativeG < (gScore[nextId] ?: Double.MAX_VALUE)) {
                    cameFrom[nextId] = curId
                    gScore[nextId] = tentativeG
                    val h = ItizuGeodesic.inverse(nextNode.lat, nextNode.lon, goalNode.lat, goalNode.lon).distanceMeters
                    if (h.isFinite()) {
                        open.add(nextId to (tentativeG + h))
                    }
                }
            }
        }
        return null
    }

    private fun nearestNode(nodes: Collection<ItizuRoadNode>, lat: Double, lon: Double): ItizuRoadNode? {
        var best: ItizuRoadNode? = null
        var bestD = Double.MAX_VALUE
        for (n in nodes) {
            if (!n.lat.isFinite() || !n.lon.isFinite() || n.lat !in -90.0..90.0 || n.lon !in -180.0..180.0) continue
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
            val seg = ItizuGeodesic.inverse(rev[i].lat, rev[i].lon, rev[i + 1].lat, rev[i + 1].lon).distanceMeters
            if (seg.isFinite()) dist += seg
            val dh = rev[i + 1].elevationM - rev[i].elevationM
            if (dh.isFinite()) {
                if (dh > 0.0) gain += dh else loss += -dh
            }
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && Files.isSymbolicLink(file.toPath())) return null
        return try {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            val nodesArr = root.optJSONArray("nodes") ?: return null
            val edgesArr = root.optJSONArray("edges") ?: return null
            if (nodesArr.length() > MAX_GRAPH_NODES || edgesArr.length() > MAX_GRAPH_EDGES) return null
            val nodes = HashMap<Int, ItizuRoadNode>(nodesArr.length())
            for (i in 0 until nodesArr.length()) {
                val n = nodesArr.getJSONObject(i)
                val lat = n.getDouble("lat")
                val lon = n.getDouble("lon")
                val elev = n.optDouble("elev", 0.0)
                if (!lat.isFinite() || !lon.isFinite() || lat !in -90.0..90.0 || lon !in -180.0..180.0) continue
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
        } catch (_: Exception) {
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
        val safeStartLat = if (startLat.isFinite()) startLat.coerceIn(-90.0, 90.0) else 35.1709
        val safeStartLon = if (startLon.isFinite()) wrapLonDelta(startLon) else 136.8815
        val safeTargetLat = if (targetLat.isFinite()) targetLat.coerceIn(-90.0, 90.0) else 35.0912
        val safeTargetLon = if (targetLon.isFinite()) wrapLonDelta(targetLon) else 137.5582
        val geo = ItizuGeodesic.inverse(safeStartLat, safeStartLon, safeTargetLat, safeTargetLon)
        val rawDist = if (geo.distanceMeters.isFinite() && geo.distanceMeters < Double.MAX_VALUE / 4.0) {
            geo.distanceMeters
        } else {
            0.0
        }
        val steps = max(8, min(40, (rawDist / 1200.0).toInt()))
        val dLon = wrapLonDelta(safeTargetLon - safeStartLon)
        val pts = ArrayList<ItizuHmmMapMatcher.LatLon>(steps + 1)
        for (i in 0..steps) {
            val t = i.toDouble() / steps.toDouble()
            pts.add(
                ItizuHmmMapMatcher.LatLon(
                    lat = (safeStartLat + t * (safeTargetLat - safeStartLat)).coerceIn(-90.0, 90.0),
                    lon = wrapLonDelta(safeStartLon + t * dLon),
                ),
            )
        }
        val detourFactor = if (profile == ItizuBicycleProfile.PAVED) 1.28 else 1.20
        return ItizuComputedRoute(
            points = pts,
            totalDistanceM = rawDist * detourFactor,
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
    private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}$")
    private val ED25519_X509_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    // RFC 8032 pure-Kotlin Ed25519 verification fallback for Android API 24–32 (pre-JCA Ed25519).
    private val ED_P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val ED_L = BigInteger.ONE.shiftLeft(252).add(BigInteger("27742317777372353535851937790883648493"))
    private val ED_D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(ED_P)).mod(ED_P)
    private val ED_I = BigInteger.valueOf(2).modPow(ED_P.subtract(BigInteger.ONE).shiftRight(2), ED_P)
    private val ED_BY = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(ED_P)).mod(ED_P)
    private val ED_BX = recoverEdX(ED_BY, 0)!!

    private data class ExtPoint(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)

    private fun bytesLeToBigInt(bytes: ByteArray): BigInteger {
        val be = ByteArray(bytes.size)
        for (i in bytes.indices) be[i] = bytes[bytes.size - 1 - i]
        return BigInteger(1, be)
    }

    private fun recoverEdX(y: BigInteger, signBit: Int): BigInteger? {
        if (y >= ED_P) return null
        val y2 = y.multiply(y).mod(ED_P)
        val num = y2.subtract(BigInteger.ONE).mod(ED_P)
        val den = ED_D.multiply(y2).add(BigInteger.ONE).mod(ED_P)
        val x2 = num.multiply(den.modInverse(ED_P)).mod(ED_P)
        if (x2 == BigInteger.ZERO) {
            return if (signBit != 0) null else BigInteger.ZERO
        }
        var x = x2.modPow(ED_P.add(BigInteger.valueOf(3)).shiftRight(3), ED_P)
        if (x.multiply(x).subtract(x2).mod(ED_P) != BigInteger.ZERO) {
            x = x.multiply(ED_I).mod(ED_P)
        }
        if (x.multiply(x).subtract(x2).mod(ED_P) != BigInteger.ZERO) return null
        if (x.testBit(0) != (signBit != 0)) {
            x = ED_P.subtract(x)
        }
        return x
    }

    private fun decodeEdPoint(encoded: ByteArray): ExtPoint? {
        if (encoded.size != 32) return null
        val copy = encoded.copyOf()
        val signBit = (copy[31].toInt() ushr 7) and 1
        copy[31] = (copy[31].toInt() and 0x7F).toByte()
        val y = bytesLeToBigInt(copy)
        val x = recoverEdX(y, signBit) ?: return null
        return ExtPoint(x, y, BigInteger.ONE, x.multiply(y).mod(ED_P))
    }

    private fun edAdd(p: ExtPoint, q: ExtPoint): ExtPoint {
        val two = BigInteger.valueOf(2)
        val a = p.y.subtract(p.x).multiply(q.y.subtract(q.x)).mod(ED_P)
        val b = p.y.add(p.x).multiply(q.y.add(q.x)).mod(ED_P)
        val c = two.multiply(p.t).multiply(q.t).multiply(ED_D).mod(ED_P)
        val d = two.multiply(p.z).multiply(q.z).mod(ED_P)
        val e = b.subtract(a).mod(ED_P)
        val f = d.subtract(c).mod(ED_P)
        val g = d.add(c).mod(ED_P)
        val h = b.add(a).mod(ED_P)
        return ExtPoint(
            x = e.multiply(f).mod(ED_P),
            y = g.multiply(h).mod(ED_P),
            z = f.multiply(g).mod(ED_P),
            t = e.multiply(h).mod(ED_P),
        )
    }

    private fun edScalarMul(point: ExtPoint, scalar: BigInteger): ExtPoint {
        var acc = ExtPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
        var addend = point
        var k = scalar
        while (k > BigInteger.ZERO) {
            if (k.testBit(0)) acc = edAdd(acc, addend)
            addend = edAdd(addend, addend)
            k = k.shiftRight(1)
        }
        return acc
    }

    private fun edPointsEqual(p: ExtPoint, q: ExtPoint): Boolean {
        val xEq = p.x.multiply(q.z).subtract(q.x.multiply(p.z)).mod(ED_P) == BigInteger.ZERO
        val yEq = p.y.multiply(q.z).subtract(q.y.multiply(p.z)).mod(ED_P) == BigInteger.ZERO
        return xEq && yEq
    }

    internal fun verifyEd25519PureKotlin(message: ByteArray, signature64: ByteArray, rawPub32: ByteArray): Boolean {
        if (signature64.size != 64 || rawPub32.size != 32) return false
        val rBytes = signature64.copyOfRange(0, 32)
        val sBytes = signature64.copyOfRange(32, 64)
        val s = bytesLeToBigInt(sBytes)
        if (s >= ED_L) return false
        val aPoint = decodeEdPoint(rawPub32) ?: return false
        val rPoint = decodeEdPoint(rBytes) ?: return false
        val md = MessageDigest.getInstance("SHA-512")
        md.update(rBytes)
        md.update(rawPub32)
        md.update(message)
        val h = bytesLeToBigInt(md.digest()).mod(ED_L)
        val base = ExtPoint(ED_BX, ED_BY, BigInteger.ONE, ED_BX.multiply(ED_BY).mod(ED_P))
        val lhs = edScalarMul(base, s)
        val rhs = edAdd(rPoint, edScalarMul(aPoint, h))
        return edPointsEqual(lhs, rhs)
    }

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
        if (signature64.size != 64 || !HEX_64_REGEX.matches(rawPubKeyHex)) return false
        val rawPub = ByteArray(32) { i ->
            rawPubKeyHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return try {
            val x509 = ED25519_X509_PREFIX + rawPub
            val pubKey = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(x509))
            Signature.getInstance("Ed25519").run {
                initVerify(pubKey)
                update(message)
                verify(signature64)
            }
        } catch (_: NoSuchAlgorithmException) {
            try {
                verifyEd25519PureKotlin(message, signature64, rawPub)
            } catch (_: Exception) {
                false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun fsyncDirBestEffort(dir: File?) {
        if (dir == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        runCatching {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            require(!Files.isSymbolicLink(stagingDir.toPath())) { "Staging path must not be a symlink" }
            require(!Files.isSymbolicLink(activeDir.toPath())) { "Active pack path must not be a symlink" }
        }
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
            var fileEntryCount = 0
            var totalZipEntryCount = 0
            var totalBytes = 0L

            ZipInputStream(zipStream).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    totalZipEntryCount++
                    require(totalZipEntryCount <= MAX_ENTRIES * 2) { "Too many ZIP entries in offline pack" }
                    if (entry.isDirectory) {
                        val trimmed = entry.name.trimEnd('/')
                        if (trimmed.isNotEmpty()) {
                            validateSafeRelativePath(trimmed)
                        }
                    } else {
                        fileEntryCount++
                        require(fileEntryCount <= MAX_ENTRIES) { "Too many entries in offline pack" }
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
                                if (n < 0) break
                                if (n == 0) continue
                                entrySize += n
                                totalBytes += n
                                require(totalBytes <= MAX_TOTAL_BYTES) { "Offline pack size bomb rejected" }
                                md.update(buf, 0, n)
                                out.write(buf, 0, n)
                            }
                            out.fd.sync()
                        }
                        val sha = md.digest().joinToString("") { "%02x".format(Locale.ROOT, it) }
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
                require(expectedSet.add(safePath)) { "Duplicate or reserved manifest entry rejected: $safePath" }
                val expectedSize = item.getLong("sizeBytes")
                val expectedSha = item.getString("sha256").trim().lowercase(Locale.ROOT)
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

            // Sweep stale backup directories before atomic swap
            val parent = activeDir.parentFile
            parent?.mkdirs()
            parent?.listFiles()?.forEach { child ->
                if (child.name.startsWith("${activeDir.name}.") && child.name.endsWith(".old")) {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || !Files.isSymbolicLink(child.toPath())) {
                        runCatching { child.deleteRecursively() }
                    }
                }
            }

            // Atomic swap into active directory with rollback on activation failure
            val backupDir = File(parent, "${activeDir.name}.${System.nanoTime()}.old")
            backupDir.deleteRecursively()
            val hadExisting = activeDir.exists()
            if (hadExisting) {
                require(activeDir.renameTo(backupDir)) { "Failed to back up existing offline pack" }
            }
            if (!canonicalStaging.renameTo(activeDir)) {
                if (hadExisting) backupDir.renameTo(activeDir)
                throw IllegalStateException("Failed to activate verified offline pack")
            }
            fsyncDirBestEffort(parent)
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
        val start = points.firstOrNull {
            it.lat.isFinite() && it.lon.isFinite() &&
                it.lat in -90.0..90.0 && it.lon in -180.0..180.0 &&
                it.cumulativeDistanceM.isFinite()
        } ?: return emptyList()
        val enforceHomeRadius = start.cumulativeDistanceM < safeTrim
        return points.filter { p ->
            if (!p.cumulativeDistanceM.isFinite() || !p.lat.isFinite() || !p.lon.isFinite()) return@filter false
            if (p.lat !in -90.0..90.0 || p.lon !in -180.0..180.0) return@filter false
            if (p.cumulativeDistanceM < safeTrim) return@filter false
            if (enforceHomeRadius) {
                val geoDist = ItizuGeodesic.inverse(start.lat, start.lon, p.lat, p.lon).distanceMeters
                geoDist.isFinite() && geoDist >= safeTrim
            } else {
                true
            }
        }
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
        if (applyPrivacyTrim && safeTrim > 0.0) {
            sb.appendLine("    <desc>Start privacy mask applied (${safeTrimInt}m trimmed)</desc>")
        }
        sb.appendLine("  </metadata>")
        sb.appendLine("  <trk>")
        sb.appendLine("    <name>$escaped</name>")
        sb.appendLine("    <trkseg>")
        val isoFmt = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = java.util.TimeZone.getTimeZone("UTC")
        }
        for (p in kept) {
            if (!p.lat.isFinite() || !p.lon.isFinite() || p.lat !in -90.0..90.0 || p.lon !in -180.0..180.0) continue
            val ele = if (p.elevationM.isFinite()) p.elevationM else 0.0
            val iso = isoFmt.format(java.util.Date(p.timestampUtcMs))
            val latStr = java.lang.String.format(Locale.US, "%.6f", p.lat)
            val lonStr = java.lang.String.format(Locale.US, "%.6f", p.lon)
            val eleStr = java.lang.String.format(Locale.US, "%.1f", ele)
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
