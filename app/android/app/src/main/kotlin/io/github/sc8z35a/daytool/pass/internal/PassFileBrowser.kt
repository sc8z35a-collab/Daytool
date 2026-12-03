package io.github.sc8z35a.daytool.pass.internal

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.storage.StorageManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import java.io.File
import java.io.IOException
import java.util.Locale

/**
 * Path rules of the PASS file browser (pure, unit-tested): every path is resolved with
 * `canonicalPath` (symlinks followed, `..` removed) and must stay inside one of the
 * allowed volume roots, no deeper than [MAX_DEPTH]; `Android/data` and `Android/obb` are
 * never listed.
 */
object PathPolicy {
    const val MAX_DEPTH = 32

    fun isWithin(root: String, candidate: String): Boolean {
        val r = root.trimEnd('/')
        if (r.isEmpty()) return false
        val c = candidate.trimEnd('/')
        if (c.isEmpty()) return false
        return c == r || c.startsWith("$r/")
    }

    fun depth(root: String, candidate: String): Int {
        if (!isWithin(root, candidate)) return Int.MAX_VALUE
        return candidate.trimEnd('/').removePrefix(root.trimEnd('/')).split('/').count { it.isNotEmpty() }
    }

    fun isForbidden(root: String, candidate: String): Boolean {
        val r = root.trimEnd('/')
        if (r.isEmpty()) return true
        val rel = candidate.trimEnd('/').removePrefix(r).trimStart('/').lowercase(Locale.ROOT)
        return rel == "android/data" || rel.startsWith("android/data/") ||
            rel == "android/obb" || rel.startsWith("android/obb/")
    }

    /** Returns the root that contains [canonical], or null when it is outside every root. */
    fun allowedRoot(roots: List<String>, canonical: String): String? =
        roots.firstOrNull { isWithin(it, canonical) }
            ?.takeIf { !isForbidden(it, canonical) && depth(it, canonical) <= MAX_DEPTH }

    /** `name.ext`, `name (1).ext`, `name (2).ext`... (new files only, never overwrite). */
    fun numberedName(name: String, n: Int): String {
        if (n <= 0) return name
        val dot = name.lastIndexOf('.')
        return if (dot > 0 && name.length - dot <= 10) {
            "${name.substring(0, dot)} ($n)${name.substring(dot)}"
        } else {
            "$name ($n)"
        }
    }

    private val KIND_BY_EXT = mapOf(
        "jpg" to "jpeg", "jpeg" to "jpeg", "png" to "png", "mp4" to "mp4", "m4v" to "mp4",
        "mov" to "mov", "txt" to "text", "md" to "text", "markdown" to "text",
        "json" to "json", "bpass26" to "capsule",
    )

    fun kindByExtension(name: String): String? = KIND_BY_EXT[name.substringAfterLast('.', "").lowercase(Locale.ROOT)]

    /** Checks the first bytes against the type the extension claims. */
    fun magicMatches(kind: String, head: ByteArray): Boolean = when (kind) {
        "jpeg" -> head.size >= 3 && head[0] == 0xFF.toByte() && head[1] == 0xD8.toByte() && head[2] == 0xFF.toByte()
        "png" -> head.size >= 8 && head.copyOfRange(0, 8).contentEquals(
            byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A),
        )
        "mp4", "mov" -> head.size >= 8 && String(head.copyOfRange(4, 8), Charsets.ISO_8859_1) in
            setOf("ftyp", "moov", "mdat", "wide", "free", "skip", "pnot")
        "capsule" -> head.size >= 8 && String(head.copyOfRange(0, 8), Charsets.ISO_8859_1) == "BPASS26C"
        "text", "json" -> !head.contains(0)
        else -> false
    }
}

/**
 * Read-only browser of shared storage for Bucket PASS 2026 (no SAF picker, so no pause →
 * lock and no "recent files" history). It lists, filters and reads; it never deletes,
 * moves or renames. Decrypted exports only ever create new numbered files.
 */
class PassFileBrowser(private val context: Context) {

    data class Volume(val path: String, val label: String, val primary: Boolean, val removable: Boolean)

    fun hasAllFilesAccess(): Boolean = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Environment.isExternalStorageManager()
    } else {
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE) ==
            PackageManager.PERMISSION_GRANTED
    }

    /** Settings screen where the user grants "All files access" (Android 11+). */
    fun allFilesAccessIntent(): Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:${context.packageName}"))
    } else {
        null
    }

    /** Internal storage, SD cards and USB OTG drives that are mounted now. */
    fun volumes(): List<Volume> {
        val out = mutableListOf<Volume>()
        val sm = context.getSystemService(Context.STORAGE_SERVICE) as? StorageManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && sm != null) {
            for (v in sm.storageVolumes) {
                if (v.state != Environment.MEDIA_MOUNTED) continue
                val dir = v.directory ?: continue
                out += Volume(
                    path = canonical(dir) ?: continue,
                    label = v.getDescription(context) ?: dir.name,
                    primary = v.isPrimary,
                    removable = v.isRemovable,
                )
            }
        }
        if (out.isEmpty()) {
            @Suppress("DEPRECATION")
            val primary = Environment.getExternalStorageDirectory()
            canonical(primary)?.let { out += Volume(it, "内部ストレージ", primary = true, removable = false) }
        }
        return out.distinctBy { it.path }
    }

    private fun canonical(f: File): String? = try {
        f.canonicalPath
    } catch (_: IOException) {
        null
    }

    /** Validates a path received from Dart; returns its canonical form or throws. */
    fun resolve(path: String): File {
        if (path.isBlank() || path.indexOf('\u0000') >= 0) {
            throw SecurityException("無効なパスです")
        }
        val roots = volumes().map { it.path }
        val c = canonical(File(path)) ?: throw SecurityException("パスを解決できません（循環リンクの可能性）")
        PathPolicy.allowedRoot(roots, c) ?: throw SecurityException("許可されていない場所です")
        return File(c)
    }

    /** Lists one directory: folders first, then files, hidden entries left out. */
    fun list(path: String, kinds: Set<String>?): Map<String, Any> {
        val dir = resolve(path)
        if (!dir.isDirectory) throw IOException("フォルダではありません")
        val children = dir.listFiles() ?: throw IOException("フォルダを読み取れません（権限を確認してください）")
        val roots = volumes().map { it.path }
        val entries = children
            .asSequence()
            .filter { !it.name.startsWith(".") }
            .mapNotNull { f ->
                val c = canonical(f) ?: return@mapNotNull null
                // Symlinks that leave the allowed roots (or loop) are not shown.
                PathPolicy.allowedRoot(roots, c) ?: return@mapNotNull null
                val target = File(c)
                if (target.name.startsWith(".")) return@mapNotNull null
                if (target.isDirectory) {
                    mapOf("name" to f.name, "path" to c, "dir" to true, "size" to 0L, "modifiedMs" to target.lastModified(), "kind" to "dir")
                } else if (target.isFile) {
                    val kind = PathPolicy.kindByExtension(target.name) ?: return@mapNotNull null
                    if (kinds != null && kind !in kinds) return@mapNotNull null
                    mapOf("name" to f.name, "path" to c, "dir" to false, "size" to target.length(), "modifiedMs" to target.lastModified(), "kind" to kind)
                } else {
                    null
                }
            }
            .sortedWith(compareBy<Map<String, Any>>({ !(it["dir"] as Boolean) }, { (it["name"] as String).lowercase(Locale.ROOT) }))
            .take(5000)
            .toList()
        val parent = dir.parentFile?.let { canonical(it) }?.takeIf { PathPolicy.allowedRoot(roots, it) != null }
        return mapOf("path" to dir.path, "parent" to (parent ?: ""), "entries" to entries)
    }

    /** Magic-byte check of a file chosen for import. */
    fun verify(path: String): Map<String, Any> {
        val f = resolve(path)
        if (!f.isFile) return mapOf("ok" to false, "reason" to "ファイルではありません")
        val kind = PathPolicy.kindByExtension(f.name) ?: return mapOf("ok" to false, "reason" to "対応していない形式です")
        val head = ByteArray(32)
        var total = 0
        try {
            f.inputStream().use { input ->
                while (total < head.size) {
                    val n = input.read(head, total, head.size - total)
                    if (n < 0) break
                    if (n == 0) continue
                    total += n
                }
            }
        } catch (_: Throwable) {
            return mapOf("ok" to false, "kind" to kind, "size" to 0L, "reason" to "ファイルを読み取れませんでした")
        }
        val ok = total > 0 && PathPolicy.magicMatches(kind, head.copyOf(total))
        return mapOf("ok" to ok, "kind" to kind, "size" to f.length(), "reason" to if (ok) "" else "中身が拡張子と一致しません")
    }

    /** Folder chosen as an export destination (must be writable and allowed). */
    fun exportDir(path: String): File {
        val dir = resolve(path)
        if (!dir.isDirectory || !dir.canWrite()) throw IOException("このフォルダには書き込めません")
        return dir
    }
}
