package io.github.sc8z35a.daytool.media

import java.io.File
import java.io.IOException

/**
 * Pure-Kotlin storage boundary enforcement for media staging and export (Secua Z2 L14).
 *
 * Guarantees that:
 * 1. Output/staging targets always canonicalize inside an explicitly approved root (e.g.
 *    app cache / export work directory), rejecting `..` traversal and symlink escapes.
 * 2. Non-`content://` local file inputs can NEVER point into the app's private data directory
 *    (`databases/`, `shared_prefs/`, `app_flutter/`, `files/pass_vault/`, etc.) unless they
 *    reside inside an explicitly allowed staging directory (e.g. `cacheDir`).
 */
object MediaPathPolicy {

    private val BLOCKED_VIRTUAL_FS_PREFIXES = listOf("/proc", "/sys", "/dev")

    /**
     * Rejects empty/malformed/own-package `content://` authorities (including `userId@<ownPkg>`
     * and port/control-character spoofing) so callers cannot read or overwrite DAYTOOL's internal
     * non-exported `FileProvider` or `PassEncryptedCapsuleProvider` via `content://`.
     */
    fun isForbiddenContentAuthority(authority: String?, ownPackageName: String): Boolean {
        if (authority.isNullOrBlank()) return true
        val pkgLower = ownPackageName.trim().lowercase(java.util.Locale.ROOT)
        if (pkgLower.isEmpty()) return true
        val raw = authority.trim()
        if (raw.contains('@') || raw.contains(':') || raw.any { it.code < 0x20 || it.code == 0x7F || it.isWhitespace() }) {
            return true
        }
        val authLower = raw.lowercase(java.util.Locale.ROOT)
        return authLower == pkgLower || authLower.startsWith("$pkgLower.")
    }

    @Throws(SecurityException::class)
    fun requireSafeContentUri(uri: android.net.Uri, ownPackageName: String) {
        if (!uri.scheme.equals("content", ignoreCase = true)) {
            throw SecurityException("許可されていない content URI スキームです")
        }
        if (isForbiddenContentAuthority(uri.authority, ownPackageName)) {
            throw SecurityException("アプリ内部プロバイダ URI へのアクセスを遮断しました")
        }
        val segments = uri.pathSegments.orEmpty()
        if (segments.any { it == ".." || it.indexOf('\u0000') >= 0 }) {
            throw SecurityException("不正な content URI パスを遮断しました")
        }
    }

    private fun isSameOrChild(path: String, rootPath: String): Boolean {
        if (path == rootPath) return true
        val prefix = if (rootPath.endsWith(File.separator)) rootPath else rootPath + File.separator
        return path.startsWith(prefix)
    }

    private fun requireValidRawPath(file: File) {
        val raw = file.path
        if (raw.isBlank() || raw.indexOf('\u0000') >= 0) {
            throw SecurityException("不正なファイルパスを遮断しました")
        }
    }

    private fun isSymbolicLinkSafe(file: File): Boolean {
        return try {
            java.nio.file.Files.isSymbolicLink(file.toPath())
        } catch (_: LinkageError) {
            try {
                val st = android.system.Os.lstat(file.path)
                android.system.OsConstants.S_ISLNK(st.st_mode)
            } catch (_: Throwable) {
                false
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun rejectSymlinkWithinRoot(pathToWalk: File, stopRoot: File) {
        var cursor: File? = pathToWalk
        val stopPath = stopRoot.path
        var depth = 0
        while (cursor != null && cursor.path != stopPath && depth < 128) {
            if (isSymbolicLinkSafe(cursor)) {
                throw SecurityException("シンボリックリンク経由のファイル書き込みを遮断しました")
            }
            cursor = cursor.parentFile
            depth++
        }
    }

    /**
     * Resolves [target] and asserts its canonical path lies strictly within one of [allowedRoots].
     * Also verifies that neither [target] nor any existing ancestor inside the root (both raw
     * normalized path and canonical path) is a symlink escaping or swapping within the root.
     */
    @Throws(SecurityException::class)
    fun requireContainedWithin(target: File, allowedRoots: List<File>): File {
        if (allowedRoots.isEmpty()) {
            throw SecurityException("許可された出力ルートが設定されていません")
        }
        requireValidRawPath(target)
        val canonicalTarget = try {
            target.canonicalFile
        } catch (e: IOException) {
            throw SecurityException("出力先パスの正規化に失敗しました: ${e.message}")
        }
        val targetPath = canonicalTarget.path
        for (root in allowedRoots) {
            val canonicalRoot = try {
                root.canonicalFile
            } catch (_: IOException) {
                continue
            }
            val rootPath = canonicalRoot.path
            if (isSameOrChild(targetPath, rootPath)) {
                rejectSymlinkWithinRoot(canonicalTarget, canonicalRoot)
                // Also inspect the non-dereferenced normalized path so symlink directories
                // pointing back inside canonicalRoot cannot be swapped (TOCTOU).
                val absNormalized = try {
                    target.absoluteFile.toPath().normalize().toFile()
                } catch (_: Throwable) {
                    target.absoluteFile
                }
                val rawRoot = try {
                    root.absoluteFile.toPath().normalize().toFile()
                } catch (_: Throwable) {
                    root.absoluteFile
                }
                if (isSameOrChild(absNormalized.path, canonicalRoot.path)) {
                    rejectSymlinkWithinRoot(absNormalized, canonicalRoot)
                }
                if (isSameOrChild(absNormalized.path, rawRoot.path)) {
                    rejectSymlinkWithinRoot(absNormalized, rawRoot)
                }
                return canonicalTarget
            }
        }
        throw SecurityException("許可されていないディレクトリへのファイル書き込みを遮断しました")
    }

    /**
     * Validates a direct local input file (non-`content://`).
     * Allows external media paths (e.g., `/storage/emulated/0/...`) and explicit staging roots
     * (e.g., `cacheDir`), while unconditionally blocking access to kernel virtual filesystems
     * (`/proc`, `/sys`, `/dev`) and app-private files such as SQLite DBs, SharedPreferences,
     * Flutter support files, or Bucket PASS vault storage.
     */
    @Throws(SecurityException::class)
    fun requireSafeLocalInput(
        candidate: File,
        appPrivateDataRoot: File,
        allowedPrivateSubdirs: List<File>,
    ): File {
        requireValidRawPath(candidate)
        val canonicalCandidate = try {
            candidate.canonicalFile
        } catch (e: IOException) {
            throw SecurityException("入力ファイルパスの正規化に失敗しました: ${e.message}")
        }
        val candidatePath = canonicalCandidate.path
        if (BLOCKED_VIRTUAL_FS_PREFIXES.any { isSameOrChild(candidatePath, it) }) {
            throw SecurityException("仮想ファイルシステムへの直接ファイル参照を遮断しました")
        }
        val canonicalPrivateRoot = try {
            appPrivateDataRoot.canonicalFile.path
        } catch (e: IOException) {
            throw SecurityException("アプリ保護領域パスの正規化に失敗しました: ${e.message}")
        }

        val insidePrivateData = isSameOrChild(candidatePath, canonicalPrivateRoot)
        if (!insidePrivateData) {
            return canonicalCandidate
        }

        for (allowed in allowedPrivateSubdirs) {
            val canonicalAllowed = try {
                allowed.canonicalFile
            } catch (_: IOException) {
                continue
            }
            if (isSameOrChild(candidatePath, canonicalAllowed.path)) {
                if (isSymbolicLinkSafe(candidate) || isSymbolicLinkSafe(canonicalCandidate)) {
                    throw SecurityException("ステージング領域内のシンボリックリンク参照を遮断しました")
                }
                return canonicalCandidate
            }
        }
        throw SecurityException("アプリ内部の保護領域への直接ファイル参照を遮断しました")
    }
}
