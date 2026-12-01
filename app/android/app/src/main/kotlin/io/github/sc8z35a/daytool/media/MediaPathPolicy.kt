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

    /**
     * Resolves [target] and asserts its canonical path lies strictly within one of [allowedRoots].
     * Also verifies that neither [target] nor any existing ancestor inside the root is a symlink
     * escaping outside the root.
     */
    @Throws(SecurityException::class)
    fun requireContainedWithin(target: File, allowedRoots: List<File>): File {
        if (allowedRoots.isEmpty()) {
            throw SecurityException("許可された出力ルートが設定されていません")
        }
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
            if (targetPath == rootPath || targetPath.startsWith(rootPath + File.separator)) {
                return canonicalTarget
            }
        }
        throw SecurityException("許可されていないディレクトリへのファイル書き込みを遮断しました")
    }

    /**
     * Validates a direct local input file (non-`content://`).
     * Allows external media paths (e.g., `/storage/emulated/0/...`) and explicit staging roots
     * (e.g., `cacheDir`), while unconditionally blocking access to app-private files such as
     * SQLite DBs, SharedPreferences, Flutter support files, or Bucket PASS vault storage.
     */
    @Throws(SecurityException::class)
    fun requireSafeLocalInput(
        candidate: File,
        appPrivateDataRoot: File,
        allowedPrivateSubdirs: List<File>,
    ): File {
        val canonicalCandidate = try {
            candidate.canonicalFile
        } catch (e: IOException) {
            throw SecurityException("入力ファイルパスの正規化に失敗しました: ${e.message}")
        }
        val candidatePath = canonicalCandidate.path
        val canonicalPrivateRoot = try {
            appPrivateDataRoot.canonicalFile.path
        } catch (_: IOException) {
            appPrivateDataRoot.absolutePath
        }

        val insidePrivateData =
            candidatePath == canonicalPrivateRoot ||
                candidatePath.startsWith(canonicalPrivateRoot + File.separator)
        if (!insidePrivateData) {
            return canonicalCandidate
        }

        for (allowed in allowedPrivateSubdirs) {
            val allowedPath = try {
                allowed.canonicalFile.path
            } catch (_: IOException) {
                continue
            }
            if (candidatePath == allowedPath || candidatePath.startsWith(allowedPath + File.separator)) {
                return canonicalCandidate
            }
        }
        throw SecurityException("アプリ内部の保護領域への直接ファイル参照を遮断しました")
    }
}
