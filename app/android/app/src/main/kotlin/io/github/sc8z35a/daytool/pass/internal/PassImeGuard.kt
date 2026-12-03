package io.github.sc8z35a.daytool.pass.internal

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.inputmethod.InputMethodManager

/** What PASS knows about the active system keyboard. */
data class ImeStatus(
    val imeId: String,
    val packageName: String,
    val label: String,
    /** Pre-installed with the OS (`FLAG_SYSTEM`): its signature equals the factory one. */
    val preinstalled: Boolean,
    val updatedFromStore: Boolean,
    /** Signed with the platform key (OEM / AOSP keyboards). */
    val platformSigned: Boolean,
    val allowed: Boolean,
    val verificationJa: String,
) {
    fun toMap(): Map<String, Any> = mapOf(
        "imeId" to imeId,
        "packageName" to packageName,
        "label" to label,
        "preinstalled" to preinstalled,
        "updatedFromStore" to updatedFromStore,
        "platformSigned" to platformSigned,
        "allowed" to allowed,
        "verificationJa" to verificationJa,
    )
}

/**
 * Only pre-installed IMEs may type into PASS text fields that use the system keyboard
 * (metadata, `.txt` / `.md` editing, the Japanese fallback of a protected value).
 *
 * Android lets an update replace a system app only with the same signing key, so
 * `FLAG_SYSTEM` (updated or not) means the keyboard is the vendor's own. Third-party
 * keyboards are refused and the user is offered the system IME picker. The custom PASS
 * keypad never uses an IME at all.
 */
class PassImeGuard(private val context: Context) {

    fun current(): ImeStatus {
        val id = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD).orEmpty()
        } catch (_: Throwable) {
            ""
        }
        val slash = id.indexOf('/')
        val pkg = if (slash > 0) id.substring(0, slash) else ""
        if (pkg.isEmpty() || slash == id.length - 1) {
            return ImeStatus(id, "", "不明", false, false, false, false, "使用中のキーボードを確認できません")
        }
        val pm = context.packageManager
        val imi = try {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.firstOrNull { it.id == id }
        } catch (_: Throwable) {
            null
        }
        val label = try {
            imi?.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() }
        } catch (_: Throwable) {
            null
        } ?: pkg
        val appInfo = imi?.serviceInfo?.applicationInfo ?: try {
            pm.getApplicationInfo(pkg, 0)
        } catch (_: Throwable) {
            null
        }
        val flags = appInfo?.flags ?: 0
        val system = (flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val updated = (flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val debuggable = (flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val platform = try {
            pm.checkSignatures("android", pkg) == PackageManager.SIGNATURE_MATCH
        } catch (_: Throwable) {
            false
        }
        val allowed = imi != null && !debuggable && (system || updated)
        val verification = when {
            !allowed && debuggable -> "デバッグ可能なキーボードは使用できません"
            !allowed -> "サードパーティ製キーボードのため使用できません"
            platform -> "OS と同じ署名のプリインストールキーボード"
            updated -> "プリインストール（メーカー署名・ストア更新済み）"
            else -> "プリインストール（メーカー署名）"
        }
        return ImeStatus(id, pkg, label, system || updated, updated, platform, allowed, verification)
    }

    /** Opens the system keyboard picker (the user switches to a pre-installed IME). */
    fun showPicker(): Boolean = try {
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.showInputMethodPicker()
        imm != null
    } catch (_: Throwable) {
        false
    }
}
