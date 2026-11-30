package io.github.sc8z35a.daytool.pass

import androidx.core.content.FileProvider

/**
 * Bucket PASS 2026: the only way PASS content leaves the app through the share sheet is an
 * encrypted, double-authenticated `.bpass26` capsule in `cache/pass_capsules/`
 * (res/xml/pass_capsule_paths.xml). Plaintext media is never shared.
 */
class PassEncryptedCapsuleProvider : FileProvider() {
    companion object {
        const val DIR = "pass_capsules"
        fun authority(packageName: String): String = "$packageName.passcapsule"
    }
}
