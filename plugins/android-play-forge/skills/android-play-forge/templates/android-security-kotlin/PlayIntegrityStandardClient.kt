package com.example.forge.security

import android.content.Context
import android.util.Base64
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.tasks.await
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Play Integrity API — standard requests (low latency, warmed-up provider).
 *
 * Bind every token to the operation it protects with requestHash = base64url(SHA-256(operation)).
 * The server (templates/cloudflare-auth-worker/src/security/integrity.ts) recomputes the same hash.
 * Standard requests have a daily quota: request tokens for sign-in and sensitive operations only.
 */
class PlayIntegrityStandardClient(
    context: Context,
    private val cloudProjectNumber: Long,
) {
    private val manager: StandardIntegrityManager = IntegrityManagerFactory.createStandard(context.applicationContext)
    private val mutex = Mutex()

    @Volatile
    private var provider: StandardIntegrityManager.StandardIntegrityTokenProvider? = null

    /** Call early (e.g. app start) so the first protected request is fast. */
    suspend fun warmUp(): StandardIntegrityManager.StandardIntegrityTokenProvider = mutex.withLock {
        provider ?: manager.prepareIntegrityToken(
            StandardIntegrityManager.PrepareIntegrityTokenRequest.builder()
                .setCloudProjectNumber(cloudProjectNumber)
                .build(),
        ).await().also { provider = it }
    }

    suspend fun requestToken(requestHash: String): String {
        repeat(2) { attempt ->
            val activeProvider = warmUp()
            try {
                val token = activeProvider.request(
                    StandardIntegrityManager.StandardIntegrityTokenRequest.builder()
                        .setRequestHash(requestHash)
                        .build(),
                ).await()
                return token.token()
            } catch (e: StandardIntegrityException) {
                val retryable = e.errorCode == StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID ||
                    e.errorCode == StandardIntegrityErrorCode.CLIENT_TRANSIENT_ERROR
                if (retryable && attempt == 0) {
                    if (e.errorCode == StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID) {
                        mutex.withLock {
                            if (provider === activeProvider) provider = null
                        }
                    }
                } else {
                    throw e
                }
            }
        }
        error("unreachable")
    }

    companion object {
        fun requestHash(operation: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(operation.toByteArray(Charsets.UTF_8))
            return Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        }

        private val JOSE_SAFE = Regex("^[A-Za-z0-9_-]+$")

        /**
         * Must match signInRequestHash() in the Worker template:
         * "signin|<nonce>|<deviceId>|" + canonical JSON of the public JWK (sorted keys crv, kty, x, y).
         */
        fun signInOperation(nonce: String, deviceId: String, publicJwk: JSONObject): String {
            require(nonce.length in 16..128) { "nonce must be 16..128 characters" }
            require(deviceId.length in 16..64) { "deviceId must be 16..64 characters" }
            require(!publicJwk.has("d")) { "Public JWK must not include private key parameter 'd'" }
            val crv = publicJwk.getString("crv")
            val kty = publicJwk.getString("kty")
            val x = publicJwk.getString("x")
            val y = publicJwk.getString("y")
            require(kty == "EC" && crv == "P-256") { "Device key must be an EC P-256 public JWK" }
            require(listOf(nonce, deviceId, crv, kty, x, y).all { JOSE_SAFE.matches(it) }) { "Unexpected characters in sign-in binding" }
            return "signin|$nonce|$deviceId|{\"crv\":\"$crv\",\"kty\":\"$kty\",\"x\":\"$x\",\"y\":\"$y\"}"
        }
    }
}
