package com.example.forge.security

import android.os.Build
import android.util.Base64
import okhttp3.ConnectionSpec
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.android.AndroidDns
import org.json.JSONObject
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * OkHttp 5.5.1 client for the API gateway.
 *  - TLS 1.3 / strong TLS 1.2 only (ConnectionSpec.RESTRICTED_TLS), no cleartext connection spec.
 *  - Trust = system CAs only, cleartext denied, CT enforced by Android 17 for targetSdk 37
 *    (network_security_config.xml). NO hard-coded certificate pins (providers rotate certificates).
 *  - ECH: OkHttp 5.5+ uses ECH when the DNS returns HTTPS/SVCB records — AndroidDns (API 29+)
 *    provides them; effective on Android 17 devices with a server that supports ECH.
 *  - Every request carries Authorization: Bearer + DPoP-Proof signed by the device key.
 */
object SecureHttpClientFactory {

    fun create(signer: DeviceProofSigner, accessToken: () -> String?): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectionSpecs(listOf(ConnectionSpec.RESTRICTED_TLS))
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(45, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .addInterceptor(DeviceProofInterceptor(signer, accessToken))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.dns(AndroidDns())
        }
        return builder.build()
    }
}

class DeviceProofInterceptor(
    private val signer: DeviceProofSigner,
    private val accessToken: () -> String?,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val token = accessToken() ?: return chain.proceed(original)
        val url = original.url
        val htu = "${url.scheme}://${url.host}${if (url.port != defaultPort(url.scheme)) ":${url.port}" else ""}${url.encodedPath}"
        val payload = JSONObject()
            .put("htm", original.method)
            .put("htu", htu)
            .put("iat", System.currentTimeMillis() / 1000)
            .put("jti", UUID.randomUUID().toString())
            .put("ath", b64url(sha256(token.toByteArray())))
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("kid", signer.deviceId)
        val signingInput = "${b64url(header.toString().toByteArray())}.${b64url(payload.toString().toByteArray())}"
        val proof = "$signingInput.${b64url(signer.signEs256(signingInput.toByteArray()))}"

        return chain.proceed(
            original.newBuilder()
                .header("Authorization", "Bearer $token")
                .header("DPoP-Proof", proof)
                .build(),
        )
    }

    private fun defaultPort(scheme: String): Int = if (scheme == "https") 443 else 80

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun b64url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}
