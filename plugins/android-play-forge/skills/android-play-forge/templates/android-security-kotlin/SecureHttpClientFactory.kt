package com.example.forge.security

import android.os.Build
import android.util.Base64
import okhttp3.ConnectionSpec
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.android.AndroidDns
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * OkHttp 5.5.1 client for the API gateway.
 *  - TLS 1.3 / strong TLS 1.2 only (ConnectionSpec.RESTRICTED_TLS), no cleartext connection spec.
 *  - Trust = system CAs only, cleartext denied, CT enforced by Android 17 for targetSdk 37
 *    (network_security_config.xml). NO hard-coded certificate pins (providers rotate certificates).
 *  - DNS / ECH: OkHttp 5.5+ uses ECH when DNS returns HTTPS/SVCB records. Note that AndroidDns()
 *    uses system DNS (unencrypted unless OS Private DNS is enabled). When strict ECH privacy is
 *    required even without OS Private DNS, inject a `DnsOverHttps` instance from
 *    `com.squareup.okhttp3:okhttp-dnsoverhttps` via the `dnsOverHttps` parameter.
 *  - Credentials (`Authorization: Bearer` + `DPoP-Proof`) are attached ONLY to `https://` requests
 *    whose host is explicitly listed in `allowedApiHosts`, and redirects are disabled so tokens can
 *    never leak to third-party hosts.
 */
object SecureHttpClientFactory {

    fun create(
        signer: DeviceProofSigner,
        allowedApiHosts: Set<String>,
        accessToken: () -> String?,
        dnsOverHttps: Dns? = null,
    ): OkHttpClient {
        val normalizedHosts = allowedApiHosts.map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.toSet()
        require(normalizedHosts.isNotEmpty()) { "allowedApiHosts must contain at least one API host" }

        val builder = OkHttpClient.Builder()
            .connectionSpecs(listOf(ConnectionSpec.RESTRICTED_TLS))
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(45, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .addInterceptor(DeviceProofInterceptor(signer, normalizedHosts, accessToken))

        when {
            dnsOverHttps != null -> builder.dns(dnsOverHttps)
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q -> builder.dns(AndroidDns())
        }
        return builder.build()
    }

    /** Builds a compact DPoP-Proof JWS. Pass accessToken = null for /v1/auth/refresh and /v1/auth/logout. */
    fun createDpopProof(
        signer: DeviceProofSigner,
        method: String,
        url: HttpUrl,
        accessToken: String? = null,
        nowSeconds: Long = System.currentTimeMillis() / 1000,
    ): String {
        val htu = "${url.scheme}://${url.host}${if (url.port != defaultPort(url.scheme)) ":${url.port}" else ""}${url.encodedPath}"
        val payload = JSONObject()
            .put("htm", method.uppercase(Locale.ROOT))
            .put("htu", htu)
            .put("iat", nowSeconds)
            .put("jti", UUID.randomUUID().toString())
        if (accessToken != null) {
            payload.put("ath", b64url(sha256(accessToken.toByteArray())))
        }
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("kid", signer.deviceId)
        val signingInput = "${b64url(header.toString().toByteArray())}.${b64url(payload.toString().toByteArray())}"
        return "$signingInput.${b64url(signer.signEs256(signingInput.toByteArray()))}"
    }

    private fun defaultPort(scheme: String): Int = if (scheme == "https") 443 else 80
    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun b64url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
}

class DeviceProofInterceptor(
    private val signer: DeviceProofSigner,
    private val allowedApiHosts: Set<String>,
    private val accessToken: () -> String?,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val url = original.url
        val isAllowedApi = url.scheme == "https" && url.host.lowercase(Locale.ROOT) in allowedApiHosts
        if (!isAllowedApi) {
            // Never leak Authorization / DPoP-Proof to non-API hosts.
            return chain.proceed(
                original.newBuilder()
                    .removeHeader("Authorization")
                    .removeHeader("DPoP-Proof")
                    .build(),
            )
        }

        val token = accessToken() ?: return chain.proceed(original)
        val proof = SecureHttpClientFactory.createDpopProof(signer, original.method, url, token)
        return chain.proceed(
            original.newBuilder()
                .header("Authorization", "Bearer $token")
                .header("DPoP-Proof", proof)
                .build(),
        )
    }
}
