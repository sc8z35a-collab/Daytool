package com.example.forge.security

import android.app.Activity
import android.content.Context
import com.android.billingclient.api.BillingClient
import com.android.billingclient.api.BillingClientStateListener
import com.android.billingclient.api.BillingFlowParams
import com.android.billingclient.api.BillingResult
import com.android.billingclient.api.PendingPurchasesParams
import com.android.billingclient.api.ProductDetails
import com.android.billingclient.api.Purchase
import com.android.billingclient.api.PurchasesUpdatedListener
import com.android.billingclient.api.QueryProductDetailsParams
import com.android.billingclient.api.QueryPurchasesParams
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.MessageDigest
import kotlin.coroutines.resume

/**
 * Google Play Billing Library 9.1 (v8+ is mandatory since 2026-11-01).
 *
 * The client NEVER grants entitlements by itself: every purchase is sent to the Worker
 * (POST /v1/billing/verify), which verifies it with the Android Publisher API, acknowledges it
 * (within 3 days, otherwise Google refunds) and stores it idempotently by purchaseToken.
 */
class PlayBillingManagerV9(
    context: Context,
    private val scope: CoroutineScope,
    /** Server verification hook: returns true when the entitlement was granted. */
    private val verifyOnServer: suspend (kind: String, productId: String, purchaseToken: String) -> Boolean,
    private val onEntitlementChanged: (productId: String, granted: Boolean) -> Unit,
) : PurchasesUpdatedListener {

    private val client: BillingClient = BillingClient.newBuilder(context.applicationContext)
        .setListener(this)
        .enablePendingPurchases(PendingPurchasesParams.newBuilder().enableOneTimeProducts().enablePrepaidPlans().build())
        .enableAutoServiceReconnection()
        .build()

    suspend fun connect(): BillingResult = suspendCancellableCoroutine { cont ->
        if (client.isReady) {
            cont.resume(BillingResult.newBuilder().setResponseCode(BillingClient.BillingResponseCode.OK).build())
            return@suspendCancellableCoroutine
        }
        client.startConnection(object : BillingClientStateListener {
            override fun onBillingSetupFinished(billingResult: BillingResult) {
                if (cont.isActive) cont.resume(billingResult)
            }

            override fun onBillingServiceDisconnected() {
                // enableAutoServiceReconnection() re-establishes the connection on the next call.
            }
        })
    }

    suspend fun queryProducts(productIds: List<String>, productType: String = BillingClient.ProductType.INAPP): List<ProductDetails> {
        val params = QueryProductDetailsParams.newBuilder()
            .setProductList(
                productIds.map {
                    QueryProductDetailsParams.Product.newBuilder().setProductId(it).setProductType(productType).build()
                },
            )
            .build()
        return suspendCancellableCoroutine { cont ->
            client.queryProductDetailsAsync(params) { result, details ->
                if (cont.isActive) {
                    cont.resume(if (result.responseCode == BillingClient.BillingResponseCode.OK) details.productDetailsList else emptyList())
                }
            }
        }
    }

    /** obfuscatedAccountId = SHA-256(userId) hex — the server checks it matches the signed-in user. */
    fun launchPurchase(activity: Activity, product: ProductDetails, userId: String): BillingResult {
        val offerToken = when (product.productType) {
            BillingClient.ProductType.SUBS -> product.subscriptionOfferDetails?.firstOrNull()?.offerToken
            else -> product.oneTimePurchaseOfferDetailsList?.firstOrNull()?.offerToken
        }
        val productParams = BillingFlowParams.ProductDetailsParams.newBuilder()
            .setProductDetails(product)
            .apply { offerToken?.let { setOfferToken(it) } }
            .build()
        val flow = BillingFlowParams.newBuilder()
            .setProductDetailsParamsList(listOf(productParams))
            .setObfuscatedAccountId(sha256Hex(userId))
            .build()
        return client.launchBillingFlow(activity, flow)
    }

    override fun onPurchasesUpdated(billingResult: BillingResult, purchases: MutableList<Purchase>?) {
        if (billingResult.responseCode != BillingClient.BillingResponseCode.OK || purchases == null) return
        purchases.forEach { handlePurchase(it) }
    }

    /** Re-sync on app start: catches purchases completed while the app was killed or offline. */
    suspend fun restorePurchases(productType: String = BillingClient.ProductType.INAPP) {
        val purchases = suspendCancellableCoroutine<List<Purchase>> { cont ->
            client.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(productType).build()) { result, list ->
                if (cont.isActive) cont.resume(if (result.responseCode == BillingClient.BillingResponseCode.OK) list else emptyList())
            }
        }
        purchases.forEach { handlePurchase(it) }
    }

    private fun handlePurchase(purchase: Purchase) {
        if (purchase.purchaseState != Purchase.PurchaseState.PURCHASED) return // PENDING: wait for RTDN / next restore
        val kind = if (purchase.products.any { it.startsWith("sub_") }) "subscription" else "product"
        purchase.products.forEach { productId ->
            scope.launch {
                val granted = runCatching { verifyOnServer(kind, productId, purchase.purchaseToken) }.getOrDefault(false)
                onEntitlementChanged(productId, granted)
            }
        }
    }

    fun close() = client.endConnection()

    private fun sha256Hex(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray()).joinToString("") { "%02x".format(it) }
}
