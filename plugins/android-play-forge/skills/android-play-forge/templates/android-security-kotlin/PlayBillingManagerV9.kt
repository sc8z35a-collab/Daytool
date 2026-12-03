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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Google Play Billing Library 9.1 (v8+ is mandatory since 2026-11-01).
 *
 * Security & lifecycle invariants:
 * - The client NEVER grants entitlements by itself: every purchase is sent to the Worker
 *   (`POST /v1/billing/verify`), which checks `obfuscatedExternalAccountId` fail-closed BEFORE
 *   acknowledging or consuming.
 * - Pass the server-derived `billingAccountId` (64-char hex HMAC from `/v1/auth/google` or `/v1/me`)
 *   to `launchPurchase()` so account deletion + re-registration recovers paid entitlements cleanly.
 * - Configure `subscriptionProductIds` and `consumableProductIds` explicitly instead of relying on
 *   product-ID naming prefixes.
 */
class PlayBillingManagerV9(
    context: Context,
    private val scope: CoroutineScope,
    /** Explicit subscription product IDs registered in Play Console. */
    private val subscriptionProductIds: Set<String> = emptySet(),
    /** Explicit consumable INAPP product IDs (consumed server-side via purchases.products.consume). */
    private val consumableProductIds: Set<String> = emptySet(),
    /** Server verification hook: returns true when the entitlement was granted. */
    private val verifyOnServer: suspend (kind: String, productId: String, purchaseToken: String, consumable: Boolean) -> Boolean,
    private val onEntitlementChanged: (productId: String, granted: Boolean) -> Unit,
    private val onPurchaseError: (billingResult: BillingResult, message: String) -> Unit = { _, _ -> },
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
                // Avoid hanging connect() forever if the service disconnects before setup completes.
                if (cont.isActive) {
                    cont.resume(
                        BillingResult.newBuilder()
                            .setResponseCode(BillingClient.BillingResponseCode.SERVICE_DISCONNECTED)
                            .setDebugMessage("Billing service disconnected before setup completed")
                            .build(),
                    )
                }
            }
        })
    }

    suspend fun queryProducts(productIds: List<String>, productType: String = BillingClient.ProductType.INAPP): List<ProductDetails> {
        if (productIds.isEmpty()) return emptyList()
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

    /**
     * Launches the Google Play Billing sheet.
     * @param billingAccountId Exact 64-char hex HMAC returned by the Worker (`/v1/auth/google` or `/v1/me`).
     */
    fun launchPurchase(
        activity: Activity,
        product: ProductDetails,
        billingAccountId: String,
        selectedOfferToken: String? = null,
    ): BillingResult {
        require(billingAccountId.length in 1..64) { "billingAccountId must be 1..64 characters (Play Billing limit)" }
        val offerToken = selectedOfferToken ?: when (product.productType) {
            BillingClient.ProductType.SUBS -> product.subscriptionOfferDetails?.firstOrNull()?.offerToken
            else -> product.oneTimePurchaseOfferDetailsList?.firstOrNull()?.offerToken
        }
        if (product.productType == BillingClient.ProductType.SUBS) {
            require(!offerToken.isNullOrBlank()) { "offerToken is required for subscription purchases" }
        }
        val productParams = BillingFlowParams.ProductDetailsParams.newBuilder()
            .setProductDetails(product)
            .apply { if (!offerToken.isNullOrBlank()) setOfferToken(offerToken) }
            .build()
        val flow = BillingFlowParams.newBuilder()
            .setProductDetailsParamsList(listOf(productParams))
            .setObfuscatedAccountId(billingAccountId)
            .build()
        return client.launchBillingFlow(activity, flow)
    }

    override fun onPurchasesUpdated(billingResult: BillingResult, purchases: MutableList<Purchase>?) {
        when (billingResult.responseCode) {
            BillingClient.BillingResponseCode.OK -> purchases.orEmpty().forEach { handlePurchase(it, forcedKind = null) }
            BillingClient.BillingResponseCode.USER_CANCELED -> Unit
            else -> onPurchaseError(billingResult, billingResult.debugMessage)
        }
    }

    /** Re-sync both INAPP and SUBS on app start or sign-in: catches purchases completed offline/background. */
    suspend fun restoreAllPurchases() {
        restorePurchases(BillingClient.ProductType.INAPP)
        restorePurchases(BillingClient.ProductType.SUBS)
    }

    suspend fun restorePurchases(productType: String = BillingClient.ProductType.INAPP) {
        val purchases = suspendCancellableCoroutine<List<Purchase>> { cont ->
            client.queryPurchasesAsync(QueryPurchasesParams.newBuilder().setProductType(productType).build()) { result, list ->
                if (cont.isActive) {
                    if (result.responseCode != BillingClient.BillingResponseCode.OK) {
                        onPurchaseError(result, "queryPurchases($productType) failed: ${result.debugMessage}")
                        cont.resume(emptyList())
                    } else {
                        cont.resume(list)
                    }
                }
            }
        }
        val forcedKind = if (productType == BillingClient.ProductType.SUBS) "subscription" else "product"
        purchases.forEach { handlePurchase(it, forcedKind = forcedKind) }
    }

    private fun handlePurchase(purchase: Purchase, forcedKind: String?) {
        if (purchase.purchaseState != Purchase.PurchaseState.PURCHASED) return // PENDING: wait for RTDN / next restore
        purchase.products.forEach { productId ->
            val kind = forcedKind ?: if (productId in subscriptionProductIds) "subscription" else "product"
            val consumable = kind == "product" && productId in consumableProductIds
            scope.launch {
                try {
                    val granted = verifyOnServer(kind, productId, purchase.purchaseToken, consumable)
                    onEntitlementChanged(productId, granted)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (err: Exception) {
                    // Do not revoke existing entitlements on transient server/network errors; retry on next restore.
                    val failed = BillingResult.newBuilder()
                        .setResponseCode(BillingClient.BillingResponseCode.ERROR)
                        .setDebugMessage(err.message ?: "Server verification failed")
                        .build()
                    onPurchaseError(failed, "verifyOnServer($productId) failed")
                }
            }
        }
    }

    fun close() = client.endConnection()
}
