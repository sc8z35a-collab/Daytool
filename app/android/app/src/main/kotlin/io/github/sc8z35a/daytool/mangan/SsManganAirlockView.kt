package io.github.sc8z35a.daytool.mangan

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject

/**
 * Idea #1: Zero-JS, zero-remote-subresource Airlock Reader view rendered purely with
 * Android native Views from Rust `ammonia`-sanitized payloads.
 *
 * Keeps `X-Requested-With`, JS execution, WebRTC, and remote tracking pixels at zero
 * unless the user explicitly clicks "隔離 WebView へ昇格（動的表示）".
 */
class SsManganAirlockView(
    context: Context,
    private val onLinkClicked: (String) -> Unit,
    private val onElevateToWebView: (String) -> Unit,
    private val onCopyUrl: (String) -> Unit,
) : ScrollView(context) {

    private val container = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(12), dp(16), dp(24))
        setBackgroundColor(Color.WHITE)
    }

    init {
        setBackgroundColor(Color.WHITE)
        addView(
            container,
            LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT),
        )
    }

    private fun sanitizeLine(raw: String, maxLen: Int): String =
        raw.filter { it.code >= 0x20 && it.code != 0x7F }.take(maxLen)

    fun renderDocument(doc: JSONObject) {
        container.removeAllViews()
        scrollTo(0, 0)
        val sourceUrl = sanitizeLine(doc.optString("source_url", ""), 2048)
        val title = sanitizeLine(doc.optString("title", sourceUrl), 300)
        val rawPlainText = doc.optString("plain_text", "")
        val plainText = if (rawPlainText.length > 200_000) {
            rawPlainText.take(200_000) + "\n\n（本文が長いため 200,000 文字で安全に切り詰めました）"
        } else {
            rawPlainText
        }
        val spaHint = doc.optBoolean("likely_requires_webview_elevation", false)
        val strippedHint = doc.optBoolean("stripped_img_or_script_hint", false)
        val links = doc.optJSONArray("links")

        // Security posture badge
        container.addView(
            TextView(context).apply {
                text = buildString {
                    append("AIRLOCK ゼロJS閲覧 · 外部画像/スクリプト遮断")
                    if (strippedHint) append(" · 追跡要素除去済")
                }
                textSize = 11f
                setTextColor(Color.parseColor("#0F5132"))
                setBackgroundColor(Color.parseColor("#EDF7F1"))
                setPadding(dp(10), dp(6), dp(10), dp(6))
            },
        )

        if (spaHint) {
            container.addView(
                TextView(context).apply {
                    text = "このページは動的 JavaScript（SPA）に依存している可能性があります。本文が表示されない場合のみ下のボタンから隔離 WebView へ昇格してください。"
                    textSize = 12f
                    setTextColor(Color.parseColor("#8A4B08"))
                    setBackgroundColor(Color.parseColor("#FFF8E6"))
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                },
                marginTop(8),
            )
        }

        // Title
        container.addView(
            TextView(context).apply {
                text = title
                textSize = 18f
                setTypeface(Typeface.DEFAULT_BOLD)
                setTextColor(Color.parseColor("#111111"))
            },
            marginTop(12),
        )

        // URL display + Copy / Elevate action row
        container.addView(
            TextView(context).apply {
                text = sourceUrl
                textSize = 11f
                setTextColor(Color.parseColor("#666666"))
            },
            marginTop(4),
        )

        val sourceAllowed = SsManganGatePolicy.isAllowedWebViewNavigationUrl(sourceUrl)
        val actionRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(
                Button(context).apply {
                    text = "隔離 WebView へ昇格"
                    textSize = 12f
                    isEnabled = sourceAllowed
                    setOnClickListener {
                        if (SsManganGatePolicy.isAllowedWebViewNavigationUrl(sourceUrl)) {
                            onElevateToWebView(sourceUrl)
                        }
                    }
                },
            )
            addView(
                Button(context).apply {
                    text = "URLコピー(30s消去)"
                    textSize = 12f
                    isEnabled = sourceAllowed
                    setOnClickListener {
                        if (SsManganGatePolicy.isAllowedWebViewNavigationUrl(sourceUrl)) {
                            onCopyUrl(sourceUrl)
                        }
                    }
                },
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { leftMargin = dp(8) },
            )
        }
        container.addView(actionRow, marginTop(8))

        // Body text
        container.addView(
            TextView(context).apply {
                text = plainText.ifBlank { "（抽出可能な静的テキストがありません）" }
                textSize = 14f
                setLineSpacing(dp(4).toFloat(), 1.1f)
                setTextColor(Color.parseColor("#1A1A1A"))
                setTextIsSelectable(true)
            },
            marginTop(12),
        )

        // Validated outbound HTTPS links (still stay inside Airlock when tapped)
        if (links != null && links.length() > 0) {
            val safeLinks = mutableListOf<Triple<String, String, Pair<String, Boolean>>>()
            val limit = minOf(links.length(), 40)
            for (i in 0 until limit) {
                val item = links.optJSONObject(i) ?: continue
                val linkUrl = item.optString("url", "")
                if (!SsManganGatePolicy.isAllowedWebViewNavigationUrl(linkUrl)) continue
                val label = sanitizeLine(item.optString("label", ""), 160)
                val host = sanitizeLine(item.optString("host", ""), 128)
                val idnWarn = item.optBoolean("idn_warning", false)
                safeLinks.add(Triple(label, linkUrl, host to idnWarn))
            }
            if (safeLinks.isNotEmpty()) {
                container.addView(
                    TextView(context).apply {
                        text = "抽出リンク（${safeLinks.size}件 · タップで Airlock 移動）"
                        textSize = 12f
                        setTypeface(Typeface.DEFAULT_BOLD)
                        setTextColor(Color.parseColor("#333333"))
                    },
                    marginTop(16),
                )
                for ((label, linkUrl, hostInfo) in safeLinks) {
                    val (host, idnWarn) = hostInfo
                    container.addView(
                        TextView(context).apply {
                            text = buildString {
                                append(label.ifBlank { host })
                                append("\n")
                                if (idnWarn) append("[IDN注意] ")
                                append(host)
                            }
                            textSize = 12.5f
                            setTextColor(Color.parseColor("#1D4ED8"))
                            setBackgroundColor(Color.parseColor("#F7F7F7"))
                            setPadding(dp(10), dp(8), dp(10), dp(8))
                            setOnClickListener { onLinkClicked(linkUrl) }
                        },
                        marginTop(6),
                    )
                }
            }
        }
    }

    private fun marginTop(dpVal: Int) = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT,
    ).apply { topMargin = dp(dpVal) }

    private fun dp(v: Int): Int = (v * context.resources.displayMetrics.density).toInt()
}
