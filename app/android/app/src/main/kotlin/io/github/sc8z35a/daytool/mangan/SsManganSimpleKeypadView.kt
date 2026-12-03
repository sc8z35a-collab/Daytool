package io.github.sc8z35a.daytool.mangan

import android.content.Context
import android.graphics.Color
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout

/**
 * Q9:A Optional in-app simplified software keyboard that bypasses OS IME completely
 * when the user switches to maximum input secrecy mode (no IME cloud sync / keystroke logging).
 */
class SsManganSimpleKeypadView(
    context: Context,
    private val onAppendChar: (String) -> Unit,
    private val onBackspace: () -> Unit,
    private val onSubmit: () -> Unit,
) : LinearLayout(context) {

    private var uppercase = false

    private val rowsLower = listOf(
        listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "0"),
        listOf("q", "w", "e", "r", "t", "y", "u", "i", "o", "p"),
        listOf("a", "s", "d", "f", "g", "h", "j", "k", "l", "-"),
        listOf("z", "x", "c", "v", "b", "n", "m", ".", "/", ":"),
    )

    init {
        orientation = VERTICAL
        setBackgroundColor(Color.parseColor("#F3F4F6"))
        setPadding(dp(4), dp(6), dp(4), dp(6))
        rebuildKeys()
    }

    private fun rebuildKeys() {
        removeAllViews()
        for (row in rowsLower) {
            val rowLayout = LinearLayout(context).apply {
                orientation = HORIZONTAL
                gravity = Gravity.CENTER
            }
            for (ch in row) {
                val display = if (uppercase) ch.uppercase(java.util.Locale.ROOT) else ch
                rowLayout.addView(
                    Button(context).apply {
                        text = display
                        textSize = 13f
                        setPadding(0, dp(4), 0, dp(4))
                        minWidth = 0
                        minimumWidth = 0
                        minHeight = dp(38)
                        minimumHeight = dp(38)
                        isSoundEffectsEnabled = false
                        isHapticFeedbackEnabled = false
                        filterTouchesWhenObscured = true
                        setOnClickListener { onAppendChar(display) }
                    },
                    LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                        setMargins(dp(1), dp(2), dp(1), dp(2))
                    },
                )
            }
            addView(
                rowLayout,
                LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT),
            )
        }

        val controlRow = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER
        }
        controlRow.addView(
            makeControlButton(if (uppercase) "abc" else "ABC") {
                uppercase = !uppercase
                rebuildKeys()
            },
            LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.5f),
        )
        controlRow.addView(
            makeControlButton("SPACE") { onAppendChar(" ") },
            LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 3f),
        )
        controlRow.addView(
            makeControlButton("BS") { onBackspace() },
            LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.5f),
        )
        controlRow.addView(
            makeControlButton("検索") { onSubmit() },
            LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2f),
        )
        addView(
            controlRow,
            LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT),
        )
    }

    private fun makeControlButton(label: String, action: () -> Unit): Button =
        Button(context).apply {
            text = label
            textSize = 12f
            minHeight = dp(38)
            minimumHeight = dp(38)
            isSoundEffectsEnabled = false
            isHapticFeedbackEnabled = false
            filterTouchesWhenObscured = true
            setOnClickListener { action() }
        }

    private fun dp(v: Int): Int = (v * context.resources.displayMetrics.density).toInt()
}
