package dev.patronhubdevs.authenticator.feature.design

import kotlin.math.pow

/** Packed 0xAARRGGBB colour tokens. The Compose theme maps these 1:1 onto a Material 3 ColorScheme; contrast is verified in unit tests. */
data class PhdScheme(
    val primary: Int, val onPrimary: Int, val primaryContainer: Int, val onPrimaryContainer: Int,
    val secondary: Int, val onSecondary: Int, val secondaryContainer: Int, val onSecondaryContainer: Int,
    val success: Int, val onSuccess: Int,
    val error: Int, val onError: Int, val errorContainer: Int, val onErrorContainer: Int,
    val background: Int, val onBackground: Int, val surface: Int, val onSurface: Int,
    val surfaceContainer: Int, val surfaceVariant: Int, val onSurfaceVariant: Int,
    val outline: Int,
    val ringTrack: Int, val ringActive: Int, val ringWarning: Int,
)

/** PatronHubDevs identity: a deep, trustworthy blue with restrained neutrals; a single amber accent signals "code about to expire". */
object PhdPalette {
    val light = PhdScheme(
        primary = 0xFF0B4FB3.toInt(), onPrimary = 0xFFFFFFFF.toInt(), primaryContainer = 0xFFD8E6FF.toInt(), onPrimaryContainer = 0xFF001B3F.toInt(),
        secondary = 0xFF4F5F7A.toInt(), onSecondary = 0xFFFFFFFF.toInt(), secondaryContainer = 0xFFDCE3F2.toInt(), onSecondaryContainer = 0xFF111C2E.toInt(),
        success = 0xFF00695C.toInt(), onSuccess = 0xFFFFFFFF.toInt(),
        error = 0xFFB3261E.toInt(), onError = 0xFFFFFFFF.toInt(), errorContainer = 0xFFF9DEDC.toInt(), onErrorContainer = 0xFF410E0B.toInt(),
        background = 0xFFF7F9FF.toInt(), onBackground = 0xFF181C22.toInt(), surface = 0xFFF7F9FF.toInt(), onSurface = 0xFF181C22.toInt(),
        surfaceContainer = 0xFFEDF1FA.toInt(), surfaceVariant = 0xFFDFE3EC.toInt(), onSurfaceVariant = 0xFF40454E.toInt(),
        outline = 0xFF6F7580.toInt(),
        ringTrack = 0xFFC5CCDA.toInt(), ringActive = 0xFF0B4FB3.toInt(), ringWarning = 0xFFB45309.toInt(),
    )
    val dark = PhdScheme(
        primary = 0xFFA8C8FF.toInt(), onPrimary = 0xFF002F68.toInt(), primaryContainer = 0xFF00458F.toInt(), onPrimaryContainer = 0xFFD8E6FF.toInt(),
        secondary = 0xFFB7C7E4.toInt(), onSecondary = 0xFF213047.toInt(), secondaryContainer = 0xFF384761.toInt(), onSecondaryContainer = 0xFFD7E3FF.toInt(),
        success = 0xFF6FD9C6.toInt(), onSuccess = 0xFF00382F.toInt(),
        error = 0xFFFFB4AB.toInt(), onError = 0xFF690005.toInt(), errorContainer = 0xFF93000A.toInt(), onErrorContainer = 0xFFFFDAD6.toInt(),
        background = 0xFF0F1318.toInt(), onBackground = 0xFFE1E2E9.toInt(), surface = 0xFF0F1318.toInt(), onSurface = 0xFFE1E2E9.toInt(),
        surfaceContainer = 0xFF1A2027.toInt(), surfaceVariant = 0xFF404750.toInt(), onSurfaceVariant = 0xFFC2C7D1.toInt(),
        outline = 0xFF8B919B.toInt(),
        ringTrack = 0xFF3B4350.toInt(), ringActive = 0xFFA8C8FF.toInt(), ringWarning = 0xFFE08A00.toInt(),
    )
}

/** WCAG 2.x contrast ratio (relative luminance of sRGB). */
object WcagContrast {
    fun luminance(argb: Int): Double {
        fun channel(v: Int): Double { val c = v / 255.0; return if (c <= 0.03928) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4) }
        return 0.2126 * channel((argb shr 16) and 0xFF) + 0.7152 * channel((argb shr 8) and 0xFF) + 0.0722 * channel(argb and 0xFF)
    }

    fun ratio(a: Int, b: Int): Double {
        val la = luminance(a); val lb = luminance(b)
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }

    const val TEXT_MIN = 4.5
    const val LARGE_TEXT_AND_UI_MIN = 3.0
}

/** Layout tokens (dp / sp as plain numbers so they can be unit-tested). */
object Dimens {
    const val MIN_TOUCH_TARGET_DP = 48
    const val SCREEN_PADDING_DP = 16
    const val CARD_PADDING_DP = 16
    const val CARD_GAP_DP = 12
    const val ICON_SIZE_DP = 44
    const val RING_SIZE_DP = 44
    const val CODE_TEXT_SP = 32
    const val BODY_TEXT_SP = 16
    const val MIN_TEXT_SP = 12
    const val PIN_KEY_SIZE_DP = 72
    /** Widths at which the dashboard switches layout. */
    const val COMPACT_MAX_WIDTH_DP = 600
    const val MEDIUM_MAX_WIDTH_DP = 840
    const val ANIMATION_MILLIS = 200
    /** Ring turns amber for the last seconds of a code. */
    const val WARNING_SECONDS = 5

    /** 1 column on phones, 2 on small tablets/foldables, 3 on large tablets. */
    fun gridColumns(widthDp: Int): Int = when { widthDp < COMPACT_MAX_WIDTH_DP -> 1; widthDp < MEDIUM_MAX_WIDTH_DP -> 2; else -> 3 }
}
