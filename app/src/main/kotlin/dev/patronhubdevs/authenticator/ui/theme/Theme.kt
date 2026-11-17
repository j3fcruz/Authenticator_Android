package dev.patronhubdevs.authenticator.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import dev.patronhubdevs.authenticator.feature.design.Dimens
import dev.patronhubdevs.authenticator.feature.design.PhdPalette
import dev.patronhubdevs.authenticator.feature.design.PhdScheme
import dev.patronhubdevs.authenticator.feature.settings.ThemeMode

/** Extra tokens Material 3 has no slot for. All colours come from the unit-tested [PhdPalette]. */
@Immutable
data class PhdExtraColors(val success: Color, val onSuccess: Color, val ringTrack: Color, val ringActive: Color, val ringWarning: Color, val surfaceContainer: Color)

val LocalPhdColors = staticCompositionLocalOf { extras(PhdPalette.light) }

private fun c(argb: Int) = Color(argb)

private fun extras(s: PhdScheme) = PhdExtraColors(c(s.success), c(s.onSuccess), c(s.ringTrack), c(s.ringActive), c(s.ringWarning), c(s.surfaceContainer))

private fun scheme(s: PhdScheme, dark: Boolean): ColorScheme = if (dark) darkColorScheme(
    primary = c(s.primary), onPrimary = c(s.onPrimary), primaryContainer = c(s.primaryContainer), onPrimaryContainer = c(s.onPrimaryContainer),
    secondary = c(s.secondary), onSecondary = c(s.onSecondary), secondaryContainer = c(s.secondaryContainer), onSecondaryContainer = c(s.onSecondaryContainer),
    error = c(s.error), onError = c(s.onError), errorContainer = c(s.errorContainer), onErrorContainer = c(s.onErrorContainer),
    background = c(s.background), onBackground = c(s.onBackground), surface = c(s.surface), onSurface = c(s.onSurface),
    surfaceVariant = c(s.surfaceVariant), onSurfaceVariant = c(s.onSurfaceVariant), outline = c(s.outline), surfaceContainer = c(s.surfaceContainer),
) else lightColorScheme(
    primary = c(s.primary), onPrimary = c(s.onPrimary), primaryContainer = c(s.primaryContainer), onPrimaryContainer = c(s.onPrimaryContainer),
    secondary = c(s.secondary), onSecondary = c(s.onSecondary), secondaryContainer = c(s.secondaryContainer), onSecondaryContainer = c(s.onSecondaryContainer),
    error = c(s.error), onError = c(s.onError), errorContainer = c(s.errorContainer), onErrorContainer = c(s.onErrorContainer),
    background = c(s.background), onBackground = c(s.onBackground), surface = c(s.surface), onSurface = c(s.onSurface),
    surfaceVariant = c(s.surfaceVariant), onSurfaceVariant = c(s.onSurfaceVariant), outline = c(s.outline), surfaceContainer = c(s.surfaceContainer),
)

/** OTP digits: monospace with tabular figures so codes never "jump" while refreshing. */
val CodeTextStyle = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, fontSize = Dimens.CODE_TEXT_SP.sp, letterSpacing = 1.5.sp, fontFeatureSettings = "tnum")

private val PhdTypography = Typography()

/** Letter-avatar colours (white text, contrast ≥ 4.5:1 against each). */
val AvatarColors = listOf(Color(0xFF0B4FB3), Color(0xFF00695C), Color(0xFF6A3FB5), Color(0xFFB3261E), Color(0xFF8A4B00), Color(0xFF2E5E2E), Color(0xFF7A3B69), Color(0xFF3D4F6B))

@Composable
fun PhdTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = when (mode) { ThemeMode.SYSTEM -> isSystemInDarkTheme(); ThemeMode.LIGHT -> false; ThemeMode.DARK -> true }
    val tokens = if (dark) PhdPalette.dark else PhdPalette.light
    androidx.compose.runtime.CompositionLocalProvider(LocalPhdColors provides extras(tokens)) {
        MaterialTheme(colorScheme = scheme(tokens, dark), typography = PhdTypography, content = content)
    }
}
