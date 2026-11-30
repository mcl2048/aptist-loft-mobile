package net.aptist.loft.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

enum class ThemeChoice(val darkOverride: Boolean?, val workspace: Boolean = false) {
    SYSTEM(null), LIGHT(false), DARK(true),
    WORKSPACE(null, true), WORKSPACE_LIGHT(false, true), WORKSPACE_DARK(true, true),
}
data class LoftColors(val secondaryText: Color, val divider: Color, val rail: Color,
    val warning: Color, val warningContainer: Color, val link: Color)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF3B63FB), onPrimary = Color.White,
    primaryContainer = Color(0xFF1B2549), onPrimaryContainer = Color(0xFFB2C2FF),
    background = Color(0xFF111113), onBackground = Color.White,
    surface = Color(0xFF1C1C1E), onSurface = Color.White,
    surfaceVariant = Color(0xFF1D1D1F), onSurfaceVariant = Color(0xFFA7ABB5),
    outline = Color(0xFF727782), error = Color(0xFFFF9494), errorContainer = Color(0xFF352024),
)
private val LightColors = lightColorScheme(
    primary = Color(0xFF3B63FB), onPrimary = Color.White,
    primaryContainer = Color(0xFFEAF0FF), onPrimaryContainer = Color(0xFF2D4FD5),
    background = Color(0xFFF6F7FA), onBackground = Color(0xFF17181C),
    surface = Color.White, onSurface = Color(0xFF17181C),
    surfaceVariant = Color(0xFFEFF1F6), onSurfaceVariant = Color(0xFF606572),
    outline = Color(0xFF727782), error = Color(0xFFB62632), errorContainer = Color(0xFFFFF0F1),
)
private val DarkExtras = LoftColors(Color(0xFFA7ABB5), Color(0xFF303238), Color(0xFF151517),
    Color(0xFFF7C46C), Color(0xFF302719), Color(0xFFB2C2FF))
private val LightExtras = LoftColors(Color(0xFF606572), Color(0xFFE1E4EC), Color(0xFFEFF1F6),
    Color(0xFF8A4B00), Color(0xFFFFF4DE), Color(0xFF2D4FD5))

// Mirror the default light and dark Workspace tokens in LOFT PHP's assets/css/loft-admin.css.
private val WorkspaceLightExtras = LoftColors(Color(0xFF595959), Color(0xFFE5E5E5), Color(0xFFFAFAFA),
    Color(0xFF7D4A00), Color(0xFFFFF4DE), Color(0xFF005FCC))
private val WorkspaceDarkExtras = LoftColors(Color(0xFFA1A1A1), Color(0xFF333333), Color(0xFF151515),
    Color(0xFFF3BA65), Color(0xFF302719), Color(0xFF75BAFF))
private val WorkspaceLightColors = lightColorScheme(
    primary = Color(0xFF171717), onPrimary = Color.White,
    primaryContainer = Color(0xFFE8E8E8), onPrimaryContainer = Color(0xFF171717),
    secondary = Color(0xFF595959), onSecondary = Color.White,
    secondaryContainer = Color(0xFFF2F2F2), onSecondaryContainer = Color(0xFF171717),
    tertiary = Color(0xFF087443), onTertiary = Color.White,
    tertiaryContainer = Color(0xFFE7F4EC), onTertiaryContainer = Color(0xFF087443),
    background = Color.White, onBackground = Color(0xFF171717),
    surface = Color.White, onSurface = Color(0xFF171717), surfaceTint = Color(0xFF171717),
    surfaceVariant = WorkspaceLightExtras.rail, onSurfaceVariant = WorkspaceLightExtras.secondaryText,
    surfaceContainerLowest = Color.White, surfaceContainerLow = WorkspaceLightExtras.rail,
    surfaceContainer = Color(0xFFF2F2F2), surfaceContainerHigh = Color(0xFFECECEC),
    surfaceContainerHighest = Color(0xFFE8E8E8),
    outline = Color(0xFF8C8C8C), outlineVariant = WorkspaceLightExtras.divider,
    inverseSurface = Color(0xFF292929), inverseOnSurface = Color(0xFFEDEDED), inversePrimary = Color(0xFFEDEDED),
    error = Color(0xFFB31B28), onError = Color.White,
    errorContainer = Color(0xFFFFE9EA), onErrorContainer = Color(0xFF83121C),
)
private val WorkspaceDarkColors = darkColorScheme(
    primary = Color(0xFFEDEDED), onPrimary = Color(0xFF171717),
    primaryContainer = Color(0xFF292929), onPrimaryContainer = Color(0xFFEDEDED),
    secondary = Color(0xFFA1A1A1), onSecondary = Color(0xFF171717),
    secondaryContainer = Color(0xFF1F1F1F), onSecondaryContainer = Color(0xFFEDEDED),
    tertiary = Color(0xFF69D8A0), onTertiary = Color(0xFF102418),
    tertiaryContainer = Color(0xFF172C21), onTertiaryContainer = Color(0xFF69D8A0),
    background = Color(0xFF0A0A0A), onBackground = Color(0xFFEDEDED),
    surface = Color(0xFF111111), onSurface = Color(0xFFEDEDED), surfaceTint = Color(0xFFEDEDED),
    surfaceVariant = Color(0xFF1F1F1F), onSurfaceVariant = WorkspaceDarkExtras.secondaryText,
    surfaceContainerLowest = Color(0xFF0A0A0A), surfaceContainerLow = WorkspaceDarkExtras.rail,
    surfaceContainer = Color(0xFF1B1B1B), surfaceContainerHigh = Color(0xFF232323),
    surfaceContainerHighest = Color(0xFF292929),
    outline = Color(0xFF6E6E6E), outlineVariant = WorkspaceDarkExtras.divider,
    inverseSurface = Color(0xFFEDEDED), inverseOnSurface = Color(0xFF171717), inversePrimary = Color(0xFF171717),
    error = Color(0xFFFF8389), onError = Color(0xFF27080B),
    errorContainer = Color(0xFF352024), onErrorContainer = Color(0xFFFFB3B6),
)

val LocalLoftColors = staticCompositionLocalOf { LightExtras }
private val LoftTypography = Typography(
    displaySmall = TextStyle(fontFamily = FontFamily.Default, fontSize = 36.sp, lineHeight = 44.sp, fontWeight = FontWeight.SemiBold),
    headlineSmall = TextStyle(fontFamily = FontFamily.Default, fontSize = 24.sp, lineHeight = 32.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontFamily = FontFamily.Default, fontSize = 16.sp, lineHeight = 24.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontFamily = FontFamily.Default, fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontFamily = FontFamily.Default, fontSize = 14.sp, lineHeight = 22.sp),
    bodySmall = TextStyle(fontFamily = FontFamily.Default, fontSize = 12.sp, lineHeight = 18.sp),
    labelLarge = TextStyle(fontFamily = FontFamily.Default, fontSize = 14.sp, lineHeight = 22.sp, fontWeight = FontWeight.Medium),
    labelSmall = TextStyle(fontFamily = FontFamily.Default, fontSize = 11.sp, lineHeight = 16.sp, fontWeight = FontWeight.Medium),
)

@Composable
fun LoftTheme(choice: ThemeChoice, content: @Composable () -> Unit) {
    val dark = choice.darkOverride ?: isSystemInDarkTheme()
    val (colors, extras) = when {
        choice.workspace -> if (dark) WorkspaceDarkColors to WorkspaceDarkExtras else WorkspaceLightColors to WorkspaceLightExtras
        dark -> DarkColors to DarkExtras
        else -> LightColors to LightExtras
    }
    CompositionLocalProvider(LocalLoftColors provides extras) {
        MaterialTheme(colorScheme = colors, typography = LoftTypography, content = content)
    }
}
