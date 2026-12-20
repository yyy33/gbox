package com.gbox.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import com.gbox.android.storage.ThemeMode

@Immutable
data class GboxSemanticPalette(
    val primaryText: Color,
    val primaryWash: Color,
    val successText: Color,
    val successWash: Color,
    val warningText: Color,
    val warningWash: Color,
    val errorText: Color,
    val errorWash: Color,
    val inkSubtle: Color,
    val dividerSubtle: Color,
)

private val LightSemantic = GboxSemanticPalette(
    primaryText = Color(0xFF1B56DB),
    primaryWash = Color(0xFFE8F0FE),
    successText = Color(0xFF0D6E5F),
    successWash = Color(0xFFE6F7F2),
    warningText = Color(0xFFA15507),
    warningWash = Color(0xFFFEF4E2),
    errorText = Color(0xFFB91C3B),
    errorWash = Color(0xFFFDECEF),
    inkSubtle = Color(0xFF6B7280),
    dividerSubtle = Color(0x0F0F172A),
)

private val DarkSemantic = GboxSemanticPalette(
    primaryText = Color(0xFF8AB4F8),
    primaryWash = Color(0xFF162744),
    successText = Color(0xFF5EEAD4),
    successWash = Color(0xFF102B25),
    warningText = Color(0xFFFCD34D),
    warningWash = Color(0xFF2E220D),
    errorText = Color(0xFFFDA4AF),
    errorWash = Color(0xFF33151D),
    inkSubtle = Color(0xFF838B99),
    dividerSubtle = Color(0x12FFFFFF),
)

val LocalGboxSemantic = staticCompositionLocalOf { LightSemantic }

private val LightColorScheme = lightColorScheme(
    primary = Color(0xFF1B56DB),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE8F0FE),
    onPrimaryContainer = Color(0xFF1B56DB),
    secondary = Color(0xFF1B56DB),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE8F0FE),
    onSecondaryContainer = Color(0xFF1B56DB),
    tertiary = Color(0xFF0D6E5F),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFE6F7F2),
    onTertiaryContainer = Color(0xFF0D6E5F),
    surface = Color(0xFFF8F9FB),
    onSurface = Color(0xFF111827),
    surfaceVariant = Color(0xFFECEFF4),
    onSurfaceVariant = Color(0xFF4B5563),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFF1F3F7),
    surfaceContainerHigh = Color(0xFFECEFF4),
    surfaceContainerHighest = Color(0xFFE5E9F0),
    background = Color(0xFFF8F9FB),
    onBackground = Color(0xFF111827),
    outline = Color(0x290F172A),
    outlineVariant = Color(0x0F0F172A),
    error = Color(0xFFB91C3B),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFDECEF),
    onErrorContainer = Color(0xFFB91C3B),
    inverseSurface = Color(0xFF1F242D),
    inverseOnSurface = Color(0xFFF9FAFB),
)

private val DarkColorScheme = darkColorScheme(
    primary = Color(0xFF8AB4F8),
    onPrimary = Color(0xFF0B1220),
    primaryContainer = Color(0xFF162744),
    onPrimaryContainer = Color(0xFF8AB4F8),
    secondary = Color(0xFF8AB4F8),
    onSecondary = Color(0xFF0B1220),
    secondaryContainer = Color(0xFF162744),
    onSecondaryContainer = Color(0xFF8AB4F8),
    tertiary = Color(0xFF5EEAD4),
    onTertiary = Color(0xFF0B1220),
    tertiaryContainer = Color(0xFF102B25),
    onTertiaryContainer = Color(0xFF5EEAD4),
    surface = Color(0xFF111318),
    onSurface = Color(0xFFF3F4F6),
    surfaceVariant = Color(0xFF242831),
    onSurfaceVariant = Color(0xFFB0B7C3),
    surfaceContainerLowest = Color(0xFF191C22),
    surfaceContainerLow = Color(0xFF191C22),
    surfaceContainer = Color(0xFF1D2027),
    surfaceContainerHigh = Color(0xFF242831),
    surfaceContainerHighest = Color(0xFF2C323E),
    background = Color(0xFF111318),
    onBackground = Color(0xFFF3F4F6),
    outline = Color(0x29FFFFFF),
    outlineVariant = Color(0x12FFFFFF),
    error = Color(0xFFFDA4AF),
    onError = Color(0xFF0B1220),
    errorContainer = Color(0xFF33151D),
    onErrorContainer = Color(0xFFFDA4AF),
    inverseSurface = Color(0xFF2C323E),
    inverseOnSurface = Color(0xFFF9FAFB),
)

private val GboxTypography = Typography(
    headlineSmall = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Medium, lineHeight = 28.sp),
    titleLarge = TextStyle(fontSize = 20.sp, fontWeight = FontWeight.Medium, lineHeight = 26.sp),
    titleMedium = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.Medium, lineHeight = 21.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Normal, lineHeight = 20.sp),
    bodySmall = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.Normal, lineHeight = 18.sp),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Medium, lineHeight = 16.sp),
)

val TabularNumberStyle = TextStyle(
    fontFeatureSettings = "tnum",
    fontFamily = FontFamily.SansSerif,
)

@Composable
fun GboxTheme(
    themeMode: ThemeMode,
    content: @Composable () -> Unit,
) {
    val dark = when (themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    val scheme = if (dark) DarkColorScheme else LightColorScheme
    val semantic = if (dark) DarkSemantic else LightSemantic

    CompositionLocalProvider(LocalGboxSemantic provides semantic) {
        MaterialTheme(
            colorScheme = scheme,
            typography = GboxTypography,
            content = content,
        )
    }
}
