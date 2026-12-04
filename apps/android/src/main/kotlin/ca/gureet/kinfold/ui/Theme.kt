// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
package ca.gureet.kinfold.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/**
 * The brand's colours (plan §16): tangerine on cream, night blue in the dark. Text in a colour
 * keeps a contrast of at least 4.5:1 with the background it sits on (WCAG 2.2 AA), in both themes:
 * that is why light mode's primary is [ember], a darker burnt orange, and why the status colours
 * are lighter in the dark.
 */
object Brand {
    val tangerine = Color(0xFFE8701F)
    val burnt = Color(0xFFC2550E)
    /** Burnt orange dark enough for text on cream (5.1:1), and for white text on it (5.5:1). */
    val ember = Color(0xFFB04A0A)
    val night = Color(0xFF1E2130)
    val cream = Color(0xFFFFF6EC)

    /** Something that works: green. */
    val ok: Color @Composable get() = if (isSystemInDarkTheme()) Color(0xFF81C784) else Color(0xFF2E7D32)

    /** Something to look at: amber, dark enough on cream for text. */
    val warn: Color @Composable get() = if (isSystemInDarkTheme()) Color(0xFFFFB74D) else Color(0xFF8A5300)

    /** Something broken: red. */
    val bad: Color @Composable get() = if (isSystemInDarkTheme()) Color(0xFFEF9A9A) else Color(0xFFC62828)
}

private val light = lightColorScheme(
    primary = Brand.ember,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFFFDBC8),
    onPrimaryContainer = Color(0xFF331200),
    secondary = Brand.night,
    onSecondary = Color.White,
    background = Brand.cream,
    onBackground = Brand.night,
    surface = Brand.cream,
    onSurface = Brand.night,
)

private val dark = darkColorScheme(
    primary = Brand.tangerine,
    onPrimary = Color(0xFF331200),
    primaryContainer = Color(0xFF7A3000),
    onPrimaryContainer = Color(0xFFFFDBC8),
    background = Brand.night,
    onBackground = Brand.cream,
    surface = Brand.night,
    onSurface = Brand.cream,
)

@Composable
fun KinfoldTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) dark else light, content = content)
}
