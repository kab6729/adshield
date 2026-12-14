package com.xiyue.adshield.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Blue = Color(0xFF3F6FE0)
private val BlueDark = Color(0xFF1B2A4A)

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF9DBBFF),
    secondary = Color(0xFF8FA6D8),
    background = Color(0xFF0E1420),
    surface = Color(0xFF161F2F),
    onBackground = Color(0xFFE6ECF8),
    onSurface = Color(0xFFE6ECF8),
)

private val LightScheme = lightColorScheme(
    primary = Blue,
    secondary = BlueDark,
    background = Color(0xFFF7F9FC),
    surface = Color(0xFFFFFFFF),
)

@Composable
fun AdShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkScheme else LightScheme,
        content = content
    )
}
