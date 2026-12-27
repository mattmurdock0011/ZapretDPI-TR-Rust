package tr.zapretdpi.android.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import java.util.Locale

fun formatSpeed(bytesPerSec: Long): String {
    val b = bytesPerSec.coerceAtLeast(0L).toDouble()
    return when {
        b < 1024.0 -> "${b.toLong()} B/s"
        b < 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f KB/s", b / 1024.0)
        else -> String.format(Locale.US, "%.2f MB/s", b / (1024.0 * 1024.0))
    }
}

fun formatBytes(bytes: Long): String {
    val b = bytes.coerceAtLeast(0L).toDouble()
    return when {
        b < 1024.0 -> "${b.toLong()} B"
        b < 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f KB", b / 1024.0)
        b < 1024.0 * 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f MB", b / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

fun formatUptime(connectedSinceMs: Long, nowMs: Long): String {
    if (connectedSinceMs <= 0L) return "00:00:00"
    val totalSec = ((nowMs - connectedSinceMs) / 1000L).coerceAtLeast(0L)
    val h = totalSec / 3600L
    val m = (totalSec % 3600L) / 60L
    val s = totalSec % 60L
    return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
}

@Composable
fun SectionTitle(
    title: String,
    modifier: Modifier = Modifier
) {
    Text(
        text = title,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = modifier.padding(top = 8.dp, bottom = 4.dp)
    )
}

/**
 * Key-value telemetry row that switches to a vertical Column at high font scales (>= 1.5x)
 * so long DNS/speed/uptime values never truncate or squeeze labels.
 */
@Composable
fun TelemetryRow(
    label: String,
    value: String,
    tabular: Boolean = false,
    modifier: Modifier = Modifier
) {
    val largeFont = LocalDensity.current.fontScale >= 1.5f
    val valueStyle = MaterialTheme.typography.bodyMedium.copy(
        fontFeatureSettings = if (tabular) "tnum" else null,
        fontFamily = if (tabular) FontFamily.Monospace else MaterialTheme.typography.bodyMedium.fontFamily
    )

    if (largeFont) {
        Column(
            modifier = modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 48.dp)
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = value,
                style = valueStyle,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    } else {
        Row(
            modifier = modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 48.dp)
                .padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(end = 12.dp)
            )
            Text(
                text = value,
                style = valueStyle,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.End,
                modifier = Modifier.weight(1f, fill = false)
            )
        }
    }
}
