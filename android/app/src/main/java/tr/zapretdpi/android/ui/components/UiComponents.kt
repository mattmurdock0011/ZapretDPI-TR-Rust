package tr.zapretdpi.android.ui.components

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import tr.zapretdpi.android.R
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
fun BrandLogoMark(
    size: Dp,
    modifier: Modifier = Modifier
) {
    Image(
        painter = painterResource(id = R.drawable.ic_brand_logo),
        contentDescription = null,
        contentScale = ContentScale.Fit,
        modifier = modifier.size(size)
    )
}

private sealed interface ReleaseBlock {
    data class Heading(val text: String) : ReleaseBlock
    data class Bullet(val text: String) : ReleaseBlock
    data class Paragraph(val text: String) : ReleaseBlock
}

private fun parseReleaseBlocks(raw: String): List<ReleaseBlock> {
    val blocks = mutableListOf<ReleaseBlock>()
    val paraBuf = StringBuilder()

    fun flushPara() {
        val text = paraBuf.toString().trim()
        if (text.isNotEmpty()) {
            blocks.add(ReleaseBlock.Paragraph(text))
            paraBuf.setLength(0)
        }
    }

    val lines = raw.replace("\r\n", "\n").lines()
    for (line in lines) {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) {
            flushPara()
            continue
        }
        // Stop before desktop download tables & raw SHA-256 hex sections (verified automatically in-app)
        if (trimmed.startsWith("## ") && (
                trimmed.contains("SHA-256", ignoreCase = true) ||
                    trimmed.contains("İndirme", ignoreCase = true) ||
                    trimmed.contains("Download", ignoreCase = true) ||
                    trimmed.contains("Checksum", ignoreCase = true)
                )
        ) {
            flushPara()
            break
        }
        // Skip H1 release title (already rendered in sheet header with version delta pill)
        if (trimmed.startsWith("# ") && !trimmed.startsWith("## ")) {
            flushPara()
            continue
        }
        if (trimmed.startsWith("### ") || trimmed.startsWith("## ")) {
            flushPara()
            val heading = trimmed.trimStart('#').trim()
            if (heading.isNotEmpty()) {
                blocks.add(ReleaseBlock.Heading(heading))
            }
            continue
        }
        if (trimmed.startsWith("- ") || trimmed.startsWith("* ") || trimmed.startsWith("• ")) {
            flushPara()
            val bullet = trimmed.drop(2).trim()
            if (bullet.isNotEmpty()) {
                blocks.add(ReleaseBlock.Bullet(bullet))
            }
            continue
        }
        // Skip raw Markdown table rows if any appear inline
        if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
            flushPara()
            continue
        }
        if (paraBuf.isNotEmpty()) paraBuf.append(' ')
        paraBuf.append(trimmed)
    }
    flushPara()
    return blocks
}

private fun buildInlineMarkdown(
    text: String,
    boldColor: Color,
    codeBg: Color,
    codeColor: Color
): AnnotatedString = buildAnnotatedString {
    var i = 0
    val len = text.length
    while (i < len) {
        when {
            text.startsWith("**", i) -> {
                val end = text.indexOf("**", i + 2)
                if (end > i + 2) {
                    withStyle(SpanStyle(fontWeight = FontWeight.SemiBold, color = boldColor)) {
                        append(text.substring(i + 2, end))
                    }
                    i = end + 2
                } else {
                    append("**")
                    i += 2
                }
            }
            text[i] == '`' -> {
                val end = text.indexOf('`', i + 1)
                if (end > i + 1) {
                    withStyle(
                        SpanStyle(
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Medium,
                            fontSize = 0.92.em,
                            color = codeColor
                        )
                    ) {
                        append(text.substring(i + 1, end))
                    }
                    i = end + 1
                } else {
                    append('`')
                    i++
                }
            }
            text[i] == '[' -> {
                val closeBracket = text.indexOf(']', i + 1)
                val openParen = if (closeBracket in (i + 1) until (len - 1) && text[closeBracket + 1] == '(') {
                    closeBracket + 1
                } else {
                    -1
                }
                val closeParen = if (openParen > 0) text.indexOf(')', openParen + 1) else -1
                if (closeParen > openParen) {
                    withStyle(SpanStyle(fontWeight = FontWeight.Medium, color = boldColor)) {
                        append(text.substring(i + 1, closeBracket))
                    }
                    i = closeParen + 1
                } else {
                    append('[')
                    i++
                }
            }
            else -> {
                append(text[i])
                i++
            }
        }
    }
}

/**
 * Lightweight native Compose Markdown renderer for GitHub Release notes.
 * Formats headings, bullets, bold emphasis, and inline monospace code spans cleanly without raw syntax artifacts.
 */
@Composable
fun ReleaseNotesMarkdown(
    markdown: String,
    modifier: Modifier = Modifier
) {
    val blocks = remember(markdown) { parseReleaseBlocks(markdown) }
    val boldColor = MaterialTheme.colorScheme.onSurface
    val bodyColor = MaterialTheme.colorScheme.onSurfaceVariant
    val codeBg = Color.Transparent
    val codeColor = MaterialTheme.colorScheme.primary
    val accentColor = MaterialTheme.colorScheme.primary

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        blocks.forEachIndexed { idx, block ->
            when (block) {
                is ReleaseBlock.Heading -> {
                    Text(
                        text = block.text,
                        style = MaterialTheme.typography.titleSmall,
                        color = accentColor,
                        modifier = Modifier.padding(top = if (idx == 0) 0.dp else 6.dp)
                    )
                }
                is ReleaseBlock.Bullet -> {
                    val styled = remember(block.text, boldColor, codeBg, codeColor) {
                        buildInlineMarkdown(block.text, boldColor, codeBg, codeColor)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Text(
                            text = "•",
                            style = MaterialTheme.typography.bodyMedium,
                            color = accentColor
                        )
                        Text(
                            text = styled,
                            style = MaterialTheme.typography.bodyMedium,
                            color = bodyColor,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                is ReleaseBlock.Paragraph -> {
                    val styled = remember(block.text, boldColor, codeBg, codeColor) {
                        buildInlineMarkdown(block.text, boldColor, codeBg, codeColor)
                    }
                    Text(
                        text = styled,
                        style = MaterialTheme.typography.bodyMedium,
                        color = bodyColor
                    )
                }
            }
        }
    }
}

@Composable
fun ZapretFilterChip(
    selected: Boolean,
    onClick: () -> Unit,
    label: String,
    modifier: Modifier = Modifier
) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = { Text(label) },
        leadingIcon = if (selected) {
            {
                Icon(
                    imageVector = Icons.Outlined.Check,
                    contentDescription = null,
                    modifier = Modifier.size(FilterChipDefaults.IconSize)
                )
            }
        } else null,
        colors = FilterChipDefaults.filterChipColors(
            selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
            selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
            selectedLeadingIconColor = MaterialTheme.colorScheme.onPrimaryContainer
        ),
        modifier = modifier
    )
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
