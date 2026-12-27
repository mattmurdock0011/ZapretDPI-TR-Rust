package tr.zapretdpi.android.ui.screens

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BatteryChargingFull
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.SystemUpdateAlt
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import tr.zapretdpi.android.BuildConfig
import tr.zapretdpi.android.data.ApkDownloadState
import tr.zapretdpi.android.data.AppLanguage
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.LogEntry
import tr.zapretdpi.android.data.RuntimeSnapshot
import tr.zapretdpi.android.data.ThemeMode
import tr.zapretdpi.android.data.UpdateInfo
import tr.zapretdpi.android.ui.components.SectionTitle
import tr.zapretdpi.android.ui.i18n.UiStrings
import tr.zapretdpi.android.ui.theme.LocalSemanticColors

private const val LOG_PREVIEW_COUNT = 6

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    settings: AppSettings,
    runtime: RuntimeSnapshot,
    logs: List<LogEntry>,
    probingRoot: Boolean,
    batteryExempt: Boolean,
    checkingUpdate: Boolean,
    updateInfo: UpdateInfo?,
    apkDownloadState: ApkDownloadState,
    strings: UiStrings,
    onRequestBatteryExemption: () -> Unit,
    onToggleAutoStartBoot: (Boolean) -> Unit,
    onToggleAutoConnect: (Boolean) -> Unit,
    onRecheckRoot: () -> Unit,
    onSelectLanguage: (AppLanguage) -> Unit,
    onSelectTheme: (ThemeMode) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit,
    onCopyLogs: () -> Unit,
    onShareLogs: () -> Unit,
    onClearLogs: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadAndInstallUpdate: () -> Unit,
    onCancelUpdateDownload: () -> Unit,
    onOpenUrl: (String) -> Unit,
    onDismissUpdateDialog: () -> Unit,
    modifier: Modifier = Modifier
) {
    val semantics = LocalSemanticColors.current
    val reversedLogs = remember(logs) { logs.asReversed() }
    val previewLogs = remember(reversedLogs) { reversedLogs.take(LOG_PREVIEW_COUNT) }
    var showFullLogsSheet by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. System & Background
        item(key = "sec_sys_title") {
            SectionTitle(title = strings.systemSectionTitle)
        }

        item(key = "sec_sys_card") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.BatteryChargingFull,
                                contentDescription = null,
                                tint = if (batteryExempt) semantics.connected else semantics.warning,
                                modifier = Modifier.size(20.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = strings.batteryOptLabel,
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    text = if (batteryExempt) strings.batteryOptExempt else strings.batteryOptRestricted,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        if (!batteryExempt) {
                            OutlinedButton(
                                onClick = onRequestBatteryExemption,
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.batteryOptAction)
                            }
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 60.dp)
                            .toggleable(
                                value = settings.autoStartOnBoot,
                                role = Role.Switch,
                                onValueChange = { onToggleAutoStartBoot(it) }
                            )
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(strings.autoStartBootLabel, style = MaterialTheme.typography.titleSmall)
                            Text(
                                strings.autoStartBootDesc,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = settings.autoStartOnBoot, onCheckedChange = null)
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 60.dp)
                            .toggleable(
                                value = settings.autoConnectOnLaunch,
                                role = Role.Switch,
                                onValueChange = { onToggleAutoConnect(it) }
                            )
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(strings.autoConnectLabel, style = MaterialTheme.typography.titleSmall)
                            Text(
                                strings.autoConnectDesc,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = settings.autoConnectOnLaunch, onCheckedChange = null)
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    // Stacked column layout matching Battery Optimization row (never crushes at 2.0x scale)
                    val localizedRootStatus = when {
                        probingRoot -> strings.rootCheckingNote
                        runtime.rootDetail == "OK" -> strings.rootReadyNote
                        runtime.rootDetail == "NO_ROOT" -> strings.rootMissingNote
                        runtime.rootDetail == "NO_NFQUEUE" -> strings.rootNoNfqueueNote
                        runtime.rootDetail == "NO_IPTABLES" -> strings.rootNoIptablesNote
                        runtime.rootDetail.isBlank() -> strings.rootNotCheckedNote
                        else -> runtime.rootDetail
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = localizedRootStatus,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedButton(
                            onClick = onRecheckRoot,
                            enabled = !probingRoot,
                            modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                        ) {
                            if (probingRoot) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Outlined.Refresh,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(strings.recheckRootAction)
                        }
                    }
                }
            }
        }

        // 2. Appearance & Language
        item(key = "sec_app_title") {
            SectionTitle(title = strings.appearanceSectionTitle)
        }

        item(key = "sec_appearance_card") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(strings.languageLabel, style = MaterialTheme.typography.titleSmall)
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            AppLanguage.entries.forEach { lang ->
                                FilterChip(
                                    selected = settings.language == lang,
                                    onClick = { onSelectLanguage(lang) },
                                    label = { Text(lang.nativeName) }
                                )
                            }
                        }
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(strings.themeLabel, style = MaterialTheme.typography.titleSmall)
                        val themes = listOf(
                            ThemeMode.SYSTEM to strings.themeSystem,
                            ThemeMode.DARK to strings.themeDark,
                            ThemeMode.LIGHT to strings.themeLight
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            themes.forEach { (mode, label) ->
                                FilterChip(
                                    selected = settings.themeMode == mode,
                                    onClick = { onSelectTheme(mode) },
                                    label = { Text(label) }
                                )
                            }
                        }
                    }

                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 52.dp)
                                .toggleable(
                                    value = settings.useDynamicColor,
                                    role = Role.Switch,
                                    onValueChange = { onToggleDynamicColor(it) }
                                ),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(strings.dynamicColorLabel, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    strings.dynamicColorDesc,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(checked = settings.useDynamicColor, onCheckedChange = null)
                        }
                    }
                }
            }
        }

        // 3. About & Updates
        item(key = "sec_about_title") {
            SectionTitle(title = strings.aboutSectionTitle)
        }

        item(key = "sec_about_card") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = strings.appTitle,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            text = "${strings.versionLabel} ${BuildConfig.VERSION_NAME}",
                            style = MaterialTheme.typography.labelLarge.copy(fontFeatureSettings = "tnum"),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = "ByeDPI v0.17.3, hev-socks5-tunnel v2.21.0, Zapret2 v1.0.9 (nfqws2)",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FilledTonalButton(
                        onClick = onCheckUpdates,
                        enabled = !checkingUpdate,
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 48.dp)
                    ) {
                        if (checkingUpdate) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(8.dp))
                            Text(strings.checkingUpdateLabel)
                        } else {
                            Icon(
                                imageVector = Icons.Outlined.SystemUpdateAlt,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(strings.checkUpdateAction)
                        }
                    }
                }
            }
        }

        // 4. Live Engine Logs (single continuous terminal surface + full viewer sheet)
        item(key = "sec_logs_header") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                SectionTitle(
                    title = strings.logsSectionTitle,
                    modifier = Modifier.weight(1f)
                )
                Row {
                    IconButton(
                        onClick = onShareLogs,
                        enabled = logs.isNotEmpty()
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Share,
                            contentDescription = strings.shareLogsAction
                        )
                    }
                    IconButton(
                        onClick = onCopyLogs,
                        enabled = logs.isNotEmpty()
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ContentCopy,
                            contentDescription = strings.copyLogsAction
                        )
                    }
                    IconButton(
                        onClick = onClearLogs,
                        enabled = logs.isNotEmpty()
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.DeleteOutline,
                            contentDescription = strings.clearLogsAction
                        )
                    }
                }
            }
        }

        item(key = "logs_terminal_preview") {
            Surface(
                color = semantics.terminalSurface,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (previewLogs.isEmpty()) {
                        Text(
                            text = strings.logsEmptyLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = semantics.terminalText.copy(alpha = 0.78f)
                        )
                    } else {
                        SelectionContainer {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                previewLogs.forEach { entry ->
                                    val lineColor = when (entry.level) {
                                        LogEntry.Level.ERROR -> semantics.terminalError
                                        LogEntry.Level.WARN -> semantics.terminalWarning
                                        LogEntry.Level.INFO -> semantics.terminalText
                                    }
                                    Text(
                                        text = "[${entry.timestamp}] [${entry.tag}] ${entry.message}",
                                        style = MaterialTheme.typography.bodySmall.copy(
                                            fontFamily = FontFamily.Monospace,
                                            fontFeatureSettings = "tnum"
                                        ),
                                        color = lineColor
                                    )
                                }
                            }
                        }
                        if (reversedLogs.size > LOG_PREVIEW_COUNT) {
                            TextButton(
                                onClick = { showFullLogsSheet = true },
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(
                                    text = strings.openFullLogsAction(reversedLogs.size),
                                    color = semantics.terminalText
                                )
                            }
                        }
                    }
                }
            }
        }

        item(key = "settings_bottom_spacer") {
            Spacer(Modifier.height(12.dp))
        }
    }

    // Full virtualized terminal sheet with level filter chips, share, copy, and text selection
    if (showFullLogsSheet) {
        var levelFilter by remember { mutableStateOf<LogEntry.Level?>(null) }
        val visibleLogs = remember(reversedLogs, levelFilter) {
            if (levelFilter == null) reversedLogs else reversedLogs.filter { it.level == levelFilter }
        }
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showFullLogsSheet = false },
            sheetState = sheetState
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 16.dp)
                    .padding(bottom = 20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = strings.logsSectionTitle,
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = onShareLogs, enabled = logs.isNotEmpty()) {
                        Icon(Icons.Outlined.Share, contentDescription = strings.shareLogsAction)
                    }
                    IconButton(onClick = onCopyLogs, enabled = logs.isNotEmpty()) {
                        Icon(Icons.Outlined.ContentCopy, contentDescription = strings.copyLogsAction)
                    }
                    TextButton(
                        onClick = { showFullLogsSheet = false },
                        modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                    ) {
                        Text(strings.doneAction)
                    }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = levelFilter == null,
                        onClick = { levelFilter = null },
                        label = { Text(strings.logFilterAll) }
                    )
                    FilterChip(
                        selected = levelFilter == LogEntry.Level.WARN,
                        onClick = { levelFilter = LogEntry.Level.WARN },
                        label = { Text(strings.logFilterWarn) }
                    )
                    FilterChip(
                        selected = levelFilter == LogEntry.Level.ERROR,
                        onClick = { levelFilter = LogEntry.Level.ERROR },
                        label = { Text(strings.logFilterError) }
                    )
                }
                Surface(
                    color = semantics.terminalSurface,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                ) {
                    LazyColumn(
                        contentPadding = PaddingValues(14.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(visibleLogs, key = { "full_log_${it.id}" }) { entry ->
                            val lineColor = when (entry.level) {
                                LogEntry.Level.ERROR -> semantics.terminalError
                                LogEntry.Level.WARN -> semantics.terminalWarning
                                LogEntry.Level.INFO -> semantics.terminalText
                            }
                            SelectionContainer {
                                Text(
                                    text = "[${entry.timestamp}] [${entry.tag}] ${entry.message}",
                                    style = MaterialTheme.typography.bodySmall.copy(
                                        fontFamily = FontFamily.Monospace,
                                        fontFeatureSettings = "tnum"
                                    ),
                                    color = lineColor
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (updateInfo != null) {
        val isBusyUpdating = apkDownloadState is ApkDownloadState.Downloading ||
            apkDownloadState is ApkDownloadState.Verifying
        AlertDialog(
            onDismissRequest = { if (!isBusyUpdating) onDismissUpdateDialog() },
            title = { Text("${strings.updateAvailableTitle} (${updateInfo.latestVersion})") },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = updateInfo.releaseNotes.ifBlank {
                            "${updateInfo.currentVersion} -> ${updateInfo.latestVersion}"
                        }.take(1400),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    when (apkDownloadState) {
                        is ApkDownloadState.Downloading -> {
                            LinearProgressIndicator(
                                progress = { apkDownloadState.percent / 100f },
                                modifier = Modifier.fillMaxWidth()
                            )
                            Text(
                                text = strings.updateDownloadingLabel(apkDownloadState.percent),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        is ApkDownloadState.Verifying -> {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            Text(
                                text = strings.updateVerifyingLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        is ApkDownloadState.Ready -> {
                            Text(
                                text = strings.updateReadyLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = semantics.connected
                            )
                        }
                        is ApkDownloadState.Error -> {
                            Text(
                                text = apkDownloadState.message,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                        else -> Unit
                    }
                }
            },
            confirmButton = {
                if (updateInfo.downloadUrl != null) {
                    TextButton(
                        onClick = onDownloadAndInstallUpdate,
                        enabled = !isBusyUpdating,
                        modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                    ) {
                        Text(
                            if (apkDownloadState is ApkDownloadState.Ready) {
                                strings.installVerifiedApkAction
                            } else {
                                strings.downloadAndInstallAction
                            }
                        )
                    }
                } else {
                    TextButton(
                        onClick = {
                            onOpenUrl(updateInfo.releaseUrl)
                            onDismissUpdateDialog()
                        },
                        modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                    ) {
                        Text(strings.openGithubAction)
                    }
                }
            },
            dismissButton = {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (updateInfo.downloadUrl != null && !isBusyUpdating) {
                        TextButton(
                            onClick = { onOpenUrl(updateInfo.releaseUrl) },
                            modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                        ) {
                            Text(strings.openGithubAction)
                        }
                    }
                    TextButton(
                        onClick = if (isBusyUpdating) onCancelUpdateDownload else onDismissUpdateDialog,
                        modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                    ) {
                        Text(if (isBusyUpdating) strings.cancelAction else strings.closeAction)
                    }
                }
            }
        )
    }
}
