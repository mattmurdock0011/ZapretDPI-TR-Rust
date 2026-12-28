package tr.zapretdpi.android.ui.screens

import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.BatteryChargingFull
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.SystemUpdateAlt
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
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
import tr.zapretdpi.android.ui.components.BrandLogoMark
import tr.zapretdpi.android.ui.components.ReleaseNotesMarkdown
import tr.zapretdpi.android.ui.components.SectionTitle
import tr.zapretdpi.android.ui.components.ZapretFilterChip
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
    var showFullLogsSheet by rememberSaveable { mutableStateOf(false) }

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
                                shape = RoundedCornerShape(12.dp),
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
                            shape = RoundedCornerShape(12.dp),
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
                                ZapretFilterChip(
                                    selected = settings.language == lang,
                                    onClick = { onSelectLanguage(lang) },
                                    label = lang.nativeName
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
                                ZapretFilterChip(
                                    selected = settings.themeMode == mode,
                                    onClick = { onSelectTheme(mode) },
                                    label = label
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
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        BrandLogoMark(size = 44.dp)
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Text(
                                text = strings.appTitle,
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "${strings.versionLabel} ${BuildConfig.VERSION_NAME}",
                                style = MaterialTheme.typography.labelMedium.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontFeatureSettings = "tnum"
                                ),
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Text(
                        text = "ByeDPI v0.17.3, hev-socks5-tunnel v2.21.0, Zapret2 v1.0.9 (nfqws2)",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FilledTonalButton(
                        onClick = onCheckUpdates,
                        enabled = !checkingUpdate,
                        shape = RoundedCornerShape(12.dp),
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
                            contentDescription = strings.shareLogsAction,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = onCopyLogs,
                        enabled = logs.isNotEmpty()
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ContentCopy,
                            contentDescription = strings.copyLogsAction,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = onClearLogs,
                        enabled = logs.isNotEmpty()
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.DeleteOutline,
                            contentDescription = strings.clearLogsAction,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        item(key = "logs_terminal_preview") {
            Surface(
                color = semantics.terminalSurface,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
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
        var levelFilterOrdinal by rememberSaveable { mutableIntStateOf(-1) }
        val levelFilter = LogEntry.Level.entries.getOrNull(levelFilterOrdinal)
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
                    ZapretFilterChip(
                        selected = levelFilter == null,
                        onClick = { levelFilterOrdinal = -1 },
                        label = strings.logFilterAll
                    )
                    ZapretFilterChip(
                        selected = levelFilter == LogEntry.Level.WARN,
                        onClick = { levelFilterOrdinal = LogEntry.Level.WARN.ordinal },
                        label = strings.logFilterWarn
                    )
                    ZapretFilterChip(
                        selected = levelFilter == LogEntry.Level.ERROR,
                        onClick = { levelFilterOrdinal = LogEntry.Level.ERROR.ordinal },
                        label = strings.logFilterError
                    )
                }
                Surface(
                    color = semantics.terminalSurface,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                ) {
                    if (visibleLogs.isEmpty()) {
                        Text(
                            text = strings.logsEmptyLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = semantics.terminalText.copy(alpha = 0.78f),
                            modifier = Modifier.padding(14.dp)
                        )
                    } else {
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
    }

    if (updateInfo != null) {
        val isBusyUpdating = apkDownloadState is ApkDownloadState.Downloading ||
            apkDownloadState is ApkDownloadState.Verifying
        val busyState by rememberUpdatedState(isBusyUpdating)
        val sheetState = rememberModalBottomSheetState(
            skipPartiallyExpanded = true,
            confirmValueChange = { target -> !(busyState && target == SheetValue.Hidden) }
        )
        ModalBottomSheet(
            onDismissRequest = { if (!isBusyUpdating) onDismissUpdateDialog() },
            sheetState = sheetState,
            dragHandle = if (isBusyUpdating) null else {
                { BottomSheetDefaults.DragHandle() }
            },
            properties = ModalBottomSheetProperties(shouldDismissOnBackPress = !isBusyUpdating)
        ) {
            UpdateSheetContent(
                updateInfo = updateInfo,
                apkDownloadState = apkDownloadState,
                strings = strings,
                onDownloadAndInstallUpdate = onDownloadAndInstallUpdate,
                onCancelUpdateDownload = onCancelUpdateDownload,
                onOpenUrl = onOpenUrl,
                onDismissUpdateDialog = onDismissUpdateDialog
            )
        }
    }
}

@Composable
fun UpdateSheetContent(
    updateInfo: UpdateInfo,
    apkDownloadState: ApkDownloadState,
    strings: UiStrings,
    onDownloadAndInstallUpdate: () -> Unit,
    onCancelUpdateDownload: () -> Unit,
    onOpenUrl: (String) -> Unit,
    onDismissUpdateDialog: () -> Unit,
    modifier: Modifier = Modifier
) {
    val semantics = LocalSemanticColors.current
    val largeFont = LocalDensity.current.fontScale >= 1.5f
    val compactHeight = LocalConfiguration.current.screenHeightDp < 480
    val isBusyUpdating = apkDownloadState is ApkDownloadState.Downloading ||
        apkDownloadState is ApkDownloadState.Verifying
    val curVer = "v${updateInfo.currentVersion.trim().trimStart('v', 'V')}"
    val newVer = "v${updateInfo.latestVersion.trim().trimStart('v', 'V')}"

    val outerScrollMod = if (compactHeight) {
        Modifier.verticalScroll(rememberScrollState())
    } else {
        Modifier
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(outerScrollMod)
            .navigationBarsPadding()
            .padding(horizontal = 20.dp)
            .padding(top = if (isBusyUpdating) 16.dp else 0.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Branded sheet header with version delta pill and top-right Close icon (matches other sheets)
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            BrandLogoMark(size = 44.dp)
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = strings.updateAvailableTitle,
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = curVer,
                            style = MaterialTheme.typography.labelMedium.copy(
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum"
                            ),
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                        Text(
                            text = "→",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.78f)
                        )
                        Text(
                            text = newVer,
                            style = MaterialTheme.typography.labelMedium.copy(
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum"
                            ),
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                    }
                }
            }
            if (!isBusyUpdating) {
                IconButton(
                    onClick = onDismissUpdateDialog,
                    modifier = Modifier.defaultMinSize(minWidth = 48.dp, minHeight = 48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Close,
                        contentDescription = strings.closeAction,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Responsive scrollable release notes container (adapts cleanly to landscape & 2.0x text)
        val notesScroll = rememberScrollState()
        val notesBg = MaterialTheme.colorScheme.surfaceContainerLow
        val notesSizeMod = if (compactHeight) {
            Modifier.heightIn(min = 96.dp, max = 180.dp)
        } else {
            Modifier
                .weight(1f, fill = false)
                .heightIn(min = 96.dp, max = if (largeFont) 240.dp else 320.dp)
        }
        Surface(
            color = notesBg,
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)),
            modifier = Modifier
                .fillMaxWidth()
                .then(notesSizeMod)
        ) {
            Box(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(notesScroll)
                        .padding(start = 14.dp, end = 14.dp, top = 14.dp, bottom = 24.dp)
                ) {
                    ReleaseNotesMarkdown(
                        markdown = updateInfo.releaseNotes,
                        fallbackText = "$curVer -> $newVer"
                    )
                }
                if (notesScroll.canScrollForward) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .fillMaxWidth()
                            .height(42.dp)
                            .background(
                                Brush.verticalGradient(
                                    colors = listOf(
                                        Color.Transparent,
                                        notesBg.copy(alpha = 0.88f),
                                        notesBg
                                    )
                                )
                            )
                    )
                }
            }
        }

        // Live download / SHA-256 verification status
        when (apkDownloadState) {
            is ApkDownloadState.Downloading -> {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        LinearProgressIndicator(
                            progress = { apkDownloadState.percent / 100f },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(
                            text = strings.updateDownloadingLabel(apkDownloadState.percent),
                            style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            is ApkDownloadState.Verifying -> {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        Text(
                            text = strings.updateVerifyingLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            is ApkDownloadState.Ready -> {
                Surface(
                    color = semantics.connectedContainer,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Check,
                            contentDescription = null,
                            tint = semantics.onConnectedContainer,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = strings.updateReadyLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = semantics.onConnectedContainer
                        )
                    }
                }
            }
            is ApkDownloadState.Error -> {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = apkDownloadState.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
                    )
                }
            }
            else -> Unit
        }

        // Clean full-width button stack (primary CTA + uniform full-width secondary action, no lopsided row)
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (isBusyUpdating) {
                OutlinedButton(
                    onClick = onCancelUpdateDownload,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 48.dp)
                ) {
                    Text(strings.cancelAction)
                }
            } else if (updateInfo.downloadUrl != null) {
                Button(
                    onClick = onDownloadAndInstallUpdate,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 52.dp)
                ) {
                    Icon(
                        imageVector = if (apkDownloadState is ApkDownloadState.Ready) {
                            Icons.Outlined.Check
                        } else {
                            Icons.Outlined.SystemUpdateAlt
                        },
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (apkDownloadState is ApkDownloadState.Ready) {
                            strings.installVerifiedApkAction
                        } else {
                            strings.downloadAndInstallAction
                        },
                        style = MaterialTheme.typography.titleSmall
                    )
                }
                OutlinedButton(
                    onClick = { onOpenUrl(updateInfo.releaseUrl) },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 48.dp)
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(strings.openGithubAction)
                }
            } else {
                Button(
                    onClick = {
                        onOpenUrl(updateInfo.releaseUrl)
                        onDismissUpdateDialog()
                    },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 52.dp)
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = strings.openGithubAction,
                        style = MaterialTheme.typography.titleSmall
                    )
                }
            }
        }
    }
}
