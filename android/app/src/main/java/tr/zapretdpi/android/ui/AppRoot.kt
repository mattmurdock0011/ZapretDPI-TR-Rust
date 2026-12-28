package tr.zapretdpi.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filterIsInstance
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.ui.i18n.AppStrings
import tr.zapretdpi.android.ui.screens.ConnectScreen
import tr.zapretdpi.android.ui.screens.NetworkScreen
import tr.zapretdpi.android.ui.screens.ProfilesScreen
import tr.zapretdpi.android.ui.screens.SettingsScreen
import tr.zapretdpi.android.ui.theme.LocalSemanticColors
import tr.zapretdpi.android.ui.theme.ZapretTheme

private enum class AppTab(
    val unselectedIcon: ImageVector,
    val selectedIcon: ImageVector
) {
    CONNECT(Icons.Outlined.Shield, Icons.Filled.Shield),
    PROFILES(Icons.Outlined.Tune, Icons.Filled.Tune),
    NETWORK(Icons.Outlined.Dns, Icons.Filled.Dns),
    SETTINGS(Icons.Outlined.Settings, Icons.Filled.Settings)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppRoot(
    viewModel: MainViewModel,
    onRequestBatteryExemption: () -> Unit,
    onOpenNetworkSettings: () -> Unit,
    onShareLogs: () -> Unit,
    onOpenUrl: (String) -> Unit
) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val runtime by viewModel.runtime.collectAsStateWithLifecycle()
    val logs by viewModel.logs.collectAsStateWithLifecycle()
    val dnsTesting by viewModel.dnsTesting.collectAsStateWithLifecycle()
    val dnsReport by viewModel.dnsReport.collectAsStateWithLifecycle()
    val scanning by viewModel.scanning.collectAsStateWithLifecycle()
    val scanResults by viewModel.scanResults.collectAsStateWithLifecycle()
    val scanFailedEmpty by viewModel.scanFailedEmpty.collectAsStateWithLifecycle()
    val installedApps by viewModel.installedApps.collectAsStateWithLifecycle()
    val loadingApps by viewModel.loadingApps.collectAsStateWithLifecycle()
    val probingRoot by viewModel.probingRoot.collectAsStateWithLifecycle()
    val batteryExempt by viewModel.batteryExempt.collectAsStateWithLifecycle()
    val privateDnsActive by viewModel.privateDnsActive.collectAsStateWithLifecycle()
    val checkingUpdate by viewModel.checkingUpdate.collectAsStateWithLifecycle()
    val updateInfo by viewModel.updateInfo.collectAsStateWithLifecycle()
    val apkDownloadState by viewModel.apkDownloadState.collectAsStateWithLifecycle()

    val strings = remember(settings.language) { AppStrings.forLanguage(settings.language) }
    val snackbarHostState = remember { SnackbarHostState() }
    val clipboard = LocalClipboardManager.current
    // Store ordinal Int in rememberSaveable so R8 minification never breaks enum serialization
    var currentTabIdx by rememberSaveable { mutableIntStateOf(0) }
    val currentTab = AppTab.entries.getOrElse(currentTabIdx) { AppTab.CONNECT }
    val selectTab: (AppTab) -> Unit = { tab -> currentTabIdx = tab.ordinal }

    // Standard Android multi-tab back behavior: return to start destination before exiting
    BackHandler(enabled = currentTab != AppTab.CONNECT) {
        selectTab(AppTab.CONNECT)
    }

    // Filter to ShowSnackbar only so non-snackbar events never cancel an active Undo snackbar
    LaunchedEffect(viewModel) {
        viewModel.events
            .filterIsInstance<UiEvent.ShowSnackbar>()
            .collectLatest { event ->
                val res = snackbarHostState.showSnackbar(
                    message = event.message,
                    actionLabel = event.actionLabel,
                    duration = if (event.actionLabel != null) SnackbarDuration.Long else SnackbarDuration.Short
                )
                if (res == SnackbarResult.ActionPerformed) {
                    event.onAction?.invoke()
                }
            }
    }

    ZapretTheme(
        themeMode = settings.themeMode,
        useDynamicColor = settings.useDynamicColor
    ) {
        val semantics = LocalSemanticColors.current

        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useRail = maxWidth >= 600.dp

            val tabLabel: (AppTab) -> String = { tab ->
                when (tab) {
                    AppTab.CONNECT -> strings.navConnect
                    AppTab.PROFILES -> strings.navProfiles
                    AppTab.NETWORK -> strings.navNetwork
                    AppTab.SETTINGS -> strings.navSettings
                }
            }

            val topBarTitle = when (currentTab) {
                AppTab.CONNECT -> strings.appTitle
                AppTab.PROFILES -> strings.profilesTitle
                AppTab.NETWORK -> strings.networkTitle
                AppTab.SETTINGS -> strings.settingsTitle
            }

            Scaffold(
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                topBar = {
                    Column {
                        TopAppBar(
                            title = {
                                Text(
                                    text = topBarTitle,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            actions = {
                                if (currentTab != AppTab.CONNECT && runtime.connectionState == ConnectionState.CONNECTED) {
                                    val chipShape = RoundedCornerShape(8.dp)
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier
                                            .defaultMinSize(minHeight = 48.dp)
                                            .padding(end = 8.dp)
                                            .clip(chipShape)
                                            .clickable(
                                                role = Role.Button,
                                                onClickLabel = strings.openConnectTabAction
                                            ) { selectTab(AppTab.CONNECT) }
                                            .padding(horizontal = 4.dp)
                                    ) {
                                        Surface(
                                            color = semantics.connectedContainer,
                                            shape = chipShape
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Filled.Shield,
                                                    contentDescription = null,
                                                    tint = semantics.onConnectedContainer,
                                                    modifier = Modifier.size(14.dp)
                                                )
                                                Text(
                                                    text = strings.stateConnected,
                                                    style = MaterialTheme.typography.labelMedium,
                                                    color = semantics.onConnectedContainer
                                                )
                                            }
                                        }
                                    }
                                }
                            },
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = MaterialTheme.colorScheme.surface,
                                titleContentColor = MaterialTheme.colorScheme.onSurface
                            )
                        )
                        HorizontalDivider(
                            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)
                        )
                    }
                },
                bottomBar = {
                    if (!useRail) {
                        Column {
                            HorizontalDivider(
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)
                            )
                            NavigationBar {
                                AppTab.entries.forEach { tab ->
                                    val selected = currentTab == tab
                                    NavigationBarItem(
                                        selected = selected,
                                        onClick = { selectTab(tab) },
                                        icon = {
                                            Icon(
                                                imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                                contentDescription = null
                                            )
                                        },
                                        label = {
                                            Text(
                                                text = tabLabel(tab),
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (useRail) {
                        // Scaffold already applies WindowInsets.safeDrawing via innerPadding
                        NavigationRail(windowInsets = WindowInsets(0)) {
                            AppTab.entries.forEach { tab ->
                                val selected = currentTab == tab
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { selectTab(tab) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = null
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = tabLabel(tab),
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                )
                            }
                        }
                    }

                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.TopCenter
                    ) {
                        val contentMod = Modifier
                            .fillMaxSize()
                            .widthIn(max = 720.dp)

                        when (currentTab) {
                            AppTab.CONNECT -> ConnectScreen(
                                settings = settings,
                                runtime = runtime,
                                probingRoot = probingRoot,
                                batteryExempt = batteryExempt,
                                privateDnsActive = privateDnsActive,
                                strings = strings,
                                onToggleConnect = { viewModel.toggleConnection() },
                                onSelectEngineMode = { viewModel.setEngineMode(it) },
                                onSelectPreset = { id ->
                                    viewModel.selectPreset(id, strings.profileChangedRestarting)
                                },
                                onRequestBatteryExemption = onRequestBatteryExemption,
                                onOpenNetworkSettings = onOpenNetworkSettings,
                                modifier = contentMod
                            )

                            AppTab.PROFILES -> ProfilesScreen(
                                settings = settings,
                                scanning = scanning,
                                scanResults = scanResults,
                                scanFailedEmpty = scanFailedEmpty,
                                strings = strings,
                                onSelectPreset = { id ->
                                    viewModel.selectPreset(id, strings.profileChangedRestarting)
                                },
                                onSaveCustomStrategy = { b, n ->
                                    viewModel.saveCustomStrategy(b, n, strings.strategySavedMsg)
                                },
                                onRunScan = { domain -> viewModel.runProfileScan(domain) },
                                onCancelScan = { viewModel.cancelProfileScan() },
                                onApplyScannedProfile = { id ->
                                    if (tr.zapretdpi.android.engine.EngineStateStore.isActive()) {
                                        viewModel.selectPreset(id, strings.profileChangedRestarting)
                                    } else {
                                        viewModel.selectPreset(id)
                                        viewModel.emitSnackbar(
                                            message = strings.scannerAppliedMsg,
                                            actionLabel = strings.actionConnect,
                                            onAction = { viewModel.connect() }
                                        )
                                    }
                                },
                                modifier = contentMod
                            )

                            AppTab.NETWORK -> NetworkScreen(
                                settings = settings,
                                dnsTesting = dnsTesting,
                                dnsReport = dnsReport,
                                installedApps = installedApps,
                                loadingApps = loadingApps,
                                strings = strings,
                                onSelectDns = { viewModel.setDnsProvider(it) },
                                onSaveCustomDns = { raw ->
                                    viewModel.saveCustomDnsServers(
                                        rawServers = raw,
                                        savedMsg = strings.customDnsSavedMsg,
                                        reconnectHint = strings.applyAndReconnectHint,
                                        reconnectActionLabel = strings.reconnectAction
                                    )
                                },
                                onRunDnsTest = { viewModel.runDnsTest() },
                                onSelectFilterMode = { viewModel.setFilterMode(it) },
                                onAddDomain = { toHost, d ->
                                    viewModel.addDomain(
                                        toHostlist = toHost,
                                        rawDomain = d,
                                        reconnectHint = strings.applyAndReconnectHint,
                                        reconnectActionLabel = strings.reconnectAction
                                    )
                                },
                                onRemoveDomain = { fromHost, d ->
                                    viewModel.removeDomain(
                                        fromHostlist = fromHost,
                                        domain = d,
                                        removedMsg = strings.domainRemovedMsg(d),
                                        undoLabel = strings.undoAction,
                                        reconnectHint = strings.applyAndReconnectHint,
                                        reconnectActionLabel = strings.reconnectAction
                                    )
                                },
                                onResetDomainList = { isHost ->
                                    viewModel.resetDomainList(
                                        isHostlist = isHost,
                                        resetMsg = strings.listResetMsg,
                                        undoLabel = strings.undoAction,
                                        reconnectHint = strings.applyAndReconnectHint,
                                        reconnectActionLabel = strings.reconnectAction
                                    )
                                },
                                onSelectAppFilterMode = { viewModel.setAppFilterMode(it) },
                                onOpenAppPicker = { viewModel.loadInstalledAppsIfNeeded() },
                                onRefreshApps = { viewModel.loadInstalledAppsIfNeeded(forceRefresh = true) },
                                onAppPickerClosed = { changed ->
                                    if (changed) {
                                        viewModel.notifyAppFilterChangedIfConnected(
                                            strings.applyAndReconnectHint,
                                            strings.reconnectAction
                                        )
                                    }
                                },
                                onToggleAppPackage = { viewModel.toggleAppPackage(it) },
                                onClearSelectedApps = { viewModel.clearSelectedApps() },
                                onToggleIpv6 = { viewModel.setEnableIpv6(it) },
                                modifier = contentMod
                            )

                            AppTab.SETTINGS -> SettingsScreen(
                                settings = settings,
                                runtime = runtime,
                                logs = logs,
                                probingRoot = probingRoot,
                                batteryExempt = batteryExempt,
                                checkingUpdate = checkingUpdate,
                                updateInfo = updateInfo,
                                apkDownloadState = apkDownloadState,
                                strings = strings,
                                onRequestBatteryExemption = onRequestBatteryExemption,
                                onToggleAutoStartBoot = { viewModel.setAutoStartOnBoot(it) },
                                onToggleAutoConnect = { viewModel.setAutoConnectOnLaunch(it) },
                                onRecheckRoot = { viewModel.probeRootCapabilities() },
                                onSelectLanguage = { viewModel.setLanguage(it) },
                                onSelectTheme = { viewModel.setThemeMode(it) },
                                onToggleDynamicColor = { viewModel.setUseDynamicColor(it) },
                                onCopyLogs = {
                                    clipboard.setText(AnnotatedString(LogBus.asPlainText()))
                                    viewModel.emitSnackbar(strings.logsCopiedMsg)
                                },
                                onShareLogs = onShareLogs,
                                onClearLogs = {
                                    viewModel.clearLogs(
                                        clearedMsg = strings.logsClearedMsg,
                                        undoLabel = strings.undoAction
                                    )
                                },
                                onCheckUpdates = {
                                    viewModel.checkForUpdates(
                                        strings.updateUpToDateMsg,
                                        strings.updateCheckFailedMsg
                                    )
                                },
                                onDownloadAndInstallUpdate = { viewModel.downloadAndInstallUpdate() },
                                onCancelUpdateDownload = { viewModel.cancelUpdateDownload() },
                                onOpenUrl = onOpenUrl,
                                onDismissUpdateDialog = { viewModel.dismissUpdateDialog() },
                                modifier = contentMod
                            )
                        }
                    }
                }
            }
        }
    }
}
