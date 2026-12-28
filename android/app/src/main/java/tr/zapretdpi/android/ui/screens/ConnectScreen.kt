package tr.zapretdpi.android.ui.screens

import android.os.SystemClock
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.PowerSettingsNew
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.BuiltinPresets
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.RuntimeSnapshot
import tr.zapretdpi.android.ui.components.BrandLogoMark
import tr.zapretdpi.android.ui.components.TelemetryRow
import tr.zapretdpi.android.ui.components.formatBytes
import tr.zapretdpi.android.ui.components.formatSpeed
import tr.zapretdpi.android.ui.components.formatUptime
import tr.zapretdpi.android.ui.i18n.UiStrings
import tr.zapretdpi.android.ui.theme.LocalSemanticColors

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ConnectScreen(
    settings: AppSettings,
    runtime: RuntimeSnapshot,
    probingRoot: Boolean,
    batteryExempt: Boolean,
    privateDnsActive: Boolean,
    strings: UiStrings,
    onToggleConnect: () -> Unit,
    onSelectEngineMode: (EngineMode) -> Unit,
    onSelectPreset: (String) -> Unit,
    onRequestBatteryExemption: () -> Unit,
    onOpenNetworkSettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val semantics = LocalSemanticColors.current
    val haptics = LocalHapticFeedback.current
    val activePreset = remember(settings.activePresetId) {
        BuiltinPresets.findById(settings.activePresetId)
    }
    var showProfileSheet by rememberSaveable { mutableStateOf(false) }
    var batteryBannerDismissed by rememberSaveable { mutableStateOf(false) }
    var privateDnsBannerDismissed by rememberSaveable { mutableStateOf(false) }
    val largeFont = LocalDensity.current.fontScale >= 1.5f

    val isConnected = runtime.connectionState == ConnectionState.CONNECTED
    val isBusy = runtime.connectionState == ConnectionState.CONNECTING ||
        runtime.connectionState == ConnectionState.STOPPING

    var nowMs by remember { mutableLongStateOf(SystemClock.elapsedRealtime()) }
    LaunchedEffect(isConnected, runtime.connectedSinceMs) {
        while (isConnected && runtime.connectedSinceMs > 0L) {
            nowMs = SystemClock.elapsedRealtime()
            delay(1000)
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // 1. Engine Mode Selector (Rootless VPN vs Root Zapret2)
        item(key = "engine_mode_selector") {
            val segColors = SegmentedButtonDefaults.colors(
                activeContainerColor = MaterialTheme.colorScheme.primaryContainer,
                activeContentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                activeBorderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f),
                inactiveContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                inactiveContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                inactiveBorderColor = MaterialTheme.colorScheme.outlineVariant
            )
            val segBaseShape = RoundedCornerShape(12.dp)
            SingleChoiceSegmentedButtonRow(
                modifier = Modifier.fillMaxWidth()
            ) {
                SegmentedButton(
                    selected = settings.engineMode == EngineMode.VPN_ROOTLESS,
                    onClick = { onSelectEngineMode(EngineMode.VPN_ROOTLESS) },
                    enabled = !isBusy,
                    colors = segColors,
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2, baseShape = segBaseShape),
                    icon = {
                        if (!largeFont) {
                            SegmentedButtonDefaults.Icon(active = settings.engineMode == EngineMode.VPN_ROOTLESS)
                        }
                    }
                ) {
                    Text(
                        text = strings.modeRootlessLabel,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                SegmentedButton(
                    selected = settings.engineMode == EngineMode.ROOT_ZAPRET2,
                    onClick = { onSelectEngineMode(EngineMode.ROOT_ZAPRET2) },
                    enabled = !isBusy,
                    colors = segColors,
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2, baseShape = segBaseShape),
                    icon = {
                        if (!largeFont) {
                            SegmentedButtonDefaults.Icon(active = settings.engineMode == EngineMode.ROOT_ZAPRET2)
                        }
                    }
                ) {
                    Text(
                        text = strings.modeRootLabel,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        // 2. Contextual Root capability note when Root mode is chosen
        if (settings.engineMode == EngineMode.ROOT_ZAPRET2) {
            item(key = "root_capability_banner") {
                val rootOk = runtime.rootAvailable == true &&
                    runtime.nfqueueAvailable == true &&
                    runtime.rootDetail != "NO_IPTABLES"
                val rootChecking = runtime.rootAvailable == null && probingRoot
                val rootUnchecked = runtime.rootAvailable == null && !probingRoot
                val bannerBg = when {
                    rootOk -> semantics.connectedContainer
                    rootChecking || rootUnchecked -> MaterialTheme.colorScheme.surfaceContainerHigh
                    else -> semantics.warningContainer
                }
                val bannerFg = when {
                    rootOk -> semantics.onConnectedContainer
                    rootChecking || rootUnchecked -> MaterialTheme.colorScheme.onSurfaceVariant
                    else -> semantics.onWarningContainer
                }
                val noteText = when {
                    rootChecking -> strings.rootCheckingNote
                    rootUnchecked -> strings.rootNotCheckedNote
                    runtime.rootAvailable == false -> strings.rootMissingNote
                    runtime.rootDetail == "NO_IPTABLES" -> strings.rootNoIptablesNote
                    runtime.nfqueueAvailable == false -> strings.rootNoNfqueueNote
                    else -> strings.rootReadyNote
                }

                Surface(
                    color = bannerBg,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = if (rootOk) Icons.Outlined.Check else Icons.Outlined.WarningAmber,
                                contentDescription = null,
                                tint = bannerFg,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = noteText,
                                style = MaterialTheme.typography.bodySmall,
                                color = bannerFg
                            )
                        }
                        if (!rootOk && !rootChecking && !rootUnchecked) {
                            TextButton(
                                onClick = { onSelectEngineMode(EngineMode.VPN_ROOTLESS) },
                                colors = ButtonDefaults.textButtonColors(contentColor = bannerFg),
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.actionSwitchToVpn)
                            }
                        }
                    }
                }
            }
        }

        // 3. Actionable Error Banner (never "Oops", always real cause + next step)
        val errMsg = runtime.lastError
        if (runtime.connectionState == ConnectionState.ERROR && !errMsg.isNullOrBlank()) {
            item(key = "error_banner") {
                val errBg = MaterialTheme.colorScheme.errorContainer
                val errFg = MaterialTheme.colorScheme.onErrorContainer

                Surface(
                    color = errBg,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.ErrorOutline,
                                contentDescription = null,
                                tint = errFg,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = errMsg,
                                style = MaterialTheme.typography.bodySmall,
                                color = errFg
                            )
                        }
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = onToggleConnect,
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = errFg),
                                border = BorderStroke(1.dp, errFg.copy(alpha = 0.5f)),
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.actionRetry)
                            }
                            if (settings.engineMode == EngineMode.ROOT_ZAPRET2) {
                                FilledTonalButton(
                                    onClick = { onSelectEngineMode(EngineMode.VPN_ROOTLESS) },
                                    colors = ButtonDefaults.filledTonalButtonColors(
                                        containerColor = errFg.copy(alpha = 0.14f),
                                        contentColor = errFg
                                    ),
                                    modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                                ) {
                                    Text(strings.actionSwitchToVpn)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3b. Private DNS (DoT:853) advisory when encrypted Local DoH is configured (compact & dismissible)
        if (privateDnsActive && settings.dnsProvider.isEncrypted && !privateDnsBannerDismissed) {
            item(key = "private_dns_banner") {
                Surface(
                    color = semantics.warningContainer,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, semantics.warning.copy(alpha = 0.28f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(start = 14.dp, top = 4.dp, end = 4.dp, bottom = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.Top,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.WarningAmber,
                                contentDescription = null,
                                tint = semantics.onWarningContainer,
                                modifier = Modifier
                                    .padding(top = 10.dp)
                                    .size(18.dp)
                            )
                            Text(
                                text = strings.privateDnsWarning,
                                style = MaterialTheme.typography.bodySmall,
                                color = semantics.onWarningContainer,
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(top = 8.dp)
                            )
                            IconButton(
                                onClick = { privateDnsBannerDismissed = true }
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Close,
                                    contentDescription = strings.closeAction,
                                    tint = semantics.onWarningContainer,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                        FilledTonalButton(
                            onClick = onOpenNetworkSettings,
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = semantics.onWarningContainer.copy(alpha = 0.14f),
                                contentColor = semantics.onWarningContainer
                            ),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                            modifier = Modifier
                                .padding(end = 8.dp)
                                .defaultMinSize(minHeight = 48.dp)
                        ) {
                            Text(
                                text = strings.openNetworkSettingsAction,
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                    }
                }
            }
        }

        // 3c. Dismissible Battery Optimization prompt when active & restricted
        if (isConnected && !batteryExempt && !batteryBannerDismissed) {
            item(key = "battery_opt_banner") {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = strings.batteryBannerNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilledTonalButton(
                                onClick = onRequestBatteryExemption,
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.batteryOptAction)
                            }
                            TextButton(
                                onClick = { batteryBannerDismissed = true },
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.closeAction)
                            }
                        }
                    }
                }
            }
        }

        // 4. Primary Connection Control Panel (the single bright spot on the screen)
        item(key = "connection_panel") {
            val panelBg = when (runtime.connectionState) {
                ConnectionState.CONNECTED -> semantics.connectedContainer
                ConnectionState.ERROR -> MaterialTheme.colorScheme.surfaceContainerHigh
                else -> MaterialTheme.colorScheme.surfaceContainer
            }
            val statusText = when (runtime.connectionState) {
                ConnectionState.CONNECTED -> strings.stateConnected
                ConnectionState.CONNECTING -> strings.stateConnecting
                ConnectionState.STOPPING -> strings.stateStopping
                ConnectionState.ERROR -> strings.stateError
                ConnectionState.DISCONNECTED -> strings.stateDisconnected
            }
            val statusColor = when (runtime.connectionState) {
                ConnectionState.CONNECTED -> semantics.onConnectedContainer
                ConnectionState.ERROR -> MaterialTheme.colorScheme.error
                else -> MaterialTheme.colorScheme.onSurface
            }

            val panelBorder = when (runtime.connectionState) {
                ConnectionState.CONNECTED -> semantics.connected.copy(alpha = 0.45f)
                ConnectionState.ERROR -> MaterialTheme.colorScheme.error.copy(alpha = 0.45f)
                else -> MaterialTheme.colorScheme.outlineVariant
            }
            val emblemRingColor = when (runtime.connectionState) {
                ConnectionState.CONNECTED -> semantics.connected
                ConnectionState.ERROR -> MaterialTheme.colorScheme.error
                else -> MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)
            }

            Surface(
                color = panelBg,
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, panelBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(14.dp)
                        ) {
                            Surface(
                                shape = CircleShape,
                                color = MaterialTheme.colorScheme.surfaceContainerLowest,
                                border = BorderStroke(2.dp, emblemRingColor),
                                modifier = Modifier.size(52.dp)
                            ) {
                                Box(
                                    contentAlignment = Alignment.Center,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(4.dp)
                                ) {
                                    BrandLogoMark(size = 42.dp)
                                }
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = statusText,
                                    style = MaterialTheme.typography.headlineSmall,
                                    color = statusColor
                                )
                                Text(
                                    text = if (settings.engineMode == EngineMode.VPN_ROOTLESS) {
                                        strings.modeRootlessSub
                                    } else {
                                        strings.modeRootSub
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (isConnected) {
                                        semantics.onConnectedContainer
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                            }
                        }

                        if (isConnected) {
                            val badgeBg = if (runtime.dohRunning) {
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.25f)
                            } else {
                                semantics.warningContainer
                            }
                            val badgeFg = if (runtime.dohRunning) {
                                semantics.onConnectedContainer
                            } else {
                                semantics.onWarningContainer
                            }
                            Surface(
                                color = badgeBg,
                                shape = RoundedCornerShape(8.dp)
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Icon(
                                        imageVector = if (runtime.dohRunning) {
                                            Icons.Outlined.Lock
                                        } else {
                                            Icons.Outlined.LockOpen
                                        },
                                        contentDescription = null,
                                        tint = badgeFg,
                                        modifier = Modifier.size(14.dp)
                                    )
                                    Text(
                                        text = if (runtime.dohRunning) strings.dohProtectedBadge else strings.plainDnsBadge,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = badgeFg
                                    )
                                }
                            }
                        }
                    }

                    val btnColors = if (isConnected) {
                        ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        )
                    } else {
                        ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onPrimary
                        )
                    }

                    Button(
                        onClick = {
                            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                            onToggleConnect()
                        },
                        enabled = runtime.connectionState != ConnectionState.STOPPING,
                        colors = btnColors,
                        border = if (isConnected) {
                            BorderStroke(1.dp, semantics.connected.copy(alpha = 0.45f))
                        } else null,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 56.dp)
                    ) {
                        if (isBusy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = LocalContentColor.current
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = if (runtime.connectionState == ConnectionState.STOPPING) {
                                    strings.stateStopping
                                } else {
                                    "${strings.actionConnecting} (${strings.cancelAction})"
                                },
                                style = MaterialTheme.typography.titleMedium
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Outlined.PowerSettingsNew,
                                contentDescription = null,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(Modifier.width(10.dp))
                            Text(
                                text = if (isConnected) strings.actionDisconnect else strings.actionConnect,
                                style = MaterialTheme.typography.titleMedium
                            )
                        }
                    }
                }
            }
        }

        // 5. Unified Profile & Live Telemetry Panel (single grouped surface, minimal chrome)
        item(key = "profile_and_telemetry") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.55f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    val profileClickMod = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 64.dp)
                        .clickable(
                            role = Role.Button,
                            onClickLabel = strings.changeProfileAction
                        ) { showProfileSheet = true }
                        .padding(horizontal = 16.dp, vertical = 14.dp)

                    val changePill: @Composable () -> Unit = {
                        Surface(
                            color = MaterialTheme.colorScheme.primaryContainer,
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.padding(start = 10.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = strings.changeProfileAction,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Icon(
                                    imageVector = Icons.Outlined.ChevronRight,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }

                    if (largeFont) {
                        Column(
                            modifier = profileClickMod,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Tune,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(20.dp)
                                )
                                Text(
                                    text = strings.activeProfileLabel,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Text(
                                text = activePreset.title(settings.language),
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            changePill()
                        }
                    } else {
                        Row(
                            modifier = profileClickMod,
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Tune,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = strings.activeProfileLabel,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = activePreset.title(settings.language),
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            changePill()
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    val engineDisplay = if (isConnected && runtime.activeEngineLabel.isNotBlank()) {
                        runtime.activeEngineLabel
                    } else if (settings.engineMode == EngineMode.VPN_ROOTLESS) {
                        "ByeDPI v0.17.3 + lwIP"
                    } else {
                        "Zapret2 v1.0.9 (nfqws2)"
                    }
                    val dnsDisplay = if (isConnected && runtime.activeDnsLabel.isNotBlank()) {
                        runtime.activeDnsLabel
                    } else if (settings.dnsProvider.isEncrypted) {
                        settings.dnsProvider.label
                    } else {
                        settings.customDnsServers.ifBlank { strings.plainCustomDnsLabel }
                    }

                    TelemetryRow(label = strings.engineLabel, value = engineDisplay)
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    TelemetryRow(label = strings.dnsLabel, value = dnsDisplay)
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    TelemetryRow(
                        label = strings.trafficLabel,
                        value = if (isConnected) {
                            "↓ ${formatSpeed(runtime.rxBytesPerSec)}  ↑ ${formatSpeed(runtime.txBytesPerSec)}"
                        } else {
                            strings.idleStatusValue
                        },
                        tabular = isConnected,
                        modifier = if (isConnected) {
                            Modifier.semantics(mergeDescendants = true) {
                                contentDescription = "${strings.trafficLabel}: ${strings.downloadShort} ${formatSpeed(runtime.rxBytesPerSec)}, ${strings.uploadShort} ${formatSpeed(runtime.txBytesPerSec)}"
                            }
                        } else {
                            Modifier
                        }
                    )
                    if (isConnected) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        TelemetryRow(
                            label = strings.uptimeLabel,
                            value = "${formatUptime(runtime.connectedSinceMs, nowMs)} (${formatBytes(runtime.totalRxBytes + runtime.totalTxBytes)})",
                            tabular = true
                        )
                    }
                }
            }
        }

        item(key = "connect_bottom_spacer") {
            Spacer(Modifier.height(8.dp))
        }
    }

    // Bottom sheet for one-tap profile switching
    if (showProfileSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showProfileSheet = false },
            sheetState = sheetState
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 16.dp)
                    .padding(bottom = 24.dp)
            ) {
                Text(
                    text = strings.selectProfileSheetTitle,
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.padding(bottom = 12.dp)
                )
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    items(BuiltinPresets.ALL, key = { it.id }) { preset ->
                        val selected = preset.id == settings.activePresetId
                        val itemShape = RoundedCornerShape(12.dp)
                        Surface(
                            color = if (selected) {
                                MaterialTheme.colorScheme.primaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceContainerLow
                            },
                            shape = itemShape,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(itemShape)
                                .selectable(
                                    selected = selected,
                                    role = Role.RadioButton
                                ) {
                                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelectPreset(preset.id)
                                    showProfileSheet = false
                                }
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .defaultMinSize(minHeight = 56.dp)
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp)
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = preset.title(settings.language),
                                        style = MaterialTheme.typography.titleSmall,
                                        color = if (selected) {
                                            MaterialTheme.colorScheme.onPrimaryContainer
                                        } else {
                                            MaterialTheme.colorScheme.onSurface
                                        }
                                    )
                                    Text(
                                        text = preset.desc(settings.language),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (selected) {
                                            MaterialTheme.colorScheme.onPrimaryContainer
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant
                                        }
                                    )
                                }
                                if (selected) {
                                    Icon(
                                        imageVector = Icons.Outlined.Check,
                                        contentDescription = strings.selectedLabel,
                                        tint = MaterialTheme.colorScheme.onPrimaryContainer
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
