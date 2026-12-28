package tr.zapretdpi.android.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ManageSearch
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.BuiltinPresets
import tr.zapretdpi.android.data.ProfileScanResult
import tr.zapretdpi.android.ui.components.SectionTitle
import tr.zapretdpi.android.ui.i18n.UiStrings
import tr.zapretdpi.android.ui.theme.LocalSemanticColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProfilesScreen(
    settings: AppSettings,
    scanning: Boolean,
    scanResults: List<ProfileScanResult>,
    scanFailedEmpty: Boolean,
    strings: UiStrings,
    onSelectPreset: (String) -> Unit,
    onSaveCustomStrategy: (byeDpi: String, nfqws2: String) -> Unit,
    onRunScan: (String) -> Unit,
    onCancelScan: () -> Unit,
    onApplyScannedProfile: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val semantics = LocalSemanticColors.current
    val haptics = LocalHapticFeedback.current
    val focusManager = LocalFocusManager.current

    var customByeDpi by rememberSaveable(settings.customByeDpiArgs) { mutableStateOf(settings.customByeDpiArgs) }
    var customNfqws2 by rememberSaveable(settings.customNfqws2Args) { mutableStateOf(settings.customNfqws2Args) }
    var strategyError by rememberSaveable { mutableStateOf(false) }

    var scanDomain by rememberSaveable { mutableStateOf("discord.com") }
    var scanDomainError by rememberSaveable { mutableStateOf(false) }

    val strategyDirty = customByeDpi.trim() != settings.customByeDpiArgs.trim() ||
        customNfqws2.trim() != settings.customNfqws2Args.trim()

    fun isValidScanDomain(raw: String): Boolean {
        val clean = raw.trim()
            .lowercase(java.util.Locale.ROOT)
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
        return clean.isNotEmpty() &&
            clean.contains('.') &&
            !clean.contains("..") &&
            !clean.startsWith('.') &&
            !clean.endsWith('.')
    }

    fun submitScan() {
        if (!isValidScanDomain(scanDomain)) {
            scanDomainError = true
            return
        }
        scanDomainError = false
        focusManager.clearFocus()
        onRunScan(scanDomain)
    }

    fun submitCustomStrategy() {
        if (customByeDpi.isBlank() || customNfqws2.isBlank()) {
            strategyError = true
            return
        }
        strategyError = false
        focusManager.clearFocus()
        onSaveCustomStrategy(customByeDpi, customNfqws2)
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .imePadding(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "header_presets") {
            SectionTitle(title = strings.presetsSectionTitle)
        }

        // Single grouped Material 3 surface with hairline dividers (consistent with Connect & Settings)
        item(key = "presets_group") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    BuiltinPresets.ALL.forEachIndexed { idx, preset ->
                        val selected = settings.activePresetId == preset.id
                        val rowBg = if (selected) MaterialTheme.colorScheme.primaryContainer else Color.Transparent

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(rowBg)
                                .selectable(
                                    selected = selected,
                                    role = Role.RadioButton
                                ) {
                                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelectPreset(preset.id)
                                }
                                .defaultMinSize(minHeight = 60.dp)
                                .padding(horizontal = 12.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            RadioButton(
                                selected = selected,
                                onClick = null
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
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
                        }

                        if (idx < BuiltinPresets.ALL.lastIndex) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }

        if (settings.activePresetId == "custom") {
            item(key = "custom_editor") {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            text = strings.customStrategyTitle,
                            style = MaterialTheme.typography.titleMedium
                        )
                        OutlinedTextField(
                            value = customByeDpi,
                            onValueChange = {
                                customByeDpi = it
                                if (strategyError) strategyError = false
                            },
                            label = { Text(strings.customByeDpiLabel) },
                            isError = strategyError && customByeDpi.isBlank(),
                            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            minLines = 2,
                            maxLines = 4,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Ascii,
                                imeAction = ImeAction.Next
                            ),
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = customNfqws2,
                            onValueChange = {
                                customNfqws2 = it
                                if (strategyError) strategyError = false
                            },
                            label = { Text(strings.customNfqws2Label) },
                            isError = strategyError && customNfqws2.isBlank(),
                            supportingText = if (strategyError) {
                                { Text(strings.customStrategyEmptyError) }
                            } else null,
                            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            minLines = 3,
                            maxLines = 6,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Ascii,
                                imeAction = ImeAction.Done
                            ),
                            keyboardActions = KeyboardActions(onDone = { submitCustomStrategy() }),
                            modifier = Modifier.fillMaxWidth()
                        )
                        FilledTonalButton(
                            onClick = { submitCustomStrategy() },
                            enabled = strategyDirty,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 48.dp)
                        ) {
                            Text(strings.saveStrategyAction)
                        }
                    }
                }
            }
        }

        item(key = "header_scanner") {
            SectionTitle(
                title = strings.scannerSectionTitle,
                modifier = Modifier.padding(top = 4.dp)
            )
        }

        item(key = "scanner_box") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    OutlinedTextField(
                        value = scanDomain,
                        onValueChange = {
                            scanDomain = it
                            if (scanDomainError) scanDomainError = false
                        },
                        label = { Text(strings.scannerDomainLabel) },
                        isError = scanDomainError,
                        supportingText = if (scanDomainError) {
                            { Text(strings.domainInvalidError) }
                        } else null,
                        singleLine = true,
                        enabled = !scanning,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Uri,
                            imeAction = ImeAction.Go
                        ),
                        keyboardActions = KeyboardActions(onGo = { submitScan() }),
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text(
                        text = strings.scannerStopWarn,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (scanning) {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.align(Alignment.CenterVertically)
                            ) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp
                                )
                                Text(
                                    text = strings.scannerRunningLabel,
                                    style = MaterialTheme.typography.bodyMedium
                                )
                            }
                            OutlinedButton(
                                onClick = onCancelScan,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Stop,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(strings.scannerCancelAction)
                            }
                        }
                    } else {
                        FilledTonalButton(
                            onClick = { submitScan() },
                            enabled = scanDomain.isNotBlank(),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.ManageSearch,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(strings.scannerStartAction)
                        }
                    }

                    if (scanFailedEmpty && !scanning) {
                        Text(
                            text = strings.scannerNoResults,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }

        items(scanResults, key = { "scan_${it.presetId}" }) { result ->
            val fg = if (result.success) semantics.onConnectedContainer else MaterialTheme.colorScheme.onSurface
            val largeFont = LocalDensity.current.fontScale >= 1.5f
            Surface(
                color = if (result.success) {
                    semantics.connectedContainer
                } else {
                    MaterialTheme.colorScheme.surfaceContainerLow
                },
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                if (largeFont) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                imageVector = if (result.success) Icons.Outlined.CheckCircle else Icons.Outlined.Close,
                                contentDescription = if (result.success) strings.scanPassCd else strings.scanFailCd,
                                tint = if (result.success) semantics.connected else MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = result.title,
                                style = MaterialTheme.typography.titleSmall,
                                color = fg
                            )
                        }
                        Text(
                            text = "${result.detail}, ${result.latencyMs} ms",
                            style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                            color = if (result.success) fg else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (result.success) {
                            TextButton(
                                onClick = {
                                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                    onApplyScannedProfile(result.presetId)
                                },
                                colors = ButtonDefaults.textButtonColors(contentColor = fg),
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.scannerApplyAction)
                            }
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 56.dp)
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = if (result.success) Icons.Outlined.CheckCircle else Icons.Outlined.Close,
                            contentDescription = if (result.success) strings.scanPassCd else strings.scanFailCd,
                            tint = if (result.success) semantics.connected else MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(20.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = result.title,
                                style = MaterialTheme.typography.titleSmall,
                                color = fg
                            )
                            Text(
                                text = "${result.detail}, ${result.latencyMs} ms",
                                style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                                color = if (result.success) fg else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (result.success) {
                            TextButton(
                                onClick = {
                                    haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                                    onApplyScannedProfile(result.presetId)
                                },
                                colors = ButtonDefaults.textButtonColors(contentColor = fg),
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.scannerApplyAction)
                            }
                        }
                    }
                }
            }
        }

        item(key = "bottom_spacer") {
            Spacer(Modifier.height(12.dp))
        }
    }
}
