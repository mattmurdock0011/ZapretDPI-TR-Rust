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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import tr.zapretdpi.android.data.AppFilterMode
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.DnsDiagnosticReport
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.FilterMode
import tr.zapretdpi.android.data.InstalledAppInfo
import tr.zapretdpi.android.ui.DomainAddResult
import tr.zapretdpi.android.ui.components.SectionTitle
import tr.zapretdpi.android.ui.components.ZapretFilterChip
import tr.zapretdpi.android.ui.i18n.UiStrings
import tr.zapretdpi.android.ui.theme.LocalSemanticColors

private const val INLINE_DOMAIN_PREVIEW_LIMIT = 8

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun NetworkScreen(
    settings: AppSettings,
    dnsTesting: Boolean,
    dnsReport: DnsDiagnosticReport?,
    installedApps: List<InstalledAppInfo>,
    loadingApps: Boolean,
    strings: UiStrings,
    onSelectDns: (DnsProvider) -> Unit,
    onSaveCustomDns: (String) -> Boolean,
    onRunDnsTest: () -> Unit,
    onSelectFilterMode: (FilterMode) -> Unit,
    onAddDomain: (toHostlist: Boolean, domain: String) -> DomainAddResult,
    onRemoveDomain: (fromHostlist: Boolean, domain: String) -> Unit,
    onResetDomainList: (isHostlist: Boolean) -> Unit,
    onSelectAppFilterMode: (AppFilterMode) -> Unit,
    onOpenAppPicker: () -> Unit,
    onRefreshApps: () -> Unit,
    onAppPickerClosed: (changed: Boolean) -> Unit,
    onToggleAppPackage: (String) -> Unit,
    onClearSelectedApps: () -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val semantics = LocalSemanticColors.current
    val focusManager = LocalFocusManager.current
    var newDomainInput by rememberSaveable { mutableStateOf("") }
    var domainInputError by rememberSaveable { mutableStateOf<String?>(null) }

    var customDnsText by rememberSaveable(settings.customDnsServers) { mutableStateOf(settings.customDnsServers) }
    var customDnsError by rememberSaveable { mutableStateOf(false) }

    var showAppPicker by rememberSaveable { mutableStateOf(false) }
    var showDomainsSheet by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(showAppPicker) {
        if (showAppPicker) {
            onOpenAppPicker()
        }
    }

    fun submitDomain(isHostlist: Boolean) {
        when (onAddDomain(isHostlist, newDomainInput)) {
            DomainAddResult.ADDED -> {
                newDomainInput = ""
                domainInputError = null
                focusManager.clearFocus()
            }
            DomainAddResult.INVALID -> {
                domainInputError = strings.domainInvalidError
            }
            DomainAddResult.DUPLICATE -> {
                domainInputError = strings.domainDuplicateError
            }
        }
    }

    fun submitCustomDns() {
        val ok = onSaveCustomDns(customDnsText)
        customDnsError = !ok
        if (ok) focusManager.clearFocus()
    }

    val isHostlist = settings.filterMode == FilterMode.HOSTLIST
    val isExclude = settings.filterMode == FilterMode.EXCLUDE
    val activeDomains = if (isHostlist) settings.hostlist else settings.excludelist

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .imePadding(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Encrypted DNS (DoH) Section
        item(key = "sec_dns_title") {
            SectionTitle(title = strings.dnsSectionTitle)
        }

        item(key = "sec_dns_card") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    DnsProvider.entries.forEachIndexed { idx, provider ->
                        val selected = settings.dnsProvider == provider
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(
                                    if (selected) {
                                        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f)
                                    } else {
                                        Color.Transparent
                                    }
                                )
                                .selectable(
                                    selected = selected,
                                    role = Role.RadioButton,
                                    onClick = { onSelectDns(provider) }
                                )
                                .defaultMinSize(minHeight = 52.dp)
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            RadioButton(selected = selected, onClick = null)
                            Text(
                                text = if (provider == DnsProvider.PLAIN_CUSTOM) {
                                    strings.plainCustomDnsLabel
                                } else {
                                    provider.label
                                },
                                style = MaterialTheme.typography.titleSmall,
                                color = if (selected) {
                                    MaterialTheme.colorScheme.onPrimaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onSurface
                                },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        if (idx < DnsProvider.entries.lastIndex) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }

                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        if (settings.dnsProvider == DnsProvider.PLAIN_CUSTOM) {
                            val dnsDirty = customDnsText.trim() != settings.customDnsServers.trim()
                            OutlinedTextField(
                                value = customDnsText,
                                onValueChange = {
                                    customDnsText = it
                                    if (customDnsError) customDnsError = false
                                },
                                label = { Text(strings.customDnsLabel) },
                                placeholder = { Text(strings.customDnsHint) },
                                isError = customDnsError,
                                supportingText = if (customDnsError) {
                                    { Text(strings.customDnsInvalidError) }
                                } else null,
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Ascii,
                                    imeAction = ImeAction.Done
                                ),
                                keyboardActions = KeyboardActions(onDone = { submitCustomDns() }),
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedButton(
                                onClick = { submitCustomDns() },
                                enabled = dnsDirty && customDnsText.isNotBlank(),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.saveDnsAction)
                            }
                        }

                        FilledTonalButton(
                            onClick = onRunDnsTest,
                            enabled = !dnsTesting,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 48.dp)
                        ) {
                        if (dnsTesting) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(strings.dnsTestingLabel)
                        } else {
                            Icon(
                                imageVector = Icons.Outlined.Dns,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(strings.dnsTestAction)
                        }
                    }

                    if (dnsReport != null) {
                        val (bg, fg, summary) = when {
                            dnsReport.isOffline -> Triple(
                                MaterialTheme.colorScheme.errorContainer,
                                MaterialTheme.colorScheme.onErrorContainer,
                                strings.dnsResultOffline
                            )
                            dnsReport.isPoisoned -> Triple(
                                semantics.warningContainer,
                                semantics.onWarningContainer,
                                strings.dnsResultPoisoned
                            )
                            else -> Triple(
                                semantics.connectedContainer,
                                semantics.onConnectedContainer,
                                strings.dnsResultClean
                            )
                        }
                        Surface(
                            color = bg,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.Top,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Icon(
                                        imageVector = if (!dnsReport.isPoisoned && !dnsReport.isOffline) {
                                            Icons.Outlined.CheckCircle
                                        } else {
                                            Icons.Outlined.WarningAmber
                                        },
                                        contentDescription = null,
                                        tint = fg,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Text(
                                        text = summary,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = fg
                                    )
                                }
                                HorizontalDivider(color = fg.copy(alpha = 0.2f))
                                dnsReport.checks.forEach { chk ->
                                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Text(
                                            text = "${chk.domain} (${chk.elapsedMs} ms)",
                                            style = MaterialTheme.typography.labelMedium.copy(
                                                fontFeatureSettings = "tnum"
                                            ),
                                            color = fg
                                        )
                                        Text(
                                            text = "${strings.dnsSystemLabel}: ${chk.systemIps.joinToString().ifEmpty { "-" }} | ${strings.dnsDohLabel}: ${chk.dohIps.joinToString().ifEmpty { "-" }}",
                                            style = MaterialTheme.typography.bodySmall.copy(
                                                fontFamily = FontFamily.Monospace
                                            ),
                                            color = fg.copy(alpha = 0.9f)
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

        // 2. Domain Filter Section (capped inline preview + full virtualized bottom sheet)
        item(key = "sec_filter_title") {
            SectionTitle(title = strings.filterModeSectionTitle)
        }

        item(key = "sec_filter_card") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val opts = listOf(
                            FilterMode.EXCLUDE to strings.filterExclude,
                            FilterMode.HOSTLIST to strings.filterHostlist,
                            FilterMode.ALL to strings.filterAll
                        )
                        opts.forEach { (mode, label) ->
                            ZapretFilterChip(
                                selected = settings.filterMode == mode,
                                onClick = {
                                    domainInputError = null
                                    onSelectFilterMode(mode)
                                },
                                label = label
                            )
                        }
                    }

                    Text(
                        text = when (settings.filterMode) {
                            FilterMode.ALL -> strings.filterAllDesc
                            FilterMode.EXCLUDE -> strings.filterExcludeDesc
                            FilterMode.HOSTLIST -> strings.filterHostlistDesc
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (isHostlist || isExclude) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (isHostlist) strings.hostlistTitle else strings.excludelistTitle,
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(
                                onClick = { onResetDomainList(isHostlist) },
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Text(strings.resetListAction)
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            OutlinedTextField(
                                value = newDomainInput,
                                onValueChange = {
                                    newDomainInput = it
                                    if (domainInputError != null) domainInputError = null
                                },
                                label = { Text(strings.addDomainLabel) },
                                isError = domainInputError != null,
                                supportingText = domainInputError?.let { err -> { Text(err) } },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Uri,
                                    imeAction = ImeAction.Done
                                ),
                                keyboardActions = KeyboardActions(
                                    onDone = { submitDomain(isHostlist) }
                                ),
                                modifier = Modifier.weight(1f)
                            )
                            FilledTonalIconButton(
                                onClick = { submitDomain(isHostlist) },
                                enabled = newDomainInput.isNotBlank(),
                                shape = RoundedCornerShape(12.dp),
                                colors = IconButtonDefaults.filledTonalIconButtonColors(
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                                ),
                                modifier = Modifier
                                    .padding(top = 6.dp)
                                    .size(52.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Add,
                                    contentDescription = strings.addDomainAction,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        }

                        if (activeDomains.isEmpty()) {
                            Text(
                                text = strings.emptyListLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            val previewDomains = activeDomains.take(INLINE_DOMAIN_PREVIEW_LIMIT)
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                previewDomains.forEach { domain ->
                                    InputChip(
                                        selected = false,
                                        onClick = { onRemoveDomain(isHostlist, domain) },
                                        label = { Text(domain) },
                                        trailingIcon = {
                                            Icon(
                                                imageVector = Icons.Outlined.Close,
                                                contentDescription = null,
                                                modifier = Modifier.size(16.dp)
                                            )
                                        },
                                        modifier = Modifier.semantics {
                                            contentDescription = strings.removeDomainCd(domain)
                                        }
                                    )
                                }
                            }
                            if (activeDomains.size > INLINE_DOMAIN_PREVIEW_LIMIT) {
                                TextButton(
                                    onClick = { showDomainsSheet = true },
                                    modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                                ) {
                                    Text(strings.showAllDomainsAction(activeDomains.size))
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Per-App Filter Section
        item(key = "sec_app_title") {
            SectionTitle(title = strings.appFilterSectionTitle)
        }

        item(key = "sec_app_card") {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val modes = listOf(
                            AppFilterMode.OFF to strings.appFilterOff,
                            AppFilterMode.ALLOW_ONLY to strings.appFilterAllow,
                            AppFilterMode.EXCLUDE to strings.appFilterExclude
                        )
                        modes.forEach { (mode, label) ->
                            ZapretFilterChip(
                                selected = settings.appFilterMode == mode,
                                onClick = { onSelectAppFilterMode(mode) },
                                label = label
                            )
                        }
                    }

                    if (settings.appFilterMode == AppFilterMode.ALLOW_ONLY && settings.selectedAppPackages.isEmpty()) {
                        Surface(
                            color = semantics.warningContainer,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.Top,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.WarningAmber,
                                    contentDescription = null,
                                    tint = semantics.onWarningContainer,
                                    modifier = Modifier.size(18.dp)
                                )
                                Text(
                                    text = strings.appFilterAllowEmptyWarn,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = semantics.onWarningContainer
                                )
                            }
                        }
                    }

                    if (settings.appFilterMode != AppFilterMode.OFF) {
                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = strings.selectedAppsCount(settings.selectedAppPackages.size),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.align(Alignment.CenterVertically)
                            )
                            OutlinedButton(
                                onClick = {
                                    onOpenAppPicker()
                                    showAppPicker = true
                                },
                                modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Apps,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(strings.chooseAppsAction)
                            }
                        }
                    }
                }
            }
        }

        // 4. IPv6 Switch (clipped ripple + proper toggleable semantics)
        item(key = "sec_ipv6") {
            val cardShape = RoundedCornerShape(12.dp)
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainer,
                shape = cardShape,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(cardShape)
                    .toggleable(
                        value = settings.enableIpv6,
                        role = Role.Switch,
                        onValueChange = { onToggleIpv6(it) }
                    )
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 64.dp)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = strings.ipv6Label,
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            text = strings.ipv6Desc,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = settings.enableIpv6,
                        onCheckedChange = null
                    )
                }
            }
        }

        item(key = "net_bottom_spacer") {
            Spacer(Modifier.height(12.dp))
        }
    }

    // Virtualized full Domain List ModalBottomSheet when list exceeds inline preview cap
    if (showDomainsSheet && (isHostlist || isExclude)) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showDomainsSheet = false },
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
                        text = if (isHostlist) strings.hostlistTitle else strings.excludelistTitle,
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(
                        onClick = { showDomainsSheet = false },
                        modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                    ) {
                        Text(strings.doneAction)
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (activeDomains.isEmpty()) {
                    Text(
                        text = strings.emptyListLabel,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 24.dp)
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f, fill = false)
                    ) {
                        items(activeDomains, key = { it }) { domain ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .defaultMinSize(minHeight = 48.dp)
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = domain,
                                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(onClick = { onRemoveDomain(isHostlist, domain) }) {
                                    Icon(
                                        imageVector = Icons.Outlined.Close,
                                        contentDescription = strings.removeDomainCd(domain)
                                    )
                                }
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }
    }

    // Searchable Installed Apps ModalBottomSheet (selected pinned to top + precomputed lowercase keys)
    if (showAppPicker) {
        val initialSelectionList = rememberSaveable(showAppPicker) {
            ArrayList(settings.selectedAppPackages)
        }
        val initialSelection = remember(initialSelectionList) { initialSelectionList.toSet() }
        var searchQuery by rememberSaveable { mutableStateOf("") }
        var showSystemApps by rememberSaveable { mutableStateOf(false) }
        val filteredApps = remember(installedApps, searchQuery, showSystemApps, initialSelection, settings.selectedAppPackages) {
            val q = searchQuery.trim().lowercase(java.util.Locale.ROOT)
            installedApps
                .filter { app ->
                    (showSystemApps || !app.isSystem || app.packageName in initialSelection || app.packageName in settings.selectedAppPackages) &&
                        (q.isEmpty() || app.labelLower.contains(q) || app.packageLower.contains(q))
                }
                // Sort pinned-top rows by initialSelection snapshot so toggling checkboxes never jumps rows under the finger
                .sortedWith(compareByDescending<InstalledAppInfo> { it.packageName in initialSelection }.thenBy { it.labelLower })
        }

        val closePicker = {
            showAppPicker = false
            onAppPickerClosed(settings.selectedAppPackages != initialSelection)
        }

        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = closePicker,
            sheetState = sheetState
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .imePadding()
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
                        text = strings.appPickerTitle,
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = onRefreshApps, enabled = !loadingApps) {
                        Icon(Icons.Outlined.Refresh, contentDescription = strings.refreshAppsAction)
                    }
                    TextButton(
                        onClick = closePicker,
                        modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                    ) {
                        Text(strings.doneAction)
                    }
                }

                if (settings.selectedAppPackages.isNotEmpty()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = strings.selectedAppsCount(settings.selectedAppPackages.size),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(
                            onClick = onClearSelectedApps,
                            modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                        ) {
                            Text(strings.clearSelectionAction)
                        }
                    }
                }

                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text(strings.appPickerSearchHint) },
                    leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
                    trailingIcon = if (searchQuery.isNotEmpty()) {
                        {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(
                                    imageVector = Icons.Outlined.Close,
                                    contentDescription = strings.clearSearchCd
                                )
                            }
                        }
                    } else null,
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                    keyboardActions = KeyboardActions(onSearch = { focusManager.clearFocus() }),
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 48.dp)
                        .toggleable(
                            value = showSystemApps,
                            role = Role.Switch,
                            onValueChange = { showSystemApps = it }
                        ),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = strings.appPickerShowSystem,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f)
                    )
                    Switch(checked = showSystemApps, onCheckedChange = null)
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                when {
                    loadingApps -> {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 24.dp),
                            horizontalArrangement = Arrangement.Center,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(10.dp))
                            Text(strings.appPickerLoading, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    filteredApps.isEmpty() -> {
                        Text(
                            text = strings.appPickerEmpty,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(vertical = 24.dp)
                        )
                    }
                    else -> {
                        LazyColumn(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f, fill = false),
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            items(filteredApps, key = { it.packageName }) { app ->
                                val checked = app.packageName in settings.selectedAppPackages
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .defaultMinSize(minHeight = 52.dp)
                                        .toggleable(
                                            value = checked,
                                            role = Role.Checkbox,
                                            onValueChange = { onToggleAppPackage(app.packageName) }
                                        )
                                        .padding(vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Checkbox(checked = checked, onCheckedChange = null)
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = app.label,
                                            style = MaterialTheme.typography.bodyMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = app.packageName,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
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
}
