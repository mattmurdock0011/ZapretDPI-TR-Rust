package tr.zapretdpi.android.ui

import android.app.Application
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.VpnService
import android.os.PowerManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import tr.zapretdpi.android.MainActivity
import tr.zapretdpi.android.ZapretApplication
import java.io.File
import java.util.Locale
import tr.zapretdpi.android.data.ApkDownloadState
import tr.zapretdpi.android.data.AppFilterMode
import tr.zapretdpi.android.data.AppLanguage
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.DnsDiagnosticReport
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.FilterMode
import tr.zapretdpi.android.data.InstalledAppInfo
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.data.LogEntry
import tr.zapretdpi.android.data.ProfileScanResult
import tr.zapretdpi.android.data.RuntimeSnapshot
import tr.zapretdpi.android.data.ThemeMode
import tr.zapretdpi.android.data.UpdateInfo
import tr.zapretdpi.android.engine.ByeDpiNative
import tr.zapretdpi.android.engine.DiagnosticsEngine
import tr.zapretdpi.android.engine.EngineStateStore
import tr.zapretdpi.android.engine.RootShell
import tr.zapretdpi.android.engine.RootZapretService
import tr.zapretdpi.android.engine.ZapretVpnService

enum class DomainAddResult { ADDED, INVALID, DUPLICATE }

sealed interface ActivityAction {
    data class RequestVpnPermission(val intent: Intent) : ActivityAction
    data class InstallApk(val apkPath: String) : ActivityAction
}

sealed interface UiEvent {
    data class ShowSnackbar(
        val message: String,
        val actionLabel: String? = null,
        val onAction: (() -> Unit)? = null
    ) : UiEvent
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as ZapretApplication
    private val repo = app.settingsRepository

    val settings: StateFlow<AppSettings> = repo.settings
    val runtime: StateFlow<RuntimeSnapshot> = EngineStateStore.state
    val logs: StateFlow<List<LogEntry>> = LogBus.entries

    // Buffered channel guarantees cold-start VPN permission & backgrounded APK install events are never dropped
    private val _activityActions = Channel<ActivityAction>(Channel.BUFFERED)
    val activityActions: Flow<ActivityAction> = _activityActions.receiveAsFlow()

    private val _events = MutableSharedFlow<UiEvent>(extraBufferCapacity = 8)
    val events: SharedFlow<UiEvent> = _events.asSharedFlow()

    // DNS Diagnostic state
    private val _dnsTesting = MutableStateFlow(false)
    val dnsTesting: StateFlow<Boolean> = _dnsTesting.asStateFlow()
    private val _dnsReport = MutableStateFlow<DnsDiagnosticReport?>(null)
    val dnsReport: StateFlow<DnsDiagnosticReport?> = _dnsReport.asStateFlow()

    // Profile Scanner state
    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning.asStateFlow()
    private val _scanResults = MutableStateFlow<List<ProfileScanResult>>(emptyList())
    val scanResults: StateFlow<List<ProfileScanResult>> = _scanResults.asStateFlow()
    private val _scanFailedEmpty = MutableStateFlow(false)
    val scanFailedEmpty: StateFlow<Boolean> = _scanFailedEmpty.asStateFlow()
    private var scanJob: Job? = null

    // Installed Apps state
    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()
    private val _loadingApps = MutableStateFlow(false)
    val loadingApps: StateFlow<Boolean> = _loadingApps.asStateFlow()

    // Update check & in-app APK download state
    private val _checkingUpdate = MutableStateFlow(false)
    val checkingUpdate: StateFlow<Boolean> = _checkingUpdate.asStateFlow()
    private val _updateInfo = MutableStateFlow<UpdateInfo?>(null)
    val updateInfo: StateFlow<UpdateInfo?> = _updateInfo.asStateFlow()
    private val _apkDownloadState = MutableStateFlow<ApkDownloadState>(ApkDownloadState.Idle)
    val apkDownloadState: StateFlow<ApkDownloadState> = _apkDownloadState.asStateFlow()
    @Volatile
    private var updateDownloadJob: Job? = null
    private var restartJob: Job? = null
    private var connectAfterScanJob: Job? = null

    // Battery optimization, Root probe & System Strict Private DNS status
    private val _probingRoot = MutableStateFlow(false)
    val probingRoot: StateFlow<Boolean> = _probingRoot.asStateFlow()
    private val _batteryExempt = MutableStateFlow(readBatteryOptimizationState())
    val batteryExempt: StateFlow<Boolean> = _batteryExempt.asStateFlow()
    private val _privateDnsActive = MutableStateFlow(readPrivateDnsState())
    val privateDnsActive: StateFlow<Boolean> = _privateDnsActive.asStateFlow()

    init {
        // Read pendingInstallApkPath SYNCHRONOUSLY during onCreate() BEFORE onResume() clears it on Android 11+,
        // so pruneStaleCachedApks() never races with PackageInstaller opening the verified APK.
        val pendingPath = app.getSharedPreferences(MainActivity.PREFS_UPDATER, Application.MODE_PRIVATE)
            .getString(MainActivity.KEY_PENDING_INSTALL_APK, null)
        pruneStaleCachedApks(pendingPath)
        // Defer root su probing until Root mode is actually active/chosen so Rootless users never see an unexpected Superuser prompt
        if (settings.value.engineMode == EngineMode.ROOT_ZAPRET2) {
            probeRootCapabilities(cleanupOrphans = true)
        }
    }

    private fun pruneStaleCachedApks(preservePath: String?) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val updatesDir = File(app.cacheDir, "updates")
                val now = System.currentTimeMillis()
                val recentWindowMs = 10 * 60 * 1000L
                if (updatesDir.isDirectory) {
                    updatesDir.listFiles()?.forEach { f ->
                        val isRecentlyModified = (now - f.lastModified()) in 0L..recentWindowMs
                        if (f.absolutePath != preservePath && !isRecentlyModified) {
                            f.delete()
                        }
                    }
                }
            }
        }
    }

    fun probeRootCapabilities(cleanupOrphans: Boolean = false) {
        if (_probingRoot.value) return
        viewModelScope.launch(Dispatchers.IO) {
            _probingRoot.value = true
            try {
                val caps = RootShell.probeCapabilities()
                if (cleanupOrphans && caps.hasRoot && caps.hasIptables) {
                    RootZapretService.cleanupOrphanedRulesIfAny()
                }
                EngineStateStore.update {
                    it.copy(
                        rootAvailable = caps.hasRoot,
                        nfqueueAvailable = caps.hasNfqueue,
                        rootDetail = caps.detail
                    )
                }
            } finally {
                _probingRoot.value = false
            }
        }
    }

    fun refreshBatteryState() {
        _batteryExempt.value = readBatteryOptimizationState()
        _privateDnsActive.value = readPrivateDnsState()
    }

    private fun readPrivateDnsState(): Boolean {
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return false
        val active = cm.activeNetwork ?: return false
        val lp = cm.getLinkProperties(active) ?: return false
        // Distinguish Strict Private DNS (explicit DoT hostname) from Android's default Opportunistic ("Automatic") mode
        return lp.isPrivateDnsActive && !lp.privateDnsServerName.isNullOrBlank()
    }

    private fun readBatteryOptimizationState(): Boolean {
        val pm = app.getSystemService(PowerManager::class.java)
        return pm?.isIgnoringBatteryOptimizations(app.packageName) ?: true
    }

    fun toggleConnection() {
        val state = runtime.value.connectionState
        if (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING) {
            disconnect()
        } else if (state != ConnectionState.STOPPING) {
            connect()
        }
    }

    fun connect() {
        // Cancel any in-flight profile scan, surface CONNECTING immediately, and wait for scan teardown BEFORE live start
        val activeScan = scanJob
        if (_scanning.value || activeScan?.isActive == true) {
            connectAfterScanJob?.cancel()
            EngineStateStore.update(app) {
                it.copy(connectionState = ConnectionState.CONNECTING, lastError = null)
            }
            connectAfterScanJob = viewModelScope.launch {
                try {
                    activeScan?.cancel()
                    withContext(Dispatchers.IO) {
                        runCatching { ByeDpiNative.nativeStop() }
                    }
                    withTimeoutOrNull(4000L) { activeScan?.join() }
                    withContext(Dispatchers.IO) {
                        var waited = 0
                        while (waited < 20 && ByeDpiNative.nativeIsBusy()) {
                            delay(100)
                            waited++
                        }
                    }
                    connectInternal()
                } catch (ce: CancellationException) {
                    if (EngineStateStore.current.connectionState == ConnectionState.CONNECTING &&
                        EngineStateStore.current.activeMode == null
                    ) {
                        EngineStateStore.update(app) {
                            it.copy(connectionState = ConnectionState.DISCONNECTED)
                        }
                    }
                    throw ce
                }
            }
            return
        }
        connectInternal()
    }

    private fun connectInternal() {
        val currentSettings = settings.value
        val activeMode = EngineStateStore.current.activeMode
        when (currentSettings.engineMode) {
            EngineMode.VPN_ROOTLESS -> {
                val prep = VpnService.prepare(app)
                if (prep != null) {
                    if (EngineStateStore.current.connectionState == ConnectionState.CONNECTING &&
                        EngineStateStore.current.activeMode == null
                    ) {
                        EngineStateStore.update(app) {
                            it.copy(connectionState = ConnectionState.DISCONNECTED)
                        }
                    }
                    _activityActions.trySend(ActivityAction.RequestVpnPermission(prep))
                } else {
                    if (activeMode == EngineMode.ROOT_ZAPRET2) {
                        runCatching { RootZapretService.stop(app) }
                    }
                    runCatching { ZapretVpnService.start(app) }.onFailure { err ->
                        LogBus.error("VPN", "Could not start VPN service: ${err.message}")
                        EngineStateStore.update(app) {
                            it.copy(
                                connectionState = ConnectionState.ERROR,
                                activeMode = null,
                                lastError = err.message ?: "VPN service start failed"
                            )
                        }
                        _events.tryEmit(UiEvent.ShowSnackbar(err.message ?: "VPN service start failed"))
                    }
                }
            }
            EngineMode.ROOT_ZAPRET2 -> {
                if (activeMode == EngineMode.VPN_ROOTLESS) {
                    runCatching { ZapretVpnService.stop(app) }
                }
                runCatching { RootZapretService.start(app) }.onFailure { err ->
                    LogBus.error("Root", "Could not start Root service: ${err.message}")
                    EngineStateStore.update(app) {
                        it.copy(
                            connectionState = ConnectionState.ERROR,
                            activeMode = null,
                            lastError = err.message ?: "Root service start failed"
                        )
                    }
                    _events.tryEmit(UiEvent.ShowSnackbar(err.message ?: "Root service start failed"))
                }
            }
        }
    }

    fun onVpnPermissionResult(granted: Boolean, deniedMessage: String) {
        if (granted) {
            if (EngineStateStore.current.activeMode == EngineMode.ROOT_ZAPRET2) {
                runCatching { RootZapretService.stop(app) }
            }
            runCatching { ZapretVpnService.start(app) }.onFailure { err ->
                LogBus.error("VPN", "Could not start VPN service after permission grant: ${err.message}")
                EngineStateStore.update(app) {
                    it.copy(
                        connectionState = ConnectionState.ERROR,
                        activeMode = null,
                        lastError = err.message ?: "VPN service start failed"
                    )
                }
                _events.tryEmit(UiEvent.ShowSnackbar(err.message ?: "VPN service start failed"))
            }
        } else {
            EngineStateStore.update(app) {
                it.copy(
                    connectionState = ConnectionState.ERROR,
                    lastError = deniedMessage
                )
            }
            _events.tryEmit(UiEvent.ShowSnackbar(deniedMessage))
        }
    }

    fun disconnect() {
        restartJob?.cancel()
        restartJob = null
        connectAfterScanJob?.cancel()
        connectAfterScanJob = null
        disconnectInternal()
    }

    private fun disconnectInternal() {
        val activeMode = EngineStateStore.current.activeMode
        EngineStateStore.update(app) { it.copy(connectionState = ConnectionState.STOPPING) }
        val res = runCatching {
            when (activeMode) {
                EngineMode.VPN_ROOTLESS -> ZapretVpnService.stop(app)
                EngineMode.ROOT_ZAPRET2 -> RootZapretService.stop(app)
                null -> {
                    EngineStateStore.update(app) { it.copy(connectionState = ConnectionState.DISCONNECTED) }
                }
            }
        }
        res.onFailure { err ->
            LogBus.warn("Engine", "Disconnect service call failed: ${err.message}")
            EngineStateStore.update(app) { cur ->
                if (cur.connectionState == ConnectionState.STOPPING) {
                    cur.copy(connectionState = ConnectionState.DISCONNECTED, activeMode = null)
                } else {
                    cur
                }
            }
        }
    }

    fun setEngineMode(mode: EngineMode) {
        val prev = settings.value.engineMode
        if (prev == mode) return
        val wasActive = EngineStateStore.isActive()
        repo.update { it.copy(engineMode = mode) }
        EngineStateStore.update(app) {
            it.copy(
                connectionState = if (it.connectionState == ConnectionState.ERROR) {
                    ConnectionState.DISCONNECTED
                } else {
                    it.connectionState
                },
                lastError = null
            )
        }
        // Only run background root probe when NOT restarting into RootZapretService (which probes & cleans up itself)
        if (mode == EngineMode.ROOT_ZAPRET2 && !wasActive && runtime.value.rootAvailable == null) {
            probeRootCapabilities(cleanupOrphans = true)
        }
        if (wasActive) {
            restartActiveEngine()
        }
    }

    fun selectPreset(presetId: String, restartingToast: String? = null) {
        val prev = settings.value.activePresetId
        repo.update { it.copy(activePresetId = presetId) }
        if (prev != presetId && EngineStateStore.isActive()) {
            if (restartingToast != null) {
                _events.tryEmit(UiEvent.ShowSnackbar(restartingToast))
            }
            restartActiveEngine()
        }
    }

    fun saveCustomStrategy(byeDpiArgs: String, nfqws2Args: String, savedMessage: String) {
        repo.update {
            it.copy(
                activePresetId = "custom",
                customByeDpiArgs = byeDpiArgs.trim(),
                customNfqws2Args = nfqws2Args.trim()
            )
        }
        _events.tryEmit(UiEvent.ShowSnackbar(savedMessage))
        if (EngineStateStore.isActive()) {
            restartActiveEngine()
        }
    }

    fun setDnsProvider(provider: DnsProvider) {
        if (settings.value.dnsProvider == provider) return
        repo.update { it.copy(dnsProvider = provider) }
        if (EngineStateStore.isActive()) restartActiveEngine()
    }

    fun saveCustomDnsServers(
        rawServers: String,
        savedMsg: String,
        reconnectHint: String,
        reconnectActionLabel: String
    ): Boolean {
        val tokens = rawServers.split(',', ' ', '\n', '\r', ';')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (tokens.isEmpty() || !tokens.all { isValidIpLiteral(it) }) {
            return false
        }
        val normalized = tokens.joinToString(", ")
        repo.update { it.copy(customDnsServers = normalized) }
        if (EngineStateStore.isActive()) {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = reconnectHint,
                    actionLabel = reconnectActionLabel,
                    onAction = { restartActiveEngine() }
                )
            )
        } else {
            _events.tryEmit(UiEvent.ShowSnackbar(savedMsg))
        }
        return true
    }

    private fun isValidIpLiteral(ip: String): Boolean {
        return InetAddresses.isNumericAddress(ip)
    }

    fun setFilterMode(mode: FilterMode) {
        if (settings.value.filterMode == mode) return
        repo.update { it.copy(filterMode = mode) }
        if (EngineStateStore.isActive()) restartActiveEngine()
    }

    fun addDomain(
        toHostlist: Boolean,
        rawDomain: String,
        reconnectHint: String,
        reconnectActionLabel: String
    ): DomainAddResult {
        val clean = rawDomain.trim()
            .lowercase(Locale.ROOT)
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
        if (clean.isEmpty() || !clean.contains('.') || clean.contains("..") || clean.startsWith('.') || clean.endsWith('.')) {
            return DomainAddResult.INVALID
        }

        val list = if (toHostlist) settings.value.hostlist else settings.value.excludelist
        if (clean in list) return DomainAddResult.DUPLICATE

        repo.update { s ->
            if (toHostlist) s.copy(hostlist = listOf(clean) + s.hostlist)
            else s.copy(excludelist = listOf(clean) + s.excludelist)
        }

        if (EngineStateStore.isActive()) {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = reconnectHint,
                    actionLabel = reconnectActionLabel,
                    onAction = { restartActiveEngine() }
                )
            )
        }
        return DomainAddResult.ADDED
    }

    fun removeDomain(
        fromHostlist: Boolean,
        domain: String,
        removedMsg: String,
        undoLabel: String,
        reconnectHint: String? = null,
        reconnectActionLabel: String? = null
    ) {
        val previous = if (fromHostlist) settings.value.hostlist else settings.value.excludelist
        if (domain !in previous) return
        repo.update { s ->
            if (fromHostlist) {
                s.copy(hostlist = s.hostlist.filterNot { it == domain })
            } else {
                s.copy(excludelist = s.excludelist.filterNot { it == domain })
            }
        }
        if (EngineStateStore.isActive() && reconnectHint != null && reconnectActionLabel != null) {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = "$removedMsg $reconnectHint",
                    actionLabel = reconnectActionLabel,
                    onAction = { restartActiveEngine() }
                )
            )
        } else {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = removedMsg,
                    actionLabel = undoLabel,
                    onAction = {
                        repo.update { s ->
                            if (fromHostlist) s.copy(hostlist = previous)
                            else s.copy(excludelist = previous)
                        }
                    }
                )
            )
        }
    }

    fun resetDomainList(
        isHostlist: Boolean,
        resetMsg: String,
        undoLabel: String,
        reconnectHint: String? = null,
        reconnectActionLabel: String? = null
    ) {
        val previous = if (isHostlist) settings.value.hostlist else settings.value.excludelist
        repo.update { s ->
            if (isHostlist) {
                s.copy(hostlist = AppSettings.DEFAULT_HOSTLIST)
            } else {
                s.copy(excludelist = AppSettings.DEFAULT_EXCLUDELIST)
            }
        }
        if (EngineStateStore.isActive() && reconnectHint != null && reconnectActionLabel != null) {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = "$resetMsg $reconnectHint",
                    actionLabel = reconnectActionLabel,
                    onAction = { restartActiveEngine() }
                )
            )
        } else {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = resetMsg,
                    actionLabel = undoLabel,
                    onAction = {
                        repo.update { s ->
                            if (isHostlist) s.copy(hostlist = previous)
                            else s.copy(excludelist = previous)
                        }
                    }
                )
            )
        }
    }

    fun notifyAppFilterChangedIfConnected(reconnectHint: String, reconnectActionLabel: String) {
        if (EngineStateStore.isActive() && settings.value.appFilterMode != AppFilterMode.OFF) {
            _events.tryEmit(
                UiEvent.ShowSnackbar(
                    message = reconnectHint,
                    actionLabel = reconnectActionLabel,
                    onAction = { restartActiveEngine() }
                )
            )
        }
    }

    fun setAppFilterMode(mode: AppFilterMode) {
        if (settings.value.appFilterMode == mode) return
        repo.update { it.copy(appFilterMode = mode) }
        if (EngineStateStore.isActive()) restartActiveEngine()
    }

    fun toggleAppPackage(packageName: String) {
        repo.update { s ->
            val next = s.selectedAppPackages.toMutableSet()
            if (!next.add(packageName)) next.remove(packageName)
            s.copy(selectedAppPackages = next)
        }
    }

    fun clearSelectedApps() {
        repo.update { it.copy(selectedAppPackages = emptySet()) }
    }

    fun setEnableIpv6(enabled: Boolean) {
        if (settings.value.enableIpv6 == enabled) return
        repo.update { it.copy(enableIpv6 = enabled) }
        if (EngineStateStore.isActive()) restartActiveEngine()
    }

    fun setAutoStartOnBoot(enabled: Boolean) {
        repo.update { it.copy(autoStartOnBoot = enabled) }
    }

    fun setAutoConnectOnLaunch(enabled: Boolean) {
        repo.update { it.copy(autoConnectOnLaunch = enabled) }
    }

    fun setLanguage(lang: AppLanguage) {
        repo.update { it.copy(language = lang) }
    }

    fun setThemeMode(mode: ThemeMode) {
        repo.update { it.copy(themeMode = mode) }
    }

    fun setUseDynamicColor(enabled: Boolean) {
        repo.update { it.copy(useDynamicColor = enabled) }
    }

    fun runDnsTest() {
        if (_dnsTesting.value) return
        viewModelScope.launch {
            _dnsTesting.value = true
            try {
                _dnsReport.value = DiagnosticsEngine.runDnsPoisoningTest()
            } finally {
                _dnsTesting.value = false
            }
        }
    }

    fun runProfileScan(targetDomain: String) {
        if (_scanning.value) return
        restartJob?.cancel()
        restartJob = null
        connectAfterScanJob?.cancel()
        connectAfterScanJob = null
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            _scanning.value = true
            _scanResults.value = emptyList()
            _scanFailedEmpty.value = false
            try {
                val res = DiagnosticsEngine.scanProfiles(
                    context = app,
                    rawDomain = targetDomain,
                    settings = settings.value,
                    lang = settings.value.language
                ) { partial ->
                    _scanResults.value = _scanResults.value + partial
                }
                _scanResults.value = res
                _scanFailedEmpty.value = res.isEmpty()
            } catch (_: CancellationException) {
                withContext(NonCancellable + Dispatchers.IO) {
                    runCatching { ByeDpiNative.nativeStop() }
                }
            } catch (e: Exception) {
                LogBus.error("Scan", "Profile scan failed: ${e.message}")
                _scanFailedEmpty.value = _scanResults.value.isEmpty()
            } finally {
                if (scanJob === coroutineContext[Job]) {
                    _scanning.value = false
                    scanJob = null
                }
            }
        }
        scanJob = job
        job.start()
    }

    fun cancelProfileScan() {
        // Cancelling scanJob triggers DiagnosticsEngine's cancellation handler and scanJob's
        // NonCancellable teardown without racing a detached nativeStop() against a subsequent connect().
        scanJob?.cancel()
    }

    fun loadInstalledAppsIfNeeded(forceRefresh: Boolean = false) {
        if (_loadingApps.value || (!forceRefresh && _installedApps.value.isNotEmpty())) return
        viewModelScope.launch {
            _loadingApps.value = true
            try {
                val list = withContext(Dispatchers.IO) {
                    val pm = app.packageManager
                    pm.getInstalledApplications(0)
                        .filter { it.packageName != app.packageName }
                        .map { info ->
                            val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                                (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                            val label = runCatching { pm.getApplicationLabel(info).toString() }
                                .getOrDefault(info.packageName)
                            InstalledAppInfo(
                                packageName = info.packageName,
                                label = label,
                                uid = info.uid,
                                isSystem = isSys,
                                labelLower = label.lowercase(Locale.ROOT),
                                packageLower = info.packageName.lowercase(Locale.ROOT)
                            )
                        }
                        .sortedBy { it.labelLower }
                }
                _installedApps.value = list
            } finally {
                _loadingApps.value = false
            }
        }
    }

    fun checkForUpdates(upToDateMsg: String, failedMsg: String) {
        if (_checkingUpdate.value) return
        viewModelScope.launch {
            _checkingUpdate.value = true
            try {
                val result = DiagnosticsEngine.checkGitHubUpdate()
                result.onSuccess { info ->
                    if (info.hasUpdate) {
                        _apkDownloadState.value = ApkDownloadState.Idle
                        _updateInfo.value = info
                    } else {
                        _events.tryEmit(UiEvent.ShowSnackbar("$upToDateMsg (${info.currentVersion})"))
                    }
                }.onFailure { err ->
                    _events.tryEmit(UiEvent.ShowSnackbar("$failedMsg ${err.message.orEmpty()}".trim()))
                }
            } finally {
                _checkingUpdate.value = false
            }
        }
    }

    fun downloadAndInstallUpdate() {
        val info = _updateInfo.value ?: return
        val currentState = _apkDownloadState.value
        if (currentState is ApkDownloadState.Downloading ||
            currentState is ApkDownloadState.Verifying
        ) return

        // If already downloaded & verified on disk, launch installer directly without re-downloading
        if (currentState is ApkDownloadState.Ready && File(currentState.apkPath).exists()) {
            _activityActions.trySend(ActivityAction.InstallApk(currentState.apkPath))
            return
        }

        updateDownloadJob?.cancel()
        val job = viewModelScope.launch(start = CoroutineStart.LAZY) {
            val myJob = coroutineContext[Job]
            val res = DiagnosticsEngine.downloadAndVerifyApk(app, info) { state ->
                if (updateDownloadJob === myJob && myJob?.isActive == true) {
                    _apkDownloadState.value = state
                }
            }
            if (updateDownloadJob === myJob && myJob?.isActive == true) {
                res.onSuccess { file ->
                    _activityActions.trySend(ActivityAction.InstallApk(file.absolutePath))
                }
            }
        }
        updateDownloadJob = job
        job.start()
    }

    fun cancelUpdateDownload() {
        updateDownloadJob?.cancel()
        updateDownloadJob = null
        _apkDownloadState.value = ApkDownloadState.Idle
    }

    fun dismissUpdateDialog() {
        updateDownloadJob?.cancel()
        updateDownloadJob = null
        _apkDownloadState.value = ApkDownloadState.Idle
        _updateInfo.value = null
    }

    fun clearLogs(clearedMsg: String, undoLabel: String) {
        val snapshot = LogBus.clear()
        _events.tryEmit(
            UiEvent.ShowSnackbar(
                message = clearedMsg,
                actionLabel = if (snapshot.isNotEmpty()) undoLabel else null,
                onAction = { LogBus.restore(snapshot) }
            )
        )
    }

    fun emitSnackbar(
        message: String,
        actionLabel: String? = null,
        onAction: (() -> Unit)? = null
    ) {
        _events.tryEmit(UiEvent.ShowSnackbar(message, actionLabel, onAction))
    }

    private fun restartActiveEngine() {
        restartJob?.cancel()
        restartJob = viewModelScope.launch {
            disconnectInternal()
            withTimeoutOrNull(6000L) {
                EngineStateStore.state.first {
                    it.connectionState == ConnectionState.DISCONNECTED ||
                        it.connectionState == ConnectionState.ERROR
                }
            }
            delay(150)
            connect()
        }
    }
}
