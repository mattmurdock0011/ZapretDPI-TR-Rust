package tr.zapretdpi.android

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.engine.EngineStateStore
import tr.zapretdpi.android.ui.ActivityAction
import tr.zapretdpi.android.ui.AppRoot
import tr.zapretdpi.android.ui.MainViewModel
import tr.zapretdpi.android.ui.i18n.AppStrings
import java.io.File

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    private val updaterPrefs by lazy {
        getSharedPreferences(PREFS_UPDATER, MODE_PRIVATE)
    }

    private var pendingInstallApkPath: String?
        get() = updaterPrefs.getString(KEY_PENDING_INSTALL_APK, null)
        set(value) {
            updaterPrefs.edit().apply {
                if (value == null) {
                    remove(KEY_PENDING_INSTALL_APK)
                    remove(KEY_PENDING_INSTALL_TS)
                } else {
                    putString(KEY_PENDING_INSTALL_APK, value)
                    putLong(KEY_PENDING_INSTALL_TS, System.currentTimeMillis())
                }
            }.apply()
        }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val strings = AppStrings.forLanguage(viewModel.settings.value.language)
        viewModel.onVpnPermissionResult(
            granted = result.resultCode == RESULT_OK,
            deniedMessage = strings.vpnPermissionDenied
        )
    }

    private val unknownSourcesLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        if (packageManager.canRequestPackageInstalls()) {
            resumePendingApkInstallIfAllowed()
        } else {
            // User declined "Allow from this source"; clear pending path so an outdated APK is never installed later.
            pendingInstallApkPath = null
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional: foreground service notification works cleanly once granted */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        requestNotificationPermissionIfNeeded()

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.activityActions.collect { action ->
                    when (action) {
                        is ActivityAction.RequestVpnPermission -> vpnPermissionLauncher.launch(action.intent)
                        is ActivityAction.InstallApk -> installDownloadedApk(action.apkPath)
                    }
                }
            }
        }

        if (savedInstanceState == null) {
            handleStartupConnect(intent)
        }

        setContent {
            AppRoot(
                viewModel = viewModel,
                onRequestBatteryExemption = { requestBatteryOptimizationExemption() },
                onOpenNetworkSettings = { openNetworkSettings() },
                onShareLogs = { shareDiagnosticLogs() },
                onOpenUrl = { url -> openExternalUrl(url) }
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra("auto_start_vpn", false) && !EngineStateStore.isBusy()) {
            viewModel.connect()
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshBatteryState()
        // Android 11+ restarts the app process after granting REQUEST_INSTALL_PACKAGES; resume pending APK install cleanly.
        resumePendingApkInstallIfAllowed()
    }

    private fun resumePendingApkInstallIfAllowed() {
        val path = pendingInstallApkPath ?: return
        val savedAt = updaterPrefs.getLong(KEY_PENDING_INSTALL_TS, 0L)
        val expired = savedAt > 0L && (System.currentTimeMillis() - savedAt) > PENDING_INSTALL_TTL_MS
        val file = File(path)
        if (expired || !file.exists()) {
            pendingInstallApkPath = null
            return
        }
        if (packageManager.canRequestPackageInstalls()) {
            pendingInstallApkPath = null
            launchApkInstaller(path)
        }
    }

    private fun handleStartupConnect(startIntent: Intent?) {
        val fromTile = startIntent?.getBooleanExtra("auto_start_vpn", false) == true
        val autoLaunch = viewModel.settings.value.autoConnectOnLaunch
        if ((fromTile || autoLaunch) && !EngineStateStore.isBusy()) {
            viewModel.connect()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun installDownloadedApk(apkPath: String) {
        if (!packageManager.canRequestPackageInstalls()) {
            pendingInstallApkPath = apkPath
            val strings = AppStrings.forLanguage(viewModel.settings.value.language)
            viewModel.emitSnackbar(strings.updateInstallPermissionHint)
            val intent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:$packageName")
            )
            runCatching { unknownSourcesLauncher.launch(intent) }
                .onFailure {
                    pendingInstallApkPath = null
                    viewModel.updateInfo.value?.releaseUrl?.let { openExternalUrl(it) }
                }
            return
        }
        launchApkInstaller(apkPath)
    }

    private fun launchApkInstaller(apkPath: String) {
        runCatching {
            val file = File(apkPath)
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(intent)
        }.onFailure { err ->
            LogBus.error("Updater", "Failed to launch APK installer: ${err.message}")
            viewModel.updateInfo.value?.releaseUrl?.let { openExternalUrl(it) }
        }
    }

    private fun shareDiagnosticLogs() {
        runCatching {
            val s = viewModel.settings.value
            val r = viewModel.runtime.value
            val header = buildString {
                appendLine("=== ZapretDPI-TR Diagnostic Log ===")
                appendLine("App: v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
                appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, API ${Build.VERSION.SDK_INT})")
                appendLine("Mode: ${s.engineMode.id}, Preset: ${s.activePresetId}, DNS: ${s.dnsProvider.id}, State: ${r.connectionState}")
                appendLine("===================================")
                appendLine()
                append(LogBus.asPlainText())
            }
            val logsDir = File(cacheDir, "logs").apply { mkdirs() }
            val outFile = File(logsDir, "zapretdpi-tr-logs.txt")
            outFile.writeText(header)
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", outFile)
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "ZapretDPI-TR v${BuildConfig.VERSION_NAME} Logs")
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(sendIntent, null))
        }.onFailure { err ->
            LogBus.error("Logs", "Share failed: ${err.message}")
        }
    }

    private fun openNetworkSettings() {
        runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
            .onFailure { runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) } }
    }

    @SuppressLint("BatteryLife")
    private fun requestBatteryOptimizationExemption() {
        val directIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(directIntent) }
            .onFailure {
                runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
            }
    }

    private fun openExternalUrl(url: String) {
        val trimmed = url.trim()
        if (!trimmed.startsWith("https://")) return
        runCatching {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(trimmed)))
        }
    }

    companion object {
        const val PREFS_UPDATER = "zapret_updater_prefs"
        const val KEY_PENDING_INSTALL_APK = "pending_install_apk_path"
        const val KEY_PENDING_INSTALL_TS = "pending_install_apk_ts"
        private const val PENDING_INSTALL_TTL_MS = 15 * 60 * 1000L
    }
}
