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
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch
import tr.zapretdpi.android.engine.EngineStateStore
import tr.zapretdpi.android.ui.AppRoot
import tr.zapretdpi.android.ui.MainViewModel
import tr.zapretdpi.android.ui.UiEvent
import tr.zapretdpi.android.ui.i18n.AppStrings

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val strings = AppStrings.forLanguage(viewModel.settings.value.language)
        viewModel.onVpnPermissionResult(
            granted = result.resultCode == RESULT_OK,
            deniedMessage = strings.vpnPermissionDenied
        )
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
                viewModel.events.collect { event ->
                    if (event is UiEvent.RequestVpnPermission) {
                        vpnPermissionLauncher.launch(event.intent)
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
                onOpenUrl = { url -> openExternalUrl(url) }
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra("auto_start_vpn", false) && !EngineStateStore.isActive()) {
            viewModel.connect()
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshBatteryState()
    }

    private fun handleStartupConnect(startIntent: Intent?) {
        val fromTile = startIntent?.getBooleanExtra("auto_start_vpn", false) == true
        val autoLaunch = viewModel.settings.value.autoConnectOnLaunch
        if ((fromTile || autoLaunch) && !EngineStateStore.isActive()) {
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

    @SuppressLint("BatteryLife")
    private fun requestBatteryOptimizationExemption() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return
        val directIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(directIntent) }
            .onFailure {
                runCatching { startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
            }
    }

    private fun openExternalUrl(url: String) {
        runCatching {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }
    }
}
