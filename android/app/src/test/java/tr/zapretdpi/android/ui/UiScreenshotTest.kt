package tr.zapretdpi.android.ui

import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.SystemClock
import android.view.View
import androidx.activity.ComponentActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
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
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.hasScrollToKeyAction
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.performScrollToKey
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowSystemClock
import java.time.Duration
import tr.zapretdpi.android.data.ApkDownloadState
import tr.zapretdpi.android.data.AppLanguage
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogEntry
import tr.zapretdpi.android.data.RuntimeSnapshot
import tr.zapretdpi.android.data.ThemeMode
import tr.zapretdpi.android.data.UpdateInfo
import tr.zapretdpi.android.ui.i18n.AppStrings
import tr.zapretdpi.android.ui.screens.ConnectScreen
import tr.zapretdpi.android.ui.screens.NetworkScreen
import tr.zapretdpi.android.ui.screens.ProfilesScreen
import tr.zapretdpi.android.ui.screens.SettingsScreen
import tr.zapretdpi.android.ui.screens.UpdateSheetContent
import tr.zapretdpi.android.ui.theme.ZapretTheme
import java.io.File
import java.io.FileOutputStream

/**
 * Headless JVM Compose PNG screenshot tests (Robolectric + Native Skia graphics).
 * Renders real phone-sized PNGs (412x915dp, Dark, Light, and 2.0x large text) for visual UI review.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xxhdpi")
class UiScreenshotTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    private val outputDir: File by lazy {
        File("build/outputs/ui-screenshots").apply { mkdirs() }
    }

    private val sampleSettings = AppSettings(
        engineMode = EngineMode.VPN_ROOTLESS,
        activePresetId = "turk_global",
        dnsProvider = DnsProvider.DOH_ADGUARD,
        language = AppLanguage.TR,
        themeMode = ThemeMode.DARK,
        useDynamicColor = false
    )

    private val sampleReleaseNotes = """
        # ZapretDPI-TR v1.1.1 (Windows + Linux + macOS + Android)

        9. tur bağımsız güvenlik ve arayüz denetimindeki tüm bulgular giderildi — macOS `ciadpi` ön başlatma, ByeDPI paket güvenliği ve Android Material 3 güncelleme deneyimi yenilendi.

        ## Yenilikler (v1.1.1)

        - **Android Marka Logosu & Yeni Güncelleme Ekranı:** Uygulama logosu üst çubuk, bağlantı paneli, Hakkında ve yeni Material 3 `ModalBottomSheet` güncelleme penceresine eklendi; sürüm notları artık doğal başlık, madde işareti ve `kod` vurgularıyla okunaklı gösterilir.
        - **macOS ByeDPI Başlatma Düzeltmesi:** `byedpi_reset_defaults()` doğrudan `main()` girişinde çağrılır; canlı SOCKS5 el sıkışma ön kontrolü eklendi.
        - **ByeDPI Paket & Bellek Güvenliği:** `packets.c` ve `desync.c` içindeki tüm sınır, kısmi gönderim ve tekrar tamponlama kenar durumları giderildi.
        - **Eşzamanlılık & ACL Sertleştirmesi:** Windows veri dizini yukarıdan aşağıya reparse-point doğrulamasıyla kilitlenir; DNSCrypt ve Blockcheck kilitleri sıkılaştırıldı.

        ## İndirme & Kurulum
        - Masaüstü ve Android kurulum dosyaları...

        ## SHA-256 Doğrulama Kodu
        | Dosya Adı | SHA-256 |
        |---|---|
        | test.apk | deadbeef |
    """.trimIndent()

    private val sampleUpdateInfo = UpdateInfo(
        hasUpdate = true,
        currentVersion = "1.1.0",
        latestVersion = "1.1.1",
        releaseNotes = sampleReleaseNotes,
        releaseUrl = "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/tag/v1.1.1",
        downloadUrl = "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/download/v1.1.1/ZapretDPI-TR-1.1.1-android.apk",
        assetName = "ZapretDPI-TR-1.1.1-android.apk",
        assetSize = 18_400_000L,
        expectedSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )

    private val sampleLogs = listOf(
        LogEntry(1L, "02:51:12", "DoH", LogEntry.Level.INFO, "Local DoH proxy listening on 127.0.0.1:41289 (UDP+TCP)"),
        LogEntry(2L, "02:51:12", "VPN", LogEntry.Level.INFO, "Starting ByeDPI JNI on 127.0.0.1:10808"),
        LogEntry(3L, "02:51:13", "VPN", LogEntry.Level.INFO, "Tunnel active (MTU=1500, DoH=AdGuard)"),
        LogEntry(4L, "02:52:01", "DNS", LogEntry.Level.WARN, "System Private DNS (DoT) detected on active network")
    )

    private fun renderAndSave(
        fileName: String,
        themeMode: ThemeMode = ThemeMode.DARK,
        fontScale: Float = 1.0f,
        content: @Composable () -> Unit
    ) {
        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(baseDensity.density, fontScale = fontScale)
            ) {
                ZapretTheme(themeMode = themeMode, useDynamicColor = false) {
                    content()
                }
            }
        }
        composeRule.waitForIdle()
        val outFile = File(outputDir, fileName)
        composeRule.runOnIdle {
            val contentView = composeRule.activity.findViewById<View>(android.R.id.content)
            assertTrue("Root view width must be positive", contentView.width > 0)
            assertTrue("Root view height must be positive", contentView.height > 0)
            val bitmap = Bitmap.createBitmap(
                contentView.width,
                contentView.height,
                Bitmap.Config.ARGB_8888
            )
            val canvas = Canvas(bitmap)
            contentView.draw(canvas)
            FileOutputStream(outFile).use { fos ->
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
            }
            bitmap.recycle()
        }
        assertTrue("Screenshot $fileName must exist and be non-empty", outFile.exists() && outFile.length() > 1000)
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun PhoneScaffoldFrame(
        selectedTabIndex: Int,
        title: String,
        showLogoInTopBar: Boolean,
        content: @Composable (Modifier) -> Unit
    ) {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        val tabs = listOf(
            Triple(strings.navConnect, Icons.Outlined.Shield, Icons.Filled.Shield),
            Triple(strings.navProfiles, Icons.Outlined.Tune, Icons.Filled.Tune),
            Triple(strings.navNetwork, Icons.Outlined.Dns, Icons.Filled.Dns),
            Triple(strings.navSettings, Icons.Outlined.Settings, Icons.Filled.Settings)
        )
        Scaffold(
            topBar = {
                Column {
                    TopAppBar(
                        title = {
                            Text(
                                text = title,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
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
                Column {
                    HorizontalDivider(
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)
                    )
                    NavigationBar {
                        tabs.forEachIndexed { idx, (label, unselected, selected) ->
                            val isSel = idx == selectedTabIndex
                            NavigationBarItem(
                                selected = isSel,
                                onClick = {},
                                icon = {
                                    Icon(
                                        imageVector = if (isSel) selected else unselected,
                                        contentDescription = null
                                    )
                                },
                                label = {
                                    Text(text = label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            content(Modifier.fillMaxSize().padding(innerPadding))
        }
    }

    @Test
    fun renderConnectDarkIdle() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("01_connect_dark_idle.png", ThemeMode.DARK) {
            PhoneScaffoldFrame(0, strings.appTitle, showLogoInTopBar = true) { mod ->
                ConnectScreen(
                    settings = sampleSettings,
                    runtime = RuntimeSnapshot(connectionState = ConnectionState.DISCONNECTED),
                    probingRoot = false,
                    batteryExempt = true,
                    privateDnsActive = true,
                    strings = strings,
                    onToggleConnect = {},
                    onSelectEngineMode = {},
                    onSelectPreset = {},
                    onRequestBatteryExemption = {},
                    onOpenNetworkSettings = {},
                    modifier = mod
                )
            }
        }
    }

    @Test
    fun renderConnectDarkConnected() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        val startedAt = SystemClock.elapsedRealtime().coerceAtLeast(1L)
        ShadowSystemClock.advanceBy(Duration.ofMinutes(12).plusSeconds(34))
        renderAndSave("02_connect_dark_connected.png", ThemeMode.DARK) {
            PhoneScaffoldFrame(0, strings.appTitle, showLogoInTopBar = true) { mod ->
                ConnectScreen(
                    settings = sampleSettings,
                    runtime = RuntimeSnapshot(
                        connectionState = ConnectionState.CONNECTED,
                        activeMode = EngineMode.VPN_ROOTLESS,
                        dohRunning = true,
                        activeDnsLabel = "AdGuard DoH (94.140.14.14)",
                        activeEngineLabel = "ByeDPI v0.17.3 + lwIP",
                        rxBytesPerSec = 428_000L,
                        txBytesPerSec = 94_200L,
                        totalRxBytes = 148_900_000L,
                        totalTxBytes = 19_400_000L,
                        connectedSinceMs = startedAt
                    ),
                    probingRoot = false,
                    batteryExempt = true,
                    privateDnsActive = false,
                    strings = strings,
                    onToggleConnect = {},
                    onSelectEngineMode = {},
                    onSelectPreset = {},
                    onRequestBatteryExemption = {},
                    onOpenNetworkSettings = {},
                    modifier = mod
                )
            }
        }
    }

    @Test
    fun renderConnectLightIdle() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("03_connect_light_idle.png", ThemeMode.LIGHT) {
            PhoneScaffoldFrame(0, strings.appTitle, showLogoInTopBar = true) { mod ->
                ConnectScreen(
                    settings = sampleSettings.copy(themeMode = ThemeMode.LIGHT),
                    runtime = RuntimeSnapshot(connectionState = ConnectionState.DISCONNECTED),
                    probingRoot = false,
                    batteryExempt = true,
                    privateDnsActive = true,
                    strings = strings,
                    onToggleConnect = {},
                    onSelectEngineMode = {},
                    onSelectPreset = {},
                    onRequestBatteryExemption = {},
                    onOpenNetworkSettings = {},
                    modifier = mod
                )
            }
        }
    }

    @Test
    fun renderConnectDarkLargeText() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("04_connect_dark_large_text.png", ThemeMode.DARK, fontScale = 2.0f) {
            PhoneScaffoldFrame(0, strings.appTitle, showLogoInTopBar = true) { mod ->
                ConnectScreen(
                    settings = sampleSettings,
                    runtime = RuntimeSnapshot(connectionState = ConnectionState.DISCONNECTED),
                    probingRoot = false,
                    batteryExempt = true,
                    privateDnsActive = false,
                    strings = strings,
                    onToggleConnect = {},
                    onSelectEngineMode = {},
                    onSelectPreset = {},
                    onRequestBatteryExemption = {},
                    onOpenNetworkSettings = {},
                    modifier = mod
                )
            }
        }
    }

    @Composable
    private fun ModalSheetPreviewFrame(content: @Composable () -> Unit) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.56f)),
            contentAlignment = Alignment.BottomCenter
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(
                        modifier = Modifier
                            .padding(top = 12.dp, bottom = 14.dp)
                            .width(36.dp)
                            .height(4.dp)
                            .background(
                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.4f),
                                shape = RoundedCornerShape(2.dp)
                            )
                    )
                    content()
                }
            }
        }
    }

    @Test
    fun renderUpdateSheetDark() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("05_update_sheet_dark.png", ThemeMode.DARK) {
            ModalSheetPreviewFrame {
                UpdateSheetContent(
                    updateInfo = sampleUpdateInfo,
                    apkDownloadState = ApkDownloadState.Idle,
                    strings = strings,
                    onDownloadAndInstallUpdate = {},
                    onCancelUpdateDownload = {},
                    onOpenUrl = {},
                    onDismissUpdateDialog = {}
                )
            }
        }
    }

    @Test
    fun renderUpdateSheetLightVerified() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("06_update_sheet_light_ready.png", ThemeMode.LIGHT) {
            ModalSheetPreviewFrame {
                UpdateSheetContent(
                    updateInfo = sampleUpdateInfo,
                    apkDownloadState = ApkDownloadState.Ready("/cache/update.apk"),
                    strings = strings,
                    onDownloadAndInstallUpdate = {},
                    onCancelUpdateDownload = {},
                    onOpenUrl = {},
                    onDismissUpdateDialog = {}
                )
            }
        }
    }

    @Test
    fun renderUpdateSheetDarkLargeText() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("07_update_sheet_dark_large_text.png", ThemeMode.DARK, fontScale = 2.0f) {
            ModalSheetPreviewFrame {
                UpdateSheetContent(
                    updateInfo = sampleUpdateInfo,
                    apkDownloadState = ApkDownloadState.Downloading(11_800_000L, 18_400_000L, 64),
                    strings = strings,
                    onDownloadAndInstallUpdate = {},
                    onCancelUpdateDownload = {},
                    onOpenUrl = {},
                    onDismissUpdateDialog = {}
                )
            }
        }
    }

    @Test
    fun renderUpdateSheetDarkIdleLargeText() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("11_update_sheet_idle_large_text.png", ThemeMode.DARK, fontScale = 2.0f) {
            ModalSheetPreviewFrame {
                UpdateSheetContent(
                    updateInfo = sampleUpdateInfo,
                    apkDownloadState = ApkDownloadState.Idle,
                    strings = strings,
                    onDownloadAndInstallUpdate = {},
                    onCancelUpdateDownload = {},
                    onOpenUrl = {},
                    onDismissUpdateDialog = {}
                )
            }
        }
    }

    @Test
    fun renderSettingsDark() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("08_settings_dark.png", ThemeMode.DARK) {
            PhoneScaffoldFrame(3, strings.settingsTitle, showLogoInTopBar = false) { mod ->
                SettingsScreen(
                    settings = sampleSettings,
                    runtime = RuntimeSnapshot(rootDetail = "OK"),
                    logs = sampleLogs,
                    probingRoot = false,
                    batteryExempt = true,
                    checkingUpdate = false,
                    updateInfo = null,
                    apkDownloadState = ApkDownloadState.Idle,
                    strings = strings,
                    onRequestBatteryExemption = {},
                    onToggleAutoStartBoot = {},
                    onToggleAutoConnect = {},
                    onRecheckRoot = {},
                    onSelectLanguage = {},
                    onSelectTheme = {},
                    onToggleDynamicColor = {},
                    onCopyLogs = {},
                    onShareLogs = {},
                    onClearLogs = {},
                    onCheckUpdates = {},
                    onDownloadAndInstallUpdate = {},
                    onCancelUpdateDownload = {},
                    onOpenUrl = {},
                    onDismissUpdateDialog = {},
                    modifier = mod
                )
            }
        }
    }

    @Test
    fun renderSettingsAboutAndLogsDark() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        composeRule.setContent {
            ZapretTheme(themeMode = ThemeMode.DARK, useDynamicColor = false) {
                PhoneScaffoldFrame(3, strings.settingsTitle, showLogoInTopBar = false) { mod ->
                    SettingsScreen(
                        settings = sampleSettings,
                        runtime = RuntimeSnapshot(rootDetail = "OK"),
                        logs = sampleLogs,
                        probingRoot = false,
                        batteryExempt = true,
                        checkingUpdate = false,
                        updateInfo = null,
                        apkDownloadState = ApkDownloadState.Idle,
                        strings = strings,
                        onRequestBatteryExemption = {},
                        onToggleAutoStartBoot = {},
                        onToggleAutoConnect = {},
                        onRecheckRoot = {},
                        onSelectLanguage = {},
                        onSelectTheme = {},
                        onToggleDynamicColor = {},
                        onCopyLogs = {},
                        onShareLogs = {},
                        onClearLogs = {},
                        onCheckUpdates = {},
                        onDownloadAndInstallUpdate = {},
                        onCancelUpdateDownload = {},
                        onOpenUrl = {},
                        onDismissUpdateDialog = {},
                        modifier = mod
                    )
                }
            }
        }
        composeRule.waitForIdle()
        composeRule.onNode(hasScrollToKeyAction()).performScrollToKey("logs_terminal_preview")
        composeRule.waitForIdle()
        val outFile = File(outputDir, "08b_settings_about_logs_dark.png")
        composeRule.runOnIdle {
            val contentView = composeRule.activity.findViewById<View>(android.R.id.content)
            val bitmap = Bitmap.createBitmap(contentView.width, contentView.height, Bitmap.Config.ARGB_8888)
            contentView.draw(Canvas(bitmap))
            FileOutputStream(outFile).use { fos ->
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, fos)
            }
            bitmap.recycle()
        }
        assertTrue(outFile.exists() && outFile.length() > 1000)
    }

    @Test
    fun renderProfilesDark() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("09_profiles_dark.png", ThemeMode.DARK) {
            PhoneScaffoldFrame(1, strings.profilesTitle, showLogoInTopBar = false) { mod ->
                ProfilesScreen(
                    settings = sampleSettings,
                    scanning = false,
                    scanResults = emptyList(),
                    scanFailedEmpty = false,
                    strings = strings,
                    onSelectPreset = {},
                    onSaveCustomStrategy = { _, _ -> },
                    onRunScan = {},
                    onCancelScan = {},
                    onApplyScannedProfile = {},
                    modifier = mod
                )
            }
        }
    }

    @Test
    fun renderNetworkDark() {
        val strings = AppStrings.forLanguage(AppLanguage.TR)
        renderAndSave("10_network_dark.png", ThemeMode.DARK) {
            PhoneScaffoldFrame(2, strings.networkTitle, showLogoInTopBar = false) { mod ->
                NetworkScreen(
                    settings = sampleSettings,
                    dnsTesting = false,
                    dnsReport = null,
                    installedApps = emptyList(),
                    loadingApps = false,
                    strings = strings,
                    onSelectDns = {},
                    onSaveCustomDns = { true },
                    onRunDnsTest = {},
                    onSelectFilterMode = {},
                    onAddDomain = { _, _ -> DomainAddResult.ADDED },
                    onRemoveDomain = { _, _ -> },
                    onResetDomainList = {},
                    onSelectAppFilterMode = {},
                    onOpenAppPicker = {},
                    onRefreshApps = {},
                    onAppPickerClosed = {},
                    onToggleAppPackage = {},
                    onClearSelectedApps = {},
                    onToggleIpv6 = {},
                    modifier = mod
                )
            }
        }
    }
}
