package tr.zapretdpi.android.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import tr.zapretdpi.android.MainActivity
import tr.zapretdpi.android.R
import tr.zapretdpi.android.ZapretApplication
import tr.zapretdpi.android.data.AppFilterMode
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogBus
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

class ZapretVpnService : VpnService() {

    private val running = AtomicBoolean(false)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var byeDpiThread: Thread? = null
    private val dohServer = LocalDohServer(LocalDohServer.DEFAULT_PORT)
    private var scope: CoroutineScope? = null
    private var statsJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopEngine()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startEngine()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        LogBus.warn("VPN", "VPN permission revoked by system.")
        stopEngine()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopEngine()
        super.onDestroy()
    }

    private fun startEngine() {
        if (!running.compareAndSet(false, true)) return

        ensureChannel()
        startForegroundCompat(buildNotification("Bağlanıyor...", "ZapretDPI-TR Rootsuz VPN"))

        EngineStateStore.update(this) {
            it.copy(
                connectionState = ConnectionState.CONNECTING,
                activeMode = EngineMode.VPN_ROOTLESS,
                lastError = null
            )
        }

        val app = application as ZapretApplication
        val settings = app.settingsRepository.current
        val workDir = File(filesDir, "vpn_runtime").apply { mkdirs() }
        val (hostFile, excludeFile) = app.settingsRepository.writeFilterFiles(workDir)

        val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = newScope

        newScope.launch {
            try {
                // 1. Start local DoH server if Encrypted DNS is selected
                var dohPort = 0
                if (settings.dnsProvider.isEncrypted) {
                    if (dohServer.start(settings.dnsProvider)) {
                        dohPort = LocalDohServer.DEFAULT_PORT
                    } else {
                        LogBus.warn("VPN", "Local DoH bind failed; falling back to plain DNS.")
                    }
                }

                // 2. Start ByeDPI v0.17.3 in-process JNI SOCKS5 DPI engine on 127.0.0.1:1080
                if (ByeDpiNative.nativeIsRunning()) {
                    ByeDpiNative.nativeStop()
                    delay(250)
                }

                val byeArgs = ByeDpiNative.buildArgs(
                    port = BYEDPI_PORT,
                    settings = settings,
                    hostlistFile = hostFile,
                    excludelistFile = excludeFile
                )
                LogBus.info("VPN", "Starting ByeDPI JNI: ${byeArgs.joinToString(" ")}")

                val t = Thread({
                    val rc = ByeDpiNative.nativeStart(byeArgs, dohPort)
                    if (running.get() && rc != 0) {
                        LogBus.error("VPN", "ByeDPI exited unexpectedly (code=$rc)")
                        EngineStateStore.update(this@ZapretVpnService) {
                            it.copy(
                                connectionState = ConnectionState.ERROR,
                                lastError = "ByeDPI motoru beklenmedik şekilde kapandı (kod=$rc)"
                            )
                        }
                        stopEngine(preserveError = true)
                    }
                }, "byedpi-engine")
                byeDpiThread = t
                t.start()

                // Wait until ByeDPI binds its listening socket
                var waited = 0
                while (waited < 20 && !ByeDpiNative.nativeIsRunning()) {
                    delay(100)
                    waited++
                }
                delay(200)
                if (!ByeDpiNative.nativeIsRunning()) {
                    throw IllegalStateException("ByeDPI motoru başlatılamadı (argümanları kontrol edin).")
                }

                // 3. Configure & establish Android TUN interface
                val builder = Builder()
                    .setSession("ZapretDPI-TR")
                    .setMtu(TUN_MTU)
                    .addAddress("10.10.10.2", 30)
                    .addRoute("0.0.0.0", 0)

                if (settings.enableIpv6) {
                    runCatching {
                        builder.addAddress("fd00:10:10::2", 126)
                        builder.addRoute("::", 0)
                    }.onFailure {
                        LogBus.warn("VPN", "IPv6 route skipped: ${it.message}")
                    }
                }

                val activeDnsLabel: String
                if (dohPort > 0) {
                    // Virtual DNS IP routed into TUN -> redirected by ByeDPI JNI to 127.0.0.1:5353 (DoH)
                    builder.addDnsServer("10.10.10.1")
                    activeDnsLabel = settings.dnsProvider.label
                } else {
                    val customServers = settings.customDnsServers
                        .split(',', ' ', '\n', '\r', ';')
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                    var added = 0
                    for (srv in customServers) {
                        runCatching {
                            builder.addDnsServer(srv)
                            added++
                        }
                    }
                    if (added == 0) {
                        builder.addDnsServer(settings.dnsProvider.plainPrimary)
                        builder.addDnsServer(settings.dnsProvider.plainSecondary)
                    }
                    activeDnsLabel = customServers.firstOrNull() ?: settings.dnsProvider.plainPrimary
                }

                // Always exclude ourselves so ByeDPI outbound & DoH HTTPS sockets never loop into TUN
                runCatching { builder.addDisallowedApplication(packageName) }

                when (settings.appFilterMode) {
                    AppFilterMode.ALLOW_ONLY -> {
                        val targets = settings.selectedAppPackages.filter { it != packageName }
                        if (targets.isNotEmpty()) {
                            // Android does not allow mixing allowed and disallowed lists; re-apply allowed only.
                            val allowBuilder = Builder()
                                .setSession("ZapretDPI-TR")
                                .setMtu(TUN_MTU)
                                .addAddress("10.10.10.2", 30)
                                .addRoute("0.0.0.0", 0)
                            if (settings.enableIpv6) {
                                runCatching {
                                    allowBuilder.addAddress("fd00:10:10::2", 126)
                                    allowBuilder.addRoute("::", 0)
                                }
                            }
                            if (dohPort > 0) {
                                allowBuilder.addDnsServer("10.10.10.1")
                            } else {
                                val customServers = settings.customDnsServers
                                    .split(',', ' ', '\n', '\r', ';')
                                    .map { it.trim() }
                                    .filter { it.isNotEmpty() }
                                var addedAllow = 0
                                for (srv in customServers) {
                                    runCatching {
                                        allowBuilder.addDnsServer(srv)
                                        addedAllow++
                                    }
                                }
                                if (addedAllow == 0) {
                                    allowBuilder.addDnsServer(settings.dnsProvider.plainPrimary)
                                    allowBuilder.addDnsServer(settings.dnsProvider.plainSecondary)
                                }
                            }
                            var addedTargets = 0
                            targets.forEach { pkg ->
                                runCatching {
                                    allowBuilder.addAllowedApplication(pkg)
                                    addedTargets++
                                }
                            }
                            // Only establish allowBuilder if at least one selected package still exists;
                            // otherwise fall back to builder (which excludes our own app to prevent a VPN loop).
                            vpnInterface = if (addedTargets > 0) {
                                allowBuilder.establish()
                            } else {
                                LogBus.warn("VPN", "Selected allow-only apps not installed; falling back to all apps.")
                                builder.establish()
                            }
                        } else {
                            vpnInterface = builder.establish()
                        }
                    }
                    AppFilterMode.EXCLUDE -> {
                        settings.selectedAppPackages.forEach { pkg ->
                            runCatching { builder.addDisallowedApplication(pkg) }
                        }
                        vpnInterface = builder.establish()
                    }
                    AppFilterMode.OFF -> {
                        vpnInterface = builder.establish()
                    }
                }

                val pfd = vpnInterface
                    ?: throw IllegalStateException("Android VPN arayüzü oluşturulamadı (izin reddedildi).")

                // 4. Write hev-socks5-tunnel YAML config and start lwIP TUN-to-SOCKS5 JNI
                val tunConf = File(workDir, "hev_tunnel.yml")
                val ipv6Line = if (settings.enableIpv6) "  ipv6: 'fd00:10:10::2'\n" else ""
                tunConf.writeText(
                    """
tunnel:
  mtu: $TUN_MTU
  ipv4: 10.10.10.2
$ipv6Line
socks5:
  port: $BYEDPI_PORT
  address: 127.0.0.1
  udp: 'udp'
misc:
  task-stack-size: 81920
  connect-timeout: 10000
  read-write-timeout: 60000
  log-level: warn
""".trimIndent() + "\n"
                )

                val ok = TProxyService.TProxyStartService(tunConf.absolutePath, pfd.fd)
                if (!ok) {
                    throw IllegalStateException("hev-socks5-tunnel (lwIP) başlatılamadı.")
                }

                val connectedAt = System.currentTimeMillis()
                LogBus.info("VPN", "Rootless VPN active (TUN fd=${pfd.fd}, ByeDPI=$BYEDPI_PORT, DoH=${dohPort > 0})")

                EngineStateStore.update(this@ZapretVpnService) {
                    it.copy(
                        connectionState = ConnectionState.CONNECTED,
                        activeMode = EngineMode.VPN_ROOTLESS,
                        connectedSinceMs = connectedAt,
                        dohRunning = dohPort > 0,
                        activeDnsLabel = activeDnsLabel,
                        activeEngineLabel = "ByeDPI v0.17.3 + lwIP",
                        lastError = null
                    )
                }

                updateNotification("Aktif: $activeDnsLabel", "Rootsuz VPN (ByeDPI + DoH)")

                // 5. Poll live lwIP RX/TX stats (1 Hz)
                statsJob = launch {
                    var prevTx = 0L
                    var prevRx = 0L
                    while (isActive && running.get()) {
                        delay(1000)
                        val stats = runCatching { TProxyService.TProxyGetStats() }.getOrNull()
                        if (stats != null && stats.size >= 4) {
                            val txBytes = stats[1]
                            val rxBytes = stats[3]
                            val dTx = (txBytes - prevTx).coerceAtLeast(0L)
                            val dRx = (rxBytes - prevRx).coerceAtLeast(0L)
                            prevTx = txBytes
                            prevRx = rxBytes
                            EngineStateStore.update {
                                it.copy(
                                    rxBytesPerSec = dRx,
                                    txBytesPerSec = dTx,
                                    totalRxBytes = rxBytes,
                                    totalTxBytes = txBytes
                                )
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                LogBus.error("VPN", "Start failed: ${e.message}")
                EngineStateStore.update(this@ZapretVpnService) {
                    it.copy(
                        connectionState = ConnectionState.ERROR,
                        activeMode = null,
                        dohRunning = false,
                        lastError = e.message ?: "VPN başlatılamadı"
                    )
                }
                stopEngine(preserveError = true)
            }
        }
    }

    private fun stopEngine(preserveError: Boolean = false) {
        if (!running.getAndSet(false)) {
            stopSelf()
            return
        }

        statsJob?.cancel()
        statsJob = null

        val threadRef = byeDpiThread
        byeDpiThread = null
        val pfdRef = vpnInterface
        vpnInterface = null
        val scopeRef = scope
        scope = null

        // Perform blocking JNI/socket teardown off Android's Main Thread to prevent ANR
        Thread({
            runCatching {
                if (TProxyService.TProxyIsRunning()) {
                    TProxyService.TProxyStopService()
                }
            }

            runCatching {
                if (ByeDpiNative.nativeIsRunning()) {
                    ByeDpiNative.nativeStop()
                }
            }

            if (threadRef != null && Thread.currentThread() !== threadRef) {
                runCatching { threadRef.join(1200) }
            }

            dohServer.stop()
            runCatching { pfdRef?.close() }
            scopeRef?.cancel()

            EngineStateStore.update(this@ZapretVpnService) {
                if (it.activeMode == EngineMode.VPN_ROOTLESS || it.activeMode == null) {
                    it.copy(
                        connectionState = if (preserveError) ConnectionState.ERROR else ConnectionState.DISCONNECTED,
                        activeMode = null,
                        rxBytesPerSec = 0L,
                        txBytesPerSec = 0L,
                        connectedSinceMs = 0L,
                        dohRunning = false
                    )
                } else {
                    it
                }
            }

            LogBus.info("VPN", "Rootless VPN stopped cleanly.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }, "vpn-teardown").start()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZapretDPI-TR Servisi",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "DPI aşımı ve şifreli DNS bağlantı durumu"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ZapretVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(0, "Durdur", stopIntent)
            .build()
    }

    private fun updateNotification(title: String, text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(title, text))
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    companion object {
        const val ACTION_START = "tr.zapretdpi.android.VPN_START"
        const val ACTION_STOP = "tr.zapretdpi.android.VPN_STOP"
        private const val CHANNEL_ID = "zapret_dpi_service"
        private const val NOTIF_ID = 1001
        private const val BYEDPI_PORT = 1080
        private const val TUN_MTU = 8500

        fun start(context: Context) {
            val intent = Intent(context, ZapretVpnService::class.java).apply { action = ACTION_START }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, ZapretVpnService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }
    }
}
