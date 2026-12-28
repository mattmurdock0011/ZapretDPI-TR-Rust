package tr.zapretdpi.android.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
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
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.ui.i18n.AppStrings
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class ZapretVpnService : VpnService() {

    private val running = AtomicBoolean(false)
    private val destroyed = AtomicBoolean(false)
    private val lastStartId = AtomicInteger(0)
    private val sessionStartId = AtomicInteger(0)
    private val instanceGen = AtomicLong(0L)

    private var vpnInterface: ParcelFileDescriptor? = null
    private var byeDpiThread: Thread? = null
    private val dohServer = LocalDohServer()
    private var scope: CoroutineScope? = null
    private var statsJob: Job? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId.set(startId)
        val strings = AppStrings.forLanguage(
            (application as? ZapretApplication)?.settingsRepository?.current?.language
                ?: tr.zapretdpi.android.data.AppLanguage.TR
        )

        when (intent?.action) {
            ACTION_STOP -> {
                if (EngineStateStore.current.activeMode == EngineMode.VPN_ROOTLESS &&
                    EngineStateStore.isActive()
                ) {
                    EngineStateStore.update(this) {
                        it.copy(connectionState = ConnectionState.STOPPING)
                    }
                }
                lifecycleExecutor.execute { stopEngineBlocking(preserveError = false, stopId = startId) }
                return START_NOT_STICKY
            }
            ACTION_START, SERVICE_INTERFACE, null -> {
                // Always enter foreground immediately to satisfy Android 12+ startForegroundService() contract,
                // while preserving the live "Protected" notification title if already connected.
                ensureChannel()
                val cur = EngineStateStore.current
                val notifTitle = if (running.get() && cur.connectionState == ConnectionState.CONNECTED) {
                    "${strings.stateConnected}: ${cur.activeDnsLabel}"
                } else {
                    strings.stateConnecting
                }
                startForegroundCompat(buildNotification(notifTitle, strings.modeRootlessSub, strings.actionDisconnect))
                lifecycleExecutor.execute { startEngineBlocking(startId) }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        LogBus.warn("VPN", "VPN permission revoked by system.")
        val revokeStartId = lastStartId.get()
        lifecycleExecutor.execute { stopEngineBlocking(preserveError = false, stopId = revokeStartId) }
        super.onRevoke()
    }

    override fun onDestroy() {
        destroyed.set(true)
        lifecycleExecutor.execute {
            stopEngineBlocking(preserveError = false, stopId = -1, expectedGen = instanceGen.get())
            dohServer.destroy()
        }
        super.onDestroy()
    }

    private fun startEngineBlocking(startId: Int) {
        if (destroyed.get()) return
        if (running.get()) {
            sessionStartId.set(startId)
            return
        }
        running.set(true)
        sessionStartId.set(startId)
        val myGen = activeGeneration.incrementAndGet()
        instanceGen.set(myGen)

        // If started directly via Always-On VPN / Android Settings while Root Zapret2 is active or tearing down,
        // stop/wait for RootZapretService first so both engines never collide or orphan iptables rules.
        if (EngineStateStore.current.activeMode == EngineMode.ROOT_ZAPRET2 && EngineStateStore.isBusy()) {
            if (EngineStateStore.isActive()) {
                LogBus.warn("VPN", "Stopping active Root Zapret2 before starting VPN session...")
                runCatching { RootZapretService.stop(this) }
            } else {
                LogBus.warn("VPN", "Waiting for Root Zapret2 teardown before starting VPN session...")
            }
            var waitRoot = 0
            while (waitRoot < 80 && !destroyed.get() &&
                EngineStateStore.current.activeMode == EngineMode.ROOT_ZAPRET2 &&
                EngineStateStore.isBusy()
            ) {
                Thread.sleep(100)
                waitRoot++
            }
            if (destroyed.get()) {
                stopEngineBlocking(preserveError = false, stopId = -1, expectedGen = myGen)
                return
            }
        }

        val app = application as ZapretApplication
        val settings = app.settingsRepository.current
        val strings = AppStrings.forLanguage(settings.language)

        EngineStateStore.update(this) {
            it.copy(
                connectionState = ConnectionState.CONNECTING,
                activeMode = EngineMode.VPN_ROOTLESS,
                lastError = null
            )
        }

        val workDir = File(filesDir, "vpn_runtime").apply { mkdirs() }
        val (hostFile, excludeFile) = app.settingsRepository.writeFilterFiles(workDir)
        val ipsetFile = File(workDir, "ipset_excludes.txt")

        try {
            // 1. Start local UDP+TCP DoH proxy on ephemeral loopback port (no 5353 mDNS collision)
            var dohPort = 0
            if (settings.dnsProvider.isEncrypted) {
                if (dohServer.start(settings.dnsProvider, filterAaaa = !settings.enableIpv6)) {
                    dohPort = dohServer.boundPort
                } else {
                    LogBus.warn("VPN", "Local DoH bind failed; falling back to plain DNS.")
                }
            }

            // 2. Ensure any prior ByeDPI JNI instance has fully exited before picking a free loopback port
            if (ByeDpiNative.nativeIsBusy()) {
                ByeDpiNative.nativeStop()
                var stopWait = 0
                while (stopWait < 20 && ByeDpiNative.nativeIsBusy()) {
                    Thread.sleep(100)
                    stopWait++
                }
            }
            val byePort = findFreeLoopbackPort(PREFERRED_BYEDPI_PORT)
            val byeArgs = ByeDpiNative.buildArgs(
                port = byePort,
                settings = settings,
                hostlistFile = hostFile,
                excludelistFile = excludeFile,
                ipsetExcludeFile = ipsetFile
            )
            LogBus.info("VPN", "Starting ByeDPI JNI on 127.0.0.1:$byePort: ${byeArgs.joinToString(" ")}")

            val nativeGen = ByeDpiNative.nativePrepareStart()
            val t = Thread({
                val rc = ByeDpiNative.nativeStart(nativeGen, byeArgs, dohPort)
                if (running.get() && instanceGen.get() == myGen) {
                    LogBus.error("VPN", "ByeDPI exited unexpectedly (code=$rc)")
                    lifecycleExecutor.execute {
                        if (!running.get() || instanceGen.get() != myGen) return@execute
                        stopEngineBlocking(
                            preserveError = true,
                            stopId = sessionStartId.get(),
                            expectedGen = myGen,
                            errorMessage = "ByeDPI exited unexpectedly (code=$rc)"
                        )
                    }
                }
            }, "byedpi-engine")
            byeDpiThread = t
            t.start()

            // Wait until ByeDPI binds its listening socket (exit early if thread dies on bad args!)
            var waited = 0
            while (waited < 20 && running.get() && t.isAlive && !ByeDpiNative.nativeIsRunning()) {
                Thread.sleep(100)
                waited++
            }
            if (!running.get() || !t.isAlive || !ByeDpiNative.nativeIsRunning()) {
                throw IllegalStateException("ByeDPI failed to start (check strategy arguments).")
            }
            if (destroyed.get()) {
                stopEngineBlocking(preserveError = false, stopId = -1, expectedGen = myGen)
                return
            }

            // 3. Configure & establish Android TUN interface
            fun createBaseBuilder(): Builder {
                val b = Builder()
                    .setSession("ZapretDPI-TR")
                    .setMtu(TUN_MTU)
                    .addAddress("10.10.10.2", 30)
                    .addRoute("0.0.0.0", 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    b.setMetered(false)
                }
                if (settings.enableIpv6) {
                    runCatching {
                        b.addAddress("fd00:10:10::2", 126)
                        b.addRoute("::", 0)
                    }.onFailure {
                        LogBus.warn("VPN", "IPv6 route skipped: ${it.message}")
                    }
                }
                if (dohPort > 0) {
                    b.addDnsServer("10.10.10.1")
                } else {
                    val customServers = if (settings.dnsProvider == DnsProvider.PLAIN_CUSTOM) {
                        settings.customDnsServers
                            .split(',', ' ', '\n', '\r', ';')
                            .map { it.trim() }
                            .filter { cand ->
                                cand.isNotEmpty() && InetAddresses.isNumericAddress(cand) &&
                                    (settings.enableIpv6 || runCatching { InetAddress.getByName(cand) is Inet4Address }.getOrDefault(false))
                            }
                    } else {
                        emptyList()
                    }
                    var added = 0
                    for (srv in customServers) {
                        runCatching {
                            b.addDnsServer(srv)
                            added++
                        }
                    }
                    if (added == 0) {
                        b.addDnsServer(settings.dnsProvider.plainPrimary)
                        b.addDnsServer(settings.dnsProvider.plainSecondary)
                    }
                }
                return b
            }

            val activeDnsLabel = if (dohPort > 0) {
                settings.dnsProvider.label
            } else if (settings.dnsProvider == DnsProvider.PLAIN_CUSTOM) {
                settings.customDnsServers
                    .split(',', ' ', '\n', '\r', ';')
                    .map { it.trim() }
                    .firstOrNull { cand ->
                        cand.isNotEmpty() && InetAddresses.isNumericAddress(cand) &&
                            (settings.enableIpv6 || runCatching { InetAddress.getByName(cand) is Inet4Address }.getOrDefault(false))
                    } ?: settings.dnsProvider.plainPrimary
            } else {
                settings.dnsProvider.plainPrimary
            }

            val defaultBuilder = createBaseBuilder().apply {
                // Always exclude ourselves so ByeDPI outbound & DoH HTTPS sockets never loop into TUN
                runCatching { addDisallowedApplication(packageName) }
            }

            vpnInterface = when (settings.appFilterMode) {
                AppFilterMode.ALLOW_ONLY -> {
                    val targets = settings.selectedAppPackages.filter { it != packageName }
                    if (targets.isNotEmpty()) {
                        val allowBuilder = createBaseBuilder()
                        var addedTargets = 0
                        targets.forEach { pkg ->
                            runCatching {
                                allowBuilder.addAllowedApplication(pkg)
                                addedTargets++
                            }
                        }
                        if (addedTargets > 0) {
                            allowBuilder.establish()
                        } else {
                            LogBus.warn("VPN", "Selected allow-only apps not installed; falling back to all apps.")
                            defaultBuilder.establish()
                        }
                    } else {
                        defaultBuilder.establish()
                    }
                }
                AppFilterMode.EXCLUDE -> {
                    settings.selectedAppPackages.forEach { pkg ->
                        runCatching { defaultBuilder.addDisallowedApplication(pkg) }
                    }
                    defaultBuilder.establish()
                }
                AppFilterMode.OFF -> defaultBuilder.establish()
            }

            val pfd = vpnInterface
                ?: throw IllegalStateException(strings.vpnPermissionDenied)

            // 4. Register underlying network callback for seamless Wi-Fi <-> Cellular handoff
            registerNetworkCallback()

            // 5. Write optimized hev-socks5-tunnel YAML config (32KB stack, 5min TCP idle timeout)
            val tunConf = File(workDir, "hev_tunnel.yml")
            val ipv6Line = if (settings.enableIpv6) "  ipv6: 'fd00:10:10::2'\n" else ""
            tunConf.writeText(
                """
tunnel:
  mtu: $TUN_MTU
  ipv4: 10.10.10.2
$ipv6Line
socks5:
  port: $byePort
  address: 127.0.0.1
  udp: 'udp'
misc:
  task-stack-size: 32768
  connect-timeout: 10000
  tcp-read-write-timeout: 300000
  udp-read-write-timeout: 60000
  log-level: warn
""".trimIndent() + "\n"
            )

            val ok = TProxyService.TProxyStartService(tunConf.absolutePath, pfd.fd)
            if (!ok) {
                throw IllegalStateException("hev-socks5-tunnel (lwIP) failed to start.")
            }
            if (destroyed.get()) {
                stopEngineBlocking(preserveError = false, stopId = -1, expectedGen = myGen)
                return
            }

            val connectedAt = SystemClock.elapsedRealtime()
            LogBus.info("VPN", "Rootless VPN active (TUN fd=${pfd.fd}, ByeDPI=$byePort, DoH=${dohPort > 0} port=$dohPort)")

            EngineStateStore.update(this) {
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

            updateNotification("${strings.stateConnected}: $activeDnsLabel", strings.modeRootlessSub, strings.actionDisconnect)

            // 6. Poll live lwIP RX/TX stats (1 Hz when UI visible, 5s when backgrounded)
            val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            scope = newScope
            statsJob = newScope.launch {
                var prevTx = 0L
                var prevRx = 0L
                while (isActive && running.get()) {
                    val hasUi = EngineStateStore.hasObservers
                    delay(if (hasUi) 1000L else 5000L)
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
                                rxBytesPerSec = if (hasUi) dRx else 0L,
                                txBytesPerSec = if (hasUi) dTx else 0L,
                                totalRxBytes = rxBytes,
                                totalTxBytes = txBytes
                            )
                        }
                    }
                }
            }
        } catch (e: Exception) {
            LogBus.error("VPN", "Start failed: ${e.message}")
            EngineStateStore.update(this) {
                it.copy(
                    connectionState = ConnectionState.ERROR,
                    activeMode = EngineMode.VPN_ROOTLESS,
                    dohRunning = false,
                    lastError = e.message ?: "VPN start failed"
                )
            }
            stopEngineBlocking(preserveError = true, stopId = sessionStartId.get(), expectedGen = myGen)
        }
    }

    private fun stopEngineBlocking(
        preserveError: Boolean,
        stopId: Int,
        expectedGen: Long = instanceGen.get(),
        errorMessage: String? = null
    ) {
        if (expectedGen > 0L && expectedGen != instanceGen.get()) return
        if (errorMessage != null) {
            EngineStateStore.update(this) {
                it.copy(
                    connectionState = ConnectionState.ERROR,
                    lastError = errorMessage
                )
            }
        }
        val wasRunning = running.getAndSet(false)
        val ownsGlobalSession = expectedGen > 0L && expectedGen == activeGeneration.get()
        unregisterNetworkCallback()

        statsJob?.cancel()
        statsJob = null

        val threadRef = byeDpiThread
        byeDpiThread = null
        val pfdRef = vpnInterface
        vpnInterface = null
        val scopeRef = scope
        scope = null

        if (ownsGlobalSession && (wasRunning || TProxyService.TProxyIsRunning() || ByeDpiNative.nativeIsBusy() || pfdRef != null)) {
            runCatching {
                if (TProxyService.TProxyIsRunning()) {
                    TProxyService.TProxyStopService()
                }
            }
            // Always invoke nativeStop() unconditionally so g_stop_requested=1 catches early pre-bind startups too
            runCatching {
                ByeDpiNative.nativeStop()
            }
            if (threadRef != null && Thread.currentThread() !== threadRef) {
                runCatching { threadRef.join(1200) }
            }
            dohServer.stop()
            runCatching { pfdRef?.close() }
            scopeRef?.cancel()
            LogBus.info("VPN", "Rootless VPN stopped cleanly.")
        } else {
            // Stale service instance destroyed after a newer instance took over: release ONLY local resources.
            dohServer.stop()
            runCatching { pfdRef?.close() }
            scopeRef?.cancel()
        }

        // Remove foreground & stopService BEFORE publishing DISCONNECTED so restartActiveEngine() never overlaps teardown
        if (stopId >= 0 && stopId == lastStartId.get()) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            runCatching { getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID) }
            stopSelfResult(stopId)
        } else if (stopId < 0) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            runCatching { getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID) }
        }

        // Only update global EngineStateStore on explicit stop/error (stopId >= 0) or when onDestroy tears down
        // a still-running session — so onDestroy() following stopSelfResult() never overwrites ERROR or another mode.
        val shouldUpdateState = stopId >= 0 || (ownsGlobalSession && wasRunning)
        if (shouldUpdateState) {
            EngineStateStore.update(this) {
                if (it.activeMode == EngineMode.VPN_ROOTLESS || it.activeMode == null) {
                    it.copy(
                        connectionState = if (preserveError) ConnectionState.ERROR else ConnectionState.DISCONNECTED,
                        activeMode = null,
                        rxBytesPerSec = 0L,
                        txBytesPerSec = 0L,
                        totalRxBytes = 0L,
                        totalTxBytes = 0L,
                        connectedSinceMs = 0L,
                        dohRunning = false
                    )
                } else {
                    it
                }
            }
        }
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
                dohServer.onNetworkChanged()
            }

            override fun onLost(network: Network) {
                runCatching { setUnderlyingNetworks(null) }
                dohServer.onNetworkChanged()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
            }
        }
        runCatching {
            cm.registerDefaultNetworkCallback(cb)
            netCallback = cb
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = netCallback ?: return
        netCallback = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun findFreeLoopbackPort(preferred: Int): Int {
        val loopback = InetAddress.getByName("127.0.0.1")
        return runCatching {
            ServerSocket(preferred, 1, loopback).use { it.localPort }
        }.getOrElse {
            ServerSocket(0, 1, loopback).use { it.localPort }
        }
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZapretDPI-TR VPN",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "ZapretDPI-TR Rootless VPN status"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(title: String, text: String, stopLabel: String): Notification {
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
            .addAction(0, stopLabel, stopIntent)
            .build()
    }

    private fun updateNotification(title: String, text: String, stopLabel: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(title, text, stopLabel))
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
        private const val PREFERRED_BYEDPI_PORT = 1080
        private const val TUN_MTU = 8500

        // Shared process-wide serialized executor + generation token prevent old onDestroy() from killing a new session
        private val lifecycleExecutor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "vpn-lifecycle").apply { isDaemon = true }
        }
        private val activeGeneration = AtomicLong(0L)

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
