package tr.zapretdpi.android.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.TrafficStats
import android.os.Build
import android.os.IBinder
import android.os.Process
import androidx.core.app.NotificationCompat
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
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.FilterMode
import tr.zapretdpi.android.data.LogBus
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Dedicated Foreground Service for Rooted devices running official Zapret2 v1.0.9 (nfqws2).
 * Uses atomic custom iptables/ip6tables chains (ZAPRET_DPI / ZAPRET_DNS) and --fwmark=0x40000000
 * so reinjected packets never loop and cleanup never leaves orphan rules behind.
 */
class RootZapretService : Service() {

    private val running = AtomicBoolean(false)
    private val dohServer = LocalDohServer(LocalDohServer.DEFAULT_PORT)
    private var scope: CoroutineScope? = null
    private var monitorJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopRootEngine()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startRootEngine()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopRootEngine()
        super.onDestroy()
    }

    private fun startRootEngine() {
        if (!running.compareAndSet(false, true)) return

        ensureChannel()
        startForegroundCompat(buildNotification("Root başlatılıyor...", "Zapret2 v1.0.9 (NFQUEUE)"))

        EngineStateStore.update(this) {
            it.copy(
                connectionState = ConnectionState.CONNECTING,
                activeMode = EngineMode.ROOT_ZAPRET2,
                lastError = null
            )
        }

        val app = application as ZapretApplication
        val settings = app.settingsRepository.current
        val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        scope = newScope

        newScope.launch {
            try {
                // 1. Verify root + iptables + xt_NFQUEUE support
                val caps = RootShell.probeCapabilities()
                EngineStateStore.update {
                    it.copy(
                        rootAvailable = caps.hasRoot,
                        nfqueueAvailable = caps.hasNfqueue,
                        rootDetail = caps.detail
                    )
                }
                if (!caps.hasRoot) {
                    throw IllegalStateException("Root izni alınamadı. Magisk/KernelSU iznini onaylayın veya Rootsuz VPN moduna geçin.")
                }
                if (!caps.hasIptables || !caps.hasNfqueue) {
                    throw IllegalStateException("Çekirdekte iptables/xt_NFQUEUE desteği yok (${caps.detail}). Rootsuz VPN modunu kullanın.")
                }

                // 2. Locate bundled Zapret2 v1.0.9 ELF binary & extract Lua scripts
                val nfqSrc = File(applicationInfo.nativeLibraryDir, "libnfqws2.so")
                if (!nfqSrc.exists()) {
                    throw IllegalStateException("libnfqws2.so bulunamadı: ${nfqSrc.absolutePath}")
                }

                val localStage = File(filesDir, "zapret2_stage").apply { mkdirs() }
                extractLuaAssets(localStage)
                val (hostFile, excludeFile) = app.settingsRepository.writeFilterFiles(localStage)

                // 3. Clean any previous Zapret rules/processes atomically BEFORE launching nfqws2
                cleanupIptablesAndProcess()

                // 4. Start local DoH server (127.0.0.1:5353) if encrypted DNS is enabled
                var dohActive = false
                if (settings.dnsProvider.isEncrypted) {
                    dohActive = dohServer.start(settings.dnsProvider)
                }

                // 5. Stage files to /data/local/tmp/zapret_dpi_tr and launch nfqws2 daemon
                val nfqArgs = buildNfqws2Command(settings)
                val appUid = Process.myUid()
                LogBus.info("Root", "Launching Zapret2 v1.0.9 nfqws2 ($nfqArgs)")

                val dohOnlyFile = File(localStage, "doh_excludes.txt")
                val launchScript = listOf(
                    "mkdir -p $TMP_DIR",
                    "chmod 755 $TMP_DIR",
                    "cp '${nfqSrc.absolutePath}' $TMP_DIR/nfqws2",
                    "chmod 755 $TMP_DIR/nfqws2",
                    "cp '${localStage.absolutePath}'/*.lua $TMP_DIR/",
                    "cp '${hostFile.absolutePath}' $TMP_DIR/hostlist.txt",
                    "cp '${excludeFile.absolutePath}' $TMP_DIR/excludelist.txt",
                    "cp '${dohOnlyFile.absolutePath}' $TMP_DIR/doh_excludes.txt",
                    "chmod 644 $TMP_DIR/*.lua $TMP_DIR/*.txt",
                    "rm -f $TMP_DIR/nfqws2.log $TMP_DIR/nfqws2.pid",
                    "cd $TMP_DIR && ./nfqws2 --daemon --pidfile=$TMP_DIR/nfqws2.pid --uid=0:0,3003,3004 --qnum=$QUEUE_NUM --fwmark=$DESYNC_MARK --debug=@$TMP_DIR/nfqws2.log $nfqArgs"
                )
                val launchRes = RootShell.exec(launchScript, timeoutSec = 12)
                if (!launchRes.isSuccess) {
                    val logTail = RootShell.exec(
                        listOf("tail -n 25 $TMP_DIR/nfqws2.log 2>/dev/null || true"),
                        timeoutSec = 4
                    ).combined
                    val detail = listOf(launchRes.combined, logTail)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")
                        .takeLast(700)
                    throw IllegalStateException("nfqws2 başlatılamadı:\n$detail")
                }

                delay(600)

                val aliveRes = RootShell.exec(
                    listOf(
                        "PID=$(cat $TMP_DIR/nfqws2.pid 2>/dev/null)",
                        "if [ -n \"\$PID\" ] && kill -0 \"\$PID\" 2>/dev/null; then echo ALIVE=\$PID; else echo DEAD; tail -n 25 $TMP_DIR/nfqws2.log 2>/dev/null; fi"
                    ),
                    timeoutSec = 5
                )
                if (!aliveRes.stdout.contains("ALIVE=")) {
                    throw IllegalStateException("nfqws2 çalışmaya devam edemedi:\n${aliveRes.combined.takeLast(700)}")
                }

                // 6. Install atomic loop-free iptables (+ optional ip6tables) NFQUEUE & DoH NAT chains
                val uidList = resolveSelectedUids(settings)
                val iptCommands = buildIptablesSetup(settings, appUid, dohActive, uidList)
                val iptRes = RootShell.exec(iptCommands, timeoutSec = 10)
                if (!iptRes.stdout.contains("IPT_SETUP_OK")) {
                    throw IllegalStateException("iptables NFQUEUE kuralları eklenemedi:\n${iptRes.combined.take(300)}")
                }

                val activeDnsLabel = if (dohActive) settings.dnsProvider.label else "Sistem DNS"
                val connectedAt = System.currentTimeMillis()
                LogBus.info("Root", "Zapret2 v1.0.9 Root active (${aliveRes.stdout.trim()}, DoH=$dohActive)")

                EngineStateStore.update(this@RootZapretService) {
                    it.copy(
                        connectionState = ConnectionState.CONNECTED,
                        activeMode = EngineMode.ROOT_ZAPRET2,
                        connectedSinceMs = connectedAt,
                        dohRunning = dohActive,
                        activeDnsLabel = activeDnsLabel,
                        activeEngineLabel = "Zapret2 v1.0.9 (nfqws2)",
                        lastError = null
                    )
                }

                updateNotification("Aktif (Root): $activeDnsLabel", "Zapret2 v1.0.9 NFQUEUE")

                // 7. Monitor live traffic (1 Hz) + process health (every 5s)
                monitorJob = launch {
                    var prevRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    var prevTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    val baseRx = prevRx
                    val baseTx = prevTx
                    var ticks = 0

                    while (isActive && running.get()) {
                        delay(1000)
                        val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                        val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                        val dRx = (curRx - prevRx).coerceAtLeast(0L)
                        val dTx = (curTx - prevTx).coerceAtLeast(0L)
                        prevRx = curRx
                        prevTx = curTx

                        EngineStateStore.update {
                            it.copy(
                                rxBytesPerSec = dRx,
                                txBytesPerSec = dTx,
                                totalRxBytes = (curRx - baseRx).coerceAtLeast(0L),
                                totalTxBytes = (curTx - baseTx).coerceAtLeast(0L)
                            )
                        }

                        ticks++
                        if (ticks % 5 == 0) {
                            val chk = RootShell.exec(
                                listOf("PID=$(cat $TMP_DIR/nfqws2.pid 2>/dev/null); [ -n \"\$PID\" ] && kill -0 \"\$PID\" 2>/dev/null && echo OK || echo DEAD"),
                                timeoutSec = 4
                            )
                            if (!chk.stdout.contains("OK")) {
                                LogBus.error("Root", "nfqws2 process exited unexpectedly.")
                                EngineStateStore.update(this@RootZapretService) {
                                    it.copy(
                                        connectionState = ConnectionState.ERROR,
                                        lastError = "nfqws2 arka plan süreci beklenmedik şekilde durdu."
                                    )
                                }
                                stopRootEngine(preserveError = true)
                                break
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                LogBus.error("Root", "Root start failed: ${e.message}")
                EngineStateStore.update(this@RootZapretService) {
                    it.copy(
                        connectionState = ConnectionState.ERROR,
                        activeMode = EngineMode.ROOT_ZAPRET2,
                        dohRunning = false,
                        lastError = e.message ?: "Root Zapret2 başlatılamadı"
                    )
                }
                stopRootEngine(preserveError = true)
            }
        }
    }

    private fun stopRootEngine(preserveError: Boolean = false) {
        if (!running.getAndSet(false)) {
            stopSelf()
            return
        }
        monitorJob?.cancel()
        monitorJob = null

        val scopeRef = scope
        scope = null

        // Run su/iptables cleanup off Android's Main Thread to prevent UI freezes and ANR
        Thread({
            dohServer.stop()
            cleanupIptablesAndProcess()
            scopeRef?.cancel()

            EngineStateStore.update(this@RootZapretService) {
                if (it.activeMode == EngineMode.ROOT_ZAPRET2 || it.activeMode == null) {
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
            LogBus.info("Root", "Zapret2 Root stopped and iptables cleaned.")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }, "root-teardown").start()
    }

    private fun extractLuaAssets(targetDir: File) {
        val luaFiles = listOf("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "zapret-obfs.lua")
        for (name in luaFiles) {
            assets.open("zapret2/lua/$name").use { inp ->
                File(targetDir, name).outputStream().use { out -> inp.copyTo(out) }
            }
        }
    }

    private fun posixQuote(token: String): String =
        "'" + token.replace("'", "'\"'\"'") + "'"

    /**
     * Builds duplicate-free, POSIX-quoted Zapret2 v1.0.9 CLI arguments with global --lua-init first
     * and per-profile hostlist/excludelist flags cleanly inserted (safe against shell metacharacters).
     */
    private fun buildNfqws2Command(settings: AppSettings): String {
        val tokens = mutableListOf(
            "--lua-init=@$TMP_DIR/zapret-lib.lua",
            "--lua-init=@$TMP_DIR/zapret-antidpi.lua",
            "--lua-init=@$TMP_DIR/zapret-auto.lua"
        )

        val rawTokens = ByeDpiNative.splitArgs(settings.effectiveNfqws2Args())
        val profiles = mutableListOf<MutableList<String>>()
        var current = mutableListOf<String>()
        for (tok in rawTokens) {
            if (tok == "--new" || tok.startsWith("--new=")) {
                if (current.isNotEmpty()) {
                    profiles.add(current)
                    current = mutableListOf()
                }
            } else {
                current.add(tok)
            }
        }
        if (current.isNotEmpty()) profiles.add(current)

        val filterTokens: List<String> = when (settings.filterMode) {
            FilterMode.ALL -> listOf("--hostlist-exclude=$TMP_DIR/doh_excludes.txt")
            FilterMode.EXCLUDE -> listOf("--hostlist-exclude=$TMP_DIR/excludelist.txt")
            FilterMode.HOSTLIST -> listOf(
                "--hostlist=$TMP_DIR/hostlist.txt",
                "--hostlist-exclude=$TMP_DIR/excludelist.txt"
            )
        }

        profiles.forEachIndexed { idx, prof ->
            if (idx > 0) tokens.add("--new")
            val hasHostlist = prof.any { it.startsWith("--hostlist") }
            if (!hasHostlist) {
                tokens.addAll(filterTokens)
            }
            tokens.addAll(prof)
        }

        return tokens.joinToString(" ") { posixQuote(it) }
    }

    private fun resolveSelectedUids(settings: AppSettings): List<Int> {
        if (settings.appFilterMode == AppFilterMode.OFF || settings.selectedAppPackages.isEmpty()) {
            return emptyList()
        }
        val pm = packageManager
        return settings.selectedAppPackages.mapNotNull { pkg ->
            runCatching { pm.getApplicationInfo(pkg, 0).uid }.getOrNull()
        }.distinct()
    }

    private fun buildIptablesSetup(
        settings: AppSettings,
        appUid: Int,
        dohActive: Boolean,
        selectedUids: List<Int>
    ): List<String> {
        val cmds = mutableListOf<String>()

        fun addFamily(bin: String, required: Boolean) {
            val failSuffix = if (required) " || exit 1" else " 2>/dev/null || true"
            cmds.add("$bin -t mangle -N $CHAIN_DPI 2>/dev/null || true")
            cmds.add("$bin -t mangle -F $CHAIN_DPI$failSuffix")
            // CRITICAL: Skip packets already injected/marked by nfqws2 (--fwmark=0x40000000) to prevent infinite loop!
            cmds.add("$bin -t mangle -A $CHAIN_DPI -m mark --mark $DESYNC_MARK/$DESYNC_MARK -j RETURN$failSuffix")
            // Skip loopback & our own app (DoH / updater)
            cmds.add("$bin -t mangle -A $CHAIN_DPI -o lo -j RETURN$failSuffix")
            cmds.add("$bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")

            if (settings.appFilterMode == AppFilterMode.EXCLUDE) {
                for (uid in selectedUids) {
                    cmds.add("$bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -j RETURN 2>/dev/null || true")
                }
            }

            val queueAction = "-j NFQUEUE --queue-num $QUEUE_NUM --queue-bypass"
            if (settings.appFilterMode == AppFilterMode.ALLOW_ONLY && selectedUids.isNotEmpty()) {
                for (uid in selectedUids) {
                    cmds.add(
                        "($bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -p tcp -m multiport --dports 80,443 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                            "|| $bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -p tcp -m multiport --dports 80,443 $queueAction)$failSuffix"
                    )
                    cmds.add(
                        "($bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -p udp --dport 443 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                            "|| $bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -p udp --dport 443 $queueAction)$failSuffix"
                    )
                    cmds.add(
                        "($bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -p udp --dport 50000:65535 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                            "|| $bin -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -p udp --dport 50000:65535 $queueAction)$failSuffix"
                    )
                }
            } else {
                // Use connbytes 1:15 if kernel supports it for minimal CPU overhead; fallback cleanly otherwise
                cmds.add(
                    "($bin -t mangle -A $CHAIN_DPI -p tcp -m multiport --dports 80,443 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                        "|| $bin -t mangle -A $CHAIN_DPI -p tcp -m multiport --dports 80,443 $queueAction)$failSuffix"
                )
                cmds.add(
                    "($bin -t mangle -A $CHAIN_DPI -p udp --dport 443 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                        "|| $bin -t mangle -A $CHAIN_DPI -p udp --dport 443 $queueAction)$failSuffix"
                )
                cmds.add(
                    "($bin -t mangle -A $CHAIN_DPI -p udp --dport 50000:65535 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                        "|| $bin -t mangle -A $CHAIN_DPI -p udp --dport 50000:65535 $queueAction)$failSuffix"
                )
            }

            // Attach ZAPRET_DPI to OUTPUT (supports -m owner on every Android kernel!)
            cmds.add("$bin -t mangle -I OUTPUT 1 -j $CHAIN_DPI$failSuffix")
        }

        addFamily("iptables", required = true)
        if (settings.enableIpv6) {
            addFamily("ip6tables", required = false)
        }

        // Redirect system UDP:53 DNS queries to our local DoH proxy on 127.0.0.1:5353 (excluding our own app UID)
        if (dohActive) {
            cmds.add("iptables -t nat -N $CHAIN_DNS 2>/dev/null || true")
            cmds.add("iptables -t nat -F $CHAIN_DNS")
            cmds.add("iptables -t nat -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
            cmds.add("iptables -t nat -A $CHAIN_DNS -p udp --dport 53 -j REDIRECT --to-ports ${LocalDohServer.DEFAULT_PORT}")
            cmds.add("iptables -t nat -I OUTPUT 1 -j $CHAIN_DNS")

            // When IPv6 + DoH are enabled, reject unencrypted IPv6 UDP:53 so resolver uses our IPv4 DoH proxy
            if (settings.enableIpv6) {
                cmds.add("ip6tables -t filter -N $CHAIN_DNS 2>/dev/null || true")
                cmds.add("ip6tables -t filter -F $CHAIN_DNS 2>/dev/null || true")
                cmds.add("ip6tables -t filter -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
                cmds.add("ip6tables -t filter -A $CHAIN_DNS -p udp --dport 53 -j REJECT 2>/dev/null || true")
                cmds.add("ip6tables -t filter -I OUTPUT 1 -j $CHAIN_DNS 2>/dev/null || true")
            }
        }

        cmds.add("echo IPT_SETUP_OK")
        return cmds
    }

    private fun cleanupIptablesAndProcess() {
        RootShell.exec(
            listOf(
                // Detach and flush custom mangle chains
                "iptables -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null || true",
                "iptables -t mangle -F $CHAIN_DPI 2>/dev/null || true",
                "iptables -t mangle -X $CHAIN_DPI 2>/dev/null || true",
                "ip6tables -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null || true",
                "ip6tables -t mangle -F $CHAIN_DPI 2>/dev/null || true",
                "ip6tables -t mangle -X $CHAIN_DPI 2>/dev/null || true",
                // Detach and flush custom DNS NAT/filter chains
                "iptables -t nat -D OUTPUT -j $CHAIN_DNS 2>/dev/null || true",
                "iptables -t nat -F $CHAIN_DNS 2>/dev/null || true",
                "iptables -t nat -X $CHAIN_DNS 2>/dev/null || true",
                "ip6tables -t filter -D OUTPUT -j $CHAIN_DNS 2>/dev/null || true",
                "ip6tables -t filter -F $CHAIN_DNS 2>/dev/null || true",
                "ip6tables -t filter -X $CHAIN_DNS 2>/dev/null || true",
                // Terminate our nfqws2 process cleanly
                "if [ -f $TMP_DIR/nfqws2.pid ]; then kill -TERM \$(cat $TMP_DIR/nfqws2.pid) 2>/dev/null || true; sleep 0.2; kill -9 \$(cat $TMP_DIR/nfqws2.pid) 2>/dev/null || true; rm -f $TMP_DIR/nfqws2.pid; fi",
                "pkill -f '$TMP_DIR/nfqws2' 2>/dev/null || true"
            ),
            timeoutSec = 8
        )
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZapretDPI-TR Root Servisi",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Zapret2 v1.0.9 Root NFQUEUE durumu"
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
            2,
            Intent(this, RootZapretService::class.java).apply { action = ACTION_STOP },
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
        const val ACTION_START = "tr.zapretdpi.android.ROOT_START"
        const val ACTION_STOP = "tr.zapretdpi.android.ROOT_STOP"
        private const val CHANNEL_ID = "zapret_dpi_root_service"
        private const val NOTIF_ID = 1002
        private const val QUEUE_NUM = 200
        private const val DESYNC_MARK = "0x40000000"
        private const val CHAIN_DPI = "ZAPRET_DPI"
        private const val CHAIN_DNS = "ZAPRET_DNS"
        private const val TMP_DIR = "/data/local/tmp/zapret_dpi_tr"

        fun start(context: Context) {
            val intent = Intent(context, RootZapretService::class.java).apply { action = ACTION_START }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, RootZapretService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }
    }
}
