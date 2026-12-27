package tr.zapretdpi.android.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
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
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.FilterMode
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.ui.i18n.AppStrings
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Dedicated Foreground Service for Rooted devices running official Zapret2 v1.0.9 (nfqws2).
 *
 * Key architecture guarantees:
 * - Single-thread serialized lifecycle (zero start/stop races).
 * - Single persistent root `su` process running foreground `nfqws2` (ZERO 5s su toast floods & ZERO unbounded debug logs).
 * - Built-in root parent-PID watchdog: if Android LMK kills our app process, iptables ZAPRET_DNS/ZAPRET_DPI rules
 *   are automatically removed within 3 seconds so the device is NEVER left in a DNS blackout.
 * - Full IPv4+IPv6 DNS leak protection (UDP:53 + TCP:53 + AAAA NODATA when IPv6 is disabled).
 */
class RootZapretService : Service() {

    private val lifecycleExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "root-lifecycle").apply { isDaemon = true }
    }
    private val running = AtomicBoolean(false)
    private val lastStartId = AtomicInteger(0)

    private val dohServer = LocalDohServer()
    private var scope: CoroutineScope? = null
    private var statsJob: Job? = null
    private var persistentSuProc: java.lang.Process? = null
    private var watcherThread: Thread? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId.set(startId)
        val strings = AppStrings.forLanguage(
            (application as? ZapretApplication)?.settingsRepository?.current?.language
                ?: tr.zapretdpi.android.data.AppLanguage.TR
        )

        when (intent?.action) {
            ACTION_STOP -> {
                lifecycleExecutor.execute { stopRootEngineBlocking(preserveError = false, stopId = startId) }
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                ensureChannel()
                startForegroundCompat(buildNotification(strings.stateConnecting, strings.modeRootSub, strings.actionDisconnect))
                lifecycleExecutor.execute { startRootEngineBlocking() }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        lifecycleExecutor.execute {
            stopRootEngineBlocking(preserveError = false, stopId = -1)
            dohServer.destroy()
        }
        lifecycleExecutor.shutdown()
        super.onDestroy()
    }

    private fun startRootEngineBlocking() {
        if (running.get()) return
        running.set(true)

        val app = application as ZapretApplication
        val settings = app.settingsRepository.current
        val strings = AppStrings.forLanguage(settings.language)

        EngineStateStore.update(this) {
            it.copy(
                connectionState = ConnectionState.CONNECTING,
                activeMode = EngineMode.ROOT_ZAPRET2,
                lastError = null
            )
        }

        try {
            // 1. Verify root + iptables + xt_NFQUEUE support (single su call)
            val caps = RootShell.probeCapabilities()
            EngineStateStore.update {
                it.copy(
                    rootAvailable = caps.hasRoot,
                    nfqueueAvailable = caps.hasNfqueue,
                    rootDetail = caps.detail
                )
            }
            if (!caps.hasRoot) {
                throw IllegalStateException(strings.rootMissingNote)
            }
            if (!caps.hasIptables || !caps.hasNfqueue) {
                throw IllegalStateException(strings.rootNoNfqueueNote)
            }

            // 2. Extract matching ABI nfqws2 binary + all 4 Lua libraries from assets
            val localStage = File(filesDir, "zapret2_stage").apply { mkdirs() }
            val nfqStage = extractNfqws2Binary(localStage)
            extractLuaAssets(localStage)
            val (hostFile, excludeFile) = app.settingsRepository.writeFilterFiles(localStage)
            val dohOnlyFile = File(localStage, "doh_excludes.txt")
            val ipsetFile = File(localStage, "ipset_excludes.txt")

            // 3. Start local UDP+TCP DoH server on an ephemeral loopback port if encrypted DNS is enabled
            var dohPort = 0
            if (settings.dnsProvider.isEncrypted) {
                if (dohServer.start(settings.dnsProvider, filterAaaa = !settings.enableIpv6)) {
                    dohPort = dohServer.boundPort
                }
            }

            // 4. Build safe POSIX-quoted nfqws2 args + iptables setup
            val nfqArgs = buildNfqws2Command(settings)
            val appUid = Process.myUid()
            val appPid = Process.myPid()
            val sessionToken = UUID.randomUUID().toString()
            val selectedUids = resolveSelectedUids(settings)
            val plainCustomV4 = if (settings.dnsProvider == DnsProvider.PLAIN_CUSTOM) {
                settings.customDnsServers
                    .split(',', ' ', '\n', '\r', ';')
                    .map { it.trim() }
                    .firstOrNull { it.isNotEmpty() && !it.contains(':') }
            } else {
                null
            }

            val iptSetupLines = buildIptablesSetup(
                settings = settings,
                appUid = appUid,
                dohPort = dohPort,
                plainCustomV4 = plainCustomV4,
                selectedUids = selectedUids
            )
            val cleanupSnippet = buildCleanupShellSnippet()

            LogBus.info("Root", "Launching Zapret2 v1.0.9 nfqws2 ($nfqArgs)")

            // 5. Launch ONE persistent root shell that:
            //    a) cleans stale rules, stages files, runs --dry-run preflight,
            //    b) applies iptables/ip6tables rules,
            //    c) starts a lightweight parent-PID watchdog (prevents DNS blackout if LMK kills app),
            //    d) runs nfqws2 in foreground (`exec`) so we monitor its exit directly with ZERO su polling!
            val suProc = ProcessBuilder("su").redirectErrorStream(true).start()
            persistentSuProc = suProc

            val script = buildString {
                appendLine("set -e")
                appendLine(cleanupSnippet)
                appendLine("mkdir -p $TMP_DIR")
                appendLine("chmod 755 $TMP_DIR")
                appendLine("cp ${posixQuote(nfqStage.absolutePath)} $TMP_DIR/nfqws2")
                appendLine("chmod 755 $TMP_DIR/nfqws2")
                appendLine("cp ${posixQuote(localStage.absolutePath)}/*.lua $TMP_DIR/")
                appendLine("cp ${posixQuote(hostFile.absolutePath)} $TMP_DIR/hostlist.txt")
                appendLine("cp ${posixQuote(excludeFile.absolutePath)} $TMP_DIR/excludelist.txt")
                appendLine("cp ${posixQuote(dohOnlyFile.absolutePath)} $TMP_DIR/doh_excludes.txt")
                appendLine("cp ${posixQuote(ipsetFile.absolutePath)} $TMP_DIR/ipset_excludes.txt")
                appendLine("chmod 644 $TMP_DIR/*.lua $TMP_DIR/*.txt")
                appendLine("echo $sessionToken > $TMP_DIR/session.id")
                // Dry-run validation before touching iptables
                appendLine("$TMP_DIR/nfqws2 --dry-run --uid=0:0,3003,3004 --qnum=$QUEUE_NUM --fwmark=$DESYNC_MARK $nfqArgs")
                // Install iptables/ip6tables rules
                iptSetupLines.forEach { appendLine(it) }
                // Background watchdog: auto-cleans iptables + nfqws2 if our app PID dies unexpectedly (LMK/force-stop)
                appendLine(
                    "( while [ -f $TMP_DIR/session.id ] && [ \"\$(cat $TMP_DIR/session.id 2>/dev/null)\" = '$sessionToken' ] && kill -0 $appPid 2>/dev/null; do sleep 3; done; " +
                        "if [ -f $TMP_DIR/session.id ] && [ \"\$(cat $TMP_DIR/session.id 2>/dev/null)\" = '$sessionToken' ]; then " +
                        "rm -f $TMP_DIR/session.id; $cleanupSnippet " +
                        "fi ) >/dev/null 2>&1 &"
                )
                appendLine("echo ZAPRET_ROOT_READY")
                appendLine("exec $TMP_DIR/nfqws2 --uid=0:0,3003,3004 --qnum=$QUEUE_NUM --fwmark=$DESYNC_MARK $nfqArgs")
            }

            OutputStreamWriter(suProc.outputStream, Charsets.UTF_8).apply {
                write(script)
                flush()
            }

            // Wait for ZAPRET_ROOT_READY marker while collecting any startup error output
            val reader = BufferedReader(InputStreamReader(suProc.inputStream, Charsets.UTF_8))
            val startupBuf = StringBuilder()
            var isReady = false
            val deadline = System.currentTimeMillis() + 12_000L
            while (System.currentTimeMillis() < deadline) {
                val line = reader.readLine() ?: break
                if (line.trim() == "ZAPRET_ROOT_READY") {
                    isReady = true
                    break
                }
                if (startupBuf.length < 2000) {
                    startupBuf.append(line).append('\n')
                }
            }

            if (!isReady) {
                suProc.destroyForcibly()
                throw IllegalStateException("nfqws2 failed to start:\n${startupBuf.toString().trim().takeLast(600)}")
            }

            // Brief stability check (ensure exec'd nfqws2 didn't exit immediately)
            Thread.sleep(450)
            if (!suProc.isAlive) {
                val tail = runCatching { reader.readText() }.getOrDefault("")
                throw IllegalStateException("nfqws2 exited immediately:\n${(startupBuf.toString() + tail).trim().takeLast(600)}")
            }

            // Watch foreground nfqws2 exit without polling su!
            val watch = Thread({
                runCatching {
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        val l = line?.trim().orEmpty()
                        if (l.isNotEmpty() && (l.contains("error", true) || l.contains("fail", true))) {
                            LogBus.warn("nfqws2", l)
                        }
                    }
                }
                val rc = runCatching { suProc.waitFor() }.getOrDefault(-1)
                if (running.get()) {
                    LogBus.error("Root", "nfqws2 process exited unexpectedly (code=$rc).")
                    EngineStateStore.update(this@RootZapretService) {
                        it.copy(
                            connectionState = ConnectionState.ERROR,
                            lastError = "nfqws2 exited unexpectedly (code=$rc)"
                        )
                    }
                    lifecycleExecutor.execute {
                        stopRootEngineBlocking(preserveError = true, stopId = lastStartId.get())
                    }
                }
            }, "nfqws2-watcher")
            watcherThread = watch
            watch.start()

            registerNetworkCallback()

            val activeDnsLabel = when {
                dohPort > 0 -> settings.dnsProvider.label
                plainCustomV4 != null -> plainCustomV4
                else -> strings.dnsSystemLabel
            }
            val connectedAt = System.currentTimeMillis()
            LogBus.info("Root", "Zapret2 v1.0.9 Root active (DoH=${dohPort > 0} port=$dohPort, customV4=$plainCustomV4)")

            EngineStateStore.update(this) {
                it.copy(
                    connectionState = ConnectionState.CONNECTED,
                    activeMode = EngineMode.ROOT_ZAPRET2,
                    connectedSinceMs = connectedAt,
                    dohRunning = dohPort > 0,
                    activeDnsLabel = activeDnsLabel,
                    activeEngineLabel = "Zapret2 v1.0.9 (nfqws2)",
                    lastError = null
                )
            }

            updateNotification("${strings.stateConnected} (Root): $activeDnsLabel", strings.modeRootSub, strings.actionDisconnect)

            // Live traffic stats (1 Hz when UI visible, 5s when backgrounded — zero su polling!)
            val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            scope = newScope
            statsJob = newScope.launch {
                var prevRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                var prevTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                val baseRx = prevRx
                val baseTx = prevTx

                while (isActive && running.get()) {
                    val hasUi = EngineStateStore.hasObservers
                    delay(if (hasUi) 1000L else 5000L)
                    val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    val dRx = (curRx - prevRx).coerceAtLeast(0L)
                    val dTx = (curTx - prevTx).coerceAtLeast(0L)
                    prevRx = curRx
                    prevTx = curTx

                    EngineStateStore.update {
                        it.copy(
                            rxBytesPerSec = if (hasUi) dRx else 0L,
                            txBytesPerSec = if (hasUi) dTx else 0L,
                            totalRxBytes = (curRx - baseRx).coerceAtLeast(0L),
                            totalTxBytes = (curTx - baseTx).coerceAtLeast(0L)
                        )
                    }
                }
            }
        } catch (e: Exception) {
            LogBus.error("Root", "Root start failed: ${e.message}")
            EngineStateStore.update(this) {
                it.copy(
                    connectionState = ConnectionState.ERROR,
                    activeMode = EngineMode.ROOT_ZAPRET2,
                    dohRunning = false,
                    lastError = e.message ?: "Root Zapret2 failed to start"
                )
            }
            stopRootEngineBlocking(preserveError = true, stopId = lastStartId.get())
        }
    }

    private fun stopRootEngineBlocking(preserveError: Boolean, stopId: Int) {
        val wasRunning = running.getAndSet(false)
        unregisterNetworkCallback()

        statsJob?.cancel()
        statsJob = null

        val procRef = persistentSuProc
        persistentSuProc = null
        val watchRef = watcherThread
        watcherThread = null
        val scopeRef = scope
        scope = null

        if (wasRunning || procRef != null) {
            dohServer.stop()
            runCatching { procRef?.destroy() }
            // Disarm watchdog token first and atomically clean iptables/ip6tables + nfqws2
            RootShell.exec(listOf("rm -f $TMP_DIR/session.id", buildCleanupShellSnippet()), timeoutSec = 8)
            runCatching { procRef?.destroyForcibly() }
            if (watchRef != null && Thread.currentThread() !== watchRef) {
                runCatching { watchRef.join(800) }
            }
            scopeRef?.cancel()
            LogBus.info("Root", "Zapret2 Root stopped and iptables cleaned.")
        }

        if (stopId >= 0 && stopId == lastStartId.get()) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelfResult(stopId)
        } else if (stopId < 0) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }

        EngineStateStore.update(this) {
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
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                dohServer.onNetworkChanged()
            }

            override fun onLost(network: Network) {
                dohServer.onNetworkChanged()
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

    private fun extractNfqws2Binary(targetDir: File): File {
        val supported = Build.SUPPORTED_ABIS.toList()
        val available = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        val chosenAbi = supported.firstOrNull { it in available } ?: available.first()
        val dst = File(targetDir, "nfqws2")
        assets.open("zapret2/bin/$chosenAbi/nfqws2").use { inp ->
            dst.outputStream().use { out -> inp.copyTo(out) }
        }
        return dst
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
     * Strips service-managed flags from user-provided nfqws2 arguments so custom configs cannot break
     * foreground execution, queue number, fwmark loop guard, or UID/GID handling.
     */
    private fun sanitizeUserNfqwsTokens(rawTokens: List<String>): List<String> {
        val forbiddenNoArg = setOf("--daemon", "--dry-run", "--version", "--help")
        val forbiddenVal = setOf("--pidfile", "--qnum", "--fwmark", "--uid", "--debug")
        val out = mutableListOf<String>()
        var i = 0
        while (i < rawTokens.size) {
            val t = rawTokens[i]
            when {
                t in forbiddenNoArg -> i++
                t in forbiddenVal -> i += 2
                forbiddenVal.any { t.startsWith("$it=") } -> i++
                else -> {
                    out.add(t)
                    i++
                }
            }
        }
        return out
    }

    private fun buildNfqws2Command(settings: AppSettings): String {
        val tokens = mutableListOf(
            "--lua-init=@$TMP_DIR/zapret-lib.lua",
            "--lua-init=@$TMP_DIR/zapret-antidpi.lua",
            "--lua-init=@$TMP_DIR/zapret-auto.lua",
            "--lua-init=@$TMP_DIR/zapret-obfs.lua"
        )

        val rawTokens = sanitizeUserNfqwsTokens(ByeDpiNative.splitArgs(settings.effectiveNfqws2Args()))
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

        profiles.forEachIndexed { idx, prof ->
            if (idx > 0) tokens.add("--new")
            val hasHostlist = prof.any { it.startsWith("--hostlist") }
            val hasIpset = prof.any { it.startsWith("--ipset") }
            // Do NOT attach --hostlist= to non-hostname UDP sub-profiles (discord/stun/wireguard carry no SNI)
            val isNonHostnameUdpProfile = prof.any { t ->
                t.startsWith("--filter-l7=") && (
                    t.contains("discord") || t.contains("stun") || t.contains("wireguard")
                    )
            } && !prof.any { it.startsWith("--filter-tcp=") }

            if (!hasIpset) {
                tokens.add("--ipset-exclude=$TMP_DIR/ipset_excludes.txt")
            }
            if (!hasHostlist) {
                when (settings.filterMode) {
                    FilterMode.ALL -> tokens.add("--hostlist-exclude=$TMP_DIR/doh_excludes.txt")
                    FilterMode.EXCLUDE -> tokens.add("--hostlist-exclude=$TMP_DIR/excludelist.txt")
                    FilterMode.HOSTLIST -> {
                        if (!isNonHostnameUdpProfile) {
                            tokens.add("--hostlist=$TMP_DIR/hostlist.txt")
                        }
                        tokens.add("--hostlist-exclude=$TMP_DIR/excludelist.txt")
                    }
                }
            }
            tokens.addAll(prof)
        }

        return tokens.joinToString(" ") { posixQuote(it) }
    }

    private fun extractFilterPorts(argsStr: String, prefix: String, defaults: List<String>): List<String> {
        val ports = LinkedHashSet<String>(defaults)
        val tokens = ByeDpiNative.splitArgs(argsStr)
        for (tok in tokens) {
            if (tok.startsWith(prefix)) {
                tok.removePrefix(prefix).split(',').forEach { raw ->
                    val cleaned = raw.trim().replace('-', ':')
                    if (cleaned.matches(Regex("""^\d+(:\d+)?$"""))) {
                        ports.add(cleaned)
                    }
                }
            }
        }
        return ports.toList()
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
        dohPort: Int,
        plainCustomV4: String?,
        selectedUids: List<Int>
    ): List<String> {
        val cmds = mutableListOf<String>()
        val nfqArgs = settings.effectiveNfqws2Args()
        val tcpPorts = extractFilterPorts(nfqArgs, "--filter-tcp=", listOf("80", "443"))
        val udpPorts = extractFilterPorts(nfqArgs, "--filter-udp=", listOf("443", "51820", "50000:65535"))

        fun addFamily(bin: String, required: Boolean) {
            val w = "$bin -w 5"
            val failSuffix = if (required) " || exit 1" else " 2>/dev/null || true"
            cmds.add("$w -t mangle -N $CHAIN_DPI 2>/dev/null || true")
            cmds.add("$w -t mangle -F $CHAIN_DPI$failSuffix")
            cmds.add("$w -t mangle -A $CHAIN_DPI -m mark --mark $DESYNC_MARK/$DESYNC_MARK -j RETURN$failSuffix")
            cmds.add("$w -t mangle -A $CHAIN_DPI -o lo -j RETURN$failSuffix")
            cmds.add("$w -t mangle -A $CHAIN_DPI -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")

            if (settings.appFilterMode == AppFilterMode.EXCLUDE) {
                for (uid in selectedUids) {
                    cmds.add("$w -t mangle -A $CHAIN_DPI -m owner --uid-owner $uid -j RETURN 2>/dev/null || true")
                }
            }

            val queueAction = "-j NFQUEUE --queue-num $QUEUE_NUM --queue-bypass"
            fun emitPortRules(ownerPrefix: String) {
                for (port in tcpPorts) {
                    cmds.add(
                        "($w -t mangle -A $CHAIN_DPI $ownerPrefix-p tcp --dport $port -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                            "|| $w -t mangle -A $CHAIN_DPI $ownerPrefix-p tcp --dport $port $queueAction)$failSuffix"
                    )
                }
                for (port in udpPorts) {
                    cmds.add(
                        "($w -t mangle -A $CHAIN_DPI $ownerPrefix-p udp --dport $port -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original $queueAction 2>/dev/null " +
                            "|| $w -t mangle -A $CHAIN_DPI $ownerPrefix-p udp --dport $port $queueAction)$failSuffix"
                    )
                }
            }

            if (settings.appFilterMode == AppFilterMode.ALLOW_ONLY && selectedUids.isNotEmpty()) {
                for (uid in selectedUids) {
                    emitPortRules("-m owner --uid-owner $uid ")
                }
            } else {
                emitPortRules("")
            }

            cmds.add("$w -t mangle -I OUTPUT 1 -j $CHAIN_DPI$failSuffix")
        }

        addFamily("iptables", required = true)
        if (settings.enableIpv6) {
            addFamily("ip6tables", required = false)
        }

        if (dohPort > 0) {
            // Redirect IPv4 UDP:53 + TCP:53 to our local DoH proxy on ephemeral port
            cmds.add("iptables -w 5 -t nat -N $CHAIN_DNS 2>/dev/null || true")
            cmds.add("iptables -w 5 -t nat -F $CHAIN_DNS")
            cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
            cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -p udp --dport 53 -j REDIRECT --to-ports $dohPort")
            cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -p tcp --dport 53 -j REDIRECT --to-ports $dohPort")
            cmds.add("iptables -w 5 -t nat -I OUTPUT 1 -j $CHAIN_DNS")

            // ALWAYS block unencrypted IPv6 UDP:53 + TCP:53 whenever DoH is active (even when enableIpv6 == false!)
            cmds.add("ip6tables -w 5 -t filter -N $CHAIN_DNS 2>/dev/null || true")
            cmds.add("ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true")
            cmds.add("ip6tables -w 5 -t filter -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
            cmds.add("ip6tables -w 5 -t filter -A $CHAIN_DNS -p udp --dport 53 -j REJECT 2>/dev/null || true")
            cmds.add("ip6tables -w 5 -t filter -A $CHAIN_DNS -p tcp --dport 53 -j REJECT 2>/dev/null || true")
            cmds.add("ip6tables -w 5 -t filter -I OUTPUT 1 -j $CHAIN_DNS 2>/dev/null || true")
        } else if (plainCustomV4 != null) {
            // Honor PLAIN_CUSTOM DNS in Root mode via DNAT
            cmds.add("iptables -w 5 -t nat -N $CHAIN_DNS 2>/dev/null || true")
            cmds.add("iptables -w 5 -t nat -F $CHAIN_DNS")
            cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
            cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -p udp --dport 53 -j DNAT --to-destination $plainCustomV4:53")
            cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -p tcp --dport 53 -j DNAT --to-destination $plainCustomV4:53")
            cmds.add("iptables -w 5 -t nat -I OUTPUT 1 -j $CHAIN_DNS")
        }

        return cmds
    }

    private fun buildCleanupShellSnippet(): String =
        "while iptables -w 5 -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null; do :; done; " +
            "iptables -w 5 -t mangle -F $CHAIN_DPI 2>/dev/null || true; " +
            "iptables -w 5 -t mangle -X $CHAIN_DPI 2>/dev/null || true; " +
            "while ip6tables -w 5 -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null; do :; done; " +
            "ip6tables -w 5 -t mangle -F $CHAIN_DPI 2>/dev/null || true; " +
            "ip6tables -w 5 -t mangle -X $CHAIN_DPI 2>/dev/null || true; " +
            "while iptables -w 5 -t nat -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done; " +
            "iptables -w 5 -t nat -F $CHAIN_DNS 2>/dev/null || true; " +
            "iptables -w 5 -t nat -X $CHAIN_DNS 2>/dev/null || true; " +
            "while ip6tables -w 5 -t filter -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done; " +
            "ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true; " +
            "ip6tables -w 5 -t filter -X $CHAIN_DNS 2>/dev/null || true; " +
            "if [ -f $TMP_DIR/nfqws2.pid ]; then kill -TERM \$(cat $TMP_DIR/nfqws2.pid) 2>/dev/null || true; rm -f $TMP_DIR/nfqws2.pid; fi; " +
            "pkill -x nfqws2 2>/dev/null || killall nfqws2 2>/dev/null || true;"

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ZapretDPI-TR Root",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Zapret2 v1.0.9 Root NFQUEUE status"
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

        /** Cleans any orphaned ZAPRET_DPI / ZAPRET_DNS rules if a prior session crashed unexpectedly. */
        fun cleanupOrphanedRulesIfAny() {
            val chk = RootShell.exec(
                listOf("iptables -w 3 -t nat -S $CHAIN_DNS >/dev/null 2>&1 && echo ORPHAN || echo CLEAN"),
                timeoutSec = 4
            )
            if (chk.stdout.contains("ORPHAN") && !EngineStateStore.isActive()) {
                LogBus.warn("Root", "Detected orphaned ZAPRET_DNS iptables chain; cleaning automatically.")
                RootShell.exec(
                    listOf(
                        "while iptables -w 5 -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null; do :; done",
                        "iptables -w 5 -t mangle -F $CHAIN_DPI 2>/dev/null || true",
                        "iptables -w 5 -t mangle -X $CHAIN_DPI 2>/dev/null || true",
                        "while ip6tables -w 5 -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null; do :; done",
                        "ip6tables -w 5 -t mangle -F $CHAIN_DPI 2>/dev/null || true",
                        "ip6tables -w 5 -t mangle -X $CHAIN_DPI 2>/dev/null || true",
                        "while iptables -w 5 -t nat -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done",
                        "iptables -w 5 -t nat -F $CHAIN_DNS 2>/dev/null || true",
                        "iptables -w 5 -t nat -X $CHAIN_DNS 2>/dev/null || true",
                        "while ip6tables -w 5 -t filter -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done",
                        "ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true",
                        "ip6tables -w 5 -t filter -X $CHAIN_DNS 2>/dev/null || true",
                        "rm -f $TMP_DIR/session.id $TMP_DIR/nfqws2.pid",
                        "pkill -x nfqws2 2>/dev/null || killall nfqws2 2>/dev/null || true"
                    ),
                    timeoutSec = 8
                )
            }
        }
    }
}
