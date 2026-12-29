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
import android.net.InetAddresses
import android.net.Network
import android.net.TrafficStats
import android.os.Build
import android.os.IBinder
import android.os.Process
import android.os.SystemClock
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
import java.util.Locale
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Dedicated Foreground Service for Rooted devices running official Zapret2 v1.0.9 (nfqws2).
 *
 * Key architecture guarantees:
 * - Process-wide serialized lifecycle executor + generation token (old onDestroy never kills a new session).
 * - Single persistent root `su` process running foreground `nfqws2` (ZERO 5s su toast floods & ZERO unbounded debug logs).
 * - Hardened root parent-PID watchdog (`trap '' HUP; set +e`): if Android LMK kills our app process,
 *   iptables ZAPRET_DNS/ZAPRET_DPI rules are automatically removed within 3 seconds.
 * - Full IPv4+IPv6 DNS leak protection (UDP:53 + TCP:53 + AAAA NODATA when IPv6 is disabled).
 */
class RootZapretService : Service() {

    private val running = AtomicBoolean(false)
    private val destroyed = AtomicBoolean(false)
    private val rootApplied = AtomicBoolean(false)
    private val lastStartId = AtomicInteger(0)
    private val sessionStartId = AtomicInteger(0)
    private val instanceGen = AtomicLong(0L)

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
                if (EngineStateStore.current.activeMode == EngineMode.ROOT_ZAPRET2 &&
                    EngineStateStore.isActive()
                ) {
                    EngineStateStore.update(this) {
                        it.copy(connectionState = ConnectionState.STOPPING)
                    }
                }
                lifecycleExecutor.execute { stopRootEngineBlocking(preserveError = false, stopId = startId) }
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                ensureChannel()
                val cur = EngineStateStore.current
                val notifTitle = if (running.get() && cur.connectionState == ConnectionState.CONNECTED) {
                    "${strings.stateConnected} (Root): ${cur.activeDnsLabel}"
                } else {
                    strings.stateConnecting
                }
                startForegroundCompat(buildNotification(notifTitle, strings.modeRootSub, strings.actionDisconnect))
                lifecycleExecutor.execute { startRootEngineBlocking(startId) }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        destroyed.set(true)
        lifecycleExecutor.execute {
            stopRootEngineBlocking(preserveError = false, stopId = -1, expectedGen = instanceGen.get())
            dohServer.destroy()
        }
        super.onDestroy()
    }

    private fun startRootEngineBlocking(startId: Int) {
        if (destroyed.get()) return
        if (running.get()) {
            sessionStartId.set(startId)
            return
        }
        running.set(true)
        sessionStartId.set(startId)
        rootApplied.set(false)
        val myGen = activeGeneration.incrementAndGet()
        instanceGen.set(myGen)

        // Symmetric cross-mode guard: if Rootless VPN is active or tearing down, stop/wait before applying NFQUEUE rules.
        if (EngineStateStore.current.activeMode == EngineMode.VPN_ROOTLESS && EngineStateStore.isBusy()) {
            if (EngineStateStore.isActive()) {
                LogBus.warn("Root", "Stopping active Rootless VPN before starting Root Zapret2...")
                runCatching { ZapretVpnService.stop(this) }
            } else {
                LogBus.warn("Root", "Waiting for Rootless VPN teardown before starting Root Zapret2...")
            }
            var waitVpn = 0
            while (waitVpn < 40 && !destroyed.get() &&
                EngineStateStore.current.activeMode == EngineMode.VPN_ROOTLESS &&
                EngineStateStore.isBusy()
            ) {
                Thread.sleep(100)
                waitVpn++
            }
            if (destroyed.get()) {
                stopRootEngineBlocking(preserveError = false, stopId = -1, expectedGen = myGen)
                return
            }
        }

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
            if (!caps.hasIptables) {
                throw IllegalStateException(strings.rootNoIptablesNote)
            }
            if (!caps.hasNfqueue) {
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
            val customTokens = if (settings.dnsProvider == DnsProvider.PLAIN_CUSTOM) {
                settings.customDnsServers
                    .split(',', ' ', '\n', '\r', ';')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() && InetAddresses.isNumericAddress(it) }
            } else {
                emptyList()
            }
            val plainCustomV4 = customTokens.firstOrNull { cand ->
                runCatching { InetAddress.getByName(cand) is Inet4Address }.getOrDefault(false)
            }
            // Only apply custom IPv6 DNAT when IPv6 routing is enabled; otherwise block IPv6:53 to prevent IPv4-only DPI bypass.
            val plainCustomV6 = if (settings.enableIpv6) {
                customTokens.firstOrNull { cand ->
                    runCatching { InetAddress.getByName(cand) is Inet6Address }.getOrDefault(false)
                }
            } else {
                null
            }

            val iptSetupLines = buildIptablesSetup(
                settings = settings,
                appUid = appUid,
                dohPort = dohPort,
                plainCustomV4 = plainCustomV4,
                plainCustomV6 = plainCustomV6,
                selectedUids = selectedUids
            )
            val cleanupSnippet = buildCleanupShellSnippet()

            if (destroyed.get()) {
                stopRootEngineBlocking(preserveError = false, stopId = -1, expectedGen = myGen)
                return
            }

            LogBus.info("Root", "Launching Zapret2 v1.0.9 nfqws2 ($nfqArgs)")

            // 5. Launch ONE persistent root shell that:
            //    a) cleans stale rules, stages files, runs --dry-run preflight,
            //    b) applies iptables/ip6tables rules,
            //    c) starts a SIGHUP-immune parent-PID watchdog (prevents DNS blackout if LMK kills app),
            //    d) records $$ into nfqws2.pid and execs nfqws2 in foreground (ZERO su polling!).
            val suProc = ProcessBuilder("su").redirectErrorStream(true).start()
            persistentSuProc = suProc
            rootApplied.set(true)

            val script = buildString {
                appendLine("set -e")
                appendLine(cleanupSnippet)
                appendLine("rm -rf $TMP_DIR")
                appendLine("mkdir -p $TMP_DIR")
                appendLine("chown 0:0 $TMP_DIR 2>/dev/null || true")
                appendLine("chmod 700 $TMP_DIR")
                appendLine("cp ${posixQuote(nfqStage.absolutePath)} $TMP_DIR/nfqws2")
                appendLine("chmod 700 $TMP_DIR/nfqws2")
                appendLine("cp ${posixQuote(localStage.absolutePath)}/*.lua $TMP_DIR/")
                appendLine("cp ${posixQuote(hostFile.absolutePath)} $TMP_DIR/hostlist.txt")
                appendLine("cp ${posixQuote(excludeFile.absolutePath)} $TMP_DIR/excludelist.txt")
                appendLine("cp ${posixQuote(dohOnlyFile.absolutePath)} $TMP_DIR/doh_excludes.txt")
                appendLine("cp ${posixQuote(ipsetFile.absolutePath)} $TMP_DIR/ipset_excludes.txt")
                appendLine("chmod 600 $TMP_DIR/*.lua $TMP_DIR/*.txt")
                appendLine("echo $sessionToken > $TMP_DIR/session.id")
                appendLine("chmod 600 $TMP_DIR/session.id")
                // Dry-run validation before touching iptables
                appendLine("$TMP_DIR/nfqws2 --dry-run --uid=0:0,3003,3004 --qnum=$QUEUE_NUM --fwmark=$DESYNC_MARK $nfqArgs")
                // Install iptables/ip6tables rules
                iptSetupLines.forEach { appendLine(it) }
                // Hardened background watchdog: immune to Magisk/KSU SIGHUP, non-fatal (`set +e`), detached stdin/out
                appendLine(
                    "( trap '' HUP; set +e; " +
                        "while [ -f $TMP_DIR/session.id ] && [ \"\$(cat $TMP_DIR/session.id 2>/dev/null)\" = '$sessionToken' ] && kill -0 $appPid 2>/dev/null; do sleep 3; done; " +
                        "if [ -f $TMP_DIR/session.id ] && [ \"\$(cat $TMP_DIR/session.id 2>/dev/null)\" = '$sessionToken' ]; then " +
                        "rm -f $TMP_DIR/session.id; $cleanupSnippet " +
                        "fi ) </dev/null >/dev/null 2>&1 &"
                )
                appendLine("echo \$\$ > $TMP_DIR/nfqws2.pid")
                appendLine("echo ZAPRET_ROOT_READY")
                appendLine("exec $TMP_DIR/nfqws2 --uid=0:0,3003,3004 --qnum=$QUEUE_NUM --fwmark=$DESYNC_MARK $nfqArgs")
            }

            OutputStreamWriter(suProc.outputStream, Charsets.UTF_8).apply {
                write(script)
                flush()
            }

            // Wait for ZAPRET_ROOT_READY with a hard 12s timeout (bounded Future so blocked su can never deadlock lifecycleExecutor!)
            val reader = BufferedReader(InputStreamReader(suProc.inputStream, Charsets.UTF_8))
            val startupBuf = StringBuilder()
            val readyExec = Executors.newSingleThreadExecutor { r ->
                Thread(r, "su-ready-wait").apply { isDaemon = true }
            }
            val isReady = try {
                val future = readyExec.submit<Boolean> {
                    var line: String?
                    while (reader.readLine().also { line = it } != null) {
                        val trimmed = line?.trim().orEmpty()
                        if (trimmed == "ZAPRET_ROOT_READY") {
                            return@submit true
                        }
                        synchronized(startupBuf) {
                            if (startupBuf.length < 2000) {
                                startupBuf.append(line).append('\n')
                            }
                        }
                    }
                    false
                }
                try {
                    future.get(12, TimeUnit.SECONDS)
                } catch (_: TimeoutException) {
                    future.cancel(true)
                    suProc.destroyForcibly()
                    false
                }
            } finally {
                readyExec.shutdownNow()
            }

            if (!isReady) {
                suProc.destroyForcibly()
                val detail = synchronized(startupBuf) { startupBuf.toString().trim().takeLast(600) }
                throw IllegalStateException("nfqws2 failed to start (timeout or error):\n$detail")
            }

            // Brief stability check (ensure exec'd nfqws2 didn't exit immediately)
            Thread.sleep(450)
            if (!suProc.isAlive) {
                val tail = runCatching { reader.readText() }.getOrDefault("")
                throw IllegalStateException("nfqws2 exited immediately:\n${(startupBuf.toString() + tail).trim().takeLast(600)}")
            }

            // Watch foreground nfqws2 exit without polling su!
            val watch = Thread({
                try {
                    runCatching {
                        var line: String?
                        while (reader.readLine().also { line = it } != null) {
                            val l = line?.trim().orEmpty()
                            if (l.isNotEmpty() && (l.contains("error", true) || l.contains("fail", true))) {
                                LogBus.warn("nfqws2", l)
                            }
                        }
                    }
                } finally {
                    runCatching { reader.close() }
                }
                val rc = runCatching { suProc.waitFor() }.getOrDefault(-1)
                if (running.get() && instanceGen.get() == myGen) {
                    LogBus.error("Root", "nfqws2 process exited unexpectedly (code=$rc).")
                    lifecycleExecutor.execute {
                        if (!running.get() || instanceGen.get() != myGen) return@execute
                        stopRootEngineBlocking(
                            preserveError = true,
                            stopId = sessionStartId.get(),
                            expectedGen = myGen,
                            errorMessage = "nfqws2 exited unexpectedly (code=$rc)"
                        )
                    }
                }
            }, "nfqws2-watcher")
            watcherThread = watch
            watch.start()

            if (destroyed.get()) {
                stopRootEngineBlocking(preserveError = false, stopId = -1, expectedGen = myGen)
                return
            }

            registerNetworkCallback()

            val activeDnsLabel = when {
                dohPort > 0 -> settings.dnsProvider.label
                plainCustomV4 != null -> plainCustomV4
                plainCustomV6 != null -> plainCustomV6
                else -> strings.dnsSystemLabel
            }
            val connectedAt = SystemClock.elapsedRealtime()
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
                        if (running.get() && it.connectionState == ConnectionState.CONNECTED) {
                            it.copy(
                                rxBytesPerSec = if (hasUi) dRx else 0L,
                                txBytesPerSec = if (hasUi) dTx else 0L,
                                totalRxBytes = (curRx - baseRx).coerceAtLeast(0L),
                                totalTxBytes = (curTx - baseTx).coerceAtLeast(0L)
                            )
                        } else {
                            it
                        }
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
            stopRootEngineBlocking(preserveError = true, stopId = sessionStartId.get(), expectedGen = myGen)
        }
    }

    private fun stopRootEngineBlocking(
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
        val wasRootApplied = rootApplied.getAndSet(false)
        val ownsGlobalSession = expectedGen > 0L && expectedGen == activeGeneration.get()
        unregisterNetworkCallback()

        statsJob?.cancel()
        statsJob = null

        val procRef = persistentSuProc
        persistentSuProc = null
        val watchRef = watcherThread
        watcherThread = null
        val scopeRef = scope
        scope = null

        if (ownsGlobalSession && (wasRootApplied || procRef != null)) {
            runCatching { procRef?.outputStream?.close() }
            runCatching { procRef?.inputStream?.close() }
            runCatching { procRef?.destroy() }
            // Disarm watchdog token first and remove iptables/ip6tables + nfqws2 BEFORE stopping local DoH
            // so DNS traffic never hits a closed localhost port while NAT REDIRECT rules are still active.
            RootShell.exec(listOf("rm -f $TMP_DIR/session.id", buildCleanupShellSnippet()), timeoutSec = 8)
            dohServer.stop()
            runCatching { procRef?.destroyForcibly() }
            if (watchRef != null && Thread.currentThread() !== watchRef) {
                runCatching { watchRef.join(800) }
            }
            scopeRef?.cancel()
            LogBus.info("Root", "Zapret2 Root stopped and iptables cleaned.")
        } else {
            // Root never applied (e.g., su denied / no NFQUEUE) OR stale instance destroyed: release ONLY local handles (no extra su prompt).
            dohServer.stop()
            runCatching { procRef?.outputStream?.close() }
            runCatching { procRef?.inputStream?.close() }
            runCatching { procRef?.destroyForcibly() }
            scopeRef?.cancel()
            if (wasRunning && ownsGlobalSession) {
                LogBus.info("Root", "Root startup aborted before applying iptables rules.")
            }
        }

        if (stopId >= 0 && stopId == lastStartId.get()) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            runCatching { getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID) }
            stopSelfResult(stopId)
        } else if (stopId < 0) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            runCatching { getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID) }
        }

        // Only update global EngineStateStore on explicit stop/error (stopId >= 0) or when onDestroy tears down
        // a still-running/applied session — so onDestroy() following stopSelfResult() never overwrites ERROR or another mode.
        val shouldUpdateState = stopId >= 0 || (ownsGlobalSession && (wasRunning || wasRootApplied))
        if (shouldUpdateState) {
            EngineStateStore.update(this) {
                if (it.activeMode == EngineMode.ROOT_ZAPRET2 || it.activeMode == null) {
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
     * Strips service-managed and sandbox-disabling flags from user-provided nfqws2 arguments so
     * custom configs cannot disable the Lua sandbox (`--interpreter`), break foreground execution,
     * write arbitrary root files (`--pidfile`/`--debug=@`/`--writable`), or hijack queue/fwmark/UID.
     * Matches `getopt_long_only` single-dash and unambiguous prefix forms.
     */
    private fun sanitizeUserNfqwsTokens(rawTokens: List<String>): List<String> {
        val forbiddenNoArg = setOf(
            "daemon", "dry-run", "interpreter", "version", "help",
            "chdir", "writable", "writeable", "nlm-list"
        )
        val forbiddenVal = setOf("intercept", "pidfile", "wf-save", "qnum", "fwmark", "uid", "user")
        val out = mutableListOf<String>()
        var i = 0
        while (i < rawTokens.size) {
            val t = rawTokens[i]
            if (t == "--") {
                i++
                continue
            }
            val afterDash = when {
                t.startsWith("--") -> t.substring(2)
                t.startsWith("-") -> t.substring(1)
                else -> null
            }
            if (afterDash != null) {
                val eqIdx = afterDash.indexOf('=')
                val optName = (if (eqIdx >= 0) afterDash.substring(0, eqIdx) else afterDash)
                    .lowercase(Locale.ROOT)
                val hasEq = eqIdx >= 0
                if (optName.isNotEmpty()) {
                    // Normalize both single-dash (`-new`, `-ne`) and double-dash abbreviation (`--ne`)
                    // so profile splitting always injects hostlist & ipset exclusions.
                    if (optName == "new" || optName == "ne") {
                        out.add(if (hasEq) "--new=${afterDash.substring(eqIdx + 1)}" else "--new")
                        i++
                        continue
                    }
                    if ("debug".startsWith(optName)) {
                        i++
                        if (!hasEq && i < rawTokens.size) {
                            val nextL = rawTokens[i].lowercase(Locale.ROOT)
                            if (nextL.startsWith("@") || nextL in setOf("0", "1", "syslog", "android")) {
                                i++
                            }
                        }
                        continue
                    }
                    if (forbiddenNoArg.any { it.startsWith(optName) }) {
                        i++
                        continue
                    }
                    // Strip `--hostlist-auto` / `--hostlist-auto-debug` (prevents arbitrary root file
                    // writes & unbounded log growth without matching legitimate `--hostlist` / `--hostlist-exclude`)
                    // and `--fuzz` (offline fuzz mode).
                    val isAutoOrFuzz = optName.startsWith("hostlist-a") ||
                        (optName.startsWith("fu") && "fuzz".startsWith(optName))
                    if (isAutoOrFuzz ||
                        optName == "wf" ||
                        optName.startsWith("wf-") ||
                        forbiddenVal.any { it.startsWith(optName) }
                    ) {
                        i++
                        if (!hasEq && i < rawTokens.size && !rawTokens[i].startsWith("-")) {
                            i++
                        }
                        continue
                    }
                }
            }
            out.add(t)
            i++
        }
        return out
    }

    private fun parseOptionName(tok: String): Pair<String, String?>? {
        val after = when {
            tok.startsWith("--") -> tok.substring(2)
            tok.startsWith("-") -> tok.substring(1)
            else -> return null
        }
        if (after.isEmpty()) return null
        val eq = after.indexOf('=')
        return if (eq >= 0) {
            after.substring(0, eq).lowercase(Locale.ROOT) to after.substring(eq + 1)
        } else {
            after.lowercase(Locale.ROOT) to null
        }
    }

    private fun buildNfqws2Command(settings: AppSettings): String {
        val tokens = mutableListOf(
            "--lua-init=@$TMP_DIR/zapret-lib.lua",
            "--lua-init=@$TMP_DIR/zapret-antidpi.lua",
            "--lua-init=@$TMP_DIR/zapret-auto.lua",
            "--lua-init=@$TMP_DIR/zapret-obfs.lua"
        )

        val rawTokens = sanitizeUserNfqwsTokens(ByeDpiNative.splitArgs(settings.effectiveNfqws2Args()))
        val profiles = mutableListOf<Pair<String?, MutableList<String>>>()
        var currentHeader: String? = null
        var current = mutableListOf<String>()
        for (tok in rawTokens) {
            if (tok == "--new" || tok.startsWith("--new=")) {
                if (current.isNotEmpty()) {
                    profiles.add(currentHeader to current)
                    current = mutableListOf()
                }
                currentHeader = tok
            } else {
                current.add(tok)
            }
        }
        if (current.isNotEmpty()) profiles.add(currentHeader to current)

        profiles.forEachIndexed { idx, (header, prof) ->
            if (idx > 0) tokens.add(header ?: "--new")
            var hasHostlist = false
            var hasIpset = false
            var hasTcpFilter = false
            var hasNonHostnameL7 = false
            var j = 0
            while (j < prof.size) {
                val parsed = parseOptionName(prof[j])
                if (parsed != null) {
                    val (name, eqVal) = parsed
                    val nextVal = if (eqVal == null && j + 1 < prof.size && !prof[j + 1].startsWith("-")) {
                        prof[j + 1]
                    } else {
                        null
                    }
                    val optVal = (eqVal ?: nextVal)?.lowercase(Locale.ROOT)
                    if (name.startsWith("hostlist")) hasHostlist = true
                    if (name.startsWith("ipset")) hasIpset = true
                    if (name == "filter-tcp") hasTcpFilter = true
                    if (name == "filter-l7" && optVal != null &&
                        (optVal.contains("discord") || optVal.contains("stun") || optVal.contains("wireguard"))
                    ) {
                        hasNonHostnameL7 = true
                    }
                    j += if (eqVal == null && nextVal != null) 2 else 1
                } else {
                    j++
                }
            }
            // Do NOT attach --hostlist= to non-hostname UDP sub-profiles (discord/stun/wireguard carry no SNI)
            val isNonHostnameUdpProfile = hasNonHostnameL7 && !hasTcpFilter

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
                        tokens.add("--hostlist-exclude=$TMP_DIR/doh_excludes.txt")
                    }
                }
            }
            tokens.addAll(prof)
        }

        return tokens.joinToString(" ") { posixQuote(it) }
    }

    private fun extractFilterPorts(argsStr: String, prefix: String, defaults: List<String>): List<String> {
        val ports = LinkedHashSet<String>(defaults)
        val targetOpt = prefix.removePrefix("--").removeSuffix("=").lowercase(Locale.ROOT)
        val tokens = sanitizeUserNfqwsTokens(ByeDpiNative.splitArgs(argsStr))
        fun parseValue(rawVal: String) {
            rawVal.split(',').forEach { raw ->
                val cleaned = raw.trim().replace('-', ':')
                if (cleaned.matches(Regex("""^\d+(:\d+)?$"""))) {
                    val parts = cleaned.split(':')
                    val start = parts[0].toIntOrNull() ?: return@forEach
                    val end = if (parts.size == 2) parts[1].toIntOrNull() ?: return@forEach else start
                    if (start in 1..65535 && end in 1..65535 && start <= end) {
                        ports.add(if (parts.size == 2) "$start:$end" else "$start")
                    }
                }
            }
        }
        var i = 0
        while (i < tokens.size) {
            val parsed = parseOptionName(tokens[i])
            if (parsed != null && parsed.first == targetOpt) {
                if (parsed.second != null) {
                    parseValue(parsed.second!!)
                    i++
                } else if (i + 1 < tokens.size && !tokens[i + 1].startsWith("-")) {
                    parseValue(tokens[i + 1])
                    i += 2
                } else {
                    i++
                }
            } else {
                i++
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
        plainCustomV6: String?,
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
        } else if (plainCustomV4 != null || plainCustomV6 != null) {
            // Honor PLAIN_CUSTOM IPv4 and/or IPv6 DNS in Root mode via validated & quoted DNAT;
            // fall back to rejecting IPv6:53 if kernel lacks ip6table_nat or no IPv6 DNS is configured.
            if (plainCustomV4 != null) {
                val dnatV4 = posixQuote("$plainCustomV4:53")
                cmds.add("iptables -w 5 -t nat -N $CHAIN_DNS 2>/dev/null || true")
                cmds.add("iptables -w 5 -t nat -F $CHAIN_DNS")
                cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
                cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -p udp --dport 53 -j DNAT --to-destination $dnatV4")
                cmds.add("iptables -w 5 -t nat -A $CHAIN_DNS -p tcp --dport 53 -j DNAT --to-destination $dnatV4")
                cmds.add("iptables -w 5 -t nat -I OUTPUT 1 -j $CHAIN_DNS")
            }

            if (plainCustomV6 != null) {
                val dnatV6 = posixQuote("[$plainCustomV6]:53")
                cmds.add(
                    "(ip6tables -w 5 -t nat -N $CHAIN_DNS 2>/dev/null || true; " +
                        "ip6tables -w 5 -t nat -F $CHAIN_DNS && " +
                        "(ip6tables -w 5 -t nat -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true) && " +
                        "ip6tables -w 5 -t nat -A $CHAIN_DNS -p udp --dport 53 -j DNAT --to-destination $dnatV6 && " +
                        "ip6tables -w 5 -t nat -A $CHAIN_DNS -p tcp --dport 53 -j DNAT --to-destination $dnatV6 && " +
                        "ip6tables -w 5 -t nat -I OUTPUT 1 -j $CHAIN_DNS) 2>/dev/null || (" +
                        "ip6tables -w 5 -t filter -N $CHAIN_DNS 2>/dev/null || true; " +
                        "ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true; " +
                        "ip6tables -w 5 -t filter -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true; " +
                        "ip6tables -w 5 -t filter -A $CHAIN_DNS -p udp --dport 53 -j REJECT 2>/dev/null || true; " +
                        "ip6tables -w 5 -t filter -A $CHAIN_DNS -p tcp --dport 53 -j REJECT 2>/dev/null || true; " +
                        "ip6tables -w 5 -t filter -I OUTPUT 1 -j $CHAIN_DNS 2>/dev/null || true)"
                )
            } else {
                cmds.add("ip6tables -w 5 -t filter -N $CHAIN_DNS 2>/dev/null || true")
                cmds.add("ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true")
                cmds.add("ip6tables -w 5 -t filter -A $CHAIN_DNS -m owner --uid-owner $appUid -j RETURN 2>/dev/null || true")
                cmds.add("ip6tables -w 5 -t filter -A $CHAIN_DNS -p udp --dport 53 -j REJECT 2>/dev/null || true")
                cmds.add("ip6tables -w 5 -t filter -A $CHAIN_DNS -p tcp --dport 53 -j REJECT 2>/dev/null || true")
                cmds.add("ip6tables -w 5 -t filter -I OUTPUT 1 -j $CHAIN_DNS 2>/dev/null || true")
            }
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
            "while ip6tables -w 5 -t nat -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done; " +
            "ip6tables -w 5 -t nat -F $CHAIN_DNS 2>/dev/null || true; " +
            "ip6tables -w 5 -t nat -X $CHAIN_DNS 2>/dev/null || true; " +
            "while ip6tables -w 5 -t filter -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done; " +
            "ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true; " +
            "ip6tables -w 5 -t filter -X $CHAIN_DNS 2>/dev/null || true; " +
            "if [ -f $TMP_DIR/nfqws2.pid ]; then kill -TERM \$(cat $TMP_DIR/nfqws2.pid) 2>/dev/null || true; rm -f $TMP_DIR/nfqws2.pid; fi; " +
            "pkill -x nfqws2 2>/dev/null || killall nfqws2 2>/dev/null || true; " +
            "rm -rf $TMP_DIR;"

    private fun ensureChannel() {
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

        // Shared process-wide serialized executor + generation token prevent old onDestroy() from killing a new session
        private val lifecycleExecutor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "root-lifecycle").apply { isDaemon = true }
        }
        private val activeGeneration = AtomicLong(0L)

        fun start(context: Context) {
            val intent = Intent(context, RootZapretService::class.java).apply { action = ACTION_START }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, RootZapretService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }

        /** Cleans any orphaned IPv4/IPv6 ZAPRET_DPI or ZAPRET_DNS rules if a prior session crashed unexpectedly. */
        fun cleanupOrphanedRulesIfAny() {
            // Serialize on lifecycleExecutor so orphan cleanup can never race with an in-progress Root start
            // or an active Root profile scan.
            val fut = lifecycleExecutor.submit {
                if (EngineStateStore.isBusy() || DiagnosticsEngine.isRootScanRunning()) return@submit
                val chk = RootShell.exec(
                    listOf(
                        "if iptables -w 3 -t nat -S $CHAIN_DNS >/dev/null 2>&1 " +
                            "|| iptables -w 3 -t mangle -S $CHAIN_DPI >/dev/null 2>&1 " +
                            "|| iptables -w 3 -t mangle -S ZAPRET_SCAN >/dev/null 2>&1 " +
                            "|| ip6tables -w 3 -t mangle -S $CHAIN_DPI >/dev/null 2>&1 " +
                            "|| ip6tables -w 3 -t nat -S $CHAIN_DNS >/dev/null 2>&1 " +
                            "|| ip6tables -w 3 -t filter -S $CHAIN_DNS >/dev/null 2>&1; then echo ORPHAN; else echo CLEAN; fi"
                    ),
                    timeoutSec = 4
                )
                if (chk.stdout.contains("ORPHAN") && !EngineStateStore.isBusy() && !DiagnosticsEngine.isRootScanRunning()) {
                    LogBus.warn("Root", "Detected orphaned ZAPRET iptables chains; cleaning automatically.")
                    RootShell.exec(
                        listOf(
                            "while iptables -w 5 -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null; do :; done",
                            "iptables -w 5 -t mangle -F $CHAIN_DPI 2>/dev/null || true",
                            "iptables -w 5 -t mangle -X $CHAIN_DPI 2>/dev/null || true",
                            "while iptables -w 5 -t mangle -D OUTPUT -j ZAPRET_SCAN 2>/dev/null; do :; done",
                            "iptables -w 5 -t mangle -F ZAPRET_SCAN 2>/dev/null || true",
                            "iptables -w 5 -t mangle -X ZAPRET_SCAN 2>/dev/null || true",
                            "while ip6tables -w 5 -t mangle -D OUTPUT -j $CHAIN_DPI 2>/dev/null; do :; done",
                            "ip6tables -w 5 -t mangle -F $CHAIN_DPI 2>/dev/null || true",
                            "ip6tables -w 5 -t mangle -X $CHAIN_DPI 2>/dev/null || true",
                            "while iptables -w 5 -t nat -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done",
                            "iptables -w 5 -t nat -F $CHAIN_DNS 2>/dev/null || true",
                            "iptables -w 5 -t nat -X $CHAIN_DNS 2>/dev/null || true",
                            "while ip6tables -w 5 -t nat -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done",
                            "ip6tables -w 5 -t nat -F $CHAIN_DNS 2>/dev/null || true",
                            "ip6tables -w 5 -t nat -X $CHAIN_DNS 2>/dev/null || true",
                            "while ip6tables -w 5 -t filter -D OUTPUT -j $CHAIN_DNS 2>/dev/null; do :; done",
                            "ip6tables -w 5 -t filter -F $CHAIN_DNS 2>/dev/null || true",
                            "ip6tables -w 5 -t filter -X $CHAIN_DNS 2>/dev/null || true",
                            "rm -rf $TMP_DIR /data/local/tmp/zapret_scan_tr",
                            "pkill -x nfqws2 2>/dev/null || killall nfqws2 2>/dev/null || true"
                        ),
                        timeoutSec = 8
                    )
                }
            }
            runCatching { fut.get(15, TimeUnit.SECONDS) }
        }
    }
}
