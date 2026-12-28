package tr.zapretdpi.android.engine

import android.content.Context
import android.net.InetAddresses
import android.os.Build
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import tr.zapretdpi.android.BuildConfig
import tr.zapretdpi.android.data.ApkDownloadState
import tr.zapretdpi.android.data.AppLanguage
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.BuiltinPresets
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.DnsDiagnosticReport
import tr.zapretdpi.android.data.DnsDomainResult
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.data.ProfileScanResult
import tr.zapretdpi.android.data.UpdateInfo
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object DiagnosticsEngine {
    private val TEST_DOMAINS = listOf("updates.discord.com", "discord.gg", "roblox.com")
    private const val TT_POISON_PREFIX = "195.175."
    private const val REPO_LATEST_API =
        "https://api.github.com/repos/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"
    private const val ALLOWED_DOWNLOAD_PREFIX =
        "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/download/"
    private const val ALLOWED_RELEASE_PAGE_PREFIX =
        "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/"
    private const val FALLBACK_RELEASE_URL =
        "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"

    private const val MAX_APK_DOWNLOAD_BYTES = 128L * 1024L * 1024L

    private val rootScanActive = AtomicBoolean(false)
    fun isRootScanRunning(): Boolean = rootScanActive.get()

    private val http = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .followSslRedirects(false)
        .build()

    /**
     * Compares system DNS resolution against direct-IP DoH JSON (1.1.1.1 / 8.8.8.8)
     * to detect Turkish ISP DNS poisoning — including both fake redirect IPs (195.175.x.x / 0.0.0.0 / RFC1918 / CGNAT)
     * AND NXDOMAIN/drop blocking where DoH resolves real IPs while system DNS returns empty.
     */
    suspend fun runDnsPoisoningTest(): DnsDiagnosticReport = withContext(Dispatchers.IO) {
        val totalStart = System.currentTimeMillis()
        var poisonedAny = false
        var anyResolved = false
        val results = mutableListOf<DnsDomainResult>()

        for (domain in TEST_DOMAINS) {
            val dStart = System.currentTimeMillis()
            val dohIps = resolveViaDohJson(domain)
            val sysIps = try {
                InetAddress.getAllByName(domain).mapNotNull { it.hostAddress }.distinct()
            } catch (_: Exception) {
                emptyList()
            }
            val elapsed = System.currentTimeMillis() - dStart

            if (sysIps.isNotEmpty() || dohIps.isNotEmpty()) anyResolved = true

            val nxdomainBlocked = dohIps.isNotEmpty() && sysIps.isEmpty()
            val sysPoisoned = nxdomainBlocked || sysIps.any { isPoisonedIp(it) }
            if (sysPoisoned) poisonedAny = true

            results.add(
                DnsDomainResult(
                    domain = domain,
                    systemIps = sysIps,
                    dohIps = dohIps,
                    elapsedMs = elapsed,
                    isPoisoned = sysPoisoned,
                    error = if (sysIps.isEmpty() && dohIps.isEmpty()) "UNRESOLVED" else null
                )
            )
        }

        DnsDiagnosticReport(
            isPoisoned = poisonedAny,
            isOffline = !anyResolved,
            totalMs = System.currentTimeMillis() - totalStart,
            checks = results
        )
    }

    private fun isPoisonedIp(ip: String): Boolean {
        if (ip.startsWith(TT_POISON_PREFIX)) return true
        val addr = runCatching { InetAddress.getByName(ip) }.getOrNull() ?: return false
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress) {
            return true
        }
        if (addr is Inet4Address) {
            val b = addr.address
            val a = b[0].toInt() and 0xFF
            val c = b[1].toInt() and 0xFF
            if (a == 100 && c in 64..127) return true // RFC 6598 CGNAT block pages
        }
        if (addr is Inet6Address && addr.isAnyLocalAddress) return true
        return false
    }

    /**
     * Tests every built-in Turkish ISP profile against [rawDomain] using a real verified TLS handshake
     * (SNI + hostname verification via SSLSocketFactory):
     * - In Rootless VPN mode: runs each ByeDPI profile on an ephemeral loopback port.
     * - In Root Zapret2 mode: runs each nfqws2 profile via isolated temporary NFQUEUE rules.
     */
    suspend fun scanProfiles(
        context: Context,
        rawDomain: String,
        settings: AppSettings,
        lang: AppLanguage,
        onProgress: (ProfileScanResult) -> Unit
    ): List<ProfileScanResult> = withContext(Dispatchers.IO) {
        val domain = sanitizeDomain(rawDomain).ifEmpty { "discord.com" }
        // Filter fallback DNS strictly to IPv4 so SOCKS5 IPv4 & iptables IPv4 probes never receive an IPv6 address
        val targetIp = resolveViaDohJson(domain).firstOrNull()
            ?: runCatching {
                InetAddress.getAllByName(domain).firstOrNull { it is Inet4Address }?.hostAddress
            }.getOrNull()

        if (targetIp == null) {
            LogBus.error("Scan", "Could not resolve $domain via DoH or system DNS.")
            return@withContext emptyList()
        }
        ensureActive()

        if (EngineStateStore.isBusy()) {
            if (EngineStateStore.isActive()) {
                LogBus.warn("Scan", "Stopping active VPN/Root session before scanning...")
                runCatching {
                    when (EngineStateStore.current.activeMode) {
                        EngineMode.ROOT_ZAPRET2 -> RootZapretService.stop(context)
                        EngineMode.VPN_ROOTLESS -> ZapretVpnService.stop(context)
                        null -> Unit
                    }
                }.onFailure { err ->
                    LogBus.warn("Scan", "Stop before scan failed: ${err.message}")
                }
            } else {
                LogBus.warn("Scan", "Waiting for in-flight VPN/Root teardown before scanning...")
            }
            withTimeoutOrNull(8000L) {
                EngineStateStore.state.first {
                    it.connectionState == ConnectionState.DISCONNECTED ||
                        it.connectionState == ConnectionState.ERROR
                }
            }
            delay(200)
        }

        ensureActive()
        if (settings.engineMode == EngineMode.ROOT_ZAPRET2) {
            val caps = RootShell.probeCapabilities()
            if (caps.hasRoot && caps.hasIptables && caps.hasNfqueue) {
                return@withContext scanRootNfqws2Profiles(context, domain, targetIp, lang, onProgress)
            }
        }

        val scanDir = File(context.cacheDir, "scan_tmp").apply { mkdirs() }
        val emptyHost = File(scanDir, "empty_h.txt").apply { writeText("") }
        val emptyExcl = File(scanDir, "empty_e.txt").apply { writeText("") }
        val scanPort = runCatching {
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        }.getOrDefault(1089)

        val presets = BuiltinPresets.ALL.filter { !it.isCustom }
        val results = mutableListOf<ProfileScanResult>()

        for (preset in presets) {
            ensureActive()
            val startMs = System.currentTimeMillis()
            var ok = false
            var detail = ""
            var scanThread: Thread? = null

            try {
                if (ByeDpiNative.nativeIsBusy()) {
                    ByeDpiNative.nativeStop()
                    var stopWait = 0
                    while (stopWait < 20 && ByeDpiNative.nativeIsBusy()) {
                        delay(100)
                        stopWait++
                    }
                }

                val args = ByeDpiNative.buildArgs(
                    port = scanPort,
                    settings = settings.copy(enableIpv6 = false),
                    hostlistFile = emptyHost,
                    excludelistFile = emptyExcl,
                    strategyOverride = preset.byedpiArgs
                )
                val nativeGen = ByeDpiNative.nativePrepareStart()
                val t = Thread({ ByeDpiNative.nativeStart(nativeGen, args, 0) }, "byedpi-scan")
                scanThread = t
                t.start()

                var w = 0
                while (w < 15 && t.isAlive && !ByeDpiNative.nativeIsRunning()) {
                    delay(80)
                    w++
                }
                delay(150)

                ok = probeVerifiedTlsViaSocks5(scanPort, targetIp, domain)
                detail = if (ok) "TLS OK ($targetIp)" else "RST / Timeout"
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                if (!coroutineContext.isActive) throw CancellationException("Profile scan cancelled", e)
                detail = e.message ?: "Error"
            } finally {
                runCatching { ByeDpiNative.nativeStop() }
                runCatching { scanThread?.join(1200) }
            }

            val elapsed = System.currentTimeMillis() - startMs
            val res = ProfileScanResult(
                presetId = preset.id,
                title = preset.title(lang),
                success = ok,
                latencyMs = elapsed,
                detail = detail
            )
            results.add(res)
            onProgress(res)
        }

        results.sortedWith(compareByDescending<ProfileScanResult> { it.success }.thenBy { it.latencyMs })
    }

    private suspend fun scanRootNfqws2Profiles(
        context: Context,
        domain: String,
        targetIp: String,
        lang: AppLanguage,
        onProgress: (ProfileScanResult) -> Unit
    ): List<ProfileScanResult> {
        val stageDir = File(context.cacheDir, "root_scan_tmp").apply { mkdirs() }
        val supported = Build.SUPPORTED_ABIS.toList()
        val available = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        val abi = supported.firstOrNull { it in available } ?: available.first()
        val nfqStage = File(stageDir, "nfqws2")
        context.assets.open("zapret2/bin/$abi/nfqws2").use { inp ->
            nfqStage.outputStream().use { out -> inp.copyTo(out) }
        }
        for (lua in listOf("zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "zapret-obfs.lua")) {
            context.assets.open("zapret2/lua/$lua").use { inp ->
                File(stageDir, lua).outputStream().use { out -> inp.copyTo(out) }
            }
        }

        val tmpRoot = "/data/local/tmp/zapret_scan_tr"
        val chain = "ZAPRET_SCAN"
        val qnum = 205
        val cleanupOneLine =
            "while iptables -w 5 -t mangle -D OUTPUT -j $chain 2>/dev/null; do :; done; " +
                "iptables -w 5 -t mangle -F $chain 2>/dev/null || true; " +
                "iptables -w 5 -t mangle -X $chain 2>/dev/null || true; " +
                "if [ -f $tmpRoot/scan.pid ]; then kill -9 \$(cat $tmpRoot/scan.pid) 2>/dev/null || true; rm -f $tmpRoot/scan.pid; fi"

        val quote: (String) -> String = { "'" + it.replace("'", "'\"'\"'") + "'" }
        val presets = BuiltinPresets.ALL.filter { !it.isCustom }
        val results = mutableListOf<ProfileScanResult>()

        // Run the entire Root scan inside ONE persistent `su` session (eliminates 14x Magisk toast spam)
        // and explicitly verify nfqws2 launch + PID liveness (`kill -0`) before probing TLS.
        rootScanActive.set(true)
        val suProc = try {
            ProcessBuilder("su").redirectErrorStream(true).start()
        } catch (e: java.io.IOException) {
            rootScanActive.set(false)
            LogBus.error("Scan", "Could not start root su shell for scan: ${e.message}")
            return emptyList()
        }
        val writer = OutputStreamWriter(suProc.outputStream, Charsets.UTF_8)
        val reader = BufferedReader(InputStreamReader(suProc.inputStream, Charsets.UTF_8))
        val readExec = Executors.newSingleThreadExecutor { r ->
            Thread(r, "root-scan-reader").apply { isDaemon = true }
        }

        suspend fun awaitMarkers(okMarker: String, failMarker: String?, timeoutSec: Long): String? {
            val fut = readExec.submit<String?> {
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val t = line?.trim().orEmpty()
                    if (t == okMarker || (failMarker != null && t == failMarker)) {
                        return@submit t
                    }
                }
                null
            }
            val cancelHook = kotlin.coroutines.coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) {
                    fut.cancel(true)
                    runCatching { suProc.destroyForcibly() }
                }
            }
            return try {
                fut.get(timeoutSec, TimeUnit.SECONDS)
            } catch (_: TimeoutException) {
                fut.cancel(true)
                null
            } catch (ce: CancellationException) {
                fut.cancel(true)
                throw ce
            } catch (_: Exception) {
                if (!kotlin.coroutines.coroutineContext.isActive) {
                    throw CancellationException("Root scan cancelled")
                }
                null
            } finally {
                cancelHook?.dispose()
            }
        }

        var cleanExit = false
        try {
            writer.write(
                "$cleanupOneLine; " +
                    "rm -rf $tmpRoot && mkdir -p $tmpRoot && (chown 0:0 $tmpRoot 2>/dev/null || true) && chmod 700 $tmpRoot && " +
                    "cp ${quote(nfqStage.absolutePath)} $tmpRoot/nfqws2 && chmod 700 $tmpRoot/nfqws2 && " +
                    "cp ${quote(stageDir.absolutePath)}/*.lua $tmpRoot/ && chmod 600 $tmpRoot/*.lua && " +
                    "echo SCAN_STAGE_OK || echo SCAN_STAGE_FAIL\n"
            )
            writer.flush()
            if (awaitMarkers("SCAN_STAGE_OK", "SCAN_STAGE_FAIL", 10) != "SCAN_STAGE_OK") {
                LogBus.error("Scan", "Root scan staging failed.")
                return emptyList()
            }

            var sessionWedged = false
            for ((idx, preset) in presets.withIndex()) {
                kotlin.coroutines.coroutineContext.ensureActive()
                val startMs = System.currentTimeMillis()
                var ok = false
                var detail = ""

                try {
                    val tokens = listOf(
                        "--lua-init=@$tmpRoot/zapret-lib.lua",
                        "--lua-init=@$tmpRoot/zapret-antidpi.lua",
                        "--lua-init=@$tmpRoot/zapret-auto.lua",
                        "--lua-init=@$tmpRoot/zapret-obfs.lua"
                    ) + ByeDpiNative.splitArgs(preset.nfqws2Args)
                    val argLine = tokens.joinToString(" ") { quote(it) }
                    val okTag = "SCAN_READY_$idx"
                    val failTag = "SCAN_FAIL_$idx"

                    writer.write(
                        "$cleanupOneLine; " +
                            "if $tmpRoot/nfqws2 --daemon --pidfile=$tmpRoot/scan.pid --uid=0:0,3003,3004 --qnum=$qnum --fwmark=0x40000000 $argLine >/dev/null 2>&1 " +
                            "&& sleep 0.15 " +
                            "&& [ -f $tmpRoot/scan.pid ] && kill -0 \$(cat $tmpRoot/scan.pid) 2>/dev/null " +
                            "&& (iptables -w 5 -t mangle -N $chain 2>/dev/null || true) " +
                            "&& iptables -w 5 -t mangle -F $chain " +
                            "&& iptables -w 5 -t mangle -A $chain -m mark --mark 0x40000000/0x40000000 -j RETURN " +
                            "&& iptables -w 5 -t mangle -A $chain -d ${quote(targetIp)} -p tcp --dport 443 -j NFQUEUE --queue-num $qnum --queue-bypass " +
                            "&& iptables -w 5 -t mangle -I OUTPUT 1 -j $chain; then " +
                            "echo $okTag; else $cleanupOneLine; echo $failTag; fi\n"
                    )
                    writer.flush()

                    val marker = awaitMarkers(okTag, failTag, 8)
                    if (marker == null) {
                        sessionWedged = true
                        detail = "Root shell timeout"
                    } else if (marker == okTag) {
                        ok = probeVerifiedTlsDirect(targetIp, domain)
                        detail = if (ok) "Root TLS OK ($targetIp)" else "RST / Timeout"
                    } else {
                        detail = "nfqws2 error"
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    if (!kotlin.coroutines.coroutineContext.isActive) {
                        throw CancellationException("Root profile scan cancelled", e)
                    }
                    detail = e.message ?: "Error"
                } finally {
                    if (!sessionWedged && kotlin.coroutines.coroutineContext.isActive) {
                        val cleanTag = "SCAN_CLEAN_$idx"
                        val cleaned = try {
                            writer.write("$cleanupOneLine; echo $cleanTag\n")
                            writer.flush()
                            awaitMarkers(cleanTag, null, 4) != null
                        } catch (ce: CancellationException) {
                            throw ce
                        } catch (_: Exception) {
                            false
                        }
                        if (!cleaned) sessionWedged = true
                    }
                }

                val elapsed = System.currentTimeMillis() - startMs
                val res = ProfileScanResult(
                    presetId = preset.id,
                    title = preset.title(lang),
                    success = ok,
                    latencyMs = elapsed,
                    detail = detail
                )
                results.add(res)
                onProgress(res)
                if (sessionWedged) break
            }

            if (!sessionWedged) {
                runCatching {
                    writer.write("$cleanupOneLine; rm -rf $tmpRoot; exit\n")
                    writer.flush()
                    cleanExit = suProc.waitFor(4, TimeUnit.SECONDS)
                }
            }
        } catch (e: java.io.IOException) {
            LogBus.error("Scan", "Root scan su I/O error: ${e.message}")
        } finally {
            readExec.shutdownNow()
            runCatching { writer.close() }
            runCatching { reader.close() }
            runCatching { suProc.destroyForcibly() }
            if (!cleanExit) {
                withContext(NonCancellable + Dispatchers.IO) {
                    RootShell.exec(listOf(cleanupOneLine, "rm -rf $tmpRoot"), timeoutSec = 6)
                }
            }
            rootScanActive.set(false)
        }

        return results.sortedWith(compareByDescending<ProfileScanResult> { it.success }.thenBy { it.latencyMs })
    }

    suspend fun checkGitHubUpdate(): Result<UpdateInfo> = withContext(Dispatchers.IO) {
        runCatching {
            val req = Request.Builder()
                .url(REPO_LATEST_API)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "ZapretDPI-TR-Android")
                .build()
            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) error("GitHub API HTTP ${resp.code}")
                val json = JSONObject(resp.body?.string().orEmpty())
                val tag = json.optString("tag_name", "")
                val cur = "v${BuildConfig.VERSION_NAME}"
                val latest = if (tag.startsWith("v", true) || tag.isEmpty()) tag.ifEmpty { cur } else "v$tag"
                val notes = json.optString("body", "")

                var apkUrl: String? = null
                var apkName: String? = null
                var apkSize = 0L
                var apkSha256: String? = null
                var sumsUrl: String? = null

                val assets = json.optJSONArray("assets")
                if (assets != null) {
                    for (i in 0 until assets.length()) {
                        val a = assets.getJSONObject(i)
                        val name = a.optString("name", "")
                        val url = a.optString("browser_download_url", "")
                        if (name.endsWith(".apk", ignoreCase = true) && url.startsWith(ALLOWED_DOWNLOAD_PREFIX)) {
                            apkName = name
                            apkUrl = url
                            apkSize = a.optLong("size", 0L)
                            apkSha256 = null
                            val digest = a.optString("digest", "")
                            if (digest.startsWith("sha256:", ignoreCase = true)) {
                                val hex = digest.substring(7).trim().lowercase()
                                if (hex.length == 64) apkSha256 = hex
                            }
                        } else if (name.equals("SHA256SUMS.txt", ignoreCase = true) && url.startsWith(ALLOWED_DOWNLOAD_PREFIX)) {
                            sumsUrl = url
                        }
                    }
                }

                if (apkSha256 == null && apkName != null) {
                    apkSha256 = extractSha256ForAsset(notes, apkName)
                }
                if (apkSha256 == null && apkName != null && sumsUrl != null) {
                    runCatching {
                        http.newCall(Request.Builder().url(sumsUrl).build()).execute().use { sResp ->
                            if (sResp.isSuccessful) {
                                apkSha256 = extractSha256ForAsset(sResp.body?.string().orEmpty(), apkName)
                            }
                        }
                    }
                }

                val rawReleaseUrl = json.optString("html_url", FALLBACK_RELEASE_URL).trim()
                val safeReleaseUrl = if (rawReleaseUrl.startsWith(ALLOWED_RELEASE_PAGE_PREFIX)) {
                    rawReleaseUrl
                } else {
                    FALLBACK_RELEASE_URL
                }

                UpdateInfo(
                    hasUpdate = isNewerVersion(latest, cur),
                    currentVersion = cur,
                    latestVersion = latest,
                    releaseNotes = notes,
                    releaseUrl = safeReleaseUrl,
                    downloadUrl = apkUrl,
                    assetName = apkName,
                    assetSize = apkSize,
                    expectedSha256 = apkSha256
                )
            }
        }
    }

    /**
     * Streams the signed Android APK from GitHub Releases into cacheDir/updates/,
     * verifies SHA-256 against GitHub digest / SHA256SUMS.txt, and emits live progress.
     */
    suspend fun downloadAndVerifyApk(
        context: Context,
        info: UpdateInfo,
        onState: (ApkDownloadState) -> Unit
    ): Result<File> = withContext(Dispatchers.IO) {
        val url = info.downloadUrl ?: return@withContext Result.failure(IllegalStateException("No APK download URL available."))
        val name = info.assetName ?: "ZapretDPI-TR_update.apk"
        if (!url.startsWith(ALLOWED_DOWNLOAD_PREFIX)) {
            val err = IllegalStateException("Invalid update download URL.")
            onState(ApkDownloadState.Error(err.message!!))
            return@withContext Result.failure(err)
        }
        if (!name.endsWith(".apk", true) || name.contains('/') || name.contains("..")) {
            val err = IllegalStateException("Invalid APK asset name.")
            onState(ApkDownloadState.Error(err.message!!))
            return@withContext Result.failure(err)
        }

        // Fail closed: require a verified 64-hex SHA-256 checksum (with fallback fetch of SHA256SUMS.txt)
        var expected = info.expectedSha256?.trim()?.lowercase()?.takeIf { it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }
        if (expected == null) {
            val baseDir = url.substringBeforeLast('/', "")
            val sumsUrl = "$baseDir/SHA256SUMS.txt"
            if (sumsUrl.startsWith(ALLOWED_DOWNLOAD_PREFIX)) {
                runCatching {
                    http.newCall(Request.Builder().url(sumsUrl).build()).execute().use { sResp ->
                        if (sResp.isSuccessful) {
                            expected = extractSha256ForAsset(sResp.body?.string().orEmpty(), name)
                        }
                    }
                }
            }
        }
        val requiredSha = expected ?: run {
            val err = IllegalStateException("SHA-256 checksum unavailable; aborting automatic APK install for security.")
            onState(ApkDownloadState.Error(err.message!!))
            return@withContext Result.failure(err)
        }

        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val partFile = File(dir, "$name.part")
        val finalFile = File(dir, name)
        partFile.delete()
        finalFile.delete()

        val dlClient = http.newBuilder()
            .readTimeout(120, TimeUnit.SECONDS)
            .build()
        val req = Request.Builder()
            .url(url)
            .header("User-Agent", "ZapretDPI-TR-Android-Updater")
            .build()

        val call = dlClient.newCall(req)
        val cancelHook = coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause != null) call.cancel()
        }

        try {
            call.execute().use { resp ->
                if (!resp.isSuccessful) error("Download HTTP ${resp.code}")
                val body = resp.body ?: error("Empty response body")
                val total = body.contentLength().takeIf { it > 0 } ?: info.assetSize
                val digest = MessageDigest.getInstance("SHA-256")
                var downloaded = 0L
                var lastEmit = 0L
                val buf = ByteArray(16 * 1024)

                onState(ApkDownloadState.Downloading(0L, total, 0))
                body.byteStream().use { inp ->
                    FileOutputStream(partFile).use { out ->
                        while (true) {
                            coroutineContext.ensureActive()
                            val n = inp.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            digest.update(buf, 0, n)
                            downloaded += n
                            if (downloaded > MAX_APK_DOWNLOAD_BYTES) {
                                error("APK download exceeded maximum allowed size (128 MB).")
                            }
                            val now = System.currentTimeMillis()
                            if (now - lastEmit >= 120L) {
                                val pct = if (total > 0L) ((downloaded * 100L) / total).toInt().coerceIn(0, 100) else 0
                                onState(ApkDownloadState.Downloading(downloaded, total, pct))
                                lastEmit = now
                            }
                        }
                        out.flush()
                    }
                }

                coroutineContext.ensureActive()
                onState(ApkDownloadState.Verifying)
                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (actualSha != requiredSha) {
                    partFile.delete()
                    error("SHA-256 mismatch! Expected $requiredSha, got $actualSha")
                }

                if (!partFile.renameTo(finalFile)) {
                    partFile.copyTo(finalFile, overwrite = true)
                    partFile.delete()
                }
                coroutineContext.ensureActive()
                onState(ApkDownloadState.Ready(finalFile.absolutePath))
                Result.success(finalFile)
            }
        } catch (ce: CancellationException) {
            partFile.delete()
            throw ce
        } catch (err: Exception) {
            partFile.delete()
            // OkHttp call.cancel() throws IOException("Canceled"); do not overwrite Idle with a red Error after user cancel.
            if (!coroutineContext.isActive) {
                throw CancellationException("Download cancelled", err)
            }
            onState(ApkDownloadState.Error(err.message ?: "Download failed"))
            Result.failure(err)
        } finally {
            cancelHook?.dispose()
        }
    }

    private fun extractSha256ForAsset(text: String, assetName: String): String? {
        val hexRegex = Regex("""\b([0-9a-fA-F]{64})\b""")
        for (line in text.lines()) {
            if (line.contains(assetName)) {
                val m = hexRegex.find(line)
                if (m != null) return m.groupValues[1].lowercase()
            }
        }
        return null
    }

    private suspend fun resolveViaDohJson(domain: String): List<String> {
        for (url in listOf(
            "https://1.1.1.1/dns-query?name=$domain&type=A",
            "https://8.8.8.8/resolve?name=$domain&type=A"
        )) {
            kotlin.coroutines.coroutineContext.ensureActive()
            val req = Request.Builder()
                .url(url)
                .header("Accept", "application/dns-json")
                .build()
            val call = http.newCall(req)
            val cancelHook = kotlin.coroutines.coroutineContext[Job]?.invokeOnCompletion { cause ->
                if (cause != null) call.cancel()
            }
            try {
                call.execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body?.string() ?: return@use
                    val obj = JSONObject(body)
                    val ans = obj.optJSONArray("Answer") ?: return@use
                    val ips = mutableListOf<String>()
                    for (i in 0 until ans.length()) {
                        val item = ans.getJSONObject(i)
                        if (item.optInt("type") == 1) {
                            val ip = item.optString("data").trim()
                            if (ip.isNotEmpty() &&
                                InetAddresses.isNumericAddress(ip) &&
                                runCatching { InetAddress.getByName(ip) is Inet4Address }.getOrDefault(false)
                            ) {
                                ips.add(ip)
                            }
                        }
                    }
                    if (ips.isNotEmpty()) return ips
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                if (!kotlin.coroutines.coroutineContext.isActive) {
                    throw CancellationException("DoH resolution cancelled", e)
                }
            } finally {
                cancelHook?.dispose()
            }
        }
        return emptyList()
    }

    /** Real verified TLS 1.2/1.3 handshake + hostname verification through local SOCKS5 proxy (cancellation-aware). */
    private suspend fun probeVerifiedTlsViaSocks5(port: Int, ip: String, sni: String): Boolean {
        val rawSock = Socket()
        val cancelHook = kotlin.coroutines.coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause != null) runCatching { rawSock.close() }
        }
        try {
            rawSock.use { sock ->
                sock.soTimeout = 4000
                sock.connect(InetSocketAddress("127.0.0.1", port), 2500)
                val out = sock.getOutputStream()
                val inp = DataInputStream(sock.getInputStream())

                // SOCKS5 greeting (no auth)
                out.write(byteArrayOf(0x05, 0x01, 0x00))
                out.flush()
                val greet = ByteArray(2)
                inp.readFully(greet)
                if (greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) return false

                // SOCKS5 CONNECT IPv4:443
                val ipBytes = InetAddress.getByName(ip).address
                if (ipBytes.size != 4) return false
                val req = ByteArray(10)
                req[0] = 0x05
                req[1] = 0x01
                req[2] = 0x00
                req[3] = 0x01
                System.arraycopy(ipBytes, 0, req, 4, 4)
                req[8] = 0x01
                req[9] = 0xBB.toByte()
                out.write(req)
                out.flush()

                val repHdr = ByteArray(4)
                inp.readFully(repHdr)
                if (repHdr[1] != 0x00.toByte()) return false
                val skipLen = when (repHdr[3].toInt() and 0xFF) {
                    0x01 -> 6 // IPv4 (4) + port (2)
                    0x04 -> 18 // IPv6 (16) + port (2)
                    0x03 -> (inp.readUnsignedByte()) + 2
                    else -> return false
                }
                inp.readFully(ByteArray(skipLen))

                val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSock = sslFactory.createSocket(sock, sni, 443, true) as SSLSocket
                sslSock.use { s ->
                    s.soTimeout = 4000
                    s.startHandshake()
                    return HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, s.session)
                }
            }
        } finally {
            cancelHook?.dispose()
        }
    }

    /** Direct verified TLS handshake to targetIp:443 with SNI (cancellation-aware, used for Root nfqws2 scanning). */
    private suspend fun probeVerifiedTlsDirect(ip: String, sni: String): Boolean {
        val rawSock = Socket()
        val cancelHook = kotlin.coroutines.coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause != null) runCatching { rawSock.close() }
        }
        try {
            rawSock.use { sock ->
                sock.soTimeout = 4000
                sock.connect(InetSocketAddress(ip, 443), 2500)
                val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSock = sslFactory.createSocket(sock, sni, 443, true) as SSLSocket
                sslSock.use { s ->
                    s.soTimeout = 4000
                    s.startHandshake()
                    return HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, s.session)
                }
            }
        } finally {
            cancelHook?.dispose()
        }
    }

    private fun sanitizeDomain(raw: String): String {
        val clean = raw.trim()
            .lowercase(Locale.ROOT)
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')
            .filter { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' }
        if (clean.contains("..") || clean.startsWith('.') || clean.endsWith('.')) return ""
        return clean
    }

    private fun isNewerVersion(latest: String, current: String): Boolean {
        val l = latest.trimStart('v', 'V').split('.').mapNotNull { it.toIntOrNull() }
        val c = current.trimStart('v', 'V').split('.').mapNotNull { it.toIntOrNull() }
        val maxLen = maxOf(l.size, c.size)
        for (i in 0 until maxLen) {
            val lv = l.getOrElse(i) { 0 }
            val cv = c.getOrElse(i) { 0 }
            if (lv != cv) return lv > cv
        }
        return false
    }
}
