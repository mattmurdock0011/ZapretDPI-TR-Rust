package tr.zapretdpi.android.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import tr.zapretdpi.android.BuildConfig
import tr.zapretdpi.android.data.AppLanguage
import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.BuiltinPresets
import tr.zapretdpi.android.data.DnsDiagnosticReport
import tr.zapretdpi.android.data.DnsDomainResult
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.data.ProfileScanResult
import tr.zapretdpi.android.data.UpdateInfo
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

object DiagnosticsEngine {
    private val TEST_DOMAINS = listOf("updates.discord.com", "discord.gg", "roblox.com")
    private const val TT_POISON_PREFIX = "195.175."
    private const val SCAN_PORT = 1089
    private const val REPO_LATEST_API =
        "https://api.github.com/repos/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"

    private val http = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()

    /**
     * Compares system DNS resolution against direct-IP DoH JSON (1.1.1.1 / 8.8.8.8)
     * to detect Turkish ISP DNS poisoning (195.175.x.x / 0.0.0.0) without false positives when offline.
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

            val sysPoisoned = sysIps.any { it.startsWith(TT_POISON_PREFIX) || it == "0.0.0.0" || it == "127.0.0.1" }
            if (sysPoisoned) poisonedAny = true

            results.add(
                DnsDomainResult(
                    domain = domain,
                    systemIps = sysIps,
                    dohIps = dohIps,
                    elapsedMs = elapsed,
                    isPoisoned = sysPoisoned,
                    error = if (sysIps.isEmpty() && dohIps.isEmpty()) "Çözümlenemedi" else null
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

    /**
     * Tests every built-in Turkish ISP profile against [rawDomain] via an isolated ByeDPI SOCKS5 port,
     * resolving the real IP over direct-IP DoH and sending a genuine TLS ClientHello (checking for ServerHello 0x16).
     */
    suspend fun scanProfiles(
        context: Context,
        rawDomain: String,
        settings: AppSettings,
        lang: AppLanguage,
        onProgress: (ProfileScanResult) -> Unit
    ): List<ProfileScanResult> = withContext(Dispatchers.IO) {
        val domain = sanitizeDomain(rawDomain).ifEmpty { "discord.com" }
        val targetIp = resolveViaDohJson(domain).firstOrNull()
            ?: runCatching { InetAddress.getByName(domain).hostAddress }.getOrNull()

        if (targetIp == null) {
            LogBus.error("Scan", "Could not resolve $domain via DoH or system DNS.")
            return@withContext emptyList()
        }

        if (EngineStateStore.isActive()) {
            LogBus.warn("Scan", "Stopping active VPN/Root session before scanning...")
            when (EngineStateStore.current.activeMode) {
                tr.zapretdpi.android.data.EngineMode.ROOT_ZAPRET2 -> RootZapretService.stop(context)
                tr.zapretdpi.android.data.EngineMode.VPN_ROOTLESS -> ZapretVpnService.stop(context)
                null -> Unit
            }
            withTimeoutOrNull(4500L) {
                EngineStateStore.state.first {
                    it.connectionState == tr.zapretdpi.android.data.ConnectionState.DISCONNECTED ||
                        it.connectionState == tr.zapretdpi.android.data.ConnectionState.ERROR
                }
            }
            delay(200)
        }

        val scanDir = File(context.cacheDir, "scan_tmp").apply { mkdirs() }
        val emptyHost = File(scanDir, "empty_h.txt").apply { writeText("") }
        val emptyExcl = File(scanDir, "empty_e.txt").apply { writeText("") }

        val presets = BuiltinPresets.ALL.filter { !it.isCustom }
        val results = mutableListOf<ProfileScanResult>()

        for (preset in presets) {
            val startMs = System.currentTimeMillis()
            var ok = false
            var detail = ""

            try {
                if (ByeDpiNative.nativeIsRunning()) {
                    ByeDpiNative.nativeStop()
                    delay(200)
                }

                val args = ByeDpiNative.buildArgs(
                    port = SCAN_PORT,
                    settings = settings.copy(enableIpv6 = false),
                    hostlistFile = emptyHost,
                    excludelistFile = emptyExcl,
                    strategyOverride = preset.byedpiArgs
                )
                val t = Thread({ ByeDpiNative.nativeStart(args, 0) }, "byedpi-scan")
                t.start()

                var w = 0
                while (w < 15 && !ByeDpiNative.nativeIsRunning()) {
                    delay(80)
                    w++
                }
                delay(150)

                ok = probeTlsViaSocks5(SCAN_PORT, targetIp, domain)
                detail = if (ok) "TLS ServerHello OK ($targetIp)" else "RST / Zaman aşımı"

                ByeDpiNative.nativeStop()
                t.join(1000)
            } catch (e: Exception) {
                detail = e.message ?: "Hata"
                runCatching { ByeDpiNative.nativeStop() }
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
                UpdateInfo(
                    hasUpdate = isNewerVersion(latest, cur),
                    currentVersion = cur,
                    latestVersion = latest,
                    releaseNotes = json.optString("body", ""),
                    releaseUrl = json.optString(
                        "html_url",
                        "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"
                    )
                )
            }
        }
    }

    private fun resolveViaDohJson(domain: String): List<String> {
        for (url in listOf(
            "https://1.1.1.1/dns-query?name=$domain&type=A",
            "https://8.8.8.8/resolve?name=$domain&type=A"
        )) {
            try {
                val req = Request.Builder()
                    .url(url)
                    .header("Accept", "application/dns-json")
                    .build()
                http.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body?.string() ?: return@use
                    val obj = JSONObject(body)
                    val ans = obj.optJSONArray("Answer") ?: return@use
                    val ips = mutableListOf<String>()
                    for (i in 0 until ans.length()) {
                        val item = ans.getJSONObject(i)
                        if (item.optInt("type") == 1) {
                            val ip = item.optString("data")
                            if (ip.isNotBlank()) ips.add(ip)
                        }
                    }
                    if (ips.isNotEmpty()) return ips
                }
            } catch (_: Exception) {
            }
        }
        return emptyList()
    }

    private fun probeTlsViaSocks5(port: Int, ip: String, sni: String): Boolean {
        Socket().use { sock ->
            sock.soTimeout = 3500
            sock.connect(InetSocketAddress("127.0.0.1", port), 2500)
            val out = sock.getOutputStream()
            val inp = sock.getInputStream()

            // SOCKS5 greeting (no auth)
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greet = ByteArray(2)
            if (inp.read(greet) != 2 || greet[0] != 0x05.toByte() || greet[1] != 0x00.toByte()) {
                return false
            }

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

            val rep = ByteArray(10)
            if (inp.read(rep) < 4 || rep[1] != 0x00.toByte()) return false

            // Send TLS 1.2 ClientHello with target SNI
            out.write(buildTlsClientHello(sni))
            out.flush()

            val tlsHdr = ByteArray(5)
            val n = inp.read(tlsHdr)
            return n >= 5 && tlsHdr[0] == 0x16.toByte()
        }
    }

    private fun buildTlsClientHello(sni: String): ByteArray {
        val sniBytes = sni.toByteArray(Charsets.US_ASCII)
        val sniExtLen = 5 + sniBytes.size
        val extTotalLen = 4 + sniExtLen

        val body = ByteArrayOutputStream()
        body.write(byteArrayOf(0x03, 0x03)) // TLS 1.2
        val rnd = ByteArray(32).also { SecureRandom().nextBytes(it) }
        body.write(rnd)
        body.write(0) // session id len = 0
        // Cipher suites: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 + TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        body.write(byteArrayOf(0x00, 0x04, 0xC0.toByte(), 0x2F, 0xC0.toByte(), 0x2B))
        body.write(byteArrayOf(0x01, 0x00)) // compression null
        body.write((extTotalLen shr 8) and 0xFF)
        body.write(extTotalLen and 0xFF)
        // SNI extension (0x0000)
        body.write(byteArrayOf(0x00, 0x00))
        body.write((sniExtLen shr 8) and 0xFF)
        body.write(sniExtLen and 0xFF)
        val listLen = 3 + sniBytes.size
        body.write((listLen shr 8) and 0xFF)
        body.write(listLen and 0xFF)
        body.write(0x00) // host_name
        body.write((sniBytes.size shr 8) and 0xFF)
        body.write(sniBytes.size and 0xFF)
        body.write(sniBytes)

        val hsBody = body.toByteArray()
        val hsLen = hsBody.size
        val recLen = 4 + hsLen

        val pkt = ByteArrayOutputStream()
        pkt.write(byteArrayOf(0x16, 0x03, 0x01))
        pkt.write((recLen shr 8) and 0xFF)
        pkt.write(recLen and 0xFF)
        pkt.write(0x01) // ClientHello
        pkt.write((hsLen shr 16) and 0xFF)
        pkt.write((hsLen shr 8) and 0xFF)
        pkt.write(hsLen and 0xFF)
        pkt.write(hsBody)
        return pkt.toByteArray()
    }

    private fun sanitizeDomain(raw: String): String {
        return raw.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .filter { it.isLetterOrDigit() || it == '.' || it == '-' }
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
