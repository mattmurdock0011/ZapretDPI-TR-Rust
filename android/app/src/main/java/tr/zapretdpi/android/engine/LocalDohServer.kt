package tr.zapretdpi.android.engine

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.LogBus
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local UDP DNS-over-HTTPS (RFC 8484) proxy on 127.0.0.1:5353.
 * Uses direct-IP DoH endpoints (1.1.1.1 / 8.8.8.8 / 94.140.14.14 / 9.9.9.9) over HTTP/2
 * so there is ZERO bootstrap DNS lookup that an ISP could poison.
 */
class LocalDohServer(
    private val listenPort: Int = DEFAULT_PORT
) {
    private data class CacheEntry(val payload: ByteArray, val expiresAtMs: Long)

    private val running = AtomicBoolean(false)
    private var socket: DatagramSocket? = null
    private var scope: CoroutineScope? = null
    private var listenJob: Job? = null

    private val cache = ConcurrentHashMap<String, CacheEntry>()

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    val isRunning: Boolean get() = running.get()

    fun start(provider: DnsProvider): Boolean {
        stop()
        val primaryUrl = provider.dohUrl ?: return false
        val fallbackUrl = if (provider == DnsProvider.DOH_CLOUDFLARE) {
            DnsProvider.DOH_GOOGLE.dohUrl!!
        } else {
            DnsProvider.DOH_CLOUDFLARE.dohUrl!!
        }

        return try {
            val sock = DatagramSocket(listenPort, InetAddress.getByName("127.0.0.1"))
            sock.soTimeout = 0
            socket = sock
            running.set(true)
            cache.clear()

            val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            scope = newScope

            listenJob = newScope.launch {
                val buf = ByteArray(4096)
                LogBus.info("DoH", "Local DoH DNS proxy listening on 127.0.0.1:$listenPort -> $primaryUrl")
                while (isActive && running.get()) {
                    try {
                        val packet = DatagramPacket(buf, buf.size)
                        sock.receive(packet)
                        val query = packet.data.copyOf(packet.length)
                        val clientAddr = packet.address
                        val clientPort = packet.port

                        launch {
                            handleQuery(sock, query, clientAddr, clientPort, primaryUrl, fallbackUrl)
                        }
                    } catch (e: Exception) {
                        if (!running.get() || sock.isClosed) {
                            break
                        }
                        LogBus.warn("DoH", "Transient UDP receive error: ${e.message}")
                    }
                }
            }
            true
        } catch (e: Exception) {
            LogBus.error("DoH", "Failed to bind 127.0.0.1:$listenPort: ${e.message}")
            stop()
            false
        }
    }

    fun stop() {
        running.set(false)
        runCatching { socket?.close() }
        socket = null
        listenJob?.cancel()
        listenJob = null
        scope?.cancel()
        scope = null
        cache.clear()
    }

    private fun handleQuery(
        sock: DatagramSocket,
        query: ByteArray,
        clientAddr: InetAddress,
        clientPort: Int,
        primaryUrl: String,
        fallbackUrl: String
    ) {
        if (query.size < 12) return
        val txId0 = query[0]
        val txId1 = query[1]
        val cacheKey = extractCacheKey(query)
        val now = System.currentTimeMillis()

        if (cacheKey != null) {
            val cached = cache[cacheKey]
            if (cached != null && cached.expiresAtMs > now) {
                val reply = cached.payload.copyOf()
                reply[0] = txId0
                reply[1] = txId1
                sendUdp(sock, reply, clientAddr, clientPort)
                return
            }
        }

        val response = queryDoh(primaryUrl, query) ?: queryDoh(fallbackUrl, query)
        if (response != null && response.size >= 12) {
            response[0] = txId0
            response[1] = txId1
            val rcode = response[3].toInt() and 0x0F
            // Only cache successful NOERROR responses (never pin transient SERVFAIL/NXDOMAIN)
            if (cacheKey != null && rcode == 0) {
                if (cache.size > 1024) cache.clear()
                cache[cacheKey] = CacheEntry(response.copyOf(), now + CACHE_TTL_MS)
            }
            sendUdp(sock, response, clientAddr, clientPort)
        } else {
            // Return SERVFAIL instead of letting client hang for 5 seconds
            val servfail = buildServFail(query)
            sendUdp(sock, servfail, clientAddr, clientPort)
        }
    }

    private fun queryDoh(url: String, query: ByteArray): ByteArray? {
        return try {
            val req = Request.Builder()
                .url(url)
                .header("Accept", "application/dns-message")
                .post(query.toRequestBody(DNS_MEDIA_TYPE))
                .build()
            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                resp.body?.bytes()
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun sendUdp(sock: DatagramSocket, data: ByteArray, addr: InetAddress, port: Int) {
        runCatching {
            sock.send(DatagramPacket(data, data.size, addr, port))
        }
    }

    private fun buildServFail(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            resp[2] = ((resp[2].toInt() and 0x79) or 0x80).toByte() // QR=1
            resp[3] = ((resp[3].toInt() and 0xF0) or 0x02).toByte() // RCODE=2 (SERVFAIL)
        }
        return resp
    }

    /** Extracts QNAME + QTYPE + QCLASS from the first DNS question for caching. */
    private fun extractCacheKey(query: ByteArray): String? {
        if (query.size < 17) return null
        val qdCount = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
        if (qdCount != 1) return null
        val sb = StringBuilder()
        var idx = 12
        while (idx < query.size) {
            val len = query[idx].toInt() and 0xFF
            if (len == 0) {
                idx++
                break
            }
            if ((len and 0xC0) != 0 || idx + 1 + len > query.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((query[idx + 1 + i].toInt() and 0xFF).toChar().lowercaseChar())
            }
            idx += 1 + len
        }
        if (idx + 4 > query.size) return null
        val qtype = ((query[idx].toInt() and 0xFF) shl 8) or (query[idx + 1].toInt() and 0xFF)
        val qclass = ((query[idx + 2].toInt() and 0xFF) shl 8) or (query[idx + 3].toInt() and 0xFF)
        return "$sb|$qtype|$qclass"
    }

    companion object {
        const val DEFAULT_PORT = 5353
        private const val CACHE_TTL_MS = 120_000L
        private val DNS_MEDIA_TYPE = "application/dns-message".toMediaType()
    }
}
