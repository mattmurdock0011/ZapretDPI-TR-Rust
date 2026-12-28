package tr.zapretdpi.android.engine

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlin.coroutines.coroutineContext
import okhttp3.Dispatcher
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import tr.zapretdpi.android.data.DnsProvider
import tr.zapretdpi.android.data.LogBus
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Local UDP + TCP DNS-over-HTTPS (RFC 8484) proxy bound to an ephemeral loopback port (127.0.0.1:0).
 * - Avoids port 5353 mDNS collisions.
 * - Supports both UDP and RFC 1035 TCP DNS (TC=1 / >512B responses).
 * - Uses singleflight deduplication, bounded concurrency, RR TTL caching, and direct-IP DoH endpoints.
 */
class LocalDohServer {
    private data class CacheEntry(val payload: ByteArray, val expiresAtMs: Long)

    private val running = AtomicBoolean(false)
    private var udpSocket: DatagramSocket? = null
    private var tcpSocket: ServerSocket? = null
    private var scope: CoroutineScope? = null
    private var udpJob: Job? = null
    private var tcpJob: Job? = null

    @Volatile
    var boundPort: Int = 0
        private set

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val inflight = ConcurrentHashMap<String, CompletableDeferred<ByteArray?>>()
    private val activeTcpClients = ConcurrentHashMap.newKeySet<Socket>()
    private val lastErrorLogMs = AtomicLong(0L)

    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .dispatcher(Dispatcher().apply {
            maxRequests = 64
            maxRequestsPerHost = 32
        })
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .retryOnConnectionFailure(true)
        .build()

    val isRunning: Boolean get() = running.get()

    /**
     * Starts local UDP + TCP DoH proxy on a free loopback port.
     * When [filterAaaa] is true (e.g., Root mode with IPv6 disabled), AAAA queries receive
     * a clean empty NOERROR (NODATA) response so apps don't bypass IPv4-only DPI over raw IPv6.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    fun start(provider: DnsProvider, filterAaaa: Boolean = false): Boolean {
        stop()
        val primaryUrl = provider.dohUrl ?: return false
        val fallbackUrl = if (provider == DnsProvider.DOH_CLOUDFLARE) {
            DnsProvider.DOH_GOOGLE.dohUrl!!
        } else {
            DnsProvider.DOH_CLOUDFLARE.dohUrl!!
        }

        return try {
            val loopback = InetAddress.getByName("127.0.0.1")
            // Bind TCP first on ephemeral port 0, then bind UDP on the exact same port (retries if UDP port happens to be busy)
            var tcpSrv: ServerSocket? = null
            var udpSrv: DatagramSocket? = null
            for (attempt in 0 until 8) {
                val candTcp = ServerSocket(0, 32, loopback)
                val port = candTcp.localPort
                val candUdp = runCatching { DatagramSocket(port, loopback) }.getOrNull()
                if (candUdp != null) {
                    tcpSrv = candTcp
                    udpSrv = candUdp
                    break
                } else {
                    runCatching { candTcp.close() }
                }
            }
            val uSock = udpSrv ?: DatagramSocket(0, loopback)
            val port = uSock.localPort
            uSock.soTimeout = 0
            udpSocket = uSock
            tcpSocket = tcpSrv
            boundPort = port
            running.set(true)
            cache.clear()
            inflight.clear()
            val sessionConcurrency = Semaphore(64)
            val udpInflightGate = Semaphore(128)

            val newScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            scope = newScope

            udpJob = newScope.launch {
                val buf = ByteArray(4096)
                LogBus.info(
                    "DoH",
                    "Local DoH proxy listening on 127.0.0.1:$port (UDP${if (tcpSrv != null) "+TCP" else ""}) -> $primaryUrl"
                )
                while (isActive && running.get()) {
                    try {
                        val packet = DatagramPacket(buf, buf.size)
                        uSock.receive(packet)
                        if (!udpInflightGate.tryAcquire()) {
                            logRateLimited("UDP DoH queue saturated; dropping excess query")
                            continue
                        }
                        val query = packet.data.copyOf(packet.length)
                        val clientAddr = packet.address
                        val clientPort = packet.port

                        try {
                            launch(start = CoroutineStart.ATOMIC) {
                                try {
                                    sessionConcurrency.withPermit {
                                        val resp = resolveQuery(query, primaryUrl, fallbackUrl, filterAaaa)
                                        sendUdp(uSock, resp, clientAddr, clientPort)
                                    }
                                } finally {
                                    udpInflightGate.release()
                                }
                            }
                        } catch (e: Throwable) {
                            udpInflightGate.release()
                            throw e
                        }
                    } catch (e: Exception) {
                        if (!running.get() || uSock.isClosed) break
                        logRateLimited("Transient UDP receive error: ${e.message}")
                    }
                }
            }

            if (tcpSrv != null) {
                val tcpClientLimit = Semaphore(16)
                tcpJob = newScope.launch {
                    while (isActive && running.get()) {
                        try {
                            val client = tcpSrv.accept()
                            if (!running.get() || !tcpClientLimit.tryAcquire()) {
                                runCatching { client.close() }
                                continue
                            }
                            activeTcpClients.add(client)
                            if (!running.get()) {
                                activeTcpClients.remove(client)
                                runCatching { client.close() }
                                tcpClientLimit.release()
                                break
                            }
                            try {
                                launch(start = CoroutineStart.ATOMIC) {
                                    try {
                                        handleTcpClient(client, primaryUrl, fallbackUrl, filterAaaa, sessionConcurrency)
                                    } finally {
                                        activeTcpClients.remove(client)
                                        runCatching { client.close() }
                                        tcpClientLimit.release()
                                    }
                                }
                            } catch (e: Throwable) {
                                activeTcpClients.remove(client)
                                runCatching { client.close() }
                                tcpClientLimit.release()
                                throw e
                            }
                        } catch (e: Exception) {
                            if (!running.get() || tcpSrv.isClosed) break
                            logRateLimited("Transient TCP accept error: ${e.message}")
                        }
                    }
                }
            }
            true
        } catch (e: Exception) {
            LogBus.error("DoH", "Failed to bind local DoH proxy: ${e.message}")
            stop()
            false
        }
    }

    /** Evicts stale HTTP/2 sockets & cached ISP/CDN answers after a Wi-Fi <-> Cellular switch. */
    fun onNetworkChanged() {
        cache.clear()
        runCatching { httpClient.connectionPool.evictAll() }
    }

    fun stop() {
        running.set(false)
        boundPort = 0
        runCatching { udpSocket?.close() }
        udpSocket = null
        runCatching { tcpSocket?.close() }
        tcpSocket = null
        activeTcpClients.forEach { runCatching { it.close() } }
        activeTcpClients.clear()
        udpJob?.cancel()
        udpJob = null
        tcpJob?.cancel()
        tcpJob = null
        scope?.cancel()
        scope = null
        cache.clear()
        inflight.values.forEach { it.complete(null) }
        inflight.clear()
        runCatching { httpClient.dispatcher.cancelAll() }
        runCatching { httpClient.connectionPool.evictAll() }
    }

    /** Releases OkHttp threads permanently when the hosting Service is destroyed. */
    fun destroy() {
        stop()
        runCatching { httpClient.dispatcher.executorService.shutdown() }
    }

    private suspend fun handleTcpClient(
        client: Socket,
        primaryUrl: String,
        fallbackUrl: String,
        filterAaaa: Boolean,
        sessionConcurrency: Semaphore
    ) {
        client.use { sock ->
            runCatching {
                sock.soTimeout = 5000
                val inp = DataInputStream(sock.getInputStream())
                val out = DataOutputStream(sock.getOutputStream())
                // RFC 7766: support multiple sequential DNS queries over a persistent TCP connection until EOF
                while (coroutineContext.isActive && running.get()) {
                    val len = try {
                        inp.readUnsignedShort()
                    } catch (_: java.io.EOFException) {
                        break
                    }
                    if (len !in 12..8192) break
                    val query = ByteArray(len)
                    inp.readFully(query)
                    // Acquire semaphore permit per query (never across idle 5s TCP keep-alive wait)
                    val resp = sessionConcurrency.withPermit {
                        resolveQuery(query, primaryUrl, fallbackUrl, filterAaaa)
                    }
                    out.writeShort(resp.size)
                    out.write(resp)
                    out.flush()
                }
            }
        }
    }

    private suspend fun resolveQuery(
        query: ByteArray,
        primaryUrl: String,
        fallbackUrl: String,
        filterAaaa: Boolean
    ): ByteArray {
        if (query.size < 12) return buildServFail(query)
        val txId0 = query[0]
        val txId1 = query[1]
        val parsed = parseQuestion(query)

        if (filterAaaa && parsed != null && parsed.qtype == 28) {
            return buildEmptyNoData(query, parsed.questionEnd)
        }

        val cacheKey = parsed?.cacheKey
        val now = System.currentTimeMillis()
        if (cacheKey != null) {
            val cached = cache[cacheKey]
            if (cached != null && cached.expiresAtMs > now) {
                return cached.payload.copyOf().apply {
                    this[0] = txId0
                    this[1] = txId1
                }
            }
        }

        // Singleflight deduplication: coalesce concurrent lookups for the same QNAME|QTYPE|QCLASS
        val response: ByteArray? = if (cacheKey != null) {
            val mine = CompletableDeferred<ByteArray?>()
            val existing = inflight.putIfAbsent(cacheKey, mine)
            if (existing != null) {
                existing.await()?.copyOf()
            } else {
                var res: ByteArray? = null
                try {
                    res = queryDoh(primaryUrl, query)
                        ?: if (coroutineContext.isActive && running.get()) queryDoh(fallbackUrl, query) else null
                    res
                } finally {
                    // Always complete deferred in finally so CancellationException never hangs awaiting followers
                    mine.complete(res)
                    inflight.remove(cacheKey, mine)
                }
            }
        } else {
            queryDoh(primaryUrl, query)
                ?: if (coroutineContext.isActive && running.get()) queryDoh(fallbackUrl, query) else null
        }

        if (response != null && response.size >= 12) {
            response[0] = txId0
            response[1] = txId1
            val rcode = response[3].toInt() and 0x0F
            if (cacheKey != null && rcode == 0) {
                if (cache.size > 1024) {
                    cache.entries.removeIf { it.value.expiresAtMs <= now }
                    if (cache.size > 1024) cache.clear()
                }
                val ttlMs = extractMinTtlMs(response)
                if (ttlMs > 0L) {
                    cache[cacheKey] = CacheEntry(response.copyOf(), now + ttlMs)
                }
            }
            return response
        }

        if (coroutineContext.isActive && running.get()) {
            logRateLimited("Both DoH upstreams failed for ${parsed?.qname ?: "query"}")
        }
        return buildServFail(query)
    }

    private suspend fun queryDoh(url: String, query: ByteArray): ByteArray? {
        if (!coroutineContext.isActive || !running.get()) return null
        val req = Request.Builder()
            .url(url)
            .header("Accept", "application/dns-message")
            .post(query.toRequestBody(DNS_MEDIA_TYPE))
            .build()
        val call = httpClient.newCall(req)
        val cancelHook = coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause != null) call.cancel()
        }
        return try {
            if (!coroutineContext.isActive || !running.get()) {
                call.cancel()
                return null
            }
            call.execute().use { resp ->
                if (!resp.isSuccessful) return null
                resp.body?.bytes()
            }
        } catch (_: Exception) {
            null
        } finally {
            cancelHook?.dispose()
        }
    }

    private fun sendUdp(sock: DatagramSocket, data: ByteArray, addr: InetAddress, port: Int) {
        runCatching {
            sock.send(DatagramPacket(data, data.size, addr, port))
        }
    }

    private fun logRateLimited(msg: String) {
        val now = System.currentTimeMillis()
        val prev = lastErrorLogMs.get()
        if (now - prev >= 15_000L && lastErrorLogMs.compareAndSet(prev, now)) {
            LogBus.warn("DoH", msg)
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

    private fun buildEmptyNoData(query: ByteArray, questionEnd: Int): ByteArray {
        // Truncate right after Question section so EDNS0 OPT additional bytes are never left behind with ARCOUNT=0
        val end = questionEnd.coerceIn(12, query.size)
        val resp = query.copyOf(end)
        if (resp.size >= 12) {
            resp[2] = ((resp[2].toInt() and 0x79) or 0x80).toByte() // QR=1, AA=0, TC=0, preserve OPCODE & RD
            resp[3] = 0x80.toByte() // RA=1, Z=0, AD=0, CD=0, RCODE=0 (NOERROR)
            resp[6] = 0; resp[7] = 0 // ANCOUNT = 0
            resp[8] = 0; resp[9] = 0 // NSCOUNT = 0
            resp[10] = 0; resp[11] = 0 // ARCOUNT = 0
        }
        return resp
    }

    private data class DnsQuestion(
        val qname: String,
        val qtype: Int,
        val cacheKey: String,
        val questionEnd: Int
    )

    private fun parseQuestion(query: ByteArray): DnsQuestion? {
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
        val name = sb.toString()
        return DnsQuestion(name, qtype, "$name|$qtype|$qclass", idx + 4)
    }

    /** Parses the minimum Answer RR TTL from a DNS response (clamped to 15s..300s). */
    private fun extractMinTtlMs(resp: ByteArray): Long {
        if (resp.size < 12) return DEFAULT_CACHE_TTL_MS
        val qdCount = ((resp[4].toInt() and 0xFF) shl 8) or (resp[5].toInt() and 0xFF)
        val anCount = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        if (anCount <= 0) return MIN_CACHE_TTL_MS

        var idx = 12
        // Skip questions
        for (q in 0 until qdCount) {
            idx = skipName(resp, idx)
            if (idx < 0 || idx + 4 > resp.size) return DEFAULT_CACHE_TTL_MS
            idx += 4
        }

        var minTtlSec = Long.MAX_VALUE
        var sawZeroTtl = false
        for (a in 0 until anCount) {
            idx = skipName(resp, idx)
            if (idx < 0 || idx + 10 > resp.size) break
            val ttl = ((resp[idx + 4].toLong() and 0xFF) shl 24) or
                ((resp[idx + 5].toLong() and 0xFF) shl 16) or
                ((resp[idx + 6].toLong() and 0xFF) shl 8) or
                (resp[idx + 7].toLong() and 0xFF)
            val rdLen = ((resp[idx + 8].toInt() and 0xFF) shl 8) or (resp[idx + 9].toInt() and 0xFF)
            if (ttl == 0L) {
                sawZeroTtl = true
            } else if (ttl in 1..minTtlSec) {
                minTtlSec = ttl
            }
            idx += 10 + rdLen
            if (idx > resp.size) break
        }
        return when {
            sawZeroTtl -> 0L
            minTtlSec == Long.MAX_VALUE -> DEFAULT_CACHE_TTL_MS
            else -> (minTtlSec * 1000L).coerceIn(MIN_CACHE_TTL_MS, MAX_CACHE_TTL_MS)
        }
    }

    private fun skipName(pkt: ByteArray, start: Int): Int {
        var idx = start
        while (idx < pkt.size) {
            val len = pkt[idx].toInt() and 0xFF
            if (len == 0) return idx + 1
            if ((len and 0xC0) == 0xC0) return idx + 2
            idx += 1 + len
        }
        return -1
    }

    companion object {
        private const val MIN_CACHE_TTL_MS = 15_000L
        private const val DEFAULT_CACHE_TTL_MS = 60_000L
        private const val MAX_CACHE_TTL_MS = 300_000L
        private val DNS_MEDIA_TYPE = "application/dns-message".toMediaType()
    }
}
