package tr.zapretdpi.android.engine

import tr.zapretdpi.android.data.AppSettings
import tr.zapretdpi.android.data.FilterMode
import java.io.File

object ByeDpiNative {
    init {
        System.loadLibrary("byedpi")
    }

    external fun nativePrepareStart(): Long
    external fun nativeStart(generation: Long, args: Array<String>, dnsRedirectPort: Int): Int
    external fun nativeStop()
    external fun nativeIsRunning(): Boolean
    external fun nativeIsBusy(): Boolean

    /** Splits shell-style arguments respecting single and double quotes. */
    fun splitArgs(raw: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var inDouble = false
        var inSingle = false
        var hasToken = false

        for (ch in raw.trim()) {
            when {
                ch == '"' && !inSingle -> {
                    inDouble = !inDouble
                    hasToken = true
                }
                ch == '\'' && !inDouble -> {
                    inSingle = !inSingle
                    hasToken = true
                }
                ch.isWhitespace() && !inDouble && !inSingle -> {
                    if (hasToken) {
                        out.add(cur.toString())
                        cur.setLength(0)
                        hasToken = false
                    }
                }
                else -> {
                    cur.append(ch)
                    hasToken = true
                }
            }
        }
        if (hasToken) out.add(cur.toString())
        return out
    }

    /**
     * Strips dangerous/conflicting flags from user-supplied ByeDPI arguments so pasted desktop commands
     * cannot daemonize/kill the ART process (-D), override bind ip/port (-i/-p), or exit early (-h/-v).
     */
    fun sanitizeUserTokens(rawTokens: List<String>): List<String> {
        val noArgFlags = setOf("-D", "--daemon", "-h", "--help", "-v", "--version", "-E", "--transparent")
        val valueFlags = setOf(
            "-i", "--ip", "-p", "--port", "-w", "--pidfile",
            "-P", "--protect-path", "-y", "--cache-dump"
        )
        val out = mutableListOf<String>()
        var idx = 0
        while (idx < rawTokens.size) {
            val tok = rawTokens[idx]
            when {
                tok in noArgFlags -> idx++
                tok in valueFlags -> idx += 2
                valueFlags.any { tok.startsWith("$it=") } -> idx++
                tok.startsWith("-i") && tok.length > 2 -> idx++
                tok.startsWith("-p") && tok.length > 2 && tok[2].isDigit() -> idx++
                tok.startsWith("-w") && tok.length > 2 -> idx++
                tok.startsWith("-P") && tok.length > 2 -> idx++
                tok.startsWith("-y") && tok.length > 2 -> idx++
                else -> {
                    out.add(tok)
                    idx++
                }
            }
        }
        return out
    }

    /**
     * Builds valid ByeDPI v0.17.3 arguments bound to 127.0.0.1:<port>,
     * honoring FilterMode (ALL / HOSTLIST / EXCLUDE) using ByeDPI's --hosts / --ipset / --auto=none groups.
     */
    fun buildArgs(
        port: Int,
        settings: AppSettings,
        hostlistFile: File,
        excludelistFile: File,
        ipsetExcludeFile: File? = null,
        strategyOverride: String? = null
    ): Array<String> {
        val strategyTokens = sanitizeUserTokens(splitArgs(strategyOverride ?: settings.effectiveByeDpiArgs()))
        val args = mutableListOf<String>()

        args.add("-i")
        args.add("127.0.0.1")
        args.add("-p")
        args.add(port.toString())
        args.add("-c")
        args.add("512")

        if (!settings.enableIpv6) {
            args.add("-X")
        }

        val strategyUsesHosts = strategyTokens.any { it == "-H" || it == "--hosts" || it.startsWith("--hosts=") }

        if (!strategyUsesHosts && strategyOverride == null) {
            // Always keep direct-IP DoH endpoints (both TCP and UDP/QUIC) excluded from DPI desync via ipset (-j)
            if (ipsetExcludeFile != null && ipsetExcludeFile.exists() && ipsetExcludeFile.length() > 0) {
                args.add("-j")
                args.add(ipsetExcludeFile.absolutePath)
                args.add("-A")
                args.add("none")
            }

            when (settings.filterMode) {
                FilterMode.EXCLUDE -> {
                    if (excludelistFile.exists() && excludelistFile.length() > 0) {
                        // Restrict exclude group to TCP TLS/HTTP (-K t,h) so UDP/QUIC/Discord desync (-a) still runs in group 1
                        args.add("-K")
                        args.add("t,h")
                        args.add("-H")
                        args.add(excludelistFile.absolutePath)
                        args.add("-A")
                        args.add("none")
                    }
                    args.addAll(strategyTokens)
                }
                FilterMode.HOSTLIST -> {
                    if (hostlistFile.exists() && hostlistFile.length() > 0) {
                        // Disable IP-level group cache in HOSTLIST mode so shared CDN IPs (e.g. Cloudflare)
                        // don't suppress hostlist matching after a non-hostlist domain on the same IP.
                        val strategySetsCacheTtl = strategyTokens.any {
                            it == "-u" || it == "--cache-ttl" || it.startsWith("--cache-ttl=")
                        }
                        if (!strategySetsCacheTtl) {
                            args.add("-u")
                            args.add("0")
                        }
                        args.add("-H")
                        args.add(hostlistFile.absolutePath)
                        args.addAll(strategyTokens)
                        args.add("-A")
                        args.add("none")
                    } else {
                        args.addAll(strategyTokens)
                    }
                }
                FilterMode.ALL -> {
                    args.addAll(strategyTokens)
                }
            }
        } else {
            args.addAll(strategyTokens)
        }

        return args.toTypedArray()
    }
}
