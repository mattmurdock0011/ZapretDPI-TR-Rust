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
        val noArgLong = setOf("--daemon", "--help", "--version", "--transparent")
        val valueLong = setOf("--ip", "--port", "--pidfile", "--protect-path", "--cache-dump")
        val noArgShort = setOf('D', 'h', 'v', 'E')
        val valueShort = setOf('i', 'p', 'w', 'P', 'y')
        val out = mutableListOf<String>()
        var idx = 0
        while (idx < rawTokens.size) {
            val tok = rawTokens[idx]
            if (tok.startsWith("--")) {
                val base = tok.substringBefore('=')
                val isForbiddenNoArg = noArgLong.any { it.startsWith(base) && base.length >= 4 }
                val isForbiddenVal = valueLong.any { it.startsWith(base) && base.length >= 4 }
                when {
                    isForbiddenNoArg -> idx++
                    isForbiddenVal -> idx += if ('=' in tok) 1 else 2
                    else -> {
                        out.add(tok)
                        idx++
                    }
                }
            } else if (tok.startsWith("-") && tok.length >= 2) {
                // Inspect single or bundled short options accepted by Bionic getopt_long (e.g., -XE, -XP/path, -Xi0.0.0.0)
                val kept = StringBuilder("-")
                var consumeNext = false
                var i = 1
                while (i < tok.length) {
                    val ch = tok[i]
                    if (ch in noArgShort) {
                        i++
                    } else if (ch in valueShort) {
                        // Value is either attached to the rest of this token or in the next token
                        if (i == tok.length - 1) {
                            consumeNext = true
                        }
                        break
                    } else {
                        kept.append(ch)
                        // If this legitimate option takes an argument, preserve the rest of the token verbatim
                        if (ch in setOf('I', 'b', 'c', 'x', 'L', 'm', 'T', 'A', 'u', 'K', 'H', 'j', 'V', 'R', 'M', 's', 'd', 'o', 'f', 't', 'S', 'O', 'l', 'n', 'Q', 'r', 'a', 'e', 'W', 'q', 'Y', 'g')) {
                            kept.append(tok.substring(i + 1))
                            break
                        }
                        i++
                    }
                }
                if (kept.length > 1) {
                    out.add(kept.toString())
                }
                idx += if (consumeNext) 2 else 1
            } else {
                out.add(tok)
                idx++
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

        val strategyUsesHosts = strategyTokens.any {
            it == "-H" || it.startsWith("-H") || it == "--hosts" || it.startsWith("--hosts=")
        }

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
