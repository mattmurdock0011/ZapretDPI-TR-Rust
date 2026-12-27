package tr.zapretdpi.android.engine

import tr.zapretdpi.android.data.LogBus
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.concurrent.TimeUnit

data class SuResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String
) {
    val isSuccess: Boolean get() = exitCode == 0
    val combined: String get() = listOf(stdout.trim(), stderr.trim()).filter { it.isNotEmpty() }.joinToString("\n")
}

data class RootCapabilities(
    val hasRoot: Boolean,
    val hasIptables: Boolean,
    val hasNfqueue: Boolean,
    val detail: String
)

object RootShell {
    fun exec(commands: List<String>, timeoutSec: Long = 15): SuResult {
        return try {
            val proc = ProcessBuilder("su").start()
            val outBuf = StringBuffer()
            val errBuf = StringBuffer()

            val tOut = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null) {
                            outBuf.append(line).append('\n')
                        }
                    }
                }
            }
            val tErr = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(proc.errorStream, Charsets.UTF_8)).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null) {
                            errBuf.append(line).append('\n')
                        }
                    }
                }
            }
            tOut.start()
            tErr.start()

            // Always encode UTF-8 cleanly (DataOutputStream.writeBytes corrupts non-ASCII chars)
            OutputStreamWriter(proc.outputStream, Charsets.UTF_8).use { writer ->
                for (c in commands) {
                    writer.write(c)
                    writer.write("\n")
                }
                writer.write("exit\n")
                writer.flush()
            }

            val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                runCatching { tOut.join(250) }
                runCatching { tErr.join(250) }
                return SuResult(-1, outBuf.toString(), "su command timed out after ${timeoutSec}s")
            }
            tOut.join(1000)
            tErr.join(1000)
            SuResult(proc.exitValue(), outBuf.toString(), errBuf.toString())
        } catch (e: Exception) {
            SuResult(-1, "", e.message ?: "su not available")
        }
    }

    /** Single-invocation root + iptables + xt_NFQUEUE capability probe (avoids double Superuser prompts). */
    fun probeCapabilities(): RootCapabilities {
        val check = exec(
            listOf(
                "UID_OUT=$(id 2>/dev/null || echo '')",
                "echo UID_OUT=\$UID_OUT",
                "IPT=$(command -v iptables || echo '')",
                "echo IPT=\$IPT",
                "if [ -r /proc/net/ip_tables_targets ]; then grep -i NFQUEUE /proc/net/ip_tables_targets || true; fi",
                "PCHAIN=ZAPRET_PROBE_\$\$",
                "iptables -w 5 -t mangle -N \"\$PCHAIN\" 2>/dev/null || true",
                "if iptables -w 5 -t mangle -A \"\$PCHAIN\" -p tcp --dport 443 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null; then echo NFQ_OK=1; else echo NFQ_OK=0; fi",
                "iptables -w 5 -t mangle -F \"\$PCHAIN\" 2>/dev/null || true",
                "iptables -w 5 -t mangle -X \"\$PCHAIN\" 2>/dev/null || true"
            ),
            timeoutSec = 8
        )

        if (!check.stdout.contains("uid=0")) {
            return RootCapabilities(
                hasRoot = false,
                hasIptables = false,
                hasNfqueue = false,
                detail = "NO_ROOT"
            )
        }

        val hasIpt = check.stdout.contains("IPT=/")
        val hasNfq = check.stdout.contains("NFQ_OK=1") || check.stdout.contains("NFQUEUE")
        val summary = when {
            hasIpt && hasNfq -> "OK"
            hasIpt -> "NO_NFQUEUE"
            else -> "NO_IPTABLES"
        }
        LogBus.info("Root", "Probe: hasRoot=true, iptables=$hasIpt, nfqueue=$hasNfq")
        return RootCapabilities(
            hasRoot = true,
            hasIptables = hasIpt,
            hasNfqueue = hasNfq,
            detail = summary
        )
    }
}
