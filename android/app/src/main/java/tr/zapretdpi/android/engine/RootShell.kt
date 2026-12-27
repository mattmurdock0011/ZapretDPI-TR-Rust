package tr.zapretdpi.android.engine

import tr.zapretdpi.android.data.LogBus
import java.io.BufferedReader
import java.io.DataOutputStream
import java.io.InputStreamReader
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
            val outBuf = StringBuilder()
            val errBuf = StringBuilder()

            val tOut = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(proc.inputStream)).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null) {
                            outBuf.append(line).append('\n')
                        }
                    }
                }
            }
            val tErr = Thread {
                runCatching {
                    BufferedReader(InputStreamReader(proc.errorStream)).use { r ->
                        var line: String?
                        while (r.readLine().also { line = it } != null) {
                            errBuf.append(line).append('\n')
                        }
                    }
                }
            }
            tOut.start()
            tErr.start()

            DataOutputStream(proc.outputStream).use { os ->
                for (c in commands) {
                    os.writeBytes(c)
                    os.writeBytes("\n")
                }
                os.writeBytes("exit\n")
                os.flush()
            }

            val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return SuResult(-1, outBuf.toString(), "su command timed out after ${timeoutSec}s")
            }
            tOut.join(1000)
            tErr.join(1000)
            SuResult(proc.exitValue(), outBuf.toString(), errBuf.toString())
        } catch (e: Exception) {
            SuResult(-1, "", e.message ?: "su not available")
        }
    }

    fun probeCapabilities(): RootCapabilities {
        val idRes = exec(listOf("id"), timeoutSec = 5)
        if (!idRes.isSuccess || !idRes.stdout.contains("uid=0")) {
            return RootCapabilities(
                hasRoot = false,
                hasIptables = false,
                hasNfqueue = false,
                detail = "Root erişimi yok (Magisk / KernelSU / APatch algılanmadı)."
            )
        }

        val check = exec(
            listOf(
                "IPT=$(command -v iptables || echo '')",
                "echo IPT=\$IPT",
                "if [ -r /proc/net/ip_tables_targets ]; then grep -i NFQUEUE /proc/net/ip_tables_targets || true; fi",
                "iptables -t mangle -N ZAPRET_PROBE 2>/dev/null || true",
                "if iptables -t mangle -A ZAPRET_PROBE -p tcp --dport 443 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null; then echo NFQ_OK=1; else echo NFQ_OK=0; fi",
                "iptables -t mangle -F ZAPRET_PROBE 2>/dev/null || true",
                "iptables -t mangle -X ZAPRET_PROBE 2>/dev/null || true"
            ),
            timeoutSec = 8
        )

        val hasIpt = check.stdout.contains("IPT=/")
        val hasNfq = check.stdout.contains("NFQ_OK=1") || check.stdout.contains("NFQUEUE")
        val summary = when {
            hasIpt && hasNfq -> "Root + iptables + NFQUEUE hazır"
            hasIpt -> "Root var fakat çekirdekte xt_NFQUEUE eksik. Rootsuz VPN modunu kullanın."
            else -> "Root var fakat iptables bulunamadı"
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
