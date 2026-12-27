package tr.zapretdpi.android.engine

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import tr.zapretdpi.android.ZapretApplication
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogBus

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != Intent.ACTION_LOCKED_BOOT_COMPLETED
        ) return

        val app = context.applicationContext as? ZapretApplication ?: return
        val settings = app.settingsRepository.current
        if (!settings.autoStartOnBoot) return

        LogBus.info("Boot", "Auto-start triggered (mode=${settings.engineMode})")
        runCatching {
            if (settings.engineMode == EngineMode.ROOT_ZAPRET2) {
                RootZapretService.start(context)
            } else if (VpnService.prepare(context) == null) {
                ZapretVpnService.start(context)
            }
        }.onFailure { err ->
            LogBus.warn("Boot", "Boot auto-start deferred by system: ${err.message}")
        }
    }
}
