package tr.zapretdpi.android.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import tr.zapretdpi.android.MainActivity
import tr.zapretdpi.android.R
import tr.zapretdpi.android.ZapretApplication
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.ui.i18n.AppStrings

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return

        val app = context.applicationContext as? ZapretApplication ?: return
        val settings = app.settingsRepository.current
        if (!settings.autoStartOnBoot) return

        LogBus.info("Boot", "Auto-start triggered (mode=${settings.engineMode})")
        runCatching {
            if (settings.engineMode == EngineMode.ROOT_ZAPRET2) {
                RootZapretService.start(context)
            } else if (VpnService.prepare(context) == null) {
                ZapretVpnService.start(context)
            } else {
                postTapToConnectNotification(context, settings.language)
            }
        }.onFailure { err ->
            LogBus.warn("Boot", "Boot auto-start deferred by system: ${err.message}")
            postTapToConnectNotification(context, settings.language)
        }
    }

    private fun postTapToConnectNotification(context: Context, lang: tr.zapretdpi.android.data.AppLanguage) {
        runCatching {
            val strings = AppStrings.forLanguage(lang)
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val ch = NotificationChannel(
                    "zapret_boot_prompt",
                    "ZapretDPI-TR",
                    NotificationManager.IMPORTANCE_DEFAULT
                )
                nm.createNotificationChannel(ch)
            }
            val open = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra("auto_start_vpn", true)
            }
            val pi = PendingIntent.getActivity(
                context,
                21,
                open,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val notif = NotificationCompat.Builder(context, "zapret_boot_prompt")
                .setSmallIcon(R.drawable.ic_tile_shield)
                .setContentTitle(strings.appTitle)
                .setContentText(strings.actionConnect)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build()
            nm.notify(1099, notif)
        }
    }
}
