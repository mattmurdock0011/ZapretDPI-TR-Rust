package tr.zapretdpi.android.engine

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import tr.zapretdpi.android.MainActivity
import tr.zapretdpi.android.ZapretApplication
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.EngineMode

class ZapretTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val app = application as ZapretApplication
        val state = EngineStateStore.current

        if (state.connectionState == ConnectionState.CONNECTED ||
            state.connectionState == ConnectionState.CONNECTING
        ) {
            if (state.activeMode == EngineMode.ROOT_ZAPRET2) {
                RootZapretService.stop(this)
            } else {
                ZapretVpnService.stop(this)
            }
        } else {
            val mode = app.settingsRepository.current.engineMode
            if (mode == EngineMode.ROOT_ZAPRET2) {
                RootZapretService.start(this)
            } else {
                val prep = VpnService.prepare(this)
                if (prep == null) {
                    ZapretVpnService.start(this)
                } else {
                    // Need user VPN consent dialog via MainActivity
                    val open = Intent(this, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        putExtra("auto_start_vpn", true)
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        val pi = android.app.PendingIntent.getActivity(
                            this,
                            10,
                            open,
                            android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                        )
                        startActivityAndCollapse(pi)
                    } else {
                        @Suppress("DEPRECATION")
                        startActivityAndCollapse(open)
                    }
                }
            }
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val snap = EngineStateStore.current
        tile.state = when (snap.connectionState) {
            ConnectionState.CONNECTED, ConnectionState.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (snap.connectionState) {
                ConnectionState.CONNECTED -> if (snap.activeMode == EngineMode.ROOT_ZAPRET2) "Root Aktif" else "VPN Aktif"
                ConnectionState.CONNECTING -> "Bağlanıyor..."
                else -> "Kapalı"
            }
        }
        tile.updateTile()
    }
}
