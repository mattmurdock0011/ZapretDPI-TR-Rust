package tr.zapretdpi.android.engine

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import tr.zapretdpi.android.MainActivity
import tr.zapretdpi.android.ZapretApplication
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.EngineMode
import tr.zapretdpi.android.data.LogBus
import tr.zapretdpi.android.ui.i18n.AppStrings

class ZapretTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val app = application as ZapretApplication
        val state = EngineStateStore.current

        if (state.connectionState == ConnectionState.STOPPING) {
            refreshTile()
            return
        }

        if (state.connectionState == ConnectionState.CONNECTED ||
            state.connectionState == ConnectionState.CONNECTING
        ) {
            val stopAction = {
                val live = EngineStateStore.current
                if (live.connectionState == ConnectionState.CONNECTED ||
                    live.connectionState == ConnectionState.CONNECTING
                ) {
                    val prevState = live.connectionState
                    EngineStateStore.update(this) {
                        it.copy(connectionState = ConnectionState.STOPPING)
                    }
                    runCatching {
                        if (live.activeMode == EngineMode.ROOT_ZAPRET2) {
                            RootZapretService.stop(this)
                        } else {
                            ZapretVpnService.stop(this)
                        }
                    }.onFailure { err ->
                        LogBus.error("Tile", "Quick Settings tile stop failed: ${err.message}")
                        EngineStateStore.update(this) { cur ->
                            if (cur.connectionState == ConnectionState.STOPPING) {
                                cur.copy(connectionState = prevState)
                            } else {
                                cur
                            }
                        }
                    }
                }
                refreshTile()
            }
            if (isLocked) {
                unlockAndRun { stopAction() }
            } else {
                stopAction()
            }
            return
        }

        val mode = app.settingsRepository.current.engineMode
        val startAction = start@{
            val live = EngineStateStore.current
            if (live.connectionState != ConnectionState.DISCONNECTED &&
                live.connectionState != ConnectionState.ERROR
            ) {
                refreshTile()
                return@start
            }
            runCatching {
                if (mode == EngineMode.ROOT_ZAPRET2) {
                    RootZapretService.start(this)
                } else {
                    val prep = VpnService.prepare(this)
                    if (prep == null) {
                        ZapretVpnService.start(this)
                    } else {
                        val open = Intent(this, MainActivity::class.java).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            putExtra("auto_start_vpn", true)
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                            val pi = PendingIntent.getActivity(
                                this,
                                10,
                                open,
                                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                            )
                            startActivityAndCollapse(pi)
                        } else {
                            @Suppress("DEPRECATION")
                            startActivityAndCollapse(open)
                        }
                    }
                }
            }.onFailure { err ->
                LogBus.error("Tile", "Quick Settings tile toggle failed: ${err.message}")
            }
            refreshTile()
        }

        if (isLocked) {
            unlockAndRun { startAction() }
        } else {
            startAction()
        }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val app = application as? ZapretApplication
        val strings = AppStrings.forLanguage(app?.settingsRepository?.current?.language ?: tr.zapretdpi.android.data.AppLanguage.TR)
        val snap = EngineStateStore.current
        tile.state = when (snap.connectionState) {
            ConnectionState.CONNECTED, ConnectionState.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (snap.connectionState) {
                ConnectionState.CONNECTED -> if (snap.activeMode == EngineMode.ROOT_ZAPRET2) {
                    "Root • ${strings.stateConnected}"
                } else {
                    "VPN • ${strings.stateConnected}"
                }
                ConnectionState.CONNECTING -> strings.stateConnecting
                ConnectionState.STOPPING -> strings.stateStopping
                else -> strings.stateDisconnected
            }
        }
        tile.updateTile()
    }
}
