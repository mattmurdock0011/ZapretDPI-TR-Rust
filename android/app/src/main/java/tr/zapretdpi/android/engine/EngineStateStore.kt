package tr.zapretdpi.android.engine

import android.content.ComponentName
import android.content.Context
import android.service.quicksettings.TileService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import tr.zapretdpi.android.data.ConnectionState
import tr.zapretdpi.android.data.RuntimeSnapshot

object EngineStateStore {
    private val _state = MutableStateFlow(RuntimeSnapshot())
    val state: StateFlow<RuntimeSnapshot> = _state.asStateFlow()

    val current: RuntimeSnapshot get() = _state.value
    val hasObservers: Boolean get() = _state.subscriptionCount.value > 0

    fun update(context: Context? = null, transform: (RuntimeSnapshot) -> RuntimeSnapshot) {
        val prevConn = _state.value.connectionState
        _state.update(transform)
        val nextConn = _state.value.connectionState
        if (context != null && prevConn != nextConn) {
            runCatching {
                TileService.requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, ZapretTileService::class.java)
                )
            }
        }
    }

    fun isActive(): Boolean {
        val s = _state.value.connectionState
        return s == ConnectionState.CONNECTED || s == ConnectionState.CONNECTING
    }

    fun isBusy(): Boolean {
        val s = _state.value.connectionState
        return s == ConnectionState.CONNECTED ||
            s == ConnectionState.CONNECTING ||
            s == ConnectionState.STOPPING
    }
}
