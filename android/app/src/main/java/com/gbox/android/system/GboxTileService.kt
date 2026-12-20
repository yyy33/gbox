package com.gbox.android.system

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.gbox.android.MainActivity
import com.gbox.android.vpn.GboxVpnService
import com.gbox.android.vpn.VpnState

class GboxTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val running = GboxVpnService.status.value.state == VpnState.RUNNING ||
            GboxVpnService.status.value.state == VpnState.RECONNECTING
        if (running) {
            GboxVpnService.stop(this)
            syncTile(Tile.STATE_INACTIVE, "未运行")
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            val activityIntent = Intent(this, MainActivity::class.java).apply {
                action = MainActivity.ACTION_REQUEST_VPN_AND_START
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            @Suppress("DEPRECATION")
            startActivityAndCollapse(activityIntent)
            return
        }

        GboxVpnService.start(this)
        syncTile(Tile.STATE_ACTIVE, "运行中")
    }

    private fun syncTile(
        forcedState: Int? = null,
        forcedSubtitle: String? = null,
    ) {
        val tile = qsTile ?: return
        val status = GboxVpnService.status.value
        val active = status.state == VpnState.RUNNING || status.state == VpnState.RECONNECTING
        tile.state = forcedState ?: if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Gbox"
        tile.subtitle = forcedSubtitle ?: when (status.state) {
            VpnState.RUNNING -> "运行中"
            VpnState.RECONNECTING -> "重连中"
            VpnState.STARTING -> "启动中"
            VpnState.ERROR -> "异常"
            VpnState.STOPPED -> "未运行"
        }
        tile.updateTile()
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, GboxTileService::class.java))
            }
        }
    }
}
