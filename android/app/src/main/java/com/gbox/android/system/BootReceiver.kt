package com.gbox.android.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.gbox.android.storage.DeStorageManager
import com.gbox.android.vpn.GboxVpnService

/**
 * Direct Boot 锁屏前开机自启接收器：
 * 监听 `ACTION_LOCKED_BOOT_COMPLETED`（解锁前即触发）与 `ACTION_BOOT_COMPLETED`，
 * 当开启开机自启且系统已授予 VPN 授权时，从设备加密存储（DE）直接拉起单 VPN 通道。
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_LOCKED_BOOT_COMPLETED &&
            action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        val storage = DeStorageManager(context)
        if (!storage.autoStartEnabled) return
        if (VpnService.prepare(context) == null) {
            GboxVpnService.start(context)
        }
    }
}
