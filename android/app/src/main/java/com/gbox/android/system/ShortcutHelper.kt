package com.gbox.android.system

import android.content.Context
import android.content.Intent
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.graphics.drawable.Icon
import com.gbox.android.MainActivity
import com.gbox.android.R

object ShortcutHelper {
    fun publishDynamicShortcuts(context: Context, profiles: List<String>, networkNames: List<String>) {
        val sm = context.getSystemService(ShortcutManager::class.java) ?: return
        val list = mutableListOf<ShortcutInfo>()
        for (prof in profiles.take(2)) {
            list += ShortcutInfo.Builder(context, "dyn_profile_$prof")
                .setShortLabel("方案: $prof")
                .setIcon(Icon.createWithResource(context, R.drawable.ic_gbox_tile))
                .setIntent(
                    Intent(context, MainActivity::class.java).apply {
                        action = MainActivity.ACTION_SWITCH_PROFILE
                        putExtra(MainActivity.EXTRA_PROFILE_NAME, prof)
                    },
                )
                .build()
        }
        for (net in networkNames.take(2)) {
            list += ShortcutInfo.Builder(context, "dyn_net_$net")
                .setShortLabel("切换: $net")
                .setIcon(Icon.createWithResource(context, R.drawable.ic_gbox_tile))
                .setIntent(
                    Intent(context, MainActivity::class.java).apply {
                        action = MainActivity.ACTION_TOGGLE_NETWORK
                        putExtra(MainActivity.EXTRA_NETWORK_NAME, net)
                    },
                )
                .build()
        }
        runCatching { sm.dynamicShortcuts = list }
    }
}
