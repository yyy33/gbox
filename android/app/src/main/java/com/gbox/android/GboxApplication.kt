package com.gbox.android

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import com.gbox.android.nativebridge.GboxCallback
import com.gbox.android.nativebridge.GboxNative
import com.gbox.android.storage.DeStorageManager

class GboxApplication : Application() {
    lateinit var storage: DeStorageManager
        private set
    lateinit var callback: GboxCallback
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        storage = DeStorageManager(this)
        callback = GboxCallback(this)

        GboxNative.ensureLoaded()
        GboxNative.nativeInit(
            storage.configDir.absolutePath,
            storage.cacheDir.absolutePath,
            callback,
        )
        storage.ensureInitialized()

        val pkgFilter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                callback.invalidatePackageCache()
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(receiver, pkgFilter, RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(receiver, pkgFilter)
        }
    }

    companion object {
        @Volatile
        lateinit var instance: GboxApplication
            private set
    }
}
