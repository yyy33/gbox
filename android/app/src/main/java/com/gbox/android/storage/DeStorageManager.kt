package com.gbox.android.storage

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import com.gbox.android.data.strOrNull
import com.gbox.android.nativebridge.GboxNative
import java.io.File
import kotlinx.serialization.json.put

enum class ThemeMode(val wireValue: String, val label: String) {
    SYSTEM("system", "跟随系统"),
    LIGHT("light", "浅色"),
    DARK("dark", "深色");

    companion object {
        fun fromWire(value: String?): ThemeMode =
            entries.firstOrNull { it.wireValue == value } ?: SYSTEM
    }
}

/**
 * Direct Boot 设备加密存储（DE）管理器：
 * 仅存放锁屏前冷启动所需的最小运行配置与密钥（`gbox.toml`、`node.key`、`*.root.json`、`governance/`）
 * 以及轻量偏好设置；订阅与规则集缓存放入 `cacheDir`。
 */
class DeStorageManager(context: Context) {
    private val deContext: Context = context.createDeviceProtectedStorageContext()
    val configDir: File = File(deContext.filesDir, "gbox")
    val cacheDir: File = File(deContext.cacheDir, "gbox")
    val configFile: File = File(configDir, "gbox.toml")

    private val prefs: SharedPreferences =
        deContext.getSharedPreferences("gbox_runtime_prefs", Context.MODE_PRIVATE)

    var autoStartEnabled: Boolean
        get() = prefs.getBoolean(KEY_AUTO_START, false)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_START, value).apply()

    var keepAliveReachable: Boolean
        get() = prefs.getBoolean(KEY_KEEP_ALIVE, false)
        set(value) = prefs.edit().putBoolean(KEY_KEEP_ALIVE, value).apply()

    var themeMode: ThemeMode
        get() = ThemeMode.fromWire(prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.wireValue))
        set(value) = prefs.edit().putString(KEY_THEME_MODE, value.wireValue).apply()

    var kernelOffloadAck: Boolean
        get() = false // 非 Root Android 恒为关闭
        @Suppress("UNUSED_PARAMETER")
        set(_) {}

    fun ensureInitialized(): File {
        if (!configDir.exists()) configDir.mkdirs()
        if (!cacheDir.exists()) cacheDir.mkdirs()
        if (!configFile.exists()) {
            val defaultToml = GboxNative.configAction("default_toml") {
                put("device_name", Build.MODEL)
            }.getOrNull()?.strOrNull("toml")
            if (!defaultToml.isNullOrBlank()) {
                configFile.writeText(defaultToml)
            }
        } else {
            GboxNative.configAction("ensure_device_name") {
                put("device_name", Build.MODEL)
            }
        }
        return configFile
    }

    fun readConfigToml(): String {
        ensureInitialized()
        return configFile.readText()
    }

    fun writeConfigToml(toml: String) {
        ensureInitialized()
        val tmp = File(configDir, ".gbox.toml.tmp")
        tmp.writeText(toml)
        if (!tmp.renameTo(configFile)) {
            configFile.writeText(toml)
            tmp.delete()
        }
    }

    companion object {
        private const val KEY_AUTO_START = "auto_start"
        private const val KEY_KEEP_ALIVE = "keep_alive_reachable"
        private const val KEY_THEME_MODE = "theme_mode"
    }
}
