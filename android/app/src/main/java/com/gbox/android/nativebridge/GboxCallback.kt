package com.gbox.android.nativebridge

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Process
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * 供 Rust `vnt-jni` 回调的 Android 系统级查询桥：
 * - `resolveUid`: 运行期通过 `ConnectivityManager.getConnectionOwnerUid()` 反查五元组归属 UID；
 * - `resolvePackageUid`: 配置加载/热更新时将持久化包名映射为当前设备 UID。
 */
class GboxCallback(private val context: Context) {
    private val connectivityManager: ConnectivityManager? =
        context.getSystemService(ConnectivityManager::class.java)
    private val packageUidCache = ConcurrentHashMap<String, Int>()

    fun invalidatePackageCache() {
        packageUidCache.clear()
    }

    @Suppress("unused") // Called from JNI
    fun resolvePackageUid(packageName: String): Int {
        if (packageName.isBlank()) return -1
        packageUidCache[packageName]?.let { return it }
        val uid = try {
            val info = context.packageManager.getApplicationInfo(packageName, 0)
            info.uid
        } catch (_: PackageManager.NameNotFoundException) {
            -1
        } catch (_: Throwable) {
            -1
        }
        if (uid >= 0) {
            packageUidCache[packageName] = uid
        }
        return uid
    }

    @Suppress("unused") // Called from JNI
    fun resolveUid(
        proto: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int,
    ): Int {
        val cm = connectivityManager ?: return -1
        if (srcPort !in 0..65535 || dstPort !in 0..65535) return -1
        return try {
            val local = InetSocketAddress(InetAddress.getByName(srcIp), srcPort)
            val remote = InetSocketAddress(InetAddress.getByName(dstIp), dstPort)
            val uid = cm.getConnectionOwnerUid(proto, local, remote)
            if (uid == Process.INVALID_UID) -1 else uid
        } catch (_: Throwable) {
            -1
        }
    }
}
