package com.gbox.android.nativebridge

import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.boolOrNull
import com.gbox.android.data.intOrNull
import com.gbox.android.data.objOrNull
import com.gbox.android.data.strOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

data class RpcResponse(
    val ok: Boolean,
    val status: Int,
    val data: JsonElement,
    val error: String?,
)

object GboxNative {
    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
    }

    @Volatile
    private var loaded = false

    @Synchronized
    fun ensureLoaded() {
        if (!loaded) {
            System.loadLibrary("vnt_jni")
            loaded = true
        }
    }

    @JvmStatic
    external fun nativeInit(
        deConfigDir: String,
        cacheDir: String,
        callback: Any,
    ): Boolean

    @JvmStatic
    external fun nativeDestroy()

    @JvmStatic
    external fun nativeStartKernel(tomlStr: String, tunFd: Int): String

    @JvmStatic
    external fun nativeRebindTunFd(tunFd: Int): String

    @JvmStatic
    external fun nativeStopKernel(): String

    @JvmStatic
    external fun nativeOnNetworkChanged(): String

    @JvmStatic
    external fun nativeLocalRpc(method: String, paramsJson: String): String

    @JvmStatic
    external fun nativeRemoteRpc(target: String, method: String, paramsJson: String): String

    @JvmStatic
    external fun nativeConfigAction(actionJson: String): String

    fun parseEnvelope(raw: String): Result<JsonObject> = runCatching {
        val obj = json.parseToJsonElement(raw).asJsonObjectOrNull() ?: error("返回数据格式异常")
        val ok = obj.boolOrNull("ok") == true
        if (!ok) {
            val err = obj.strOrNull("error") ?: "未知内核错误"
            error(err)
        }
        obj.objOrNull("data") ?: JsonObject(emptyMap())
    }

    fun parseRpc(raw: String): RpcResponse {
        val obj = runCatching { json.parseToJsonElement(raw).asJsonObjectOrNull() }.getOrNull()
            ?: return RpcResponse(false, 500, JsonNull, "返回数据解析失败")
        val ok = obj.boolOrNull("ok") == true
        val status = obj.intOrNull("status") ?: if (ok) 200 else 500
        val data = obj["data"] ?: JsonNull
        val error = obj.strOrNull("error")
        return RpcResponse(ok, status, data, error)
    }

    fun configAction(
        action: String,
        configure: (kotlinx.serialization.json.JsonObjectBuilder.() -> Unit)? = null,
    ): Result<JsonObject> {
        ensureLoaded()
        val payload = buildJsonObject {
            put("action", action)
            configure?.invoke(this)
        }
        return parseEnvelope(nativeConfigAction(payload.toString()))
    }

    fun localRpc(method: String, params: JsonObject = JsonObject(emptyMap())): RpcResponse {
        ensureLoaded()
        return parseRpc(nativeLocalRpc(method, params.toString()))
    }

    fun remoteRpc(
        target: String,
        method: String,
        params: JsonObject = JsonObject(emptyMap()),
    ): RpcResponse {
        ensureLoaded()
        return parseRpc(nativeRemoteRpc(target, method, params.toString()))
    }
}
