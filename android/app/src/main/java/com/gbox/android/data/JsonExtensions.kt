package com.gbox.android.data

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull

/**
 * 类型安全的 JsonElement 扩展访问器：
 * vnt-core 会把 Rust `Option<Vec<...>>` / `Option<Section>` 序列化为 JSON `null`（`JsonNull`），
 * Kotlinx Serialization 原生的 `.jsonArray` / `.jsonObject` / `.jsonPrimitive` 在遇到 `JsonNull` 时会直接抛出
 * IllegalArgumentException。全仓统一通过此处扩展安全读取。
 */
fun JsonElement?.asJsonObjectOrNull(): JsonObject? = this as? JsonObject

fun JsonElement?.asJsonArrayOrEmpty(): List<JsonElement> = (this as? JsonArray) ?: emptyList()

fun JsonElement?.asJsonArray(): JsonArray = (this as? JsonArray) ?: JsonArray(emptyList())

fun JsonElement?.asPrimitiveOrNull(): JsonPrimitive? = this as? JsonPrimitive

fun JsonElement?.asStringOrNull(): String? = (this as? JsonPrimitive)?.contentOrNull

fun JsonElement?.asIntOrNull(): Int? = (this as? JsonPrimitive)?.intOrNull

fun JsonElement?.asLongOrNull(): Long? = (this as? JsonPrimitive)?.longOrNull

fun JsonElement?.asDoubleOrNull(): Double? = (this as? JsonPrimitive)?.doubleOrNull

fun JsonElement?.asBooleanOrNull(): Boolean? = (this as? JsonPrimitive)?.booleanOrNull

fun JsonObject?.objOrNull(key: String): JsonObject? = this?.get(key).asJsonObjectOrNull()

fun JsonObject?.objOrEmpty(key: String): JsonObject = this?.get(key).asJsonObjectOrNull() ?: JsonObject(emptyMap())

fun JsonObject?.arrayOrEmpty(key: String): List<JsonElement> = this?.get(key).asJsonArrayOrEmpty()

fun JsonObject?.strOrNull(key: String): String? = this?.get(key).asStringOrNull()

fun JsonObject?.intOrNull(key: String): Int? = this?.get(key).asIntOrNull()

fun JsonObject?.longOrNull(key: String): Long? = this?.get(key).asLongOrNull()

fun JsonObject?.boolOrNull(key: String): Boolean? = this?.get(key).asBooleanOrNull()
