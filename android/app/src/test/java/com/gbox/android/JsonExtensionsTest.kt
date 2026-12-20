package com.gbox.android

import com.gbox.android.data.arrayOrEmpty
import com.gbox.android.data.asBooleanOrNull
import com.gbox.android.data.asDoubleOrNull
import com.gbox.android.data.asIntOrNull
import com.gbox.android.data.asJsonArrayOrEmpty
import com.gbox.android.data.asJsonObjectOrNull
import com.gbox.android.data.asLongOrNull
import com.gbox.android.data.asStringOrNull
import com.gbox.android.data.boolOrNull
import com.gbox.android.data.intOrNull
import com.gbox.android.data.objOrEmpty
import com.gbox.android.data.objOrNull
import com.gbox.android.data.strOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class JsonExtensionsTest {
    @Test
    fun jsonNullAndWrongTypesReturnSafeFallbacks() {
        val raw = """
            {
              "control": {
                "enabled": true,
                "admin_peers": null,
                "rollback_timeout_sec": 30
              },
              "networks": null,
              "tun": null,
              "p2p": {
                "tunnel_addr": null,
                "udp_stun": ["stun.example.com:3478"]
              }
            }
        """.trimIndent()
        val root = Json.parseToJsonElement(raw).asJsonObjectOrNull()!!
        assertEquals(emptyList<Any>(), root.arrayOrEmpty("networks"))
        assertNull(root.objOrNull("tun"))
        assertEquals(JsonObject(emptyMap()), root.objOrEmpty("tun"))

        val ctrl = root.objOrNull("control")!!
        assertEquals(true, ctrl.boolOrNull("enabled"))
        assertEquals(emptyList<Any>(), ctrl.arrayOrEmpty("admin_peers"))
        assertEquals(30, ctrl.intOrNull("rollback_timeout_sec"))
        assertNull(ctrl.strOrNull("admin_peers"))

        val p2p = root.objOrNull("p2p")!!
        assertTrue(p2p.arrayOrEmpty("tunnel_addr").isEmpty())
        assertEquals(listOf("stun.example.com:3478"), p2p.arrayOrEmpty("udp_stun").mapNotNull { it.asStringOrNull() })

        assertNull(JsonNull.asJsonObjectOrNull())
        assertTrue(JsonNull.asJsonArrayOrEmpty().isEmpty())
        assertNull(JsonNull.asStringOrNull())
        assertNull(JsonNull.asIntOrNull())
        assertNull(JsonNull.asLongOrNull())
        assertNull(JsonNull.asDoubleOrNull())
        assertNull(JsonNull.asBooleanOrNull())
    }
}
