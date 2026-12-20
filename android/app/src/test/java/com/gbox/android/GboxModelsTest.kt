package com.gbox.android

import com.gbox.android.data.DeviceTarget
import com.gbox.android.data.GboxUiState
import com.gbox.android.storage.ThemeMode
import com.gbox.android.ui.components.formatBytes
import com.gbox.android.ui.components.formatDuration
import com.gbox.android.ui.screens.profileLabel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GboxModelsTest {
    @Test
    fun deviceTargetDisplayAndFlagsAreConsistent() {
        val localState = GboxUiState(localDeviceName = "Pixel 8")
        assertFalse(localState.isRemote)
        assertEquals("Pixel 8", localState.activeTargetDisplayName)

        val remoteState = localState.copy(
            target = DeviceTarget.Remote(
                name = "k2p-home",
                networkName = "home",
                virtualIp = "100.89.187.1",
                nodePub = "pub123",
            ),
        )
        assertTrue(remoteState.isRemote)
        assertEquals("k2p-home", remoteState.activeTargetDisplayName)
    }

    @Test
    fun formattingHelpersAndThemeModeRoundtrip() {
        assertEquals("512 B", formatBytes(512L))
        assertEquals("2.0 KB", formatBytes(2048L))
        assertEquals("01:01:05", formatDuration(3665L))
        assertEquals("默认", profileLabel("default"))
        assertEquals("仅直连", profileLabel("direct"))
        assertEquals("全局代理", profileLabel("global"))
        assertEquals("work", profileLabel("work"))
        assertEquals(ThemeMode.DARK, ThemeMode.fromWire("dark"))
        assertEquals(ThemeMode.SYSTEM, ThemeMode.fromWire("unknown"))
    }
}
