package com.omnivoice.spoke

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicLong

class LiveVisionCameraStreamerTest {

    @Test
    fun `vision frame gate enforces 1 FPS rate cap deterministically`() {
        val fakeClock = AtomicLong(10_000L)
        val gate = VisionFrameGate(minIntervalMs = 1000L, nowMs = { fakeClock.get() })

        assertTrue(gate.tryAcquireFrameSlot())
        assertFalse(gate.tryAcquireFrameSlot())

        fakeClock.set(10_500L)
        assertFalse(gate.tryAcquireFrameSlot())

        fakeClock.set(11_000L)
        assertTrue(gate.tryAcquireFrameSlot())

        gate.reset()
        assertTrue(gate.tryAcquireFrameSlot())
    }

    @Test
    fun `scaled vision dimensions preserve aspect ratio under 768px cap`() {
        assertEquals(768 to 432, computeScaledVisionDimensions(1920, 1080, 768))
        assertEquals(576 to 768, computeScaledVisionDimensions(1200, 1600, 768))
        assertEquals(640 to 480, computeScaledVisionDimensions(640, 480, 768))
    }

    @Test(expected = IllegalArgumentException::class)
    fun `vision_control mode rejects screen override from remote Android client`() {
        val client = HubAudioWebSocketClient(
            hubBaseOrWsUrl = "https://127.0.0.1:8765",
            bearerToken = "test-bearer-token-1234",
            onDownlinkPcm = {},
        )
        try {
            client.sendVisionControl("screen")
        } finally {
            client.close()
        }
    }

    @Test
    fun `oversized or empty vision frames are rejected before socket send`() {
        val client = HubAudioWebSocketClient(
            hubBaseOrWsUrl = "https://127.0.0.1:8765",
            bearerToken = "test-bearer-token-1234",
            onDownlinkPcm = {},
        )
        assertFalse(client.sendVisionFrame(ByteArray(0)))
        assertFalse(client.sendVisionFrame(ByteArray(HubAudioWebSocketClient.MAX_VISION_FRAME_BYTES + 1)))
        assertFalse(client.sendVisionControl("off"))
        client.close()
    }
}
