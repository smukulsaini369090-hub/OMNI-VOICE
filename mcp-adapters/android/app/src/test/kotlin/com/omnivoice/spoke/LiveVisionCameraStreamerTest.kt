package com.omnivoice.spoke

import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageProxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.util.ArrayDeque
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class LiveVisionCameraStreamerTest {

    private class QueuedMainExecutor : Executor {
        private val queue = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            queue.addLast(command)
        }

        fun drainAll() {
            while (queue.isNotEmpty()) {
                queue.removeFirst().run()
            }
        }
    }

    private fun fakeImageProxy(closeCounter: AtomicInteger): ImageProxy {
        return Proxy.newProxyInstance(
            ImageProxy::class.java.classLoader,
            arrayOf(ImageProxy::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "close" -> {
                    closeCounter.incrementAndGet()
                    null
                }
                "getPlanes" -> emptyArray<ImageProxy.PlaneProxy>()
                "getWidth", "getHeight" -> 0
                else -> null
            }
        } as ImageProxy
    }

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

    @Test
    fun `stop while provider initialization is in-flight prevents stale bind and releases executor`() {
        val mainExec = QueuedMainExecutor()
        val createdExecutors = mutableListOf<ExecutorService>()
        var pendingProviderCallback: ((Result<VisionCameraProviderHandle>) -> Unit)? = null
        val bindCount = AtomicInteger(0)
        val unbindCount = AtomicInteger(0)
        val errorCount = AtomicInteger(0)

        val fakeProvider = object : VisionCameraProviderHandle {
            override fun hasCamera(selector: CameraSelector): Boolean = true
            override fun bind(
                useFrontCamera: Boolean,
                executor: ExecutorService,
                onFrame: (ImageProxy) -> Unit,
            ): VisionBoundSession {
                bindCount.incrementAndGet()
                return object : VisionBoundSession {
                    override fun unbind() {
                        unbindCount.incrementAndGet()
                    }
                }
            }
        }

        val streamer = LiveVisionCameraStreamer(
            mainExecutor = mainExec,
            requestCameraProvider = { cb -> pendingProviderCallback = cb },
            executorFactory = {
                Executors.newSingleThreadExecutor().also { createdExecutors.add(it) }
            },
            onJpegFrame = { _, _ -> },
            onStateError = { errorCount.incrementAndGet() },
        )

        streamer.start(frontCamera = false)
        assertTrue(streamer.isRunning())
        assertEquals(1, createdExecutors.size)

        // Stop before CameraProvider future completes!
        streamer.stop()
        assertFalse(streamer.isRunning())
        mainExec.drainAll()
        assertTrue("Executor must be shut down on stop", createdExecutors.first().isShutdown)

        // In-flight provider callback now arrives -> must NOT bind or crash or emit error
        pendingProviderCallback?.invoke(Result.success(fakeProvider))
        mainExec.drainAll()
        assertEquals(0, bindCount.get())
        assertEquals(0, errorCount.get())
        assertFalse(streamer.isRunning())
    }

    @Test
    fun `rapid start-stop-start and switchCamera isolate generations and ignore late frames`() {
        val mainExec = QueuedMainExecutor()
        val createdExecutors = mutableListOf<ExecutorService>()
        var pendingProviderCallback: ((Result<VisionCameraProviderHandle>) -> Unit)? = null
        val boundFacings = mutableListOf<Boolean>()
        val unbindCount = AtomicInteger(0)
        val frameCallbacks = mutableListOf<(ImageProxy) -> Unit>()
        val emittedFrames = AtomicInteger(0)
        val errorCount = AtomicInteger(0)

        val fakeProvider = object : VisionCameraProviderHandle {
            override fun hasCamera(selector: CameraSelector): Boolean = true
            override fun bind(
                useFrontCamera: Boolean,
                executor: ExecutorService,
                onFrame: (ImageProxy) -> Unit,
            ): VisionBoundSession {
                boundFacings.add(useFrontCamera)
                frameCallbacks.add(onFrame)
                return object : VisionBoundSession {
                    override fun unbind() {
                        unbindCount.incrementAndGet()
                    }
                }
            }
        }

        val streamer = LiveVisionCameraStreamer(
            mainExecutor = mainExec,
            requestCameraProvider = { cb -> pendingProviderCallback = cb },
            executorFactory = {
                Executors.newSingleThreadExecutor().also { createdExecutors.add(it) }
            },
            onJpegFrame = { _, _ -> emittedFrames.incrementAndGet() },
            onStateError = { errorCount.incrementAndGet() },
        )

        // Rapid start -> stop -> start before mainExec drains stop()
        streamer.start(frontCamera = false)
        streamer.stop()
        streamer.start(frontCamera = true)
        mainExec.drainAll()

        // Complete single-flight provider -> must bind ONLY the latest front=true generation
        pendingProviderCallback?.invoke(Result.success(fakeProvider))
        mainExec.drainAll()
        assertTrue(streamer.isRunning())
        assertEquals(listOf(true), boundFacings)
        assertEquals("front", streamer.currentFacing())

        // switchCamera() -> bumps generation, unbinds previous session, binds back camera
        streamer.switchCamera()
        mainExec.drainAll()
        assertEquals("back", streamer.currentFacing())
        assertEquals(listOf(true, false), boundFacings)
        assertEquals(1, unbindCount.get())

        // Late ImageProxy delivered to gen-1 callback must be closed cleanly without crashing
        val closedFrames = AtomicInteger(0)
        frameCallbacks.first().invoke(fakeImageProxy(closedFrames))
        assertEquals(1, closedFrames.get())
        assertEquals(0, emittedFrames.get())

        // Final stop() -> unbinds active session and shuts down executor cleanly
        streamer.stop()
        mainExec.drainAll()
        assertEquals(2, unbindCount.get())
        assertTrue(createdExecutors.all { it.isShutdown })
        assertEquals(0, errorCount.get())
    }
}
