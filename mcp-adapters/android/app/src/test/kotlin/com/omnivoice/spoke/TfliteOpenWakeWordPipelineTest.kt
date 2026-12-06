package com.omnivoice.spoke

import android.service.quicksettings.Tile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.PI
import kotlin.math.roundToInt
import kotlin.math.sin

class TfliteOpenWakeWordPipelineTest {

    private fun pcm20msFrame(amplitude: Short, freqHz: Double = 440.0, sampleOffset: Int = 0): ByteArray {
        val frame = ByteArray(AudioStreamEngine.INPUT_FRAME_BYTES)
        val buf = ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 320) {
            val s = if (amplitude.toInt() == 0) {
                0
            } else {
                (amplitude.toDouble() * sin(2.0 * PI * freqHz * (sampleOffset + i) / 16000.0)).roundToInt()
            }
            buf.putShort(s.coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort())
        }
        return frame
    }

    @Test
    fun `pipeline accumulates contiguous 20ms frames into 1760-sample mel windows and scales mel output`() {
        var recordedMelInputs = 0
        var lastOverlapTail = FloatArray(0)
        var capturedFirstMelNorm = 0f
        var capturedEmbeddingWindowSize = 0
        var capturedClassifierFrames = 0

        val melMock = MelspecInference { samples ->
            assertEquals(OpenWakeWordPipeline.MELSPEC_INPUT_SAMPLES, samples.size)
            recordedMelInputs += 1
            if (recordedMelInputs == 2) {
                lastOverlapTail = samples.copyOfRange(0, OpenWakeWordPipeline.OVERLAP_SAMPLES)
            }
            // Return 8x32 raw mel values centered at 30.0 -> transform: 30/10 + 2 = 5.0
            FloatArray(OpenWakeWordPipeline.MEL_FRAMES_PER_STEP * OpenWakeWordPipeline.MEL_BINS) { 30.0f }
        }
        val embMock = EmbeddingInference { melWindow ->
            capturedEmbeddingWindowSize = melWindow.size
            capturedFirstMelNorm = melWindow[melWindow.size - 1]
            FloatArray(OpenWakeWordPipeline.EMBEDDING_DIM) { 0.5f }
        }
        val clsMock = object : ClassifierInference {
            override val inputFrames: Int = 16
            override val embeddingDim: Int = 96

            override fun infer(featureWindow: FloatArray): Float {
                capturedClassifierFrames = featureWindow.size / embeddingDim
                return if (recordedMelInputs >= 6) 0.91f else 0.02f
            }
        }

        val pipeline = OpenWakeWordPipeline(
            melspecInference = melMock,
            embeddingInference = embMock,
            classifierInference = clsMock,
            minSpeechRmsNormalized = 0.002f,
            warmupChunks = 4,
        )

        // Feed 3 frames (60 ms) -> not yet 80 ms chunk
        var offset = 0
        repeat(3) {
            val score = pipeline.processPcmBytes(pcm20msFrame(3000, sampleOffset = offset))
            offset += 320
            assertEquals(0f, score, 0.001f)
            assertEquals(0, recordedMelInputs)
        }

        // 4th frame completes 1280 samples -> triggers first 80 ms step
        pipeline.processPcmBytes(pcm20msFrame(3000, sampleOffset = offset))
        offset += 320
        assertEquals(1, recordedMelInputs)
        assertEquals(OpenWakeWordPipeline.EMBEDDING_MEL_FRAMES * OpenWakeWordPipeline.MEL_BINS, capturedEmbeddingWindowSize)
        assertEquals(5.0f, capturedFirstMelNorm, 0.0001f)
        assertEquals(16, capturedClassifierFrames)

        // Feed another 4 frames (2nd 80 ms step) -> verify overlap equals last 480 samples of chunk 1
        repeat(4) {
            pipeline.processPcmBytes(pcm20msFrame(3000, sampleOffset = offset))
            offset += 320
        }
        assertEquals(2, recordedMelInputs)
        assertTrue(lastOverlapTail.any { kotlin.math.abs(it) > 10.0f })

        // Advance through warm-up (chunk 6 scores 0.91f >= fast confidence 0.78f)
        var finalScore = 0f
        repeat(16) {
            finalScore = pipeline.processPcmBytes(pcm20msFrame(3000, sampleOffset = offset))
            offset += 320
        }
        assertEquals(6, recordedMelInputs)
        assertEquals(0.91f, finalScore, 0.001f)
    }

    @Test
    fun `steady quiet fan noise fails acoustic speech energy gate even if classifier spikes`() {
        val highFanBiasClassifier = object : ClassifierInference {
            override val inputFrames: Int = 16
            override val embeddingDim: Int = 96
            override fun infer(featureWindow: FloatArray): Float = 0.95f
        }
        val pipeline = OpenWakeWordPipeline(
            melspecInference = { FloatArray(8 * 32) { 10.0f } },
            embeddingInference = { FloatArray(96) { 0.1f } },
            classifierInference = highFanBiasClassifier,
            minSpeechRmsNormalized = 0.02f,
            warmupChunks = 2,
        )

        // Very quiet fan hum (~0.003 normalized RMS) below speech floor -> must stay 0
        repeat(12) {
            val s = pipeline.processPcmBytes(pcm20msFrame(100))
            assertEquals(0f, s, 0.001f)
        }
    }

    @Test
    fun `wake bridge uses raw streaming frames without 4x overlap and keeps active speech alive`() {
        val clock = AtomicLong(10_000L)
        var calls = 0
        var triggerOnCall = 2
        val streamingBackend = object : WakeDetectorBackend {
            override val prefersRawFrameStream: Boolean = true
            override val backendLabel: String = "TFLite Neural (Hey Jarvis)"

            override fun scoreWindow(pcm80msLe: ByteArray): Float = 0f

            override fun scoreFrame(pcmFrameLe: ByteArray): Float {
                assertEquals(AudioStreamEngine.INPUT_FRAME_BYTES, pcmFrameLe.size)
                calls += 1
                return if (calls == triggerOnCall) 0.88f else 0.01f
            }

            override fun release() {}
        }

        val bridge = WakeWordBridge(
            confidenceThreshold = 0.50f,
            initialBackend = streamingBackend,
            inactivityTimeoutMs = 20_000L,
            cooldownMs = 1_500L,
            nowMsProvider = { clock.get() },
        )

        // Frame 1 below threshold -> NONE
        assertEquals(WakeTransition.NONE, bridge.processPcmFrame(pcm20msFrame(500)))
        assertFalse(bridge.isListeningActive())

        // Frame 2 hits wake threshold -> WAKE_TRIGGERED
        assertEquals(WakeTransition.WAKE_TRIGGERED, bridge.processPcmFrame(pcm20msFrame(500)))
        assertTrue(bridge.isListeningActive())
        val callsAtWake = calls

        // While active listening, backend keyword scorer should NOT drop session when normal speech continues!
        triggerOnCall = 999
        clock.set(25_000L)
        assertEquals(WakeTransition.NONE, bridge.processPcmFrame(pcm20msFrame(5000)))
        assertTrue(bridge.isListeningActive())
        assertEquals(callsAtWake, calls) // Wake classifier paused while active speech holds via RMS

        // Silence for >= 20_000 ms after last speech -> transitions to idle standby
        clock.set(45_000L)
        assertEquals(WakeTransition.ENTER_IDLE_SLEEP, bridge.processPcmFrame(pcm20msFrame(0)))
        assertFalse(bridge.isListeningActive())

        bridge.release()
    }

    @Test
    fun `tflite magic header validation accepts TFL3 FlatBuffers and rejects non-tflite blobs`() {
        val fakeValid = byteArrayOf(0x1C, 0x00, 0x00, 0x00, 'T'.code.toByte(), 'F'.code.toByte(), 'L'.code.toByte(), '3'.code.toByte(), 0x00)
        val fakePdf = "%PDF-1.7 invalid model".toByteArray()

        assertTrue(TfliteOpenWakeWordBackend.hasValidTfliteMagic(fakeValid))
        assertFalse(TfliteOpenWakeWordBackend.hasValidTfliteMagic(fakePdf))
        assertFalse(TfliteOpenWakeWordBackend.hasValidTfliteMagic(byteArrayOf(1, 2, 3)))
    }

    @Test
    fun `quick settings tile snapshot tracks stopped muted wake standby and direct talk states`() {
        val stopped = computeQuickTileSnapshot(
            isRunning = false,
            isMuted = false,
            isDirectTalk = false,
            wakeActive = false,
            wakePhraseLabel = "Hey Jarvis",
            wsState = WsConnectionState.DISCONNECTED,
        )
        assertEquals(Tile.STATE_INACTIVE, stopped.tileState)
        assertEquals("OMNI Voice", stopped.label)
        assertEquals("Tap to Start", stopped.subtitle)

        val muted = computeQuickTileSnapshot(
            isRunning = true,
            isMuted = true,
            isDirectTalk = false,
            wakeActive = false,
            wakePhraseLabel = "Hey OMNI",
            wsState = WsConnectionState.CONNECTED,
        )
        assertEquals(Tile.STATE_INACTIVE, muted.tileState)
        assertEquals("OMNI Muted", muted.label)

        val wakeActive = computeQuickTileSnapshot(
            isRunning = true,
            isMuted = false,
            isDirectTalk = false,
            wakeActive = true,
            wakePhraseLabel = "Hey Jarvis",
            wsState = WsConnectionState.CONNECTED,
        )
        assertEquals(Tile.STATE_ACTIVE, wakeActive.tileState)
        assertEquals("OMNI Live", wakeActive.label)
        assertTrue(wakeActive.subtitle.contains("Listening"))

        val directTalk = computeQuickTileSnapshot(
            isRunning = true,
            isMuted = false,
            isDirectTalk = true,
            wakeActive = false,
            wakePhraseLabel = "Hey Jarvis",
            wsState = WsConnectionState.CONNECTED,
        )
        assertEquals(Tile.STATE_ACTIVE, directTalk.tileState)
        assertTrue(directTalk.subtitle.contains("Direct Talk"))
    }

    @Test
    fun `home widget snapshot updates power and talk mute labels cleanly across lifecycle`() {
        val idle = computeWidgetSnapshot(
            isRunning = false,
            isMuted = false,
            isDirectTalk = false,
            wakeActive = false,
            backendLabel = "TFLite Neural (Hey Jarvis)",
            wsState = WsConnectionState.DISCONNECTED,
        )
        assertEquals("Start", idle.powerLabel)
        assertFalse(idle.powerDestructive)
        assertEquals("Direct Talk", idle.secondaryLabel)
        assertTrue(idle.statusLine.contains("TFLite Neural"))

        val live = computeWidgetSnapshot(
            isRunning = true,
            isMuted = false,
            isDirectTalk = false,
            wakeActive = true,
            backendLabel = "TFLite Neural (Hey Jarvis)",
            wsState = WsConnectionState.CONNECTED,
        )
        assertEquals("Stop", live.powerLabel)
        assertTrue(live.powerDestructive)
        assertEquals("Mute", live.secondaryLabel)
        assertTrue(live.statusLine.contains("Wake Active"))

        val muted = computeWidgetSnapshot(
            isRunning = true,
            isMuted = true,
            isDirectTalk = false,
            wakeActive = false,
            backendLabel = "TFLite Neural (Hey Jarvis)",
            wsState = WsConnectionState.CONNECTED,
        )
        assertEquals("Unmute", muted.secondaryLabel)
        assertTrue(muted.statusLine.contains("Mic Muted"))
    }
}
