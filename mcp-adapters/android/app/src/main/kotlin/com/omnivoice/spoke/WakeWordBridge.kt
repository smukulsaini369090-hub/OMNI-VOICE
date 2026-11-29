package com.omnivoice.spoke

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.sqrt

enum class WakeTransition {
    NONE,
    WAKE_TRIGGERED,
    ENTER_IDLE_SLEEP,
}

interface WakeDetectorBackend {
    fun scoreWindow(pcm80msLe: ByteArray): Float
    fun release()
}

/**
 * Local zero-network acoustic onset scorer operating strictly on 80 ms sliding PCM windows.
 */
class LocalAcousticWakeBackend : WakeDetectorBackend {
    override fun scoreWindow(pcm80msLe: ByteArray): Float {
        if (pcm80msLe.size < 2) return 0f
        val sampleCount = pcm80msLe.size / 2
        val buf = ByteBuffer.wrap(pcm80msLe).order(ByteOrder.LITTLE_ENDIAN)
        var sumSq = 0.0
        for (i in 0 until sampleCount) {
            val normalized = buf.short.toDouble() / 32768.0
            sumSq += normalized * normalized
        }
        val rms = sqrt(sumSq / sampleCount.coerceAtLeast(1))
        // Scale speech-band RMS (~0.02..0.25) smoothly into [0.0, 1.0].
        return (rms / 0.12).coerceIn(0.0, 1.0).toFloat()
    }

    override fun release() {
        // Pure JVM/Android calculation holds no native resources.
    }
}

/**
 * Local idle wake-word and voice sleep-phrase bridge.
 * Zero audio bytes leave the device until wake confidence >= threshold.
 */
class WakeWordBridge(
    private val confidenceThreshold: Float = DEFAULT_WAKE_THRESHOLD,
    private val backend: WakeDetectorBackend = LocalAcousticWakeBackend(),
) {
    private val slidingWindow = ByteArray(WAKE_WINDOW_BYTES)
    private var filledBytes = 0
    private val activeListening = AtomicBoolean(false)
    private val released = AtomicBoolean(false)

    fun isListeningActive(): Boolean = activeListening.get()

    fun setListeningActive(active: Boolean) {
        activeListening.set(active)
    }

    @Synchronized
    fun processPcmFrame(frame640: ByteArray): WakeTransition {
        if (released.get() || frame640.isEmpty()) return WakeTransition.NONE
        val frameSize = frame640.size.coerceAtMost(WAKE_WINDOW_BYTES)
        if (filledBytes + frameSize <= WAKE_WINDOW_BYTES) {
            System.arraycopy(frame640, 0, slidingWindow, filledBytes, frameSize)
            filledBytes += frameSize
        } else {
            val keep = WAKE_WINDOW_BYTES - frameSize
            System.arraycopy(slidingWindow, frameSize, slidingWindow, 0, keep)
            System.arraycopy(frame640, 0, slidingWindow, keep, frameSize)
            filledBytes = WAKE_WINDOW_BYTES
        }

        if (filledBytes < WAKE_WINDOW_BYTES || activeListening.get()) {
            return WakeTransition.NONE
        }

        val score = backend.scoreWindow(slidingWindow)
        return if (score >= confidenceThreshold) {
            activeListening.set(true)
            WakeTransition.WAKE_TRIGGERED
        } else {
            WakeTransition.NONE
        }
    }

    fun evaluateTranscriptControlPhrase(transcript: String): WakeTransition {
        if (released.get()) return WakeTransition.NONE
        val normalized = transcript
            .lowercase()
            .replace(PUNCTUATION_REGEX, " ")
            .replace(WHITESPACE_REGEX, " ")
            .trim()
        if (normalized.isEmpty()) return WakeTransition.NONE

        val matchedSleep = SLEEP_PHRASES.any { phrase ->
            normalized == phrase || normalized.endsWith(" $phrase") || normalized.contains(phrase)
        }
        return if (matchedSleep) {
            activeListening.set(false)
            WakeTransition.ENTER_IDLE_SLEEP
        } else {
            WakeTransition.NONE
        }
    }

    fun release() {
        if (!released.compareAndSet(false, true)) return
        activeListening.set(false)
        filledBytes = 0
        slidingWindow.fill(0)
        backend.release()
    }

    companion object {
        const val WAKE_WINDOW_BYTES: Int = AudioStreamEngine.INPUT_FRAME_BYTES * 4
        const val DEFAULT_WAKE_THRESHOLD: Float = 0.55f

        val SLEEP_PHRASES: Set<String> = setOf(
            "go to sleep",
            "standby",
            "stop listening",
        )

        private val PUNCTUATION_REGEX = Regex("""[^\p{L}\p{N}\s]""")
        private val WHITESPACE_REGEX = Regex("""\s+""")
    }
}
