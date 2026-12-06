package com.omnivoice.spoke

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.sqrt

enum class WakeTransition {
    NONE,
    WAKE_TRIGGERED,
    ENTER_IDLE_SLEEP,
}

interface WakeDetectorBackend {
    /** When true, WakeWordBridge forwards contiguous 20 ms frames directly without sliding overlap. */
    val prefersRawFrameStream: Boolean
        get() = false

    val backendLabel: String
        get() = "Acoustic RMS Fallback"

    fun scoreWindow(pcm80msLe: ByteArray): Float

    fun scoreFrame(pcmFrameLe: ByteArray): Float = scoreWindow(pcmFrameLe)

    fun reset() {}

    fun release()
}

/**
 * Local zero-network acoustic onset scorer operating strictly on PCM windows/frames.
 * Used for deterministic JVM tests and fallback when TFLite assets are unavailable.
 */
class LocalAcousticWakeBackend : WakeDetectorBackend {
    override val backendLabel: String
        get() = "Acoustic RMS Fallback"

    override fun scoreWindow(pcm80msLe: ByteArray): Float = computeSpeechActivityScore(pcm80msLe)

    override fun release() {
        // Pure JVM/Android calculation holds no native resources.
    }

    companion object {
        fun computeSpeechActivityScore(pcmLe: ByteArray): Float {
            if (pcmLe.size < 2) return 0f
            val sampleCount = pcmLe.size / 2
            val buf = ByteBuffer.wrap(pcmLe).order(ByteOrder.LITTLE_ENDIAN)
            var sumSq = 0.0
            for (i in 0 until sampleCount) {
                val normalized = buf.short.toDouble() / 32768.0
                sumSq += normalized * normalized
            }
            val rms = sqrt(sumSq / sampleCount.coerceAtLeast(1))
            // Scale speech-band RMS (~0.02..0.25) smoothly into [0.0, 1.0].
            return (rms / 0.12).coerceIn(0.0, 1.0).toFloat()
        }
    }
}

/**
 * Local idle wake-word and voice sleep-phrase bridge.
 * Zero audio bytes leave the device until wake confidence >= threshold.
 */
class WakeWordBridge(
    private val confidenceThreshold: Float = DEFAULT_WAKE_THRESHOLD,
    initialBackend: WakeDetectorBackend = LocalAcousticWakeBackend(),
    private val inactivityTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
    private val cooldownMs: Long = DEFAULT_COOLDOWN_MS,
    private val nowMsProvider: () -> Long = { System.currentTimeMillis() },
) {
    private val backendRef = AtomicReference(initialBackend)
    private val slidingWindow = ByteArray(WAKE_WINDOW_BYTES)
    private var filledBytes = 0
    private var lastVoiceActivityMs = 0L
    private var lastWakeTriggeredMs = Long.MIN_VALUE / 4
    private var lastWakeScore = 0f
    private val activeListening = AtomicBoolean(false)
    private val released = AtomicBoolean(false)

    fun isListeningActive(): Boolean = activeListening.get()

    fun activeBackendLabel(): String = backendRef.get().backendLabel

    fun lastWakeScore(): Float = lastWakeScore

    fun setListeningActive(active: Boolean) {
        if (released.get()) return
        activeListening.set(active)
        lastVoiceActivityMs = if (active) nowMsProvider() else 0L
        if (!active) {
            backendRef.get().reset()
        }
    }

    @Synchronized
    fun swapBackend(newBackend: WakeDetectorBackend) {
        if (released.get()) {
            newBackend.release()
            return
        }
        val old = backendRef.getAndSet(newBackend)
        filledBytes = 0
        slidingWindow.fill(0)
        lastWakeScore = 0f
        if (old !== newBackend) {
            old.release()
        }
    }

    @Synchronized
    fun processPcmFrame(frame640: ByteArray): WakeTransition {
        if (released.get() || frame640.isEmpty()) return WakeTransition.NONE
        val backend = backendRef.get()
        val now = nowMsProvider()

        if (activeListening.get()) {
            val speechScore = LocalAcousticWakeBackend.computeSpeechActivityScore(frame640)
            if (speechScore >= ACTIVE_SPEECH_HOLD_THRESHOLD) {
                lastVoiceActivityMs = now
                return WakeTransition.NONE
            }
            if (lastVoiceActivityMs > 0L && (now - lastVoiceActivityMs) >= inactivityTimeoutMs) {
                activeListening.set(false)
                lastVoiceActivityMs = 0L
                backend.reset()
                return WakeTransition.ENTER_IDLE_SLEEP
            }
            return WakeTransition.NONE
        }

        val wakeScore: Float = if (backend.prefersRawFrameStream) {
            backend.scoreFrame(frame640).coerceIn(0f, 1f)
        } else {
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
            if (filledBytes < WAKE_WINDOW_BYTES) {
                return WakeTransition.NONE
            }
            backend.scoreWindow(slidingWindow).coerceIn(0f, 1f)
        }

        lastWakeScore = wakeScore
        if (wakeScore >= confidenceThreshold) {
            if (cooldownMs > 0L && lastWakeTriggeredMs > 0L && (now - lastWakeTriggeredMs) < cooldownMs) {
                return WakeTransition.NONE
            }
            activeListening.set(true)
            lastVoiceActivityMs = now
            lastWakeTriggeredMs = now
            backend.reset()
            return WakeTransition.WAKE_TRIGGERED
        }
        return WakeTransition.NONE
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
            backendRef.get().reset()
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
        lastWakeScore = 0f
        backendRef.get().release()
    }

    companion object {
        const val WAKE_WINDOW_BYTES: Int = AudioStreamEngine.INPUT_FRAME_BYTES * 4
        const val DEFAULT_WAKE_THRESHOLD: Float = 0.50f
        const val ACTIVE_SPEECH_HOLD_THRESHOLD: Float = 0.18f
        const val DEFAULT_IDLE_TIMEOUT_MS: Long = 20_000L
        const val DEFAULT_COOLDOWN_MS: Long = 1_500L

        val SLEEP_PHRASES: Set<String> = setOf(
            "go to sleep",
            "standby",
            "stop listening",
        )

        private val PUNCTUATION_REGEX = Regex("""[^\p{L}\p{N}\s]""")
        private val WHITESPACE_REGEX = Regex("""\s+""")
    }
}
