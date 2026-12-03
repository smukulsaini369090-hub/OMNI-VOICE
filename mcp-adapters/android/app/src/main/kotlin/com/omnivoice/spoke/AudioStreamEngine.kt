package com.omnivoice.spoke

import android.annotation.SuppressLint
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.AutomaticGainControl
import android.media.audiofx.NoiseSuppressor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.min

/**
 * Lock-free single-producer / single-consumer bounded PCM byte ring buffer.
 * Supports sub-millisecond atomic pointer reset on barge-in (< 50 ms SLA).
 */
class PcmRingBuffer(
    val capacityBytes: Int = AudioStreamEngine.OUTPUT_RING_CAPACITY_BYTES,
) {
    init {
        require(capacityBytes > 0) { "capacityBytes must be positive" }
    }

    private val buffer = ByteArray(capacityBytes)
    private val readPos = AtomicLong(0L)
    private val writePos = AtomicLong(0L)
    private val flushEpoch = AtomicLong(0L)

    fun flushGeneration(): Long = flushEpoch.get()

    fun availableToRead(): Int {
        val diff = writePos.get() - readPos.get()
        return diff.coerceIn(0L, capacityBytes.toLong()).toInt()
    }

    fun availableToWrite(): Int {
        return capacityBytes - availableToRead()
    }

    fun write(data: ByteArray, offset: Int = 0, length: Int = data.size): Int {
        if (length <= 0 || offset < 0 || offset + length > data.size) return 0
        val currentRead = readPos.get()
        val currentWrite = writePos.get()
        val free = (capacityBytes.toLong() - (currentWrite - currentRead)).coerceAtLeast(0L).toInt()
        val toWrite = min(length, free)
        if (toWrite == 0) return 0

        val startIdx = (currentWrite % capacityBytes).toInt()
        val firstChunk = min(toWrite, capacityBytes - startIdx)
        System.arraycopy(data, offset, buffer, startIdx, firstChunk)
        val remaining = toWrite - firstChunk
        if (remaining > 0) {
            System.arraycopy(data, offset + firstChunk, buffer, 0, remaining)
        }
        writePos.set(currentWrite + toWrite)
        return toWrite
    }

    fun read(dest: ByteArray, offset: Int = 0, length: Int = dest.size): Int {
        if (length <= 0 || offset < 0 || offset + length > dest.size) return 0
        val epochBefore = flushEpoch.get()
        val currentRead = readPos.get()
        val currentWrite = writePos.get()
        val avail = (currentWrite - currentRead).coerceAtLeast(0L).toInt()
        val toRead = min(length, avail)
        if (toRead == 0) return 0

        val startIdx = (currentRead % capacityBytes).toInt()
        val firstChunk = min(toRead, capacityBytes - startIdx)
        System.arraycopy(buffer, startIdx, dest, offset, firstChunk)
        val remaining = toRead - firstChunk
        if (remaining > 0) {
            System.arraycopy(buffer, 0, dest, offset + firstChunk, remaining)
        }
        if (flushEpoch.get() != epochBefore || !readPos.compareAndSet(currentRead, currentRead + toRead)) {
            dest.fill(0, offset, offset + toRead)
            return 0
        }
        return toRead
    }

    /**
     * Atomically discards all queued output samples and returns elapsed flush latency in ms.
     */
    fun flush(): Double {
        val startNs = System.nanoTime()
        flushEpoch.incrementAndGet()
        while (true) {
            val w = writePos.get()
            val r = readPos.get()
            if (r >= w) break
            if (readPos.compareAndSet(r, w)) break
        }
        val elapsedNs = System.nanoTime() - startNs
        return elapsedNs / 1_000_000.0
    }
}

class AudioStreamEngine(
    private val onUplinkFrame: (ByteArray) -> Unit,
) {
    private val ringBuffer = PcmRingBuffer(OUTPUT_RING_CAPACITY_BYTES)
    private val playbackLock = Any()
    private val muted = AtomicBoolean(false)
    private val capturing = AtomicBoolean(false)
    private val playing = AtomicBoolean(false)
    private val released = AtomicBoolean(false)

    @Volatile
    private var captureJob: Job? = null

    @Volatile
    private var playbackJob: Job? = null

    @Volatile
    private var audioRecord: AudioRecord? = null

    @Volatile
    private var audioTrack: AudioTrack? = null

    @Volatile
    private var aec: AcousticEchoCanceler? = null

    @Volatile
    private var noiseSuppressor: NoiseSuppressor? = null

    @Volatile
    private var agc: AutomaticGainControl? = null

    fun setMuted(isMuted: Boolean) {
        muted.set(isMuted)
    }

    fun isMuted(): Boolean = muted.get()

    fun bufferedOutputBytes(): Int = ringBuffer.availableToRead()

    fun enqueuePlayback(pcm24kLe: ByteArray): Int {
        if (released.get() || pcm24kLe.isEmpty()) return 0
        ensureAudioTrack()
        return ringBuffer.write(pcm24kLe)
    }

    /**
     * Halts speaker playback and flushes the 24 kHz ring buffer (< 50 ms target).
     */
    fun flushBargeIn(): Double {
        val startNs = System.nanoTime()
        ringBuffer.flush()
        synchronized(playbackLock) {
            runCatching {
                audioTrack?.let { track ->
                    if (track.playState == AudioTrack.PLAYSTATE_PLAYING) {
                        track.pause()
                    }
                    track.flush()
                }
            }
        }
        return (System.nanoTime() - startNs) / 1_000_000.0
    }

    @SuppressLint("MissingPermission")
    suspend fun startCaptureLoop(scope: CoroutineScope) = withContext(Dispatchers.IO) {
        if (released.get() || !capturing.compareAndSet(false, true)) return@withContext
        captureJob = kotlin.coroutines.coroutineContext[Job]

        val minBuf = AudioRecord.getMinBufferSize(
            INPUT_SAMPLE_RATE_HZ,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(INPUT_FRAME_BYTES * 8)

        val record = runCatching {
            AudioRecord(
                MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                INPUT_SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                minBuf,
            )
        }.getOrNull()

        if (record == null || record.state != AudioRecord.STATE_INITIALIZED) {
            runCatching { record?.release() }
            capturing.set(false)
            return@withContext
        }

        audioRecord = record
        attachAcousticEffects(record.audioSessionId)
        launchPlaybackLoop(scope)

        val frame = ByteArray(INPUT_FRAME_BYTES)
        runCatching {
            record.startRecording()
            while (isActive && capturing.get() && !released.get()) {
                var offset = 0
                var fatalReadError = false
                while (offset < INPUT_FRAME_BYTES && isActive && capturing.get()) {
                    val read = record.read(frame, offset, INPUT_FRAME_BYTES - offset)
                    if (read == AudioRecord.ERROR_DEAD_OBJECT || read == AudioRecord.ERROR_INVALID_OPERATION) {
                        fatalReadError = true
                        break
                    }
                    if (read <= 0) {
                        delay(20L)
                        break
                    }
                    offset += read
                }
                if (fatalReadError) {
                    break
                }
                if (offset == INPUT_FRAME_BYTES) {
                    if (muted.get()) {
                        frame.fill(0)
                    }
                    onUplinkFrame(frame.copyOf())
                }
            }
        }

        capturing.set(false)
    }

    private fun launchPlaybackLoop(scope: CoroutineScope) {
        if (!playing.compareAndSet(false, true)) return
        playbackJob = scope.launch(Dispatchers.IO) {
            val chunk = ByteArray(OUTPUT_FRAME_BYTES_20MS)
            while (isActive && playing.get() && !released.get()) {
                val track = audioTrack
                if (track == null || ringBuffer.availableToRead() == 0) {
                    delay(5L)
                    continue
                }
                val genBefore = ringBuffer.flushGeneration()
                val readBytes = ringBuffer.read(chunk, 0, chunk.size)
                if (readBytes > 0) {
                    var offset = 0
                    while (offset < readBytes && isActive && playing.get() && !released.get()) {
                        val written = synchronized(playbackLock) {
                            if (released.get() || ringBuffer.flushGeneration() != genBefore) {
                                -1
                            } else {
                                if (track.playState != AudioTrack.PLAYSTATE_PLAYING) {
                                    runCatching { track.play() }
                                }
                                track.write(
                                    chunk,
                                    offset,
                                    readBytes - offset,
                                    AudioTrack.WRITE_NON_BLOCKING,
                                )
                            }
                        }
                        if (written < 0) break
                        if (written == 0) {
                            delay(5L)
                        } else {
                            offset += written
                        }
                    }
                }
            }
            playing.set(false)
        }
    }

    private fun ensureAudioTrack() {
        if (audioTrack != null || released.get()) return
        synchronized(this) {
            if (audioTrack != null || released.get()) return
            val minOut = AudioTrack.getMinBufferSize(
                OUTPUT_SAMPLE_RATE_HZ,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(OUTPUT_PRE_ROLL_BYTES * 2)

            val track = runCatching {
                AudioTrack.Builder()
                    .setAudioAttributes(
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                            .build(),
                    )
                    .setAudioFormat(
                        AudioFormat.Builder()
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setSampleRate(OUTPUT_SAMPLE_RATE_HZ)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                            .build(),
                    )
                    .setBufferSizeInBytes(minOut)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .build()
            }.getOrNull()

            if (track != null && track.state == AudioTrack.STATE_INITIALIZED) {
                audioTrack = track
            } else {
                runCatching { track?.release() }
            }
        }
    }

    private fun attachAcousticEffects(audioSessionId: Int) {
        if (AcousticEchoCanceler.isAvailable()) {
            aec = runCatching {
                AcousticEchoCanceler.create(audioSessionId)?.apply { enabled = true }
            }.getOrNull()
        }
        if (NoiseSuppressor.isAvailable()) {
            noiseSuppressor = runCatching {
                NoiseSuppressor.create(audioSessionId)?.apply { enabled = true }
            }.getOrNull()
        }
        if (AutomaticGainControl.isAvailable()) {
            agc = runCatching {
                AutomaticGainControl.create(audioSessionId)?.apply { enabled = true }
            }.getOrNull()
        }
    }

    fun release() {
        if (!released.compareAndSet(false, true)) return
        capturing.set(false)
        playing.set(false)
        playbackJob?.cancel()
        captureJob?.cancel()
        ringBuffer.flush()

        runCatching { aec?.release() }
        aec = null
        runCatching { noiseSuppressor?.release() }
        noiseSuppressor = null
        runCatching { agc?.release() }
        agc = null

        runCatching {
            audioRecord?.let { rec ->
                if (rec.recordingState == AudioRecord.RECORDSTATE_RECORDING) {
                    rec.stop()
                }
                rec.release()
            }
        }
        audioRecord = null

        synchronized(playbackLock) {
            runCatching {
                audioTrack?.let { track ->
                    track.pause()
                    track.flush()
                    track.release()
                }
            }
            audioTrack = null
        }
    }

    companion object {
        const val INPUT_SAMPLE_RATE_HZ: Int = 16000
        const val INPUT_CHANNELS: Int = 1
        const val INPUT_FRAME_MS: Int = 20
        const val INPUT_FRAME_SAMPLES: Int = 320
        const val INPUT_FRAME_BYTES: Int = 640

        const val OUTPUT_SAMPLE_RATE_HZ: Int = 24000
        const val OUTPUT_CHANNELS: Int = 1
        const val OUTPUT_FRAME_BYTES_20MS: Int = 960
        const val OUTPUT_PRE_ROLL_BYTES: Int = 1920
        const val OUTPUT_RING_CAPACITY_BYTES: Int = 96000
    }
}
