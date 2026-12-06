package com.omnivoice.spoke

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import org.tensorflow.lite.Interpreter
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.util.Arrays
import kotlin.math.sqrt

fun interface MelspecInference {
    fun infer(samples1760: FloatArray): FloatArray

    fun release() {}
}

fun interface EmbeddingInference {
    fun infer(melWindow76x32: FloatArray): FloatArray

    fun release() {}
}

interface ClassifierInference {
    val inputFrames: Int
    val embeddingDim: Int

    fun infer(featureWindow: FloatArray): Float

    fun release() {}
}

/**
 * Exact 3-stage openWakeWord streaming pipeline in pure Kotlin:
 * 16 kHz int16 PCM -> melspectrogram (1760 samples -> 8x32 frames, mel/10 + 2)
 * -> speech embedding (76x32 -> 96-dim vector) -> keyword classifier (16x96 -> [0, 1]).
 */
class OpenWakeWordPipeline(
    private val melspecInference: MelspecInference,
    private val embeddingInference: EmbeddingInference,
    private val classifierInference: ClassifierInference,
    private val melStepCallback: (() -> Unit)? = null,
    private val minSpeechRmsNormalized: Float = DEFAULT_MIN_SPEECH_RMS,
    private val threshold: Float = WakeWordBridge.DEFAULT_WAKE_THRESHOLD,
    private val highConfidenceFastHit: Float = DEFAULT_FAST_CONFIDENCE,
    private val patienceChunks: Int = DEFAULT_PATIENCE_CHUNKS,
    private val warmupChunks: Int = DEFAULT_WARMUP_CHUNKS,
) {
    private val stepSamples = STEP_SAMPLES
    private val overlapSamples = OVERLAP_SAMPLES
    private val classifierFrames = classifierInference.inputFrames.coerceAtLeast(1)
    private val classifierDim = classifierInference.embeddingDim.coerceAtLeast(1)

    private val chunkSamples = ShortArray(stepSamples)
    private var chunkFilled = 0
    private val overlapHistory = FloatArray(overlapSamples)
    private val melInputWindow = FloatArray(MELSPEC_INPUT_SAMPLES)

    // Maintain at least 76 frames of mel spectrogram (initialized to 1.0f like openWakeWord)
    private val melBuffer = Array(MEL_HISTORY_FRAMES) { FloatArray(MEL_BINS) { 1.0f } }
    private var melWriteIndex = 0
    private val melWindowFlat = FloatArray(EMBEDDING_MEL_FRAMES * MEL_BINS)

    // Circular feature history storing classifierFrames x 96 embeddings
    private val featureBuffer = Array(classifierFrames) { FloatArray(classifierDim) }
    private var featureWriteIndex = 0
    private var totalEmbeddings = 0
    private val featureWindowFlat = FloatArray(classifierFrames * classifierDim)

    private var consecutiveHits = 0
    private var latestScore = 0f

    fun lastScore(): Float = latestScore

    @Synchronized
    fun reset() {
        chunkFilled = 0
        chunkSamples.fill(0)
        overlapHistory.fill(0f)
        for (row in melBuffer) {
            row.fill(1.0f)
        }
        melWriteIndex = 0
        for (row in featureBuffer) {
            row.fill(0f)
        }
        featureWriteIndex = 0
        totalEmbeddings = 0
        consecutiveHits = 0
        latestScore = 0f
    }

    @Synchronized
    fun processPcmBytes(pcmLe: ByteArray): Float {
        if (pcmLe.size < 2) return latestScore
        val totalSamples = pcmLe.size / 2
        val buf = ByteBuffer.wrap(pcmLe).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until totalSamples) {
            chunkSamples[chunkFilled++] = buf.short
            if (chunkFilled == stepSamples) {
                latestScore = evaluateOneStep()
                chunkFilled = 0
            }
        }
        return latestScore
    }

    private fun evaluateOneStep(): Float {
        var sumSq = 0.0
        for (i in 0 until stepSamples) {
            val s = chunkSamples[i].toDouble() / 32768.0
            sumSq += s * s
        }
        val rmsNorm = sqrt(sumSq / stepSamples.toDouble()).toFloat()

        // 1. Assemble 1760 raw-scale float32 samples ([480 overlap] + [1280 step])
        System.arraycopy(overlapHistory, 0, melInputWindow, 0, overlapSamples)
        for (i in 0 until stepSamples) {
            melInputWindow[overlapSamples + i] = chunkSamples[i].toFloat()
        }
        System.arraycopy(
            melInputWindow,
            MELSPEC_INPUT_SAMPLES - overlapSamples,
            overlapHistory,
            0,
            overlapSamples,
        )

        val rawMel = melspecInference.infer(melInputWindow)
        val expectedMelCount = MEL_FRAMES_PER_STEP * MEL_BINS
        if (rawMel.size < expectedMelCount) {
            return 0f
        }
        melStepCallback?.invoke()

        // openWakeWord mel normalization: mel / 10 + 2
        for (frameIdx in 0 until MEL_FRAMES_PER_STEP) {
            val dstRow = melBuffer[melWriteIndex]
            val srcOffset = frameIdx * MEL_BINS
            for (bin in 0 until MEL_BINS) {
                dstRow[bin] = (rawMel[srcOffset + bin] / 10.0f) + 2.0f
            }
            melWriteIndex = (melWriteIndex + 1) % MEL_HISTORY_FRAMES
        }

        // 2. Gather newest 76 mel frames -> 96-dim speech embedding
        val startMelIdx =
            (melWriteIndex - EMBEDDING_MEL_FRAMES + MEL_HISTORY_FRAMES) % MEL_HISTORY_FRAMES
        for (f in 0 until EMBEDDING_MEL_FRAMES) {
            val srcRow = melBuffer[(startMelIdx + f) % MEL_HISTORY_FRAMES]
            System.arraycopy(srcRow, 0, melWindowFlat, f * MEL_BINS, MEL_BINS)
        }
        val embedding = embeddingInference.infer(melWindowFlat)
        if (embedding.size < classifierDim) {
            return 0f
        }

        val dstFeat = featureBuffer[featureWriteIndex]
        System.arraycopy(embedding, 0, dstFeat, 0, classifierDim)
        featureWriteIndex = (featureWriteIndex + 1) % classifierFrames
        totalEmbeddings += 1

        // Gather newest classifierFrames embeddings in chronological order
        val startFeatIdx = featureWriteIndex // oldest slot since ring buffer size == classifierFrames
        for (f in 0 until classifierFrames) {
            val srcRow = featureBuffer[(startFeatIdx + f) % classifierFrames]
            System.arraycopy(srcRow, 0, featureWindowFlat, f * classifierDim, classifierDim)
        }

        val rawConfidence = classifierInference.infer(featureWindowFlat).coerceIn(0f, 1f)

        // Warm-up + acoustic energy gate + consecutive-hit patience prevents steady fan false triggers
        if (totalEmbeddings < warmupChunks) {
            consecutiveHits = 0
            return 0f
        }
        if (rmsNorm < minSpeechRmsNormalized) {
            consecutiveHits = 0
            return 0f
        }

        if (rawConfidence >= threshold) {
            consecutiveHits += 1
        } else {
            consecutiveHits = 0
        }

        return if (rawConfidence >= highConfidenceFastHit || consecutiveHits >= patienceChunks) {
            rawConfidence
        } else {
            minOf(rawConfidence, threshold * 0.85f)
        }
    }

    fun release() {
        melspecInference.release()
        embeddingInference.release()
        classifierInference.release()
    }

    companion object {
        const val STEP_SAMPLES: Int = 1280 // 80 ms @ 16 kHz
        const val OVERLAP_SAMPLES: Int = 480 // 3 * 160 overlap from openWakeWord
        const val MELSPEC_INPUT_SAMPLES: Int = OVERLAP_SAMPLES + STEP_SAMPLES
        const val MEL_BINS: Int = 32
        const val MEL_FRAMES_PER_STEP: Int = 8
        const val EMBEDDING_MEL_FRAMES: Int = 76
        const val MEL_HISTORY_FRAMES: Int = 96
        const val EMBEDDING_DIM: Int = 96
        const val DEFAULT_MIN_SPEECH_RMS: Float = 0.004f
        const val DEFAULT_FAST_CONFIDENCE: Float = 0.78f
        const val DEFAULT_PATIENCE_CHUNKS: Int = 2
        const val DEFAULT_WARMUP_CHUNKS: Int = 4
    }
}

data class WakeModelDescriptor(
    val id: String,
    val displayName: String,
    val wakePhraseLabel: String,
    val isCustom: Boolean,
    val customFilePath: String? = null,
    val assetPath: String = DEFAULT_ASSET_MODEL,
) {
    companion object {
        const val DEFAULT_ASSET_MODEL: String = "openwakeword/hey_jarvis_v0.1.tflite"
        const val BUNDLED_OMNI_ASSET_MODEL: String = "openwakeword/hey_omni.tflite"
        const val MELSPEC_ASSET_MODEL: String = "openwakeword/melspectrogram.tflite"
        const val EMBEDDING_ASSET_MODEL: String = "openwakeword/embedding_model.tflite"
    }
}

/**
 * Hardware-independent LiteRT / TFLite WakeDetectorBackend backed by bundled & custom .tflite models.
 */
class TfliteOpenWakeWordBackend private constructor(
    private val pipeline: OpenWakeWordPipeline,
    private val modelDescriptor: WakeModelDescriptor,
) : WakeDetectorBackend {

    override val prefersRawFrameStream: Boolean
        get() = true

    override val backendLabel: String
        get() = if (modelDescriptor.isCustom) {
            "TFLite Custom (${modelDescriptor.displayName})"
        } else {
            "TFLite Neural (${modelDescriptor.wakePhraseLabel})"
        }

    override fun scoreWindow(pcm80msLe: ByteArray): Float = pipeline.processPcmBytes(pcm80msLe)

    override fun scoreFrame(pcmFrameLe: ByteArray): Float = pipeline.processPcmBytes(pcmFrameLe)

    override fun reset() {
        pipeline.reset()
    }

    override fun release() {
        pipeline.release()
    }

    companion object {
        private const val MAX_CUSTOM_MODEL_BYTES: Long = 20L * 1024L * 1024L
        private const val CUSTOM_DIR_NAME: String = "openwakeword"
        private const val CUSTOM_FILE_NAME: String = "custom_wakeword.tflite"
        private const val PREF_KEY_CUSTOM_NAME: String = "wake_custom_model_name"

        fun customModelFile(context: Context): File {
            val dir = File(context.filesDir, CUSTOM_DIR_NAME)
            return File(dir, CUSTOM_FILE_NAME)
        }

        fun resolveActiveDescriptor(context: Context, customDisplayName: String? = null): WakeModelDescriptor {
            val customFile = customModelFile(context)
            if (customFile.isFile && customFile.length() in 1024L..MAX_CUSTOM_MODEL_BYTES) {
                val label = customDisplayName?.takeIf { it.isNotBlank() } ?: "custom_wakeword.tflite"
                val phrase = label.substringBeforeLast('.').replace('_', ' ').trim().ifEmpty { "Custom Wake" }
                return WakeModelDescriptor(
                    id = "custom_tflite",
                    displayName = label,
                    wakePhraseLabel = phrase,
                    isCustom = true,
                    customFilePath = customFile.absolutePath,
                )
            }
            val bundledAssets = runCatching { context.assets.list("openwakeword")?.toSet().orEmpty() }
                .getOrDefault(emptySet())
            if ("hey_omni.tflite" in bundledAssets) {
                return WakeModelDescriptor(
                    id = "bundled_hey_omni",
                    displayName = "hey_omni.tflite",
                    wakePhraseLabel = "Hey OMNI",
                    isCustom = false,
                    assetPath = WakeModelDescriptor.BUNDLED_OMNI_ASSET_MODEL,
                )
            }
            return WakeModelDescriptor(
                id = "builtin_hey_jarvis",
                displayName = "hey_jarvis_v0.1.tflite",
                wakePhraseLabel = "Hey Jarvis",
                isCustom = false,
                assetPath = WakeModelDescriptor.DEFAULT_ASSET_MODEL,
            )
        }

        /**
         * Validates a picked .tflite file (TFL3 header + [1, frames, 96] -> [1, 1] openWakeWord signature)
         * before atomically installing it into filesDir/openwakeword/custom_wakeword.tflite.
         */
        fun importAndValidateCustomModel(
            context: Context,
            sourceUri: Uri,
        ): Result<WakeModelDescriptor> {
            return runCatching {
                val bytes = context.contentResolver.openInputStream(sourceUri)?.use { input ->
                    val raw = input.readBytes()
                    require(raw.size in 1024..MAX_CUSTOM_MODEL_BYTES.toInt()) {
                        "Wake model size out of allowed bounds (1 KB .. 20 MB)."
                    }
                    raw
                } ?: throw IllegalArgumentException("Unable to read selected .tflite file.")

                require(hasValidTfliteMagic(bytes)) {
                    "Selected file is not a valid FlatBuffer .tflite model (missing TFL3 header)."
                }

                val directBuf = ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder())
                directBuf.put(bytes)
                directBuf.rewind()

                val opts = Interpreter.Options().apply {
                    setNumThreads(1)
                    setUseXNNPACK(false)
                }
                Interpreter(directBuf, opts).use { probe ->
                    val inShape = probe.getInputTensor(0).shape()
                    val outTensor = probe.getOutputTensor(0)
                    require(
                        inShape.size == 3 &&
                            inShape[0] == 1 &&
                            inShape[1] in 4..64 &&
                            inShape[2] == OpenWakeWordPipeline.EMBEDDING_DIM,
                    ) {
                        "Expected classifier input [1, 4..64, 96], got ${inShape.contentToString()}."
                    }
                    require(outTensor.numElements() >= 1) {
                        "Classifier output tensor must produce at least 1 scalar probability."
                    }
                }

                val displayName = resolveDocumentDisplayName(context, sourceUri)
                val dstFile = customModelFile(context)
                dstFile.parentFile?.mkdirs()
                val tmpFile = File(dstFile.parentFile, "$CUSTOM_FILE_NAME.tmp")
                tmpFile.writeBytes(bytes)
                if (!tmpFile.renameTo(dstFile)) {
                    dstFile.writeBytes(bytes)
                    tmpFile.delete()
                }
                WakeModelDescriptor(
                    id = "custom_tflite",
                    displayName = displayName,
                    wakePhraseLabel = displayName.substringBeforeLast('.').replace('_', ' '),
                    isCustom = true,
                    customFilePath = dstFile.absolutePath,
                )
            }
        }

        fun clearCustomModel(context: Context): Boolean {
            val file = customModelFile(context)
            return !file.exists() || file.delete()
        }

        fun createFromApp(
            context: Context,
            customDisplayName: String? = null,
        ): Result<TfliteOpenWakeWordBackend> {
            return runCatching {
                val descriptor = resolveActiveDescriptor(context, customDisplayName)
                val melRunner = LiteRtMelRunner(
                    loadAssetBuffer(context, WakeModelDescriptor.MELSPEC_ASSET_MODEL),
                )
                val embRunner = LiteRtEmbeddingRunner(
                    loadAssetBuffer(context, WakeModelDescriptor.EMBEDDING_ASSET_MODEL),
                )
                val clsBuffer = if (descriptor.customFilePath != null) {
                    loadFileBuffer(File(descriptor.customFilePath))
                } else {
                    loadAssetBuffer(context, descriptor.assetPath)
                }
                val clsRunner = LiteRtClassifierRunner(clsBuffer)
                val pipeline = OpenWakeWordPipeline(
                    melspecInference = melRunner,
                    embeddingInference = embRunner,
                    classifierInference = clsRunner,
                )
                TfliteOpenWakeWordBackend(pipeline, descriptor)
            }
        }

        internal fun hasValidTfliteMagic(bytes: ByteArray): Boolean {
            if (bytes.size < 8) return false
            return bytes[4] == 'T'.code.toByte() &&
                bytes[5] == 'F'.code.toByte() &&
                bytes[6] == 'L'.code.toByte() &&
                bytes[7] == '3'.code.toByte()
        }

        private fun resolveDocumentDisplayName(context: Context, uri: Uri): String {
            runCatching {
                context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                    ?.use { cursor ->
                        if (cursor.moveToFirst()) {
                            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                            if (idx >= 0) {
                                val raw = cursor.getString(idx).orEmpty().trim()
                                if (raw.isNotEmpty()) return raw
                            }
                        }
                    }
            }
            return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() }
                ?: CUSTOM_FILE_NAME
        }

        private fun loadAssetBuffer(context: Context, assetPath: String): ByteBuffer {
            val afd = runCatching { context.assets.openFd(assetPath) }.getOrNull()
            if (afd != null) {
                afd.use { fd ->
                    FileInputStream(fd.fileDescriptor).use { fis ->
                        val channel = fis.channel
                        return channel.map(FileChannel.MapMode.READ_ONLY, fd.startOffset, fd.declaredLength)
                    }
                }
            }
            val raw = context.assets.open(assetPath).use { it.readBytes() }
            return ByteBuffer.allocateDirect(raw.size).order(ByteOrder.nativeOrder()).apply {
                put(raw)
                rewind()
            }
        }

        private fun loadFileBuffer(file: File): MappedByteBuffer {
            FileInputStream(file).use { fis ->
                return fis.channel.map(FileChannel.MapMode.READ_ONLY, 0L, file.length())
            }
        }

        const val CUSTOM_NAME_PREF_KEY: String = PREF_KEY_CUSTOM_NAME
    }
}

private class LiteRtMelRunner(modelBuffer: ByteBuffer) : MelspecInference {
    private val interpreter: Interpreter
    private val inputBuf: ByteBuffer
    private val outputBuf: ByteBuffer
    private val outputArray: FloatArray

    init {
        val opts = Interpreter.Options().apply {
            setNumThreads(2)
            setUseXNNPACK(true)
        }
        interpreter = Interpreter(modelBuffer, opts)
        val curIn = interpreter.getInputTensor(0).shape()
        if (curIn.size != 2 || curIn[0] != 1 || curIn[1] != OpenWakeWordPipeline.MELSPEC_INPUT_SAMPLES) {
            interpreter.resizeInput(
                0,
                intArrayOf(1, OpenWakeWordPipeline.MELSPEC_INPUT_SAMPLES),
            )
        }
        interpreter.allocateTensors()

        val outCount = interpreter.getOutputTensor(0).numElements()
        require(outCount >= OpenWakeWordPipeline.MEL_FRAMES_PER_STEP * OpenWakeWordPipeline.MEL_BINS) {
            "Unexpected melspectrogram output tensor count: $outCount"
        }
        inputBuf = ByteBuffer
            .allocateDirect(OpenWakeWordPipeline.MELSPEC_INPUT_SAMPLES * 4)
            .order(ByteOrder.nativeOrder())
        outputBuf = ByteBuffer.allocateDirect(outCount * 4).order(ByteOrder.nativeOrder())
        outputArray = FloatArray(outCount)
    }

    override fun infer(samples1760: FloatArray): FloatArray {
        inputBuf.rewind()
        inputBuf.asFloatBuffer().put(samples1760, 0, OpenWakeWordPipeline.MELSPEC_INPUT_SAMPLES)
        outputBuf.rewind()
        interpreter.run(inputBuf, outputBuf)
        outputBuf.rewind()
        outputBuf.asFloatBuffer().get(outputArray)
        return outputArray
    }

    override fun release() {
        runCatching { interpreter.close() }
    }
}

private class LiteRtEmbeddingRunner(modelBuffer: ByteBuffer) : EmbeddingInference {
    private val interpreter: Interpreter
    private val inputBuf: ByteBuffer
    private val outputBuf: ByteBuffer
    private val outputArray: FloatArray

    init {
        val opts = Interpreter.Options().apply {
            setNumThreads(2)
            setUseXNNPACK(true)
        }
        interpreter = Interpreter(modelBuffer, opts)
        val curIn = interpreter.getInputTensor(0).shape()
        val expectedIn = intArrayOf(1, OpenWakeWordPipeline.EMBEDDING_MEL_FRAMES, OpenWakeWordPipeline.MEL_BINS, 1)
        if (!Arrays.equals(curIn, expectedIn)) {
            interpreter.resizeInput(0, expectedIn)
        }
        interpreter.allocateTensors()

        val inCount = interpreter.getInputTensor(0).numElements()
        val outCount = interpreter.getOutputTensor(0).numElements()
        require(outCount >= OpenWakeWordPipeline.EMBEDDING_DIM) {
            "Unexpected embedding output tensor count: $outCount"
        }
        inputBuf = ByteBuffer.allocateDirect(inCount * 4).order(ByteOrder.nativeOrder())
        outputBuf = ByteBuffer.allocateDirect(outCount * 4).order(ByteOrder.nativeOrder())
        outputArray = FloatArray(outCount)
    }

    override fun infer(melWindow76x32: FloatArray): FloatArray {
        inputBuf.rewind()
        inputBuf.asFloatBuffer().put(melWindow76x32, 0, OpenWakeWordPipeline.EMBEDDING_MEL_FRAMES * OpenWakeWordPipeline.MEL_BINS)
        outputBuf.rewind()
        interpreter.run(inputBuf, outputBuf)
        outputBuf.rewind()
        outputBuf.asFloatBuffer().get(outputArray)
        return outputArray
    }

    override fun release() {
        runCatching { interpreter.close() }
    }
}

private class LiteRtClassifierRunner(modelBuffer: ByteBuffer) : ClassifierInference {
    private val interpreter: Interpreter
    override val inputFrames: Int
    override val embeddingDim: Int
    private val inputBuf: ByteBuffer
    private val outputBuf: ByteBuffer
    private val outputArray: FloatArray

    init {
        val opts = Interpreter.Options().apply {
            setNumThreads(2)
            setUseXNNPACK(true)
        }
        interpreter = Interpreter(modelBuffer, opts)
        interpreter.allocateTensors()

        val inShape = interpreter.getInputTensor(0).shape()
        inputFrames = if (inShape.size >= 2 && inShape[1] > 0) inShape[1] else 16
        embeddingDim = if (inShape.size >= 3 && inShape[2] > 0) inShape[2] else OpenWakeWordPipeline.EMBEDDING_DIM
        val inCount = interpreter.getInputTensor(0).numElements()
        val outCount = interpreter.getOutputTensor(0).numElements().coerceAtLeast(1)

        inputBuf = ByteBuffer.allocateDirect(inCount * 4).order(ByteOrder.nativeOrder())
        outputBuf = ByteBuffer.allocateDirect(outCount * 4).order(ByteOrder.nativeOrder())
        outputArray = FloatArray(outCount)
    }

    override fun infer(featureWindow: FloatArray): Float {
        inputBuf.rewind()
        inputBuf.asFloatBuffer().put(featureWindow, 0, inputFrames * embeddingDim)
        outputBuf.rewind()
        interpreter.run(inputBuf, outputBuf)
        outputBuf.rewind()
        outputBuf.asFloatBuffer().get(outputArray)
        return outputArray[0]
    }

    override fun release() {
        runCatching { interpreter.close() }
    }
}
