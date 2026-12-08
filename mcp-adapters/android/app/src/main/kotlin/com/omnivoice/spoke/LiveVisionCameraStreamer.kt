package com.omnivoice.spoke

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Matrix
import android.os.SystemClock
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleOwner
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Pure monotonic rate gate ensuring outgoing vision frames stay <= 1 FPS.
 */
class VisionFrameGate(
    private val minIntervalMs: Long = 1000L,
    private val nowMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    private val lastAcceptedMs = AtomicLong(NO_FRAME_TIMESTAMP)

    fun tryAcquireFrameSlot(): Boolean {
        val current = nowMs()
        while (true) {
            val prev = lastAcceptedMs.get()
            if (prev != NO_FRAME_TIMESTAMP && (current - prev) < minIntervalMs) {
                return false
            }
            if (lastAcceptedMs.compareAndSet(prev, current)) {
                return true
            }
        }
    }

    fun reset() {
        lastAcceptedMs.set(NO_FRAME_TIMESTAMP)
    }

    private companion object {
        const val NO_FRAME_TIMESTAMP = Long.MIN_VALUE
    }
}

/**
 * Compute proportional dimensions bounded by [maxDimPx] on the longest edge.
 */
fun computeScaledVisionDimensions(
    srcWidth: Int,
    srcHeight: Int,
    maxDimPx: Int = 768,
): Pair<Int, Int> {
    if (srcWidth <= 0 || srcHeight <= 0) {
        return 1 to 1
    }
    val longest = max(srcWidth, srcHeight)
    if (longest <= maxDimPx) {
        return srcWidth to srcHeight
    }
    val scale = maxDimPx.toFloat() / longest.toFloat()
    val dstW = (srcWidth * scale).roundToInt().coerceAtLeast(1)
    val dstH = (srcHeight * scale).roundToInt().coerceAtLeast(1)
    return dstW to dstH
}

internal interface VisionBoundSession {
    fun unbind()
}

internal interface VisionCameraProviderHandle {
    fun hasCamera(selector: CameraSelector): Boolean
    fun bind(
        useFrontCamera: Boolean,
        executor: ExecutorService,
        onFrame: (ImageProxy) -> Unit,
    ): VisionBoundSession
}

/**
 * Opt-in lifecycle-bound CameraX ~1 FPS JPEG streamer for "Dekh ke bata" live vision.
 * Keeps all image processing strictly in memory (zero disk writes) and unbinds cleanly on stop.
 */
class LiveVisionCameraStreamer internal constructor(
    private val mainExecutor: Executor,
    private val requestCameraProvider: ((Result<VisionCameraProviderHandle>) -> Unit) -> Unit,
    private val executorFactory: () -> ExecutorService = { Executors.newSingleThreadExecutor() },
    private val onJpegFrame: (jpegBytes: ByteArray, facing: String) -> Unit,
    private val onStateError: (String) -> Unit,
    private val frameGate: VisionFrameGate = VisionFrameGate(minIntervalMs = 1000L),
) {
    constructor(
        context: Context,
        lifecycleOwner: LifecycleOwner,
        previewView: PreviewView,
        onJpegFrame: (jpegBytes: ByteArray, facing: String) -> Unit,
        onStateError: (String) -> Unit,
    ) : this(
        mainExecutor = ContextCompat.getMainExecutor(context),
        requestCameraProvider = { callback ->
            val providerFuture = ProcessCameraProvider.getInstance(context)
            providerFuture.addListener(
                {
                    val result = runCatching<VisionCameraProviderHandle> {
                        val provider = providerFuture.get()
                        object : VisionCameraProviderHandle {
                            override fun hasCamera(selector: CameraSelector): Boolean =
                                provider.hasCamera(selector)

                            override fun bind(
                                useFrontCamera: Boolean,
                                executor: ExecutorService,
                                onFrame: (ImageProxy) -> Unit,
                            ): VisionBoundSession {
                                val primarySelector = if (useFrontCamera) {
                                    CameraSelector.DEFAULT_FRONT_CAMERA
                                } else {
                                    CameraSelector.DEFAULT_BACK_CAMERA
                                }
                                val fallbackSelector = CameraSelector.DEFAULT_BACK_CAMERA
                                val selectorToUse = runCatching {
                                    if (provider.hasCamera(primarySelector)) primarySelector else fallbackSelector
                                }.getOrDefault(fallbackSelector)

                                val preview = Preview.Builder().build().apply {
                                    surfaceProvider = previewView.surfaceProvider
                                }
                                val analysis = ImageAnalysis.Builder()
                                    .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_RGBA_8888)
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                analysis.setAnalyzer(executor) { imageProxy ->
                                    onFrame(imageProxy)
                                }
                                provider.unbindAll()
                                provider.bindToLifecycle(lifecycleOwner, selectorToUse, preview, analysis)
                                return object : VisionBoundSession {
                                    override fun unbind() {
                                        runCatching { analysis.clearAnalyzer() }
                                        runCatching { provider.unbindAll() }
                                    }
                                }
                            }
                        }
                    }
                    callback(result)
                },
                ContextCompat.getMainExecutor(context),
            )
        },
        executorFactory = { Executors.newSingleThreadExecutor() },
        onJpegFrame = onJpegFrame,
        onStateError = onStateError,
        frameGate = VisionFrameGate(minIntervalMs = 1000L),
    )

    private val stateLock = Any()
    private val bindGeneration = AtomicLong(0L)
    private val active = AtomicBoolean(false)

    @Volatile
    private var useFrontCamera: Boolean = false

    @Volatile
    private var analysisExecutor: ExecutorService? = null

    @Volatile
    private var activeBoundSession: VisionBoundSession? = null

    @Volatile
    private var cachedProvider: VisionCameraProviderHandle? = null

    @Volatile
    private var providerRequestInFlight: Boolean = false

    fun isRunning(): Boolean = active.get()

    fun currentFacing(): String = if (useFrontCamera) "front" else "back"

    fun start(frontCamera: Boolean = useFrontCamera) {
        val gen: Long
        val executorToUse: ExecutorService
        val existingProvider: VisionCameraProviderHandle?
        val shouldIssueProviderRequest: Boolean
        synchronized(stateLock) {
            useFrontCamera = frontCamera
            frameGate.reset()
            active.set(true)
            gen = bindGeneration.incrementAndGet()
            executorToUse = analysisExecutor?.takeIf { !it.isShutdown }
                ?: executorFactory().also { analysisExecutor = it }
            existingProvider = cachedProvider
            shouldIssueProviderRequest = existingProvider == null && !providerRequestInFlight
            if (shouldIssueProviderRequest) {
                providerRequestInFlight = true
            }
        }
        if (existingProvider != null) {
            mainExecutor.execute {
                bindForGeneration(existingProvider, gen, executorToUse)
            }
        } else if (shouldIssueProviderRequest) {
            requestProviderSingleFlight()
        }
    }

    fun switchCamera() {
        val gen: Long
        val executorToUse: ExecutorService
        val existingProvider: VisionCameraProviderHandle?
        val shouldIssueProviderRequest: Boolean
        synchronized(stateLock) {
            useFrontCamera = !useFrontCamera
            if (!active.get()) return
            frameGate.reset()
            gen = bindGeneration.incrementAndGet()
            executorToUse = analysisExecutor?.takeIf { !it.isShutdown }
                ?: executorFactory().also { analysisExecutor = it }
            existingProvider = cachedProvider
            shouldIssueProviderRequest = existingProvider == null && !providerRequestInFlight
            if (shouldIssueProviderRequest) {
                providerRequestInFlight = true
            }
        }
        if (existingProvider != null) {
            mainExecutor.execute {
                bindForGeneration(existingProvider, gen, executorToUse)
            }
        } else if (shouldIssueProviderRequest) {
            requestProviderSingleFlight()
        }
    }

    fun stop() {
        val stopGen: Long
        synchronized(stateLock) {
            active.set(false)
            stopGen = bindGeneration.incrementAndGet()
            frameGate.reset()
        }
        mainExecutor.execute {
            val sessionToUnbind: VisionBoundSession?
            val execToShutdown: ExecutorService?
            synchronized(stateLock) {
                if (bindGeneration.get() != stopGen || active.get()) {
                    return@execute
                }
                sessionToUnbind = activeBoundSession
                activeBoundSession = null
                execToShutdown = analysisExecutor
                analysisExecutor = null
            }
            runCatching { sessionToUnbind?.unbind() }
            runCatching { execToShutdown?.shutdown() }
        }
    }

    private fun requestProviderSingleFlight() {
        requestCameraProvider { providerResult ->
            val currentGen: Long
            val currentExec: ExecutorService?
            val shouldBind: Boolean
            synchronized(stateLock) {
                providerRequestInFlight = false
                currentGen = bindGeneration.get()
                shouldBind = active.get()
                currentExec = analysisExecutor?.takeIf { !it.isShutdown }
            }
            providerResult.onSuccess { provider ->
                val bindExec: ExecutorService?
                val stillActive: Boolean
                synchronized(stateLock) {
                    cachedProvider = provider
                    stillActive = active.get() && bindGeneration.get() == currentGen
                    bindExec = if (stillActive) currentExec else null
                }
                if (stillActive && bindExec != null) {
                    bindForGeneration(provider, currentGen, bindExec)
                }
            }.onFailure { err ->
                val shouldNotify: Boolean
                val execToShutdown: ExecutorService?
                synchronized(stateLock) {
                    shouldNotify = active.get() && bindGeneration.get() == currentGen
                    if (shouldNotify) {
                        active.set(false)
                        bindGeneration.incrementAndGet()
                        execToShutdown = analysisExecutor
                        analysisExecutor = null
                    } else {
                        execToShutdown = null
                    }
                }
                runCatching { execToShutdown?.shutdown() }
                if (shouldNotify) {
                    onStateError("Camera initialization failed: ${err.message ?: err.javaClass.simpleName}")
                }
            }
        }
    }

    private fun bindForGeneration(
        provider: VisionCameraProviderHandle,
        expectedGen: Long,
        executor: ExecutorService,
    ) {
        val frontSnapshot: Boolean
        val priorSession: VisionBoundSession?
        synchronized(stateLock) {
            if (!active.get() || bindGeneration.get() != expectedGen || executor.isShutdown) {
                return
            }
            frontSnapshot = useFrontCamera
            priorSession = activeBoundSession
            activeBoundSession = null
        }
        runCatching { priorSession?.unbind() }

        val boundSession = runCatching {
            provider.bind(frontSnapshot, executor) { imageProxy ->
                processImageProxy(imageProxy, expectedGen)
            }
        }.getOrElse { err ->
            val shouldNotify: Boolean
            val execToShutdown: ExecutorService?
            synchronized(stateLock) {
                shouldNotify = active.get() && bindGeneration.get() == expectedGen
                if (shouldNotify) {
                    active.set(false)
                    bindGeneration.incrementAndGet()
                    execToShutdown = analysisExecutor
                    analysisExecutor = null
                } else {
                    execToShutdown = null
                }
            }
            runCatching { execToShutdown?.shutdown() }
            if (shouldNotify) {
                onStateError("Camera bind failed: ${err.message ?: err.javaClass.simpleName}")
            }
            return
        }

        var staleSession: VisionBoundSession? = null
        synchronized(stateLock) {
            if (!active.get() || bindGeneration.get() != expectedGen) {
                staleSession = boundSession
            } else {
                activeBoundSession = boundSession
            }
        }
        staleSession?.let { runCatching { it.unbind() } }
    }

    private fun processImageProxy(imageProxy: ImageProxy, expectedGen: Long) {
        try {
            if (!active.get() || bindGeneration.get() != expectedGen) return
            if (!frameGate.tryAcquireFrameSlot()) return

            val facing = currentFacing()
            val jpeg = encodeImageProxyToJpeg(
                imageProxy = imageProxy,
                maxDimPx = MAX_DIMENSION_PX,
                quality = JPEG_QUALITY,
            ) ?: return
            if (
                active.get() &&
                bindGeneration.get() == expectedGen &&
                jpeg.isNotEmpty() &&
                jpeg.size <= HubAudioWebSocketClient.MAX_VISION_FRAME_BYTES
            ) {
                onJpegFrame(jpeg, facing)
            }
        } catch (_: Throwable) {
            // Skip malformed transient camera buffer without tearing down the live session.
        } finally {
            runCatching { imageProxy.close() }
        }
    }

    companion object {
        private const val MAX_DIMENSION_PX = 768
        private const val JPEG_QUALITY = 75

        private fun encodeImageProxyToJpeg(
            imageProxy: ImageProxy,
            maxDimPx: Int,
            quality: Int,
        ): ByteArray? {
            val plane = imageProxy.planes.firstOrNull() ?: return null
            val width = imageProxy.width
            val height = imageProxy.height
            if (width <= 0 || height <= 0) return null

            val buffer: ByteBuffer = plane.buffer.duplicate()
            buffer.rewind()
            val rowStride = plane.rowStride
            val pixelStride = plane.pixelStride

            var srcBitmap: Bitmap? = null
            var transformed: Bitmap? = null
            return try {
                srcBitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
                if (pixelStride == 4 && rowStride == width * 4) {
                    srcBitmap.copyPixelsFromBuffer(buffer)
                } else {
                    val rowBytes = ByteArray(rowStride)
                    val packed = ByteArray(width * height * 4)
                    var dstOff = 0
                    for (y in 0 until height) {
                        val remaining = buffer.remaining()
                        val toRead = minOf(rowStride, remaining)
                        if (toRead <= 0) break
                        buffer.get(rowBytes, 0, toRead)
                        val copyLen = minOf(width * 4, toRead)
                        System.arraycopy(rowBytes, 0, packed, dstOff, copyLen)
                        dstOff += width * 4
                    }
                    srcBitmap.copyPixelsFromBuffer(ByteBuffer.wrap(packed))
                }

                val rot = imageProxy.imageInfo.rotationDegrees
                val effectiveW = if (rot == 90 || rot == 270) height else width
                val effectiveH = if (rot == 90 || rot == 270) width else height
                val (targetW, targetH) = computeScaledVisionDimensions(effectiveW, effectiveH, maxDimPx)

                val matrix = Matrix().apply {
                    if (rot != 0) {
                        postRotate(rot.toFloat())
                    }
                    val scaleX = targetW.toFloat() / effectiveW.toFloat()
                    val scaleY = targetH.toFloat() / effectiveH.toFloat()
                    if (scaleX < 0.999f || scaleY < 0.999f) {
                        postScale(scaleX, scaleY)
                    }
                }
                transformed = if (rot != 0 || targetW != width || targetH != height) {
                    Bitmap.createBitmap(srcBitmap, 0, 0, width, height, matrix, true)
                } else {
                    srcBitmap
                }

                ByteArrayOutputStream(32_768).use { out ->
                    transformed.compress(Bitmap.CompressFormat.JPEG, quality, out)
                    out.toByteArray()
                }
            } finally {
                if (transformed != null && transformed !== srcBitmap) {
                    transformed.recycle()
                }
                srcBitmap?.recycle()
            }
        }
    }
}
