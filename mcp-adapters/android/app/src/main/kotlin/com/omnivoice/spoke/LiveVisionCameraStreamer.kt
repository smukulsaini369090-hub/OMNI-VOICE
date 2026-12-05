package com.omnivoice.spoke

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Matrix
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
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val lastAcceptedMs = AtomicLong(0L)

    fun tryAcquireFrameSlot(): Boolean {
        val current = nowMs()
        while (true) {
            val prev = lastAcceptedMs.get()
            if (prev != 0L && (current - prev) < minIntervalMs) {
                return false
            }
            if (lastAcceptedMs.compareAndSet(prev, current)) {
                return true
            }
        }
    }

    fun reset() {
        lastAcceptedMs.set(0L)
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

/**
 * Opt-in lifecycle-bound CameraX ~1 FPS JPEG streamer for "Dekh ke bata" live vision.
 * Keeps all image processing strictly in memory (zero disk writes) and unbinds cleanly on stop.
 */
class LiveVisionCameraStreamer(
    private val context: Context,
    private val lifecycleOwner: LifecycleOwner,
    private val previewView: PreviewView,
    private val onJpegFrame: (jpegBytes: ByteArray, facing: String) -> Unit,
    private val onStateError: (String) -> Unit,
) {
    private val frameGate = VisionFrameGate(minIntervalMs = 1000L)
    private val active = AtomicBoolean(false)

    @Volatile
    private var useFrontCamera: Boolean = false

    @Volatile
    private var analysisExecutor: ExecutorService? = null

    @Volatile
    private var boundProvider: ProcessCameraProvider? = null

    fun isRunning(): Boolean = active.get()

    fun currentFacing(): String = if (useFrontCamera) "front" else "back"

    fun start(frontCamera: Boolean = useFrontCamera) {
        useFrontCamera = frontCamera
        frameGate.reset()
        active.set(true)

        val executor = analysisExecutor ?: Executors.newSingleThreadExecutor().also {
            analysisExecutor = it
        }
        val providerFuture = ProcessCameraProvider.getInstance(context)
        providerFuture.addListener(
            {
                if (!active.get()) return@addListener
                val provider = runCatching { providerFuture.get() }.getOrElse { err ->
                    active.set(false)
                    onStateError("Camera initialization failed: ${err.message ?: err.javaClass.simpleName}")
                    return@addListener
                }
                boundProvider = provider
                bindCameraUseCases(provider, executor)
            },
            ContextCompat.getMainExecutor(context),
        )
    }

    fun switchCamera() {
        val nextFront = !useFrontCamera
        useFrontCamera = nextFront
        if (active.get()) {
            val provider = boundProvider
            val executor = analysisExecutor
            if (provider != null && executor != null) {
                bindCameraUseCases(provider, executor)
            } else {
                start(nextFront)
            }
        }
    }

    fun stop() {
        active.set(false)
        frameGate.reset()
        ContextCompat.getMainExecutor(context).execute {
            runCatching { boundProvider?.unbindAll() }
            boundProvider = null
        }
        analysisExecutor?.let { exec ->
            analysisExecutor = null
            runCatching { exec.shutdownNow() }
        }
    }

    private fun bindCameraUseCases(
        provider: ProcessCameraProvider,
        executor: ExecutorService,
    ) {
        val primarySelector = if (useFrontCamera) {
            CameraSelector.DEFAULT_FRONT_CAMERA
        } else {
            CameraSelector.DEFAULT_BACK_CAMERA
        }
        val fallbackSelector = CameraSelector.DEFAULT_BACK_CAMERA

        val preview = Preview.Builder().build().apply {
            surfaceProvider = previewView.surfaceProvider
        }
        val analysis = ImageAnalysis.Builder()
            .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_RGBA_8888)
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()

        analysis.setAnalyzer(executor) { imageProxy ->
            processImageProxy(imageProxy)
        }

        val selectorToUse = runCatching {
            if (provider.hasCamera(primarySelector)) primarySelector else fallbackSelector
        }.getOrDefault(fallbackSelector)

        runCatching {
            provider.unbindAll()
            provider.bindToLifecycle(lifecycleOwner, selectorToUse, preview, analysis)
        }.onFailure { err ->
            active.set(false)
            onStateError("Camera bind failed: ${err.message ?: err.javaClass.simpleName}")
        }
    }

    private fun processImageProxy(imageProxy: ImageProxy) {
        try {
            if (!active.get()) return
            if (!frameGate.tryAcquireFrameSlot()) return

            val jpeg = encodeImageProxyToJpeg(
                imageProxy = imageProxy,
                maxDimPx = MAX_DIMENSION_PX,
                quality = JPEG_QUALITY,
            ) ?: return
            if (active.get() && jpeg.isNotEmpty() && jpeg.size <= HubAudioWebSocketClient.MAX_VISION_FRAME_BYTES) {
                onJpegFrame(jpeg, currentFacing())
            }
        } catch (_: Throwable) {
            // Skip malformed transient camera buffer without tearing down the live session.
        } finally {
            imageProxy.close()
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
