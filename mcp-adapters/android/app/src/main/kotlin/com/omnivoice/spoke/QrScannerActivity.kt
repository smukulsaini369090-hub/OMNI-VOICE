package com.omnivoice.spoke

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.mlkit.vision.barcode.BarcodeScanner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Offline self-contained CameraX + bundled ML Kit QR scanner for 1-tap OMNI-VOICE pairing.
 */
class QrScannerActivity : AppCompatActivity() {

    private lateinit var previewView: PreviewView
    private lateinit var hintTextView: TextView
    private lateinit var torchButton: MaterialButton
    private lateinit var permissionFallbackBox: LinearLayout

    private lateinit var analysisExecutor: ExecutorService
    private lateinit var barcodeScanner: BarcodeScanner
    private val deliveredResult = AtomicBoolean(false)

    @Volatile
    private var boundCamera: Camera? = null

    @Volatile
    private var torchEnabled: Boolean = false

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            permissionFallbackBox.visibility = View.GONE
            startCameraPipeline()
        } else {
            showPermissionFallback("Camera permission is needed to scan the Operator Console pairing QR.")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        analysisExecutor = Executors.newSingleThreadExecutor()
        val scannerOptions = BarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .build()
        barcodeScanner = BarcodeScanning.getClient(scannerOptions)

        val root = FrameLayout(this).apply {
            setBackgroundColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_bg_obsidian))
        }

        previewView = PreviewView(this).apply {
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
        root.addView(
            previewView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )

        val overlay = QrViewfinderOverlayView(this)
        root.addView(
            overlay,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )

        val chromeContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(20), dp(16), dp(20), dp(20))
        }
        ViewCompat.setOnApplyWindowInsetsListener(chromeContainer) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left + dp(20), bars.top + dp(16), bars.right + dp(20), bars.bottom + dp(20))
            insets
        }

        val headerCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(16), dp(12), dp(16), dp(12))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(16).toFloat()
                setColor(0xCC0C111B.toInt())
                setStroke(dp(1), ContextCompat.getColor(this@QrScannerActivity, R.color.omni_border_strong))
            }
        }
        headerCard.addView(
            TextView(this).apply {
                text = "Scan OMNI-VOICE Pairing QR"
                textSize = 17f
                setTypeface(null, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_text_primary))
                gravity = Gravity.CENTER
            },
        )
        hintTextView = TextView(this).apply {
            text = "Point camera at the QR in PC Operator Console (100% offline)."
            textSize = 13f
            setTextColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_text_secondary))
            gravity = Gravity.CENTER
            setPadding(0, dp(4), 0, 0)
        }
        headerCard.addView(hintTextView)
        chromeContainer.addView(
            headerCard,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        val spacer = View(this)
        chromeContainer.addView(
            spacer,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f),
        )

        permissionFallbackBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(dp(16), dp(16), dp(16), dp(16))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(16).toFloat()
                setColor(0xE6121826.toInt())
                setStroke(dp(1), ContextCompat.getColor(this@QrScannerActivity, R.color.omni_warn))
            }
        }
        val grantCamBtn = MaterialButton(this).apply {
            text = "Grant Camera Permission"
            minHeight = dp(48)
            cornerRadius = dp(12)
            backgroundTintList = ColorStateList.valueOf(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_accent_sky))
            setTextColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_bg_obsidian))
            setOnClickListener {
                cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
            }
        }
        val appSettingsBtn = MaterialButton(this).apply {
            text = "Open App Settings"
            minHeight = dp(48)
            cornerRadius = dp(12)
            backgroundTintList = ColorStateList.valueOf(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_bg_well))
            setTextColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_text_primary))
            setOnClickListener {
                val intent = Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:$packageName"),
                )
                runCatching { startActivity(intent) }
            }
        }
        permissionFallbackBox.addView(grantCamBtn)
        permissionFallbackBox.addView(
            appSettingsBtn,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) },
        )
        chromeContainer.addView(
            permissionFallbackBox,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(16) },
        )

        val bottomRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
        }
        torchButton = MaterialButton(this).apply {
            text = "Torch Off"
            minHeight = dp(48)
            cornerRadius = dp(12)
            isAllCaps = false
            backgroundTintList = ColorStateList.valueOf(0xCC0C111B.toInt())
            setTextColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_text_primary))
            strokeWidth = dp(1)
            strokeColor = ColorStateList.valueOf(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_border_strong))
            setOnClickListener {
                val cam = boundCamera ?: return@setOnClickListener
                if (!cam.cameraInfo.hasFlashUnit()) {
                    hintTextView.text = "Device camera has no flash unit."
                    return@setOnClickListener
                }
                torchEnabled = !torchEnabled
                cam.cameraControl.enableTorch(torchEnabled)
                text = if (torchEnabled) "Torch On" else "Torch Off"
            }
        }
        val cancelButton = MaterialButton(this).apply {
            text = "Cancel"
            minHeight = dp(48)
            cornerRadius = dp(12)
            isAllCaps = false
            backgroundTintList = ColorStateList.valueOf(0xCC2B1416.toInt())
            setTextColor(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_err))
            strokeWidth = dp(1)
            strokeColor = ColorStateList.valueOf(ContextCompat.getColor(this@QrScannerActivity, R.color.omni_err))
            setOnClickListener {
                setResult(Activity.RESULT_CANCELED)
                finish()
            }
        }
        bottomRow.addView(
            torchButton,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(10)
            },
        )
        bottomRow.addView(
            cancelButton,
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f),
        )
        chromeContainer.addView(
            bottomRow,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        root.addView(
            chromeContainer,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        setContentView(root)

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            startCameraPipeline()
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun showPermissionFallback(message: String) {
        hintTextView.text = message
        permissionFallbackBox.visibility = View.VISIBLE
    }

    private fun startCameraPipeline() {
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener(
            {
                val cameraProvider = runCatching { providerFuture.get() }.getOrElse { exc ->
                    showPermissionFallback("Unable to initialize camera: ${exc.message ?: exc.javaClass.simpleName}")
                    return@addListener
                }
                val preview = Preview.Builder().build().apply {
                    surfaceProvider = previewView.surfaceProvider
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                    analyzeFrame(imageProxy)
                }

                runCatching {
                    cameraProvider.unbindAll()
                    boundCamera = cameraProvider.bindToLifecycle(
                        this,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis,
                    )
                }.onFailure { exc ->
                    showPermissionFallback("Camera binding failed: ${exc.message ?: exc.javaClass.simpleName}")
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    @OptIn(ExperimentalGetImage::class)
    private fun analyzeFrame(imageProxy: ImageProxy) {
        if (deliveredResult.get()) {
            imageProxy.close()
            return
        }
        val mediaImage = imageProxy.image
        if (mediaImage == null) {
            imageProxy.close()
            return
        }
        val inputImage = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
        barcodeScanner.process(inputImage)
            .addOnSuccessListener { barcodes ->
                if (deliveredResult.get() || barcodes.isEmpty()) return@addOnSuccessListener
                val candidate = barcodes.firstNotNullOfOrNull { barcode ->
                    barcode.rawValue?.trim()?.takeIf { it.isNotEmpty() }
                } ?: return@addOnSuccessListener

                if (isValidOmniPairingQr(candidate)) {
                    if (deliveredResult.compareAndSet(false, true)) {
                        runOnUiThread {
                            setResult(
                                Activity.RESULT_OK,
                                Intent().putExtra(EXTRA_QR_RESULT, candidate),
                            )
                            finish()
                        }
                    }
                } else {
                    runOnUiThread {
                        hintTextView.text =
                            "Ignored non-OMNI QR. Scan the Operator Console Pairing QR."
                    }
                }
            }
            .addOnFailureListener {
                // Keep camera stream running silently across transient blurry frames.
            }
            .addOnCompleteListener {
                imageProxy.close()
            }
    }

    override fun onDestroy() {
        super.onDestroy()
        runCatching {
            boundCamera?.cameraControl?.enableTorch(false)
        }
        runCatching { barcodeScanner.close() }
        runCatching { analysisExecutor.shutdown() }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private class QrViewfinderOverlayView(context: Context) : View(context) {
        private val scrimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = 0x99080C14.toInt()
        }
        private val clearPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            xfermode = PorterDuffXfermode(PorterDuff.Mode.CLEAR)
        }
        private val bracketPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            color = ContextCompat.getColor(context, R.color.omni_accent_sky)
            strokeWidth = 4f * resources.displayMetrics.density
            strokeCap = Paint.Cap.ROUND
        }
        private val frameRect = RectF()

        init {
            setLayerType(LAYER_TYPE_SOFTWARE, null)
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val size = (minOf(width, height) * 0.68f).coerceAtLeast(180f)
            val left = (width - size) / 2f
            val top = (height - size) / 2f
            frameRect.set(left, top, left + size, top + size)

            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), scrimPaint)
            val cornerRadius = 18f * resources.displayMetrics.density
            canvas.drawRoundRect(frameRect, cornerRadius, cornerRadius, clearPaint)

            val arm = 28f * resources.displayMetrics.density
            // Top-left
            canvas.drawLine(frameRect.left, frameRect.top + arm, frameRect.left, frameRect.top, bracketPaint)
            canvas.drawLine(frameRect.left, frameRect.top, frameRect.left + arm, frameRect.top, bracketPaint)
            // Top-right
            canvas.drawLine(frameRect.right - arm, frameRect.top, frameRect.right, frameRect.top, bracketPaint)
            canvas.drawLine(frameRect.right, frameRect.top, frameRect.right, frameRect.top + arm, bracketPaint)
            // Bottom-left
            canvas.drawLine(frameRect.left, frameRect.bottom - arm, frameRect.left, frameRect.bottom, bracketPaint)
            canvas.drawLine(frameRect.left, frameRect.bottom, frameRect.left + arm, frameRect.bottom, bracketPaint)
            // Bottom-right
            canvas.drawLine(frameRect.right - arm, frameRect.bottom, frameRect.right, frameRect.bottom, bracketPaint)
            canvas.drawLine(frameRect.right, frameRect.bottom, frameRect.right, frameRect.bottom - arm, bracketPaint)
        }
    }

    companion object {
        const val EXTRA_QR_RESULT: String = "extra_qr_result"

        fun isValidOmniPairingQr(rawValue: String): Boolean {
            val trimmed = rawValue.trim()
            if (trimmed.isEmpty()) return false
            return runCatching {
                MainActivity.parseAndValidatePairingPayload(trimmed)
            }.isSuccess
        }
    }
}
