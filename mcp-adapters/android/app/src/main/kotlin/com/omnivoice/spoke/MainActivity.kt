package com.omnivoice.spoke

import android.Manifest
import android.app.PendingIntent
import android.app.StatusBarManager
import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.ColorRes
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.Call
import java.io.File
import java.net.URI

data class PairingPayload(
    val hubUrl: String,
    val bearerToken: String,
    val caSha256Fingerprint: String,
    val caCertPath: String,
)

/**
 * Spatial Dark Glassmorphism Material 3 configuration & 10-second QR/JSON pairing activity
 * for the OMNI-VOICE Android Companion Spoke.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var prefs: SharedPreferences
    private lateinit var hubUrlInput: TextInputEditText
    private lateinit var bearerTokenInput: TextInputEditText
    private lateinit var pairingJsonInput: TextInputEditText
    private lateinit var pairingStatusText: TextView
    private lateinit var healthStatusText: TextView
    private lateinit var statusChip: Chip
    private lateinit var micReadyChip: Chip
    private lateinit var a11yReadyChip: Chip
    private lateinit var notifReadyChip: Chip
    private lateinit var batteryReadyChip: Chip
    private lateinit var serviceToggleButton: MaterialButton
    private lateinit var micPermButton: MaterialButton
    private lateinit var updateStatusChip: Chip
    private lateinit var updateSummaryText: TextView
    private lateinit var installUpdateButton: MaterialButton
    private lateinit var checkUpdatesButton: MaterialButton
    private lateinit var topUpdateBannerCard: MaterialCardView
    private lateinit var topUpdateBannerTitle: TextView
    private lateinit var topUpdateBannerActionBtn: MaterialButton
    private lateinit var visionStatusChip: Chip
    private lateinit var visionStatusText: TextView
    private lateinit var cameraPreviewContainer: FrameLayout
    private lateinit var cameraPreviewView: PreviewView
    private lateinit var cameraVisionButton: MaterialButton
    private lateinit var switchCameraButton: MaterialButton
    private lateinit var wakeModelChip: Chip
    private lateinit var wakeStateChip: Chip
    private lateinit var wakeStatusText: TextView
    private lateinit var directTalkSwitch: MaterialSwitch
    private lateinit var resetWakeModelButton: MaterialButton
    private lateinit var setupGuideCard: MaterialCardView
    private lateinit var setupGuideReopenChip: Chip
    private lateinit var setupGuideProgressChip: Chip
    private lateinit var setupGuideStepsContainer: LinearLayout
    private var setupGuideManuallyExpanded: Boolean = false
    private var setupGuideManuallyCollapsed: Boolean = false
    private var suppressDirectTalkCallback: Boolean = false

    @Volatile
    private var cameraVisionStreamer: LiveVisionCameraStreamer? = null

    @Volatile
    private var cameraVisionActive: Boolean = false

    @Volatile
    private var latestReleaseAvailable: AppReleaseInfo? = null

    @Volatile
    private var activeUpdateDialog: AlertDialog? = null

    @Volatile
    private var activeDownloadJob: Job? = null

    @Volatile
    private var activeDownloadCall: Call? = null

    @Volatile
    private var pendingInstallApk: File? = null

    @Volatile
    private var pendingInstallDigest: String = ""

    @Volatile
    private var pendingInstallVerified: Boolean = false

    private val micPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        refreshPermissionLabels(granted)
        refreshReadinessChips()
    }

    private val cameraVisionPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            startCameraVision()
        } else {
            visionStatusText.text =
                "Camera permission is required for opt-in Live Vision ('Dekh ke bata')."
            applyStatusChipStyle(visionStatusChip, "Camera Denied", "warn")
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        healthStatusText.text = if (granted) {
            "Notification permission granted for ongoing voice service."
        } else {
            "Notification permission denied; foreground status may be hidden."
        }
        refreshReadinessChips()
    }

    private val wakeModelPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        wakeStatusText.text = "Validating .tflite wake-word tensor contract..."
        lifecycleScope.launch(Dispatchers.IO) {
            val result = TfliteOpenWakeWordBackend.importAndValidateCustomModel(
                applicationContext,
                uri,
            )
            withContext(Dispatchers.Main) {
                result.onSuccess { desc ->
                    prefs.edit()
                        .putString(TfliteOpenWakeWordBackend.CUSTOM_NAME_PREF_KEY, desc.displayName)
                        .apply()
                    VoiceForegroundService.reloadWakeModelFromControl(applicationContext)
                    wakeStatusText.text =
                        "Custom TFLite model active: ${desc.displayName} (Phrase: ${desc.wakePhraseLabel})."
                    refreshWakeCardControls()
                }.onFailure { err ->
                    wakeStatusText.text = "Invalid .tflite wake model: ${err.message}"
                }
            }
        }
    }

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val rawScan = result.data?.getStringExtra(QrScannerActivity.EXTRA_QR_RESULT)
            ?: result.data?.getStringExtra("SCAN_RESULT")
            ?: result.data?.getStringExtra(Intent.EXTRA_TEXT)
            ?: result.data?.dataString
        if (!rawScan.isNullOrBlank()) {
            pairingJsonInput.setText(rawScan)
            applyPairingJson(rawScan)
        } else if (result.resultCode == RESULT_CANCELED) {
            pairingStatusText.text = "QR scan canceled."
        } else {
            pairingStatusText.text = "No QR payload returned; paste JSON payload below."
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        prefs = createEncryptedPrefs()

        val rootScroll = ScrollView(this).apply {
            background = GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(
                    0xFF0A1424.toInt(),
                    colorOf(R.color.omni_bg_obsidian),
                    colorOf(R.color.omni_bg_obsidian),
                ),
            )
            isVerticalScrollBarEnabled = false
        }
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(18)
            setPadding(pad, dp(12), pad, dp(32))
        }
        ViewCompat.setOnApplyWindowInsetsListener(rootScroll) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        val toolbar = MaterialToolbar(this).apply {
            title = "OMNI-VOICE Android Spoke"
            subtitle = "TLS 1.3 Streamable MCP 2025-03-26 · /ws/audio"
            setTitleTextColor(colorOf(R.color.omni_text_primary))
            setSubtitleTextColor(colorOf(R.color.omni_text_muted))
        }
        container.addView(toolbar)

        topUpdateBannerCard = MaterialCardView(this).apply {
            visibility = View.GONE
            radius = dp(14).toFloat()
            strokeWidth = dp(1)
            strokeColor = colorOf(R.color.omni_accent_sky)
            setCardBackgroundColor(colorOf(R.color.omni_surface_glass))
            cardElevation = 0f
        }
        val topBannerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = android.view.Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(10), dp(12), dp(10))
        }
        topUpdateBannerTitle = TextView(this).apply {
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(colorOf(R.color.omni_text_primary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        topUpdateBannerActionBtn = MaterialButton(this).apply {
            text = "Update"
            minHeight = dp(48)
            setOnClickListener {
                val rel = latestReleaseAvailable
                if (rel != null) {
                    showUpdateAvailableDialog(rel)
                }
            }
        }
        stylePrimaryButton(topUpdateBannerActionBtn, destructive = false)
        topBannerRow.addView(topUpdateBannerTitle)
        topBannerRow.addView(topUpdateBannerActionBtn)
        topUpdateBannerCard.addView(topBannerRow)
        container.addView(topUpdateBannerCard, fullWidthParams(top = 8))

        // Collapsible 4-Step Quick Setup Guide Card (auto-collapses when all 4 steps are ready)
        setupGuideReopenChip = createStatusPillChip(
            SetupGuideEvaluator.COLLAPSED_COMPLETE_CHIP_LABEL,
            "ok",
        ).apply {
            visibility = View.GONE
            isClickable = true
            isFocusable = true
            setOnClickListener {
                setupGuideManuallyExpanded = true
                setupGuideManuallyCollapsed = false
                refreshSetupGuide()
            }
        }
        container.addView(setupGuideReopenChip, fullWidthParams(top = 6))

        val guideSection = createSectionCard(
            title = SetupGuideEvaluator.HEADER_LABEL,
            subtitle = "Complete these 4 steps once to connect voice, screen, and alerts",
        )
        setupGuideCard = guideSection.card
        val guideTopRow = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(8)
            chipSpacingVertical = dp(6)
        }
        setupGuideProgressChip = createStatusPillChip("0 / 4 Ready", "warn")
        val hideGuideBtn = createStatusPillChip("Hide Guide", "neutral").apply {
            isClickable = true
            isFocusable = true
            setOnClickListener {
                setupGuideManuallyCollapsed = true
                setupGuideManuallyExpanded = false
                refreshSetupGuide()
            }
        }
        guideTopRow.addView(setupGuideProgressChip)
        guideTopRow.addView(hideGuideBtn)
        guideSection.content.addView(guideTopRow, fullWidthParams(top = 8))

        setupGuideStepsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        guideSection.content.addView(setupGuideStepsContainer, fullWidthParams(top = 8))
        container.addView(setupGuideCard, fullWidthParams(top = 8))

        // Hero Spatial Control Card
        val statusCard = createSectionCard(
            title = "Live Connection & Service Control",
            subtitle = "16 kHz uplink PCM · 24 kHz barge-in ring playback",
            hero = true,
        )
        val statusChipsRow = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(8)
            chipSpacingVertical = dp(6)
        }
        statusChip = createStatusPillChip("Disconnected", "neutral")
        val protocolChip = createStatusPillChip("MCP Streamable HTTP", "accent")
        statusChipsRow.addView(statusChip)
        statusChipsRow.addView(protocolChip)
        statusCard.content.addView(statusChipsRow, fullWidthParams(top = 8))

        serviceToggleButton = MaterialButton(this).apply {
            text = "Start Voice Spoke"
            setOnClickListener { toggleVoiceService() }
        }
        stylePrimaryButton(serviceToggleButton, destructive = false)
        statusCard.content.addView(serviceToggleButton, fullWidthParams(top = 14))

        val pingBtn = MaterialButton(this).apply {
            text = "Test Connection (/health)"
            setOnClickListener { testHubConnection() }
        }
        styleSecondaryButton(pingBtn)
        statusCard.content.addView(pingBtn, fullWidthParams(top = 8))

        val findHubBtn = MaterialButton(this).apply {
            text = "Auto-Find Hub on Wi-Fi"
            setOnClickListener { findHubOnLan(autoStarted = false) }
        }
        styleSecondaryButton(findHubBtn)
        statusCard.content.addView(findHubBtn, fullWidthParams(top = 8))

        healthStatusText = TextView(this).apply {
            text = "Health check not run yet."
            textSize = 13f
            setTextColor(colorOf(R.color.omni_text_secondary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        statusCard.content.addView(healthStatusText, fullWidthParams(top = 10))
        container.addView(statusCard.card, fullWidthParams(top = 10))

        // On-Device Neural TFLite Wake-Word, Quick Tile & Home Widget Card
        val wakeCard = createSectionCard(
            title = "Neural Wake-Word & Quick Controls",
            subtitle = "On-device LiteRT TFLite pipeline · Zero idle audio upload",
        )
        val wakeChipsRow = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(8)
            chipSpacingVertical = dp(6)
        }
        wakeModelChip = createStatusPillChip("TFLite: Hey Jarvis", "accent")
        wakeStateChip = createStatusPillChip("Standby", "neutral")
        wakeChipsRow.addView(wakeModelChip)
        wakeChipsRow.addView(wakeStateChip)
        wakeCard.content.addView(wakeChipsRow, fullWidthParams(top = 8))

        wakeStatusText = TextView(this).apply {
            text = "3-stage TFLite spotting active (melspectrogram + speech embedding + classifier). Built-in wake phrase: Hey Jarvis; import hey_omni.tflite below or toggle Direct Talk."
            textSize = 13f
            setTextColor(colorOf(R.color.omni_text_secondary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        wakeCard.content.addView(wakeStatusText, fullWidthParams(top = 8))

        val initialDirectTalk = prefs.getBoolean(VoiceForegroundService.KEY_DIRECT_TALK_DEFAULT, false)
        directTalkSwitch = MaterialSwitch(this).apply {
            text = "Direct Talk Mode (Skip Wake Word)"
            isChecked = initialDirectTalk
            minHeight = dp(48)
            setTextColor(colorOf(R.color.omni_text_primary))
            setOnCheckedChangeListener { _, checked ->
                if (suppressDirectTalkCallback) return@setOnCheckedChangeListener
                VoiceForegroundService.setDirectTalkFromControl(applicationContext, checked)
                refreshWakeCardControls()
            }
        }
        wakeCard.content.addView(directTalkSwitch, fullWidthParams(top = 10))

        val importWakeBtn = MaterialButton(this).apply {
            text = "Import Custom .tflite Wake Model"
            setOnClickListener {
                wakeModelPickerLauncher.launch(arrayOf("application/octet-stream", "*/*"))
            }
        }
        styleSecondaryButton(importWakeBtn)
        wakeCard.content.addView(importWakeBtn, fullWidthParams(top = 8))

        resetWakeModelButton = MaterialButton(this).apply {
            text = "Reset to Built-in Hey Jarvis Model"
            visibility = View.GONE
            setOnClickListener {
                TfliteOpenWakeWordBackend.clearCustomModel(applicationContext)
                prefs.edit().remove(TfliteOpenWakeWordBackend.CUSTOM_NAME_PREF_KEY).apply()
                VoiceForegroundService.reloadWakeModelFromControl(applicationContext)
                wakeStatusText.text = "Restored built-in Hey Jarvis TFLite keyword model."
                refreshWakeCardControls()
            }
        }
        styleSecondaryButton(resetWakeModelButton)
        wakeCard.content.addView(resetWakeModelButton, fullWidthParams(top = 8))

        val addQuickTileBtn = MaterialButton(this).apply {
            text = "Add Notification Panel Quick Tile"
            setOnClickListener { requestAddQuickSettingsTile() }
        }
        styleSecondaryButton(addQuickTileBtn)
        wakeCard.content.addView(addQuickTileBtn, fullWidthParams(top = 8))

        val pinWidgetBtn = MaterialButton(this).apply {
            text = "Pin Home Screen Widget"
            setOnClickListener { requestPinHomeWidget() }
        }
        styleSecondaryButton(pinWidgetBtn)
        wakeCard.content.addView(pinWidgetBtn, fullWidthParams(top = 8))
        container.addView(wakeCard.card, fullWidthParams(top = 14))

        // Opt-In Live Camera Vision ("Dekh ke bata") Card
        val visionCard = createSectionCard(
            title = "Live Camera Vision (\"Dekh ke bata\")",
            subtitle = "Opt-in ~1 FPS JPEG stream to Gemini Live · Auto-stops in background",
        )
        val visionChipRow = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(8)
            chipSpacingVertical = dp(6)
        }
        visionStatusChip = createStatusPillChip("Vision Off", "neutral")
        val visionGuardChip = createStatusPillChip("Zero Disk Cache", "accent")
        visionChipRow.addView(visionStatusChip)
        visionChipRow.addView(visionGuardChip)
        visionCard.content.addView(visionChipRow, fullWidthParams(top = 8))

        cameraPreviewContainer = FrameLayout(this).apply {
            visibility = View.GONE
            clipToOutline = true
            background = GradientDrawable().apply {
                setColor(colorOf(R.color.omni_bg_obsidian))
                cornerRadius = dp(14).toFloat()
                setStroke(dp(1), colorOf(R.color.omni_border_strong))
            }
        }
        cameraPreviewView = PreviewView(this).apply {
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
        cameraPreviewContainer.addView(
            cameraPreviewView,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        visionCard.content.addView(
            cameraPreviewContainer,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(210),
            ).apply {
                topMargin = dp(10)
            },
        )

        visionStatusText = TextView(this).apply {
            text = "Off by default. Tap below when you want Gemini Live to see via your phone camera."
            textSize = 13f
            setTextColor(colorOf(R.color.omni_text_secondary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        visionCard.content.addView(visionStatusText, fullWidthParams(top = 8))

        cameraVisionButton = MaterialButton(this).apply {
            text = "Start Camera Vision"
            setOnClickListener { toggleCameraVision() }
        }
        stylePrimaryButton(cameraVisionButton, destructive = false)
        visionCard.content.addView(cameraVisionButton, fullWidthParams(top = 12))

        switchCameraButton = MaterialButton(this).apply {
            text = "Switch Front / Back Camera"
            visibility = View.GONE
            setOnClickListener {
                cameraVisionStreamer?.switchCamera()
                val facing = cameraVisionStreamer?.currentFacing() ?: "back"
                visionStatusText.text = "Camera Vision active (~1 FPS · Lens: $facing)."
            }
        }
        styleSecondaryButton(switchCameraButton)
        visionCard.content.addView(switchCameraButton, fullWidthParams(top = 8))
        container.addView(visionCard.card, fullWidthParams(top = 14))

        // 10-Second Zero-Typing Pairing Card
        val pairingCard = createSectionCard(
            title = "10-Second Quick Pairing",
            subtitle = "Scan QR or paste JSON from PC Operator Console",
        )
        val qrJsonLayout = createStyledInputLayout("Paste QR Pairing JSON payload")
        pairingJsonInput = createStyledEditText(multiline = true)
        qrJsonLayout.addView(pairingJsonInput)
        pairingCard.content.addView(qrJsonLayout, fullWidthParams(top = 10))

        val importBtn = MaterialButton(this).apply {
            text = "Import Pairing JSON"
            setOnClickListener {
                applyPairingJson(pairingJsonInput.text?.toString().orEmpty())
            }
        }
        stylePrimaryButton(importBtn, destructive = false)
        pairingCard.content.addView(importBtn, fullWidthParams(top = 10))

        val scanQrBtn = MaterialButton(this).apply {
            text = "Scan Pairing QR Code"
            setOnClickListener { launchQrScanner() }
        }
        styleSecondaryButton(scanQrBtn)
        pairingCard.content.addView(scanQrBtn, fullWidthParams(top = 8))

        val fetchCaBtn = MaterialButton(this).apply {
            text = "Pin Dev CA from /pairing/ca.crt"
            setOnClickListener { fetchAndPinDevCa() }
        }
        styleSecondaryButton(fetchCaBtn)
        pairingCard.content.addView(fetchCaBtn, fullWidthParams(top = 8))

        val installCaBrowserBtn = MaterialButton(this).apply {
            text = "Open /pairing/ca.crt in Browser"
            setOnClickListener { openCaDownloadInBrowser() }
        }
        styleSecondaryButton(installCaBrowserBtn)
        pairingCard.content.addView(installCaBrowserBtn, fullWidthParams(top = 8))

        pairingStatusText = TextView(this).apply {
            val savedFp = prefs.getString(KEY_CA_SHA256, "").orEmpty()
            text = if (savedFp.isNotBlank()) {
                "Pinned CA fingerprint configured."
            } else {
                "Generate QR in PC Operator Console -> Pair Android."
            }
            textSize = 13f
            setTextColor(colorOf(R.color.omni_text_secondary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        pairingCard.content.addView(pairingStatusText, fullWidthParams(top = 10))
        container.addView(pairingCard.card, fullWidthParams(top = 14))

        // Manual / Stored Configuration Card
        val configCard = createSectionCard(
            title = "Core Hub Pairing Credentials",
            subtitle = "AES-256-GCM EncryptedSharedPreferences · HTTPS required",
        )
        val urlLayout = createStyledInputLayout("Hub HTTPS URL (e.g. https://100.64.0.5:8765)")
        hubUrlInput = createStyledEditText().apply {
            setText(prefs.getString(KEY_HUB_URL, DEFAULT_HUB_URL))
        }
        urlLayout.addView(hubUrlInput)
        configCard.content.addView(urlLayout, fullWidthParams(top = 10))

        val tokenLayout = createStyledInputLayout("OMNI_MCP_BEARER_TOKEN").apply {
            endIconMode = TextInputLayout.END_ICON_PASSWORD_TOGGLE
        }
        bearerTokenInput = createStyledEditText().apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setText(prefs.getString(KEY_BEARER_TOKEN, ""))
        }
        tokenLayout.addView(bearerTokenInput)
        configCard.content.addView(tokenLayout, fullWidthParams(top = 12))

        val saveBtn = MaterialButton(this).apply {
            text = "Save Pairing Credentials"
            setOnClickListener {
                persistConfig()
                pairingStatusText.text = "Saved encrypted HTTPS URL and bearer token."
            }
        }
        styleSecondaryButton(saveBtn)
        configCard.content.addView(saveBtn, fullWidthParams(top = 12))
        container.addView(configCard.card, fullWidthParams(top = 14))

        lifecycleScope.launch {
            VoiceForegroundService.discoveredHubUrl.collect { updated ->
                if (!updated.isNullOrBlank()) {
                    val justUrl = updated.substringBefore(" (").trim()
                    if (justUrl.startsWith("https://")) {
                        hubUrlInput.setText(justUrl)
                        pairingStatusText.text = "Auto-updated Hub URL: $updated"
                    }
                }
            }
        }
        lifecycleScope.launch {
            val savedUrl = prefs.getString(KEY_HUB_URL, "").orEmpty().trim()
            val caPem = prefs.getString(KEY_PAIRED_CA_PEM, null)
            val caSha256 = prefs.getString(KEY_CA_SHA256, null)
            if (!caPem.isNullOrBlank() && !caSha256.isNullOrBlank()) {
                val reachable = if (savedUrl.startsWith("https://")) {
                    runCatching {
                        McpStreamableHttpClient.pingHealth(
                            hubHttpsUrl = savedUrl,
                            pairedCaPem = caPem,
                            expectedSha256Fingerprint = caSha256,
                        )
                    }.isSuccess
                } else {
                    false
                }
                if (!reachable) {
                    findHubOnLan(autoStarted = true)
                }
            }
        }

        // Permissions & OS Bridges Card
        val permCard = createSectionCard(
            title = "Android Permissions & OS Bridges",
            subtitle = "Zero-root UI inspection, quick settings & foreground capture",
        )
        val readyGroup = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(6)
            chipSpacingVertical = dp(6)
        }
        micReadyChip = createStatusPillChip("Mic", "neutral")
        a11yReadyChip = createStatusPillChip("Screen Access", "neutral")
        notifReadyChip = createStatusPillChip("Notification Reply", "neutral")
        batteryReadyChip = createStatusPillChip("Background Run", "neutral")
        readyGroup.addView(micReadyChip)
        readyGroup.addView(a11yReadyChip)
        readyGroup.addView(notifReadyChip)
        readyGroup.addView(batteryReadyChip)
        permCard.content.addView(readyGroup, fullWidthParams(top = 8))

        micPermButton = MaterialButton(this).apply {
            setOnClickListener {
                micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
            }
        }
        styleSecondaryButton(micPermButton)
        permCard.content.addView(micPermButton, fullWidthParams(top = 10))

        val a11yBtn = MaterialButton(this).apply {
            text = "Open Accessibility Settings"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        }
        styleSecondaryButton(a11yBtn)
        permCard.content.addView(a11yBtn, fullWidthParams(top = 8))

        val notifBtn = MaterialButton(this).apply {
            text = "Open Notification Listener Settings"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        }
        styleSecondaryButton(notifBtn)
        permCard.content.addView(notifBtn, fullWidthParams(top = 8))

        val batteryBtn = MaterialButton(this).apply {
            text = "Battery Unrestricted Settings"
            setOnClickListener { openBatteryUnrestrictedSettings() }
        }
        styleSecondaryButton(batteryBtn)
        permCard.content.addView(batteryBtn, fullWidthParams(top = 8))

        val writeSettingsBtn = MaterialButton(this).apply {
            text = "Allow Brightness Write Settings"
            setOnClickListener {
                val intent = Intent(
                    Settings.ACTION_MANAGE_WRITE_SETTINGS,
                    Uri.parse("package:$packageName"),
                )
                runCatching { startActivity(intent) }
            }
        }
        styleSecondaryButton(writeSettingsBtn)
        permCard.content.addView(writeSettingsBtn, fullWidthParams(top = 8))

        val postNotifBtn = MaterialButton(this).apply {
            text = "Allow Ongoing Service Notification"
            setOnClickListener {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
        styleSecondaryButton(postNotifBtn)
        permCard.content.addView(postNotifBtn, fullWidthParams(top = 8))

        val shizukuInitial = prefs.getBoolean(KEY_SHIZUKU_OPT_IN, false)
        ShizukuControlAdapter.setOptInEnabled(shizukuInitial)
        val shizukuSwitch = MaterialSwitch(this).apply {
            text = "Enable Shizuku Privileged Toggles (Optional)"
            isChecked = shizukuInitial
            minHeight = dp(48)
            setTextColor(colorOf(R.color.omni_text_primary))
            setOnCheckedChangeListener { _, checked ->
                prefs.edit().putBoolean(KEY_SHIZUKU_OPT_IN, checked).apply()
                ShizukuControlAdapter.setOptInEnabled(checked)
                healthStatusText.text = if (checked) {
                    if (!ShizukuControlAdapter.isShizukuInstalled(this@MainActivity)) {
                        "Optional Shizuku adapter enabled (install Shizuku Manager or use Accessibility Quick Settings)."
                    } else if (ShizukuControlAdapter.requestPermissionIfNeeded()) {
                        "Optional Shizuku adapter enabled and authorized (strict enum commands only)."
                    } else {
                        "Optional Shizuku adapter enabled (grant permission in Shizuku if prompted)."
                    }
                } else {
                    "Shizuku adapter disabled; using Accessibility Quick Settings."
                }
            }
        }
        permCard.content.addView(shizukuSwitch, fullWidthParams(top = 12))
        container.addView(permCard.card, fullWidthParams(top = 14))

        // App Version & Tamper-Verified In-App OTA Updates Card
        val updatesCard = createSectionCard(
            title = "App Version & OTA Updates",
            subtitle = "Signed GitHub Releases · SHA-256 & certificate verified",
        )
        val versionChips = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(8)
            chipSpacingVertical = dp(6)
        }
        val buildChannel = if (BuildConfig.DEBUG) "Debug" else "Release"
        val installedVerChip = createStatusPillChip(
            "v${BuildConfig.VERSION_NAME} $buildChannel (#${BuildConfig.VERSION_CODE})",
            "accent",
        )
        updateStatusChip = createStatusPillChip("Checking...", "neutral")
        versionChips.addView(installedVerChip)
        versionChips.addView(updateStatusChip)
        updatesCard.content.addView(versionChips, fullWidthParams(top = 8))

        updateSummaryText = TextView(this).apply {
            text = "Checking GitHub Releases for newer builds..."
            textSize = 13f
            setTextColor(colorOf(R.color.omni_text_secondary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        updatesCard.content.addView(updateSummaryText, fullWidthParams(top = 8))

        installUpdateButton = MaterialButton(this).apply {
            text = "Download & Install Update"
            visibility = View.GONE
            setOnClickListener {
                val rel = latestReleaseAvailable
                if (rel != null) {
                    showUpdateAvailableDialog(rel)
                }
            }
        }
        stylePrimaryButton(installUpdateButton, destructive = false)
        updatesCard.content.addView(installUpdateButton, fullWidthParams(top = 12))

        checkUpdatesButton = MaterialButton(this).apply {
            text = "Check GitHub for Updates"
            setOnClickListener { checkForAppUpdates(userTriggered = true) }
        }
        styleSecondaryButton(checkUpdatesButton)
        updatesCard.content.addView(checkUpdatesButton, fullWidthParams(top = 8))
        container.addView(updatesCard.card, fullWidthParams(top = 14))

        rootScroll.addView(container)
        setContentView(rootScroll)

        applyStaggeredEntrance(
            listOf(statusCard.card, wakeCard.card, visionCard.card, pairingCard.card, configCard.card, permCard.card, updatesCard.card),
        )
        VoiceForegroundService.refreshInitialWakeDescriptor(applicationContext)
        refreshWakeCardControls()
        refreshPermissionLabels(hasMicPermission())
        refreshReadinessChips()
        observeServiceState()
        checkForAppUpdates(userTriggered = false)
    }

    override fun onResume() {
        super.onResume()
        isForegrounded.set(true)
        refreshPermissionLabels(hasMicPermission())
        refreshReadinessChips()
        resumePendingApkInstallIfAllowed()
    }

    override fun onPause() {
        isForegrounded.set(false)
        super.onPause()
    }

    override fun onStop() {
        if (cameraVisionActive) {
            stopCameraVision(notifyHub = true)
        }
        super.onStop()
    }

    override fun onDestroy() {
        stopCameraVision(notifyHub = false)
        activeDownloadJob?.cancel()
        runCatching { activeDownloadCall?.cancel() }
        runCatching { activeUpdateDialog?.dismiss() }
        activeUpdateDialog = null
        super.onDestroy()
    }

    private fun hasCameraPermission(): Boolean {
        return ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.CAMERA,
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun toggleCameraVision() {
        cameraVisionButton.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
        if (cameraVisionActive) {
            stopCameraVision(notifyHub = true)
            return
        }
        if (
            !VoiceForegroundService.isServiceRunning.value ||
            VoiceForegroundService.wsConnectionStatus.value != WsConnectionState.CONNECTED
        ) {
            applyStatusChipStyle(visionStatusChip, "Spoke Offline", "warn")
            visionStatusText.text =
                "Start Voice Spoke first so Camera Vision can stream over the encrypted Hub WebSocket."
            return
        }
        if (!hasCameraPermission()) {
            cameraVisionPermissionLauncher.launch(Manifest.permission.CAMERA)
            return
        }
        startCameraVision()
    }

    private fun startCameraVision() {
        if (cameraVisionActive) return
        cameraVisionActive = true
        cameraPreviewContainer.visibility = View.VISIBLE
        switchCameraButton.visibility = View.VISIBLE
        cameraVisionButton.text = "Stop Camera Vision"
        stylePrimaryButton(cameraVisionButton, destructive = true)
        applyStatusChipStyle(visionStatusChip, "Camera Live · 1 FPS", "ok")
        visionStatusText.text = "Streaming ~1 FPS JPEG to Gemini Live..."

        VoiceForegroundService.requestCameraVisionMode(true)
        val streamer = cameraVisionStreamer ?: LiveVisionCameraStreamer(
            context = this,
            lifecycleOwner = this,
            previewView = cameraPreviewView,
            onJpegFrame = { jpegBytes, facing ->
                VoiceForegroundService.sendLiveCameraFrame(jpegBytes, facing)
            },
            onStateError = { errMsg ->
                runOnUiThread {
                    stopCameraVision(notifyHub = true)
                    applyStatusChipStyle(visionStatusChip, "Camera Error", "err")
                    visionStatusText.text = errMsg
                }
            },
        ).also { cameraVisionStreamer = it }
        streamer.start(frontCamera = false)
    }

    private fun stopCameraVision(notifyHub: Boolean) {
        val wasActive = cameraVisionActive
        cameraVisionActive = false
        cameraVisionStreamer?.stop()
        if (::cameraPreviewContainer.isInitialized) {
            cameraPreviewContainer.visibility = View.GONE
            switchCameraButton.visibility = View.GONE
            cameraVisionButton.text = "Start Camera Vision"
            stylePrimaryButton(cameraVisionButton, destructive = false)
            applyStatusChipStyle(visionStatusChip, "Vision Off", "neutral")
            if (wasActive) {
                visionStatusText.text = "Camera Vision stopped cleanly."
            }
        }
        if (notifyHub && wasActive) {
            VoiceForegroundService.requestCameraVisionMode(false)
        }
    }

    private fun observeServiceState() {
        lifecycleScope.launch {
            combine(
                VoiceForegroundService.isServiceRunning,
                VoiceForegroundService.wsConnectionStatus,
            ) { running, wsState ->
                running to wsState
            }.collect { (running, wsState) ->
                serviceToggleButton.text = if (running) "Stop Voice Spoke" else "Start Voice Spoke"
                stylePrimaryButton(serviceToggleButton, destructive = running)
                if (!running) {
                    applyStatusChipStyle(statusChip, "Service Stopped", "neutral")
                    if (cameraVisionActive) {
                        stopCameraVision(notifyHub = false)
                    }
                } else {
                    val level = when (wsState) {
                        WsConnectionState.CONNECTED -> "ok"
                        WsConnectionState.CONNECTING -> "warn"
                        WsConnectionState.ERROR -> "err"
                        WsConnectionState.DISCONNECTED -> "neutral"
                    }
                    applyStatusChipStyle(statusChip, wsState.label, level)
                }
            }
        }
        lifecycleScope.launch {
            combine(
                VoiceForegroundService.wakeWordStatus,
                VoiceForegroundService.isMicMuted,
                VoiceForegroundService.isDirectTalkActive,
                VoiceForegroundService.isServiceRunning,
            ) { wakeUi, muted, directTalk, running ->
                listOf(wakeUi, muted, directTalk, running)
            }.collect { parts ->
                val wakeUi = parts[0] as WakeWordUiState
                val muted = parts[1] as Boolean
                val directTalk = parts[2] as Boolean
                val running = parts[3] as Boolean
                renderWakeStatus(wakeUi, muted, directTalk, running)
            }
        }
    }

    private fun refreshWakeCardControls() {
        val customName = prefs.getString(TfliteOpenWakeWordBackend.CUSTOM_NAME_PREF_KEY, null)
        val desc = TfliteOpenWakeWordBackend.resolveActiveDescriptor(applicationContext, customName)
        resetWakeModelButton.visibility = if (desc.isCustom) View.VISIBLE else View.GONE
        applyStatusChipStyle(
            wakeModelChip,
            if (desc.isCustom) "Custom: ${desc.wakePhraseLabel}" else "TFLite: ${desc.wakePhraseLabel}",
            "accent",
        )
    }

    private fun renderWakeStatus(
        wakeUi: WakeWordUiState,
        muted: Boolean,
        directTalk: Boolean,
        running: Boolean,
    ) {
        suppressDirectTalkCallback = true
        directTalkSwitch.isChecked = directTalk
        suppressDirectTalkCallback = false
        resetWakeModelButton.visibility = if (wakeUi.isCustomModel) View.VISIBLE else View.GONE

        applyStatusChipStyle(
            wakeModelChip,
            wakeUi.backendLabel,
            if (wakeUi.usingTflite || !running) "accent" else "warn",
        )

        val (label, level) = when {
            !running -> "Standby" to "neutral"
            muted -> "Muted" to "warn"
            directTalk -> "Direct Talk" to "ok"
            wakeUi.wakeTriggeredActive -> "Wake Active" to "ok"
            else -> "Waiting (${wakeUi.wakePhraseLabel})" to "neutral"
        }
        applyStatusChipStyle(wakeStateChip, label, level)

        if (!wakeUi.initDiagnostic.isNullOrBlank()) {
            wakeStatusText.text = wakeUi.initDiagnostic
        } else if (running) {
            val pct = (wakeUi.lastScore * 100f).toInt().coerceIn(0, 100)
            wakeStatusText.text =
                "${wakeUi.backendLabel} · Confidence: ${pct}% · Triggers: ${wakeUi.wakeCount}. Say '${wakeUi.wakePhraseLabel}' or enable Direct Talk."
        }
    }

    private fun requestAddQuickSettingsTile() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val sbm = getSystemService(StatusBarManager::class.java)
            if (sbm != null) {
                sbm.requestAddTileService(
                    ComponentName(this, OmniQuickTileService::class.java),
                    getString(R.string.quick_tile_label),
                    Icon.createWithResource(this, R.drawable.ic_stat_omni_voice),
                    ContextCompat.getMainExecutor(this),
                ) { resultCode ->
                    wakeStatusText.text = when (resultCode) {
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED ->
                            "OMNI Voice Quick Tile added to your Notification Panel."
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED ->
                            "OMNI Voice Quick Tile is already in your Quick Settings."
                        else ->
                            "Quick Tile add canceled; you can still drag 'OMNI Voice' from Quick Settings Edit."
                    }
                }
                return
            }
        }
        wakeStatusText.text =
            "Swipe down twice -> Edit Quick Settings -> drag 'OMNI Voice' into active tiles."
    }

    private fun requestPinHomeWidget() {
        val manager = AppWidgetManager.getInstance(this)
        val provider = ComponentName(this, OmniVoiceWidgetProvider::class.java)
        if (!manager.isRequestPinAppWidgetSupported) {
            wakeStatusText.text =
                "Launcher does not support auto-pinning; long-press Home Screen -> Widgets -> OMNI-VOICE."
            return
        }
        val callbackIntent = PendingIntent.getBroadcast(
            this,
            501,
            Intent(this, OmniVoiceWidgetProvider::class.java).apply {
                action = AppWidgetManager.ACTION_APPWIDGET_UPDATE
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val requested = manager.requestPinAppWidget(provider, null, callbackIntent)
        wakeStatusText.text = if (requested) {
            "Confirm the launcher prompt to place the OMNI-VOICE Home Widget."
        } else {
            "Unable to request Home Widget pin; add OMNI-VOICE from launcher Widgets."
        }
    }

    private fun applyPairingJson(rawJson: String) {
        val result = runCatching { parseAndValidatePairingPayload(rawJson) }
        result.onSuccess { parsed ->
            hubUrlInput.setText(parsed.hubUrl)
            bearerTokenInput.setText(parsed.bearerToken)
            prefs.edit()
                .putString(KEY_HUB_URL, parsed.hubUrl)
                .putString(KEY_BEARER_TOKEN, parsed.bearerToken)
                .putString(KEY_CA_SHA256, parsed.caSha256Fingerprint)
                .apply()
            pairingStatusText.text = "Imported pairing config. Fetching & pinning CA cert..."
            refreshSetupGuide()
            if (parsed.caSha256Fingerprint.isNotBlank()) {
                fetchAndPinDevCa()
            }
        }.onFailure { err ->
            pairingStatusText.text = "Invalid pairing JSON: ${err.message}"
        }
    }

    private fun launchQrScanner() {
        val scannerIntent = Intent(this, QrScannerActivity::class.java)
        qrScanLauncher.launch(scannerIntent)
    }

    private fun findHubOnLan(autoStarted: Boolean) {
        val caPem = prefs.getString(KEY_PAIRED_CA_PEM, null)
        val caSha256 = prefs.getString(KEY_CA_SHA256, null)
        val currentUrl = hubUrlInput.text?.toString().orEmpty().trim()
        if (caPem.isNullOrBlank() || caSha256.isNullOrBlank()) {
            if (!autoStarted) {
                healthStatusText.text =
                    "Pair once via Scan Pairing QR Code (or Pin Dev CA) first so LAN discovery can verify the Hub certificate."
            }
            return
        }
        healthStatusText.text = "Scanning Wi-Fi (_omnivoice._tcp + pinned TLS)..."
        lifecycleScope.launch {
            val found = LanHubDiscoveryManager.discoverMatchingHub(
                context = applicationContext,
                pairedCaPem = caPem,
                caSha256Fingerprint = caSha256,
                currentConfiguredUrl = currentUrl,
            )
            if (found != null) {
                hubUrlInput.setText(found.hubBaseUrl)
                persistConfig()
                pairingStatusText.text = "Auto-discovered Hub (${found.source}) -> ${found.hubBaseUrl}"
                healthStatusText.text = "Hub Reachable (${found.source}): ${found.hubBaseUrl}"
                if (VoiceForegroundService.isServiceRunning.value) {
                    val updateIntent = Intent(this@MainActivity, VoiceForegroundService::class.java).apply {
                        action = VoiceForegroundService.ACTION_RECONNECT_HUB
                    }
                    ContextCompat.startForegroundService(this@MainActivity, updateIntent)
                }
            } else if (!autoStarted) {
                healthStatusText.text =
                    "No pinned OMNI-VOICE Hub found on current Wi-Fi/Hotspot. Check PC app is running and on same network."
            }
        }
    }

    private fun fetchAndPinDevCa() {
        val (hubUrl, _) = persistConfig()
        val fp = prefs.getString(KEY_CA_SHA256, "").orEmpty()
        if (fp.isBlank()) {
            pairingStatusText.text = "Import QR/JSON pairing payload first so SHA-256 CA pin is known."
            return
        }
        pairingStatusText.text = "Fetching & verifying CA from $hubUrl/pairing/ca.crt..."
        lifecycleScope.launch {
            val outcome = runCatching {
                McpStreamableHttpClient.fetchAndVerifyDevCaPem(hubUrl, fp)
            }
            outcome.onSuccess { pem ->
                prefs.edit().putString(KEY_PAIRED_CA_PEM, pem).apply()
                pairingStatusText.text = "Dev CA verified & pinned inside EncryptedSharedPreferences."
            }.onFailure { err ->
                pairingStatusText.text = "CA pin failed: ${err.message}"
            }
        }
    }

    private fun openCaDownloadInBrowser() {
        val (hubUrl, _) = persistConfig()
        val base = hubUrl.trim().trimEnd('/')
        if (!base.startsWith("https://")) {
            pairingStatusText.text = "Hub URL must start with https:// before downloading ca.crt."
            return
        }
        val uri = Uri.parse("$base/pairing/ca.crt")
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, uri)) }.onFailure { err ->
            pairingStatusText.text = "Unable to open browser: ${err.message}"
        }
    }

    private fun testHubConnection() {
        val (hubUrl, bearer) = persistConfig()
        val caPem = prefs.getString(KEY_PAIRED_CA_PEM, null)
        val fp = prefs.getString(KEY_CA_SHA256, null)
        healthStatusText.text = "Pinging $hubUrl/health over TLS 1.3..."
        lifecycleScope.launch {
            val outcome = runCatching {
                McpStreamableHttpClient.pingHealth(hubUrl, caPem, fp, bearer)
            }
            outcome.onSuccess { msg ->
                healthStatusText.text = "Hub Ping: $msg"
            }.onFailure { err ->
                healthStatusText.text = "Hub Ping Error: ${err.message}"
            }
        }
    }

    private fun persistConfig(): Pair<String, String> {
        val url = hubUrlInput.text?.toString().orEmpty().trim()
        val token = bearerTokenInput.text?.toString().orEmpty().trim()
        prefs.edit()
            .putString(KEY_HUB_URL, url)
            .putString(KEY_BEARER_TOKEN, token)
            .apply()
        if (::setupGuideCard.isInitialized) {
            refreshSetupGuide()
        }
        return url to token
    }

    private fun toggleVoiceService() {
        if (VoiceForegroundService.isServiceRunning.value) {
            val stopIntent = Intent(this, VoiceForegroundService::class.java).apply {
                action = VoiceForegroundService.ACTION_STOP_SPOKE
            }
            startService(stopIntent)
            return
        }
        if (!hasMicPermission()) {
            micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
            return
        }
        val (url, _) = persistConfig()
        val startIntent = Intent(this, VoiceForegroundService::class.java).apply {
            putExtra(VoiceForegroundService.EXTRA_HUB_MCP_URL, url)
            putExtra(
                VoiceForegroundService.EXTRA_DIRECT_TALK_MODE,
                prefs.getBoolean(VoiceForegroundService.KEY_DIRECT_TALK_DEFAULT, false),
            )
        }
        ContextCompat.startForegroundService(this, startIntent)
    }

    private fun openBatteryUnrestrictedSettings() {
        val requestIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
        runCatching { startActivity(requestIntent) }.onFailure {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
    }

    private fun hasMicPermission(): Boolean {
        return ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun isAccessibilityEnabled(): Boolean {
        val enabled = runCatching {
            Settings.Secure.getString(
                contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            )
        }.getOrNull().orEmpty()
        return enabled.contains(packageName, ignoreCase = true)
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val enabled = runCatching {
            Settings.Secure.getString(contentResolver, "enabled_notification_listeners")
        }.getOrNull().orEmpty()
        return enabled.contains(packageName, ignoreCase = true)
    }

    private fun isBatteryUnrestricted(): Boolean {
        val pm = getSystemService(PowerManager::class.java) ?: return false
        return runCatching { pm.isIgnoringBatteryOptimizations(packageName) }.getOrDefault(false)
    }

    private fun refreshPermissionLabels(micGranted: Boolean) {
        micPermButton.text = if (micGranted) {
            "Microphone Permission Granted"
        } else {
            "Grant Microphone Permission"
        }
    }

    private fun hasNotificationPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun refreshSetupGuide() {
        if (!::setupGuideCard.isInitialized || !::setupGuideStepsContainer.isInitialized) return
        val snap = SetupGuideEvaluator.evaluate(
            micGranted = hasMicPermission(),
            notificationsGranted = hasNotificationPermission(),
            accessibilityEnabled = isAccessibilityEnabled(),
            notificationListenerEnabled = isNotificationListenerEnabled(),
            hubUrl = prefs.getString(KEY_HUB_URL, "").orEmpty(),
            caSha256Fingerprint = prefs.getString(KEY_CA_SHA256, "").orEmpty(),
            bearerToken = prefs.getString(KEY_BEARER_TOKEN, "").orEmpty(),
        )
        applyStatusChipStyle(
            setupGuideProgressChip,
            "${snap.completedCount} / ${snap.totalCount} Ready",
            if (snap.allComplete) "ok" else "warn",
        )
        setupGuideReopenChip.text = snap.collapsedChipLabel
        val showCollapsedChip = (snap.shouldAutoCollapse && !setupGuideManuallyExpanded) ||
            setupGuideManuallyCollapsed
        setupGuideReopenChip.visibility = if (showCollapsedChip) View.VISIBLE else View.GONE
        setupGuideCard.visibility = if (showCollapsedChip) View.GONE else View.VISIBLE
        if (showCollapsedChip) return

        setupGuideStepsContainer.removeAllViews()
        snap.steps.forEach { step ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                val p = dp(10)
                setPadding(p, p, p, p)
                background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(12).toFloat()
                    setColor(if (step.done) 0x2210B981 else 0x1F38BDF8)
                    setStroke(dp(1), if (step.done) 0x6634D399 else 0x4064748B)
                }
            }
            val header = TextView(this).apply {
                text = (if (step.done) "\u2713 " else "\u25CB ") + step.title
                textSize = 14f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(colorOf(if (step.done) R.color.omni_ok else R.color.omni_text_primary))
            }
            val detail = TextView(this).apply {
                text = step.detail
                textSize = 12f
                setTextColor(colorOf(R.color.omni_text_secondary))
            }
            row.addView(header)
            row.addView(detail, fullWidthParams(top = 2))
            if (!step.done) {
                val actionBtn = MaterialButton(this).apply {
                    text = step.actionLabel
                    setOnClickListener { handleSetupGuideAction(step.id) }
                }
                styleSecondaryButton(actionBtn)
                row.addView(actionBtn, fullWidthParams(top = 6))
            }
            setupGuideStepsContainer.addView(row, fullWidthParams(top = 8))
        }
    }

    private fun handleSetupGuideAction(stepId: SetupGuideStepId) {
        when (stepId) {
            SetupGuideStepId.MIC_AND_NOTIFICATIONS -> {
                if (!hasMicPermission()) {
                    micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            SetupGuideStepId.ACCESSIBILITY -> {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
            SetupGuideStepId.NOTIFICATION_LISTENER -> {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
            SetupGuideStepId.HUB_QR_PAIRING -> {
                launchQrScanner()
            }
        }
    }

    private fun refreshReadinessChips() {
        val micOk = hasMicPermission()
        val a11yOk = isAccessibilityEnabled()
        val notifOk = isNotificationListenerEnabled()
        val battOk = isBatteryUnrestricted()
        applyStatusChipStyle(micReadyChip, if (micOk) "Mic Ready" else "Mic Needed", if (micOk) "ok" else "warn")
        applyStatusChipStyle(
            a11yReadyChip,
            if (a11yOk) "Screen Access Ready" else "Screen Access Off",
            if (a11yOk) "ok" else "warn",
        )
        applyStatusChipStyle(
            notifReadyChip,
            if (notifOk) "Notification Reply Ready" else "Notification Reply Off",
            if (notifOk) "ok" else "warn",
        )
        applyStatusChipStyle(
            batteryReadyChip,
            if (battOk) "Background Run Ready" else "Battery Saver On",
            if (battOk) "ok" else "neutral",
        )
        refreshSetupGuide()
    }

    private fun createEncryptedPrefs(): SharedPreferences {
        fun openPrefs(): SharedPreferences {
            val masterKey = MasterKey.Builder(applicationContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                applicationContext,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        }
        return runCatching { openPrefs() }.getOrElse {
            runCatching { deleteSharedPreferences(PREFS_NAME) }
            openPrefs()
        }
    }

    private fun colorOf(@ColorRes resId: Int): Int = ContextCompat.getColor(this, resId)

    private fun createStatusPillChip(label: String, level: String): Chip {
        return Chip(this).apply {
            isCheckable = false
            isClickable = false
            textSize = 12f
            chipCornerRadius = dp(999).toFloat()
            chipStrokeWidth = dp(1).toFloat()
            applyStatusChipStyle(this, label, level)
        }
    }

    private fun applyStatusChipStyle(chip: Chip, label: String, level: String) {
        val (bgRes, fgRes, strokeRes) = when (level) {
            "ok" -> Triple(R.color.omni_pill_ok_bg, R.color.omni_ok, R.color.omni_ok)
            "warn" -> Triple(R.color.omni_pill_warn_bg, R.color.omni_warn, R.color.omni_warn)
            "err" -> Triple(R.color.omni_pill_err_bg, R.color.omni_err, R.color.omni_err)
            "accent" -> Triple(R.color.omni_pill_neutral_bg, R.color.omni_accent_sky, R.color.omni_border_strong)
            else -> Triple(R.color.omni_pill_neutral_bg, R.color.omni_text_secondary, R.color.omni_border_subtle)
        }
        chip.text = label
        chip.chipBackgroundColor = ColorStateList.valueOf(colorOf(bgRes))
        chip.setTextColor(colorOf(fgRes))
        chip.chipStrokeColor = ColorStateList.valueOf(colorOf(strokeRes))
    }

    private fun stylePrimaryButton(button: MaterialButton, destructive: Boolean) {
        button.minHeight = dp(48)
        button.cornerRadius = dp(12)
        button.isAllCaps = false
        button.textSize = 14f
        if (destructive) {
            button.backgroundTintList = ColorStateList.valueOf(colorOf(R.color.omni_pill_err_bg))
            button.setTextColor(colorOf(R.color.omni_err))
            button.strokeWidth = dp(1)
            button.strokeColor = ColorStateList.valueOf(colorOf(R.color.omni_err))
        } else {
            button.backgroundTintList = ColorStateList.valueOf(colorOf(R.color.omni_accent_sky))
            button.setTextColor(colorOf(R.color.omni_bg_obsidian))
            button.strokeWidth = 0
        }
    }

    private fun styleSecondaryButton(button: MaterialButton) {
        button.minHeight = dp(48)
        button.cornerRadius = dp(12)
        button.isAllCaps = false
        button.textSize = 13.5f
        button.backgroundTintList = ColorStateList.valueOf(colorOf(R.color.omni_bg_well))
        button.setTextColor(colorOf(R.color.omni_text_primary))
        button.strokeWidth = dp(1)
        button.strokeColor = ColorStateList.valueOf(colorOf(R.color.omni_border_subtle))
    }

    private fun createStyledInputLayout(hintText: String): TextInputLayout {
        return TextInputLayout(this).apply {
            hint = hintText
            boxBackgroundMode = TextInputLayout.BOX_BACKGROUND_OUTLINE
            boxBackgroundColor = colorOf(R.color.omni_bg_well)
            boxStrokeColor = colorOf(R.color.omni_accent_sky)
            defaultHintTextColor = ColorStateList.valueOf(colorOf(R.color.omni_text_muted))
            val radiusPx = dp(12).toFloat()
            setBoxCornerRadii(radiusPx, radiusPx, radiusPx, radiusPx)
        }
    }

    private fun createStyledEditText(multiline: Boolean = false): TextInputEditText {
        return TextInputEditText(this).apply {
            setTextColor(colorOf(R.color.omni_text_primary))
            textSize = 14f
            if (multiline) {
                maxLines = 4
            }
        }
    }

    private fun applyStaggeredEntrance(cards: List<View>) {
        val animScale = runCatching {
            Settings.Global.getFloat(contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        }.getOrDefault(1f)
        if (animScale <= 0f) return
        val interp = DecelerateInterpolator()
        cards.forEachIndexed { idx, view ->
            view.alpha = 0f
            view.translationY = dp(10).toFloat()
            view.animate()
                .alpha(1f)
                .translationY(0f)
                .setStartDelay((idx * 40).toLong())
                .setDuration(220L)
                .setInterpolator(interp)
                .start()
        }
    }

    private data class SectionCard(val card: MaterialCardView, val content: LinearLayout)

    private fun createSectionCard(
        title: String,
        subtitle: String? = null,
        hero: Boolean = false,
    ): SectionCard {
        val card = MaterialCardView(this).apply {
            setCardBackgroundColor(colorOf(R.color.omni_surface_glass))
            cardElevation = dp(4).toFloat()
            strokeColor = colorOf(if (hero) R.color.omni_border_strong else R.color.omni_border_specular)
            strokeWidth = dp(1)
            radius = dp(16).toFloat()
        }
        val inner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, pad)
            background = GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(
                    colorOf(if (hero) R.color.omni_surface_hero_top else R.color.omni_surface_raised),
                    colorOf(R.color.omni_surface_glass),
                ),
            )
        }
        val header = TextView(this).apply {
            text = title
            textSize = 15.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(colorOf(R.color.omni_text_primary))
        }
        inner.addView(header)
        if (!subtitle.isNullOrBlank()) {
            val subView = TextView(this).apply {
                text = subtitle
                textSize = 12f
                setTextColor(colorOf(R.color.omni_text_muted))
            }
            inner.addView(subView, fullWidthParams(top = 2))
        }
        card.addView(inner)
        return SectionCard(card, inner)
    }

    private fun fullWidthParams(top: Int = 0): LinearLayout.LayoutParams {
        return LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(top)
        }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun checkForAppUpdates(userTriggered: Boolean) {
        applyStatusChipStyle(updateStatusChip, "Checking...", "neutral")
        if (userTriggered) {
            updateSummaryText.text = "Checking GitHub Releases (v${BuildConfig.VERSION_NAME})..."
            checkUpdatesButton.isEnabled = false
        }
        lifecycleScope.launch {
            val outcome = AppUpdateManager.checkForUpdate()
            checkUpdatesButton.isEnabled = true
            val bannerState = UpdateBannerPolicy.evaluate(outcome)
            topUpdateBannerCard.visibility = if (bannerState.visible) View.VISIBLE else View.GONE
            if (bannerState.visible) {
                topUpdateBannerTitle.text = bannerState.title
                topUpdateBannerActionBtn.text = bannerState.actionLabel
            }
            when (outcome) {
                is UpdateCheckOutcome.UpdateAvailable -> {
                    latestReleaseAvailable = outcome.release
                    applyStatusChipStyle(updateStatusChip, "v${outcome.release.versionName} Available", "warn")
                    val sizeMb = if (outcome.release.apkSizeBytes > 0L) {
                        " (%.1f MB)".format(outcome.release.apkSizeBytes / (1024.0 * 1024.0))
                    } else {
                        ""
                    }
                    updateSummaryText.text =
                        "New version ${outcome.release.tagName}$sizeMb is ready. Tap below to install in-place."
                    installUpdateButton.text = "Update to ${outcome.release.tagName}"
                    installUpdateButton.visibility = View.VISIBLE
                    val dismissedVer = prefs.getString(KEY_UPDATE_DISMISSED_VERSION, "").orEmpty()
                    val dismissedAt = prefs.getLong(KEY_UPDATE_DISMISSED_AT_MS, 0L)
                    if (
                        UpdateBannerPolicy.shouldAutoShowModal(
                            userTriggered = userTriggered,
                            dismissedVersion = dismissedVer,
                            dismissedAtEpochMs = dismissedAt,
                            candidateVersion = outcome.release.versionName,
                        )
                    ) {
                        showUpdateAvailableDialog(outcome.release)
                    }
                }
                is UpdateCheckOutcome.UpToDate -> {
                    latestReleaseAvailable = null
                    installUpdateButton.visibility = View.GONE
                    applyStatusChipStyle(updateStatusChip, "Up to Date", "ok")
                    updateSummaryText.text =
                        "Running latest release v${outcome.installedVersionName} (GitHub: v${outcome.latestVersionName})."
                }
                is UpdateCheckOutcome.Failed -> {
                    latestReleaseAvailable = null
                    installUpdateButton.visibility = View.GONE
                    applyStatusChipStyle(
                        updateStatusChip,
                        if (userTriggered) "Check Failed" else "Offline",
                        "neutral",
                    )
                    updateSummaryText.text = if (userTriggered) {
                        "Update check failed: ${outcome.reason}"
                    } else {
                        "Could not reach GitHub now. Tap Check GitHub for Updates when online."
                    }
                }
            }
        }
    }

    private fun showUpdateAvailableDialog(release: AppReleaseInfo) {
        if (isFinishing || isDestroyed) return
        runCatching { activeUpdateDialog?.dismiss() }

        val dialogContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(18), dp(20), dp(18))
            background = GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                intArrayOf(colorOf(R.color.omni_surface_hero_top), colorOf(R.color.omni_surface_glass)),
            ).apply {
                cornerRadius = dp(18).toFloat()
                setStroke(dp(1), colorOf(R.color.omni_border_strong))
            }
        }

        val titleView = TextView(this).apply {
            text = "Update Available (${release.tagName})"
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(colorOf(R.color.omni_text_primary))
        }
        dialogContent.addView(titleView)

        val pillRow = ChipGroup(this).apply {
            chipSpacingHorizontal = dp(8)
            chipSpacingVertical = dp(6)
        }
        pillRow.addView(createStatusPillChip("Installed v${BuildConfig.VERSION_NAME}", "neutral"))
        pillRow.addView(createStatusPillChip("New v${release.versionName}", "ok"))
        if (release.apkSizeBytes > 0L) {
            val mbLabel = "%.1f MB".format(release.apkSizeBytes / (1024.0 * 1024.0))
            pillRow.addView(createStatusPillChip(mbLabel, "accent"))
        }
        dialogContent.addView(pillRow, fullWidthParams(top = 10))

        val stepText = TextView(this).apply {
            text = "Ready to download official APK & verify SHA-256 + certificate."
            textSize = 13f
            setTextColor(colorOf(R.color.omni_text_secondary))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        dialogContent.addView(stepText, fullWidthParams(top = 10))

        val progressBar = LinearProgressIndicator(this).apply {
            visibility = View.GONE
            max = 100
            progress = 0
            trackThickness = dp(6)
            trackCornerRadius = dp(6)
            setIndicatorColor(colorOf(R.color.omni_accent_sky))
            trackColor = colorOf(R.color.omni_bg_well)
        }
        dialogContent.addView(progressBar, fullWidthParams(top = 10))

        val notesScroll = ScrollView(this).apply {
            background = GradientDrawable().apply {
                setColor(colorOf(R.color.omni_bg_well))
                cornerRadius = dp(12).toFloat()
                setStroke(dp(1), colorOf(R.color.omni_border_subtle))
            }
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        val notesText = TextView(this).apply {
            text = release.releaseNotes
            textSize = 12.5f
            setTextColor(colorOf(R.color.omni_text_secondary))
        }
        notesScroll.addView(notesText)
        dialogContent.addView(
            notesScroll,
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(130)).apply {
                topMargin = dp(12)
            },
        )

        val actionBtn = MaterialButton(this).apply {
            text = "Download & Install"
        }
        stylePrimaryButton(actionBtn, destructive = false)
        dialogContent.addView(actionBtn, fullWidthParams(top = 14))

        val dismissBtn = MaterialButton(this).apply {
            text = "Later"
        }
        styleSecondaryButton(dismissBtn)
        dialogContent.addView(dismissBtn, fullWidthParams(top = 8))

        val dialog = MaterialAlertDialogBuilder(this)
            .setView(dialogContent)
            .setCancelable(true)
            .create()
        dialog.window?.setBackgroundDrawableResource(android.R.color.transparent)
        activeUpdateDialog = dialog

        actionBtn.setOnClickListener {
            actionBtn.isEnabled = false
            actionBtn.text = "Downloading..."
            dismissBtn.text = "Cancel Download"
            progressBar.visibility = View.VISIBLE
            progressBar.isIndeterminate = true

            activeDownloadJob?.cancel()
            activeDownloadJob = lifecycleScope.launch {
                val prep = AppUpdateManager.downloadAndVerifyUpdate(
                    context = applicationContext,
                    release = release,
                    onProgress = { progress ->
                        runOnUiThread {
                            stepText.text =
                                "Step ${progress.stepIndex} of ${progress.stepTotal}: ${progress.stageLabel}"
                            if (progress.percent > 0) {
                                progressBar.isIndeterminate = false
                                progressBar.setProgressCompat(progress.percent, true)
                            }
                        }
                    },
                    onActiveCallChanged = { call -> activeDownloadCall = call },
                )

                when (prep) {
                    is InstallPreparationResult.ReadyToInstall -> {
                        stepText.text = if (prep.checksumVerified) {
                            "Step 3 of 3: SHA-256 & signature verified. Opening installer..."
                        } else {
                            "Step 3 of 3: Package signature verified. Opening installer..."
                        }
                        dialogContent.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                        runCatching { dialog.dismiss() }
                        launchVerifiedInstaller(prep.apkFile)
                    }
                    is InstallPreparationResult.PermissionRequired -> {
                        pendingInstallApk = prep.apkFile
                        pendingInstallDigest = prep.sha256Digest
                        pendingInstallVerified = prep.checksumVerified
                        stepText.text =
                            "Enable 'Allow from this source' in Android Settings; installation will resume automatically when you return."
                        progressBar.visibility = View.GONE
                        actionBtn.isEnabled = true
                        actionBtn.text = "Grant Install Permission"
                        dismissBtn.text = "Close"
                        actionBtn.setOnClickListener {
                            runCatching {
                                startActivity(AppUpdateManager.buildUnknownSourcesSettingsIntent(this@MainActivity))
                            }
                        }
                    }
                    is InstallPreparationResult.SignatureConflict -> {
                        progressBar.visibility = View.GONE
                        stepText.text =
                            "This update uses a different app signature (for example, test vs official release). Android requires uninstalling the current app once before installing the update. Note: uninstalling clears saved PC QR pairing, so you'll scan the QR code once after reinstalling."
                        actionBtn.isEnabled = true
                        actionBtn.text = "Open App Info to Uninstall"
                        dismissBtn.text = "Close"
                        actionBtn.setOnClickListener {
                            val appInfo = Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:$packageName"),
                            )
                            runCatching { startActivity(appInfo) }
                        }
                    }
                    is InstallPreparationResult.Failed -> {
                        progressBar.visibility = View.GONE
                        stepText.text = "Update error: ${prep.message}"
                        actionBtn.isEnabled = true
                        actionBtn.text = "Retry Download"
                        dismissBtn.text = "Close"
                    }
                }
            }
        }

        dismissBtn.setOnClickListener {
            prefs.edit()
                .putString(KEY_UPDATE_DISMISSED_VERSION, release.versionName)
                .putLong(KEY_UPDATE_DISMISSED_AT_MS, System.currentTimeMillis())
                .apply()
            activeDownloadJob?.cancel()
            activeDownloadJob = null
            runCatching { activeDownloadCall?.cancel() }
            activeDownloadCall = null
            dialog.dismiss()
        }

        dialog.setOnCancelListener {
            prefs.edit()
                .putString(KEY_UPDATE_DISMISSED_VERSION, release.versionName)
                .putLong(KEY_UPDATE_DISMISSED_AT_MS, System.currentTimeMillis())
                .apply()
            activeDownloadJob?.cancel()
            activeDownloadJob = null
            runCatching { activeDownloadCall?.cancel() }
            activeDownloadCall = null
        }
        dialog.setOnDismissListener {
            if (activeUpdateDialog === dialog) {
                activeUpdateDialog = null
            }
        }
        dialog.show()
    }

    private fun resumePendingApkInstallIfAllowed() {
        val apkFile = pendingInstallApk ?: return
        if (!apkFile.isFile) {
            pendingInstallApk = null
            return
        }
        if (packageManager.canRequestPackageInstalls()) {
            pendingInstallApk = null
            val recheck = AppUpdateManager.evaluateInstallReadiness(
                context = applicationContext,
                apkFile = apkFile,
                sha256Digest = pendingInstallDigest,
                checksumVerified = pendingInstallVerified,
            )
            if (recheck is InstallPreparationResult.ReadyToInstall) {
                runCatching { activeUpdateDialog?.dismiss() }
                launchVerifiedInstaller(recheck.apkFile)
            }
        }
    }

    private fun launchVerifiedInstaller(apkFile: File) {
        val intent = AppUpdateManager.buildInstallApkIntent(this, apkFile)
        runCatching { startActivity(intent) }.onFailure { err ->
            updateSummaryText.text = "Unable to launch package installer: ${err.message}"
        }
    }

    companion object {
        private const val PREFS_NAME = "omni_voice_secure_prefs"
        private const val KEY_HUB_URL = "hub_https_url"
        private const val KEY_BEARER_TOKEN = "bearer_token"
        private const val KEY_PAIRED_CA_PEM = "paired_ca_pem"
        private const val KEY_CA_SHA256 = "ca_sha256_fingerprint"
        private const val KEY_SHIZUKU_OPT_IN = "shizuku_opt_in_enabled"
        private const val KEY_UPDATE_DISMISSED_VERSION = "ota_dismissed_version"
        private const val KEY_UPDATE_DISMISSED_AT_MS = "ota_dismissed_at_ms"
        private const val DEFAULT_HUB_URL = "https://127.0.0.1:8765"
        val isForegrounded = java.util.concurrent.atomic.AtomicBoolean(false)

        fun parseAndValidatePairingPayload(rawJson: String): PairingPayload {
            val trimmed = rawJson.trim()
            require(trimmed.isNotEmpty()) { "Pairing JSON must not be empty" }
            val obj = Json.parseToJsonElement(trimmed).jsonObject
            val hubUrl = obj["hubUrl"]?.jsonPrimitive?.content.orEmpty().trim().trimEnd('/')
            val token = obj["bearerToken"]?.jsonPrimitive?.content.orEmpty().trim()
            val fp = obj["caSha256Fingerprint"]?.jsonPrimitive?.content.orEmpty().trim()
            val caPath = obj["caCertPath"]?.jsonPrimitive?.content.orEmpty().ifBlank { "/pairing/ca.crt" }
            val parsedUri = URI.create(hubUrl)
            require(parsedUri.scheme.equals("https", ignoreCase = true)) {
                "hubUrl must use https://"
            }
            require(!parsedUri.host.isNullOrBlank()) { "hubUrl missing host" }
            require(token.length >= 8) { "bearerToken is missing or too short" }
            return PairingPayload(
                hubUrl = hubUrl,
                bearerToken = token,
                caSha256Fingerprint = fp,
                caCertPath = caPath,
            )
        }
    }
}
