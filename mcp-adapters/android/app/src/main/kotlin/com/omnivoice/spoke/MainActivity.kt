package com.omnivoice.spoke

import android.Manifest
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.ColorRes
import androidx.appcompat.app.AppCompatActivity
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
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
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

    private val micPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        refreshPermissionLabels(granted)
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
        a11yReadyChip = createStatusPillChip("Accessibility", "neutral")
        notifReadyChip = createStatusPillChip("Notifications", "neutral")
        batteryReadyChip = createStatusPillChip("Battery", "neutral")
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
                    "Optional Shizuku adapter enabled (strict enum commands only)."
                } else {
                    "Shizuku adapter disabled; using Accessibility Quick Settings."
                }
            }
        }
        permCard.content.addView(shizukuSwitch, fullWidthParams(top = 12))
        container.addView(permCard.card, fullWidthParams(top = 14))

        rootScroll.addView(container)
        setContentView(rootScroll)

        applyStaggeredEntrance(
            listOf(statusCard.card, pairingCard.card, configCard.card, permCard.card),
        )
        refreshPermissionLabels(hasMicPermission())
        refreshReadinessChips()
        observeServiceState()
    }

    override fun onResume() {
        super.onResume()
        refreshPermissionLabels(hasMicPermission())
        refreshReadinessChips()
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
        val (hubUrl, _) = persistConfig()
        val caPem = prefs.getString(KEY_PAIRED_CA_PEM, null)
        val fp = prefs.getString(KEY_CA_SHA256, null)
        healthStatusText.text = "Pinging $hubUrl/health over TLS 1.3..."
        lifecycleScope.launch {
            val outcome = runCatching {
                McpStreamableHttpClient.pingHealth(hubUrl, caPem, fp)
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

    private fun refreshReadinessChips() {
        val micOk = hasMicPermission()
        val a11yOk = isAccessibilityEnabled()
        val notifOk = isNotificationListenerEnabled()
        val battOk = isBatteryUnrestricted()
        applyStatusChipStyle(micReadyChip, if (micOk) "Mic OK" else "Mic Needed", if (micOk) "ok" else "warn")
        applyStatusChipStyle(
            a11yReadyChip,
            if (a11yOk) "Accessibility OK" else "A11y Off",
            if (a11yOk) "ok" else "warn",
        )
        applyStatusChipStyle(
            notifReadyChip,
            if (notifOk) "Notif Bridge OK" else "Notif Off",
            if (notifOk) "ok" else "warn",
        )
        applyStatusChipStyle(
            batteryReadyChip,
            if (battOk) "Battery Unrestricted" else "Battery Opt",
            if (battOk) "ok" else "neutral",
        )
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

    companion object {
        private const val PREFS_NAME = "omni_voice_secure_prefs"
        private const val KEY_HUB_URL = "hub_https_url"
        private const val KEY_BEARER_TOKEN = "bearer_token"
        private const val KEY_PAIRED_CA_PEM = "paired_ca_pem"
        private const val KEY_CA_SHA256 = "ca_sha256_fingerprint"
        private const val KEY_SHIZUKU_OPT_IN = "shizuku_opt_in_enabled"
        private const val DEFAULT_HUB_URL = "https://127.0.0.1:8765"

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
