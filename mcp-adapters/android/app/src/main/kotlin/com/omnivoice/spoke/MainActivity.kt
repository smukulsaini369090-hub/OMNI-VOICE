package com.omnivoice.spoke

import android.Manifest
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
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
 * Launcher Material 3 configuration & 10-second QR/JSON pairing activity for the
 * OMNI-VOICE Android Companion Spoke.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var prefs: SharedPreferences
    private lateinit var hubUrlInput: TextInputEditText
    private lateinit var bearerTokenInput: TextInputEditText
    private lateinit var pairingJsonInput: TextInputEditText
    private lateinit var pairingStatusText: TextView
    private lateinit var healthStatusText: TextView
    private lateinit var statusChip: Chip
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
    }

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val rawScan = result.data?.getStringExtra("SCAN_RESULT")
            ?: result.data?.getStringExtra(Intent.EXTRA_TEXT)
            ?: result.data?.dataString
        if (!rawScan.isNullOrBlank()) {
            pairingJsonInput.setText(rawScan)
            applyPairingJson(rawScan)
        } else {
            pairingStatusText.text = "No QR payload returned; paste JSON payload below."
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        prefs = createEncryptedPrefs()

        val rootScroll = ScrollView(this).apply {
            setBackgroundColor(0xFF0D0F12.toInt())
        }
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(20)
            setPadding(pad, dp(16), pad, dp(28))
        }
        ViewCompat.setOnApplyWindowInsetsListener(rootScroll) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        val toolbar = MaterialToolbar(this).apply {
            title = "OMNI-VOICE Android Spoke"
            subtitle = "TLS 1.3 Streamable MCP + /ws/audio bridge"
            setTitleTextColor(0xFFF1F3F5.toInt())
            setSubtitleTextColor(0xFFA1A8B3.toInt())
        }
        container.addView(toolbar)

        // Status Card
        val statusCard = createSectionCard("Live Connection & Service Control")
        statusChip = Chip(this).apply {
            text = "Disconnected"
            isCheckable = false
        }
        statusCard.content.addView(statusChip)

        serviceToggleButton = MaterialButton(this).apply {
            text = "Start Voice Spoke"
            minHeight = dp(48)
            setOnClickListener { toggleVoiceService() }
        }
        statusCard.content.addView(serviceToggleButton, fullWidthParams(top = 12))

        val pingBtn = MaterialButton(this).apply {
            text = "Test Connection (/health)"
            minHeight = dp(48)
            setOnClickListener { testHubConnection() }
        }
        statusCard.content.addView(pingBtn, fullWidthParams(top = 8))

        healthStatusText = TextView(this).apply {
            text = "Health check not run yet."
            textSize = 13f
            setTextColor(0xFFA1A8B3.toInt())
        }
        statusCard.content.addView(healthStatusText, fullWidthParams(top = 8))
        container.addView(statusCard.card, fullWidthParams(top = 12))

        // 10-Second Zero-Typing Pairing Card
        val pairingCard = createSectionCard("10-Second Quick Pairing (QR / 1-Paste JSON)")
        val qrJsonLayout = TextInputLayout(this).apply {
            hint = "Paste QR Pairing JSON payload"
        }
        pairingJsonInput = TextInputEditText(this)
        qrJsonLayout.addView(pairingJsonInput)
        pairingCard.content.addView(qrJsonLayout, fullWidthParams(top = 8))

        val importBtn = MaterialButton(this).apply {
            text = "Import Pairing JSON"
            minHeight = dp(48)
            setOnClickListener {
                applyPairingJson(pairingJsonInput.text?.toString().orEmpty())
            }
        }
        pairingCard.content.addView(importBtn, fullWidthParams(top = 8))

        val scanQrBtn = MaterialButton(this).apply {
            text = "Scan Pairing QR Code"
            minHeight = dp(48)
            setOnClickListener { launchQrScanner() }
        }
        pairingCard.content.addView(scanQrBtn, fullWidthParams(top = 8))

        val fetchCaBtn = MaterialButton(this).apply {
            text = "Pin Dev CA from /pairing/ca.crt"
            minHeight = dp(48)
            setOnClickListener { fetchAndPinDevCa() }
        }
        pairingCard.content.addView(fetchCaBtn, fullWidthParams(top = 8))

        val installCaBrowserBtn = MaterialButton(this).apply {
            text = "Open /pairing/ca.crt in Browser"
            minHeight = dp(48)
            setOnClickListener { openCaDownloadInBrowser() }
        }
        pairingCard.content.addView(installCaBrowserBtn, fullWidthParams(top = 8))

        pairingStatusText = TextView(this).apply {
            val savedFp = prefs.getString(KEY_CA_SHA256, "").orEmpty()
            text = if (savedFp.isNotBlank()) {
                "Pinned CA fingerprint configured."
            } else {
                "Generate QR in PC Operator Console -> Pair Android."
            }
            textSize = 13f
            setTextColor(0xFFA1A8B3.toInt())
        }
        pairingCard.content.addView(pairingStatusText, fullWidthParams(top = 8))
        container.addView(pairingCard.card, fullWidthParams(top = 16))

        // Manual / Stored Configuration Card
        val configCard = createSectionCard("Core Hub Pairing Credentials (HTTPS Required)")
        val urlLayout = TextInputLayout(this).apply {
            hint = "Hub HTTPS URL (e.g. https://100.64.0.5:8765)"
        }
        hubUrlInput = TextInputEditText(this).apply {
            setText(prefs.getString(KEY_HUB_URL, DEFAULT_HUB_URL))
        }
        urlLayout.addView(hubUrlInput)
        configCard.content.addView(urlLayout, fullWidthParams(top = 8))

        val tokenLayout = TextInputLayout(this).apply {
            hint = "OMNI_MCP_BEARER_TOKEN"
            endIconMode = TextInputLayout.END_ICON_PASSWORD_TOGGLE
        }
        bearerTokenInput = TextInputEditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setText(prefs.getString(KEY_BEARER_TOKEN, ""))
        }
        tokenLayout.addView(bearerTokenInput)
        configCard.content.addView(tokenLayout, fullWidthParams(top = 12))

        val saveBtn = MaterialButton(this).apply {
            text = "Save Pairing Credentials"
            minHeight = dp(48)
            setOnClickListener {
                persistConfig()
                pairingStatusText.text = "Saved encrypted HTTPS URL and bearer token."
            }
        }
        configCard.content.addView(saveBtn, fullWidthParams(top = 12))
        container.addView(configCard.card, fullWidthParams(top = 16))

        // Permissions & OS Bridges Card
        val permCard = createSectionCard("Required Android Permissions & Bridges")
        micPermButton = MaterialButton(this).apply {
            minHeight = dp(48)
            setOnClickListener {
                micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
            }
        }
        permCard.content.addView(micPermButton, fullWidthParams(top = 8))

        val a11yBtn = MaterialButton(this).apply {
            text = "Open Accessibility Settings"
            minHeight = dp(48)
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        }
        permCard.content.addView(a11yBtn, fullWidthParams(top = 8))

        val notifBtn = MaterialButton(this).apply {
            text = "Open Notification Listener Settings"
            minHeight = dp(48)
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        }
        permCard.content.addView(notifBtn, fullWidthParams(top = 8))

        val batteryBtn = MaterialButton(this).apply {
            text = "Battery Unrestricted Settings"
            minHeight = dp(48)
            setOnClickListener { openBatteryUnrestrictedSettings() }
        }
        permCard.content.addView(batteryBtn, fullWidthParams(top = 8))

        val writeSettingsBtn = MaterialButton(this).apply {
            text = "Allow Brightness Write Settings"
            minHeight = dp(48)
            setOnClickListener {
                val intent = Intent(
                    Settings.ACTION_MANAGE_WRITE_SETTINGS,
                    Uri.parse("package:$packageName"),
                )
                runCatching { startActivity(intent) }
            }
        }
        permCard.content.addView(writeSettingsBtn, fullWidthParams(top = 8))

        val postNotifBtn = MaterialButton(this).apply {
            text = "Allow Ongoing Service Notification"
            minHeight = dp(48)
            setOnClickListener {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
        permCard.content.addView(postNotifBtn, fullWidthParams(top = 8))

        val shizukuInitial = prefs.getBoolean(KEY_SHIZUKU_OPT_IN, false)
        ShizukuControlAdapter.setOptInEnabled(shizukuInitial)
        val shizukuSwitch = MaterialSwitch(this).apply {
            text = "Enable Shizuku Privileged Toggles (Optional)"
            isChecked = shizukuInitial
            minHeight = dp(48)
            setTextColor(0xFFF1F3F5.toInt())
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
        container.addView(permCard.card, fullWidthParams(top = 16))

        rootScroll.addView(container)
        setContentView(rootScroll)

        refreshPermissionLabels(hasMicPermission())
        observeServiceState()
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
                statusChip.text = if (running) wsState.label else "Service Stopped"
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
        val zxingIntent = Intent("com.google.zxing.client.android.SCAN").apply {
            putExtra("SCAN_MODE", "QR_CODE_MODE")
        }
        runCatching { qrScanLauncher.launch(zxingIntent) }.onFailure {
            pairingStatusText.text =
                "No standalone QR scanner app found; scan QR with camera and paste JSON above."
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

    private fun refreshPermissionLabels(micGranted: Boolean) {
        micPermButton.text = if (micGranted) {
            "Microphone Permission Granted"
        } else {
            "Grant Microphone Permission"
        }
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

    private data class SectionCard(val card: MaterialCardView, val content: LinearLayout)

    private fun createSectionCard(title: String): SectionCard {
        val card = MaterialCardView(this).apply {
            setCardBackgroundColor(0xFF14171C.toInt())
            strokeColor = 0x1FFFFFFF
            strokeWidth = dp(1)
            radius = dp(12).toFloat()
        }
        val inner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, pad)
        }
        val header = TextView(this).apply {
            text = title
            textSize = 15f
            setTextColor(0xFFF1F3F5.toInt())
        }
        inner.addView(header)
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
