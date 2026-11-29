package com.omnivoice.spoke

import android.Manifest
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.Chip
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * Launcher Material 3 configuration & control activity for the OMNI-VOICE Android Companion Spoke.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var prefs: SharedPreferences
    private lateinit var hubUrlInput: TextInputEditText
    private lateinit var bearerTokenInput: TextInputEditText
    private lateinit var statusChip: Chip
    private lateinit var serviceToggleButton: MaterialButton
    private lateinit var micPermButton: MaterialButton

    private val micPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        refreshPermissionLabels(granted)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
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
            setOnClickListener { toggleVoiceService() }
        }
        statusCard.content.addView(serviceToggleButton, fullWidthParams(top = 12))
        container.addView(statusCard.card, fullWidthParams(top = 12))

        // Configuration Card
        val configCard = createSectionCard("Core Hub Pairing (HTTPS Required)")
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
        }
        bearerTokenInput = TextInputEditText(this).apply {
            setText(prefs.getString(KEY_BEARER_TOKEN, ""))
        }
        tokenLayout.addView(bearerTokenInput)
        configCard.content.addView(tokenLayout, fullWidthParams(top = 12))

        val saveBtn = MaterialButton(this).apply {
            text = "Save Pairing Credentials"
            setOnClickListener { persistConfig() }
        }
        configCard.content.addView(saveBtn, fullWidthParams(top = 12))
        container.addView(configCard.card, fullWidthParams(top = 16))

        // Permissions & OS Bridges Card
        val permCard = createSectionCard("Required Android Permissions & Bridges")
        micPermButton = MaterialButton(this).apply {
            setOnClickListener {
                micPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
            }
        }
        permCard.content.addView(micPermButton, fullWidthParams(top = 8))

        val a11yBtn = MaterialButton(this).apply {
            text = "Open Accessibility Settings"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
        }
        permCard.content.addView(a11yBtn, fullWidthParams(top = 8))

        val notifBtn = MaterialButton(this).apply {
            text = "Open Notification Listener Settings"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        }
        permCard.content.addView(notifBtn, fullWidthParams(top = 8))

        val batteryBtn = MaterialButton(this).apply {
            text = "Battery Unrestricted Settings"
            setOnClickListener { openBatteryUnrestrictedSettings() }
        }
        permCard.content.addView(batteryBtn, fullWidthParams(top = 8))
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
        val (url, token) = persistConfig()
        val startIntent = Intent(this, VoiceForegroundService::class.java).apply {
            putExtra(VoiceForegroundService.EXTRA_HUB_MCP_URL, url)
            putExtra(VoiceForegroundService.EXTRA_BEARER_TOKEN, token)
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
        private const val DEFAULT_HUB_URL = "https://127.0.0.1:8765"
    }
}
