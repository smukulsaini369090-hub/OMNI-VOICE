package com.omnivoice.spoke

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

class VoiceForegroundService : Service() {

    inner class LocalBinder : Binder() {
        fun getService(): VoiceForegroundService = this@VoiceForegroundService
    }

    private val binder = LocalBinder()
    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(serviceJob + Dispatchers.IO)
    private val running = AtomicBoolean(false)

    private lateinit var audioStreamEngine: AudioStreamEngine
    private lateinit var wakeWordBridge: WakeWordBridge
    private lateinit var toolRegistry: ToolRegistry
    private var mcpClient: McpStreamableHttpClient? = null
    private var uplinkLoopJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        wakeWordBridge = WakeWordBridge()
        audioStreamEngine = AudioStreamEngine { pcmFrame640 ->
            val transition = wakeWordBridge.processPcmFrame(pcmFrame640)
            if (transition == WakeTransition.ENTER_IDLE_SLEEP) {
                audioStreamEngine.flushBargeIn()
            }
        }
        toolRegistry = ToolRegistry(RealAndroidPlatformBridge(applicationContext))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_TOGGLE_MUTE -> {
                val nextMuted = !audioStreamEngine.isMuted()
                audioStreamEngine.setMuted(nextMuted)
                refreshForegroundNotification()
                return START_STICKY
            }
            ACTION_STOP_SPOKE -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }

        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildForegroundNotification(audioStreamEngine.isMuted()),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
        )

        val hubEndpoint = intent?.getStringExtra(EXTRA_HUB_MCP_URL)
        val bearerToken = intent?.getStringExtra(EXTRA_BEARER_TOKEN)
        if (!hubEndpoint.isNullOrBlank() && !bearerToken.isNullOrBlank()) {
            configureMcpEndpoint(hubEndpoint, bearerToken)
        }

        if (running.compareAndSet(false, true)) {
            uplinkLoopJob = serviceScope.launch {
                audioStreamEngine.startCaptureLoop(this)
            }
        }

        return START_STICKY
    }

    fun configureMcpEndpoint(endpointUrl: String, bearerToken: String) {
        serviceScope.launch {
            mcpClient?.close()
            val client = McpStreamableHttpClient(
                endpointUrl = endpointUrl,
                bearerToken = bearerToken,
            )
            mcpClient = client
            runCatching { client.initialize() }
        }
    }

    fun getToolRegistry(): ToolRegistry = toolRegistry

    fun getAudioStreamEngine(): AudioStreamEngine = audioStreamEngine

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        running.set(false)
        uplinkLoopJob?.cancel()
        serviceScope.cancel()
        audioStreamEngine.release()
        wakeWordBridge.release()
        mcpClient?.close()
        mcpClient = null
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            "OMNI-VOICE Microphone Bridge",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Persistent hands-free voice capture and MCP Streamable HTTP control."
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun refreshForegroundNotification() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        manager.notify(NOTIFICATION_ID, buildForegroundNotification(audioStreamEngine.isMuted()))
    }

    private fun buildForegroundNotification(muted: Boolean): Notification {
        val toggleIntent = Intent(this, VoiceForegroundService::class.java).apply {
            action = ACTION_TOGGLE_MUTE
        }
        val togglePending = PendingIntent.getService(
            this,
            101,
            toggleIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, VoiceForegroundService::class.java).apply {
            action = ACTION_STOP_SPOKE
        }
        val stopPending = PendingIntent.getService(
            this,
            102,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val statusLabel = if (muted) "Mic muted (tap Mute to resume)" else "Listening for wake word (16 kHz PCM)"
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setContentTitle("OMNI-VOICE Android Spoke")
            .setContentText(statusLabel)
            .setSmallIcon(android.R.drawable.ic_btn_speak_now)
            .setOngoing(true)
            .addAction(
                android.R.drawable.ic_lock_silent_mode,
                if (muted) "Unmute" else "Mute",
                togglePending,
            )
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "Stop",
                stopPending,
            )
            .build()
    }

    companion object {
        const val NOTIFICATION_CHANNEL_ID: String = "omni_voice_mic_channel"
        const val NOTIFICATION_ID: Int = 1001
        const val ACTION_TOGGLE_MUTE: String = "com.omnivoice.spoke.ACTION_TOGGLE_MUTE"
        const val ACTION_STOP_SPOKE: String = "com.omnivoice.spoke.ACTION_STOP_SPOKE"
        const val EXTRA_HUB_MCP_URL: String = "extra_hub_mcp_url"
        const val EXTRA_BEARER_TOKEN: String = "extra_bearer_token"
    }
}
