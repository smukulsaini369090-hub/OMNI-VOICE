package com.omnivoice.spoke

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.os.Binder
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class VoiceForegroundService : Service() {

    inner class LocalBinder : Binder() {
        fun getService(): VoiceForegroundService = this@VoiceForegroundService
    }

    private val binder = LocalBinder()
    private val serviceJob = SupervisorJob()
    private val serviceExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        wsStatusState.value = WsConnectionState.ERROR
    }
    private val serviceScope = CoroutineScope(serviceJob + Dispatchers.IO + serviceExceptionHandler)
    private val running = AtomicBoolean(false)
    private val directTalkEnabled = AtomicBoolean(false)

    private lateinit var audioStreamEngine: AudioStreamEngine
    private lateinit var wakeWordBridge: WakeWordBridge
    private lateinit var toolRegistry: ToolRegistry
    @Volatile
    private var mcpClient: McpStreamableHttpClient? = null
    @Volatile
    private var audioWsClient: HubAudioWebSocketClient? = null
    @Volatile
    private var sharedTlsHttpClient: OkHttpClient? = null
    @Volatile
    private var uplinkLoopJob: Job? = null
    @Volatile
    private var serverRequestStreamJob: Job? = null
    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val lastDiscoveryAttemptMs = AtomicLong(0L)
    private val discoveryInProgress = AtomicBoolean(false)
    private val activeBaseUrl = AtomicReference<String?>(null)
    private val activeBearerToken = AtomicReference<String?>(null)
    private val activePairedCaPem = AtomicReference<String?>(null)
    private val activeCaSha256 = AtomicReference<String?>(null)

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        createNotificationChannel()
        registerNetworkChangeCallback()
        wakeWordBridge = WakeWordBridge()
        audioStreamEngine = AudioStreamEngine { pcmFrame640 ->
            val transition = wakeWordBridge.processPcmFrame(pcmFrame640)
            if (transition == WakeTransition.ENTER_IDLE_SLEEP) {
                directTalkEnabled.set(false)
                audioStreamEngine.flushBargeIn()
                audioWsClient?.sendBargeIn()
            } else if (
                shouldStreamUplinkFrame(
                    wakeActive = wakeWordBridge.isListeningActive(),
                    wsConnected = audioWsClient?.isConnected() == true,
                    directTalkActive = directTalkEnabled.get(),
                )
            ) {
                audioWsClient?.sendUplinkPcm(pcmFrame640)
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
            ACTION_RECONNECT_HUB -> {
                val stored = readEncryptedHubConfig()
                if (!stored.hubUrl.isNullOrBlank() && !stored.bearerToken.isNullOrBlank()) {
                    configureHubConnection(
                        endpointUrl = stored.hubUrl,
                        bearerToken = stored.bearerToken,
                        pairedCaPem = stored.caPem,
                        caSha256Fingerprint = stored.caSha256,
                    )
                }
                return START_STICKY
            }
        }

        val hasMicPerm = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasMicPerm) {
            wsStatusState.value = WsConnectionState.ERROR
            stopSelf()
            return START_NOT_STICKY
        }

        try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildForegroundNotification(audioStreamEngine.isMuted()),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
            )
        } catch (_: SecurityException) {
            wsStatusState.value = WsConnectionState.ERROR
            stopSelf()
            return START_NOT_STICKY
        }

        directTalkEnabled.set(intent?.getBooleanExtra(EXTRA_DIRECT_TALK_MODE, false) ?: false)
        val storedCreds = readEncryptedHubConfig()
        val hubEndpoint = intent?.getStringExtra(EXTRA_HUB_MCP_URL)?.takeIf { it.isNotBlank() }
            ?: storedCreds.hubUrl
        val bearerToken = intent?.getStringExtra(EXTRA_BEARER_TOKEN)?.takeIf { it.isNotBlank() }
            ?: storedCreds.bearerToken
        val pairedCaPem = intent?.getStringExtra(EXTRA_PAIRED_CA_PEM)?.takeIf { it.isNotBlank() }
            ?: storedCreds.caPem
        val caSha256 = intent?.getStringExtra(EXTRA_CA_SHA256)?.takeIf { it.isNotBlank() }
            ?: storedCreds.caSha256
        if (!hubEndpoint.isNullOrBlank() && !bearerToken.isNullOrBlank()) {
            configureHubConnection(
                hubEndpoint,
                bearerToken,
                pairedCaPem = pairedCaPem,
                caSha256Fingerprint = caSha256,
            )
        }

        if (running.compareAndSet(false, true)) {
            serviceRunningState.value = true
            uplinkLoopJob = serviceScope.launch {
                audioStreamEngine.startCaptureLoop(this)
            }
        }

        return START_STICKY
    }

    fun configureMcpEndpoint(
        endpointUrl: String,
        bearerToken: String,
        pairedCaPem: String? = null,
        caSha256Fingerprint: String? = null,
    ) {
        configureHubConnection(
            endpointUrl,
            bearerToken,
            pairedCaPem = pairedCaPem,
            caSha256Fingerprint = caSha256Fingerprint,
        )
    }

    fun configureHubConnection(
        endpointUrl: String,
        bearerToken: String,
        pairedCaPem: String? = null,
        caSha256Fingerprint: String? = null,
    ) {
        activeBaseUrl.set(LanHubDiscoveryManager.normalizeCandidateBaseUrl(endpointUrl) ?: endpointUrl.trim())
        activeBearerToken.set(bearerToken)
        activePairedCaPem.set(pairedCaPem)
        activeCaSha256.set(caSha256Fingerprint)
        val mcpUrl = deriveMcpEndpointUrl(endpointUrl)
        serviceScope.launch(Dispatchers.IO) {
            val sharedTlsClient = runCatching {
                McpStreamableHttpClient.buildDefaultTls13Client(
                    pairedCaPem = pairedCaPem,
                    expectedSha256Fingerprint = caSha256Fingerprint,
                )
            }.getOrElse {
                wsStatusState.value = WsConnectionState.ERROR
                refreshForegroundNotification()
                return@launch
            }
            val previousClient = sharedTlsHttpClient
            sharedTlsHttpClient = sharedTlsClient
            serverRequestStreamJob?.cancel()
            mcpClient?.close(shutdownClient = false)
            val client = McpStreamableHttpClient(
                endpointUrl = mcpUrl,
                bearerToken = bearerToken,
                httpClient = sharedTlsClient,
            )
            mcpClient = client
            runCatching { client.initialize() }
            serverRequestStreamJob = client.startServerRequestStream(toolRegistry, this)

            audioWsClient?.close()
            if (previousClient != null && previousClient !== sharedTlsClient) {
                runCatching {
                    previousClient.dispatcher.executorService.shutdown()
                    previousClient.connectionPool.evictAll()
                }
            }
            val wsClient = HubAudioWebSocketClient(
                hubBaseOrWsUrl = mcpUrl,
                bearerToken = bearerToken,
                onDownlinkPcm = { pcm24k ->
                    audioStreamEngine.enqueuePlayback(pcm24k)
                },
                onStateChanged = { state, reason ->
                    wsStatusState.value = state
                    refreshForegroundNotification()
                    if (
                        LanHubDiscoveryManager.shouldAutoRecoverDiscovery(
                            wsState = state,
                            errorReason = reason,
                            pairedCaPem = activePairedCaPem.get(),
                            caSha256Fingerprint = activeCaSha256.get(),
                        )
                    ) {
                        triggerAutoDiscoveryIfNeeded(reason ?: state.label)
                    }
                },
                httpClient = sharedTlsClient,
                onControlMessage = { rawMsg ->
                    handleDownlinkControlMessage(rawMsg)
                },
            )
            audioWsClient = wsClient
            wsClient.connect()
        }
    }

    private fun registerNetworkChangeCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (running.get() && wsStatusState.value != WsConnectionState.CONNECTED) {
                    triggerAutoDiscoveryIfNeeded("Wi-Fi / network changed")
                }
            }
        }
        runCatching {
            cm.registerDefaultNetworkCallback(callback)
            networkCallback = callback
        }
    }

    private fun triggerAutoDiscoveryIfNeeded(reason: String) {
        val now = SystemClock.elapsedRealtime()
        if (now - lastDiscoveryAttemptMs.get() < 12_000L) return
        val stored = readEncryptedHubConfig()
        val bearer = activeBearerToken.get()?.takeIf { it.isNotBlank() } ?: stored.bearerToken
        val caPem = activePairedCaPem.get()?.takeIf { it.isNotBlank() } ?: stored.caPem
        val caSha = activeCaSha256.get()?.takeIf { it.isNotBlank() } ?: stored.caSha256
        if (bearer.isNullOrBlank() || caPem.isNullOrBlank() || caSha.isNullOrBlank()) return
        if (!discoveryInProgress.compareAndSet(false, true)) return
        lastDiscoveryAttemptMs.set(now)

        serviceScope.launch(Dispatchers.IO) {
            try {
                val discovered = LanHubDiscoveryManager.discoverMatchingHub(
                    context = applicationContext,
                    pairedCaPem = caPem,
                    caSha256Fingerprint = caSha,
                    currentConfiguredUrl = activeBaseUrl.get() ?: stored.hubUrl,
                ) ?: return@launch
                val currentNorm = LanHubDiscoveryManager.normalizeCandidateBaseUrl(
                    activeBaseUrl.get() ?: stored.hubUrl,
                )
                if (discovered.hubBaseUrl != currentNorm || wsStatusState.value != WsConnectionState.CONNECTED) {
                    persistDiscoveredHubUrl(discovered.hubBaseUrl)
                    discoveredUrlState.value = "${discovered.hubBaseUrl} (${discovered.source}: $reason)"
                    configureHubConnection(
                        endpointUrl = discovered.hubBaseUrl,
                        bearerToken = bearer,
                        pairedCaPem = caPem,
                        caSha256Fingerprint = caSha,
                    )
                }
            } finally {
                discoveryInProgress.set(false)
            }
        }
    }

    private fun persistDiscoveredHubUrl(newBaseUrl: String) {
        runCatching {
            val masterKey = MasterKey.Builder(applicationContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val prefs = EncryptedSharedPreferences.create(
                applicationContext,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
            prefs.edit().putString(KEY_HUB_URL, newBaseUrl).apply()
        }
    }

    private fun handleDownlinkControlMessage(rawMsg: String) {
        runCatching {
            val obj = Json.parseToJsonElement(rawMsg).jsonObject
            val msgType = obj["type"]?.jsonPrimitive?.content.orEmpty()
            when (msgType) {
                "transcript", "user_transcript" -> {
                    val transcript = obj["text"]?.jsonPrimitive?.content.orEmpty()
                    if (wakeWordBridge.evaluateTranscriptControlPhrase(transcript) == WakeTransition.ENTER_IDLE_SLEEP) {
                        directTalkEnabled.set(false)
                        audioStreamEngine.flushBargeIn()
                        audioWsClient?.sendBargeIn()
                    }
                }
                "vision_control" -> {
                    val mode = obj["mode"]?.jsonPrimitive?.content.orEmpty().lowercase()
                    visionModeState.value = if (mode == "camera") "camera" else "off"
                    if (mode != "camera") {
                        visionFramesSentState.value = 0
                    }
                }
                "vision_control_ack" -> {
                    val mode = obj["visionMode"]?.jsonPrimitive?.content.orEmpty().lowercase()
                    if (mode == "camera" || mode == "off" || mode == "screen") {
                        visionModeState.value = mode
                        if (mode != "camera") {
                            visionFramesSentState.value = 0
                        }
                    }
                }
                "video_frame_ack" -> {
                    val sentCount = obj["framesSent"]?.jsonPrimitive?.intOrNull
                    if (sentCount != null) {
                        visionFramesSentState.value = sentCount
                    }
                }
            }
        }
    }

    fun setCameraVisionEnabled(enabled: Boolean): Boolean {
        val targetMode = if (enabled) "camera" else "off"
        visionModeState.value = targetMode
        if (!enabled) {
            visionFramesSentState.value = 0
        }
        return audioWsClient?.sendVisionControl(targetMode) == true
    }

    fun sendCameraVisionFrame(jpegBytes: ByteArray, facing: String = "back"): Boolean {
        val ws = audioWsClient ?: return false
        if (!ws.isConnected()) return false
        val sent = ws.sendVisionFrame(jpegBytes, facing)
        if (sent) {
            visionFramesSentState.value = visionFramesSentState.value + 1
        }
        return sent
    }

    private data class StoredHubConfig(
        val hubUrl: String? = null,
        val bearerToken: String? = null,
        val caPem: String? = null,
        val caSha256: String? = null,
    )

    private fun readEncryptedHubConfig(): StoredHubConfig {
        return runCatching {
            val masterKey = MasterKey.Builder(applicationContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val prefs = EncryptedSharedPreferences.create(
                applicationContext,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
            StoredHubConfig(
                hubUrl = prefs.getString(KEY_HUB_URL, null),
                bearerToken = prefs.getString(KEY_BEARER_TOKEN, null),
                caPem = prefs.getString(KEY_PAIRED_CA_PEM, null),
                caSha256 = prefs.getString(KEY_CA_SHA256, null),
            )
        }.getOrDefault(StoredHubConfig())
    }

    fun getToolRegistry(): ToolRegistry = toolRegistry

    fun getAudioStreamEngine(): AudioStreamEngine = audioStreamEngine

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        running.set(false)
        directTalkEnabled.set(false)
        serviceRunningState.value = false
        visionModeState.value = "off"
        visionFramesSentState.value = 0
        wsStatusState.value = WsConnectionState.DISCONNECTED
        networkCallback?.let { cb ->
            networkCallback = null
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        serverRequestStreamJob?.cancel()
        serverRequestStreamJob = null
        uplinkLoopJob?.cancel()
        uplinkLoopJob = null
        serviceScope.cancel()
        runCatching { audioWsClient?.sendVisionControl("off") }
        audioWsClient?.close()
        audioWsClient = null
        audioStreamEngine.release()
        wakeWordBridge.release()
        mcpClient?.close(shutdownClient = false)
        mcpClient = null
        sharedTlsHttpClient?.let { client ->
            sharedTlsHttpClient = null
            Thread {
                runCatching {
                    client.dispatcher.executorService.shutdown()
                    client.connectionPool.evictAll()
                }
            }.start()
        }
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
            description = "Persistent hands-free voice capture, /ws/audio streaming, and MCP control."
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

        val wsLabel = wsStatusState.value.label
        val statusLabel = if (muted) {
            "Mic muted ($wsLabel)"
        } else {
            "16 kHz PCM active ($wsLabel)"
        }
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setContentTitle("OMNI-VOICE Android Spoke")
            .setContentText(statusLabel)
            .setSmallIcon(R.drawable.ic_stat_omni_voice)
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
        const val ACTION_RECONNECT_HUB: String = "com.omnivoice.spoke.ACTION_RECONNECT_HUB"
        const val EXTRA_HUB_MCP_URL: String = "extra_hub_mcp_url"
        const val EXTRA_BEARER_TOKEN: String = "extra_bearer_token"
        const val EXTRA_PAIRED_CA_PEM: String = "extra_paired_ca_pem"
        const val EXTRA_CA_SHA256: String = "extra_ca_sha256"
        const val EXTRA_DIRECT_TALK_MODE: String = "extra_direct_talk_mode"
        private const val PREFS_NAME = "omni_voice_secure_prefs"
        private const val KEY_HUB_URL = "hub_https_url"
        private const val KEY_BEARER_TOKEN = "bearer_token"
        private const val KEY_PAIRED_CA_PEM = "paired_ca_pem"
        private const val KEY_CA_SHA256 = "ca_sha256_fingerprint"

        private val serviceRunningState = MutableStateFlow(false)
        private val wsStatusState = MutableStateFlow(WsConnectionState.DISCONNECTED)
        private val discoveredUrlState = MutableStateFlow<String?>(null)
        private val visionModeState = MutableStateFlow("off")
        private val visionFramesSentState = MutableStateFlow(0)

        @Volatile
        private var activeInstance: VoiceForegroundService? = null

        val isServiceRunning: StateFlow<Boolean> = serviceRunningState.asStateFlow()
        val wsConnectionStatus: StateFlow<WsConnectionState> = wsStatusState.asStateFlow()
        val discoveredHubUrl: StateFlow<String?> = discoveredUrlState.asStateFlow()
        val liveVisionMode: StateFlow<String> = visionModeState.asStateFlow()
        val liveVisionFramesSent: StateFlow<Int> = visionFramesSentState.asStateFlow()

        fun requestCameraVisionMode(enabled: Boolean): Boolean {
            val svc = activeInstance ?: return false
            return svc.setCameraVisionEnabled(enabled)
        }

        fun sendLiveCameraFrame(jpegBytes: ByteArray, facing: String = "back"): Boolean {
            val svc = activeInstance ?: return false
            return svc.sendCameraVisionFrame(jpegBytes, facing)
        }

        fun shouldStreamUplinkFrame(
            wakeActive: Boolean,
            wsConnected: Boolean,
            directTalkActive: Boolean = false,
        ): Boolean = wsConnected && (wakeActive || directTalkActive)

        fun deriveMcpEndpointUrl(rawUrl: String): String {
            val cleaned = rawUrl.trim().trimEnd('/')
            return when {
                cleaned.endsWith("/mcp") -> cleaned
                cleaned.endsWith("/ws/audio") -> cleaned.removeSuffix("/ws/audio") + "/mcp"
                else -> "$cleaned/mcp"
            }
        }
    }
}
