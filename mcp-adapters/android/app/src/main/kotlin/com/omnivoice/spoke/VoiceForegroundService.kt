package com.omnivoice.spoke

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.BatteryManager
import android.os.Binder
import android.os.Build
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.OkHttpClient
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

data class WakeWordUiState(
    val backendLabel: String = "TFLite Initializing...",
    val wakePhraseLabel: String = "Hey Jarvis",
    val isCustomModel: Boolean = false,
    val usingTflite: Boolean = false,
    val wakeTriggeredActive: Boolean = false,
    val lastScore: Float = 0f,
    val wakeCount: Int = 0,
    val initDiagnostic: String? = null,
)

internal interface ManagedMcpClient {
    suspend fun initialize()
    fun startServerRequestStream(scope: CoroutineScope): Job
    fun close()
}

internal interface ManagedAudioWsClient {
    fun connect()
    fun close()
    fun isConnected(): Boolean
    fun sendBargeIn(): Boolean
    fun sendUplinkPcm(frame640: ByteArray): Boolean
    fun sendVisionControl(mode: String): Boolean
    fun sendVisionFrame(jpegBytes: ByteArray, facing: String): Boolean
    fun sendTelemetry(payloadJson: String): Boolean = false
    fun sendControlAck(payloadJson: String): Boolean = false
    fun sendNotificationTargetsSync(payloadJson: String): Boolean = false
}

internal class HubConnectionCoordinator(
    private val scope: CoroutineScope,
    private val tlsClientFactory: (pairedCaPem: String?, sha256: String?) -> OkHttpClient = { pem, sha ->
        McpStreamableHttpClient.buildDefaultTls13Client(
            pairedCaPem = pem,
            expectedSha256Fingerprint = sha,
        )
    },
    private val mcpClientFactory: (mcpUrl: String, bearerToken: String, httpClient: OkHttpClient) -> ManagedMcpClient,
    private val wsClientFactory: (mcpUrl: String, bearerToken: String, httpClient: OkHttpClient) -> ManagedAudioWsClient,
    private val onTlsConfigError: () -> Unit = {},
    private val onServerStreamJobChanged: (Job?) -> Unit = {},
    private val closeHttpClient: (OkHttpClient) -> Unit = { client ->
        runCatching {
            client.dispatcher.executorService.shutdown()
            client.connectionPool.evictAll()
        }
    },
) {
    private val connectMutex = Mutex()
    private val jobLock = Any()
    private val connectGeneration = AtomicLong(0L)
    private val shutdownFlag = AtomicBoolean(false)

    @Volatile
    private var hubConnectJob: Job? = null

    @Volatile
    private var currentMcpClient: ManagedMcpClient? = null

    @Volatile
    private var currentWsClient: ManagedAudioWsClient? = null

    @Volatile
    private var currentHttpClient: OkHttpClient? = null

    @Volatile
    private var currentStreamJob: Job? = null

    fun activeAudioWsClient(): ManagedAudioWsClient? = currentWsClient

    fun activeMcpClient(): ManagedMcpClient? = currentMcpClient

    fun activeStreamJob(): Job? = currentStreamJob

    fun configure(
        mcpUrl: String,
        bearerToken: String,
        pairedCaPem: String? = null,
        caSha256Fingerprint: String? = null,
    ): Job {
        return synchronized(jobLock) {
            if (shutdownFlag.get()) {
                return@synchronized Job().apply { cancel() }
            }
            val gen = connectGeneration.incrementAndGet()
            val previousJob = hubConnectJob
            previousJob?.cancel()
            // Proactively abort any slow in-flight initialize() HTTP call on superseded client.
            runCatching { currentMcpClient?.close() }
            val nextJob = scope.launch(Dispatchers.IO) {
                previousJob?.join()
                connectMutex.withLock {
                    if (shutdownFlag.get() || !isActive || connectGeneration.get() != gen) {
                        return@withLock
                    }
                    val newTlsClient = runCatching {
                        tlsClientFactory(pairedCaPem, caSha256Fingerprint)
                    }.getOrElse {
                        if (connectGeneration.get() == gen && !shutdownFlag.get()) {
                            onTlsConfigError()
                        }
                        return@withLock
                    }

                    teardownActiveConnectionsLocked(nextHttpClient = newTlsClient)

                    if (shutdownFlag.get() || !isActive || connectGeneration.get() != gen) {
                        closeHttpClient(newTlsClient)
                        return@withLock
                    }

                    val newMcp = mcpClientFactory(mcpUrl, bearerToken, newTlsClient)
                    currentHttpClient = newTlsClient
                    currentMcpClient = newMcp

                    runCatching { newMcp.initialize() }

                    if (shutdownFlag.get() || !isActive || connectGeneration.get() != gen) {
                        runCatching { newMcp.close() }
                        if (currentMcpClient === newMcp) currentMcpClient = null
                        if (currentHttpClient === newTlsClient) currentHttpClient = null
                        closeHttpClient(newTlsClient)
                        return@withLock
                    }

                    val streamJob = newMcp.startServerRequestStream(scope)
                    currentStreamJob = streamJob
                    onServerStreamJobChanged(streamJob)

                    val newWs = wsClientFactory(mcpUrl, bearerToken, newTlsClient)
                    currentWsClient = newWs
                    newWs.connect()
                }
            }
            hubConnectJob = nextJob
            nextJob
        }
    }

    private fun teardownActiveConnectionsLocked(nextHttpClient: OkHttpClient?) {
        currentStreamJob?.cancel()
        currentStreamJob = null
        onServerStreamJobChanged(null)

        runCatching { currentMcpClient?.close() }
        currentMcpClient = null

        runCatching { currentWsClient?.close() }
        currentWsClient = null

        val previousHttp = currentHttpClient
        currentHttpClient = nextHttpClient
        if (previousHttp != null && previousHttp !== nextHttpClient) {
            closeHttpClient(previousHttp)
        }
    }

    fun shutdown() {
        val jobToCancel = synchronized(jobLock) {
            shutdownFlag.set(true)
            connectGeneration.incrementAndGet()
            hubConnectJob.also { hubConnectJob = null }
        }
        jobToCancel?.cancel()
        currentStreamJob?.cancel()
        currentStreamJob = null
        onServerStreamJobChanged(null)
        runCatching { currentWsClient?.close() }
        currentWsClient = null
        runCatching { currentMcpClient?.close() }
        currentMcpClient = null
        val client = currentHttpClient
        currentHttpClient = null
        if (client != null) {
            Thread { closeHttpClient(client) }.start()
        }
    }
}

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
    private val telemetryTracker = DeviceTelemetryTracker()
    private val controlNonceManager = AndroidNonceManager()
    @Volatile
    private var ringMediaPlayer: MediaPlayer? = null
    @Volatile
    private var ringAutoStopJob: Job? = null
    @Volatile
    private var telemetryLoopJob: Job? = null
    private val phoneRingController: PhoneRingController by lazy {
        PhoneRingController(
            onStartAudio = { startPhoneRingPlayback() },
            onStopAudio = { stopPhoneRingPlayback() },
        )
    }
    private val audioWsClient: ManagedAudioWsClient?
        get() = hubCoordinator.activeAudioWsClient()
    @Volatile
    private var uplinkLoopJob: Job? = null
    @Volatile
    private var serverRequestStreamJob: Job? = null
    @Volatile
    private var hubConnectJob: Job? = null
    private val hubCoordinator: HubConnectionCoordinator by lazy {
        HubConnectionCoordinator(
            scope = serviceScope,
            mcpClientFactory = { mcpUrl, bearerToken, httpClient ->
                val realClient = McpStreamableHttpClient(
                    endpointUrl = mcpUrl,
                    bearerToken = bearerToken,
                    httpClient = httpClient,
                )
                object : ManagedMcpClient {
                    override suspend fun initialize() {
                        realClient.initialize()
                    }

                    override fun startServerRequestStream(scope: CoroutineScope): Job {
                        return realClient.startServerRequestStream(toolRegistry, scope)
                    }

                    override fun close() {
                        realClient.close(shutdownClient = false)
                    }
                }
            },
            wsClientFactory = { mcpUrl, bearerToken, httpClient ->
                val realWs = HubAudioWebSocketClient(
                    hubBaseOrWsUrl = mcpUrl,
                    bearerToken = bearerToken,
                    onDownlinkPcm = { pcm24k ->
                        audioStreamEngine.enqueuePlayback(pcm24k)
                    },
                    onStateChanged = { state, reason ->
                        wsStatusState.value = state
                        if (state == WsConnectionState.CONNECTED) {
                            emitDeviceTelemetryNow()
                            emitNotificationTargetsSyncNow()
                        } else if (state == WsConnectionState.DISCONNECTED || state == WsConnectionState.ERROR) {
                            telemetryTracker.reset()
                        }
                        refreshForegroundNotification()
                        notifySystemSurfaces(applicationContext)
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
                    httpClient = httpClient,
                    onControlMessage = { rawMsg ->
                        handleDownlinkControlMessage(rawMsg)
                    },
                )
                object : ManagedAudioWsClient {
                    override fun connect() = realWs.connect()
                    override fun close() = realWs.close()
                    override fun isConnected() = realWs.isConnected()
                    override fun sendBargeIn() = realWs.sendBargeIn()
                    override fun sendUplinkPcm(frame640: ByteArray) = realWs.sendUplinkPcm(frame640)
                    override fun sendVisionControl(mode: String) = realWs.sendVisionControl(mode)
                    override fun sendVisionFrame(jpegBytes: ByteArray, facing: String) =
                        realWs.sendVisionFrame(jpegBytes, facing)
                    override fun sendTelemetry(payloadJson: String) =
                        realWs.sendTelemetry(payloadJson)
                    override fun sendControlAck(payloadJson: String) =
                        realWs.sendControlAck(payloadJson)
                    override fun sendNotificationTargetsSync(payloadJson: String) =
                        realWs.sendControlAck(payloadJson)
                }
            },
            onTlsConfigError = {
                wsStatusState.value = WsConnectionState.ERROR
                refreshForegroundNotification()
            },
            onServerStreamJobChanged = { job ->
                serverRequestStreamJob = job
            },
        )
    }
    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val lastDiscoveryAttemptMs = AtomicLong(0L)
    private val lastWakeUiPushMs = AtomicLong(0L)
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
        OmniNotificationListener.onReplyTargetsChanged = { emitNotificationTargetsSyncNow() }
        wakeWordBridge = WakeWordBridge()
        initializeWakeBackendAsync()
        audioStreamEngine = AudioStreamEngine { pcmFrame640 ->
            val transition = wakeWordBridge.processPcmFrame(pcmFrame640)
            val nowMs = SystemClock.elapsedRealtime()
            val curScore = wakeWordBridge.lastWakeScore()
            val prevState = wakeWordStatusState.value
            if (transition == WakeTransition.ENTER_IDLE_SLEEP) {
                directTalkEnabled.set(false)
                directTalkState.value = false
                audioStreamEngine.flushBargeIn()
                audioWsClient?.sendBargeIn()
                wakeWordStatusState.value = prevState.copy(
                    wakeTriggeredActive = false,
                    lastScore = curScore,
                )
                refreshForegroundNotification()
                notifySystemSurfaces(applicationContext)
            } else if (transition == WakeTransition.WAKE_TRIGGERED) {
                wakeWordStatusState.value = prevState.copy(
                    wakeTriggeredActive = true,
                    lastScore = curScore,
                    wakeCount = prevState.wakeCount + 1,
                )
                refreshForegroundNotification()
                notifySystemSurfaces(applicationContext)
            } else if (
                kotlin.math.abs(curScore - prevState.lastScore) >= 0.08f ||
                (nowMs - lastWakeUiPushMs.get() >= 450L && curScore != prevState.lastScore)
            ) {
                lastWakeUiPushMs.set(nowMs)
                wakeWordStatusState.value = prevState.copy(lastScore = curScore)
            }

            if (
                transition != WakeTransition.ENTER_IDLE_SLEEP &&
                shouldStreamUplinkFrame(
                    wakeActive = wakeWordBridge.isListeningActive(),
                    wsConnected = audioWsClient?.isConnected() == true,
                    directTalkActive = directTalkEnabled.get(),
                )
            ) {
                audioWsClient?.sendUplinkPcm(pcmFrame640)
            }
        }
        toolRegistry = ToolRegistry(
            bridge = RealAndroidPlatformBridge(applicationContext),
            hubSharedSecretProvider = {
                activeBearerToken.get()?.takeIf { it.isNotBlank() }
                    ?: readEncryptedHubConfig().bearerToken
            },
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_TOGGLE_MUTE -> {
                val nextMuted = !audioStreamEngine.isMuted()
                audioStreamEngine.setMuted(nextMuted)
                micMutedState.value = nextMuted
                refreshForegroundNotification()
                notifySystemSurfaces(applicationContext)
                return START_STICKY
            }
            ACTION_TOGGLE_DIRECT_TALK -> {
                val nextDirect = !directTalkEnabled.get()
                applyDirectTalkMode(nextDirect)
                return START_STICKY
            }
            ACTION_SET_DIRECT_TALK -> {
                val nextDirect = intent.getBooleanExtra(EXTRA_DIRECT_TALK_MODE, false)
                applyDirectTalkMode(nextDirect)
                return START_STICKY
            }
            ACTION_RELOAD_WAKE_MODEL -> {
                initializeWakeBackendAsync()
                return START_STICKY
            }
            ACTION_STOP_SPOKE -> {
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_STOP_RINGING -> {
                phoneRingController.stopRing()
                cancelNotificationById(RING_NOTIFICATION_ID)
                return if (running.get()) START_STICKY else START_NOT_STICKY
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

        val savedDirectDefault = readDirectTalkDefault(applicationContext)
        val initialDirect = intent?.hasExtra(EXTRA_DIRECT_TALK_MODE)?.let { hasExtra ->
            if (hasExtra) intent.getBooleanExtra(EXTRA_DIRECT_TALK_MODE, savedDirectDefault) else savedDirectDefault
        } ?: savedDirectDefault
        directTalkEnabled.set(initialDirect)
        directTalkState.value = initialDirect
        wakeWordBridge.setListeningActive(initialDirect)
        micMutedState.value = audioStreamEngine.isMuted()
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
            telemetryLoopJob = serviceScope.launch {
                while (isActive && running.get()) {
                    emitDeviceTelemetryNow()
                    delay(15_000L)
                }
            }
            notifySystemSurfaces(applicationContext)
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
        if (::toolRegistry.isInitialized) {
            toolRegistry.updateHubSharedSecret(bearerToken)
        }
        activePairedCaPem.set(pairedCaPem)
        activeCaSha256.set(caSha256Fingerprint)
        val mcpUrl = deriveMcpEndpointUrl(endpointUrl)
        hubConnectJob = hubCoordinator.configure(
            mcpUrl = mcpUrl,
            bearerToken = bearerToken,
            pairedCaPem = pairedCaPem,
            caSha256Fingerprint = caSha256Fingerprint,
        )
    }

    private fun registerNetworkChangeCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                emitDeviceTelemetryNow()
                if (running.get() && wsStatusState.value != WsConnectionState.CONNECTED) {
                    triggerAutoDiscoveryIfNeeded("Wi-Fi / network changed")
                }
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                emitDeviceTelemetryNow()
            }

            override fun onLost(network: Network) {
                emitDeviceTelemetryNow()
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
                        directTalkState.value = false
                        wakeWordStatusState.value = wakeWordStatusState.value.copy(wakeTriggeredActive = false)
                        audioStreamEngine.flushBargeIn()
                        audioWsClient?.sendBargeIn()
                        refreshForegroundNotification()
                        notifySystemSurfaces(applicationContext)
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
                "hub_control" -> {
                    serviceScope.launch(Dispatchers.IO) {
                        processSignedHubControl(rawMsg)
                    }
                }
            }
        }
    }

    private fun emitNotificationTargetsSyncNow() {
        val ws = audioWsClient ?: return
        if (!ws.isConnected()) return
        val targets = OmniNotificationListener.sharedReplyRegistry.safeTargetSummaries()
        val payload = buildJsonObject {
            put("type", "notification_targets_sync")
            put("targets", JsonArray(targets))
        }
        ws.sendNotificationTargetsSync(payload.toString())
    }

    private fun emitDeviceTelemetryNow() {
        val ws = audioWsClient ?: return
        if (!ws.isConnected()) return
        val batIntent = runCatching {
            registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        }.getOrNull()
        val level = batIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val pct = if (level >= 0 && scale > 0) ((level * 100) / scale).coerceIn(0, 100) else 0
        val status = batIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
        val netType = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "none"
        }
        val payload = telemetryTracker.maybeBuildPayload(
            batteryPercent = pct,
            isCharging = charging,
            networkType = netType,
        ) ?: return
        ws.sendTelemetry(payload.toString())
    }

    private fun hasPostNotificationsPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun cancelNotificationById(notificationId: Int) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.cancel(notificationId)
    }

    private fun ensureAlertChannel(channelId: String, title: String, importance: Int) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val ch = NotificationChannel(channelId, title, importance)
        nm.createNotificationChannel(ch)
    }

    private fun isDndOrSilentActive(): Boolean {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        val dndOn = nm != null && nm.currentInterruptionFilter != NotificationManager.INTERRUPTION_FILTER_ALL &&
            nm.currentInterruptionFilter != NotificationManager.INTERRUPTION_FILTER_UNKNOWN
        val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        val ringerSilent = am != null && am.ringerMode != AudioManager.RINGER_MODE_NORMAL
        return dndOn || ringerSilent
    }

    private fun startPhoneRingPlayback() {
        val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
            ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
        val player = MediaPlayer().apply {
            setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build(),
            )
            isLooping = true
            setDataSource(applicationContext, uri)
            prepare()
            start()
        }
        ringMediaPlayer = player
        ringAutoStopJob?.cancel()
        ringAutoStopJob = serviceScope.launch {
            delay(10_000L)
            stopPhoneRingPlayback()
            phoneRingController.markRingAutoFinished()
            cancelNotificationById(RING_NOTIFICATION_ID)
        }
        if (hasPostNotificationsPermission()) {
            ensureAlertChannel(
                ALERT_CHANNEL_ID,
                "OMNI-VOICE Continuity & Alerts",
                NotificationManager.IMPORTANCE_HIGH,
            )
            val stopIntent = Intent(this, VoiceForegroundService::class.java).apply {
                action = ACTION_STOP_RINGING
            }
            val stopPending = PendingIntent.getService(
                this,
                201,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val notif = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_omni_voice)
                .setContentTitle("Finding Phone")
                .setContentText("Ringing from OMNI-VOICE PC")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .addAction(
                    android.R.drawable.ic_menu_close_clear_cancel,
                    "Stop Ringing",
                    stopPending,
                )
                .build()
            (getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager)
                ?.notify(RING_NOTIFICATION_ID, notif)
        }
    }

    private fun stopPhoneRingPlayback() {
        ringAutoStopJob?.cancel()
        ringAutoStopJob = null
        val player = ringMediaPlayer
        ringMediaPlayer = null
        if (player != null) {
            runCatching {
                if (player.isPlaying) {
                    player.stop()
                }
            }
            runCatching { player.release() }
        }
    }

    private fun sendControlAckFrame(
        requestId: String,
        ok: Boolean,
        errorCode: String? = null,
        message: String = "",
        data: kotlinx.serialization.json.JsonObject? = null,
    ) {
        val ack = buildJsonObject {
            put("type", "control_ack")
            put("requestId", requestId)
            put("ok", ok)
            if (errorCode != null) put("errorCode", errorCode)
            if (message.isNotEmpty()) put("message", message)
            if (data != null) put("data", data)
        }
        audioWsClient?.sendControlAck(ack.toString())
    }

    private suspend fun processSignedHubControl(rawMsg: String) {
        val secret = activeBearerToken.get()?.takeIf { it.isNotBlank() }
            ?: readEncryptedHubConfig().bearerToken
        val parsed = HubControlSecurity.verifyAndParse(
            rawJson = rawMsg,
            nonceManager = controlNonceManager,
            sharedSecret = secret,
        )
        if (!parsed.ok) {
            if (parsed.requestId.isNotEmpty()) {
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = false,
                    errorCode = parsed.errorCode,
                    message = parsed.message,
                )
            }
            return
        }
        when (parsed.action) {
            "ring_phone" -> {
                val res = phoneRingController.tryStartRing()
                val dndActive = isDndOrSilentActive()
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = res.started,
                    errorCode = res.errorCode,
                    message = res.message,
                    data = buildJsonObject {
                        put("action", "ring_phone")
                        put("ringing", res.started)
                        put("dndOrSilentActive", dndActive)
                    },
                )
            }
            "stop_ringing" -> {
                phoneRingController.stopRing()
                cancelNotificationById(RING_NOTIFICATION_ID)
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = true,
                    message = "Stopped ringing phone.",
                    data = buildJsonObject {
                        put("action", "stop_ringing")
                        put("ringing", false)
                    },
                )
            }
            "send_url" -> {
                val urlStr = parsed.payload["url"]?.jsonPrimitive?.content?.trim().orEmpty()
                if (!PublicHttpsUrlValidator.isPublicHost(urlStr)) {
                    sendControlAckFrame(
                        requestId = parsed.requestId,
                        ok = false,
                        errorCode = "POLICY_TIER_3_BLOCKED",
                        message = "Blocked unsafe or non-public URL.",
                    )
                    return
                }
                val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(urlStr)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (MainActivity.isForegrounded.get()) {
                    val launched = runCatching { startActivity(viewIntent) }.isSuccess
                    sendControlAckFrame(
                        requestId = parsed.requestId,
                        ok = launched,
                        errorCode = if (launched) null else "INTERNAL_ERROR",
                        message = if (launched) "Opened link on phone." else "Could not open browser.",
                        data = buildJsonObject {
                            put("action", "send_url")
                            put("url", urlStr)
                            put("openedDirectly", launched)
                        },
                    )
                    return
                }
                if (!hasPostNotificationsPermission()) {
                    sendControlAckFrame(
                        requestId = parsed.requestId,
                        ok = false,
                        errorCode = "PERMISSION_REQUIRED",
                        message = "Notification permission is needed to open sent links while app is in background.",
                    )
                    return
                }
                ensureAlertChannel(
                    ALERT_CHANNEL_ID,
                    "OMNI-VOICE Continuity & Alerts",
                    NotificationManager.IMPORTANCE_HIGH,
                )
                val openPending = PendingIntent.getActivity(
                    this,
                    202,
                    viewIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                val hostLabel = runCatching { Uri.parse(urlStr).host }.getOrNull() ?: "link"
                val notif = NotificationCompat.Builder(this, ALERT_CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_stat_omni_voice)
                    .setContentTitle("Link from OMNI-VOICE PC")
                    .setContentText("Tap Open Link to open $hostLabel")
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .setContentIntent(openPending)
                    .addAction(
                        android.R.drawable.ic_menu_view,
                        "Open Link",
                        openPending,
                    )
                    .build()
                (getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager)
                    ?.notify(URL_NOTIFICATION_ID, notif)
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = true,
                    message = "Sent Open Link notification to phone.",
                    data = buildJsonObject {
                        put("action", "send_url")
                        put("url", urlStr)
                        put("notified", true)
                    },
                )
            }
            "send_clipboard" -> {
                val clipText = parsed.payload["text"]?.jsonPrimitive?.content?.trim().orEmpty()
                if (clipText.isEmpty()) {
                    sendControlAckFrame(
                        requestId = parsed.requestId,
                        ok = false,
                        errorCode = "VALIDATION_ERROR",
                        message = "Clipboard handoff text cannot be blank.",
                    )
                    return
                }
                val handler = android.os.Handler(mainLooper)
                val outcome = kotlin.coroutines.suspendCoroutine<BridgeExecutionOutcome> { cont ->
                    handler.post {
                        val res = runCatching {
                            RealAndroidPlatformBridge(applicationContext).clipboardManage("write", clipText)
                        }.getOrElse { exc ->
                            BridgeExecutionOutcome(
                                ok = false,
                                securityTier = SecurityTier.TIER_2,
                                error = ToolErrorPayload(
                                    code = ToolErrorCode.INTERNAL_ERROR.wireValue,
                                    message = exc.message ?: "Clipboard write failed",
                                    retryable = false,
                                ),
                            )
                        }
                        cont.resumeWith(Result.success(res))
                    }
                }
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = outcome.ok,
                    errorCode = outcome.error?.code,
                    message = outcome.error?.message ?: "Copied text to phone clipboard.",
                    data = buildJsonObject {
                        put("action", "send_clipboard")
                    },
                )
            }
            "notifications_reply" -> {
                val replyText = parsed.payload["replyText"]?.jsonPrimitive?.content.orEmpty()
                val appFilter = parsed.payload["appName"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                val senderFilter = parsed.payload["sender"]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                val outcome = OmniNotificationListener.sendReply(
                    context = applicationContext,
                    appName = appFilter,
                    sender = senderFilter,
                    replyText = replyText,
                )
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = outcome.ok,
                    errorCode = outcome.error?.code,
                    message = outcome.error?.message ?: "Reply sent.",
                    data = outcome.data,
                )
            }
            else -> {
                sendControlAckFrame(
                    requestId = parsed.requestId,
                    ok = false,
                    errorCode = "UNSUPPORTED_ON_PLATFORM",
                    message = "Unsupported hub_control action: ${parsed.action}",
                )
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

    private fun initializeWakeBackendAsync() {
        serviceScope.launch(Dispatchers.IO) {
            val prefs = runCatching { openSecurePrefs(applicationContext) }.getOrNull()
            val customName = prefs?.getString(TfliteOpenWakeWordBackend.CUSTOM_NAME_PREF_KEY, null)
            val descriptor = TfliteOpenWakeWordBackend.resolveActiveDescriptor(applicationContext, customName)
            val result = TfliteOpenWakeWordBackend.createFromApp(applicationContext, customName)
            result.onSuccess { tfliteBackend ->
                wakeWordBridge.swapBackend(tfliteBackend)
                wakeWordStatusState.value = wakeWordStatusState.value.copy(
                    backendLabel = tfliteBackend.backendLabel,
                    wakePhraseLabel = descriptor.wakePhraseLabel,
                    isCustomModel = descriptor.isCustom,
                    usingTflite = true,
                    initDiagnostic = null,
                )
            }.onFailure { err ->
                val fallback = LocalAcousticWakeBackend()
                wakeWordBridge.swapBackend(fallback)
                wakeWordStatusState.value = wakeWordStatusState.value.copy(
                    backendLabel = fallback.backendLabel,
                    wakePhraseLabel = "RMS Onset",
                    isCustomModel = false,
                    usingTflite = false,
                    initDiagnostic = "TFLite load fallback: ${err.message}",
                )
            }
            if (running.get()) {
                refreshForegroundNotification()
            }
            notifySystemSurfaces(applicationContext)
        }
    }

    private fun applyDirectTalkMode(enabled: Boolean) {
        directTalkEnabled.set(enabled)
        directTalkState.value = enabled
        wakeWordBridge.setListeningActive(enabled)
        wakeWordStatusState.value = wakeWordStatusState.value.copy(wakeTriggeredActive = enabled)
        refreshForegroundNotification()
        notifySystemSurfaces(applicationContext)
    }

    private fun readEncryptedHubConfig(): StoredHubConfig {
        return readStoredHubConfig(applicationContext)
    }

    fun getToolRegistry(): ToolRegistry = toolRegistry

    fun getAudioStreamEngine(): AudioStreamEngine = audioStreamEngine

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        OmniNotificationListener.onReplyTargetsChanged = null
        if (activeInstance === this) {
            activeInstance = null
        }
        running.set(false)
        directTalkEnabled.set(false)
        directTalkState.value = false
        micMutedState.value = false
        serviceRunningState.value = false
        wakeWordStatusState.value = wakeWordStatusState.value.copy(wakeTriggeredActive = false, lastScore = 0f)
        visionModeState.value = "off"
        visionFramesSentState.value = 0
        wsStatusState.value = WsConnectionState.DISCONNECTED
        notifySystemSurfaces(applicationContext)
        networkCallback?.let { cb ->
            networkCallback = null
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        hubConnectJob?.cancel()
        hubConnectJob = null
        telemetryLoopJob?.cancel()
        telemetryLoopJob = null
        stopPhoneRingPlayback()
        serverRequestStreamJob?.cancel()
        serverRequestStreamJob = null
        uplinkLoopJob?.cancel()
        uplinkLoopJob = null
        runCatching { audioWsClient?.sendVisionControl("off") }
        hubCoordinator.shutdown()
        serviceScope.cancel()
        audioStreamEngine.release()
        wakeWordBridge.release()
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
        val wakeUi = wakeWordStatusState.value
        val statusLabel = when {
            muted -> "Mic muted ($wsLabel)"
            directTalkEnabled.get() -> "Direct Talk active ($wsLabel)"
            wakeUi.wakeTriggeredActive -> "Wake active · Streaming ($wsLabel)"
            else -> "${wakeUi.backendLabel} ($wsLabel)"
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
        const val ALERT_CHANNEL_ID: String = "omni_voice_alert_channel"
        const val RING_NOTIFICATION_ID: Int = 1002
        const val URL_NOTIFICATION_ID: Int = 1003
        const val ACTION_TOGGLE_MUTE: String = "com.omnivoice.spoke.ACTION_TOGGLE_MUTE"
        const val ACTION_STOP_SPOKE: String = "com.omnivoice.spoke.ACTION_STOP_SPOKE"
        const val ACTION_STOP_RINGING: String = "com.omnivoice.spoke.ACTION_STOP_RINGING"
        const val ACTION_RECONNECT_HUB: String = "com.omnivoice.spoke.ACTION_RECONNECT_HUB"
        const val ACTION_TOGGLE_DIRECT_TALK: String = "com.omnivoice.spoke.ACTION_TOGGLE_DIRECT_TALK"
        const val ACTION_SET_DIRECT_TALK: String = "com.omnivoice.spoke.ACTION_SET_DIRECT_TALK"
        const val ACTION_RELOAD_WAKE_MODEL: String = "com.omnivoice.spoke.ACTION_RELOAD_WAKE_MODEL"
        const val EXTRA_HUB_MCP_URL: String = "extra_hub_mcp_url"
        const val EXTRA_BEARER_TOKEN: String = "extra_bearer_token"
        const val EXTRA_PAIRED_CA_PEM: String = "extra_paired_ca_pem"
        const val EXTRA_CA_SHA256: String = "extra_ca_sha256"
        const val EXTRA_DIRECT_TALK_MODE: String = "extra_direct_talk_mode"
        const val PREFS_NAME: String = "omni_voice_secure_prefs"
        const val KEY_DIRECT_TALK_DEFAULT: String = "direct_talk_default_mode"
        private const val KEY_HUB_URL = "hub_https_url"
        private const val KEY_BEARER_TOKEN = "bearer_token"
        private const val KEY_PAIRED_CA_PEM = "paired_ca_pem"
        private const val KEY_CA_SHA256 = "ca_sha256_fingerprint"

        private val serviceRunningState = MutableStateFlow(false)
        private val wsStatusState = MutableStateFlow(WsConnectionState.DISCONNECTED)
        private val discoveredUrlState = MutableStateFlow<String?>(null)
        private val visionModeState = MutableStateFlow("off")
        private val visionFramesSentState = MutableStateFlow(0)
        private val micMutedState = MutableStateFlow(false)
        private val directTalkState = MutableStateFlow(false)
        private val wakeWordStatusState = MutableStateFlow(WakeWordUiState())

        @Volatile
        private var activeInstance: VoiceForegroundService? = null

        val isServiceRunning: StateFlow<Boolean> = serviceRunningState.asStateFlow()
        val wsConnectionStatus: StateFlow<WsConnectionState> = wsStatusState.asStateFlow()
        val discoveredHubUrl: StateFlow<String?> = discoveredUrlState.asStateFlow()
        val liveVisionMode: StateFlow<String> = visionModeState.asStateFlow()
        val liveVisionFramesSent: StateFlow<Int> = visionFramesSentState.asStateFlow()
        val isMicMuted: StateFlow<Boolean> = micMutedState.asStateFlow()
        val isDirectTalkActive: StateFlow<Boolean> = directTalkState.asStateFlow()
        val wakeWordStatus: StateFlow<WakeWordUiState> = wakeWordStatusState.asStateFlow()

        fun openSecurePrefs(context: Context): android.content.SharedPreferences {
            val appCtx = context.applicationContext
            val masterKey = MasterKey.Builder(appCtx)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                appCtx,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        }

        private fun readStoredHubConfig(context: Context): StoredHubConfig {
            return runCatching {
                val prefs = openSecurePrefs(context)
                StoredHubConfig(
                    hubUrl = prefs.getString(KEY_HUB_URL, null),
                    bearerToken = prefs.getString(KEY_BEARER_TOKEN, null),
                    caPem = prefs.getString(KEY_PAIRED_CA_PEM, null),
                    caSha256 = prefs.getString(KEY_CA_SHA256, null),
                )
            }.getOrDefault(StoredHubConfig())
        }

        fun readDirectTalkDefault(context: Context): Boolean {
            return runCatching {
                openSecurePrefs(context).getBoolean(KEY_DIRECT_TALK_DEFAULT, false)
            }.getOrDefault(false)
        }

        fun refreshInitialWakeDescriptor(context: Context) {
            val appCtx = context.applicationContext
            val customName = runCatching {
                openSecurePrefs(appCtx).getString(TfliteOpenWakeWordBackend.CUSTOM_NAME_PREF_KEY, null)
            }.getOrNull()
            val desc = TfliteOpenWakeWordBackend.resolveActiveDescriptor(appCtx, customName)
            wakeWordStatusState.value = wakeWordStatusState.value.copy(
                backendLabel = if (desc.isCustom) {
                    "TFLite Custom (${desc.displayName})"
                } else {
                    "TFLite Neural (${desc.wakePhraseLabel})"
                },
                wakePhraseLabel = desc.wakePhraseLabel,
                isCustomModel = desc.isCustom,
            )
        }

        fun notifySystemSurfaces(context: Context) {
            val appCtx = context.applicationContext
            OmniQuickTileService.requestTileRefresh(appCtx)
            OmniVoiceWidgetProvider.updateAllWidgets(appCtx)
        }

        fun startSpokeFromSystemControl(
            context: Context,
            forceDirectTalk: Boolean? = null,
        ): Boolean {
            val appCtx = context.applicationContext
            val hasMic = ContextCompat.checkSelfPermission(
                appCtx,
                Manifest.permission.RECORD_AUDIO,
            ) == PackageManager.PERMISSION_GRANTED
            if (!hasMic) return false
            val stored = readStoredHubConfig(appCtx)
            if (stored.hubUrl.isNullOrBlank() || stored.bearerToken.isNullOrBlank()) {
                return false
            }
            val startIntent = Intent(appCtx, VoiceForegroundService::class.java).apply {
                putExtra(EXTRA_HUB_MCP_URL, stored.hubUrl)
                if (forceDirectTalk != null) {
                    putExtra(EXTRA_DIRECT_TALK_MODE, forceDirectTalk)
                }
            }
            return runCatching {
                ContextCompat.startForegroundService(appCtx, startIntent)
                true
            }.getOrDefault(false)
        }

        fun toggleMuteFromSystemControl(context: Context) {
            val appCtx = context.applicationContext
            val svc = activeInstance
            if (svc != null && svc.running.get()) {
                val nextMuted = !svc.audioStreamEngine.isMuted()
                svc.audioStreamEngine.setMuted(nextMuted)
                micMutedState.value = nextMuted
                svc.refreshForegroundNotification()
                notifySystemSurfaces(appCtx)
                return
            }
            val toggleIntent = Intent(appCtx, VoiceForegroundService::class.java).apply {
                action = ACTION_TOGGLE_MUTE
            }
            runCatching { ContextCompat.startForegroundService(appCtx, toggleIntent) }
        }

        fun stopSpokeFromSystemControl(context: Context) {
            val appCtx = context.applicationContext
            val svc = activeInstance
            if (svc != null) {
                svc.stopSelf()
                return
            }
            val stopIntent = Intent(appCtx, VoiceForegroundService::class.java).apply {
                action = ACTION_STOP_SPOKE
            }
            runCatching { appCtx.startService(stopIntent) }
        }

        fun setDirectTalkFromControl(context: Context, enabled: Boolean) {
            val appCtx = context.applicationContext
            runCatching {
                openSecurePrefs(appCtx).edit().putBoolean(KEY_DIRECT_TALK_DEFAULT, enabled).apply()
            }
            val svc = activeInstance
            if (svc != null && svc.running.get()) {
                svc.applyDirectTalkMode(enabled)
                return
            }
            directTalkState.value = enabled
            notifySystemSurfaces(appCtx)
        }

        fun reloadWakeModelFromControl(context: Context) {
            val appCtx = context.applicationContext
            val svc = activeInstance
            if (svc != null) {
                svc.initializeWakeBackendAsync()
                return
            }
            refreshInitialWakeDescriptor(appCtx)
            notifySystemSurfaces(appCtx)
        }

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
