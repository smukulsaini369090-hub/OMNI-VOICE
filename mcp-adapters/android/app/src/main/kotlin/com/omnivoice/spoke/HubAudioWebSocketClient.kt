package com.omnivoice.spoke

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.net.URI
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

enum class WsConnectionState(val label: String) {
    DISCONNECTED("Disconnected"),
    CONNECTING("Connecting"),
    CONNECTED("Connected (/ws/audio)"),
    ERROR("Connection Error"),
}

/**
 * Bidirectional TLS 1.3 WebSocket client streaming 16 kHz uplink PCM to `/ws/audio`
 * and receiving 24 kHz downlink PCM + barge-in control acknowledgements.
 */
class HubAudioWebSocketClient(
    hubBaseOrWsUrl: String,
    private val bearerToken: String,
    private val onDownlinkPcm: (ByteArray) -> Unit,
    private val onStateChanged: (WsConnectionState, String?) -> Unit = { _, _ -> },
    private val httpClient: OkHttpClient = McpStreamableHttpClient.buildDefaultTls13Client(),
    private val onControlMessage: (String) -> Unit = {},
) {
    val wsEndpointUrl: String = deriveWsAudioUrl(hubBaseOrWsUrl)
    private val activeSocket = AtomicReference<WebSocket?>(null)
    private val connected = AtomicBoolean(false)
    private val connecting = AtomicBoolean(false)
    private val shouldReconnect = AtomicBoolean(true)
    private val reconnectAttempt = AtomicInteger(0)
    private val wsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile
    private var keepaliveJob: Job? = null
    @Volatile
    private var reconnectJob: Job? = null

    init {
        require(bearerToken.isNotBlank()) { "Bearer token must not be blank" }
    }

    fun isConnected(): Boolean = connected.get()

    fun connect() {
        shouldReconnect.set(true)
        if (connected.get() || activeSocket.get() != null) return
        if (!connecting.compareAndSet(false, true)) return
        onStateChanged(WsConnectionState.CONNECTING, null)
        val request = Request.Builder()
            .url(wsEndpointUrl)
            .header(McpStreamableHttpClient.HEADER_AUTHORIZATION, "Bearer $bearerToken")
            .build()

        val ws = httpClient.newWebSocket(
            request,
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    connecting.set(false)
                    reconnectAttempt.set(0)
                    connected.set(true)
                    startKeepaliveLoop()
                    onStateChanged(WsConnectionState.CONNECTED, null)
                }

                override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                    val pcm = bytes.toByteArray()
                    if (pcm.isNotEmpty()) {
                        onDownlinkPcm(pcm)
                    }
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    if (text.contains("barge_in_ack")) {
                        onStateChanged(WsConnectionState.CONNECTED, "barge_in_ack")
                    }
                    onControlMessage(text)
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    connected.set(false)
                    connecting.set(false)
                    keepaliveJob?.cancel()
                    activeSocket.compareAndSet(webSocket, null)
                    webSocket.close(1000, null)
                    onStateChanged(WsConnectionState.DISCONNECTED, reason.ifBlank { null })
                    if (shouldReconnect.get() && code != 1000 && code != 1008) {
                        scheduleReconnect()
                    }
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    connected.set(false)
                    connecting.set(false)
                    keepaliveJob?.cancel()
                    activeSocket.compareAndSet(webSocket, null)
                    onStateChanged(WsConnectionState.ERROR, t.message ?: t.javaClass.simpleName)
                    if (shouldReconnect.get() && response?.code !in setOf(401, 403)) {
                        scheduleReconnect()
                    }
                }
            },
        )
        activeSocket.set(ws)
    }

    private fun startKeepaliveLoop() {
        keepaliveJob?.cancel()
        keepaliveJob = wsScope.launch {
            while (isActive && connected.get() && shouldReconnect.get()) {
                delay(15_000L)
                if (connected.get() && shouldReconnect.get()) {
                    sendPing()
                }
            }
        }
    }

    private fun scheduleReconnect() {
        reconnectJob?.cancel()
        val attempt = reconnectAttempt.getAndIncrement().coerceAtMost(6)
        val delayMs = (1000L shl attempt).coerceAtMost(30_000L)
        reconnectJob = wsScope.launch {
            delay(delayMs)
            if (shouldReconnect.get() && !connected.get()) {
                connect()
            }
        }
    }

    fun sendUplinkPcm(frame640: ByteArray): Boolean {
        val ws = activeSocket.get() ?: return false
        if (!connected.get() || frame640.isEmpty()) return false
        return ws.send(frame640.toByteString())
    }

    fun sendBargeIn(): Boolean {
        val ws = activeSocket.get() ?: return false
        if (!connected.get()) return false
        return ws.send("""{"type":"barge_in"}""")
    }

    fun sendPing(): Boolean {
        val ws = activeSocket.get() ?: return false
        if (!connected.get()) return false
        return ws.send("""{"type":"ping"}""")
    }

    fun sendVisionControl(mode: String): Boolean {
        val norm = mode.trim().lowercase()
        require(norm == "camera" || norm == "off") {
            "Android vision_control mode must be 'camera' or 'off'"
        }
        val ws = activeSocket.get() ?: return false
        if (!connected.get()) return false
        return ws.send("""{"type":"vision_control","mode":"$norm"}""")
    }

    fun sendVisionFrame(jpegBytes: ByteArray, facing: String = "back"): Boolean {
        val ws = activeSocket.get() ?: return false
        if (!connected.get() || jpegBytes.isEmpty() || jpegBytes.size > MAX_VISION_FRAME_BYTES) {
            return false
        }
        val safeFacing = if (facing.trim().equals("front", ignoreCase = true)) "front" else "back"
        val b64 = Base64.getEncoder().encodeToString(jpegBytes)
        return ws.send(
            """{"type":"video_frame","mimeType":"image/jpeg","dataBase64":"$b64","facing":"$safeFacing"}""",
        )
    }

    fun sendTelemetry(payloadJson: String): Boolean {
        val ws = activeSocket.get() ?: return false
        if (!connected.get() || payloadJson.isBlank()) return false
        return ws.send(payloadJson)
    }

    fun sendControlAck(payloadJson: String): Boolean {
        val ws = activeSocket.get() ?: return false
        if (!connected.get() || payloadJson.isBlank()) return false
        return ws.send(payloadJson)
    }

    fun close() {
        shouldReconnect.set(false)
        connecting.set(false)
        connected.set(false)
        keepaliveJob?.cancel()
        reconnectJob?.cancel()
        wsScope.cancel()
        val ws = activeSocket.getAndSet(null)
        ws?.close(1000, "Service stopped")
        onStateChanged(WsConnectionState.DISCONNECTED, null)
    }

    companion object {
        const val MAX_VISION_FRAME_BYTES: Int = 524_288

        fun deriveWsAudioUrl(rawUrl: String): String {
            val trimmed = rawUrl.trim().trimEnd('/')
            val parsed = URI.create(trimmed)
            val scheme = parsed.scheme?.lowercase().orEmpty()
            require(scheme == "https" || scheme == "wss") {
                "Only TLS 1.3 HTTPS or WSS URLs are permitted for Core Hub pairing"
            }
            val hostPort = if (parsed.port > 0) "${parsed.host}:${parsed.port}" else parsed.host
            require(!hostPort.isNullOrBlank()) { "Hub URL must contain a valid hostname" }
            val path = parsed.rawPath.orEmpty().trimEnd('/')
            val normalizedPath = when {
                path.endsWith("/ws/audio") -> path
                path.endsWith("/mcp") -> path.removeSuffix("/mcp") + "/ws/audio"
                else -> "$path/ws/audio"
            }
            return "wss://$hostPort$normalizedPath"
        }
    }
}
