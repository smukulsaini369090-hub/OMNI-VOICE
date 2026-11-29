package com.omnivoice.spoke

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.net.URI
import java.util.concurrent.atomic.AtomicBoolean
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
) {
    val wsEndpointUrl: String = deriveWsAudioUrl(hubBaseOrWsUrl)
    private val activeSocket = AtomicReference<WebSocket?>(null)
    private val connected = AtomicBoolean(false)

    init {
        require(bearerToken.isNotBlank()) { "Bearer token must not be blank" }
    }

    fun isConnected(): Boolean = connected.get()

    fun connect() {
        if (activeSocket.get() != null) return
        onStateChanged(WsConnectionState.CONNECTING, null)
        val request = Request.Builder()
            .url(wsEndpointUrl)
            .header(McpStreamableHttpClient.HEADER_AUTHORIZATION, "Bearer $bearerToken")
            .build()

        val ws = httpClient.newWebSocket(
            request,
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    connected.set(true)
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
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    connected.set(false)
                    activeSocket.compareAndSet(webSocket, null)
                    webSocket.close(1000, null)
                    onStateChanged(WsConnectionState.DISCONNECTED, reason.ifBlank { null })
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    connected.set(false)
                    activeSocket.compareAndSet(webSocket, null)
                    onStateChanged(WsConnectionState.ERROR, t.message ?: t.javaClass.simpleName)
                }
            },
        )
        activeSocket.set(ws)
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

    fun close() {
        connected.set(false)
        val ws = activeSocket.getAndSet(null)
        ws?.close(1000, "Service stopped")
        onStateChanged(WsConnectionState.DISCONNECTED, null)
    }

    companion object {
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
