package com.omnivoice.spoke

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Call
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.URI
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class McpTransportException(
    val statusCode: Int?,
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

/**
 * MCP Streamable HTTP (2025-03-26) client bound strictly to TLS 1.3 `/mcp`.
 * Tracks `Mcp-Session-Id`, transparently re-initializes on HTTP 404 expired session,
 * and rejects non-TLS or legacy SSE transport paths.
 */
class McpStreamableHttpClient(
    private val endpointUrl: String,
    private val bearerToken: String,
    private val httpClient: OkHttpClient = buildDefaultTls13Client(),
) {
    private val sessionId = AtomicReference<String?>(null)
    private val requestIdSeq = AtomicInteger(1)
    private val closed = AtomicBoolean(false)
    private val sseDispatchSemaphore = Semaphore(permits = MAX_CONCURRENT_SSE_CALLS)
    private val activeCalls = Collections.synchronizedSet(HashSet<Call>())
    @Volatile
    private var serverStreamCall: Call? = null
    @Volatile
    private var serverStreamJob: Job? = null
    private val json = Json {
        ignoreUnknownKeys = false
        encodeDefaults = true
    }

    init {
        validateEndpoint(endpointUrl)
        require(bearerToken.isNotBlank()) { "Bearer token must not be blank" }
    }

    fun currentSessionId(): String? = sessionId.get()

    suspend fun initialize(): String = withContext(Dispatchers.IO) {
        val initPayload = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", requestIdSeq.getAndIncrement())
            put("method", "initialize")
            put(
                "params",
                buildJsonObject {
                    put("protocolVersion", MCP_PROTOCOL_VERSION)
                    put("capabilities", buildJsonObject {})
                    put(
                        "clientInfo",
                        buildJsonObject {
                            put("name", "omni-voice-android-spoke")
                            put("version", BuildConfig.VERSION_NAME)
                        },
                    )
                },
            )
        }

        val response = executePost(json.encodeToString(initPayload), includeSession = false)
        val newSession = response.sessionHeader
            ?: throw McpTransportException(
                statusCode = response.httpStatus,
                message = "MCP server did not return required $HEADER_SESSION_ID header",
            )
        sessionId.set(newSession)

        val initializedNotification = buildJsonObject {
            put("jsonrpc", "2.0")
            put("method", "notifications/initialized")
            put("params", buildJsonObject {})
        }
        executePost(json.encodeToString(initializedNotification), includeSession = true)
        newSession
    }

    suspend fun sendJsonRpc(
        method: String,
        params: JsonObject = buildJsonObject {},
    ): JsonObject = withContext(Dispatchers.IO) {
        val rpcRequest = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", requestIdSeq.getAndIncrement())
            put("method", method)
            put("params", params)
        }
        val rawResponse = sendRawJsonRpc(json.encodeToString(rpcRequest), isRetryAfter404 = false)
        json.parseToJsonElement(rawResponse).jsonObject
    }

    suspend fun sendRawJsonRpc(
        requestJson: String,
        isRetryAfter404: Boolean = false,
    ): String = withContext(Dispatchers.IO) {
        if (sessionId.get() == null) {
            initialize()
        }
        try {
            executePost(requestJson, includeSession = true).bodyText
        } catch (err: McpTransportException) {
            if (err.statusCode == HTTP_NOT_FOUND && !isRetryAfter404) {
                sessionId.set(null)
                initialize()
                executePost(requestJson, includeSession = true).bodyText
            } else {
                throw err
            }
        }
    }

    /**
     * Handles an inbound MCP JSON-RPC 2.0 request targeting this Android spoke.
     */
    suspend fun handleIncomingServerCall(
        rawRequestJson: String,
        registry: ToolRegistry,
    ): String {
        val requestObj = runCatching {
            json.parseToJsonElement(rawRequestJson).jsonObject
        }.getOrElse {
            return encodeJsonRpcError(JsonNull, -32700, "Invalid JSON-RPC payload")
        }

        val idElement: JsonElement = requestObj["id"] ?: JsonNull
        val jsonRpcVersion = requestObj["jsonrpc"]?.jsonPrimitive?.content
        val method = requestObj["method"]?.jsonPrimitive?.content
        if (jsonRpcVersion != "2.0" || method.isNullOrBlank()) {
            return encodeJsonRpcError(idElement, -32600, "Invalid JSON-RPC 2.0 request")
        }
        val params = requestObj["params"]?.jsonObject ?: buildJsonObject {}

        return when (method) {
            "initialize" -> encodeJsonRpcResult(
                idElement,
                buildJsonObject {
                    put("protocolVersion", MCP_PROTOCOL_VERSION)
                    put(
                        "capabilities",
                        buildJsonObject {
                            put("tools", buildJsonObject { put("listChanged", false) })
                        },
                    )
                    put(
                        "serverInfo",
                        buildJsonObject {
                            put("name", "omni-voice-android-spoke")
                            put("version", BuildConfig.VERSION_NAME)
                        },
                    )
                },
            )
            "tools/list" -> encodeJsonRpcResult(idElement, registry.toolsListPayload())
            "tools/call" -> {
                val toolName = params["name"]?.jsonPrimitive?.content
                if (toolName.isNullOrBlank()) {
                    return encodeJsonRpcError(idElement, -32602, "Missing required tool name")
                }
                val args = params["arguments"]?.jsonObject ?: buildJsonObject {}
                val envelope = registry.dispatch(toolName, args)
                val envelopeJson = registry.encodeEnvelope(envelope)
                encodeJsonRpcResult(
                    idElement,
                    buildJsonObject {
                        put(
                            "content",
                            buildJsonArray {
                                add(
                                    buildJsonObject {
                                        put("type", "text")
                                        put("text", envelopeJson)
                                    },
                                )
                            },
                        )
                        put("structuredContent", json.parseToJsonElement(envelopeJson).jsonObject)
                        put("isError", !envelope.ok)
                    },
                )
            }
            else -> encodeJsonRpcError(idElement, -32601, "Method not found: $method")
        }
    }

    private data class HttpExchangeResult(
        val httpStatus: Int,
        val sessionHeader: String?,
        val bodyText: String,
    )

    private fun executePost(payloadJson: String, includeSession: Boolean): HttpExchangeResult {
        val builder = Request.Builder()
            .url(endpointUrl)
            .post(payloadJson.toRequestBody(JSON_MEDIA_TYPE))
            .header(HEADER_AUTHORIZATION, "Bearer $bearerToken")
            .header(HEADER_CONTENT_TYPE, CONTENT_TYPE_JSON)
            .header(HEADER_ACCEPT, ACCEPT_STREAMABLE)
            .header(HEADER_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION)
            .header(HEADER_USER_AGENT, USER_AGENT_VALUE)

        if (includeSession) {
            val activeSession = sessionId.get()
            if (!activeSession.isNullOrBlank()) {
                builder.header(HEADER_SESSION_ID, activeSession)
            }
        }

        val call = httpClient.newCall(builder.build())
        activeCalls.add(call)
        try {
            call.execute().use { response ->
                val code = response.code
                val headerSession = response.header(HEADER_SESSION_ID)
                val contentType = response.header(HEADER_CONTENT_TYPE).orEmpty().lowercase()
                val rawBody = response.body?.string().orEmpty()

                if (code !in 200..299) {
                    throw McpTransportException(
                        statusCode = code,
                        message = "MCP Streamable HTTP failed with HTTP $code: $rawBody",
                    )
                }

                if (!headerSession.isNullOrBlank()) {
                    sessionId.set(headerSession)
                }

                val parsedPayload = if (contentType.contains("text/event-stream")) {
                    extractLastEventStreamData(rawBody)
                } else {
                    rawBody
                }

                return HttpExchangeResult(
                    httpStatus = code,
                    sessionHeader = headerSession,
                    bodyText = parsedPayload,
                )
            }
        } finally {
            activeCalls.remove(call)
        }
    }

    private fun extractLastEventStreamData(sseText: String): String {
        val frames = ArrayList<String>()
        val currentData = StringBuilder()
        for (line in sseText.lineSequence()) {
            if (line.isBlank()) {
                if (currentData.isNotEmpty()) {
                    frames.add(currentData.toString().trim())
                    currentData.clear()
                }
            } else if (line.startsWith("data:")) {
                if (currentData.isNotEmpty()) currentData.append('\n')
                currentData.append(line.removePrefix("data:").trimStart())
            }
        }
        if (currentData.isNotEmpty()) {
            frames.add(currentData.toString().trim())
        }
        return frames.lastOrNull { it.isNotBlank() }.orEmpty()
    }

    private fun encodeJsonRpcResult(id: JsonElement, result: JsonObject): String {
        val responseObj = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", normalizeId(id))
            put("result", result)
        }
        return json.encodeToString(responseObj)
    }

    private fun encodeJsonRpcError(id: JsonElement, code: Int, message: String): String {
        val responseObj = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", normalizeId(id))
            put(
                "error",
                buildJsonObject {
                    put("code", code)
                    put("message", message)
                },
            )
        }
        return json.encodeToString(responseObj)
    }

    private fun normalizeId(id: JsonElement): JsonElement {
        if (id is JsonNull) return JsonNull
        val prim = id as? JsonPrimitive ?: return JsonNull
        val intVal = prim.intOrNull
        return if (intVal != null && !prim.isString) JsonPrimitive(intVal) else prim
    }

    private suspend fun dispatchSseFrame(frameJson: String, registry: ToolRegistry) {
        if (closed.get()) return
        val reply = try {
            handleIncomingServerCall(frameJson, registry)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            return
        }
        if (closed.get()) return
        try {
            executePost(reply, includeSession = true)
        } catch (err: McpTransportException) {
            if (err.statusCode == HTTP_NOT_FOUND) {
                sessionId.set(null)
            }
        } catch (_: IOException) {
            // Transient reply network/timeout error must not tear down the SSE reader coroutine
        } catch (_: RuntimeException) {
            // Prevent unexpected serialization/HTTP errors from crashing the SSE stream
        }
    }

    fun startServerRequestStream(registry: ToolRegistry, scope: CoroutineScope): Job {
        serverStreamJob?.cancel()
        val streamJob = scope.launch(Dispatchers.IO) {
            var backoffMs = 1000L
            while (isActive && !closed.get()) {
                try {
                    if (sessionId.get() == null) {
                        initialize()
                    }
                    val reqBuilder = Request.Builder()
                        .url(endpointUrl)
                        .get()
                        .header(HEADER_AUTHORIZATION, "Bearer $bearerToken")
                        .header(HEADER_ACCEPT, "text/event-stream")
                        .header(HEADER_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION)
                        .header(HEADER_USER_AGENT, USER_AGENT_VALUE)
                    sessionId.get()?.takeIf { it.isNotBlank() }?.let { activeSession ->
                        reqBuilder.header(HEADER_SESSION_ID, activeSession)
                    }
                    val call = httpClient.newCall(reqBuilder.build())
                    serverStreamCall = call
                    call.execute().use { response ->
                        if (response.code == HTTP_NOT_FOUND) {
                            sessionId.set(null)
                            return@use
                        }
                        if (response.code !in 200..299) {
                            return@use
                        }
                        backoffMs = 1000L
                        val body = response.body ?: return@use
                        body.charStream().buffered().use { reader ->
                            supervisorScope {
                                val dataBuf = StringBuilder()
                                while (isActive && !closed.get()) {
                                    val line = reader.readLine() ?: break
                                    if (line.isBlank()) {
                                        if (dataBuf.isNotEmpty()) {
                                            val frameJson = dataBuf.toString().trim()
                                            dataBuf.clear()
                                            if (frameJson.isNotEmpty()) {
                                                launch(Dispatchers.IO) {
                                                    sseDispatchSemaphore.withPermit {
                                                        dispatchSseFrame(frameJson, registry)
                                                    }
                                                }
                                            }
                                        }
                                    } else if (line.startsWith("data:")) {
                                        if (dataBuf.isNotEmpty()) dataBuf.append('\n')
                                        dataBuf.append(line.removePrefix("data:").trimStart())
                                    }
                                }
                            }
                        }
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: IOException) {
                    // Exponential backoff retry below when spoke remains active
                } catch (_: RuntimeException) {
                    // Prevent stream parse errors from crashing foreground scope
                } finally {
                    serverStreamCall = null
                }
                if (!closed.get() && isActive) {
                    delay(backoffMs)
                    backoffMs = (backoffMs * 2L).coerceAtMost(15_000L)
                }
            }
        }
        serverStreamJob = streamJob
        return streamJob
    }

    @JvmOverloads
    fun close(shutdownClient: Boolean = false) {
        closed.set(true)
        sessionId.set(null)
        serverStreamJob?.cancel()
        serverStreamJob = null
        serverStreamCall?.cancel()
        serverStreamCall = null
        val pendingCalls = synchronized(activeCalls) { activeCalls.toList() }
        pendingCalls.forEach { runCatching { it.cancel() } }
        if (shutdownClient) {
            httpClient.dispatcher.executorService.shutdown()
            httpClient.connectionPool.evictAll()
        }
    }

    companion object {
        const val MCP_PROTOCOL_VERSION: String = "2025-03-26"
        const val HEADER_AUTHORIZATION: String = "Authorization"
        const val HEADER_CONTENT_TYPE: String = "Content-Type"
        const val HEADER_ACCEPT: String = "Accept"
        const val HEADER_PROTOCOL_VERSION: String = "MCP-Protocol-Version"
        const val HEADER_SESSION_ID: String = "Mcp-Session-Id"
        const val HEADER_USER_AGENT: String = "User-Agent"
        val USER_AGENT_VALUE: String = "OmniVoice-AndroidSpoke/${BuildConfig.VERSION_NAME}"
        const val CONTENT_TYPE_JSON: String = "application/json"
        const val ACCEPT_STREAMABLE: String = "application/json, text/event-stream"
        private const val HTTP_NOT_FOUND: Int = 404
        private const val MAX_CONCURRENT_SSE_CALLS: Int = 4

        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        fun validateEndpoint(url: String) {
            val parsed = URI.create(url)
            require(parsed.scheme.equals("https", ignoreCase = true)) {
                "Only TLS 1.3 HTTPS endpoints are permitted for Streamable HTTP MCP"
            }
            val path = parsed.rawPath.orEmpty().trimEnd('/')
            require(path.endsWith("/mcp")) {
                "MCP Streamable HTTP endpoint path must end with /mcp"
            }
        }

        fun buildDefaultTls13Client(
            pairedCaPem: String? = null,
            expectedSha256Fingerprint: String? = null,
        ): OkHttpClient {
            val tls13Spec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
                .tlsVersions(TlsVersion.TLS_1_3)
                .build()
            val builder = OkHttpClient.Builder()
                .connectionSpecs(listOf(tls13Spec))
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .writeTimeout(15, TimeUnit.SECONDS)
                .retryOnConnectionFailure(false)

            val trimmedPem = pairedCaPem?.trim().orEmpty()
            val normalizedExpected = normalizeSha256Fingerprint(expectedSha256Fingerprint.orEmpty())
            if (normalizedExpected.isNotEmpty()) {
                require(trimmedPem.isNotEmpty()) {
                    "CA certificate PEM required when SHA-256 fingerprint pin is configured"
                }
            }
            if (trimmedPem.isNotEmpty()) {
                val certFactory = CertificateFactory.getInstance("X.509")
                val caCerts = certFactory.generateCertificates(
                    ByteArrayInputStream(trimmedPem.toByteArray(Charsets.UTF_8))
                ).filterIsInstance<X509Certificate>()
                require(caCerts.isNotEmpty()) { "Paired CA PEM contains no X.509 certificate" }
                if (normalizedExpected.isNotEmpty()) {
                    require(
                        caCerts.any { certSha256Hex(it) == normalizedExpected }
                    ) { "Paired CA SHA-256 fingerprint mismatch" }
                }

                val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                    load(null, null)
                    caCerts.forEachIndexed { idx, cert ->
                        setCertificateEntry("omni_paired_ca_$idx", cert)
                    }
                }
                val customTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                    init(keyStore)
                }
                val customTm = customTmf.trustManagers.filterIsInstance<X509TrustManager>().first()
                val sslContext = SSLContext.getInstance("TLSv1.3").apply {
                    init(null, arrayOf(customTm), null)
                }
                builder.sslSocketFactory(sslContext.socketFactory, customTm)
            }
            return builder.build()
        }

        fun normalizeSha256Fingerprint(raw: String): String {
            return raw.trim().uppercase().replace(":", "").replace(" ", "")
        }

        fun certSha256Hex(cert: X509Certificate): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            return digest.joinToString("") { "%02X".format(it) }
        }

        suspend fun fetchAndVerifyDevCaPem(
            hubHttpsUrl: String,
            expectedSha256Fingerprint: String,
        ): String = withContext(Dispatchers.IO) {
            val base = hubHttpsUrl.trim().trimEnd('/')
            val parsed = URI.create(base)
            require(parsed.scheme.equals("https", ignoreCase = true)) {
                "Only HTTPS pairing endpoints are permitted"
            }
            val expectedHex = normalizeSha256Fingerprint(expectedSha256Fingerprint)
            require(expectedHex.length == 64) {
                "Valid 64-hex SHA-256 CA fingerprint is required to fetch dev CA safely"
            }
            val bootstrapTm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
                    var linkedPin = false
                    for (i in chain.indices) {
                        if (i > 0) {
                            chain[i - 1].verify(chain[i].publicKey)
                        }
                        if (certSha256Hex(chain[i]) == expectedHex) {
                            linkedPin = true
                            break
                        }
                    }
                    if (!linkedPin) {
                        throw IOException("Server certificate chain did not verify against expected CA fingerprint")
                    }
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            val tls13Spec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
                .tlsVersions(TlsVersion.TLS_1_3)
                .build()
            val sslCtx = SSLContext.getInstance("TLSv1.3").apply {
                init(null, arrayOf(bootstrapTm), null)
            }
            val client = OkHttpClient.Builder()
                .connectionSpecs(listOf(tls13Spec))
                .sslSocketFactory(sslCtx.socketFactory, bootstrapTm)
                .connectTimeout(8, TimeUnit.SECONDS)
                .readTimeout(10, TimeUnit.SECONDS)
                .build()
            try {
                val request = Request.Builder()
                    .url("$base/pairing/ca.crt")
                    .header(HEADER_USER_AGENT, USER_AGENT_VALUE)
                    .get()
                    .build()
                client.newCall(request).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        throw McpTransportException(resp.code, "CA fetch failed: HTTP ${resp.code}")
                    }
                    val pem = resp.body?.string().orEmpty()
                    val factory = CertificateFactory.getInstance("X.509")
                    val certs = factory.generateCertificates(
                        ByteArrayInputStream(pem.toByteArray(Charsets.UTF_8))
                    ).filterIsInstance<X509Certificate>()
                    val singleCert = certs.singleOrNull()
                        ?: throw IOException("Downloaded ca.crt must contain exactly 1 X.509 certificate")
                    require(certSha256Hex(singleCert) == expectedHex) {
                        "Downloaded ca.crt does not match scanned SHA-256 fingerprint"
                    }
                    pem
                }
            } finally {
                client.dispatcher.executorService.shutdown()
                client.connectionPool.evictAll()
            }
        }

        suspend fun pingHealth(
            hubHttpsUrl: String,
            pairedCaPem: String? = null,
            expectedSha256Fingerprint: String? = null,
            bearerToken: String? = null,
        ): String = withContext(Dispatchers.IO) {
            val base = hubHttpsUrl.trim().trimEnd('/')
            val parsed = URI.create(base)
            require(parsed.scheme.equals("https", ignoreCase = true)) {
                "Only TLS 1.3 HTTPS /health endpoints are permitted"
            }
            val client = buildDefaultTls13Client(pairedCaPem, expectedSha256Fingerprint)
            val startNs = System.nanoTime()
            try {
                val reqBuilder = Request.Builder()
                    .url("$base/health")
                    .header(HEADER_USER_AGENT, USER_AGENT_VALUE)
                    .get()
                if (!bearerToken.isNullOrBlank()) {
                    reqBuilder.header(HEADER_AUTHORIZATION, "Bearer ${bearerToken.trim()}")
                }
                val req = reqBuilder.build()
                client.newCall(req).execute().use { resp ->
                    val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                    val body = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        throw McpTransportException(resp.code, "Health HTTP ${resp.code}")
                    }
                    val obj = Json.parseToJsonElement(body).jsonObject
                    val model = obj["activeModel"]?.jsonPrimitive?.content ?: "-"
                    val fsm = obj["fsmState"]?.jsonPrimitive?.content ?: "-"
                    "OK (${elapsedMs} ms) | Model: $model | FSM: $fsm"
                }
            } finally {
                client.dispatcher.executorService.shutdown()
                client.connectionPool.evictAll()
            }
        }
    }
}
