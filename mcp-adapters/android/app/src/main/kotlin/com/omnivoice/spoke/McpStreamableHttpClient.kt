package com.omnivoice.spoke

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import java.io.IOException
import java.net.URI
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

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
                            put("version", "1.0.0")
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
                            put("version", "1.0.0")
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
                        put("toolResult", json.parseToJsonElement(envelopeJson))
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

        if (includeSession) {
            val activeSession = sessionId.get()
            if (!activeSession.isNullOrBlank()) {
                builder.header(HEADER_SESSION_ID, activeSession)
            }
        }

        httpClient.newCall(builder.build()).execute().use { response ->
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

    fun close() {
        sessionId.set(null)
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
    }

    companion object {
        const val MCP_PROTOCOL_VERSION: String = "2025-03-26"
        const val HEADER_AUTHORIZATION: String = "Authorization"
        const val HEADER_CONTENT_TYPE: String = "Content-Type"
        const val HEADER_ACCEPT: String = "Accept"
        const val HEADER_PROTOCOL_VERSION: String = "MCP-Protocol-Version"
        const val HEADER_SESSION_ID: String = "Mcp-Session-Id"
        const val CONTENT_TYPE_JSON: String = "application/json"
        const val ACCEPT_STREAMABLE: String = "application/json, text/event-stream"
        private const val HTTP_NOT_FOUND: Int = 404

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

        fun buildDefaultTls13Client(): OkHttpClient {
            val tls13Spec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
                .tlsVersions(TlsVersion.TLS_1_3)
                .build()
            return OkHttpClient.Builder()
                .connectionSpecs(listOf(tls13Spec))
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .writeTimeout(15, TimeUnit.SECONDS)
                .retryOnConnectionFailure(false)
                .build()
        }
    }
}
