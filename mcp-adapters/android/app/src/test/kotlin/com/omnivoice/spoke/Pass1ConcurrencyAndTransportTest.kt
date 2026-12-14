package com.omnivoice.spoke

import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import okio.BufferedSource
import okio.buffer
import okio.source
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max

class Pass1ConcurrencyAndTransportTest {

    private class StubBridge(
        private val onPowerCall: (String) -> BridgeExecutionOutcome = { action ->
            BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("action", action)
                    put("batteryPercent", 90)
                    put("onAcPower", true)
                },
            )
        },
        private val onLaunchCall: (String) -> BridgeExecutionOutcome = { appId ->
            BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("launched", true)
                    put("appIdentifier", appId)
                    put("pidOrPackage", "com.example.$appId")
                    put("windowTitle", appId)
                },
            )
        },
    ) : AndroidPlatformBridge {
        override fun appLaunch(appIdentifier: String, launchArgs: List<String>, focusAfterLaunch: Boolean) =
            onLaunchCall(appIdentifier)

        override fun appFocus(targetQuery: String, action: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("applied", true); put("action", action) })

        override fun systemMedia(command: String, targetPlayer: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("executed", true); put("command", command) })

        override fun systemPower(action: String) = onPowerCall(action)

        override fun systemVolumeBrightness(target: String, mode: String, value: Int?, displayIndex: Int) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("volumePercent", 50); put("muted", false) })

        override fun uiInspect(maxDepth: Int, maxNodes: Int, roleFilter: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("windowTitle", "Settings"); put("elements", kotlinx.serialization.json.buildJsonArray {}) })

        override fun resolveUiClick(nodeId: String?, labelQuery: String?, coordinates: List<Int>?) =
            UiClickResolution(ok = true, resolvedTarget = "btn", resolvedLabel = "OK", methodUsed = "accessibility_node", windowTitle = "Settings")

        override fun performUiClick(resolvedTarget: Any, clickType: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("clicked", true) })

        override fun clipboardManage(action: String, text: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("action", action) })

        override fun notificationsRead(limit: Int, appFilter: String?, includeSilent: Boolean) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("listenerState", "active"); put("notifications", kotlinx.serialization.json.buildJsonArray {}) })

        override fun notificationsTriage(mode: String, focusOverride: String?, ackIds: List<String>) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("items", kotlinx.serialization.json.buildJsonArray {}) })

        override fun newsBriefing(category: String, maxItems: Int, forceRefresh: Boolean) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("items", kotlinx.serialization.json.buildJsonArray {}) })

        override fun fileSearch(query: String, scope: String, maxResults: Int) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("matches", kotlinx.serialization.json.buildJsonArray {}) })

        override fun screenCaptureSafe(reason: String, maxDimensionPx: Int, jpegQuality: Int) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("captured", true) })

        override fun shellSafeRun(commandId: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("commandId", commandId); put("exitCode", 0) })

        override fun browserControl(action: String, query: String?, url: String?, youtubeCommand: String?, tabDirection: String?, tabIndex: Int?, tabQuery: String?, browser: String?, autoplay: Boolean) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("executed", true) })

        override fun inputDictate(text: String, pressEnter: Boolean, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("typed", true) })

        override fun inputShortcut(action: String, repeat: Int, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("executed", true) })

        override fun inputScroll(direction: String, amount: Int, coordinates: List<Int>?, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("scrolled", true) })

        override fun screenFindText(query: String, click: Boolean, clickType: String, occurrence: Int, matchCase: Boolean, targetAppHint: String?, confirmationNonce: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("found", true) })

        override fun uiSearch(query: String, submit: Boolean, mode: String, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("searched", true) })

        override fun systemControlCenter(target: String, action: String, confirmationNonce: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, data = buildJsonObject { put("executed", true) })
    }

    private fun streamingBody(pipeIn: PipedInputStream): okhttp3.ResponseBody {
        val buffered: BufferedSource = pipeIn.source().buffer()
        val mediaType = "text/event-stream".toMediaType()
        return object : okhttp3.ResponseBody() {
            override fun contentType() = mediaType
            override fun contentLength() = -1L
            override fun source(): BufferedSource = buffered
        }
    }

    @Test
    fun `C3 android buildConfig and mcp client align with configured semver version`() = runBlocking {
        val expectedVersion = BuildConfig.VERSION_NAME
        assertTrue(
            "Expected SemVer BuildConfig.VERSION_NAME, got $expectedVersion",
            Regex("""^\d+\.\d+\.\d+(?:[-+].*)?$""").matches(expectedVersion),
        )
        assertTrue(
            "Expected BuildConfig.VERSION_NAME >= 2.7.1, got $expectedVersion",
            AppUpdateManager.compareSemVer(expectedVersion, "2.7.1") >= 0,
        )
        assertEquals(AppUpdateManager.computeSemVerCode(expectedVersion), BuildConfig.VERSION_CODE)

        val capturedHeaders = Collections.synchronizedList(mutableListOf<Pair<String?, String>>())
        val interceptor = Interceptor { chain ->
            val req = chain.request()
            val buf = Buffer()
            req.body?.writeTo(buf)
            val bodyStr = buf.readUtf8()
            capturedHeaders.add(req.header("User-Agent") to bodyStr)
            Response.Builder()
                .request(req)
                .protocol(Protocol.HTTP_1_1)
                .code(200)
                .message("OK")
                .header(McpStreamableHttpClient.HEADER_SESSION_ID, "sess-c3-1")
                .header(McpStreamableHttpClient.HEADER_CONTENT_TYPE, "application/json")
                .body("""{"jsonrpc":"2.0","id":1,"result":{}}""".toResponseBody("application/json".toMediaType()))
                .build()
        }
        val okClient = OkHttpClient.Builder().addInterceptor(interceptor).build()
        val mcp = McpStreamableHttpClient(
            endpointUrl = "https://127.0.0.1:8765/mcp",
            bearerToken = "test-bearer-token-1234",
            httpClient = okClient,
        )
        try {
            mcp.initialize()
            assertTrue(capturedHeaders.isNotEmpty())
            val initUserAgent = capturedHeaders.first().first
            assertEquals("OmniVoice-AndroidSpoke/$expectedVersion", initUserAgent)

            val initBody = Json.parseToJsonElement(capturedHeaders.first().second).jsonObject
            val clientInfoVer = initBody["params"]!!.jsonObject["clientInfo"]!!.jsonObject["version"]!!.jsonPrimitive.content
            assertEquals(expectedVersion, clientInfoVer)

            val serverInitResp = Json.parseToJsonElement(
                mcp.handleIncomingServerCall(
                    """{"jsonrpc":"2.0","id":9,"method":"initialize","params":{}}""",
                    ToolRegistry(StubBridge()),
                ),
            ).jsonObject
            val serverInfoVer = serverInitResp["result"]!!.jsonObject["serverInfo"]!!.jsonObject["version"]!!.jsonPrimitive.content
            assertEquals(expectedVersion, serverInfoVer)
        } finally {
            mcp.close(shutdownClient = true)
        }
    }

    @Test
    fun `A3-C4 fast sse rpc overtakes slow tool call and concurrency is capped at 4`() = runBlocking {
        val pipeOut = PipedOutputStream()
        val pipeIn = PipedInputStream(pipeOut, 16_384)
        val sseOpened = CountDownLatch(1)
        val replyOrder = Collections.synchronizedList(mutableListOf<String>())
        val allRepliesLatch = CountDownLatch(7)
        val slowReleaseLatch = CountDownLatch(1)
        val slowStartedCount = AtomicInteger(0)
        val inFlight = AtomicInteger(0)
        val maxInFlight = AtomicInteger(0)
        val firstSlowEntered = CountDownLatch(1)

        val interceptor = Interceptor { chain ->
            val req = chain.request()
            if (req.method == "GET") {
                sseOpened.countDown()
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .header(McpStreamableHttpClient.HEADER_CONTENT_TYPE, "text/event-stream")
                    .body(streamingBody(pipeIn))
                    .build()
            } else {
                val buf = Buffer()
                req.body?.writeTo(buf)
                val bodyStr = buf.readUtf8()
                val obj = Json.parseToJsonElement(bodyStr).jsonObject
                val method = obj["method"]?.jsonPrimitive?.content
                if (method == "initialize") {
                    Response.Builder()
                        .request(req)
                        .protocol(Protocol.HTTP_1_1)
                        .code(200)
                        .message("OK")
                        .header(McpStreamableHttpClient.HEADER_SESSION_ID, "sess-sse-pool")
                        .header(McpStreamableHttpClient.HEADER_CONTENT_TYPE, "application/json")
                        .body("""{"jsonrpc":"2.0","id":1,"result":{}}""".toResponseBody("application/json".toMediaType()))
                        .build()
                } else {
                    obj["id"]?.jsonPrimitive?.content?.let { idStr ->
                        if (idStr != "null" && method == null) {
                            replyOrder.add(idStr)
                            allRepliesLatch.countDown()
                        }
                    }
                    Response.Builder()
                        .request(req)
                        .protocol(Protocol.HTTP_1_1)
                        .code(202)
                        .message("Accepted")
                        .header(McpStreamableHttpClient.HEADER_CONTENT_TYPE, "application/json")
                        .body("".toResponseBody("application/json".toMediaType()))
                        .build()
                }
            }
        }

        val bridge = StubBridge(
            onPowerCall = { action ->
                if (action == "sleep") {
                    val current = inFlight.incrementAndGet()
                    maxInFlight.accumulateAndGet(current) { a, b -> max(a, b) }
                    slowStartedCount.incrementAndGet()
                    firstSlowEntered.countDown()
                    try {
                        slowReleaseLatch.await(5, TimeUnit.SECONDS)
                    } finally {
                        inFlight.decrementAndGet()
                    }
                }
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_1,
                    data = buildJsonObject { put("executed", true); put("action", action) },
                )
            },
        )
        val registry = ToolRegistry(bridge)
        val okClient = OkHttpClient.Builder().addInterceptor(interceptor).build()
        val mcp = McpStreamableHttpClient(
            endpointUrl = "https://127.0.0.1:8765/mcp",
            bearerToken = "test-bearer-token-1234",
            httpClient = okClient,
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val streamJob = mcp.startServerRequestStream(registry, scope)
        try {
            assertTrue("SSE stream should open", sseOpened.await(3, TimeUnit.SECONDS))

            // 1) Send slow RPC #1 (blocks inside bridge on slowReleaseLatch)
            val slow1 = """data: {"jsonrpc":"2.0","id":"slow-1","method":"tools/call","params":{"name":"system.power","arguments":{"action":"sleep"}}}""" + "\n\n"
            pipeOut.write(slow1.toByteArray(StandardCharsets.UTF_8))
            pipeOut.flush()
            assertTrue("slow-1 should start", firstSlowEntered.await(3, TimeUnit.SECONDS))

            // 2) Send fast RPC #2 while slow-1 is still blocked -> MUST overtake slow-1 off the readLine loop!
            val fast2 = """data: {"jsonrpc":"2.0","id":"fast-2","method":"tools/list","params":{}}""" + "\n\n"
            pipeOut.write(fast2.toByteArray(StandardCharsets.UTF_8))
            pipeOut.flush()

            withTimeout(3000) {
                while (!replyOrder.contains("fast-2")) {
                    delay(15)
                }
            }
            assertFalse("slow-1 must still be blocked when fast-2 replied", replyOrder.contains("slow-1"))

            // 3) Send 5 more slow RPCs (total 6 slow in flight) -> Semaphore(4) must cap concurrency <= 4!
            for (idx in 2..6) {
                val slowN = """data: {"jsonrpc":"2.0","id":"slow-$idx","method":"tools/call","params":{"name":"system.power","arguments":{"action":"sleep"}}}""" + "\n\n"
                pipeOut.write(slowN.toByteArray(StandardCharsets.UTF_8))
            }
            pipeOut.flush()
            delay(200)
            assertTrue("Expected max concurrent slow calls <= 4, got ${maxInFlight.get()}", maxInFlight.get() <= 4)

            slowReleaseLatch.countDown()
            assertTrue("All 7 SSE replies must finish", allRepliesLatch.await(5, TimeUnit.SECONDS))
            assertEquals("fast-2", replyOrder.first())
            assertTrue("Concurrency pool should allow >1 slow call concurrently", maxInFlight.get() in 2..4)
        } finally {
            runCatching { pipeOut.close() }
            streamJob.cancel()
            mcp.close(shutdownClient = true)
            scope.cancel()
        }
    }

    @Test
    fun `A3-C4 sse reply 404 resets sessionId and IOException never crashes sse reader`() = runBlocking {
        val pipeOut = PipedOutputStream()
        val pipeIn = PipedInputStream(pipeOut, 16_384)
        val sseOpened = CountDownLatch(1)
        val postAttempts = AtomicInteger(0)
        val thirdReplyDone = CountDownLatch(1)

        val interceptor = Interceptor { chain ->
            val req = chain.request()
            if (req.method == "GET") {
                sseOpened.countDown()
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .header(McpStreamableHttpClient.HEADER_CONTENT_TYPE, "text/event-stream")
                    .body(streamingBody(pipeIn))
                    .build()
            } else {
                val buf = Buffer()
                req.body?.writeTo(buf)
                val bodyStr = buf.readUtf8()
                val obj = Json.parseToJsonElement(bodyStr).jsonObject
                val method = obj["method"]?.jsonPrimitive?.content
                if (method == "initialize" || method == "notifications/initialized") {
                    Response.Builder()
                        .request(req)
                        .protocol(Protocol.HTTP_1_1)
                        .code(200)
                        .message("OK")
                        .header(McpStreamableHttpClient.HEADER_SESSION_ID, "sess-resilient-1")
                        .header(McpStreamableHttpClient.HEADER_CONTENT_TYPE, "application/json")
                        .body("""{"jsonrpc":"2.0","id":1,"result":{}}""".toResponseBody("application/json".toMediaType()))
                        .build()
                } else {
                    val replyId = obj["id"]?.jsonPrimitive?.content
                    postAttempts.incrementAndGet()
                    when (replyId) {
                        "rpc-404" -> Response.Builder()
                            .request(req)
                            .protocol(Protocol.HTTP_1_1)
                            .code(404)
                            .message("Not Found")
                            .body("""{"error":"session expired"}""".toResponseBody("application/json".toMediaType()))
                            .build()
                        "rpc-timeout" -> throw SocketTimeoutException("Simulated reply POST timeout")
                        "rpc-ok" -> {
                            thirdReplyDone.countDown()
                            Response.Builder()
                                .request(req)
                                .protocol(Protocol.HTTP_1_1)
                                .code(202)
                                .message("Accepted")
                                .body("".toResponseBody("application/json".toMediaType()))
                                .build()
                        }
                        else -> throw IOException("Unexpected reply id $replyId")
                    }
                }
            }
        }

        val registry = ToolRegistry(StubBridge())
        val okClient = OkHttpClient.Builder().addInterceptor(interceptor).build()
        val mcp = McpStreamableHttpClient(
            endpointUrl = "https://127.0.0.1:8765/mcp",
            bearerToken = "test-bearer-token-1234",
            httpClient = okClient,
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val streamJob = mcp.startServerRequestStream(registry, scope)
        try {
            assertTrue(sseOpened.await(3, TimeUnit.SECONDS))
            withTimeout(2000) {
                while (mcp.currentSessionId() == null) {
                    delay(10)
                }
            }

            // 1) POST returns 404 -> must reset sessionId to null WITHOUT crashing SSE reader
            pipeOut.write("""data: {"jsonrpc":"2.0","id":"rpc-404","method":"tools/list","params":{}}""" .plus("\n\n").toByteArray())
            pipeOut.flush()
            withTimeout(2000) {
                while (mcp.currentSessionId() != null) {
                    delay(10)
                }
            }
            assertNull(mcp.currentSessionId())
            assertTrue("SSE job must remain active after 404 reply POST", streamJob.isActive)

            // 2) POST throws SocketTimeoutException -> must NOT crash SSE reader
            pipeOut.write("""data: {"jsonrpc":"2.0","id":"rpc-timeout","method":"tools/list","params":{}}""" .plus("\n\n").toByteArray())
            pipeOut.flush()
            withTimeout(2000) {
                while (postAttempts.get() < 2) {
                    delay(10)
                }
            }
            assertTrue("SSE job must remain active after SocketTimeoutException", streamJob.isActive)

            // 3) Third RPC still arrives cleanly on the exact same open SSE stream
            pipeOut.write("""data: {"jsonrpc":"2.0","id":"rpc-ok","method":"tools/list","params":{}}""" .plus("\n\n").toByteArray())
            pipeOut.flush()
            assertTrue("Third RPC after 404 and IOException must still execute", thirdReplyDone.await(3, TimeUnit.SECONDS))
            assertTrue(streamJob.isActive)
        } finally {
            runCatching { pipeOut.close() }
            streamJob.cancel()
            mcp.close(shutdownClient = true)
            scope.cancel()
        }
    }

    @Test
    fun `A5 vision frame gate handles zero clock cleanly and defaults to monotonic elapsedRealtime`() {
        val fakeClock = AtomicLong(0L)
        val gate = VisionFrameGate(minIntervalMs = 1000L, nowMs = { fakeClock.get() })
        assertTrue(gate.tryAcquireFrameSlot())
        assertFalse("Second frame at same 0ms timestamp must be rejected", gate.tryAcquireFrameSlot())
        fakeClock.set(1000L)
        assertTrue(gate.tryAcquireFrameSlot())

        // Verify source default uses SystemClock.elapsedRealtime() rather than wall-clock currentTimeMillis
        val ktFile = java.io.File("src/main/kotlin/com/omnivoice/spoke/LiveVisionCameraStreamer.kt")
        if (ktFile.isFile) {
            val src = ktFile.readText()
            assertTrue("VisionFrameGate must use SystemClock.elapsedRealtime()", src.contains("SystemClock.elapsedRealtime()"))
            assertFalse("VisionFrameGate must not use System.currentTimeMillis()", src.contains("System.currentTimeMillis()"))
        }
    }

    @Test
    fun `A5 shizuku adapter resolves real API without ClassNotFoundException or reflection`() {
        val ktFile = java.io.File("src/main/kotlin/com/omnivoice/spoke/ShizukuControlAdapter.kt")
        if (ktFile.isFile) {
            val src = ktFile.readText()
            assertFalse(
                "ShizukuControlAdapter must not rely on fragile Class.forName reflection",
                src.contains("Class.forName(\"rikka.shizuku.Shizuku\")"),
            )
        }
        // Verify Shizuku class is directly loadable on the unit-test classpath (no ClassNotFoundException)
        val loaded = Class.forName("rikka.shizuku.Shizuku")
        assertEquals("rikka.shizuku.Shizuku", loaded.name)

        val dummyCtx: Context = ContextWrapper(null)

        val origBridge = ShizukuControlAdapter.runtimeBridge
        val origPkgCheck = ShizukuControlAdapter.packageInstalledCheck
        val origOptIn = ShizukuControlAdapter.isOptInEnabled()
        try {
            ShizukuControlAdapter.setOptInEnabled(false)
            assertEquals("shizuku_disabled", ShizukuControlAdapter.tryExecute(dummyCtx, "wifi", true).methodUsed)

            ShizukuControlAdapter.setOptInEnabled(true)
            assertEquals("shizuku_unsupported_target", ShizukuControlAdapter.tryExecute(dummyCtx, "flashlight", true).methodUsed)

            ShizukuControlAdapter.packageInstalledCheck = { false }
            assertEquals("shizuku_not_installed", ShizukuControlAdapter.tryExecute(dummyCtx, "wifi", true).methodUsed)

            ShizukuControlAdapter.packageInstalledCheck = { true }
            val requestedCodes = mutableListOf<Int>()
            ShizukuControlAdapter.runtimeBridge = object : ShizukuRuntimeBridge {
                override fun pingBinder() = false
                override fun checkSelfPermission() = PackageManager.PERMISSION_DENIED
                override fun requestPermission(requestCode: Int) { requestedCodes.add(requestCode) }
                override fun executeProcess(args: Array<String>) = 0
            }
            assertEquals("shizuku_permission_required", ShizukuControlAdapter.tryExecute(dummyCtx, "wifi", true).methodUsed)
            assertFalse(ShizukuControlAdapter.requestPermissionIfNeeded())

            ShizukuControlAdapter.runtimeBridge = object : ShizukuRuntimeBridge {
                override fun pingBinder() = true
                override fun checkSelfPermission() = PackageManager.PERMISSION_DENIED
                override fun requestPermission(requestCode: Int) { requestedCodes.add(requestCode) }
                override fun executeProcess(args: Array<String>) = 0
            }
            assertFalse(ShizukuControlAdapter.requestPermissionIfNeeded())
            assertEquals(listOf(ShizukuControlAdapter.SHIZUKU_PERMISSION_REQUEST_CODE), requestedCodes)

            val capturedCmds = mutableListOf<List<String>>()
            ShizukuControlAdapter.runtimeBridge = object : ShizukuRuntimeBridge {
                override fun pingBinder() = true
                override fun checkSelfPermission() = PackageManager.PERMISSION_GRANTED
                override fun requestPermission(requestCode: Int) {}
                override fun executeProcess(args: Array<String>): Int {
                    capturedCmds.add(args.toList())
                    return 0
                }
            }
            val okOutcome = ShizukuControlAdapter.tryExecute(dummyCtx, "wifi", true)
            assertTrue(okOutcome.attempted)
            assertTrue(okOutcome.succeeded)
            assertEquals("android_shizuku", okOutcome.methodUsed)
            assertEquals(listOf(listOf("svc", "wifi", "enable")), capturedCmds)
            assertTrue(ShizukuControlAdapter.requestPermissionIfNeeded())

            ShizukuControlAdapter.runtimeBridge = object : ShizukuRuntimeBridge {
                override fun pingBinder() = true
                override fun checkSelfPermission() = PackageManager.PERMISSION_GRANTED
                override fun requestPermission(requestCode: Int) {}
                override fun executeProcess(args: Array<String>): Int = 1
            }
            val nonZeroOutcome = ShizukuControlAdapter.tryExecute(dummyCtx, "wifi", true)
            assertTrue(nonZeroOutcome.attempted)
            assertFalse(nonZeroOutcome.succeeded)
            assertEquals("android_shizuku", nonZeroOutcome.methodUsed)
        } finally {
            ShizukuControlAdapter.runtimeBridge = origBridge
            ShizukuControlAdapter.packageInstalledCheck = origPkgCheck
            ShizukuControlAdapter.setOptInEnabled(origOptIn)
        }
    }

    @Test
    fun `A4-service hub connection coordinator serializes rapid reconnects without racing clients`() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val firstInitStarted = CompletableDeferred<Unit>()
        val createdEndpoints = Collections.synchronizedList(mutableListOf<String>())
        val closedEndpoints = Collections.synchronizedList(mutableListOf<String>())
        val activeStreamCount = AtomicInteger(0)
        val maxConcurrentStreams = AtomicInteger(0)
        val closedHttpClients = AtomicInteger(0)
        val connectedWsEndpoints = Collections.synchronizedList(mutableListOf<String>())
        val closedWsEndpoints = Collections.synchronizedList(mutableListOf<String>())

        val coordinator = HubConnectionCoordinator(
            scope = scope,
            tlsClientFactory = { _, _ -> OkHttpClient() },
            mcpClientFactory = { mcpUrl, _, _ ->
                createdEndpoints.add(mcpUrl)
                val closedFlag = AtomicBoolean(false)
                var streamJob: kotlinx.coroutines.Job? = null
                object : ManagedMcpClient {
                    override suspend fun initialize() {
                        if (mcpUrl.contains("hub-1")) {
                            firstInitStarted.complete(Unit)
                            while (!closedFlag.get()) {
                                delay(20)
                            }
                        }
                    }

                    override fun startServerRequestStream(scope: CoroutineScope): kotlinx.coroutines.Job {
                        val job = scope.launch {
                            val active = activeStreamCount.incrementAndGet()
                            maxConcurrentStreams.accumulateAndGet(active) { a, b -> max(a, b) }
                            try {
                                delay(60_000)
                            } finally {
                                activeStreamCount.decrementAndGet()
                            }
                        }
                        streamJob = job
                        return job
                    }

                    override fun close() {
                        if (closedFlag.compareAndSet(false, true)) {
                            closedEndpoints.add(mcpUrl)
                            streamJob?.cancel()
                        }
                    }
                }
            },
            wsClientFactory = { mcpUrl, _, _ ->
                object : ManagedAudioWsClient {
                    private val connected = AtomicBoolean(false)
                    override fun connect() {
                        connected.set(true)
                        connectedWsEndpoints.add(mcpUrl)
                    }
                    override fun close() {
                        connected.set(false)
                        closedWsEndpoints.add(mcpUrl)
                    }
                    override fun isConnected() = connected.get()
                    override fun sendBargeIn() = connected.get()
                    override fun sendUplinkPcm(frame640: ByteArray) = connected.get()
                    override fun sendVisionControl(mode: String) = connected.get()
                    override fun sendVisionFrame(jpegBytes: ByteArray, facing: String) = connected.get()
                }
            },
            closeHttpClient = { _ -> closedHttpClients.incrementAndGet() },
        )

        try {
            val j1 = coordinator.configure("https://hub-1.local:8765/mcp", "tok-11111111")
            withTimeout(2000) { firstInitStarted.await() }

            // Rapid bursts while hub-1 is still initializing
            val j2 = coordinator.configure("https://hub-2.local:8765/mcp", "tok-22222222")
            val j3 = coordinator.configure("https://hub-3.local:8765/mcp", "tok-33333333")
            val j4 = coordinator.configure("https://hub-4.local:8765/mcp", "tok-44444444")

            withTimeout(3000) {
                j1.join()
                j2.join()
                j3.join()
                j4.join()
            }
            delay(50)

            assertEquals("Only 1 SSE stream must ever be active concurrently", 1, maxConcurrentStreams.get())
            assertEquals("Exactly 1 active SSE stream must remain", 1, activeStreamCount.get())
            assertEquals(listOf("https://hub-4.local:8765/mcp"), connectedWsEndpoints)
            assertNotNull(coordinator.activeMcpClient())
            assertTrue(coordinator.activeAudioWsClient()?.isConnected() == true)
            assertTrue("Superseded hub-1 must be closed cleanly", closedEndpoints.contains("https://hub-1.local:8765/mcp"))
            assertFalse("Intermediate superseded targets should be skipped", createdEndpoints.contains("https://hub-2.local:8765/mcp"))
        } finally {
            coordinator.shutdown()
            delay(50)
            assertEquals(0, activeStreamCount.get())
            assertTrue(closedHttpClients.get() >= 1)
            scope.cancel()
        }
    }
}
