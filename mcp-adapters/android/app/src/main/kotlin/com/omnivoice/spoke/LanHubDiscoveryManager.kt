package com.omnivoice.spoke

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Request
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.URI
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class HubDiscoveryResult(
    val hubBaseUrl: String,
    val source: String,
    val healthPayloadJson: String,
    val verifiedCandidatesCount: Int,
)

/**
 * Automatic LAN & Hotspot discovery for OMNI-VOICE Core Hub.
 *
 * Layer 1: Native Android NsdManager (`_omnivoice._tcp.`) browsing RFC 6762/6763 mDNS broadcasts.
 * Layer 2: Bounded pinned TLS `/health` probe across gateway, ARP neighbors, and active /24 subnet
 *          whenever OEM hotspot isolation blocks UDP 5353 multicast.
 *
 * Security invariants:
 * - Fail-closed if pinned CA PEM or SHA-256 fingerprint is missing.
 * - Never sends any Bearer token during discovery; only requests unauthenticated TLS `/health`.
 */
object LanHubDiscoveryManager {

    const val MDNS_SERVICE_TYPE: String = "_omnivoice._tcp."
    private const val HEALTH_PATH: String = "/health"

    suspend fun discoverMatchingHub(
        context: Context,
        pairedCaPem: String?,
        caSha256Fingerprint: String?,
        currentConfiguredUrl: String? = null,
        nsdWindowMs: Long = 1_800L,
        totalTimeoutMs: Long = 4_500L,
    ): HubDiscoveryResult? = withContext(Dispatchers.IO) {
        val caPem = pairedCaPem?.trim().orEmpty()
        val fpPin = McpStreamableHttpClient.normalizeSha256Fingerprint(caSha256Fingerprint.orEmpty())
        if (caPem.isEmpty() || fpPin.isEmpty()) {
            return@withContext null
        }

        val preferredPort = extractPortFromUrl(currentConfiguredUrl, defaultPort = 8765)
        val probeClient = runCatching {
            McpStreamableHttpClient.buildDefaultTls13Client(
                pairedCaPem = caPem,
                expectedSha256Fingerprint = fpPin,
            ).newBuilder()
                .connectTimeout(850, TimeUnit.MILLISECONDS)
                .readTimeout(1_600, TimeUnit.MILLISECONDS)
                .writeTimeout(1_600, TimeUnit.MILLISECONDS)
                .build()
        }.getOrNull() ?: return@withContext null

        try {
            val netSnapshot = collectLocalNetworkSnapshot(context)
            val mDnsResolved = discoverViaNsdManager(
                context = context,
                expectedFingerprint = fpPin,
                windowMs = nsdWindowMs,
            )

            // Phase 1: Try mDNS results + current URL + gateway/ARP neighbors first (<250ms typical).
            val fastCandidates = buildRankedProbeUrls(
                mdnsHosts = mDnsResolved.map { "${it.first}:${it.second}" },
                preferredPort = preferredPort,
                currentConfiguredUrl = currentConfiguredUrl,
                gatewayIp = netSnapshot.gatewayIp,
                arpNeighbors = netSnapshot.arpNeighbors,
                localIpv4 = netSnapshot.localIpv4,
                includeFullSubnet = false,
            )

            val mDnsPortMap = mDnsResolved.toMap()
            val fastWinner = probeFirstHealthy(
                client = probeClient,
                candidates = fastCandidates,
                maxConcurrency = 16,
                timeoutMs = totalTimeoutMs / 2,
                sourceClassifier = { url ->
                    val host = runCatching { URI.create(url).host }.getOrNull().orEmpty()
                    if (mDnsPortMap.containsKey(host)) "mDNS (_omnivoice._tcp)" else "LAN neighbor TLS pin"
                },
            )
            if (fastWinner != null) {
                val healthJson = McpStreamableHttpClient.pingHealth(
                    hubHttpsUrl = fastWinner.hubBaseUrl,
                    pairedCaPem = caPem,
                    expectedSha256Fingerprint = fpPin,
                )
                return@withContext fastWinner.copy(healthPayloadJson = healthJson)
            }

            // Phase 2: Multicast blocked (e.g. Android hotspot station isolation) -> fast /24 subnet scan.
            val subnetCandidates = buildRankedProbeUrls(
                mdnsHosts = mDnsResolved.map { "${it.first}:${it.second}" },
                preferredPort = preferredPort,
                currentConfiguredUrl = currentConfiguredUrl,
                gatewayIp = netSnapshot.gatewayIp,
                arpNeighbors = netSnapshot.arpNeighbors,
                localIpv4 = netSnapshot.localIpv4,
                includeFullSubnet = true,
            ).filterNot { it in fastCandidates }

            if (subnetCandidates.isEmpty()) return@withContext null

            val subnetWinner = probeFirstHealthy(
                client = probeClient,
                candidates = subnetCandidates,
                maxConcurrency = 32,
                timeoutMs = totalTimeoutMs,
                sourceClassifier = { "Pinned Subnet Probe" },
            ) ?: return@withContext null

            val verifiedHealth = McpStreamableHttpClient.pingHealth(
                hubHttpsUrl = subnetWinner.hubBaseUrl,
                pairedCaPem = caPem,
                expectedSha256Fingerprint = fpPin,
            )
            return@withContext subnetWinner.copy(healthPayloadJson = verifiedHealth)
        } finally {
            runCatching {
                probeClient.dispatcher.executorService.shutdown()
                probeClient.connectionPool.evictAll()
            }
        }
    }

    private suspend fun discoverViaNsdManager(
        context: Context,
        expectedFingerprint: String,
        windowMs: Long,
    ): List<Pair<String, Int>> {
        val nsdManager = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
            ?: return emptyList()
        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val hasMulticastPerm = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.CHANGE_WIFI_MULTICAST_STATE,
        ) == PackageManager.PERMISSION_GRANTED
        val multicastLock = if (hasMulticastPerm) {
            runCatching {
                wifiManager?.createMulticastLock("omni_voice_nsd")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }.getOrNull()
        } else {
            null
        }

        val resolved = CopyOnWriteArrayList<Pair<String, Int>>()
        val firstMatch = CompletableDeferred<Unit>()
        val seenServices = HashSet<String>()
        val activeCallbacks = CopyOnWriteArrayList<Any>()
        val resolveExecutor = Executors.newSingleThreadExecutor()
        val resolveSemaphore = Semaphore(1)
        val callbackScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        val discoveryListener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit
            override fun onDiscoveryStopped(serviceType: String) = Unit
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                firstMatch.complete(Unit)
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit
            override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                val typeMatches = serviceInfo.serviceType
                    .contains("_omnivoice._tcp", ignoreCase = true)
                if (!typeMatches) return
                val dedupKey = "${serviceInfo.serviceName}|${serviceInfo.serviceType}"
                synchronized(seenServices) {
                    if (!seenServices.add(dedupKey)) return
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val infoCb = object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) = Unit
                        override fun onServiceLost() = Unit
                        override fun onServiceInfoCallbackUnregistered() = Unit
                        override fun onServiceUpdated(updated: NsdServiceInfo) {
                            val txtFp = updated.attributes["fp"]
                                ?.toString(Charsets.UTF_8)
                                .orEmpty()
                            if (txtFp.isNotEmpty() && !matchesPinnedFingerprint(txtFp, expectedFingerprint)) {
                                return
                            }
                            val port = updated.port
                            if (port !in 1..65535) return
                            updated.hostAddresses
                                .filterIsInstance<Inet4Address>()
                                .mapNotNull { it.hostAddress }
                                .filter { !it.isBlank() && !it.startsWith("127.") }
                                .forEach { ip ->
                                    resolved.add(ip to port)
                                    firstMatch.complete(Unit)
                                }
                        }
                    }
                    activeCallbacks.add(infoCb)
                    runCatching {
                        nsdManager.registerServiceInfoCallback(serviceInfo, resolveExecutor, infoCb)
                    }
                } else {
                    callbackScope.launch {
                        resolveSemaphore.withPermit {
                            val done = CompletableDeferred<Unit>()
                            @Suppress("DEPRECATION")
                            nsdManager.resolveService(
                                serviceInfo,
                                object : NsdManager.ResolveListener {
                                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {
                                        done.complete(Unit)
                                    }

                                    override fun onServiceResolved(info: NsdServiceInfo) {
                                        val txtFp = info.attributes["fp"]
                                            ?.toString(Charsets.UTF_8)
                                            .orEmpty()
                                        val fpOk = txtFp.isEmpty() || matchesPinnedFingerprint(txtFp, expectedFingerprint)
                                        @Suppress("DEPRECATION")
                                        val ip = info.host?.hostAddress.orEmpty()
                                        if (fpOk && ip.isNotBlank() && !ip.startsWith("127.") && info.port in 1..65535) {
                                            resolved.add(ip to info.port)
                                            firstMatch.complete(Unit)
                                        }
                                        done.complete(Unit)
                                    }
                                },
                            )
                            withTimeoutOrNull(900L) { done.await() }
                        }
                    }
                }
            }
        }

        try {
            runCatching {
                nsdManager.discoverServices(MDNS_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discoveryListener)
            }
            withTimeoutOrNull(windowMs) {
                firstMatch.await()
                // Brief extra grace window so multi-NIC announcements (LAN + Hotspot) also settle.
                kotlinx.coroutines.delay(250L)
            }
        } finally {
            runCatching { nsdManager.stopServiceDiscovery(discoveryListener) }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                activeCallbacks.forEach { cb ->
                    runCatching {
                        nsdManager.unregisterServiceInfoCallback(cb as NsdManager.ServiceInfoCallback)
                    }
                }
            }
            callbackScope.cancel()
            runCatching { resolveExecutor.shutdown() }
            runCatching {
                if (multicastLock?.isHeld == true) {
                    multicastLock.release()
                }
            }
        }
        return resolved.distinctBy { "${it.first}:${it.second}" }
    }

    private suspend fun probeFirstHealthy(
        client: okhttp3.OkHttpClient,
        candidates: List<String>,
        maxConcurrency: Int,
        timeoutMs: Long,
        sourceClassifier: (String) -> String,
    ): HubDiscoveryResult? {
        if (candidates.isEmpty()) return null
        val sem = Semaphore(maxConcurrency)
        val winner = CompletableDeferred<HubDiscoveryResult?>()
        val found = AtomicBoolean(false)
        val resultChannel = Channel<HubDiscoveryResult>(capacity = candidates.size)

        return withContext(Dispatchers.IO) {
            val jobs = ArrayList<Job>(candidates.size)
            for (baseUrl in candidates) {
                if (found.get()) break
                val job = launch {
                    sem.withPermit {
                        if (found.get()) return@withPermit
                        val req = Request.Builder()
                            .url("${baseUrl.trimEnd('/')}$HEALTH_PATH")
                            .get()
                            .build()
                        val body = runCatching {
                            client.newCall(req).execute().use { resp ->
                                if (resp.isSuccessful) resp.body?.string().orEmpty() else ""
                            }
                        }.getOrDefault("")
                        if (body.contains("\"status\"") && body.contains("\"ok\"") && found.compareAndSet(false, true)) {
                            val res = HubDiscoveryResult(
                                hubBaseUrl = baseUrl,
                                source = sourceClassifier(baseUrl),
                                healthPayloadJson = body,
                                verifiedCandidatesCount = 1,
                            )
                            resultChannel.trySend(res)
                            winner.complete(res)
                        }
                    }
                }
                jobs.add(job)
            }
            val waited = withTimeoutOrNull(timeoutMs) {
                select<HubDiscoveryResult?> {
                    winner.onAwait { it }
                    launch {
                        jobs.forEach { it.join() }
                    }.onJoin {
                        resultChannel.tryReceive().getOrNull()
                    }
                }
            }
            jobs.forEach { it.cancel() }
            resultChannel.close()
            waited
        }
    }

    private data class LocalNetworkSnapshot(
        val localIpv4: String?,
        val gatewayIp: String?,
        val arpNeighbors: List<String>,
    )

    private fun collectLocalNetworkSnapshot(context: Context): LocalNetworkSnapshot {
        val localIp = findPrimaryLanIpv4()
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val linkProps = activeNet?.let { cm.getLinkProperties(it) }
        val routeGateway = linkProps?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway
            ?.hostAddress
        val wifiGateway = if (isWifi) {
            runCatching {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                val gwInt = wm?.dhcpInfo?.gateway ?: 0
                if (gwInt != 0) intToLittleEndianIpv4(gwInt) else null
            }.getOrNull()
        } else {
            null
        }
        val gateway = routeGateway ?: wifiGateway
        val arp = readArpNeighborIps()
        return LocalNetworkSnapshot(
            localIpv4 = localIp,
            gatewayIp = gateway,
            arpNeighbors = arp,
        )
    }

    private fun intToLittleEndianIpv4(addr: Int): String {
        return "${addr and 0xff}.${(addr shr 8) and 0xff}.${(addr shr 16) and 0xff}.${(addr shr 24) and 0xff}"
    }

    private fun findPrimaryLanIpv4(): String? {
        return runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            for (iface in ifaces) {
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses.toList()
                for (addr in addrs) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                        val ip = addr.hostAddress
                        if (!ip.isNullOrBlank()) return@runCatching ip
                    }
                }
            }
            null
        }.getOrNull()
    }

    private fun readArpNeighborIps(): List<String> {
        return runCatching {
            val arpFile = File("/proc/net/arp")
            if (!arpFile.isFile || !arpFile.canRead()) return emptyList()
            arpFile.readLines()
                .drop(1)
                .mapNotNull { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    val ip = cols.firstOrNull()?.trim().orEmpty()
                    if (isValidIpv4Literal(ip) && !ip.startsWith("127.")) ip else null
                }
                .distinct()
        }.getOrDefault(emptyList())
    }

    fun matchesPinnedFingerprint(advertisedHex: String, expectedPin: String): Boolean {
        val normAdv = McpStreamableHttpClient.normalizeSha256Fingerprint(advertisedHex)
        val normExpected = McpStreamableHttpClient.normalizeSha256Fingerprint(expectedPin)
        if (normAdv.length < 16 || normExpected.length != 64) return false
        return if (normAdv.length == 64) {
            normAdv == normExpected
        } else {
            normExpected.startsWith(normAdv)
        }
    }

    fun buildHttpsBaseUrl(host: String, port: Int): String? {
        val cleanHost = host.trim().trimStart('[').trimEnd(']')
        if (cleanHost.isEmpty() || port !in 1..65535) return null
        if (cleanHost.any { it.isWhitespace() || it in setOf('/', '?', '#', '@', '\\') }) {
            return null
        }
        return runCatching {
            val uri = URI("https", null, cleanHost, port, null, null, null)
            val authority = uri.authority ?: return@runCatching null
            "https://$authority"
        }.getOrNull()
    }

    fun normalizeCandidateBaseUrl(rawUrl: String?): String? {
        val trimmed = rawUrl?.trim()?.trimEnd('/').orEmpty()
        if (trimmed.isEmpty()) return null
        val parsed = runCatching { URI.create(trimmed) }.getOrNull() ?: return null
        if (!parsed.scheme.equals("https", ignoreCase = true)) return null
        val host = parsed.host?.trim().orEmpty()
        if (host.isEmpty()) return null
        val port = if (parsed.port > 0) parsed.port else 443
        return buildHttpsBaseUrl(host, port)
    }

    fun extractPortFromUrl(rawUrl: String?, defaultPort: Int = 8765): Int {
        val parsed = runCatching { URI.create(rawUrl.orEmpty().trim()) }.getOrNull()
        val port = parsed?.port ?: -1
        return if (port in 1..65535) port else defaultPort
    }

    fun shouldAutoRecoverDiscovery(
        wsState: WsConnectionState,
        errorReason: String?,
        pairedCaPem: String?,
        caSha256Fingerprint: String?,
    ): Boolean {
        if (wsState != WsConnectionState.ERROR) return false
        if (pairedCaPem.isNullOrBlank()) return false
        if (McpStreamableHttpClient.normalizeSha256Fingerprint(caSha256Fingerprint.orEmpty()).length != 64) {
            return false
        }
        val lower = errorReason?.lowercase().orEmpty()
        if ("401" in lower || "403" in lower || "unauthorized" in lower) return false
        return true
    }

    fun buildRankedProbeUrls(
        mdnsHosts: List<String>,
        preferredPort: Int,
        currentConfiguredUrl: String? = null,
        gatewayIp: String? = null,
        arpNeighbors: List<String> = emptyList(),
        localIpv4: String? = null,
        includeFullSubnet: Boolean = false,
    ): List<String> {
        val ordered = LinkedHashSet<String>()
        val safePort = if (preferredPort in 1..65535) preferredPort else 8765

        for (raw in mdnsHosts) {
            val cleaned = raw.trim()
            val url = if (":" in cleaned && !cleaned.startsWith("[")) {
                val idx = cleaned.lastIndexOf(':')
                val hostPart = cleaned.substring(0, idx)
                val portPart = cleaned.substring(idx + 1).toIntOrNull() ?: safePort
                buildHttpsBaseUrl(hostPart, portPart)
            } else {
                buildHttpsBaseUrl(cleaned, safePort)
            }
            if (url != null) ordered.add(url)
        }

        gatewayIp?.trim()?.takeIf { it.isNotEmpty() && it != localIpv4 }?.let { gw ->
            buildHttpsBaseUrl(gw, safePort)?.let { ordered.add(it) }
        }

        for (neighbor in arpNeighbors) {
            val ip = neighbor.trim()
            if (ip.isEmpty() || ip == localIpv4) continue
            buildHttpsBaseUrl(ip, safePort)?.let { ordered.add(it) }
        }

        normalizeCandidateBaseUrl(currentConfiguredUrl)?.let { ordered.add(it) }

        if (includeFullSubnet && isValidIpv4Literal(localIpv4.orEmpty())) {
            val prefix = localIpv4!!.substringBeforeLast('.')
            // Scan common DHCP/hotspot leases cleanly while keeping self IP excluded.
            val priorityOctets = listOf(1, 2, 100, 101, 102, 50, 10, 20, 254)
            for (octet in priorityOctets) {
                val ip = "$prefix.$octet"
                if (ip != localIpv4) {
                    buildHttpsBaseUrl(ip, safePort)?.let { ordered.add(it) }
                }
            }
            for (octet in 1..254) {
                val ip = "$prefix.$octet"
                if (ip != localIpv4) {
                    buildHttpsBaseUrl(ip, safePort)?.let { ordered.add(it) }
                }
            }
        }
        return ordered.toList()
    }

    private fun isValidIpv4Literal(raw: String): Boolean {
        val parts = raw.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            val n = part.toIntOrNull() ?: return@all false
            n in 0..255
        }
    }
}
