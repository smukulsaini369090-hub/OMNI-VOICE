package com.omnivoice.spoke

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.util.concurrent.atomic.AtomicBoolean

internal data class VerifiedHubControlFrame(
    val ok: Boolean,
    val requestId: String = "",
    val action: String = "",
    val payload: JsonObject = JsonObject(emptyMap()),
    val errorCode: String? = null,
    val message: String = "",
)

internal class DeviceTelemetryTracker(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val minChangeIntervalMs: Long = 5_000L,
    private val heartbeatIntervalMs: Long = 60_000L,
) {
    private val lock = Any()
    private var lastBattery: Int? = null
    private var lastCharging: Boolean? = null
    private var lastNetwork: String? = null
    private var lastSentMs: Long = -1L

    fun maybeBuildPayload(
        batteryPercent: Int,
        isCharging: Boolean,
        networkType: String,
    ): JsonObject? {
        val clampedBattery = batteryPercent.coerceIn(0, 100)
        val normNet = when (networkType.trim().lowercase()) {
            "wifi", "cellular", "none" -> networkType.trim().lowercase()
            else -> "none"
        }
        val now = clockMs()
        synchronized(lock) {
            val firstEver = lastSentMs < 0L
            val changed =
                firstEver ||
                    clampedBattery != lastBattery ||
                    isCharging != lastCharging ||
                    normNet != lastNetwork
            val elapsed = if (firstEver) Long.MAX_VALUE else (now - lastSentMs)
            val shouldSend = when {
                firstEver -> true
                changed -> elapsed >= minChangeIntervalMs
                else -> elapsed >= heartbeatIntervalMs
            }
            if (!shouldSend) return null
            lastBattery = clampedBattery
            lastCharging = isCharging
            lastNetwork = normNet
            lastSentMs = now
        }
        return buildJsonObject {
            put("type", "device_telemetry")
            put("batteryPercent", clampedBattery)
            put("isCharging", isCharging)
            put("networkType", normNet)
        }
    }

    fun reset() {
        synchronized(lock) {
            lastSentMs = -1L
            lastBattery = null
            lastCharging = null
            lastNetwork = null
        }
    }
}

internal object HubControlSecurity {
    fun verifyAndParse(
        rawJson: String,
        nonceManager: AndroidNonceManager,
        sharedSecret: String?,
        nowEpochMs: Long = System.currentTimeMillis(),
    ): VerifiedHubControlFrame {
        val obj = runCatching { Json.parseToJsonElement(rawJson).jsonObject }.getOrNull()
            ?: return VerifiedHubControlFrame(
                ok = false,
                errorCode = "VALIDATION_ERROR",
                message = "Invalid hub_control JSON payload.",
            )
        val reqId = obj["requestId"]?.jsonPrimitive?.content?.trim().orEmpty()
        val action = obj["action"]?.jsonPrimitive?.content?.trim().orEmpty()
        if (reqId.isEmpty() || action.isEmpty()) {
            return VerifiedHubControlFrame(
                ok = false,
                requestId = reqId,
                errorCode = "VALIDATION_ERROR",
                message = "hub_control missing requestId or action.",
            )
        }
        val grant = obj["authGrant"]?.jsonPrimitive?.content?.trim().orEmpty()
        if (grant.isEmpty()) {
            return VerifiedHubControlFrame(
                ok = false,
                requestId = reqId,
                action = action,
                errorCode = "PERMISSION_REQUIRED",
                message = "Missing hubv1 downlink authorization grant.",
            )
        }
        val payloadObj = obj["payload"]?.let { el ->
            runCatching { el.jsonObject }.getOrNull()
        } ?: JsonObject(emptyMap())
        val verified = nonceManager.verifyPairedGrant(
            grant = grant,
            toolName = "hub_control:$action",
            args = payloadObj,
            sharedSecret = sharedSecret,
            nowEpochMs = nowEpochMs,
        )
        if (!verified) {
            return VerifiedHubControlFrame(
                ok = false,
                requestId = reqId,
                action = action,
                errorCode = "NONCE_INVALID_OR_EXPIRED",
                message = "Downlink control grant rejected, expired, or replayed.",
            )
        }
        return VerifiedHubControlFrame(
            ok = true,
            requestId = reqId,
            action = action,
            payload = payloadObj,
        )
    }
}

internal data class RingStartResult(
    val started: Boolean,
    val errorCode: String? = null,
    val message: String = "",
)

internal class PhoneRingController(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val cooldownMs: Long = 15_000L,
    private val onStartAudio: () -> Unit = {},
    private val onStopAudio: () -> Unit = {},
) {
    private val ringActive = AtomicBoolean(false)
    private val lock = Any()
    private var lastRingStartedMs: Long = -1_000_000L

    fun isRinging(): Boolean = ringActive.get()

    fun tryStartRing(): RingStartResult {
        val now = clockMs()
        synchronized(lock) {
            if (ringActive.get()) {
                return RingStartResult(
                    started = false,
                    errorCode = "VALIDATION_ERROR",
                    message = "Phone is already ringing.",
                )
            }
            val elapsed = now - lastRingStartedMs
            if (elapsed < cooldownMs) {
                val remS = ((cooldownMs - elapsed + 999L) / 1000L).coerceAtLeast(1L)
                return RingStartResult(
                    started = false,
                    errorCode = "VALIDATION_ERROR",
                    message = "Please wait ${remS}s before ringing your phone again.",
                )
            }
            lastRingStartedMs = now
            ringActive.set(true)
        }
        return try {
            onStartAudio()
            RingStartResult(started = true, message = "Ringing phone speaker.")
        } catch (exc: Exception) {
            ringActive.set(false)
            RingStartResult(
                started = false,
                errorCode = "INTERNAL_ERROR",
                message = "Could not start ring audio: ${exc.message ?: exc.javaClass.simpleName}",
            )
        }
    }

    fun stopRing(): Boolean {
        val wasRinging = ringActive.getAndSet(false)
        runCatching { onStopAudio() }
        return wasRinging || true
    }

    fun markRingAutoFinished() {
        ringActive.set(false)
    }
}

internal object PublicHttpsUrlValidator {
    private val blockedHosts = setOf(
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
    )
    private val blockedSuffixes = listOf(".localhost", ".local", ".internal", ".arpa")

    fun isSafeLiteral(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.length > 1024) return false
        if (trimmed.any { it.code < 32 || it.isWhitespace() }) return false
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        if (!uri.userInfo.isNullOrBlank()) return false
        val port = uri.port
        if (port != -1 && port != 443) return false
        val rawHost = uri.host?.trim()?.lowercase()?.trimEnd('.') ?: return false
        val host = rawHost.removePrefix("[").removeSuffix("]")
        if (host.isEmpty() || host.contains('%')) return false
        if (host in blockedHosts || blockedSuffixes.any { host.endsWith(it) }) return false
        if (looksLikeNumericIpLiteral(host) && isForbiddenIpv4OrCgnat(host)) return false
        return true
    }

    private fun looksLikeNumericIpLiteral(host: String): Boolean {
        if (host.contains(':')) return true
        if (host.all { it.isDigit() }) return true
        return host.split('.').all { seg ->
            seg.isNotEmpty() && seg.all { it.isDigit() || it in 'a'..'f' }
        }
    }

    fun isForbiddenIpv4OrCgnat(ipText: String): Boolean {
        val cleaned = ipText.trim().lowercase().removePrefix("[").removeSuffix("]")
        if (cleaned.all { it.isDigit() }) return true
        val parsed = runCatching { InetAddress.getByName(cleaned) }.getOrNull() ?: return true
        return isForbiddenInetAddress(parsed)
    }

    fun isForbiddenInetAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isMulticastAddress || addr.isSiteLocalAddress || addr.isMCGlobal ||
            addr.isMCLinkLocal || addr.isMCNodeLocal || addr.isMCOrgLocal || addr.isMCSiteLocal
        ) {
            return true
        }
        return when (addr) {
            is Inet4Address -> {
                val b = addr.address
                val o0 = b[0].toInt() and 0xFF
                val o1 = b[1].toInt() and 0xFF
                // 0.0.0.0/8, 10/8, 100.64/10 CGNAT, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.168/16, 198.18/15, 224+/4
                o0 == 0 ||
                    o0 == 10 ||
                    (o0 == 100 && o1 in 64..127) ||
                    o0 == 127 ||
                    (o0 == 169 && o1 == 254) ||
                    (o0 == 172 && o1 in 16..31) ||
                    (o0 == 192 && o1 == 168) ||
                    (o0 == 198 && o1 in 18..19) ||
                    o0 >= 224
            }
            is Inet6Address -> {
                val b = addr.address
                val first = b[0].toInt() and 0xFF
                // Unique local fc00::/7 or link-local fe80::/10
                (first and 0xFE) == 0xFC || (first == 0xFE && (b[1].toInt() and 0xC0) == 0x80)
            }
            else -> true
        }
    }

    fun isPublicHost(
        rawUrl: String,
        resolver: (String) -> List<String> = { host ->
            InetAddress.getAllByName(host).mapNotNull { it.hostAddress }
        },
    ): Boolean {
        if (!isSafeLiteral(rawUrl)) return false
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
        val host = uri.host?.trim()?.lowercase()?.trimEnd('.')?.removePrefix("[")?.removeSuffix("]")
            ?: return false
        val resolved = runCatching { resolver(host) }.getOrDefault(emptyList())
        if (resolved.isEmpty()) return false
        return resolved.none { ip -> isForbiddenIpv4OrCgnat(ip) }
    }
}
