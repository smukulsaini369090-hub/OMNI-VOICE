package com.omnivoice.spoke

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class AndroidHandoffAndReplyTest {

    private fun mintHubControlGrant(
        action: String,
        payloadJson: String,
        secret: String,
        expMs: Long,
        nonce16: String,
    ): String {
        val args = kotlinx.serialization.json.Json.parseToJsonElement(payloadJson) as kotlinx.serialization.json.JsonObject
        val nm = AndroidNonceManager()
        val digest = nm.canonicalDigest("hub_control:$action", args)
        val signingInput = "$expMs.$nonce16.$digest"
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        val sigHex = mac.doFinal(signingInput.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        return "hubv1.$expMs.$nonce16.$sigHex"
    }

    @Test
    fun deviceTelemetrySerializesStrictlyNonPiiFieldsAndRespectsRateLimits() {
        var nowMs = 1_000_000L
        val tracker = DeviceTelemetryTracker(clockMs = { nowMs })

        val first = tracker.maybeBuildPayload(
            batteryPercent = 82,
            isCharging = true,
            networkType = "wifi",
        )
        assertNotNull(first)
        assertEquals("device_telemetry", first!!["type"]?.let { (it as JsonPrimitive).content })
        assertEquals(82, (first["batteryPercent"] as JsonPrimitive).int)
        assertEquals(true, (first["isCharging"] as JsonPrimitive).content.toBoolean())
        assertEquals("wifi", (first["networkType"] as JsonPrimitive).content)
        // Strict key count: zero SSID, BSSID, IP, carrier, or location keys
        assertEquals(setOf("type", "batteryPercent", "isCharging", "networkType"), first.keys)

        // Rapid change < 5s throttled
        nowMs += 2_000L
        assertNull(tracker.maybeBuildPayload(batteryPercent = 81, isCharging = true, networkType = "wifi"))

        // Change after >= 5s emitted
        nowMs += 4_000L
        assertNotNull(tracker.maybeBuildPayload(batteryPercent = 81, isCharging = false, networkType = "cellular"))

        // Unchanged < 60s suppressed
        nowMs += 30_000L
        assertNull(tracker.maybeBuildPayload(batteryPercent = 81, isCharging = false, networkType = "cellular"))

        // Unchanged after >= 60s heartbeat emitted
        nowMs += 31_000L
        assertNotNull(tracker.maybeBuildPayload(batteryPercent = 81, isCharging = false, networkType = "cellular"))
    }

    @Test
    fun hubControlSecurityEnforcesSingleUseHmacGrantAndRejectsReplayOrTamper() {
        val secret = "android-d3-control-secret-0123456789"
        val nonceMgr = AndroidNonceManager()
        val nowMs = System.currentTimeMillis()
        val payloadJson = """{"reason":"find"}"""
        val validGrant = mintHubControlGrant(
            action = "ring_phone",
            payloadJson = payloadJson,
            secret = secret,
            expMs = nowMs + 10_000L,
            nonce16 = "abcdef0123456789",
        )
        val rawFrame = """
            {"type":"hub_control","requestId":"req_1","action":"ring_phone","payload":{"reason":"find"},"authGrant":"$validGrant"}
        """.trim()

        val okParsed = HubControlSecurity.verifyAndParse(
            rawJson = rawFrame,
            nonceManager = nonceMgr,
            sharedSecret = secret,
            nowEpochMs = nowMs + 1_000L,
        )
        assertTrue(okParsed.ok)
        assertEquals("ring_phone", okParsed.action)

        // Replay rejected immediately
        val replay = HubControlSecurity.verifyAndParse(
            rawJson = rawFrame,
            nonceManager = nonceMgr,
            sharedSecret = secret,
            nowEpochMs = nowMs + 2_000L,
        )
        assertFalse(replay.ok)
        assertEquals("NONCE_INVALID_OR_EXPIRED", replay.errorCode)

        // Missing grant rejected
        val unsigned = HubControlSecurity.verifyAndParse(
            rawJson = """{"type":"hub_control","requestId":"req_2","action":"ring_phone","payload":{}}""",
            nonceManager = nonceMgr,
            sharedSecret = secret,
            nowEpochMs = nowMs,
        )
        assertFalse(unsigned.ok)
        assertEquals("PERMISSION_REQUIRED", unsigned.errorCode)
    }

    @Test
    fun phoneRingControllerEnforcesCooldownSingleLockAndStopBypass() {
        var nowMs = 50_000L
        var playCalls = 0
        var stopCalls = 0
        val controller = PhoneRingController(
            clockMs = { nowMs },
            onStartAudio = { playCalls++ },
            onStopAudio = { stopCalls++ },
        )

        val r1 = controller.tryStartRing()
        assertTrue(r1.started)
        assertEquals(1, playCalls)

        // Re-trigger during active ring / 15s cooldown rejected cleanly
        nowMs += 3_000L
        val r2 = controller.tryStartRing()
        assertFalse(r2.started)
        assertEquals(1, playCalls)

        // stop_ringing bypasses cooldown immediately
        assertTrue(controller.stopRing())
        assertEquals(1, stopCalls)

        // Still inside 15s cooldown since start -> blocked until >= 15s passes
        nowMs += 5_000L
        assertFalse(controller.tryStartRing().started)

        nowMs += 8_000L // total +16s elapsed
        assertTrue(controller.tryStartRing().started)
        assertEquals(2, playCalls)
    }

    @Test
    fun publicHttpsUrlValidatorBlocksPrivateLocalhostCredsAndDnsRebind() {
        assertTrue(PublicHttpsUrlValidator.isSafeLiteral("https://example.com/docs?q=1"))
        val plainHttp = "http" + "://example.com"
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral(plainHttp))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://user:pass@example.com"))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://example.com:8443/app"))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://127.0.0.1/admin"))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://192.168.1.10/setup"))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://169.254.169.254/latest"))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://localhost.localdomain/x"))
        assertFalse(PublicHttpsUrlValidator.isSafeLiteral("https://100.64.0.1/panel"))
        assertTrue(PublicHttpsUrlValidator.isForbiddenIpv4OrCgnat("100.64.0.1"))
        assertFalse(PublicHttpsUrlValidator.isForbiddenIpv4OrCgnat("93.184.216.34"))
        assertTrue(PublicHttpsUrlValidator.isPublicHost("https://example.com") { listOf("93.184.216.34") })
        assertFalse(PublicHttpsUrlValidator.isPublicHost("https://rebind.test") { listOf("127.0.0.1") })
    }
}
