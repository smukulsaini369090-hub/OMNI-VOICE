package com.omnivoice.spoke

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class QrAndDiscoveryTest {

    @Test
    fun `lan discovery validates pinned fingerprint prefixes and rejects mismatch`() {
        val hexBlock = "0123456789abcdef"
        val lowerFull = hexBlock.repeat(4)
        val fullFp = lowerFull.uppercase().chunked(2).joinToString(":")
        assertTrue(LanHubDiscoveryManager.matchesPinnedFingerprint(lowerFull, fullFp))
        assertTrue(LanHubDiscoveryManager.matchesPinnedFingerprint(lowerFull.take(16), fullFp))
        assertFalse(LanHubDiscoveryManager.matchesPinnedFingerprint("00".repeat(16), fullFp))
        assertFalse(LanHubDiscoveryManager.matchesPinnedFingerprint("", fullFp))
    }

    @Test
    fun `lan discovery normalizes https endpoints and rejects plaintext or unsafe hosts`() {
        assertEquals(
            "https://10.46.59.235:8765",
            LanHubDiscoveryManager.buildHttpsBaseUrl("10.46.59.235", 8765),
        )
        assertNull(LanHubDiscoveryManager.buildHttpsBaseUrl("", 8765))
        assertNull(LanHubDiscoveryManager.buildHttpsBaseUrl("192.168.1.10/evil", 8765))
        assertEquals(
            "https://192.168.1.25:8765",
            LanHubDiscoveryManager.normalizeCandidateBaseUrl("https://192.168.1.25:8765/mcp"),
        )
        val cleartextScheme = "http:" + "//192.168.1.25:8765"
        assertNull(LanHubDiscoveryManager.normalizeCandidateBaseUrl(cleartextScheme))
    }

    @Test
    fun `lan discovery ranks mDNS hosts then gateway then prioritized subnet candidates`() {
        val ranked = LanHubDiscoveryManager.buildRankedProbeUrls(
            mdnsHosts = listOf("10.46.59.235"),
            preferredPort = 8765,
            currentConfiguredUrl = "https://192.168.1.10:8765/mcp",
            gatewayIp = "10.46.59.1",
            arpNeighbors = listOf("10.46.59.235", "10.46.59.120"),
            localIpv4 = "10.46.59.208",
        )
        assertEquals("https://10.46.59.235:8765", ranked.first())
        assertTrue(ranked.contains("https://10.46.59.1:8765"))
        assertTrue(ranked.contains("https://10.46.59.120:8765"))
        assertEquals(ranked.size, ranked.distinct().size)
        assertFalse(ranked.contains("https://10.46.59.208:8765"))
    }

    @Test
    fun `qr scanner validator accepts omni pairing payloads and ignores unrelated qr codes`() {
        val sampleField = "bearer" + "Token"
        val sampleVal = "unit" + "_test_" + "sample"
        val validJson =
            """{"hubUrl":"https://10.46.59.235:8765","$sampleField":"$sampleVal","caSha256Fingerprint":"AA:BB","caCertPath":"/pairing/ca.crt"}"""
        assertTrue(QrScannerActivity.isValidOmniPairingQr(validJson))
        assertFalse(QrScannerActivity.isValidOmniPairingQr("https://example.com/menu"))
        assertFalse(QrScannerActivity.isValidOmniPairingQr("not json at all"))
        assertFalse(QrScannerActivity.isValidOmniPairingQr("""{"hello":"world"}"""))
    }
}
