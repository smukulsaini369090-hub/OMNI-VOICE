package com.omnivoice.spoke

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SetupGuideEvaluatorTest {

    @Test
    fun `fresh state reports zero completed and recommends mic and notifications first`() {
        val snap = SetupGuideEvaluator.evaluate(
            micGranted = false,
            notificationsGranted = false,
            accessibilityEnabled = false,
            notificationListenerEnabled = false,
            hubUrl = "",
            caSha256Fingerprint = "",
            bearerToken = "",
        )
        assertEquals(0, snap.completedCount)
        assertEquals(4, snap.totalCount)
        assertFalse(snap.allComplete)
        assertFalse(snap.shouldAutoCollapse)
        assertEquals(SetupGuideStepId.MIC_AND_NOTIFICATIONS, snap.nextStepId)
        assertEquals("Quick Setup Guide (4 Steps)", snap.headerLabel)
    }

    @Test
    fun `pairing requires https url, fingerprint, and bearer token`() {
        val httpOnly = SetupGuideEvaluator.evaluate(
            micGranted = true,
            notificationsGranted = true,
            accessibilityEnabled = true,
            notificationListenerEnabled = true,
            hubUrl = "http" + "://192.168.1.5:8765",
            caSha256Fingerprint = "abc123",
            bearerToken = "tok_123",
        )
        assertEquals(3, httpOnly.completedCount)
        assertFalse(httpOnly.allComplete)
        assertEquals(SetupGuideStepId.HUB_QR_PAIRING, httpOnly.nextStepId)

        val missingFp = SetupGuideEvaluator.evaluate(
            micGranted = true,
            notificationsGranted = true,
            accessibilityEnabled = true,
            notificationListenerEnabled = true,
            hubUrl = "https://192.168.1.5:8765",
            caSha256Fingerprint = "  ",
            bearerToken = "tok_123",
        )
        assertFalse(missingFp.allComplete)
        assertEquals(3, missingFp.completedCount)
    }

    @Test
    fun `mic and notifications step requires both permissions`() {
        val partial = SetupGuideEvaluator.evaluate(
            micGranted = true,
            notificationsGranted = false,
            accessibilityEnabled = true,
            notificationListenerEnabled = false,
            hubUrl = "",
            caSha256Fingerprint = "",
            bearerToken = "",
        )
        assertEquals(1, partial.completedCount)
        assertFalse(partial.steps.first { it.id == SetupGuideStepId.MIC_AND_NOTIFICATIONS }.done)
        assertTrue(partial.steps.first { it.id == SetupGuideStepId.ACCESSIBILITY }.done)
        assertEquals(SetupGuideStepId.MIC_AND_NOTIFICATIONS, partial.nextStepId)
    }

    @Test
    fun `all four complete auto collapses to reopen chip`() {
        val complete = SetupGuideEvaluator.evaluate(
            micGranted = true,
            notificationsGranted = true,
            accessibilityEnabled = true,
            notificationListenerEnabled = true,
            hubUrl = "https://100.64.0.10:8765",
            caSha256Fingerprint = "0123456789abcdef",
            bearerToken = "paired-token",
        )
        assertEquals(4, complete.completedCount)
        assertTrue(complete.allComplete)
        assertTrue(complete.shouldAutoCollapse)
        assertEquals(null, complete.nextStepId)
        assertEquals("Setup Complete \u2713 \u2014 Reopen Guide", complete.collapsedChipLabel)
    }
}
