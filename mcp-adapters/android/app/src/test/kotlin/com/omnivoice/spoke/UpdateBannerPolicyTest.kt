package com.omnivoice.spoke

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateBannerPolicyTest {
    @Test
    fun hidesBannerWhenNoNewerReleaseExists() {
        assertFalse(UpdateBannerPolicy.evaluate(null).visible)
        assertFalse(UpdateBannerPolicy.evaluate(UpdateCheckOutcome.UpToDate("2.9.1", "2.9.1")).visible)
        assertFalse(UpdateBannerPolicy.evaluate(UpdateCheckOutcome.Failed("offline")).visible)
    }

    @Test
    fun showsOneTapBannerWhenUpdateAvailable() {
        val release = AppReleaseInfo(
            tagName = "v2.10.0",
            versionName = "2.10.0",
            title = "OMNI-VOICE v2.10.0",
            releaseNotes = "Audio hot-plug & auto-updater",
            releasePageUrl = "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.10.0",
            apkAssetName = "omni-voice-android-spoke-2.10.0.apk",
            apkDownloadUrl = "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.0/omni-voice-android-spoke-2.10.0.apk",
            apkSizeBytes = 10_000_000L,
            checksumAssetUrl = "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.10.0/SHA256SUMS.txt",
        )
        val banner = UpdateBannerPolicy.evaluate(
            UpdateCheckOutcome.UpdateAvailable(
                release = release,
                installedVersionName = "2.9.1",
                installedVersionCode = 20901,
            ),
        )
        assertTrue(banner.visible)
        assertEquals("Update Available (v2.10.0)", banner.title)
        assertEquals("Update", banner.actionLabel)
    }

    @Test
    fun `auto modal honors 24h dismissal cooldown per version while manual checks always show`() {
        val now = 1_700_100_000_000L
        // Auto-open allowed when never dismissed
        assertTrue(
            UpdateBannerPolicy.shouldAutoShowModal(
                userTriggered = false,
                dismissedVersion = "",
                dismissedAtEpochMs = 0L,
                candidateVersion = "2.12.0",
                nowEpochMs = now,
            ),
        )
        // Auto-open suppressed within 24h for same dismissed version
        assertFalse(
            UpdateBannerPolicy.shouldAutoShowModal(
                userTriggered = false,
                dismissedVersion = "2.12.0",
                dismissedAtEpochMs = now - 3_600_000L,
                candidateVersion = "2.12.0",
                nowEpochMs = now,
            ),
        )
        // Auto-open resumes after 24h cooldown expires
        assertTrue(
            UpdateBannerPolicy.shouldAutoShowModal(
                userTriggered = false,
                dismissedVersion = "2.12.0",
                dismissedAtEpochMs = now - 86_500_000L,
                candidateVersion = "2.12.0",
                nowEpochMs = now,
            ),
        )
        // Newer version bypasses prior version's cooldown
        assertTrue(
            UpdateBannerPolicy.shouldAutoShowModal(
                userTriggered = false,
                dismissedVersion = "2.11.0",
                dismissedAtEpochMs = now - 60_000L,
                candidateVersion = "2.12.0",
                nowEpochMs = now,
            ),
        )
        // Explicit user check ALWAYS opens modal regardless of cooldown
        assertTrue(
            UpdateBannerPolicy.shouldAutoShowModal(
                userTriggered = true,
                dismissedVersion = "2.12.0",
                dismissedAtEpochMs = now - 60_000L,
                candidateVersion = "2.12.0",
                nowEpochMs = now,
            ),
        )
    }
}
