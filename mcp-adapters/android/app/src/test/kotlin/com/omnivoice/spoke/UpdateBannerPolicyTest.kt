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
        assertTrue(banner.title.contains("v2.10.0"))
        assertEquals("Update", banner.actionLabel)
    }
}
