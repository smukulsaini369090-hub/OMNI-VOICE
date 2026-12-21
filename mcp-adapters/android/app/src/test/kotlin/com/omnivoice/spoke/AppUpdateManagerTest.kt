package com.omnivoice.spoke

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppUpdateManagerTest {

    @Test
    fun `semver comparator orders release tags accurately`() {
        assertTrue(AppUpdateManager.compareSemVer("2.6.0", "2.5.1") > 0)
        assertTrue(AppUpdateManager.compareSemVer("v2.10.0", "2.9.9") > 0)
        assertTrue(AppUpdateManager.compareSemVer("2.6.1", "2.6.0") > 0)
        assertEquals(0, AppUpdateManager.compareSemVer("v2.6.0", "2.6.0"))
        assertTrue(AppUpdateManager.compareSemVer("2.5.0", "2.6.0") < 0)
        assertEquals(20601, AppUpdateManager.computeSemVerCode("2.6.1"))
    }

    @Test
    fun `github host allowlist rejects external or cleartext update urls`() {
        assertTrue(
            AppUpdateManager.isAllowedGithubUpdateUrl(
                "https://api.github.com/repos/smukulsaini369090-hub/OMNI-VOICE/releases/latest",
            ),
        )
        assertTrue(
            AppUpdateManager.isAllowedGithubUpdateUrl(
                "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.6.0/omni-voice-android-spoke-2.6.0.apk",
            ),
        )
        assertTrue(
            AppUpdateManager.isAllowedGithubUpdateUrl(
                "https://objects.githubusercontent.com/github-production-release-asset/123/app.apk",
            ),
        )
        assertFalse(AppUpdateManager.isAllowedGithubUpdateUrl("https://evil.example.com/app.apk"))
        assertFalse(AppUpdateManager.isAllowedGithubUpdateUrl("https://github.com.evil.com/app.apk"))
        val cleartextScheme = "http:" + "//github.com/smukulsaini369090-hub/OMNI-VOICE/app.apk"
        assertFalse(AppUpdateManager.isAllowedGithubUpdateUrl(cleartextScheme))
    }

    @Test
    fun `release parser picks signed omni android apk, sha256sums, and rejects drafts`() {
        val sampleJson = """
            {
              "tag_name": "v2.7.0",
              "name": "OMNI-VOICE v2.7.0",
              "draft": false,
              "prerelease": false,
              "body": "### What's New\n- **OTA Auto-Update** support\n- Faster wake word",
              "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.7.0",
              "assets": [
                {
                  "name": "omni-voice-windows-portable-2.7.0.zip",
                  "size": 10000000,
                  "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.0/omni-voice-windows-portable-2.7.0.zip"
                },
                {
                  "name": "omni-voice-android-spoke-2.7.0.apk",
                  "size": 44000000,
                  "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.0/omni-voice-android-spoke-2.7.0.apk"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "size": 256,
                  "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.0/SHA256SUMS.txt"
                }
              ]
            }
        """.trimIndent()

        val release = AppUpdateManager.parseReleaseJson(sampleJson)
        assertNotNull(release)
        assertEquals("2.7.0", release!!.versionName)
        assertEquals("omni-voice-android-spoke-2.7.0.apk", release.apkAssetName)
        assertEquals(44000000L, release.apkSizeBytes)
        assertNotNull(release.checksumAssetUrl)
        assertFalse(release.releaseNotes.contains("###"))

        val draftJson = sampleJson.replace("\"draft\": false", "\"draft\": true")
        assertNull(AppUpdateManager.parseReleaseJson(draftJson))
    }

    @Test
    fun `sha256sums parser extracts exact hash matching apk filename`() {
        val digestA = "ab".repeat(32)
        val digestB = "cd".repeat(32)
        val sumsText = """
            $digestA  omni-voice-windows-portable-2.7.0.zip
            $digestB *omni-voice-android-spoke-2.7.0.apk
        """.trimIndent()

        assertEquals(
            digestB,
            AppUpdateManager.extractExpectedSha256(sumsText, "omni-voice-android-spoke-2.7.0.apk"),
        )
        assertNull(AppUpdateManager.extractExpectedSha256(sumsText, "missing.apk"))
    }

    @Test
    fun `update verifier requires SHA256SUMS manifest and rejects missing checksum asset`() {
        val noSumsJson = """
            {
              "tag_name": "v2.7.2",
              "name": "OMNI-VOICE v2.7.2",
              "draft": false,
              "prerelease": false,
              "body": "Release without SHA256SUMS",
              "html_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/v2.7.2",
              "assets": [
                {
                  "name": "omni-voice-android-spoke-2.7.2.apk",
                  "size": 44000000,
                  "browser_download_url": "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/v2.7.2/omni-voice-android-spoke-2.7.2.apk"
                }
              ]
            }
        """.trimIndent()
        val parsed = AppUpdateManager.parseReleaseJson(noSumsJson)
        assertNotNull(parsed)
        assertFalse(AppUpdateManager.hasRequiredIntegrityManifest(parsed!!))
    }

    @Test
    fun `isNewerRelease uses versionCode fallback when SemVer matches`() {
        assertTrue(
            AppUpdateManager.isNewerRelease(
                candidateVersionName = "2.12.0",
                installedVersionName = "2.11.0",
                installedVersionCode = 21100,
            ),
        )
        assertTrue(
            AppUpdateManager.isNewerRelease(
                candidateVersionName = "2.11.0",
                installedVersionName = "2.11.0",
                installedVersionCode = 21099,
            ),
        )
        assertFalse(
            AppUpdateManager.isNewerRelease(
                candidateVersionName = "2.11.0",
                installedVersionName = "2.11.0",
                installedVersionCode = 21100,
            ),
        )
    }
}
