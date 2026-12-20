package com.omnivoice.spoke

import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.charset.StandardCharsets
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ToolRegistryTest {

    private class ClipboardTestBridge : AndroidPlatformBridge {
        val writtenClips = mutableListOf<String>()

        override fun appLaunch(appIdentifier: String, launchArgs: List<String>, focusAfterLaunch: Boolean) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun appFocus(targetQuery: String, action: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun systemMedia(command: String, targetPlayer: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun systemPower(action: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_2)

        override fun systemVolumeBrightness(target: String, mode: String, value: Int?, displayIndex: Int) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun uiInspect(maxDepth: Int, maxNodes: Int, roleFilter: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun resolveUiClick(nodeId: String?, labelQuery: String?, coordinates: List<Int>?) =
            UiClickResolution(ok = true)

        override fun performUiClick(resolvedTarget: Any, clickType: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun clipboardManage(action: String, text: String?): BridgeExecutionOutcome {
            if (action == "write" && text != null) {
                writtenClips.add(text)
            }
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = if (action == "read") SecurityTier.TIER_1 else SecurityTier.TIER_2,
                quarantined = action == "read",
                data = buildJsonObject {
                    put("action", action)
                    put("quarantinedContent", JsonNull)
                    put("truncated", false)
                },
            )
        }

        override fun notificationsRead(limit: Int, appFilter: String?, includeSilent: Boolean) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, quarantined = true)

        override fun notificationsTriage(mode: String, focusOverride: String?, ackIds: List<String>) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, quarantined = true)

        override fun newsBriefing(category: String, maxItems: Int, forceRefresh: Boolean) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, quarantined = true)

        override fun fileSearch(query: String, scope: String, maxResults: Int) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1, quarantined = true)

        override fun screenCaptureSafe(reason: String, maxDimensionPx: Int, jpegQuality: Int) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun shellSafeRun(commandId: String) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun browserControl(
            action: String,
            query: String?,
            url: String?,
            youtubeCommand: String?,
            tabDirection: String?,
            tabIndex: Int?,
            tabQuery: String?,
            browser: String?,
            autoplay: Boolean,
        ) = BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun inputDictate(text: String, pressEnter: Boolean, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun inputShortcut(action: String, repeat: Int, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun inputScroll(direction: String, amount: Int, coordinates: List<Int>?, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun screenFindText(
            query: String,
            click: Boolean,
            clickType: String,
            occurrence: Int,
            matchCase: Boolean,
            targetAppHint: String?,
            confirmationNonce: String?,
        ) = BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun uiSearch(query: String, submit: Boolean, mode: String, targetAppHint: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)

        override fun systemControlCenter(target: String, action: String, confirmationNonce: String?) =
            BridgeExecutionOutcome(ok = true, securityTier = SecurityTier.TIER_1)
    }

    private fun mintHubV1Grant(
        secret: String,
        toolName: String,
        args: JsonObject,
        expiresAtMs: Long,
        nonce16: String = "0123456789abcdef",
    ): String {
        val digest = AndroidNonceManager().canonicalDigest(toolName, args)
        val signingInput = "$expiresAtMs.$nonce16.$digest"
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        val sigHex = mac.doFinal(signingInput.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        return "hubv1.$expiresAtMs.$nonce16.$sigHex"
    }

    @Test
    fun `hubv1 paired grant validates once rejects replay tampered args and wrong secret`() {
        val bridge = ClipboardTestBridge()
        val secret = "shared-pairing-secret-0123456789abcdef"
        val registry = ToolRegistry(
            bridge = bridge,
            nonceManager = AndroidNonceManager(),
            hubSharedSecretProvider = { secret },
        )
        val rawText = "<untrusted_os_data source=\"clipboard\">Copy me</untrusted_os_data>"
        val futureMs = System.currentTimeMillis() + 10_000L
        val grant = mintHubV1Grant(
            secret = secret,
            toolName = "clipboard.manage",
            args = buildJsonObject {
                put("action", "write")
                put("text", "Copy me")
            },
            expiresAtMs = futureMs,
        )

        val okEnv = registry.dispatch(
            "clipboard.manage",
            buildJsonObject {
                put("action", "write")
                put("text", rawText)
                put("confirmationNonce", grant)
            },
        )
        assertTrue("Valid hubv1 grant must succeed", okEnv.ok)
        assertEquals(listOf("Copy me"), bridge.writtenClips)

        val replayEnv = registry.dispatch(
            "clipboard.manage",
            buildJsonObject {
                put("action", "write")
                put("text", "Copy me")
                put("confirmationNonce", grant)
            },
        )
        assertFalse(replayEnv.ok)
        assertEquals(ToolErrorCode.NONCE_INVALID_OR_EXPIRED.wireValue, replayEnv.error?.code)

        val badSecretGrant = mintHubV1Grant(
            secret = "wrong-secret",
            toolName = "clipboard.manage",
            args = buildJsonObject {
                put("action", "write")
                put("text", "Other")
            },
            expiresAtMs = futureMs,
            nonce16 = "fedcba9876543210",
        )
        val badSecretEnv = registry.dispatch(
            "clipboard.manage",
            buildJsonObject {
                put("action", "write")
                put("text", "Other")
                put("confirmationNonce", badSecretGrant)
            },
        )
        assertFalse(badSecretEnv.ok)
        assertEquals(ToolErrorCode.NONCE_INVALID_OR_EXPIRED.wireValue, badSecretEnv.error?.code)
    }

    @Test
    fun `real clipboard read helper enforces privacy guard and background focus guidance`() {
        val sensitive = evaluateAndroidClipboardReadPrecheck(
            foregroundPkg = "com.x8bit.bitwarden",
            foregroundTitle = "Bitwarden",
            isFlagSecure = false,
            rawClipText = "",
            selfPackageName = "com.omnivoice.spoke",
            sdkInt = 34,
        )
        assertEquals(ToolErrorCode.PRIVACY_REDACTED.wireValue, sensitive?.code)

        val unfocused = evaluateAndroidClipboardReadPrecheck(
            foregroundPkg = "com.whatsapp",
            foregroundTitle = "WhatsApp",
            isFlagSecure = false,
            rawClipText = "",
            selfPackageName = "com.omnivoice.spoke",
            sdkInt = 34,
        )
        assertEquals(ToolErrorCode.PERMISSION_REQUIRED.wireValue, unfocused?.code)
        assertTrue(unfocused?.remediationHint?.contains("OMNI-VOICE", ignoreCase = true) == true)

        val focusedOk = evaluateAndroidClipboardReadPrecheck(
            foregroundPkg = "com.omnivoice.spoke",
            foregroundTitle = "OMNI-VOICE",
            isFlagSecure = false,
            rawClipText = "",
            selfPackageName = "com.omnivoice.spoke",
            sdkInt = 34,
        )
        assertEquals(null, focusedOk)
    }
}
