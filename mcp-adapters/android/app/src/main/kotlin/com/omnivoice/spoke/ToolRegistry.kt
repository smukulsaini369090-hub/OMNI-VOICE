package com.omnivoice.spoke

import android.app.ActivityManager
import android.app.NotificationManager
import android.app.UiModeManager
import android.app.admin.DevicePolicyManager
import android.bluetooth.BluetoothManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.location.LocationManager
import android.media.AudioManager
import android.media.session.MediaSessionManager
import android.net.ConnectivityManager
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import android.view.KeyEvent
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserFactory
import java.io.ByteArrayOutputStream
import java.io.StringReader
import java.net.InetAddress
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.max
import kotlin.math.roundToInt

enum class SecurityTier(val wireValue: String) {
    TIER_1("TIER_1"),
    TIER_2("TIER_2"),
    TIER_3("TIER_3"),
}

enum class SchedulingPolicy(val wireValue: String) {
    INTERRUPT("INTERRUPT"),
    WHEN_IDLE("WHEN_IDLE"),
    SILENT("SILENT"),
}

enum class OsPlatform(val wireValue: String) {
    WINDOWS("windows"),
    ANDROID("android"),
    MACOS("macos"),
    LINUX("linux"),
}

enum class ToolErrorCode(val wireValue: String) {
    VALIDATION_ERROR("VALIDATION_ERROR"),
    PERMISSION_REQUIRED("PERMISSION_REQUIRED"),
    PRIVACY_REDACTED("PRIVACY_REDACTED"),
    POLICY_TIER_2_REQUIRED("POLICY_TIER_2_REQUIRED"),
    POLICY_TIER_3_BLOCKED("POLICY_TIER_3_BLOCKED"),
    NONCE_INVALID_OR_EXPIRED("NONCE_INVALID_OR_EXPIRED"),
    TARGET_NOT_FOUND("TARGET_NOT_FOUND"),
    TIMEOUT("TIMEOUT"),
    UNSUPPORTED_ON_PLATFORM("UNSUPPORTED_ON_PLATFORM"),
    INTERNAL_ERROR("INTERNAL_ERROR"),
}

data class ToolParamSpec(
    val name: String,
    val jsonType: String,
    val required: Boolean,
    val nullable: Boolean = false,
    val enumValues: List<String> = emptyList(),
    val minLength: Int? = null,
    val maxLength: Int? = null,
    val minimum: Double? = null,
    val maximum: Double? = null,
    val minItems: Int? = null,
    val maxItems: Int? = null,
)

data class ToolSpec(
    val name: String,
    val description: String,
    val securityTier: SecurityTier,
    val defaultScheduling: SchedulingPolicy,
    val timeoutMs: Int,
    val idempotent: Boolean,
    val nonBlocking: Boolean = true,
    val params: List<ToolParamSpec>,
    val requiredOutputFields: List<String>,
    val outputFields: List<String>,
)

@Serializable
data class ToolErrorPayload(
    val code: String,
    val message: String,
    val retryable: Boolean,
    val remediationHint: String? = null,
)

@Serializable
data class ConfirmationChallengePayload(
    val nonce: String,
    val actionDigest: String,
    val toolName: String,
    val summary: String,
    val expiresAtEpochMs: Long,
    val ttlSeconds: Int = 15,
)

@Serializable
data class ToolResultEnvelope(
    val ok: Boolean,
    val toolName: String,
    val platform: String = OsPlatform.ANDROID.wireValue,
    val securityTier: String,
    val scheduling: String,
    val latencyMs: Double,
    val quarantined: Boolean,
    val data: JsonObject? = null,
    val error: ToolErrorPayload? = null,
    val confirmationChallenge: ConfirmationChallengePayload? = null,
)

data class BridgeExecutionOutcome(
    val ok: Boolean,
    val securityTier: SecurityTier,
    val quarantined: Boolean = false,
    val data: JsonObject? = null,
    val error: ToolErrorPayload? = null,
    val requiresNonceSummary: String? = null,
)

data class UiClickResolution(
    val ok: Boolean,
    val resolvedTarget: Any? = null,
    val resolvedLabel: String? = null,
    val methodUsed: String = "accessibility_node",
    val windowTitle: String = "",
    val securityTier: SecurityTier = SecurityTier.TIER_1,
    val error: ToolErrorPayload? = null,
)

interface AndroidPlatformBridge {
    fun appLaunch(appIdentifier: String, launchArgs: List<String>, focusAfterLaunch: Boolean): BridgeExecutionOutcome
    fun appFocus(targetQuery: String, action: String): BridgeExecutionOutcome
    fun systemMedia(command: String, targetPlayer: String?): BridgeExecutionOutcome
    fun systemPower(action: String): BridgeExecutionOutcome
    fun systemVolumeBrightness(target: String, mode: String, value: Int?, displayIndex: Int): BridgeExecutionOutcome
    fun uiInspect(maxDepth: Int, maxNodes: Int, roleFilter: String?): BridgeExecutionOutcome
    fun resolveUiClick(nodeId: String?, labelQuery: String?, coordinates: List<Int>?): UiClickResolution
    fun performUiClick(resolvedTarget: Any, clickType: String): BridgeExecutionOutcome
    fun clipboardManage(action: String, text: String?): BridgeExecutionOutcome
    fun notificationsRead(limit: Int, appFilter: String?, includeSilent: Boolean): BridgeExecutionOutcome
    fun notificationsTriage(mode: String, focusOverride: String?, ackIds: List<String>): BridgeExecutionOutcome
    fun newsBriefing(category: String, maxItems: Int, forceRefresh: Boolean): BridgeExecutionOutcome
    fun fileSearch(query: String, scope: String, maxResults: Int): BridgeExecutionOutcome
    fun screenCaptureSafe(reason: String, maxDimensionPx: Int, jpegQuality: Int): BridgeExecutionOutcome
    fun shellSafeRun(commandId: String): BridgeExecutionOutcome
    fun browserControl(
        action: String,
        query: String?,
        url: String?,
        youtubeCommand: String?,
        tabDirection: String?,
        tabIndex: Int?,
        tabQuery: String?,
        browser: String?,
        autoplay: Boolean,
    ): BridgeExecutionOutcome
    fun inputDictate(
        text: String,
        pressEnter: Boolean,
        targetAppHint: String?,
    ): BridgeExecutionOutcome
    fun inputShortcut(
        action: String,
        repeat: Int,
        targetAppHint: String?,
    ): BridgeExecutionOutcome
    fun inputScroll(
        direction: String,
        amount: Int,
        coordinates: List<Int>?,
        targetAppHint: String?,
    ): BridgeExecutionOutcome
    fun screenFindText(
        query: String,
        click: Boolean,
        clickType: String,
        occurrence: Int,
        matchCase: Boolean,
        targetAppHint: String?,
        confirmationNonce: String?,
    ): BridgeExecutionOutcome
    fun uiSearch(
        query: String,
        submit: Boolean,
        mode: String,
        targetAppHint: String?,
    ): BridgeExecutionOutcome
    fun systemControlCenter(
        target: String,
        action: String,
        confirmationNonce: String?,
    ): BridgeExecutionOutcome
}

private val CLIPBOARD_OUTER_TAG_REGEX = Regex(
    "^\\s*<untrusted_os_data\\b[^>]*>(.*)</untrusted_os_data>\\s*$",
    setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE),
)
private val CLIPBOARD_CONTROL_CHAR_REGEX = Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F]")
private val PAIRED_GRANT_NONCE_REGEX = Regex("^[0-9a-fA-F]{16,32}$")

fun unwrapUntrustedClipboardText(rawText: String, maxChars: Int = 4096): String {
    var text = rawText
    for (i in 0 until 5) {
        val m = CLIPBOARD_OUTER_TAG_REGEX.matchEntire(text) ?: break
        text = m.groupValues[1]
    }
    return CLIPBOARD_CONTROL_CHAR_REGEX.replace(text, "").take(maxChars)
}

fun evaluateAndroidClipboardReadPrecheck(
    foregroundPkg: String,
    foregroundTitle: String,
    isFlagSecure: Boolean,
    rawClipText: String,
    selfPackageName: String,
    sdkInt: Int,
): ToolErrorPayload? {
    if (foregroundPkg.isNotBlank() || foregroundTitle.isNotBlank() || isFlagSecure) {
        val privacy = PrivacyGuard.checkForeground(foregroundPkg, foregroundTitle, isFlagSecure)
        if (!privacy.allowed) {
            return ToolErrorPayload(
                code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                message = privacy.reason,
                retryable = false,
            )
        }
    }
    if (
        sdkInt >= 29
        && rawClipText.isBlank()
        && foregroundPkg.isNotBlank()
        && foregroundPkg != selfPackageName
    ) {
        return ToolErrorPayload(
            code = ToolErrorCode.PERMISSION_REQUIRED.wireValue,
            message = "Android blocks background apps from reading the clipboard.",
            retryable = false,
            remediationHint = "Unlock your phone and briefly open OMNI-VOICE, then ask again.",
        )
    }
    return null
}

/**
 * Single-use, 15s-TTL, SHA-256 digest-bound Tier-2 nonce manager.
 */
class AndroidNonceManager {
    private data class StoredChallenge(
        val digest: String,
        val expiresAtNano: Long,
        var consumed: Boolean = false,
    )

    private val random = SecureRandom()
    private val lock = Any()
    private val active = HashMap<String, StoredChallenge>()
    private val consumedPairedNonces = LinkedHashMap<String, Boolean>(64, 0.75f, false)

    fun canonicalDigest(toolName: String, args: JsonObject): String {
        val filtered = buildJsonObject {
            for (k in args.keys.sorted()) {
                if (k != "confirmationNonce") {
                    put(k, canonicalizeElement(args[k] ?: JsonNull))
                }
            }
        }
        val envelope = buildJsonObject {
            put("args", filtered)
            put("tool", toolName)
        }
        val compact = Json { encodeDefaults = true }.encodeToString(envelope)
        val digest = MessageDigest.getInstance("SHA-256").digest(compact.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun issue(toolName: String, args: JsonObject, summary: String): ConfirmationChallengePayload {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        val nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        val digest = canonicalDigest(toolName, args)
        val nowNano = System.nanoTime()
        val expiresAtNano = nowNano + TTL_SECONDS * 1_000_000_000L
        val expires = System.currentTimeMillis() + TTL_SECONDS * 1000L
        synchronized(lock) {
            pruneExpiredLocked(nowNano)
            active[nonce] = StoredChallenge(digest = digest, expiresAtNano = expiresAtNano)
        }
        return ConfirmationChallengePayload(
            nonce = nonce,
            actionDigest = digest,
            toolName = toolName,
            summary = summary.take(512),
            expiresAtEpochMs = expires,
            ttlSeconds = TTL_SECONDS,
        )
    }

    fun consume(nonce: String, toolName: String, args: JsonObject): Boolean {
        val expectedDigest = canonicalDigest(toolName, args)
        val nowNano = System.nanoTime()
        synchronized(lock) {
            pruneExpiredLocked(nowNano)
            val stored = active.remove(nonce) ?: return false
            if (stored.consumed || nowNano > stored.expiresAtNano) {
                return false
            }
            stored.consumed = true
            return stored.digest == expectedDigest
        }
    }

    fun verifyPairedGrant(
        grant: String,
        toolName: String,
        args: JsonObject,
        sharedSecret: String?,
        nowEpochMs: Long = System.currentTimeMillis(),
    ): Boolean {
        val secret = sharedSecret?.trim().orEmpty()
        if (secret.isEmpty() || grant.isBlank()) return false
        val parts = grant.trim().split('.')
        if (parts.size != 4 || parts[0] != "hubv1") return false
        val expMs = parts[1].toLongOrNull() ?: return false
        val nonce16 = parts[2]
        val sigHex = parts[3].lowercase()
        if (!PAIRED_GRANT_NONCE_REGEX.matches(nonce16) || sigHex.length != 64) return false
        if (expMs <= nowEpochMs || (expMs - nowEpochMs) > (TTL_SECONDS + 5) * 1000L) return false

        val expectedDigest = canonicalDigest(toolName, args)
        val signingInput = "$expMs.$nonce16.$expectedDigest"
        val expectedSigHex = try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(secret.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
            mac.doFinal(signingInput.toByteArray(StandardCharsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            return false
        }
        val sigMatch = MessageDigest.isEqual(
            sigHex.toByteArray(StandardCharsets.UTF_8),
            expectedSigHex.toByteArray(StandardCharsets.UTF_8),
        )
        if (!sigMatch) return false

        synchronized(lock) {
            if (consumedPairedNonces.containsKey(nonce16)) {
                return false
            }
            if (consumedPairedNonces.size >= 1024) {
                val iter = consumedPairedNonces.entries.iterator()
                if (iter.hasNext()) {
                    iter.next()
                    iter.remove()
                }
            }
            consumedPairedNonces[nonce16] = true
            return true
        }
    }

    private fun pruneExpiredLocked(nowNano: Long) {
        val iter = active.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next().value
            if (entry.consumed || nowNano > entry.expiresAtNano) {
                iter.remove()
            }
        }
    }

    private fun canonicalizeElement(el: JsonElement): JsonElement {
        return when (el) {
            is JsonObject -> buildJsonObject {
                for (k in el.keys.sorted()) {
                    put(k, canonicalizeElement(el[k] ?: JsonNull))
                }
            }
            is JsonArray -> buildJsonArray {
                for (item in el) add(canonicalizeElement(item))
            }
            else -> el
        }
    }

    companion object {
        const val TTL_SECONDS: Int = 15
    }
}

class RealAndroidPlatformBridge(
    private val context: Context,
    private val httpClient: OkHttpClient = McpStreamableHttpClient.buildDefaultTls13Client(),
) : AndroidPlatformBridge {

    private val lastScreenCaptureMs = AtomicLong(0L)

    @Volatile
    private var cachedBriefingAtMs: Long = 0L

    @Volatile
    private var cachedWeatherSummary: String? = null

    @Volatile
    private var cachedNewsItems: List<JsonObject> = emptyList()

    private val torchEnabled = AtomicBoolean(false)

    override fun appLaunch(
        appIdentifier: String,
        launchArgs: List<String>,
        focusAfterLaunch: Boolean,
    ): BridgeExecutionOutcome {
        if (PrivacyGuard.isTier3ElevatedApp(appIdentifier)) {
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Blocked elevated or credential-access app launch: $appIdentifier",
                    retryable = false,
                ),
            )
        }
        val outcome = OmniAccessibilityService.launchApplication(context, appIdentifier, focusAfterLaunch)
            ?: return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = "Application '$appIdentifier' not installed or has no launchable activity",
                    retryable = false,
                ),
            )

        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("launched", outcome.launched)
                put("appIdentifier", outcome.appIdentifier)
                put("pidOrPackage", outcome.pidOrPackage)
                put("windowTitle", outcome.windowTitle)
            },
        )
    }

    override fun appFocus(targetQuery: String, action: String): BridgeExecutionOutcome {
        val normalizedTarget = targetQuery.lowercase()
        if (action == "close" && (normalizedTarget.contains("omnivoice") || normalizedTarget.contains("systemui"))) {
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Terminating VoiceForegroundService or system security surfaces is blocked.",
                    retryable = false,
                ),
            )
        }

        val a11y = OmniAccessibilityService.currentInstance()
        return when (action) {
            "focus" -> {
                val launched = OmniAccessibilityService.launchApplication(context, targetQuery, focusAfterLaunch = true)
                    ?: return BridgeExecutionOutcome(
                        ok = false,
                        securityTier = SecurityTier.TIER_1,
                        error = ToolErrorPayload(
                            code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                            message = "Could not locate window or app matching '$targetQuery'",
                            retryable = false,
                        ),
                    )
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_1,
                    data = buildJsonObject {
                        put("applied", true)
                        put("action", action)
                        put("matchedWindowTitle", launched.windowTitle)
                        put("matchedProcess", launched.pidOrPackage)
                    },
                )
            }
            "minimize" -> {
                if (a11y == null) {
                    return permissionRequiredOutcome(
                        "OmniAccessibilityService required to minimize active app.",
                        "Enable Accessibility Service in Android Settings.",
                    )
                }
                val ok = a11y.performGlobalNavigation("home")
                BridgeExecutionOutcome(
                    ok = ok,
                    securityTier = SecurityTier.TIER_1,
                    data = buildJsonObject {
                        put("applied", ok)
                        put("action", action)
                        put("matchedWindowTitle", targetQuery)
                        put("matchedProcess", a11y.currentForegroundMetadata().first)
                    },
                )
            }
            else -> BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                    message = "Android forbids programmatically forcing '$action' on third-party tasks without device owner privilege.",
                    retryable = false,
                    remediationHint = "Use action='minimize' or 'focus' on standard Android devices.",
                ),
            )
        }
    }

    override fun systemMedia(command: String, targetPlayer: String?): BridgeExecutionOutcome {
        val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return internalErrorOutcome("AudioManager unavailable")
        val keyCode = when (command) {
            "play" -> KeyEvent.KEYCODE_MEDIA_PLAY
            "pause" -> KeyEvent.KEYCODE_MEDIA_PAUSE
            "toggle" -> KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE
            "next" -> KeyEvent.KEYCODE_MEDIA_NEXT
            "previous" -> KeyEvent.KEYCODE_MEDIA_PREVIOUS
            "stop" -> KeyEvent.KEYCODE_MEDIA_STOP
            else -> return validationErrorOutcome("Unsupported media command: $command")
        }
        val now = SystemClock.uptimeMillis()
        audioManager.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0))
        audioManager.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, keyCode, 0))

        val activeTrack = queryActiveMediaTrack()
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("executed", true)
                put("command", command)
                put("activeTrack", activeTrack)
            },
        )
    }

    override fun systemPower(action: String): BridgeExecutionOutcome {
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val batteryPct = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)?.takeIf { it in 0..100 }
        val onAc = bm?.isCharging

        return when (action) {
            "status" -> BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("action", action)
                    put("batteryPercent", batteryPct)
                    put("onAcPower", onAc)
                },
            )
            "lock", "display_off", "sleep" -> {
                val a11y = OmniAccessibilityService.currentInstance()
                val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                val locked = when {
                    a11y != null -> a11y.performGlobalNavigation(action)
                    dpm != null && dpm.isAdminActive(ComponentName(context, VoiceForegroundService::class.java)) -> {
                        dpm.lockNow()
                        true
                    }
                    else -> false
                }
                if (!locked) {
                    return permissionRequiredOutcome(
                        "Accessibility Service must be enabled to trigger Android screen lock.",
                        "Open Android Settings -> Accessibility -> OMNI-VOICE Accessibility Bridge.",
                    )
                }
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_1,
                    data = buildJsonObject {
                        put("executed", true)
                        put("action", action)
                        put("batteryPercent", batteryPct)
                        put("onAcPower", onAc)
                    },
                )
            }
            "restart", "shutdown" -> {
                val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                val isOwner = dpm?.isDeviceOwnerApp(context.packageName) == true
                if (action == "restart" && isOwner && dpm != null) {
                    val admin = ComponentName(context, VoiceForegroundService::class.java)
                    dpm.reboot(admin)
                    BridgeExecutionOutcome(
                        ok = true,
                        securityTier = SecurityTier.TIER_2,
                        data = buildJsonObject {
                            put("executed", true)
                            put("action", action)
                            put("batteryPercent", batteryPct)
                            put("onAcPower", onAc)
                        },
                    )
                } else {
                    BridgeExecutionOutcome(
                        ok = false,
                        securityTier = SecurityTier.TIER_2,
                        error = ToolErrorPayload(
                            code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                            message = "Android '$action' requires privileged Device Owner or system signature permission.",
                            retryable = false,
                            remediationHint = "Provision device owner via adb dpm or lock screen instead.",
                        ),
                    )
                }
            }
            else -> validationErrorOutcome("Unsupported power action: $action")
        }
    }

    override fun systemVolumeBrightness(
        target: String,
        mode: String,
        value: Int?,
        displayIndex: Int,
    ): BridgeExecutionOutcome {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return internalErrorOutcome("AudioManager unavailable")

        if (target == "volume" || target == "both") {
            val maxVol = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC).coerceAtLeast(1)
            val curVol = am.getStreamVolume(AudioManager.STREAM_MUSIC)
            when (mode) {
                "mute" -> am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_MUTE, 0)
                "unmute" -> am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_UNMUTE, 0)
                "set" -> {
                    val pct = (value ?: return validationErrorOutcome("'value' is required for mode='set'")).coerceIn(0, 100)
                    val targetIdx = ((pct / 100.0) * maxVol).roundToInt().coerceIn(0, maxVol)
                    am.setStreamVolume(AudioManager.STREAM_MUSIC, targetIdx, 0)
                }
                "delta" -> {
                    val deltaPct = (value ?: return validationErrorOutcome("'value' is required for mode='delta'")).coerceIn(-100, 100)
                    val curPct = ((curVol * 100.0) / maxVol).roundToInt()
                    val nextPct = (curPct + deltaPct).coerceIn(0, 100)
                    val targetIdx = ((nextPct / 100.0) * maxVol).roundToInt().coerceIn(0, maxVol)
                    am.setStreamVolume(AudioManager.STREAM_MUSIC, targetIdx, 0)
                }
            }
        }

        if ((target == "brightness" || target == "both") && (mode == "set" || mode == "delta")) {
            if (!Settings.System.canWrite(context)) {
                return permissionRequiredOutcome(
                    "WRITE_SETTINGS permission required to modify Android display brightness.",
                    "Grant Modify System Settings to OMNI-VOICE Spoke.",
                )
            }
            val currentRaw = Settings.System.getInt(context.contentResolver, Settings.System.SCREEN_BRIGHTNESS, 128)
            val curPct = ((currentRaw * 100.0) / 255.0).roundToInt().coerceIn(0, 100)
            val targetPct = when (mode) {
                "set" -> (value ?: return validationErrorOutcome("'value' required")).coerceIn(0, 100)
                else -> (curPct + (value ?: return validationErrorOutcome("'value' required"))).coerceIn(0, 100)
            }
            val rawBrightness = ((targetPct / 100.0) * 255.0).roundToInt().coerceIn(0, 255)
            Settings.System.putInt(context.contentResolver, Settings.System.SCREEN_BRIGHTNESS, rawBrightness)
        }

        val maxVolAfter = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC).coerceAtLeast(1)
        val volPctAfter = ((am.getStreamVolume(AudioManager.STREAM_MUSIC) * 100.0) / maxVolAfter).roundToInt().coerceIn(0, 100)
        val mutedAfter = am.isStreamMute(AudioManager.STREAM_MUSIC)
        val brightnessPctAfter = runCatching {
            val raw = Settings.System.getInt(context.contentResolver, Settings.System.SCREEN_BRIGHTNESS)
            ((raw * 100.0) / 255.0).roundToInt().coerceIn(0, 100)
        }.getOrNull()

        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("volumePercent", volPctAfter)
                put("muted", mutedAfter)
                put("brightnessPercent", brightnessPctAfter)
            },
        )
    }

    override fun uiInspect(maxDepth: Int, maxNodes: Int, roleFilter: String?): BridgeExecutionOutcome {
        val a11y = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OmniAccessibilityService is not active.",
                "Enable OMNI-VOICE Accessibility Bridge in Android Accessibility Settings.",
            )

        val (pkg, title, isFlagSecure) = a11y.currentForegroundMetadata()
        val privacy = PrivacyGuard.checkForeground(pkg, title, isFlagSecure)
        if (!privacy.allowed) {
            return privacyRedactedOutcome(privacy.reason)
        }

        val snapshot = a11y.inspectActiveTree(maxDepth = maxDepth, maxNodes = maxNodes, roleFilter = roleFilter)
            ?: return permissionRequiredOutcome(
                "Active window accessibility root unavailable.",
                "Ensure foreground app allows accessibility window inspection.",
            )

        val elementsJson = buildJsonArray {
            for (el in snapshot.elements) {
                add(
                    buildJsonObject {
                        put("nodeId", el.nodeId)
                        put("role", el.role)
                        put("label", el.label)
                        put("enabled", el.enabled)
                        put("bounds", buildJsonArray { el.bounds.forEach { add(JsonPrimitive(it)) } })
                    },
                )
            }
        }

        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            quarantined = true,
            data = buildJsonObject {
                put("windowTitle", snapshot.windowTitle)
                put("processName", snapshot.processName)
                put("elements", elementsJson)
            },
        )
    }

    override fun resolveUiClick(
        nodeId: String?,
        labelQuery: String?,
        coordinates: List<Int>?,
    ): UiClickResolution {
        val a11y = OmniAccessibilityService.currentInstance()
            ?: return UiClickResolution(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.PERMISSION_REQUIRED.wireValue,
                    message = "OmniAccessibilityService is not active.",
                    retryable = false,
                    remediationHint = "Enable OMNI-VOICE Accessibility Bridge in Android Accessibility Settings.",
                ),
            )

        val (pkg, title, isFlagSecure) = a11y.currentForegroundMetadata()
        val privacy = PrivacyGuard.checkForeground(pkg, title, isFlagSecure)
        if (!privacy.allowed) {
            return UiClickResolution(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                windowTitle = title,
                error = ToolErrorPayload(
                    code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                    message = privacy.reason,
                    retryable = false,
                ),
            )
        }

        val target = a11y.resolveClickTarget(nodeId, labelQuery, coordinates)
            ?: return UiClickResolution(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                windowTitle = title,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = "No matching UI element or coordinates resolved.",
                    retryable = false,
                ),
            )

        return UiClickResolution(
            ok = true,
            resolvedTarget = target,
            resolvedLabel = target.resolvedLabel,
            methodUsed = target.methodUsed,
            windowTitle = title,
        )
    }

    override fun performUiClick(resolvedTarget: Any, clickType: String): BridgeExecutionOutcome {
        val a11y = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OmniAccessibilityService is not active.",
                "Enable OMNI-VOICE Accessibility Bridge in Android Accessibility Settings.",
            )
        val target = resolvedTarget as? ResolvedUiClickTarget
            ?: return internalErrorOutcome("Invalid resolved UI click target")
        val outcome = a11y.executeResolvedClick(target, clickType)
        return BridgeExecutionOutcome(
            ok = outcome.clicked,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("clicked", outcome.clicked)
                put("resolvedLabel", outcome.resolvedLabel)
                put("methodUsed", outcome.methodUsed)
            },
        )
    }

    override fun clipboardManage(action: String, text: String?): BridgeExecutionOutcome {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return internalErrorOutcome("ClipboardManager unavailable")

        return when (action) {
            "read" -> {
                val clip = cm.primaryClip
                val raw = if (clip != null && clip.itemCount > 0) {
                    clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
                } else {
                    ""
                }
                val a11yMeta = OmniAccessibilityService.currentInstance()?.currentForegroundMetadata()
                val fgPkg = a11yMeta?.first.orEmpty()
                val fgTitle = a11yMeta?.second.orEmpty()
                val fgSecure = a11yMeta?.third ?: false
                val precheckErr = evaluateAndroidClipboardReadPrecheck(
                    foregroundPkg = fgPkg,
                    foregroundTitle = fgTitle,
                    isFlagSecure = fgSecure,
                    rawClipText = raw,
                    selfPackageName = context.packageName,
                    sdkInt = Build.VERSION.SDK_INT,
                )
                if (precheckErr != null) {
                    return BridgeExecutionOutcome(
                        ok = false,
                        securityTier = if (precheckErr.code == ToolErrorCode.PRIVACY_REDACTED.wireValue) {
                            SecurityTier.TIER_3
                        } else {
                            SecurityTier.TIER_1
                        },
                        quarantined = false,
                        error = precheckErr,
                    )
                }
                val (quarantined, truncated) = TextQuarantineSanitizer.quarantine(
                    source = "clipboard",
                    rawText = raw,
                    redactSensitive = true,
                )
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_1,
                    quarantined = true,
                    data = buildJsonObject {
                        put("action", action)
                        put("quarantinedContent", quarantined)
                        put("truncated", truncated)
                    },
                )
            }
            "write" -> {
                val rawPayload = text ?: return validationErrorOutcome("'text' is required for clipboard write")
                val payload = unwrapUntrustedClipboardText(rawPayload)
                cm.setPrimaryClip(ClipData.newPlainText("omni_voice", payload))
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_2,
                    quarantined = false,
                    data = buildJsonObject {
                        put("action", action)
                        put("quarantinedContent", JsonNull)
                        put("truncated", false)
                    },
                )
            }
            "clear" -> {
                cm.clearPrimaryClip()
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_2,
                    quarantined = false,
                    data = buildJsonObject {
                        put("action", action)
                        put("quarantinedContent", JsonNull)
                        put("truncated", false)
                    },
                )
            }
            else -> validationErrorOutcome("Unsupported clipboard action: $action")
        }
    }

    override fun notificationsRead(limit: Int, appFilter: String?, includeSilent: Boolean): BridgeExecutionOutcome {
        val state = if (OmniNotificationListener.isConnected()) "active_native" else "degraded"
        val items = OmniNotificationListener.sharedStore.read(limit, appFilter, includeSilent)
        val jsonItems = buildJsonArray {
            for (item in items) {
                add(
                    buildJsonObject {
                        put("id", item.id)
                        put("appName", item.appName)
                        put("timestampUtc", item.timestampUtc)
                        put("urgency", item.urgency.wireValue)
                        put("quarantinedPayload", item.quarantinedPayload)
                    },
                )
            }
        }
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            quarantined = true,
            data = buildJsonObject {
                put("listenerState", state)
                put("notifications", jsonItems)
            },
        )
    }

    override fun notificationsTriage(
        mode: String,
        focusOverride: String?,
        ackIds: List<String>,
    ): BridgeExecutionOutcome {
        val store = OmniNotificationListener.sharedStore
        when (mode) {
            "ack_digest" -> store.acknowledge(ackIds)
            "set_focus_override" -> {
                val nextMode = focusOverride ?: return validationErrorOutcome("'focusOverride' is required for set_focus_override")
                store.setFocusOverride(nextMode)
            }
        }
        val dndActive = OmniNotificationListener.currentInstance()?.isSystemDndActive() ?: false
        val snap = store.triageSnapshot(dndActive)
        val itemsJson = buildJsonArray {
            for (item in snap.items) {
                add(
                    buildJsonObject {
                        put("id", item.id)
                        put("appName", item.appName)
                        put("urgency", item.urgency.wireValue)
                        put("burstCount", item.burstCount)
                        put("quarantinedPayload", item.quarantinedPayload)
                    },
                )
            }
        }
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            quarantined = true,
            data = buildJsonObject {
                put("focusModeActive", snap.focusModeActive)
                put("focusReason", snap.focusReason)
                put("criticalCount", snap.criticalCount)
                put("digestCount", snap.digestCount)
                put("items", itemsJson)
            },
        )
    }

    override fun newsBriefing(category: String, maxItems: Int, forceRefresh: Boolean): BridgeExecutionOutcome {
        val now = System.currentTimeMillis()
        val cacheValid = !forceRefresh && cachedBriefingAtMs > 0L && (now - cachedBriefingAtMs) < BRIEFING_TTL_MS
        if (!cacheValid) {
            if (refreshWeatherAndHeadlines()) {
                cachedBriefingAtMs = now
            }
        }
        val filtered = cachedNewsItems
            .filter { category == "all" || it["category"]?.jsonPrimitive?.content == category }
            .take(maxItems.coerceIn(1, 15))

        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            quarantined = true,
            data = buildJsonObject {
                put("cacheHit", cacheValid)
                put(
                    "generatedAtUtc",
                    Instant.ofEpochMilli(
                        if (cachedBriefingAtMs > 0L) cachedBriefingAtMs else now,
                    ).toString(),
                )
                put("weatherSummary", cachedWeatherSummary)
                put("items", buildJsonArray { filtered.forEach { add(it) } })
            },
        )
    }

    override fun fileSearch(query: String, scope: String, maxResults: Int): BridgeExecutionOutcome {
        if (containsUnsafePathTokens(query)) {
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Rejected unsafe path traversal, UNC, ADS, or credential query.",
                    retryable = false,
                ),
            )
        }

        val rootDir = resolveAndroidScopeDir(scope)
        val rootCanonical = rootDir.toPath().toAbsolutePath().normalize()
        val matches = ArrayList<JsonObject>()
        val boundedMax = maxResults.coerceIn(1, 25)
        val queryLower = query.lowercase()

        if (Files.exists(rootCanonical) && Files.isDirectory(rootCanonical)) {
            Files.walk(rootCanonical, 4).use { stream ->
                val iter = stream.iterator()
                while (iter.hasNext() && matches.size < boundedMax) {
                    val candidate = iter.next()
                    if (Files.isSymbolicLink(candidate) || !Files.isRegularFile(candidate)) continue
                    val normalized = candidate.toAbsolutePath().normalize()
                    if (!normalized.startsWith(rootCanonical)) continue
                    val rel = rootCanonical.relativize(normalized).toString().replace('\\', '/')
                    if (isBlockedSensitiveFile(rel)) continue
                    if (candidate.fileName.toString().lowercase().contains(queryLower)) {
                        matches.add(
                            buildJsonObject {
                                put("relativePath", rel)
                                put("sizeBytes", Files.size(normalized))
                                put("modifiedUtc", Files.getLastModifiedTime(normalized).toInstant().toString())
                            },
                        )
                    }
                }
            }
        }

        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("scopeRoot", rootCanonical.toString())
                put("matches", buildJsonArray { matches.forEach { add(it) } })
            },
        )
    }

    override fun screenCaptureSafe(reason: String, maxDimensionPx: Int, jpegQuality: Int): BridgeExecutionOutcome {
        val a11y = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OmniAccessibilityService required for safe privacy-checked Android screenshot.",
                "Enable OMNI-VOICE Accessibility Bridge in Android Settings.",
            )

        val (pkg, title, isFlagSecure) = a11y.currentForegroundMetadata()
        val privacy = PrivacyGuard.checkForeground(pkg, title, isFlagSecure)
        if (!privacy.allowed) {
            return privacyRedactedOutcome(privacy.reason)
        }

        while (true) {
            val now = System.currentTimeMillis()
            val prev = lastScreenCaptureMs.get()
            if (now - prev < SCREEN_CAPTURE_MIN_INTERVAL_MS) {
                return timeoutOutcome("Screen capture rate limit active (<= 1 FPS).")
            }
            if (lastScreenCaptureMs.compareAndSet(prev, now)) {
                break
            }
        }

        var capturedBitmap: Bitmap? = null
        val latch = CountDownLatch(1)
        a11y.captureScreenshotBitmap { bmp ->
            capturedBitmap = bmp
            latch.countDown()
        }
        val completed = latch.await(2000L, TimeUnit.MILLISECONDS)
        if (!completed) {
            return timeoutOutcome("Android accessibility screenshot callback timed out after 2000 ms.")
        }

        val rawBitmap = capturedBitmap
            ?: return permissionRequiredOutcome(
                "Android screenshot consent or API 30+ Accessibility screenshot unavailable.",
                "Ensure Android 11+ Accessibility screenshot capability or MediaProjection consent is granted.",
            )

        val targetMax = maxDimensionPx.coerceIn(256, 1024)
        val quality = jpegQuality.coerceIn(40, 85)
        val scaled = scaleDownBitmap(rawBitmap, targetMax)
        if (scaled !== rawBitmap) rawBitmap.recycle()

        val baos = ByteArrayOutputStream()
        scaled.compress(Bitmap.CompressFormat.JPEG, quality, baos)
        val width = scaled.width
        val height = scaled.height
        scaled.recycle()

        val encoded = Base64.getEncoder().encodeToString(baos.toByteArray())
        val safeTitle = title?.let { TextQuarantineSanitizer.stripControlAndAnsi(it) }.orEmpty()
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("captured", true)
                put("mimeType", "image/jpeg")
                put("width", width)
                put("height", height)
                put("windowTitle", safeTitle)
                put("imageBase64", encoded)
            },
        )
    }

    override fun shellSafeRun(commandId: String): BridgeExecutionOutcome {
        val rawOutput = when (commandId) {
            "system_uptime" -> "uptimeMs=${SystemClock.elapsedRealtime()}"
            "network_ping_gateway" -> probeGatewayReachability()
            "disk_free_summary" -> {
                val stat = StatFs(Environment.getDataDirectory().absolutePath)
                "availableBytes=${stat.availableBytes}, totalBytes=${stat.totalBytes}"
            }
            "audio_devices_list" -> {
                val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
                val devs = am?.getDevices(AudioManager.GET_DEVICES_INPUTS or AudioManager.GET_DEVICES_OUTPUTS).orEmpty()
                devs.joinToString("\n") { d ->
                    val dir = if (d.isSink) "sink" else "source"
                    "${d.productName} (type=${d.type}, role=$dir)"
                }.ifBlank { "no_audio_devices_enumerated" }
            }
            "active_processes_summary" -> {
                val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                val procs = am?.runningAppProcesses.orEmpty()
                procs.take(20).joinToString("\n") { "${it.processName} (pid=${it.pid})" }
                    .ifBlank { context.packageName }
            }
            else -> return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Command '$commandId' is outside the strictly allowlisted diagnostic enum.",
                    retryable = false,
                ),
            )
        }

        val (quarantined, truncated) = TextQuarantineSanitizer.quarantine(
            source = "shell:$commandId",
            rawText = rawOutput,
            redactSensitive = true,
        )
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            quarantined = true,
            data = buildJsonObject {
                put("commandId", commandId)
                put("exitCode", 0)
                put("quarantinedStdout", quarantined)
                put("truncated", truncated)
            },
        )
    }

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
    ): BridgeExecutionOutcome {
        val targetBrowser = browser ?: "brave"
        if (!url.isNullOrBlank()) {
            if (action == "new_private_window") {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = "Blocked Tier-3 non-blank URL in new_private_window",
                        retryable = false,
                    ),
                )
            }
            val uri = runCatching { URI.create(url.trim()) }.getOrNull()
            val host = uri?.host?.lowercase()?.trimEnd('.').orEmpty()
            val allowedHosts = setOf("youtube.com", "www.youtube.com", "m.youtube.com", "music.youtube.com", "youtu.be")
            if (uri == null || !isSafeExternalHttpsUrl(url.trim()) || host !in allowedHosts) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = "Blocked Tier-3 unsafe or non-YouTube URL",
                        retryable = false,
                    ),
                )
            }
        }
        val safeUrl = when (action) {
            "youtube_search_play" -> {
                if (!url.isNullOrBlank()) {
                    url.trim()
                } else {
                    val q = query?.trim().orEmpty()
                    if (q.isEmpty()) {
                        return validationErrorOutcome("youtube_search_play requires query or url")
                    }
                    "https://www.youtube.com/results?search_query=${URLEncoder.encode(q, "UTF-8")}"
                }
            }
            "youtube_control" -> {
                val cmd = youtubeCommand ?: return validationErrorOutcome("youtube_control requires youtubeCommand")
                val mappedMedia = when (cmd) {
                    "play_pause" -> "toggle"
                    "next_video" -> "next"
                    "prev_video" -> "previous"
                    else -> null
                }
                return if (mappedMedia != null) {
                    val res = systemMedia(mappedMedia, "youtube")
                    if (!res.ok) res else BridgeExecutionOutcome(
                        ok = true,
                        securityTier = SecurityTier.TIER_1,
                        data = buildJsonObject {
                            put("executed", true)
                            put("action", action)
                            put("browser", targetBrowser)
                            put("targetUrl", JsonNull)
                            put("detail", "Dispatched media '$cmd' on Android")
                        },
                    )
                } else {
                    BridgeExecutionOutcome(
                        ok = false,
                        securityTier = SecurityTier.TIER_1,
                        error = ToolErrorPayload(
                            code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                            message = "YouTube player shortcut '$cmd' is supported natively on desktop browsers",
                            retryable = false,
                        ),
                    )
                }
            }
            "close_tab", "close_youtube_tab" -> return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                    message = "Browser tab closing ('$action') requires desktop tab automation",
                    retryable = false,
                ),
            )
            else -> return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                    message = "Browser action '$action' requires desktop tab automation",
                    retryable = false,
                ),
            )
        }
        val pkgMap = mapOf(
            "brave" to "com.brave.browser",
            "chrome" to "com.android.chrome",
            "msedge" to "com.microsoft.emmx",
            "firefox" to "org.mozilla.firefox",
        )
        val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            pkgMap[targetBrowser]?.let { setPackage(it) }
        }
        val launched = runCatching {
            context.startActivity(viewIntent)
            true
        }.getOrElse {
            runCatching {
                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                true
            }.getOrDefault(false)
        }
        if (!launched) {
            return permissionRequiredOutcome("Unable to open browser activity on Android", "Install Brave or Chrome.")
        }
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("executed", true)
                put("action", action)
                put("browser", targetBrowser)
                put("targetUrl", safeUrl)
                put("detail", "Opened YouTube on Android ($targetBrowser, autoplay=$autoplay)")
            },
        )
    }

    override fun inputDictate(
        text: String,
        pressEnter: Boolean,
        targetAppHint: String?,
    ): BridgeExecutionOutcome {
        if (!targetAppHint.isNullOrBlank() && PrivacyGuard.isTier3ElevatedApp(targetAppHint)) {
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Blocked Tier-3 dictation target '$targetAppHint'",
                    retryable = false,
                ),
            )
        }
        val svc = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OMNI-VOICE AccessibilityService must be enabled for Android voice typing",
                "Enable OMNI-VOICE in Android Accessibility Settings.",
            )
        val cleanText = TextQuarantineSanitizer.stripControlAndAnsi(text).take(1000)
        if (cleanText.isEmpty()) {
            return validationErrorOutcome("Dictation text is empty after stripping control characters")
        }
        val (ok, detail) = svc.dictateIntoFocusedNode(cleanText, pressEnter)
        if (!ok) {
            if (detail.startsWith("TIER_3:")) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = detail.removePrefix("TIER_3:"),
                        retryable = false,
                    ),
                )
            }
            if (detail.startsWith("PERMISSION:")) {
                return permissionRequiredOutcome(detail.removePrefix("PERMISSION:"), "Open a writable app first.")
            }
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = detail.removePrefix("TARGET:"),
                    retryable = false,
                ),
            )
        }
        val parts = detail.split("|", limit = 2)
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("typed", true)
                put("charCount", cleanText.length)
                put("pressedEnter", pressEnter)
                put("foregroundProcess", parts.getOrElse(0) { context.packageName })
                put("windowTitle", parts.getOrElse(1) { "Focused Field" })
            },
        )
    }

    override fun inputShortcut(
        action: String,
        repeat: Int,
        targetAppHint: String?,
    ): BridgeExecutionOutcome {
        if (!targetAppHint.isNullOrBlank()) {
            if (PrivacyGuard.isTier3ElevatedApp(targetAppHint)) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = "Blocked Tier-3 shortcut target '$targetAppHint'",
                        retryable = false,
                    ),
                )
            }
            OmniAccessibilityService.launchApplication(context, targetAppHint, focusAfterLaunch = true)
        }
        val svc = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OMNI-VOICE AccessibilityService must be enabled for Android shortcuts",
                "Enable OMNI-VOICE in Android Accessibility Settings.",
            )
        val (ok, detail) = svc.performUniversalShortcut(action, repeat)
        if (!ok) {
            return when {
                detail.startsWith("PRIVACY:") -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                        message = detail.removePrefix("PRIVACY:"),
                        retryable = false,
                    ),
                )
                detail.startsWith("TIER_3:") -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = detail.removePrefix("TIER_3:"),
                        retryable = false,
                    ),
                )
                detail.startsWith("UNSUPPORTED:") -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_1,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                        message = detail.removePrefix("UNSUPPORTED:"),
                        retryable = false,
                    ),
                )
                else -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_1,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                        message = detail.removePrefix("TARGET:"),
                        retryable = false,
                    ),
                )
            }
        }
        val parts = detail.split("|", limit = 3)
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("executed", true)
                put("action", action)
                put("shortcutUsed", parts.getOrElse(0) { action })
                put("foregroundProcess", parts.getOrElse(1) { context.packageName })
                put("windowTitle", parts.getOrElse(2) { "Active Window" })
                put("repeatCount", repeat.coerceIn(1, 5))
            },
        )
    }

    override fun inputScroll(
        direction: String,
        amount: Int,
        coordinates: List<Int>?,
        targetAppHint: String?,
    ): BridgeExecutionOutcome {
        if (!targetAppHint.isNullOrBlank()) {
            if (PrivacyGuard.isTier3ElevatedApp(targetAppHint)) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                        message = "Blocked privacy-protected scroll target '$targetAppHint'",
                        retryable = false,
                    ),
                )
            }
            OmniAccessibilityService.launchApplication(context, targetAppHint, focusAfterLaunch = true)
        }
        val svc = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OMNI-VOICE AccessibilityService must be enabled for Android scrolling",
                "Enable OMNI-VOICE in Android Accessibility Settings.",
            )
        val (ok, detail) = svc.performViewportScroll(direction, amount, coordinates)
        if (!ok) {
            if (detail.startsWith("PRIVACY:")) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                        message = detail.removePrefix("PRIVACY:"),
                        retryable = false,
                    ),
                )
            }
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = detail.removePrefix("TARGET:"),
                    retryable = false,
                ),
            )
        }
        val parts = detail.split("|", limit = 2)
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("scrolled", true)
                put("direction", direction)
                put("amount", amount.coerceIn(1, 20))
                put("foregroundProcess", parts.getOrElse(0) { context.packageName })
                put("windowTitle", parts.getOrElse(1) { "Active Window" })
                if (coordinates != null && coordinates.size == 2) {
                    put("coordinatesUsed", buildJsonArray {
                        add(JsonPrimitive(coordinates[0]))
                        add(JsonPrimitive(coordinates[1]))
                    })
                } else {
                    put("coordinatesUsed", JsonNull)
                }
            },
        )
    }

    override fun screenFindText(
        query: String,
        click: Boolean,
        clickType: String,
        occurrence: Int,
        matchCase: Boolean,
        targetAppHint: String?,
        confirmationNonce: String?,
    ): BridgeExecutionOutcome {
        if (!targetAppHint.isNullOrBlank()) {
            if (PrivacyGuard.isTier3ElevatedApp(targetAppHint)) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                        message = "Blocked privacy-protected screen target '$targetAppHint'",
                        retryable = false,
                    ),
                )
            }
            OmniAccessibilityService.launchApplication(context, targetAppHint, focusAfterLaunch = true)
        }
        val svc = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OMNI-VOICE AccessibilityService must be enabled for Android screen text search",
                "Enable OMNI-VOICE in Android Accessibility Settings.",
            )
        val res = svc.findTextOnScreen(query, click, clickType, occurrence, matchCase, confirmationNonce)
        if (!res.allowed) {
            return when (res.errorCode) {
                "POLICY_TIER_2_REQUIRED" -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    requiresNonceSummary = res.errorMessage,
                )
                "PRIVACY_REDACTED" -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                        message = res.errorMessage ?: "Privacy filter blocked screen text lookup",
                        retryable = false,
                    ),
                )
                else -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = res.errorMessage ?: "Blocked screen text click",
                        retryable = false,
                    ),
                )
            }
        }
        if (res.hits.isEmpty() && click) {
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = "Text '$query' not found on current Android screen",
                    retryable = false,
                ),
            )
        }
        val matchJsonItems = res.hits.map { hit ->
            val (quarantined, _) = TextQuarantineSanitizer.quarantine("screen:match", hit.matchedText)
            buildJsonObject {
                put("matchedText", quarantined)
                put("bounds", buildJsonArray { hit.bounds.forEach { add(JsonPrimitive(it)) } })
                put("center", buildJsonArray { hit.center.forEach { add(JsonPrimitive(it)) } })
                put("source", "accessibility_tree")
            }
        }
        val selectedJson = if (matchJsonItems.isNotEmpty()) {
            matchJsonItems[(occurrence - 1).coerceIn(0, matchJsonItems.lastIndex)]
        } else {
            JsonNull
        }
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("found", matchJsonItems.isNotEmpty())
                put("clicked", res.clicked)
                put("matchCount", matchJsonItems.size)
                put("selectedMatch", selectedJson)
                put("matches", buildJsonArray { matchJsonItems.forEach { add(it) } })
                put("foregroundProcess", res.pkg)
                put("windowTitle", res.title)
            },
        )
    }

    override fun uiSearch(
        query: String,
        submit: Boolean,
        mode: String,
        targetAppHint: String?,
    ): BridgeExecutionOutcome {
        if (!targetAppHint.isNullOrBlank() && PrivacyGuard.isTier3ElevatedApp(targetAppHint)) {
            return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_3,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Blocked Tier-3 search target '$targetAppHint'",
                    retryable = false,
                ),
            )
        }
        val cleanQuery = TextQuarantineSanitizer.stripControlAndAnsi(query).take(256)
        if (cleanQuery.isEmpty()) {
            return validationErrorOutcome("Search query is empty after control sanitization")
        }
        val svc = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OMNI-VOICE AccessibilityService must be enabled for Android in-app search",
                "Enable OMNI-VOICE in Android Accessibility Settings.",
            )
        if (!targetAppHint.isNullOrBlank()) {
            OmniAccessibilityService.launchApplication(context, targetAppHint, focusAfterLaunch = true)
        }
        val (ok, detail) = svc.performInAppSearch(cleanQuery, submit, mode)
        if (!ok) {
            return when {
                detail.startsWith("PRIVACY:") -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                        message = detail.removePrefix("PRIVACY:"),
                        retryable = false,
                    ),
                )
                detail.startsWith("TIER_3:") -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_3,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                        message = detail.removePrefix("TIER_3:"),
                        retryable = false,
                    ),
                )
                else -> BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_1,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                        message = detail.removePrefix("TARGET:"),
                        retryable = false,
                    ),
                )
            }
        }
        val parts = detail.split("|", limit = 3)
        return BridgeExecutionOutcome(
            ok = true,
            securityTier = SecurityTier.TIER_1,
            data = buildJsonObject {
                put("searched", true)
                put("submitted", submit)
                put("strategyUsed", parts.getOrElse(0) { "uia_search_input" })
                put("resolvedControl", "Search")
                put("foregroundProcess", parts.getOrElse(1) { context.packageName })
                put("windowTitle", parts.getOrElse(2) { "Active Window" })
            },
        )
    }

    override fun systemControlCenter(
        target: String,
        action: String,
        confirmationNonce: String?,
    ): BridgeExecutionOutcome {
        if (action == "open_settings") {
            val intentAction = when (target) {
                "wifi" -> Settings.ACTION_WIFI_SETTINGS
                "bluetooth" -> Settings.ACTION_BLUETOOTH_SETTINGS
                "airplane_mode" -> Settings.ACTION_AIRPLANE_MODE_SETTINGS
                "hotspot" -> Settings.ACTION_WIRELESS_SETTINGS
                "mobile_data" -> Settings.ACTION_DATA_ROAMING_SETTINGS
                "night_light", "dark_theme", "rotation_lock" -> Settings.ACTION_DISPLAY_SETTINGS
                "battery_saver" -> Settings.ACTION_BATTERY_SAVER_SETTINGS
                "dnd" -> Settings.ACTION_NOTIFICATION_POLICY_ACCESS_SETTINGS
                "location" -> Settings.ACTION_LOCATION_SOURCE_SETTINGS
                "cast" -> Settings.ACTION_CAST_SETTINGS
                else -> Settings.ACTION_SETTINGS
            }
            val intent = Intent(intentAction).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val launched = runCatching {
                context.startActivity(intent)
                true
            }.getOrElse {
                runCatching {
                    context.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    true
                }.getOrDefault(false)
            }
            if (!launched) {
                return internalErrorOutcome("Could not open Android Settings activity for $target")
            }
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("changed", false)
                    put("alreadyInState", false)
                    put("target", target)
                    put("action", action)
                    put("state", "unknown")
                    put("methodUsed", "android_settings_intent")
                    put("detail", "Opened Android Settings ($intentAction).")
                    put("toggles", buildJsonArray {})
                    put("settingsUriOpened", intentAction)
                },
            )
        }

        if (target == "all_status") {
            val wifiState = queryAndroidControlState("wifi")
            val btState = queryAndroidControlState("bluetooth")
            val airState = queryAndroidControlState("airplane_mode")
            val saverState = queryAndroidControlState("battery_saver")
            val dndState = queryAndroidControlState("dnd")
            val locState = queryAndroidControlState("location")
            val rotLockState = queryAndroidControlState("rotation_lock")
            val darkState = queryAndroidControlState("dark_theme")
            val torchState = queryAndroidControlState("flashlight")

            val toggleEntries = listOf(
                Triple("wifi", wifiState, "android_wifi_manager"),
                Triple("bluetooth", btState, "android_bluetooth_manager"),
                Triple("airplane_mode", airState, "android_settings_global"),
                Triple("battery_saver", saverState, "android_power_manager"),
                Triple("dnd", dndState, "android_notification_manager"),
                Triple("location", locState, "android_location_manager"),
                Triple("rotation_lock", rotLockState, "android_settings_system"),
                Triple("dark_theme", darkState, "android_uimode_manager"),
                Triple("flashlight", torchState, "android_camera_torch"),
            )
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("changed", false)
                    put("alreadyInState", false)
                    put("target", target)
                    put("action", action)
                    put("state", "on")
                    put("methodUsed", "android_system_services")
                    put("detail", "Wi-Fi $wifiState, Bluetooth $btState, Airplane $airState, Battery saver $saverState.")
                    put("toggles", buildJsonArray {
                        for ((k, st, meth) in toggleEntries) {
                            add(buildJsonObject {
                                put("target", k)
                                put("state", st)
                                put("supported", st != "unavailable")
                                put("methodUsed", meth)
                                put("detail", "$k is $st.")
                            })
                        }
                    })
                    put("settingsUriOpened", JsonNull)
                },
            )
        }

        val currentState = queryAndroidControlState(target)
        if (action == "status") {
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("changed", false)
                    put("alreadyInState", false)
                    put("target", target)
                    put("action", action)
                    put("state", currentState)
                    put("methodUsed", "android_system_services")
                    put("detail", "$target is currently $currentState.")
                    put("toggles", buildJsonArray {})
                    put("settingsUriOpened", JsonNull)
                },
            )
        }

        val wantOn = when (action) {
            "on" -> true
            "off" -> false
            else -> currentState != "on"
        }
        val desiredState = if (wantOn) "on" else "off"
        if ((action == "on" || action == "off") && currentState == desiredState) {
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("changed", false)
                    put("alreadyInState", true)
                    put("target", target)
                    put("action", action)
                    put("state", currentState)
                    put("methodUsed", "android_system_services")
                    put("detail", "$target is already $currentState.")
                    put("toggles", buildJsonArray {})
                    put("settingsUriOpened", JsonNull)
                },
            )
        }

        if (target == "flashlight") {
            val camMgr = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
                ?: return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_1,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                        message = "HARDWARE_UNAVAILABLE: Camera service unavailable for torch.",
                        retryable = false,
                    ),
                )
            val torchCamId = runCatching {
                camMgr.cameraIdList.firstOrNull { id ->
                    camMgr.getCameraCharacteristics(id)
                        .get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
                }
            }.getOrNull() ?: return BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                    message = "HARDWARE_UNAVAILABLE: Device has no flash-capable camera.",
                    retryable = false,
                ),
            )
            val torchResult = runCatching {
                camMgr.setTorchMode(torchCamId, wantOn)
                torchEnabled.set(wantOn)
                true
            }.getOrDefault(false)
            if (torchResult) {
                return BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_1,
                    data = buildJsonObject {
                        put("executed", true)
                        put("changed", true)
                        put("alreadyInState", false)
                        put("target", target)
                        put("action", action)
                        put("state", desiredState)
                        put("methodUsed", "android_camera_torch")
                        put("detail", "Flashlight turned $desiredState.")
                        put("toggles", buildJsonArray {})
                        put("settingsUriOpened", JsonNull)
                    },
                )
            }
        }

        // 1. Optional opt-in Shizuku non-root adapter (disabled by default until explicitly enabled)
        val shizukuRes = ShizukuControlAdapter.tryExecute(context, target, wantOn)
        if (shizukuRes.succeeded) {
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("changed", true)
                    put("alreadyInState", false)
                    put("target", target)
                    put("action", action)
                    put("state", desiredState)
                    put("methodUsed", shizukuRes.methodUsed)
                    put("detail", shizukuRes.detail)
                    put("toggles", buildJsonArray {})
                    put("settingsUriOpened", JsonNull)
                },
            )
        }

        // 2. OEM-aware Accessibility Quick Settings engine (Pixel/AOSP, Samsung One UI, Oppo ColorOS)
        val svc = OmniAccessibilityService.currentInstance()
            ?: return permissionRequiredOutcome(
                "OMNI-VOICE AccessibilityService must be enabled to toggle '$target' on Android Quick Settings",
                "Enable OMNI-VOICE in Android Accessibility Settings (or opt into Shizuku / use open_settings).",
            )
        val qsRes = svc.controlQuickSetting(target, action)
        if (qsRes.ok) {
            return BridgeExecutionOutcome(
                ok = true,
                securityTier = SecurityTier.TIER_1,
                data = buildJsonObject {
                    put("executed", true)
                    put("changed", qsRes.changed)
                    put("alreadyInState", qsRes.alreadyInState)
                    put("target", target)
                    put("action", action)
                    put("state", qsRes.state)
                    put("methodUsed", "android_accessibility_qs")
                    put("detail", qsRes.detail)
                    put("toggles", buildJsonArray {})
                    put("settingsUriOpened", JsonNull)
                },
            )
        }
        return BridgeExecutionOutcome(
            ok = false,
            securityTier = SecurityTier.TIER_1,
            error = ToolErrorPayload(
                code = if (qsRes.state == "unavailable") {
                    ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue
                } else {
                    ToolErrorCode.TARGET_NOT_FOUND.wireValue
                },
                message = qsRes.detail,
                retryable = false,
                remediationHint = "Swipe Quick Settings tile into active panel or use action='open_settings'.",
            ),
        )
    }

    private fun queryAndroidControlState(target: String): String {
        return when (target) {
            "wifi" -> runCatching {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                if (wm?.isWifiEnabled == true) "on" else "off"
            }.getOrDefault("unknown")
            "bluetooth" -> runCatching {
                val bm = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
                val enabled = bm?.adapter?.isEnabled == true
                if (enabled) "on" else "off"
            }.getOrDefault("unknown")
            "airplane_mode" -> runCatching {
                val air = Settings.Global.getInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0)
                if (air != 0) "on" else "off"
            }.getOrDefault("unknown")
            "battery_saver" -> runCatching {
                val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm?.isPowerSaveMode == true) "on" else "off"
            }.getOrDefault("unknown")
            "dnd" -> runCatching {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                val filter = nm?.currentInterruptionFilter ?: NotificationManager.INTERRUPTION_FILTER_ALL
                if (filter != NotificationManager.INTERRUPTION_FILTER_ALL) "on" else "off"
            }.getOrDefault("unknown")
            "location" -> runCatching {
                val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager
                if (lm?.isLocationEnabled == true) "on" else "off"
            }.getOrDefault("unknown")
            "rotation_lock" -> runCatching {
                val autoRot = Settings.System.getInt(
                    context.contentResolver,
                    Settings.System.ACCELEROMETER_ROTATION,
                    1,
                )
                if (autoRot == 0) "on" else "off"
            }.getOrDefault("unknown")
            "dark_theme" -> runCatching {
                val umm = context.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
                if (umm?.nightMode == UiModeManager.MODE_NIGHT_YES) "on" else "off"
            }.getOrDefault("unknown")
            "flashlight" -> if (torchEnabled.get()) "on" else "off"
            else -> "unknown"
        }
    }

    private fun queryActiveMediaTrack(): String? {
        if (!OmniNotificationListener.isConnected()) return null
        return runCatching {
            val msm = context.getSystemService(Context.MEDIA_SESSION_SERVICE) as? MediaSessionManager ?: return null
            val controllers = msm.getActiveSessions(ComponentName(context, OmniNotificationListener::class.java))
            val meta = controllers.firstOrNull()?.metadata ?: return null
            meta.getString(android.media.MediaMetadata.METADATA_KEY_TITLE)
        }.getOrNull()
    }

    private fun probeGatewayReachability(): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return "ConnectivityManager unavailable"
        val linkProps = cm.getLinkProperties(cm.activeNetwork) ?: return "no_active_network"
        val gateway = linkProps.routes.firstOrNull { it.isDefaultRoute && it.gateway != null }?.gateway
            ?: return "no_default_gateway"
        val reachable = runCatching { gateway.isReachable(1000) }.getOrDefault(false)
        return "gateway=${gateway.hostAddress}, reachable=$reachable"
    }

    private fun refreshWeatherAndHeadlines(): Boolean {
        val weatherUrl = "https://api.open-meteo.com/v1/forecast?latitude=37.7749&longitude=-122.4194&current_weather=true"
        val newsFeedUrl = "https://feeds.bbci.co.uk/news/world/rss.xml"
        val safeClient = httpClient.newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .dns(
                object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> {
                        val addrs = Dns.SYSTEM.lookup(hostname)
                        val safe = addrs.filter { !isUnsafeNetworkAddress(it) }
                        if (safe.isEmpty() || safe.size != addrs.size) {
                            throw java.net.UnknownHostException("Blocked non-public DNS address for $hostname")
                        }
                        return safe
                    }
                },
            )
            .build()

        var anySuccess = false
        runCatching {
            if (isSafeExternalHttpsUrl(weatherUrl)) {
                val req = Request.Builder().url(weatherUrl).get().build()
                safeClient.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val body = resp.body?.string().orEmpty()
                        val (quarantined, _) = TextQuarantineSanitizer.quarantine("weather:open-meteo", body, maxChars = 512)
                        cachedWeatherSummary = quarantined
                        anySuccess = true
                    }
                }
            }
        }
        runCatching {
            if (isSafeExternalHttpsUrl(newsFeedUrl)) {
                val req = Request.Builder().url(newsFeedUrl).get().build()
                safeClient.newCall(req).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val xmlText = resp.body?.string().orEmpty()
                        val parsed = parseSafeRssItems(xmlText, category = "world", limit = 15)
                        if (parsed.isNotEmpty()) {
                            cachedNewsItems = parsed
                            anySuccess = true
                        }
                    }
                }
            }
        }
        return anySuccess
    }

    private fun parseSafeRssItems(xmlText: String, category: String, limit: Int): List<JsonObject> {
        if (xmlText.isBlank()) return emptyList()
        if (xmlText.contains("<!DOCTYPE", ignoreCase = true) || xmlText.contains("<!ENTITY", ignoreCase = true)) {
            return emptyList()
        }
        val factory = XmlPullParserFactory.newInstance().apply {
            isNamespaceAware = false
            runCatching { setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false) }
            runCatching { setFeature(XmlPullParser.FEATURE_VALIDATION, false) }
        }
        val parser = factory.newPullParser()
        parser.setInput(StringReader(xmlText))
        val items = ArrayList<JsonObject>()
        var insideItem = false
        var currentTag: String? = null
        var itemTitle = ""
        var itemLink = ""
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT && items.size < limit) {
            when (event) {
                XmlPullParser.START_TAG -> {
                    currentTag = parser.name?.lowercase()
                    if (currentTag == "item" || currentTag == "entry") {
                        insideItem = true
                        itemTitle = ""
                        itemLink = ""
                    }
                }
                XmlPullParser.TEXT -> {
                    if (insideItem) {
                        val text = parser.text.orEmpty().trim()
                        when (currentTag) {
                            "title" -> if (text.isNotEmpty()) itemTitle = text
                            "link" -> if (text.isNotEmpty()) itemLink = text
                        }
                    }
                }
                XmlPullParser.END_TAG -> {
                    val endName = parser.name?.lowercase()
                    if (insideItem && (endName == "item" || endName == "entry")) {
                        if (itemTitle.isNotBlank()) {
                            val (quarantinedTitle, _) = TextQuarantineSanitizer.quarantine(
                                source = "rss:$category",
                                rawText = itemTitle,
                                maxChars = 240,
                            )
                            items.add(
                                buildJsonObject {
                                    put("title", quarantinedTitle)
                                    put("category", category)
                                    put("url", TextQuarantineSanitizer.stripControlAndAnsi(itemLink).take(300))
                                },
                            )
                        }
                        insideItem = false
                    }
                    currentTag = null
                }
            }
            event = parser.next()
        }
        return items
    }

    private fun isUnsafeNetworkAddress(addr: InetAddress): Boolean {
        val raw = addr.address
        val isIpv6Ula = raw.size == 16 && (raw[0].toInt() and 0xfe) == 0xfc
        return addr.isAnyLocalAddress ||
            addr.isLoopbackAddress ||
            addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress ||
            addr.isMulticastAddress ||
            isIpv6Ula
    }

    private fun isSafeExternalHttpsUrl(url: String): Boolean {
        val uri = runCatching { URI.create(url) }.getOrNull() ?: return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        val host = uri.host ?: return false
        val addrs = runCatching { InetAddress.getAllByName(host).toList() }.getOrNull() ?: return false
        return addrs.isNotEmpty() && addrs.none { isUnsafeNetworkAddress(it) }
    }

    private fun resolveAndroidScopeDir(scope: String): java.io.File {
        return when (scope) {
            "documents" -> context.getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS) ?: context.filesDir
            "downloads" -> context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir
            "music" -> context.getExternalFilesDir(Environment.DIRECTORY_MUSIC) ?: context.filesDir
            else -> context.filesDir
        }
    }

    private fun containsUnsafePathTokens(query: String): Boolean {
        if (query.contains('\u0000') || query.contains("..") || query.startsWith("\\\\") || query.contains(":")) {
            return true
        }
        return isBlockedSensitiveFile(query)
    }

    private fun isBlockedSensitiveFile(relPath: String): Boolean {
        val lower = relPath.lowercase().replace('\\', '/')
        val fileName = lower.substringAfterLast('/')
        val blockedParts = listOf(".ssh", ".aws", ".gnupg", "cookies", "login data", "web data", ".env")
        val blockedNames = setOf("sam", "shadow", "ntds.dit")
        val blockedExts = listOf(".key", ".pem", ".p12")
        return blockedParts.any { lower.contains(it) } ||
            fileName in blockedNames ||
            fileName.startsWith("id_rsa") ||
            fileName.startsWith("id_ed25519") ||
            blockedExts.any { fileName.endsWith(it) }
    }

    private fun scaleDownBitmap(bitmap: Bitmap, maxDim: Int): Bitmap {
        val w = bitmap.width
        val h = bitmap.height
        val longest = max(w, h)
        if (longest <= maxDim) return bitmap
        val ratio = maxDim.toFloat() / longest.toFloat()
        val targetW = (w * ratio).roundToInt().coerceAtLeast(1)
        val targetH = (h * ratio).roundToInt().coerceAtLeast(1)
        return Bitmap.createScaledBitmap(bitmap, targetW, targetH, true)
    }

    private fun permissionRequiredOutcome(msg: String, hint: String): BridgeExecutionOutcome {
        return BridgeExecutionOutcome(
            ok = false,
            securityTier = SecurityTier.TIER_1,
            error = ToolErrorPayload(
                code = ToolErrorCode.PERMISSION_REQUIRED.wireValue,
                message = msg,
                retryable = false,
                remediationHint = hint,
            ),
        )
    }

    private fun privacyRedactedOutcome(msg: String): BridgeExecutionOutcome {
        return BridgeExecutionOutcome(
            ok = false,
            securityTier = SecurityTier.TIER_3,
            error = ToolErrorPayload(
                code = ToolErrorCode.PRIVACY_REDACTED.wireValue,
                message = msg,
                retryable = false,
            ),
        )
    }

    private fun validationErrorOutcome(msg: String): BridgeExecutionOutcome {
        return BridgeExecutionOutcome(
            ok = false,
            securityTier = SecurityTier.TIER_1,
            error = ToolErrorPayload(
                code = ToolErrorCode.VALIDATION_ERROR.wireValue,
                message = msg,
                retryable = false,
            ),
        )
    }

    private fun internalErrorOutcome(msg: String): BridgeExecutionOutcome {
        return BridgeExecutionOutcome(
            ok = false,
            securityTier = SecurityTier.TIER_1,
            error = ToolErrorPayload(
                code = ToolErrorCode.INTERNAL_ERROR.wireValue,
                message = msg,
                retryable = false,
            ),
        )
    }

    private fun timeoutOutcome(msg: String): BridgeExecutionOutcome {
        return BridgeExecutionOutcome(
            ok = false,
            securityTier = SecurityTier.TIER_1,
            error = ToolErrorPayload(
                code = ToolErrorCode.TIMEOUT.wireValue,
                message = msg,
                retryable = true,
            ),
        )
    }

    companion object {
        private const val BRIEFING_TTL_MS: Long = 15 * 60 * 1000L
        private const val SCREEN_CAPTURE_MIN_INTERVAL_MS: Long = 1000L
    }
}

class ToolRegistry(
    private val bridge: AndroidPlatformBridge,
    private val nonceManager: AndroidNonceManager = AndroidNonceManager(),
    private val hubSharedSecretProvider: () -> String? = { null },
) {
    private val json = Json {
        encodeDefaults = true
    }

    @Volatile
    private var runtimeHubSharedSecret: String? = null

    fun updateHubSharedSecret(secret: String?) {
        runtimeHubSharedSecret = secret?.trim()?.takeIf { it.isNotEmpty() }
    }

    private fun verifyConfirmationNonce(nonce: String, toolName: String, args: JsonObject): Boolean {
        if (nonce.startsWith("hubv1.")) {
            val secret = runtimeHubSharedSecret ?: hubSharedSecretProvider()?.takeIf { it.isNotBlank() }
            return nonceManager.verifyPairedGrant(nonce, toolName, args, secret)
        }
        return nonceManager.consume(nonce, toolName, args)
    }

    fun getToolSpec(name: String): ToolSpec? = SPEC_MAP[name]

    fun encodeEnvelope(envelope: ToolResultEnvelope): String = json.encodeToString(envelope)

    fun toolsListPayload(): JsonObject {
        val toolsArray = buildJsonArray {
            for (spec in TOOL_SPECS) {
                add(
                    buildJsonObject {
                        put("name", spec.name)
                        put("description", spec.description)
                        put("securityTier", spec.securityTier.wireValue)
                        put("nonBlocking", spec.nonBlocking)
                        put("defaultScheduling", spec.defaultScheduling.wireValue)
                        put("timeoutMs", spec.timeoutMs)
                        put("idempotent", spec.idempotent)
                        put(
                            "inputSchema",
                            buildJsonObject {
                                put("type", "object")
                                put("additionalProperties", false)
                                put(
                                    "required",
                                    buildJsonArray {
                                        spec.params.filter { it.required }.forEach { add(JsonPrimitive(it.name)) }
                                    },
                                )
                                put(
                                    "properties",
                                    buildJsonObject {
                                        for (p in spec.params) {
                                            put(
                                                p.name,
                                                buildJsonObject {
                                                    if (p.nullable) {
                                                        put(
                                                            "type",
                                                            buildJsonArray {
                                                                add(JsonPrimitive(p.jsonType))
                                                                add(JsonPrimitive("null"))
                                                            },
                                                        )
                                                    } else {
                                                        put("type", p.jsonType)
                                                    }
                                                    if (p.enumValues.isNotEmpty()) {
                                                        put(
                                                            "enum",
                                                            buildJsonArray {
                                                                p.enumValues.forEach { add(JsonPrimitive(it)) }
                                                                if (p.nullable) add(JsonNull)
                                                            },
                                                        )
                                                    }
                                                },
                                            )
                                        }
                                    },
                                )
                            },
                        )
                    },
                )
            }
        }
        return buildJsonObject { put("tools", toolsArray) }
    }

    fun dispatch(toolName: String, arguments: JsonObject): ToolResultEnvelope {
        val startNs = System.nanoTime()
        val effectiveArguments = if (
            toolName == "clipboard.manage"
            && (arguments["text"] as? JsonPrimitive)?.isString == true
        ) {
            buildJsonObject {
                for ((k, v) in arguments) {
                    if (k == "text" && v is JsonPrimitive && v.isString) {
                        put(k, unwrapUntrustedClipboardText(v.content))
                    } else {
                        put(k, v)
                    }
                }
            }
        } else {
            arguments
        }
        val spec = SPEC_MAP[toolName]
            ?: return ToolResultEnvelope(
                ok = false,
                toolName = toolName,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = SecurityTier.TIER_1.wireValue,
                scheduling = SchedulingPolicy.WHEN_IDLE.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = "Unknown universal MCP tool: $toolName",
                    retryable = false,
                ),
            )

        if (spec.name == "app.launch" && PrivacyGuard.isTier3ElevatedApp(strOrNull(effectiveArguments, "appIdentifier").orEmpty())) {
            return ToolResultEnvelope(
                ok = false,
                toolName = spec.name,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = SecurityTier.TIER_3.wireValue,
                scheduling = spec.defaultScheduling.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Blocked elevated or credential-access app launch.",
                    retryable = false,
                ),
            )
        }

        val validationError = validateArguments(spec, effectiveArguments)
        if (validationError != null) {
            val errCode = if (toolName == "shell.safe_run" && effectiveArguments.containsKey("commandId")) {
                ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue
            } else {
                ToolErrorCode.VALIDATION_ERROR.wireValue
            }
            return ToolResultEnvelope(
                ok = false,
                toolName = spec.name,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = if (errCode == ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue) {
                    SecurityTier.TIER_3.wireValue
                } else {
                    spec.securityTier.wireValue
                },
                scheduling = spec.defaultScheduling.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = ToolErrorPayload(
                    code = errCode,
                    message = validationError,
                    retryable = false,
                ),
            )
        }

        if (spec.name == "ui.click") {
            return dispatchUiClick(spec, effectiveArguments, startNs)
        }

        val nonce = strOrNull(effectiveArguments, "confirmationNonce")
        val tier2Reason = checkTier2Gate(spec.name, effectiveArguments)
        if (tier2Reason != null) {
            if (nonce.isNullOrBlank()) {
                val challenge = nonceManager.issue(spec.name, effectiveArguments, tier2Reason)
                return ToolResultEnvelope(
                    ok = false,
                    toolName = spec.name,
                    platform = OsPlatform.ANDROID.wireValue,
                    securityTier = SecurityTier.TIER_2.wireValue,
                    scheduling = SchedulingPolicy.INTERRUPT.wireValue,
                    latencyMs = elapsedMs(startNs),
                    quarantined = false,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_2_REQUIRED.wireValue,
                        message = tier2Reason,
                        retryable = true,
                        remediationHint = "Speak voice confirmation within 15 seconds to supply confirmationNonce.",
                    ),
                    confirmationChallenge = challenge,
                )
            }
            if (!verifyConfirmationNonce(nonce, spec.name, effectiveArguments)) {
                return ToolResultEnvelope(
                    ok = false,
                    toolName = spec.name,
                    platform = OsPlatform.ANDROID.wireValue,
                    securityTier = SecurityTier.TIER_2.wireValue,
                    scheduling = spec.defaultScheduling.wireValue,
                    latencyMs = elapsedMs(startNs),
                    quarantined = false,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.NONCE_INVALID_OR_EXPIRED.wireValue,
                        message = "Confirmation nonce is invalid, expired, already consumed, or mismatched.",
                        retryable = true,
                    ),
                )
            }
        }

        val outcome = executeBridge(spec.name, effectiveArguments)
        if (outcome.requiresNonceSummary != null) {
            val challenge = nonceManager.issue(spec.name, effectiveArguments, outcome.requiresNonceSummary)
            return ToolResultEnvelope(
                ok = false,
                toolName = spec.name,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = SecurityTier.TIER_2.wireValue,
                scheduling = SchedulingPolicy.INTERRUPT.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_2_REQUIRED.wireValue,
                    message = outcome.requiresNonceSummary,
                    retryable = true,
                ),
                confirmationChallenge = challenge,
            )
        }

        return ToolResultEnvelope(
            ok = outcome.ok,
            toolName = spec.name,
            platform = OsPlatform.ANDROID.wireValue,
            securityTier = outcome.securityTier.wireValue,
            scheduling = spec.defaultScheduling.wireValue,
            latencyMs = elapsedMs(startNs),
            quarantined = outcome.quarantined,
            data = outcome.data,
            error = outcome.error,
        )
    }

    private fun dispatchUiClick(
        spec: ToolSpec,
        arguments: JsonObject,
        startNs: Long,
    ): ToolResultEnvelope {
        val nodeId = strOrNull(arguments, "nodeId")
        val labelQuery = strOrNull(arguments, "labelQuery")
        val coordinates = intListOrNull(arguments, "coordinates")
        val clickType = strOrNull(arguments, "clickType") ?: "single"
        val nonce = strOrNull(arguments, "confirmationNonce")

        if (PrivacyGuard.isTier3ClickLabel(labelQuery)) {
            return ToolResultEnvelope(
                ok = false,
                toolName = spec.name,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = SecurityTier.TIER_3.wireValue,
                scheduling = spec.defaultScheduling.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Blocked Tier-3 financial/UAC click target '$labelQuery'.",
                    retryable = false,
                ),
            )
        }

        val resolution = bridge.resolveUiClick(nodeId, labelQuery, coordinates)
        if (!resolution.ok || resolution.resolvedTarget == null) {
            return ToolResultEnvelope(
                ok = false,
                toolName = spec.name,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = resolution.securityTier.wireValue,
                scheduling = spec.defaultScheduling.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = resolution.error ?: ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = "No matching UI element or coordinates resolved.",
                    retryable = false,
                ),
            )
        }

        val resolvedLabel = resolution.resolvedLabel
        if (PrivacyGuard.isTier3ClickLabel(resolvedLabel)) {
            return ToolResultEnvelope(
                ok = false,
                toolName = spec.name,
                platform = OsPlatform.ANDROID.wireValue,
                securityTier = SecurityTier.TIER_3.wireValue,
                scheduling = spec.defaultScheduling.wireValue,
                latencyMs = elapsedMs(startNs),
                quarantined = false,
                error = ToolErrorPayload(
                    code = ToolErrorCode.POLICY_TIER_3_BLOCKED.wireValue,
                    message = "Blocked Tier-3 financial/UAC click target '$resolvedLabel'.",
                    retryable = false,
                ),
            )
        }

        var effectiveTier = SecurityTier.TIER_1
        if (PrivacyGuard.isTier2ClickLabel(labelQuery) || PrivacyGuard.isTier2ClickLabel(resolvedLabel)) {
            effectiveTier = SecurityTier.TIER_2
            val displayLabel = resolvedLabel ?: labelQuery ?: "target"
            val summary = if (resolution.windowTitle.isNotBlank()) {
                "Confirm clicking sensitive UI control '$displayLabel' in ${resolution.windowTitle}?"
            } else {
                "Confirm clicking sensitive UI control '$displayLabel'?"
            }
            if (nonce.isNullOrBlank()) {
                val challenge = nonceManager.issue(spec.name, arguments, summary)
                return ToolResultEnvelope(
                    ok = false,
                    toolName = spec.name,
                    platform = OsPlatform.ANDROID.wireValue,
                    securityTier = SecurityTier.TIER_2.wireValue,
                    scheduling = SchedulingPolicy.INTERRUPT.wireValue,
                    latencyMs = elapsedMs(startNs),
                    quarantined = false,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.POLICY_TIER_2_REQUIRED.wireValue,
                        message = summary,
                        retryable = true,
                        remediationHint = "Speak voice confirmation within 15 seconds to supply confirmationNonce.",
                    ),
                    confirmationChallenge = challenge,
                )
            }
            if (!verifyConfirmationNonce(nonce, spec.name, arguments)) {
                return ToolResultEnvelope(
                    ok = false,
                    toolName = spec.name,
                    platform = OsPlatform.ANDROID.wireValue,
                    securityTier = SecurityTier.TIER_2.wireValue,
                    scheduling = spec.defaultScheduling.wireValue,
                    latencyMs = elapsedMs(startNs),
                    quarantined = false,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.NONCE_INVALID_OR_EXPIRED.wireValue,
                        message = "Confirmation nonce is invalid, expired, already consumed, or mismatched.",
                        retryable = true,
                    ),
                )
            }
        }

        val outcome = bridge.performUiClick(resolution.resolvedTarget, clickType)
        return ToolResultEnvelope(
            ok = outcome.ok,
            toolName = spec.name,
            platform = OsPlatform.ANDROID.wireValue,
            securityTier = effectiveTier.wireValue,
            scheduling = spec.defaultScheduling.wireValue,
            latencyMs = elapsedMs(startNs),
            quarantined = outcome.quarantined,
            data = outcome.data,
            error = outcome.error,
        )
    }

    private fun checkTier2Gate(toolName: String, args: JsonObject): String? {
        return when (toolName) {
            "system.power" -> {
                val action = strOrNull(args, "action")
                if (action == "restart" || action == "shutdown") {
                    "Tier-2 confirmation required before device $action."
                } else {
                    null
                }
            }
            "clipboard.manage" -> {
                val action = strOrNull(args, "action")
                if (action == "write" || action == "clear") {
                    "Tier-2 confirmation required before clipboard $action."
                } else {
                    null
                }
            }
            "app.focus" -> {
                val action = strOrNull(args, "action")
                if (action == "close") {
                    "Tier-2 confirmation required before closing '${strOrNull(args, "targetQuery")}'."
                } else {
                    null
                }
            }
            "input.dictate" -> {
                val pressEnter = boolOrDefault(args, "pressEnter", false)
                val txt = strOrNull(args, "text").orEmpty()
                if (pressEnter || txt.contains('\n') || txt.contains('\r')) {
                    "Tier-2 confirmation required before dictating with Enter/Send."
                } else {
                    null
                }
            }
            "input.shortcut" -> {
                val action = strOrNull(args, "action")
                if (action == "enter") {
                    "Tier-2 confirmation required before pressing Enter/Return key."
                } else if (action == "delete_selection") {
                    "Tier-2 confirmation required before deleting current selection."
                } else {
                    null
                }
            }
            "screen.find_text" -> {
                val click = boolOrDefault(args, "click", false)
                val q = strOrNull(args, "query")
                if (click && PrivacyGuard.isTier2ClickLabel(q)) {
                    "Tier-2 confirmation required before clicking matched screen text '$q'."
                } else {
                    null
                }
            }
            "system.control_center" -> {
                val t = strOrNull(args, "target").orEmpty()
                val act = strOrNull(args, "action") ?: "status"
                when {
                    act == "status" || act == "open_settings" -> null
                    t == "airplane_mode" && (act == "on" || act == "toggle") ->
                        "Turn Airplane Mode ON (disconnects Wi-Fi, Bluetooth, and active voice stream)?"
                    t == "hotspot" && (act == "on" || act == "toggle") ->
                        "Turn Mobile Hotspot ON?"
                    t in setOf("wifi", "bluetooth", "mobile_data", "location") && (act == "off" || act == "toggle") ->
                        "Turn off or toggle $t (may disrupt connectivity or sensors)?"
                    else -> null
                }
            }
            else -> null
        }
    }

    private fun executeBridge(toolName: String, args: JsonObject): BridgeExecutionOutcome {
        return when (toolName) {
            "app.launch" -> bridge.appLaunch(
                appIdentifier = strOrNull(args, "appIdentifier").orEmpty(),
                launchArgs = strList(args, "launchArgs"),
                focusAfterLaunch = boolOrDefault(args, "focusAfterLaunch", true),
            )
            "app.focus" -> bridge.appFocus(
                targetQuery = strOrNull(args, "targetQuery").orEmpty(),
                action = strOrNull(args, "action").orEmpty(),
            )
            "system.media" -> bridge.systemMedia(
                command = strOrNull(args, "command").orEmpty(),
                targetPlayer = strOrNull(args, "targetPlayer"),
            )
            "system.power" -> bridge.systemPower(
                action = strOrNull(args, "action").orEmpty(),
            )
            "system.volume_brightness" -> bridge.systemVolumeBrightness(
                target = strOrNull(args, "target").orEmpty(),
                mode = strOrNull(args, "mode").orEmpty(),
                value = intOrNull(args, "value"),
                displayIndex = intOrNull(args, "displayIndex") ?: 0,
            )
            "ui.inspect" -> bridge.uiInspect(
                maxDepth = intOrNull(args, "maxDepth") ?: 4,
                maxNodes = intOrNull(args, "maxNodes") ?: 60,
                roleFilter = strOrNull(args, "roleFilter"),
            )
            "clipboard.manage" -> bridge.clipboardManage(
                action = strOrNull(args, "action").orEmpty(),
                text = strOrNull(args, "text"),
            )
            "notifications.read" -> bridge.notificationsRead(
                limit = intOrNull(args, "limit") ?: 15,
                appFilter = strOrNull(args, "appFilter"),
                includeSilent = boolOrDefault(args, "includeSilent", false),
            )
            "notifications.triage" -> bridge.notificationsTriage(
                mode = strOrNull(args, "mode").orEmpty(),
                focusOverride = strOrNull(args, "focusOverride"),
                ackIds = strList(args, "ackIds"),
            )
            "news.briefing" -> bridge.newsBriefing(
                category = strOrNull(args, "category") ?: "all",
                maxItems = intOrNull(args, "maxItems") ?: 5,
                forceRefresh = boolOrDefault(args, "forceRefresh", false),
            )
            "file.search" -> bridge.fileSearch(
                query = strOrNull(args, "query").orEmpty(),
                scope = strOrNull(args, "scope") ?: "documents",
                maxResults = intOrNull(args, "maxResults") ?: 10,
            )
            "screen.capture_safe" -> bridge.screenCaptureSafe(
                reason = strOrNull(args, "reason") ?: "accessibility_target_unresolved",
                maxDimensionPx = intOrNull(args, "maxDimensionPx") ?: 1024,
                jpegQuality = intOrNull(args, "jpegQuality") ?: 85,
            )
            "shell.safe_run" -> bridge.shellSafeRun(
                commandId = strOrNull(args, "commandId").orEmpty(),
            )
            "browser.control" -> bridge.browserControl(
                action = strOrNull(args, "action").orEmpty(),
                query = strOrNull(args, "query"),
                url = strOrNull(args, "url"),
                youtubeCommand = strOrNull(args, "youtubeCommand"),
                tabDirection = strOrNull(args, "tabDirection"),
                tabIndex = intOrNull(args, "tabIndex"),
                tabQuery = strOrNull(args, "tabQuery"),
                browser = strOrNull(args, "browser"),
                autoplay = boolOrDefault(args, "autoplay", true),
            )
            "input.dictate" -> bridge.inputDictate(
                text = strOrNull(args, "text").orEmpty(),
                pressEnter = boolOrDefault(args, "pressEnter", false),
                targetAppHint = strOrNull(args, "targetAppHint"),
            )
            "input.shortcut" -> bridge.inputShortcut(
                action = strOrNull(args, "action").orEmpty(),
                repeat = intOrNull(args, "repeat") ?: 1,
                targetAppHint = strOrNull(args, "targetAppHint"),
            )
            "input.scroll" -> bridge.inputScroll(
                direction = strOrNull(args, "direction").orEmpty(),
                amount = intOrNull(args, "amount") ?: 5,
                coordinates = intListOrNull(args, "coordinates"),
                targetAppHint = strOrNull(args, "targetAppHint"),
            )
            "screen.find_text" -> bridge.screenFindText(
                query = strOrNull(args, "query").orEmpty(),
                click = boolOrDefault(args, "click", false),
                clickType = strOrNull(args, "clickType") ?: "single",
                occurrence = intOrNull(args, "occurrence") ?: 1,
                matchCase = boolOrDefault(args, "matchCase", false),
                targetAppHint = strOrNull(args, "targetAppHint"),
                confirmationNonce = strOrNull(args, "confirmationNonce"),
            )
            "ui.search" -> bridge.uiSearch(
                query = strOrNull(args, "query").orEmpty(),
                submit = boolOrDefault(args, "submit", true),
                mode = strOrNull(args, "mode") ?: "auto",
                targetAppHint = strOrNull(args, "targetAppHint"),
            )
            "system.control_center" -> bridge.systemControlCenter(
                target = strOrNull(args, "target").orEmpty(),
                action = strOrNull(args, "action") ?: "status",
                confirmationNonce = strOrNull(args, "confirmationNonce"),
            )
            else -> BridgeExecutionOutcome(
                ok = false,
                securityTier = SecurityTier.TIER_1,
                error = ToolErrorPayload(
                    code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                    message = "Unknown tool: $toolName",
                    retryable = false,
                ),
            )
        }
    }

    private fun validateArguments(spec: ToolSpec, args: JsonObject): String? {
        val allowed = spec.params.associateBy { it.name }
        for (key in args.keys) {
            if (key !in allowed) {
                return "Unexpected parameter '$key' for ${spec.name} (additionalProperties=false)"
            }
        }
        for (param in spec.params) {
            val value = args[param.name]
            if (param.required && (value == null || value is JsonNull)) {
                return "Missing required parameter '${param.name}' for ${spec.name}"
            }
            if (value == null || value is JsonNull) continue
            when (param.jsonType) {
                "string" -> {
                    val prim = value as? JsonPrimitive
                    if (prim == null || !prim.isString) {
                        return "Parameter '${param.name}' must be a string"
                    }
                    val text = prim.content
                    param.minLength?.let { minLen ->
                        if (text.length < minLen) {
                            return "Parameter '${param.name}' must have length >= $minLen"
                        }
                    }
                    param.maxLength?.let { maxLen ->
                        if (text.length > maxLen) {
                            return "Parameter '${param.name}' must have length <= $maxLen"
                        }
                    }
                }
                "integer" -> {
                    val prim = value as? JsonPrimitive
                    val intVal = if (prim != null && !prim.isString) prim.intOrNull else null
                    if (intVal == null) {
                        return "Parameter '${param.name}' must be an integer"
                    }
                    val dVal = intVal.toDouble()
                    param.minimum?.let { minVal ->
                        if (dVal < minVal) {
                            return "Parameter '${param.name}' must be >= $minVal"
                        }
                    }
                    param.maximum?.let { maxVal ->
                        if (dVal > maxVal) {
                            return "Parameter '${param.name}' must be <= $maxVal"
                        }
                    }
                }
                "boolean" -> {
                    val prim = value as? JsonPrimitive
                    if (prim == null || prim.isString || prim.booleanOrNull == null) {
                        return "Parameter '${param.name}' must be a boolean"
                    }
                }
                "array" -> {
                    val arr = value as? JsonArray
                        ?: return "Parameter '${param.name}' must be an array"
                    param.minItems?.let { minCnt ->
                        if (arr.size < minCnt) {
                            return "Parameter '${param.name}' must have >= $minCnt items"
                        }
                    }
                    param.maxItems?.let { maxCnt ->
                        if (arr.size > maxCnt) {
                            return "Parameter '${param.name}' must have <= $maxCnt items"
                        }
                    }
                }
            }
            if (param.enumValues.isNotEmpty()) {
                val prim = value as? JsonPrimitive
                if (prim == null || !prim.isString || prim.content !in param.enumValues) {
                    return "Invalid value for '${param.name}'; expected one of ${param.enumValues}"
                }
            }
        }
        return null
    }

    private fun strOrNull(obj: JsonObject, key: String): String? {
        val el = obj[key] ?: return null
        if (el is JsonNull) return null
        return el.jsonPrimitive.content
    }

    private fun intOrNull(obj: JsonObject, key: String): Int? {
        val el = obj[key] ?: return null
        if (el is JsonNull) return null
        return el.jsonPrimitive.intOrNull
    }

    private fun boolOrDefault(obj: JsonObject, key: String, default: Boolean): Boolean {
        val el = obj[key] ?: return default
        if (el is JsonNull) return default
        return el.jsonPrimitive.booleanOrNull ?: default
    }

    private fun strList(obj: JsonObject, key: String): List<String> {
        val el = obj[key] ?: return emptyList()
        if (el is JsonNull) return emptyList()
        return el.jsonArray.map { it.jsonPrimitive.content }
    }

    private fun intListOrNull(obj: JsonObject, key: String): List<Int>? {
        val el = obj[key] ?: return null
        if (el is JsonNull) return null
        return el.jsonArray.mapNotNull { it.jsonPrimitive.intOrNull }
    }

    private fun elapsedMs(startNs: Long): Double = (System.nanoTime() - startNs) / 1_000_000.0

    companion object {
        val TOOL_SPECS: List<ToolSpec> = listOf(
            ToolSpec(
                name = "app.launch",
                description = "Launch an allowlisted desktop or mobile application by canonical app ID or executable/package alias.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 5000,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "appIdentifier", jsonType = "string", required = true),
                    ToolParamSpec(name = "launchArgs", jsonType = "array", required = false),
                    ToolParamSpec(name = "focusAfterLaunch", jsonType = "boolean", required = false),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("launched", "appIdentifier", "pidOrPackage", "windowTitle"),
                outputFields = listOf("launched", "appIdentifier", "pidOrPackage", "windowTitle"),
            ),
            ToolSpec(
                name = "app.focus",
                description = "Focus, minimize, maximize, or request graceful close of an existing application window.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 3000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "targetQuery",
                        jsonType = "string",
                        required = true,
                        minLength = 1,
                        maxLength = 256,
                    ),
                    ToolParamSpec(
                        name = "action",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("focus", "minimize", "maximize", "close"),
                    ),
                    ToolParamSpec(
                        name = "confirmationNonce",
                        jsonType = "string",
                        required = false,
                        nullable = true,
                        minLength = 8,
                        maxLength = 128,
                    ),
                ),
                requiredOutputFields = listOf("applied", "action", "matchedWindowTitle", "matchedProcess"),
                outputFields = listOf("applied", "action", "matchedWindowTitle", "matchedProcess"),
            ),
            ToolSpec(
                name = "system.media",
                description = "Control active OS media playback sessions (play, pause, toggle, next, previous, stop).",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.SILENT,
                timeoutMs = 1500,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "command",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("play", "pause", "toggle", "next", "previous", "stop"),
                    ),
                    ToolParamSpec(name = "targetPlayer", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("executed", "command", "activeTrack"),
                outputFields = listOf("executed", "command", "activeTrack"),
            ),
            ToolSpec(
                name = "system.power",
                description = "Query power/battery state or perform safe OS power transitions (lock, sleep, display_off, restart, shutdown).",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 3000,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "action",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("status", "lock", "sleep", "display_off", "restart", "shutdown"),
                    ),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("executed", "action", "batteryPercent", "onAcPower"),
                outputFields = listOf("executed", "action", "batteryPercent", "onAcPower"),
            ),
            ToolSpec(
                name = "system.volume_brightness",
                description = "Read or adjust system master volume, mute state, or primary display brightness.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.SILENT,
                timeoutMs = 2000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "target",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("volume", "brightness", "both"),
                    ),
                    ToolParamSpec(
                        name = "mode",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("get", "set", "delta", "mute", "unmute"),
                    ),
                    ToolParamSpec(name = "value", jsonType = "integer", required = false, nullable = true),
                    ToolParamSpec(name = "displayIndex", jsonType = "integer", required = false),
                ),
                requiredOutputFields = listOf("volumePercent", "muted", "brightnessPercent"),
                outputFields = listOf("volumePercent", "muted", "brightnessPercent"),
            ),
            ToolSpec(
                name = "ui.inspect",
                description = "Inspect ONLY the active window's visible accessibility UI tree (UIA/AccessibilityService/AXUIElement/AT-SPI) with privacy redaction; cannot inspect browser DevTools console errors, JavaScript memory, network payloads, or unexported/on-disk files.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 3000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "maxDepth", jsonType = "integer", required = false),
                    ToolParamSpec(name = "maxNodes", jsonType = "integer", required = false),
                    ToolParamSpec(name = "roleFilter", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("windowTitle", "processName", "elements"),
                outputFields = listOf("windowTitle", "processName", "elements"),
            ),
            ToolSpec(
                name = "ui.click",
                description = "Invoke or click an accessibility UI element (or fallback coordinate) with Tier-2 safeguard for submit/send/purchase targets.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 3000,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "nodeId", jsonType = "string", required = false, nullable = true, maxLength = 256),
                    ToolParamSpec(name = "labelQuery", jsonType = "string", required = false, nullable = true, maxLength = 256),
                    ToolParamSpec(name = "coordinates", jsonType = "array", required = false, nullable = true, minItems = 2, maxItems = 2),
                    ToolParamSpec(
                        name = "clickType",
                        jsonType = "string",
                        required = false,
                        enumValues = listOf("single", "double", "right"),
                    ),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true, minLength = 8, maxLength = 128),
                ),
                requiredOutputFields = listOf("clicked", "resolvedLabel", "methodUsed"),
                outputFields = listOf("clicked", "resolvedLabel", "methodUsed"),
            ),
            ToolSpec(
                name = "clipboard.manage",
                description = "Read quarantined clipboard text or write/clear clipboard contents safely.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 1500,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "action",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("read", "write", "clear"),
                    ),
                    ToolParamSpec(name = "text", jsonType = "string", required = false, nullable = true),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("action", "quarantinedContent", "truncated"),
                outputFields = listOf("action", "quarantinedContent", "truncated"),
            ),
            ToolSpec(
                name = "notifications.read",
                description = "Read recent quarantined OS notifications from the active spoke listener or Action Center.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 2500,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "limit", jsonType = "integer", required = false),
                    ToolParamSpec(name = "appFilter", jsonType = "string", required = false, nullable = true),
                    ToolParamSpec(name = "includeSilent", jsonType = "boolean", required = false),
                ),
                requiredOutputFields = listOf("listenerState", "notifications"),
                outputFields = listOf("listenerState", "notifications"),
            ),
            ToolSpec(
                name = "notifications.triage",
                description = "Evaluate, deduplicate, and apply Focus Guard triage rules or acknowledge buffered digest notifications.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.SILENT,
                timeoutMs = 2000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "mode",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("get_digest", "ack_digest", "set_focus_override"),
                    ),
                    ToolParamSpec(
                        name = "focusOverride",
                        jsonType = "string",
                        required = false,
                        nullable = true,
                        enumValues = listOf("auto", "dnd", "allow_all"),
                    ),
                    ToolParamSpec(name = "ackIds", jsonType = "array", required = false),
                ),
                requiredOutputFields = listOf("focusModeActive", "focusReason", "criticalCount", "digestCount", "items"),
                outputFields = listOf("focusModeActive", "focusReason", "criticalCount", "digestCount", "items"),
            ),
            ToolSpec(
                name = "news.briefing",
                description = "Fetch zero-lag SQLite-cached RSS/Atom news briefings and Open-Meteo weather updates (quarantined).",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 3000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "category",
                        jsonType = "string",
                        required = false,
                        enumValues = listOf("all", "tech", "world", "sports", "weather"),
                    ),
                    ToolParamSpec(name = "maxItems", jsonType = "integer", required = false),
                    ToolParamSpec(name = "forceRefresh", jsonType = "boolean", required = false),
                ),
                requiredOutputFields = listOf("cacheHit", "generatedAtUtc", "weatherSummary", "items"),
                outputFields = listOf("cacheHit", "generatedAtUtc", "weatherSummary", "items"),
            ),
            ToolSpec(
                name = "file.search",
                description = "Search filenames inside strictly allowlisted user directories (canonical path-guarded, never exposes secrets/keychains).",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 4000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "query", jsonType = "string", required = true, minLength = 1, maxLength = 256),
                    ToolParamSpec(
                        name = "scope",
                        jsonType = "string",
                        required = false,
                        enumValues = listOf("documents", "downloads", "desktop", "music", "workspace"),
                    ),
                    ToolParamSpec(name = "maxResults", jsonType = "integer", required = false, minimum = 1.0, maximum = 50.0),
                ),
                requiredOutputFields = listOf("scopeRoot", "matches"),
                outputFields = listOf("scopeRoot", "matches"),
            ),
            ToolSpec(
                name = "screen.capture_safe",
                description = "On-demand visual GUI fallback capturing active window JPEG (<=1024px, <=1 FPS) ONLY after privacy redaction passes.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 2500,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "reason", jsonType = "string", required = false, maxLength = 256),
                    ToolParamSpec(name = "maxDimensionPx", jsonType = "integer", required = false, minimum = 256.0, maximum = 1024.0),
                    ToolParamSpec(name = "jpegQuality", jsonType = "integer", required = false, minimum = 40.0, maximum = 85.0),
                ),
                requiredOutputFields = listOf("captured", "mimeType", "width", "height", "windowTitle", "imageBase64"),
                outputFields = listOf("captured", "mimeType", "width", "height", "windowTitle", "imageBase64"),
            ),
            ToolSpec(
                name = "shell.safe_run",
                description = "Execute a strictly allowlisted, parameterized read-only diagnostic command without shell=True or metacharacters.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 4000,
                idempotent = true,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "commandId",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf(
                            "system_uptime",
                            "network_ping_gateway",
                            "disk_free_summary",
                            "audio_devices_list",
                            "active_processes_summary",
                        ),
                    ),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("commandId", "exitCode", "quarantinedStdout", "truncated"),
                outputFields = listOf("commandId", "exitCode", "quarantinedStdout", "truncated"),
            ),
            ToolSpec(
                name = "browser.control",
                description = "Hands-free browser and YouTube control across Brave, Chrome, Edge, and Firefox: YouTube search & direct play, player controls, tab switching, tab closing (including YouTube tabs), closed tab recovery, private windows, bookmarks, and history.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 5000,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "action",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf(
                            "youtube_search_play",
                            "youtube_control",
                            "close_tab",
                            "close_youtube_tab",
                            "reopen_closed_tab",
                            "switch_tab",
                            "new_private_window",
                            "open_bookmarks",
                            "open_history",
                        ),
                    ),
                    ToolParamSpec(name = "query", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 256),
                    ToolParamSpec(name = "url", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 512),
                    ToolParamSpec(
                        name = "youtubeCommand",
                        jsonType = "string",
                        required = false,
                        nullable = true,
                        enumValues = listOf(
                            "play_pause",
                            "fullscreen",
                            "theater",
                            "mute",
                            "captions",
                            "skip_forward",
                            "skip_backward",
                            "next_video",
                            "prev_video",
                        ),
                    ),
                    ToolParamSpec(
                        name = "tabDirection",
                        jsonType = "string",
                        required = false,
                        nullable = true,
                        enumValues = listOf("next", "prev"),
                    ),
                    ToolParamSpec(name = "tabIndex", jsonType = "integer", required = false, nullable = true, minimum = 1.0, maximum = 9.0),
                    ToolParamSpec(name = "tabQuery", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 128),
                    ToolParamSpec(
                        name = "browser",
                        jsonType = "string",
                        required = false,
                        nullable = true,
                        enumValues = listOf("brave", "chrome", "msedge", "firefox"),
                    ),
                    ToolParamSpec(name = "autoplay", jsonType = "boolean", required = false),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("executed", "action", "browser", "targetUrl", "detail"),
                outputFields = listOf("executed", "action", "browser", "targetUrl", "detail"),
            ),
            ToolSpec(
                name = "input.dictate",
                description = "Type spoken text directly into the focused non-sensitive field via Unicode keyboard input without modifying the clipboard.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 4000,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "text", jsonType = "string", required = true, minLength = 1, maxLength = 1000),
                    ToolParamSpec(name = "pressEnter", jsonType = "boolean", required = false),
                    ToolParamSpec(name = "targetAppHint", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 64),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("typed", "charCount", "pressedEnter", "foregroundProcess", "windowTitle"),
                outputFields = listOf("typed", "charCount", "pressedEnter", "foregroundProcess", "windowTitle"),
            ),
            ToolSpec(
                name = "input.shortcut",
                description = "Execute safe universal OS window, virtual desktop, navigation, or editing keyboard shortcuts (Alt+Tab, snap left/right, virtual desktops, copy/paste/undo/save, page/zoom/back/escape) across the active workspace.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 2500,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "action",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf(
                            "alt_tab",
                            "prev_window",
                            "snap_left",
                            "snap_right",
                            "maximize_window",
                            "minimize_window",
                            "show_desktop",
                            "task_view",
                            "virtual_desktop_next",
                            "virtual_desktop_prev",
                            "new_virtual_desktop",
                            "copy",
                            "paste",
                            "cut",
                            "select_all",
                            "undo",
                            "redo",
                            "find",
                            "save",
                            "escape",
                            "enter",
                            "delete_selection",
                            "page_up",
                            "page_down",
                            "home",
                            "end",
                            "back",
                            "forward",
                            "zoom_in",
                            "zoom_out",
                            "zoom_reset",
                        ),
                    ),
                    ToolParamSpec(name = "repeat", jsonType = "integer", required = false, minimum = 1.0, maximum = 5.0),
                    ToolParamSpec(name = "targetAppHint", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 64),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("executed", "action", "shortcutUsed", "foregroundProcess", "windowTitle", "repeatCount"),
                outputFields = listOf("executed", "action", "shortcutUsed", "foregroundProcess", "windowTitle", "repeatCount"),
            ),
            ToolSpec(
                name = "input.scroll",
                description = "Scroll the active window or target pane up, down, left, or right smoothly via OS wheel/pointer scroll without requiring manual mouse interaction.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.SILENT,
                timeoutMs = 2000,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "direction",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf("up", "down", "left", "right"),
                    ),
                    ToolParamSpec(name = "amount", jsonType = "integer", required = false, minimum = 1.0, maximum = 20.0),
                    ToolParamSpec(name = "coordinates", jsonType = "array", required = false, nullable = true, minItems = 2, maxItems = 2),
                    ToolParamSpec(name = "targetAppHint", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 64),
                ),
                requiredOutputFields = listOf("scrolled", "direction", "amount", "foregroundProcess", "windowTitle", "coordinatesUsed"),
                outputFields = listOf("scrolled", "direction", "amount", "foregroundProcess", "windowTitle", "coordinatesUsed"),
            ),
            ToolSpec(
                name = "screen.find_text",
                description = "Find visible words or phrases anywhere on the active screen/window via deep accessibility text and on-device OCR, returning bounding boxes and optionally clicking the matched word.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 4500,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "query", jsonType = "string", required = true, minLength = 1, maxLength = 128),
                    ToolParamSpec(name = "click", jsonType = "boolean", required = false),
                    ToolParamSpec(
                        name = "clickType",
                        jsonType = "string",
                        required = false,
                        enumValues = listOf("single", "double", "right"),
                    ),
                    ToolParamSpec(name = "occurrence", jsonType = "integer", required = false, minimum = 1.0, maximum = 10.0),
                    ToolParamSpec(name = "matchCase", jsonType = "boolean", required = false),
                    ToolParamSpec(name = "targetAppHint", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 64),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("found", "clicked", "matchCount", "selectedMatch", "matches", "foregroundProcess", "windowTitle"),
                outputFields = listOf("found", "clicked", "matchCount", "selectedMatch", "matches", "foregroundProcess", "windowTitle"),
            ),
            ToolSpec(
                name = "ui.search",
                description = "Intelligently locate the Search box or Find input inside the currently active app or webpage (via UIA/Accessibility/OCR or find hotkey), type a search query, and submit the search.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 4500,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(name = "query", jsonType = "string", required = true, minLength = 1, maxLength = 256),
                    ToolParamSpec(name = "submit", jsonType = "boolean", required = false),
                    ToolParamSpec(
                        name = "mode",
                        jsonType = "string",
                        required = false,
                        enumValues = listOf("auto", "search_box", "find_in_page"),
                    ),
                    ToolParamSpec(name = "targetAppHint", jsonType = "string", required = false, nullable = true, minLength = 1, maxLength = 64),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("searched", "submitted", "strategyUsed", "resolvedControl", "foregroundProcess", "windowTitle"),
                outputFields = listOf("searched", "submitted", "strategyUsed", "resolvedControl", "foregroundProcess", "windowTitle"),
            ),
            ToolSpec(
                name = "system.control_center",
                description = "Inspect or toggle OS Control Panel & Quick Settings (Wi-Fi, Bluetooth, Airplane Mode, Hotspot, Mobile Data, Night Light, Battery Saver, Do Not Disturb, Location, Rotation Lock, Cast, Dark Theme, Flashlight) or open the corresponding safe Settings page.",
                securityTier = SecurityTier.TIER_1,
                defaultScheduling = SchedulingPolicy.WHEN_IDLE,
                timeoutMs = 4500,
                idempotent = false,
                nonBlocking = true,
                params = listOf(
                    ToolParamSpec(
                        name = "target",
                        jsonType = "string",
                        required = true,
                        enumValues = listOf(
                            "all_status",
                            "wifi",
                            "bluetooth",
                            "airplane_mode",
                            "hotspot",
                            "mobile_data",
                            "night_light",
                            "battery_saver",
                            "dnd",
                            "location",
                            "rotation_lock",
                            "cast",
                            "dark_theme",
                            "flashlight",
                        ),
                    ),
                    ToolParamSpec(
                        name = "action",
                        jsonType = "string",
                        required = false,
                        enumValues = listOf("status", "on", "off", "toggle", "open_settings"),
                    ),
                    ToolParamSpec(name = "confirmationNonce", jsonType = "string", required = false, nullable = true),
                ),
                requiredOutputFields = listOf("executed", "changed", "alreadyInState", "target", "action", "state", "methodUsed", "detail"),
                outputFields = listOf("executed", "changed", "alreadyInState", "target", "action", "state", "methodUsed", "detail", "toggles", "settingsUriOpened"),
            ),
        )

        private val SPEC_MAP: Map<String, ToolSpec> = TOOL_SPECS.associateBy { it.name }
    }
}
