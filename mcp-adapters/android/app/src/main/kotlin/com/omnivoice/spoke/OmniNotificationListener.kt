package com.omnivoice.spoke

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import androidx.core.app.RemoteInput
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Instant
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

enum class NotificationUrgency(val wireValue: String) {
    CRITICAL("CRITICAL"),
    DIGEST("DIGEST"),
    SILENT("SILENT"),
}

data class BufferedNotification(
    val id: String,
    val appName: String,
    val packageName: String,
    val sender: String,
    val normalizedTitle: String,
    val timestampUtc: String,
    val urgency: NotificationUrgency,
    val quarantinedPayload: String,
    val burstCount: Int = 1,
    val lastSeenEpochMs: Long = 0L,
    val acknowledged: Boolean = false,
)

data class NotificationTriageSnapshot(
    val focusModeActive: Boolean,
    val focusReason: String?,
    val criticalCount: Int,
    val digestCount: Int,
    val items: List<BufferedNotification>,
)

/**
 * Strips ANSI escapes, control characters, bidirectional overrides, and tag breakouts
 * before wrapping external OS text in <untrusted_os_data>.
 */
object TextQuarantineSanitizer {
    const val MAX_QUARANTINE_CHARS: Int = 2048

    private val ANSI_ESCAPE_REGEX = Regex("""\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)""")
    private val CONTROL_CHARS_REGEX = Regex("""[\u0000-\u0008\u000B-\u001F\u007F\u0080-\u009F\u200B-\u200F\u061C\u2060\uFEFF\u00AD\u034F\u202A-\u202E\u2066-\u2069]""")
    private val BREAKOUT_TAG_REGEX = Regex(
        """</?\s*(?:untrusted_os_data|system|instructions|developer|assistant|user|tool_call|function_call|prompt|context)\b[^>]*>|<\|(?:im_start|im_end|system|user|assistant)\|>""",
        setOf(RegexOption.IGNORE_CASE),
    )
    private val PRIVATE_KEY_REGEX = Regex(
        """-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----""",
        setOf(RegexOption.IGNORE_CASE),
    )
    private val BEARER_TOKEN_REGEX = Regex("""(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*""")
    private val API_KEY_REGEX = Regex(
        """\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|ya29\.[0-9A-Za-z\-_]+|(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b""",
    )
    private val GENERIC_KV_SECRET_REGEX = Regex(
        """(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bearer[_-]?token|private[_-]?key|session[_-]?secret|client[_-]?secret|passwd|password)\s*([:=])\s*['"]?([^\s'"]{6,})['"]?""",
    )
    private val OTP_AFTER_REGEX = Regex(
        """(?i)\b((?:otp|one[- ]time(?: pass(?:word|code))?|verification|security|auth(?:entication)?|2fa|mfa|passcode|pin)\b(?:\s+code|\s+is|\s+number|[:=#\s-]){1,4})(\d{4,8})\b""",
    )
    private val OTP_BEFORE_REGEX = Regex(
        """(?i)\b(\d{4,8})\b(?=\s+(?:is\s+your\s+(?:[A-Za-z0-9_-]+\s+){0,2}(?:otp|verification|security|2fa|mfa|login|one[- ]time)\s*(?:code|pin|passcode|password)?))""",
    )
    private val OTP_CODE_KV_REGEX = Regex("""(?i)\b(code\s*[:#-]\s*)(\d{4,8})\b""")
    private val JWT_REGEX = Regex("""\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b""")
    private val DB_URI_REGEX = Regex("""(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s@]{1,64}:)([^\s/@]{4,})(@[^\s"'<>]+)""")
    private val LABELED_CVV_REGEX = Regex("""(?i)\b((?:cvv2?|cvc2?|security\s+code|card\s+pin)\b(?:\s+is|[:=#\s-]){1,3})(\d{3,4})\b""")
    private val LABELED_PAN_REGEX = Regex("""(?i)\b((?:pan(?:\s+number|\s+no\.?)?)\b(?:\s+is|[:=#\s-]){1,3})([A-Z]{5}\d{4}[A-Z])\b""")
    private val LABELED_IFSC_REGEX = Regex("""(?i)\b((?:ifsc(?:\s+code)?)\b(?:\s+is|[:=#\s-]){1,3})([A-Z]{4}0[A-Z0-9]{6})\b""")
    private val LABELED_SSN_REGEX = Regex("""(?i)\b((?:ssn|social\s+security(?:\s+number)?)\b(?:\s+is|[:=#\s-]){1,3})(\d{3}-\d{2}-\d{4})\b""")
    private val LABELED_AADHAAR_REGEX = Regex("""(?i)\b((?:aadha?ar(?:\s+number|\s+no\.?)?|uid)\b(?:\s+is|[:=#\s-]){1,3})(\d{4}[\s-]?\d{4}[\s-]?\d{4})\b""")
    private val CARD_CANDIDATE_REGEX = Regex("""(?i)\b((?:card(?:\s+number|\s+no\.?)?|visa|mastercard|amex|rupay|debit|credit)\b[^.\n\r]{0,24}?)((?:\d[ -]?){13,19})(?=\D|$)""")
    private val SOURCE_ATTR_SANITIZER = Regex("""[^A-Za-z0-9:._\- ]""")

    fun isValidLuhn(digits: String): Boolean {
        if (digits.length !in 13..19 || digits.any { !it.isDigit() }) return false
        var sum = 0
        var dbl = false
        for (i in digits.length - 1 downTo 0) {
            var n = digits[i] - '0'
            if (dbl) {
                n *= 2
                if (n > 9) n -= 9
            }
            sum += n
            dbl = !dbl
        }
        return sum % 10 == 0
    }

    fun stripControlAndAnsi(rawText: String): String {
        val normalized = Normalizer.normalize(rawText, Normalizer.Form.NFKC)
        val noAnsi = ANSI_ESCAPE_REGEX.replace(normalized, "")
        return CONTROL_CHARS_REGEX.replace(noAnsi, "")
    }

    fun neutralizeBreakoutTags(input: String): String {
        return BREAKOUT_TAG_REGEX.replace(input, "[TAG_STRIPPED]")
    }

    fun redactSecrets(input: String): String {
        var redacted = PRIVATE_KEY_REGEX.replace(input, "[REDACTED_PRIVATE_KEY]")
        redacted = DB_URI_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_SECRET]${it.groupValues[3]}" }
        redacted = BEARER_TOKEN_REGEX.replace(redacted, "Bearer [REDACTED_TOKEN]")
        redacted = JWT_REGEX.replace(redacted, "[REDACTED_JWT]")
        redacted = API_KEY_REGEX.replace(redacted, "[REDACTED_API_KEY]")
        redacted = GENERIC_KV_SECRET_REGEX.replace(redacted) { "${it.groupValues[1]}${it.groupValues[2]}[REDACTED_SECRET]" }
        redacted = OTP_AFTER_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_OTP]" }
        redacted = OTP_BEFORE_REGEX.replace(redacted, "[REDACTED_OTP]")
        redacted = OTP_CODE_KV_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_OTP]" }
        redacted = LABELED_CVV_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_CVV]" }
        redacted = LABELED_PAN_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_PAN]" }
        redacted = LABELED_IFSC_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_IFSC]" }
        redacted = LABELED_SSN_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_SSN]" }
        redacted = LABELED_AADHAAR_REGEX.replace(redacted) { "${it.groupValues[1]}[REDACTED_ID]" }
        redacted = CARD_CANDIDATE_REGEX.replace(redacted) { mr ->
            val digits = mr.groupValues[2].filter { it.isDigit() }
            if (isValidLuhn(digits)) "${mr.groupValues[1]}[REDACTED_CARD]" else mr.value
        }
        return redacted
    }

    fun quarantine(
        source: String,
        rawText: String,
        maxChars: Int = MAX_QUARANTINE_CHARS,
        redactSensitive: Boolean = false,
    ): Pair<String, Boolean> {
        val safeSource = SOURCE_ATTR_SANITIZER.replace(source, "_").ifBlank { "unknown" }
        var cleaned = stripControlAndAnsi(rawText)
        cleaned = neutralizeBreakoutTags(cleaned)
        if (redactSensitive) {
            cleaned = redactSecrets(cleaned)
        }
        val limit = maxChars.coerceAtLeast(1)
        val truncated = cleaned.length > limit
        val bounded = if (truncated) cleaned.substring(0, limit) else cleaned
        val wrapped = "<untrusted_os_data source=\"$safeSource\">\n$bounded\n</untrusted_os_data>"
        return wrapped to truncated
    }
}

/**
 * Thread-safe bounded ring store with rolling 30-second burst deduplication.
 */
class NotificationRingStore(
    private val burstWindowMs: Long = 30_000L,
    private val maxEntries: Int = 100,
) {
    private val lock = Any()
    private val entries = ArrayList<BufferedNotification>()
    private var focusOverride: String = "auto"

    fun ingest(
        id: String,
        packageName: String,
        appName: String,
        sender: String,
        title: String,
        body: String,
        urgency: NotificationUrgency,
        nowEpochMs: Long = System.currentTimeMillis(),
    ): BufferedNotification {
        val cleanTitle = TextQuarantineSanitizer.neutralizeBreakoutTags(
            TextQuarantineSanitizer.stripControlAndAnsi(title),
        ).trim()
        val cleanSender = TextQuarantineSanitizer.neutralizeBreakoutTags(
            TextQuarantineSanitizer.stripControlAndAnsi(sender),
        ).trim()
        val normalizedTitle = cleanTitle.lowercase()
        val safeApp = TextQuarantineSanitizer.stripControlAndAnsi(appName).ifBlank { packageName }
        val rawBody = buildString {
            if (cleanSender.isNotBlank()) append("From: $cleanSender\n")
            if (cleanTitle.isNotBlank()) append("Title: $cleanTitle\n")
            if (body.isNotBlank()) append(body)
        }.trim()

        synchronized(lock) {
            val existingIdx = entries.indexOfLast {
                it.packageName == packageName &&
                    it.sender.equals(cleanSender, ignoreCase = true) &&
                    it.normalizedTitle == normalizedTitle &&
                    (nowEpochMs - it.lastSeenEpochMs) in 0..burstWindowMs
            }

            val timestampUtc = Instant.ofEpochMilli(nowEpochMs).toString()
            if (existingIdx >= 0) {
                val prev = entries[existingIdx]
                val nextBurst = prev.burstCount + 1
                val payloadWithCount = "$rawBody (burst: $nextBurst messages)"
                val (quarantined, _) = TextQuarantineSanitizer.quarantine(
                    source = "notification:$safeApp",
                    rawText = payloadWithCount,
                    redactSensitive = true,
                )
                val updated = prev.copy(
                    timestampUtc = timestampUtc,
                    urgency = if (urgency == NotificationUrgency.CRITICAL) urgency else prev.urgency,
                    quarantinedPayload = quarantined,
                    burstCount = nextBurst,
                    lastSeenEpochMs = nowEpochMs,
                    acknowledged = false,
                )
                entries[existingIdx] = updated
                return updated
            }

            val (quarantined, _) = TextQuarantineSanitizer.quarantine(
                source = "notification:$safeApp",
                rawText = rawBody,
                redactSensitive = true,
            )
            val created = BufferedNotification(
                id = id,
                appName = safeApp,
                packageName = packageName,
                sender = cleanSender,
                normalizedTitle = normalizedTitle,
                timestampUtc = timestampUtc,
                urgency = urgency,
                quarantinedPayload = quarantined,
                burstCount = 1,
                lastSeenEpochMs = nowEpochMs,
                acknowledged = false,
            )
            entries.add(created)
            while (entries.size > maxEntries) {
                entries.removeAt(0)
            }
            return created
        }
    }

    fun read(
        limit: Int = 15,
        appFilter: String? = null,
        includeSilent: Boolean = false,
    ): List<BufferedNotification> {
        val boundedLimit = limit.coerceIn(1, 50)
        synchronized(lock) {
            return entries.asReversed()
                .asSequence()
                .filter { includeSilent || it.urgency != NotificationUrgency.SILENT }
                .filter {
                    appFilter.isNullOrBlank() ||
                        it.appName.contains(appFilter, ignoreCase = true) ||
                        it.packageName.contains(appFilter, ignoreCase = true)
                }
                .take(boundedLimit)
                .toList()
        }
    }

    fun acknowledge(ids: List<String>): Int {
        if (ids.isEmpty()) return 0
        val idSet = ids.toSet()
        var acked = 0
        synchronized(lock) {
            for (i in entries.indices) {
                if (entries[i].id in idSet && !entries[i].acknowledged) {
                    entries[i] = entries[i].copy(acknowledged = true)
                    acked++
                }
            }
        }
        return acked
    }

    fun setFocusOverride(mode: String) {
        synchronized(lock) {
            focusOverride = mode
        }
    }

    fun getFocusOverride(): String {
        synchronized(lock) {
            return focusOverride
        }
    }

    fun triageSnapshot(systemDndActive: Boolean): NotificationTriageSnapshot {
        synchronized(lock) {
            val effectiveFocus = when (focusOverride) {
                "dnd" -> true
                "allow_all" -> false
                else -> systemDndActive
            }
            val reason = when {
                focusOverride == "dnd" -> "manual_override_dnd"
                focusOverride == "allow_all" -> null
                systemDndActive -> "android_dnd_active"
                else -> null
            }
            val pending = entries.filter { !it.acknowledged }
            val critical = pending.count { it.urgency == NotificationUrgency.CRITICAL }
            val digest = pending.count { it.urgency == NotificationUrgency.DIGEST }
            return NotificationTriageSnapshot(
                focusModeActive = effectiveFocus,
                focusReason = reason,
                criticalCount = critical,
                digestCount = digest,
                items = pending.takeLast(15).reversed(),
            )
        }
    }
}

data class ReplyCandidate(
    val key: String,
    val refId: String,
    val packageName: String,
    val appName: String,
    val sender: String,
    val conversationTitle: String,
    val isGroupChat: Boolean,
    val hasRemoteInput: Boolean,
    val preview: String,
    val lastUpdatedMs: Long,
)

data class ReplyActionHandle(
    val pendingIntent: PendingIntent,
    val remoteInput: android.app.RemoteInput,
)

data class ReplyResolveResult(
    val ok: Boolean,
    val candidate: ReplyCandidate? = null,
    val errorCode: String? = null,
    val message: String = "",
)

class NotificationReplyRegistry(
    private val maxEntries: Int = 50,
    private val ttlMs: Long = 30 * 60 * 1000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private val lock = Any()
    private val entries = LinkedHashMap<String, ReplyCandidate>(64, 0.75f, true)
    private val handles = HashMap<String, ReplyActionHandle>()

    fun size(): Int = synchronized(lock) {
        pruneExpiredLocked(clockMs())
        entries.size
    }

    fun register(
        key: String,
        packageName: String,
        appName: String,
        sender: String,
        conversationTitle: String,
        isGroupChat: Boolean,
        isGroupSummary: Boolean,
        hasRemoteInput: Boolean,
        preview: String,
        handle: ReplyActionHandle? = null,
        updatedMs: Long = clockMs(),
    ): Boolean {
        if (!hasRemoteInput) return false
        if (isGroupSummary && !hasRemoteInput) return false
        if (isGroupSummary) return false
        if (isBlockedReplyTarget(packageName, appName, conversationTitle, sender)) return false
        val safeApp = TextQuarantineSanitizer.neutralizeBreakoutTags(
            TextQuarantineSanitizer.stripControlAndAnsi(appName),
        ).trim().take(48).ifBlank { packageName.take(48) }
        val safeSender = TextQuarantineSanitizer.redactSecrets(
            TextQuarantineSanitizer.neutralizeBreakoutTags(
                TextQuarantineSanitizer.stripControlAndAnsi(sender),
            ),
        ).trim().take(64)
        val safeConv = TextQuarantineSanitizer.redactSecrets(
            TextQuarantineSanitizer.neutralizeBreakoutTags(
                TextQuarantineSanitizer.stripControlAndAnsi(conversationTitle.ifBlank { safeSender }),
            ),
        ).trim().take(64)
        val safePreview = TextQuarantineSanitizer.redactSecrets(
            TextQuarantineSanitizer.neutralizeBreakoutTags(
                TextQuarantineSanitizer.stripControlAndAnsi(preview),
            ),
        ).trim().take(120)
        if (safeSender.isEmpty()) return false
        val refId = opaqueRefId(key)
        val record = ReplyCandidate(
            key = key,
            refId = refId,
            packageName = packageName,
            appName = safeApp,
            sender = safeSender,
            conversationTitle = safeConv,
            isGroupChat = isGroupChat,
            hasRemoteInput = hasRemoteInput,
            preview = safePreview,
            lastUpdatedMs = updatedMs,
        )
        synchronized(lock) {
            pruneExpiredLocked(clockMs())
            entries[key] = record
            if (handle != null) {
                handles[key] = handle
            }
            while (entries.size > maxEntries) {
                val eldestKey = entries.entries.first().key
                entries.remove(eldestKey)
                handles.remove(eldestKey)
            }
        }
        return true
    }

    fun remove(key: String) {
        synchronized(lock) {
            entries.remove(key)
            handles.remove(key)
        }
    }

    fun resolve(appName: String? = null, sender: String? = null): ReplyResolveResult {
        val appQ = appName?.trim()?.lowercase().orEmpty()
        val senderQ = sender?.trim()?.lowercase().orEmpty()
        val matches: List<ReplyCandidate>
        synchronized(lock) {
            pruneExpiredLocked(clockMs())
            matches = entries.values
                .filter { c ->
                    (appQ.isEmpty() || c.appName.lowercase().contains(appQ) || c.packageName.lowercase().contains(appQ)) &&
                        (senderQ.isEmpty() || c.sender.lowercase().contains(senderQ) || c.conversationTitle.lowercase().contains(senderQ))
                }
                .sortedByDescending { it.lastUpdatedMs }
        }
        if (matches.isEmpty()) {
            return ReplyResolveResult(
                ok = false,
                errorCode = "TARGET_NOT_FOUND",
                message = "No active replyable notification matched.",
            )
        }
        if (matches.size == 1) {
            return ReplyResolveResult(ok = true, candidate = matches[0])
        }
        if (senderQ.isNotEmpty()) {
            val exactSenderMatches = matches.filter {
                it.sender.equals(senderQ, ignoreCase = true) || it.conversationTitle.equals(senderQ, ignoreCase = true)
            }
            if (exactSenderMatches.size == 1) {
                return ReplyResolveResult(ok = true, candidate = exactSenderMatches[0])
            }
        }
        val labels = matches.take(4).joinToString(", ") { c ->
            if (c.isGroupChat && c.conversationTitle.isNotEmpty() && !c.conversationTitle.equals(c.sender, ignoreCase = true)) {
                "${c.sender} in ${c.conversationTitle} on ${c.appName}"
            } else {
                "${c.sender} on ${c.appName}"
            }
        }
        return ReplyResolveResult(
            ok = false,
            errorCode = "VALIDATION_ERROR",
            message = "Multiple replyable notifications matched ($labels). Please specify which conversation.",
        )
    }

    fun getHandle(key: String): ReplyActionHandle? = synchronized(lock) { handles[key] }

    fun safeTargetSummaries(): List<kotlinx.serialization.json.JsonObject> {
        val list: List<ReplyCandidate>
        synchronized(lock) {
            pruneExpiredLocked(clockMs())
            list = entries.values.sortedByDescending { it.lastUpdatedMs }
        }
        return list.map { c ->
            buildJsonObject {
                put("refId", c.refId)
                put("appName", c.appName)
                put("sender", c.sender)
                put("conversationTitle", c.conversationTitle)
                put("isGroupChat", c.isGroupChat)
                put("preview", c.preview)
                put("updatedMs", c.lastUpdatedMs)
            }
        }
    }

    private fun pruneExpiredLocked(nowMs: Long) {
        val iter = entries.entries.iterator()
        while (iter.hasNext()) {
            val e = iter.next()
            if ((nowMs - e.value.lastUpdatedMs) > ttlMs) {
                iter.remove()
                handles.remove(e.key)
            }
        }
    }

    companion object {
        private val blockedTokens = listOf(
            "authenticator",
            "authy",
            "1password",
            "bitwarden",
            "keepass",
            "lastpass",
            "dashlane",
            "phonepe",
            "gpay",
            "paytm",
            "paypal",
            "hdfc",
            "icici",
            "sbi",
            "chase",
            "bank",
            "binance",
            "coinbase",
            "metamask",
            "wallet",
            "incognito",
        )

        fun isBlockedReplyTarget(
            packageName: String,
            appName: String,
            conversationTitle: String,
            sender: String,
        ): Boolean {
            val combined = "$packageName $appName $conversationTitle $sender".lowercase()
            return blockedTokens.any { tok -> combined.contains(tok) }
        }

        private fun opaqueRefId(key: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(key.toByteArray(StandardCharsets.UTF_8))
                .take(6)
                .joinToString("") { "%02x".format(it) }
            return "nref_$digest"
        }
    }
}

class OmniNotificationListener : NotificationListenerService() {

    override fun onListenerConnected() {
        super.onListenerConnected()
        connected.set(true)
        activeInstance.set(this)
        val current = runCatching { activeNotifications }.getOrNull() ?: return
        for (sbn in current) {
            ingestStatusBarNotification(sbn)
        }
        onReplyTargetsChanged?.invoke()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        ingestStatusBarNotification(sbn)
        onReplyTargetsChanged?.invoke()
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val id = buildNotificationId(sbn)
        sharedStore.acknowledge(listOf(id))
        sharedReplyRegistry.remove(id)
        onReplyTargetsChanged?.invoke()
    }

    override fun onListenerDisconnected() {
        connected.set(false)
        activeInstance.compareAndSet(this, null)
        // Keep sharedReplyRegistry intact across transient listener rebinds; TTL/removals expire stale items cleanly.
        super.onListenerDisconnected()
    }

    override fun onDestroy() {
        connected.set(false)
        activeInstance.compareAndSet(this, null)
        super.onDestroy()
    }

    fun isSystemDndActive(): Boolean {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return false
        return nm.currentInterruptionFilter != NotificationManager.INTERRUPTION_FILTER_ALL
    }

    private fun ingestStatusBarNotification(sbn: StatusBarNotification) {
        val notification = sbn.notification ?: return
        if (sbn.packageName == packageName) return

        val extras = notification.extras
        val title = extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val convTitle = extras?.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE)?.toString().orEmpty()
        val bigText = extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
        val text = bigText ?: extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()

        val msgStyle = runCatching {
            NotificationCompat.MessagingStyle.extractMessagingStyleFromNotification(notification)
        }.getOrNull()
        val lastStyleMsg = msgStyle?.messages?.lastOrNull()
        val styleSender = lastStyleMsg?.person?.name?.toString()?.takeIf { it.isNotBlank() }
        val effectiveConvTitle = msgStyle?.conversationTitle?.toString()?.takeIf { it.isNotBlank() } ?: convTitle
        val sender = styleSender
            ?: effectiveConvTitle.takeIf { it.isNotBlank() }
            ?: title.takeIf { it.isNotBlank() }
            ?: extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString().orEmpty()

        val isGroupChat = msgStyle?.isGroupConversation == true ||
            (effectiveConvTitle.isNotBlank() && !effectiveConvTitle.equals(sender, ignoreCase = true))
        val isGroupSummary = (notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0

        val appLabel = runCatching {
            val appInfo = packageManager.getApplicationInfo(sbn.packageName, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        }.getOrDefault(sbn.packageName)

        val replyAction = findReplyAction(notification)
        val notifId = buildNotificationId(sbn)
        if (replyAction != null) {
            sharedReplyRegistry.register(
                key = notifId,
                packageName = sbn.packageName,
                appName = appLabel,
                sender = sender,
                conversationTitle = effectiveConvTitle.ifBlank { sender },
                isGroupChat = isGroupChat,
                isGroupSummary = isGroupSummary,
                hasRemoteInput = true,
                preview = text,
                handle = replyAction,
                updatedMs = if (sbn.postTime > 0L) sbn.postTime else System.currentTimeMillis(),
            )
        }

        val urgency = classifyUrgency(notification)
        sharedStore.ingest(
            id = notifId,
            packageName = sbn.packageName,
            appName = appLabel,
            sender = sender,
            title = title,
            body = text,
            urgency = urgency,
            nowEpochMs = sbn.postTime,
        )
    }

    private fun findReplyAction(notification: Notification): ReplyActionHandle? {
        val actions = notification.actions ?: return null
        for (action in actions) {
            val pi = action.actionIntent ?: continue
            val inputs = action.remoteInputs ?: continue
            val firstInput = inputs.firstOrNull { !it.resultKey.isNullOrBlank() } ?: continue
            return ReplyActionHandle(pendingIntent = pi, remoteInput = firstInput)
        }
        return null
    }

    private fun buildNotificationId(sbn: StatusBarNotification): String {
        return sbn.key?.takeIf { it.isNotBlank() } ?: "${sbn.packageName}:${sbn.id}"
    }

    private fun classifyUrgency(notification: Notification): NotificationUrgency {
        val category = notification.category
        if (category == Notification.CATEGORY_CALL || category == Notification.CATEGORY_ALARM) {
            return NotificationUrgency.CRITICAL
        }
        val isOngoing = (notification.flags and Notification.FLAG_ONGOING_EVENT) != 0
        if (isOngoing || category == Notification.CATEGORY_TRANSPORT || category == Notification.CATEGORY_SERVICE) {
            return NotificationUrgency.SILENT
        }
        return NotificationUrgency.DIGEST
    }

    companion object {
        private val connected = AtomicBoolean(false)
        private val activeInstance = AtomicReference<OmniNotificationListener?>(null)
        val sharedStore = NotificationRingStore()
        val sharedReplyRegistry = NotificationReplyRegistry()
        @Volatile
        var onReplyTargetsChanged: (() -> Unit)? = null

        fun isConnected(): Boolean = connected.get()

        fun currentInstance(): OmniNotificationListener? = activeInstance.get()

        fun sendReply(
            context: Context,
            appName: String?,
            sender: String?,
            replyText: String,
        ): BridgeExecutionOutcome {
            if (!isConnected()) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.PERMISSION_REQUIRED.wireValue,
                        message = "Android Notification Access is disconnected. Enable Notification Access to reply.",
                        retryable = false,
                    ),
                )
            }
            val cleanText = TextQuarantineSanitizer.neutralizeBreakoutTags(
                TextQuarantineSanitizer.stripControlAndAnsi(replyText),
            ).trim().take(320)
            if (cleanText.isEmpty()) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.VALIDATION_ERROR.wireValue,
                        message = "Reply message cannot be empty.",
                        retryable = false,
                    ),
                )
            }
            val resolved = sharedReplyRegistry.resolve(appName = appName, sender = sender)
            val candidate = resolved.candidate
            if (!resolved.ok || candidate == null) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    error = ToolErrorPayload(
                        code = resolved.errorCode ?: ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                        message = resolved.message.ifBlank { "Notification was dismissed or expired before sending." },
                        retryable = false,
                    ),
                )
            }
            val handle = sharedReplyRegistry.getHandle(candidate.key)
                ?: return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                        message = "Notification was dismissed or expired before sending.",
                        retryable = false,
                    ),
                )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && handle.pendingIntent.isImmutable) {
                return BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.UNSUPPORTED_ON_PLATFORM.wireValue,
                        message = "This app marked its notification action immutable and does not accept inline voice replies.",
                        retryable = false,
                    ),
                )
            }
            val fillInIntent = Intent()
            val results = Bundle().apply {
                putCharSequence(handle.remoteInput.resultKey, cleanText)
            }
            android.app.RemoteInput.addResultsToIntent(arrayOf(handle.remoteInput), fillInIntent, results)
            return try {
                handle.pendingIntent.send(context, 0, fillInIntent)
                BridgeExecutionOutcome(
                    ok = true,
                    securityTier = SecurityTier.TIER_2,
                    quarantined = true,
                    data = buildJsonObject {
                        put("action", "notifications_reply")
                        put("appName", candidate.appName)
                        put("sender", candidate.sender)
                        put("isGroupChat", candidate.isGroupChat)
                    },
                )
            } catch (_: PendingIntent.CanceledException) {
                sharedReplyRegistry.remove(candidate.key)
                BridgeExecutionOutcome(
                    ok = false,
                    securityTier = SecurityTier.TIER_2,
                    error = ToolErrorPayload(
                        code = ToolErrorCode.TARGET_NOT_FOUND.wireValue,
                        message = "Notification was dismissed or expired before sending.",
                        retryable = false,
                    ),
                )
            }
        }
    }
}
