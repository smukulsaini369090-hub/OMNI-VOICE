package com.omnivoice.spoke

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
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
    private val CONTROL_CHARS_REGEX = Regex("""[\u0000-\u0008\u000B-\u001F\u007F\u202A-\u202E\u2066-\u2069]""")
    private val BREAKOUT_TAG_REGEX = Regex(
        """</?\s*(?:untrusted_os_data|system|instructions)\b[^>]*>""",
        setOf(RegexOption.IGNORE_CASE),
    )
    private val PRIVATE_KEY_REGEX = Regex("""-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----""")
    private val BEARER_TOKEN_REGEX = Regex("""(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*""")
    private val API_KEY_REGEX = Regex("""\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b""")
    private val SOURCE_ATTR_SANITIZER = Regex("""[^A-Za-z0-9:._\- ]""")

    fun stripControlAndAnsi(rawText: String): String {
        val noAnsi = ANSI_ESCAPE_REGEX.replace(rawText, "")
        return CONTROL_CHARS_REGEX.replace(noAnsi, "")
    }

    fun neutralizeBreakoutTags(input: String): String {
        return BREAKOUT_TAG_REGEX.replace(input, "[TAG_STRIPPED]")
    }

    fun redactSecrets(input: String): String {
        var redacted = PRIVATE_KEY_REGEX.replace(input, "[REDACTED_PRIVATE_KEY]")
        redacted = BEARER_TOKEN_REGEX.replace(redacted, "Bearer [REDACTED_TOKEN]")
        redacted = API_KEY_REGEX.replace(redacted, "[REDACTED_API_KEY]")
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

class OmniNotificationListener : NotificationListenerService() {

    override fun onListenerConnected() {
        super.onListenerConnected()
        connected.set(true)
        activeInstance.set(this)
        val current = runCatching { activeNotifications }.getOrNull() ?: return
        for (sbn in current) {
            ingestStatusBarNotification(sbn)
        }
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        ingestStatusBarNotification(sbn)
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        if (sbn == null) return
        sharedStore.acknowledge(listOf(buildNotificationId(sbn)))
    }

    override fun onListenerDisconnected() {
        connected.set(false)
        activeInstance.compareAndSet(this, null)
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
        val bigText = extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
        val text = bigText ?: extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val sender = extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()
            ?: title

        val appLabel = runCatching {
            val appInfo = packageManager.getApplicationInfo(sbn.packageName, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        }.getOrDefault(sbn.packageName)

        val urgency = classifyUrgency(notification)
        sharedStore.ingest(
            id = buildNotificationId(sbn),
            packageName = sbn.packageName,
            appName = appLabel,
            sender = sender,
            title = title,
            body = text,
            urgency = urgency,
            nowEpochMs = sbn.postTime,
        )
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

        fun isConnected(): Boolean = connected.get()

        fun currentInstance(): OmniNotificationListener? = activeInstance.get()
    }
}
