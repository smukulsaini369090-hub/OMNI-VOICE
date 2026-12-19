package com.omnivoice.spoke

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

data class WidgetSnapshot(
    val statusLine: String,
    val powerLabel: String,
    val powerDestructive: Boolean,
    val secondaryLabel: String,
)

fun computeWidgetSnapshot(
    isRunning: Boolean,
    isMuted: Boolean,
    isDirectTalk: Boolean,
    wakeActive: Boolean,
    backendLabel: String,
    wsState: WsConnectionState,
): WidgetSnapshot {
    if (!isRunning) {
        return WidgetSnapshot(
            statusLine = "Standby · $backendLabel",
            powerLabel = "Start",
            powerDestructive = false,
            secondaryLabel = "Direct Talk",
        )
    }
    val liveState = when {
        isMuted -> "Mic Muted"
        isDirectTalk -> "Direct Talk Live"
        wakeActive -> "Wake Active"
        else -> backendLabel
    }
    return WidgetSnapshot(
        statusLine = "$liveState · ${wsState.label}",
        powerLabel = "Stop",
        powerDestructive = true,
        secondaryLabel = if (isMuted) "Unmute" else "Mute",
    )
}

/**
 * Spatial Dark Glassmorphism Home Screen Widget for 1-tap Start/Stop, Direct Talk, and Mute.
 */
class OmniVoiceWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        for (appWidgetId in appWidgetIds) {
            appWidgetManager.updateAppWidget(appWidgetId, buildRemoteViews(context))
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        val action = intent.action
        if (action == ACTION_WIDGET_POWER || action == ACTION_WIDGET_MUTE_OR_TALK) {
            if (!hasValidWidgetToken(context.applicationContext, intent)) {
                return
            }
        }
        when (action) {
            ACTION_WIDGET_POWER -> {
                if (VoiceForegroundService.isServiceRunning.value) {
                    VoiceForegroundService.stopSpokeFromSystemControl(context.applicationContext)
                } else if (!VoiceForegroundService.startSpokeFromSystemControl(context.applicationContext)) {
                    openMainActivity(context)
                }
                updateAllWidgets(context.applicationContext)
            }
            ACTION_WIDGET_MUTE_OR_TALK -> {
                if (VoiceForegroundService.isServiceRunning.value) {
                    VoiceForegroundService.toggleMuteFromSystemControl(context.applicationContext)
                } else if (
                    !VoiceForegroundService.startSpokeFromSystemControl(
                        context.applicationContext,
                        forceDirectTalk = true,
                    )
                ) {
                    openMainActivity(context)
                }
                updateAllWidgets(context.applicationContext)
            }
        }
    }

    private fun openMainActivity(context: Context) {
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        runCatching { context.startActivity(launchIntent) }
    }

    companion object {
        const val ACTION_WIDGET_POWER: String = "com.omnivoice.spoke.WIDGET_POWER"
        const val ACTION_WIDGET_MUTE_OR_TALK: String = "com.omnivoice.spoke.WIDGET_MUTE_OR_TALK"
        private const val WIDGET_PREFS_NAME: String = "omni_voice_widget_security"
        private const val KEY_WIDGET_TOKEN: String = "widget_action_token"
        private const val EXTRA_WIDGET_TOKEN: String = "extra_widget_token"

        private fun getOrCreateWidgetToken(context: Context): String {
            val prefs = context.getSharedPreferences(WIDGET_PREFS_NAME, Context.MODE_PRIVATE)
            val existing = prefs.getString(KEY_WIDGET_TOKEN, null)
            if (!existing.isNullOrBlank()) return existing
            val bytes = ByteArray(24)
            SecureRandom().nextBytes(bytes)
            val token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            prefs.edit().putString(KEY_WIDGET_TOKEN, token).apply()
            return token
        }

        private fun hasValidWidgetToken(context: Context, intent: Intent): Boolean {
            val provided = intent.getStringExtra(EXTRA_WIDGET_TOKEN) ?: return false
            val expected = context.getSharedPreferences(WIDGET_PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_WIDGET_TOKEN, null)
                ?: return false
            return MessageDigest.isEqual(
                provided.toByteArray(Charsets.UTF_8),
                expected.toByteArray(Charsets.UTF_8),
            )
        }

        fun updateAllWidgets(context: Context) {
            val appCtx = context.applicationContext
            val manager = runCatching { AppWidgetManager.getInstance(appCtx) }.getOrNull() ?: return
            val ids = runCatching {
                manager.getAppWidgetIds(ComponentName(appCtx, OmniVoiceWidgetProvider::class.java))
            }.getOrNull() ?: return
            if (ids.isEmpty()) return
            val views = buildRemoteViews(appCtx)
            for (widgetId in ids) {
                manager.updateAppWidget(widgetId, views)
            }
        }

        private fun buildRemoteViews(context: Context): RemoteViews {
            val wakeUi = VoiceForegroundService.wakeWordStatus.value
            val snap = computeWidgetSnapshot(
                isRunning = VoiceForegroundService.isServiceRunning.value,
                isMuted = VoiceForegroundService.isMicMuted.value,
                isDirectTalk = VoiceForegroundService.isDirectTalkActive.value,
                wakeActive = wakeUi.wakeTriggeredActive,
                backendLabel = wakeUi.backendLabel,
                wsState = VoiceForegroundService.wsConnectionStatus.value,
            )

            val views = RemoteViews(context.packageName, R.layout.omni_voice_widget)
            views.setTextViewText(R.id.widget_status_line, snap.statusLine)
            views.setTextViewText(R.id.widget_btn_power, snap.powerLabel)
            views.setInt(
                R.id.widget_btn_power,
                "setBackgroundResource",
                if (snap.powerDestructive) R.drawable.bg_widget_btn_danger else R.drawable.bg_widget_btn_primary,
            )
            views.setTextViewText(R.id.widget_btn_talk_mute, snap.secondaryLabel)

            val widgetToken = getOrCreateWidgetToken(context.applicationContext)
            val powerIntent = Intent(context, OmniVoiceWidgetProvider::class.java).apply {
                action = ACTION_WIDGET_POWER
                setPackage(context.packageName)
                putExtra(EXTRA_WIDGET_TOKEN, widgetToken)
            }
            val powerPending = PendingIntent.getBroadcast(
                context,
                401,
                powerIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.widget_btn_power, powerPending)

            val secondaryIntent = Intent(context, OmniVoiceWidgetProvider::class.java).apply {
                action = ACTION_WIDGET_MUTE_OR_TALK
                setPackage(context.packageName)
                putExtra(EXTRA_WIDGET_TOKEN, widgetToken)
            }
            val secondaryPending = PendingIntent.getBroadcast(
                context,
                402,
                secondaryIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.widget_btn_talk_mute, secondaryPending)

            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val openPending = PendingIntent.getActivity(
                context,
                403,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.widget_btn_open, openPending)
            views.setOnClickPendingIntent(R.id.widget_icon, openPending)
            return views
        }
    }
}
