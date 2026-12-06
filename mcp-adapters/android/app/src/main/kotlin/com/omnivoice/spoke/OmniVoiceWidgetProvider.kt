package com.omnivoice.spoke

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews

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
        when (intent.action) {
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

            val powerIntent = Intent(context, OmniVoiceWidgetProvider::class.java).apply {
                action = ACTION_WIDGET_POWER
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
