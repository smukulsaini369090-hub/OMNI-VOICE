package com.omnivoice.spoke

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

data class QuickTileSnapshot(
    val tileState: Int,
    val label: String,
    val subtitle: String,
    val stateDescription: String,
)

fun computeQuickTileSnapshot(
    isRunning: Boolean,
    isMuted: Boolean,
    isDirectTalk: Boolean,
    wakeActive: Boolean,
    wakePhraseLabel: String,
    wsState: WsConnectionState,
): QuickTileSnapshot {
    if (!isRunning) {
        return QuickTileSnapshot(
            tileState = Tile.STATE_INACTIVE,
            label = "OMNI Voice",
            subtitle = "Tap to Start",
            stateDescription = "Voice spoke stopped. Tap to start $wakePhraseLabel listening.",
        )
    }
    if (isMuted) {
        return QuickTileSnapshot(
            tileState = Tile.STATE_INACTIVE,
            label = "OMNI Muted",
            subtitle = "Tap to Unmute",
            stateDescription = "Microphone muted (${wsState.label}). Tap to unmute.",
        )
    }
    val modeLabel = when {
        isDirectTalk -> "Direct Talk"
        wakeActive -> "Listening"
        else -> "Wake: $wakePhraseLabel"
    }
    return QuickTileSnapshot(
        tileState = Tile.STATE_ACTIVE,
        label = "OMNI Live",
        subtitle = "$modeLabel · ${wsState.label}",
        stateDescription = "$modeLabel (${wsState.label}). Tap to mute microphone.",
    )
}

/**
 * Android Notification Panel Quick Settings Tile for hands-free start and 1-tap mic mute.
 */
class OmniQuickTileService : TileService() {

    override fun onTileAdded() {
        super.onTileAdded()
        renderCurrentTile()
    }

    override fun onStartListening() {
        super.onStartListening()
        renderCurrentTile()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked && !VoiceForegroundService.isServiceRunning.value) {
            unlockAndRun { handleTileClick() }
        } else {
            handleTileClick()
        }
    }

    private fun handleTileClick() {
        val isRunning = VoiceForegroundService.isServiceRunning.value
        if (isRunning) {
            VoiceForegroundService.toggleMuteFromSystemControl(applicationContext)
            renderCurrentTile()
            return
        }

        val started = VoiceForegroundService.startSpokeFromSystemControl(applicationContext)
        if (!started) {
            openAppAndCollapse()
        } else {
            renderCurrentTile()
        }
    }

    private fun renderCurrentTile() {
        val tile = qsTile ?: return
        val wakeUi = VoiceForegroundService.wakeWordStatus.value
        val snap = computeQuickTileSnapshot(
            isRunning = VoiceForegroundService.isServiceRunning.value,
            isMuted = VoiceForegroundService.isMicMuted.value,
            isDirectTalk = VoiceForegroundService.isDirectTalkActive.value,
            wakeActive = wakeUi.wakeTriggeredActive,
            wakePhraseLabel = wakeUi.wakePhraseLabel,
            wsState = VoiceForegroundService.wsConnectionStatus.value,
        )
        tile.state = snap.tileState
        tile.label = snap.label
        tile.icon = Icon.createWithResource(this, R.drawable.ic_stat_omni_voice)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = snap.subtitle
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            tile.stateDescription = snap.stateDescription
        }
        tile.updateTile()
    }

    private fun openAppAndCollapse() {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                301,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        fun requestTileRefresh(context: Context) {
            runCatching {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, OmniQuickTileService::class.java),
                )
            }
        }
    }
}
