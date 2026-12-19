package com.omnivoice.spoke

enum class SetupGuideStepId {
    MIC_AND_NOTIFICATIONS,
    ACCESSIBILITY,
    NOTIFICATION_LISTENER,
    HUB_QR_PAIRING,
}

data class SetupGuideStep(
    val id: SetupGuideStepId,
    val title: String,
    val detail: String,
    val actionLabel: String,
    val done: Boolean,
)

data class SetupGuideSnapshot(
    val headerLabel: String,
    val collapsedChipLabel: String,
    val completedCount: Int,
    val totalCount: Int,
    val allComplete: Boolean,
    val shouldAutoCollapse: Boolean,
    val nextStepId: SetupGuideStepId?,
    val steps: List<SetupGuideStep>,
)

/**
 * Pure Kotlin state evaluator for the collapsible 4-step Android Quick Setup Guide card.
 */
object SetupGuideEvaluator {
    const val HEADER_LABEL = "Quick Setup Guide (4 Steps)"
    const val COLLAPSED_COMPLETE_CHIP_LABEL = "Setup Complete \u2713 \u2014 Reopen Guide"

    fun evaluate(
        micGranted: Boolean,
        notificationsGranted: Boolean,
        accessibilityEnabled: Boolean,
        notificationListenerEnabled: Boolean,
        hubUrl: String,
        caSha256Fingerprint: String,
        bearerToken: String,
    ): SetupGuideSnapshot {
        val micAndNotifOk = micGranted && notificationsGranted
        val pairedOk = hubUrl.trim().startsWith("https://", ignoreCase = true) &&
            caSha256Fingerprint.isNotBlank() &&
            bearerToken.isNotBlank()

        val steps = listOf(
            SetupGuideStep(
                id = SetupGuideStepId.MIC_AND_NOTIFICATIONS,
                title = "1. Mic & Notifications",
                detail = "Allow microphone capture and foreground service status notifications.",
                actionLabel = if (micAndNotifOk) "Ready" else "Grant Permissions",
                done = micAndNotifOk,
            ),
            SetupGuideStep(
                id = SetupGuideStepId.ACCESSIBILITY,
                title = "2. Accessibility Service",
                detail = "Turn on OMNI-VOICE Accessibility for hands-free UI navigation.",
                actionLabel = if (accessibilityEnabled) "Ready" else "Open Accessibility",
                done = accessibilityEnabled,
            ),
            SetupGuideStep(
                id = SetupGuideStepId.NOTIFICATION_LISTENER,
                title = "3. Notification Listener",
                detail = "Enable Notification Access so OMNI-VOICE can triage incoming alerts.",
                actionLabel = if (notificationListenerEnabled) "Ready" else "Open Listener",
                done = notificationListenerEnabled,
            ),
            SetupGuideStep(
                id = SetupGuideStepId.HUB_QR_PAIRING,
                title = "4. Hub QR Pairing",
                detail = "Scan the QR code from PC Operator Console -> Pair Android.",
                actionLabel = if (pairedOk) "Ready" else "Scan Hub QR",
                done = pairedOk,
            ),
        )
        val completed = steps.count { it.done }
        val allDone = completed == steps.size
        val next = steps.firstOrNull { !it.done }?.id
        return SetupGuideSnapshot(
            headerLabel = HEADER_LABEL,
            collapsedChipLabel = COLLAPSED_COMPLETE_CHIP_LABEL,
            completedCount = completed,
            totalCount = steps.size,
            allComplete = allDone,
            shouldAutoCollapse = allDone,
            nextStepId = next,
            steps = steps,
        )
    }
}
