package com.omnivoice.spoke

/**
 * Pure Kotlin state evaluator for the persistent top-level Android OTA update banner.
 */
data class UpdateBannerState(
    val visible: Boolean,
    val title: String,
    val actionLabel: String,
)

object UpdateBannerPolicy {
    const val AUTO_MODAL_COOLDOWN_MS: Long = 24L * 60L * 60L * 1000L

    fun evaluate(outcome: UpdateCheckOutcome?): UpdateBannerState {
        return when (outcome) {
            is UpdateCheckOutcome.UpdateAvailable -> {
                val ver = outcome.release.tagName.ifBlank { "v${outcome.release.versionName}" }
                UpdateBannerState(
                    visible = true,
                    title = "Update Available ($ver)",
                    actionLabel = "Update",
                )
            }
            else -> UpdateBannerState(
                visible = false,
                title = "",
                actionLabel = "",
            )
        }
    }

    fun shouldAutoShowModal(
        userTriggered: Boolean,
        dismissedVersion: String,
        dismissedAtEpochMs: Long,
        candidateVersion: String,
        nowEpochMs: Long = System.currentTimeMillis(),
        cooldownMs: Long = AUTO_MODAL_COOLDOWN_MS,
    ): Boolean {
        if (userTriggered) return true
        val normCandidate = candidateVersion.trim().trimStart('v', 'V')
        val normDismissed = dismissedVersion.trim().trimStart('v', 'V')
        if (normCandidate.isEmpty() || normDismissed != normCandidate || dismissedAtEpochMs <= 0L) {
            return true
        }
        return (nowEpochMs - dismissedAtEpochMs) >= cooldownMs
    }
}
