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
    fun evaluate(outcome: UpdateCheckOutcome?): UpdateBannerState {
        return when (outcome) {
            is UpdateCheckOutcome.UpdateAvailable -> {
                val ver = outcome.release.tagName.ifBlank { "v${outcome.release.versionName}" }
                UpdateBannerState(
                    visible = true,
                    title = "Update Available ($ver) — Tap to Update",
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
}
