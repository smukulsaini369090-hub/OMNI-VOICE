package com.omnivoice.spoke

import android.content.Context
import android.content.pm.PackageManager
import android.os.IBinder
import java.util.concurrent.atomic.AtomicBoolean

data class ShizukuExecutionOutcome(
    val attempted: Boolean,
    val succeeded: Boolean,
    val methodUsed: String,
    val detail: String,
)

/**
 * Optional, opt-in non-root privileged quick-settings adapter backed by Shizuku.
 *
 * Security invariants:
 * - Disabled by default until explicitly enabled by the user in MainActivity settings.
 * - Executes strictly closed enum-mapped fixed command arrays (never arbitrary shell strings).
 * - Never invokes Runtime.exec directly; falls back cleanly to Accessibility Quick Settings.
 */
object ShizukuControlAdapter {
    private val optInEnabled = AtomicBoolean(false)

    private const val SHIZUKU_MANAGER_PKG = "moe.shizuku.privileged.api"

    private val FIXED_COMMAND_MATRIX: Map<Pair<String, Boolean>, List<String>> = mapOf(
        ("wifi" to true) to listOf("svc", "wifi", "enable"),
        ("wifi" to false) to listOf("svc", "wifi", "disable"),
        ("bluetooth" to true) to listOf("cmd", "bluetooth_manager", "enable"),
        ("bluetooth" to false) to listOf("cmd", "bluetooth_manager", "disable"),
        ("airplane_mode" to true) to listOf("cmd", "connectivity", "airplane-mode", "enable"),
        ("airplane_mode" to false) to listOf("cmd", "connectivity", "airplane-mode", "disable"),
        ("mobile_data" to true) to listOf("svc", "data", "enable"),
        ("mobile_data" to false) to listOf("svc", "data", "disable"),
        ("battery_saver" to true) to listOf("cmd", "power", "set-mode", "1"),
        ("battery_saver" to false) to listOf("cmd", "power", "set-mode", "0"),
        ("dnd" to true) to listOf("cmd", "notification", "set_dnd", "priority"),
        ("dnd" to false) to listOf("cmd", "notification", "set_dnd", "none"),
        ("location" to true) to listOf("settings", "put", "secure", "location_mode", "3"),
        ("location" to false) to listOf("settings", "put", "secure", "location_mode", "0"),
        ("rotation_lock" to true) to listOf("settings", "put", "system", "accelerometer_rotation", "0"),
        ("rotation_lock" to false) to listOf("settings", "put", "system", "accelerometer_rotation", "1"),
        ("dark_theme" to true) to listOf("cmd", "uimode", "night", "yes"),
        ("dark_theme" to false) to listOf("cmd", "uimode", "night", "no"),
    )

    fun isOptInEnabled(): Boolean = optInEnabled.get()

    fun setOptInEnabled(enabled: Boolean) {
        optInEnabled.set(enabled)
    }

    fun resolveCommandArgs(target: String, turnOn: Boolean): List<String>? =
        FIXED_COMMAND_MATRIX[target to turnOn]?.toList()

    fun isUsable(optIn: Boolean, shizukuInstalled: Boolean, permissionGranted: Boolean): Boolean =
        optIn && shizukuInstalled && permissionGranted

    fun isShizukuInstalled(context: Context): Boolean {
        return runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(SHIZUKU_MANAGER_PKG, 0)
            true
        }.getOrDefault(false)
    }

    fun tryExecute(context: Context, target: String, turnOn: Boolean): ShizukuExecutionOutcome {
        if (!optInEnabled.get()) {
            return ShizukuExecutionOutcome(
                attempted = false,
                succeeded = false,
                methodUsed = "shizuku_disabled",
                detail = "Shizuku adapter is disabled by default.",
            )
        }
        val fixedArgs = resolveCommandArgs(target, turnOn)
            ?: return ShizukuExecutionOutcome(
                attempted = false,
                succeeded = false,
                methodUsed = "shizuku_unsupported_target",
                detail = "No enum-mapped Shizuku command for '$target'.",
            )
        if (!isShizukuInstalled(context)) {
            return ShizukuExecutionOutcome(
                attempted = false,
                succeeded = false,
                methodUsed = "shizuku_not_installed",
                detail = "Shizuku manager package not installed.",
            )
        }
        return runCatching {
            val shizukuCls = Class.forName("rikka.shizuku.Shizuku")
            val pingOk = (shizukuCls.getMethod("pingBinder").invoke(null) as? Boolean) == true
            val perm = (shizukuCls.getMethod("checkSelfPermission").invoke(null) as? Int) ==
                PackageManager.PERMISSION_GRANTED
            if (!isUsable(optIn = true, shizukuInstalled = pingOk, permissionGranted = perm)) {
                return@runCatching ShizukuExecutionOutcome(
                    attempted = false,
                    succeeded = false,
                    methodUsed = "shizuku_permission_required",
                    detail = "Shizuku binder not active or permission not granted.",
                )
            }
            val newProcMethod = shizukuCls.getDeclaredMethod(
                "newProcess",
                Array<String>::class.java,
                Array<String>::class.java,
                String::class.java,
            )
            newProcMethod.isAccessible = true
            val proc = newProcMethod.invoke(null, fixedArgs.toTypedArray(), null, null)
            val exitCode = (proc?.javaClass?.getMethod("waitFor")?.invoke(proc) as? Int) ?: -1
            if (proc is IBinder || exitCode == 0) {
                ShizukuExecutionOutcome(
                    attempted = true,
                    succeeded = exitCode == 0,
                    methodUsed = "android_shizuku",
                    detail = "Executed enum-mapped Shizuku command for '$target' (exit=$exitCode).",
                )
            } else {
                ShizukuExecutionOutcome(
                    attempted = true,
                    succeeded = false,
                    methodUsed = "android_shizuku",
                    detail = "Shizuku command returned exit code $exitCode.",
                )
            }
        }.getOrElse { exc ->
            ShizukuExecutionOutcome(
                attempted = false,
                succeeded = false,
                methodUsed = "shizuku_unavailable",
                detail = "Shizuku bridge unavailable: ${exc.javaClass.simpleName}",
            )
        }
    }
}
