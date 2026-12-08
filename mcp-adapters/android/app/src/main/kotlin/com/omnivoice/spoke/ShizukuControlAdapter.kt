package com.omnivoice.spoke

import android.content.Context
import android.content.pm.PackageManager
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku
import java.util.concurrent.atomic.AtomicBoolean

data class ShizukuExecutionOutcome(
    val attempted: Boolean,
    val succeeded: Boolean,
    val methodUsed: String,
    val detail: String,
)

internal interface ShizukuRuntimeBridge {
    fun pingBinder(): Boolean
    fun checkSelfPermission(): Int
    fun requestPermission(requestCode: Int)
    fun executeProcess(args: Array<String>): Int
}

private object RealShizukuRuntimeBridge : ShizukuRuntimeBridge {
    override fun pingBinder(): Boolean = Shizuku.pingBinder()

    override fun checkSelfPermission(): Int = Shizuku.checkSelfPermission()

    override fun requestPermission(requestCode: Int) {
        Shizuku.requestPermission(requestCode)
    }

    override fun executeProcess(args: Array<String>): Int {
        val binder = Shizuku.getBinder()
            ?: throw IllegalStateException("Shizuku binder unavailable")
        val service = IShizukuService.Stub.asInterface(binder)
            ?: throw IllegalStateException("Shizuku service interface unavailable")
        val proc = service.newProcess(args, null, null)
            ?: throw IllegalStateException("Shizuku remote process unavailable")
        return try {
            proc.waitFor()
        } finally {
            runCatching { proc.destroy() }
        }
    }
}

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
    internal var runtimeBridge: ShizukuRuntimeBridge = RealShizukuRuntimeBridge
    internal var packageInstalledCheck: ((Context) -> Boolean)? = null

    private const val SHIZUKU_MANAGER_PKG = "moe.shizuku.privileged.api"
    const val SHIZUKU_PERMISSION_REQUEST_CODE: Int = 9042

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
        packageInstalledCheck?.let { return it(context) }
        return runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(SHIZUKU_MANAGER_PKG, 0)
            true
        }.getOrDefault(false)
    }

    fun requestPermissionIfNeeded(requestCode: Int = SHIZUKU_PERMISSION_REQUEST_CODE): Boolean {
        return runCatching {
            if (!runtimeBridge.pingBinder()) return@runCatching false
            if (runtimeBridge.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                return@runCatching true
            }
            runtimeBridge.requestPermission(requestCode)
            false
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
            val pingOk = runtimeBridge.pingBinder()
            val perm = runtimeBridge.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            if (!isUsable(optIn = true, shizukuInstalled = pingOk, permissionGranted = perm)) {
                return@runCatching ShizukuExecutionOutcome(
                    attempted = false,
                    succeeded = false,
                    methodUsed = "shizuku_permission_required",
                    detail = "Shizuku binder not active or permission not granted.",
                )
            }
            val exitCode = runtimeBridge.executeProcess(fixedArgs.toTypedArray())
            if (exitCode == 0) {
                ShizukuExecutionOutcome(
                    attempted = true,
                    succeeded = true,
                    methodUsed = "android_shizuku",
                    detail = "Executed enum-mapped Shizuku command for '$target' (exit=0).",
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
