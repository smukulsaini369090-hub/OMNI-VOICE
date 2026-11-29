package com.omnivoice.spoke

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Path
import android.graphics.Rect
import android.os.Build
import android.view.Display
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicReference

data class PrivacyCheckResult(
    val allowed: Boolean,
    val reason: String,
    val matchedRule: String? = null,
)

/**
 * Deterministic fail-closed privacy guard aligned with SECURITY_MATRIX.md Section 5.
 */
object PrivacyGuard {
    private val BLOCKED_PACKAGES = setOf(
        "1password",
        "com.agilebits.onepassword",
        "bitwarden",
        "com.x8bit.bitwarden",
        "keepass",
        "keepass2android",
        "keepassdx",
        "dashlane",
        "lastpass",
        "enpass",
        "nordpass",
        "protonpass",
        "torbrowser",
        "org.torproject.torbrowser",
        "ledger",
        "trezor",
        "exodus",
        "electrum",
        "com.phonepe.app",
        "net.one97.paytm",
        "com.google.android.apps.nbu.paisa.user",
        "com.coinbase.android",
        "io.metamask",
        "app.phantom",
        "com.paypal.android.p2pmobile",
    )

    private val BLOCKED_TITLE_REGEX = Regex(
        """(?i)\b(1password|bitwarden|keepass|lastpass|dashlane|vaultwarden|password manager|inprivate|incognito|private browsing|tor browser|bank|netbanking|chase|hdfc|icici|sbi online|upi|paypal|stripe dashboard|coinbase|metamask|phantom|checkout|credit card|windows security|user account control|enter password|unlock keychain|ssh passphrase|2fa|authenticator|recovery phrase|seed phrase)\b""",
    )

    private val TIER_2_CLICK_KEYWORDS = Regex(
        """(?i)(?:\b(?:send|submit|pay|buy|checkout|delete|transfer|confirm|reply|post|uninstall|overwrite)\b|save[-\s]?overwrite)""",
    )

    private val TIER_3_CLICK_KEYWORDS = Regex(
        """(?i)\b(?:upi\s+transfer|confirm\s+upi|send\s+money|wire\s+transfer|bank\s+transfer|crypto\s+sign|sign\s+transaction|confirm\s+transfer|approve\s+uac|user\s+account\s+control|run\s+as\s+administrator)\b""",
    )

    private val TIER_3_APP_IDENTIFIERS = Regex(
        """(?i)\b(su|sudo|magisk|superuser|pkexec|runas|regedit|bcdedit|powershell\.exe)\b""",
    )

    fun checkForeground(
        packageName: String?,
        windowTitle: String?,
        isFlagSecure: Boolean = false,
    ): PrivacyCheckResult {
        if (isFlagSecure) {
            return PrivacyCheckResult(
                allowed = false,
                reason = "Active window marks FLAG_SECURE; visual and UI inspection blocked.",
                matchedRule = "FLAG_SECURE",
            )
        }
        if (packageName.isNullOrBlank() || windowTitle.isNullOrBlank()) {
            return PrivacyCheckResult(
                allowed = false,
                reason = "Fail-closed privacy redaction: foreground metadata unavailable.",
                matchedRule = "MISSING_FOREGROUND_METADATA",
            )
        }
        val pkgLower = packageName.lowercase()
        val blockedPkg = BLOCKED_PACKAGES.firstOrNull { pkgLower == it || pkgLower.contains(it) }
        if (blockedPkg != null) {
            return PrivacyCheckResult(
                allowed = false,
                reason = "Foreground package '$packageName' matches privacy blocklist.",
                matchedRule = "process:$blockedPkg",
            )
        }
        val titleMatch = BLOCKED_TITLE_REGEX.find(windowTitle)
        if (titleMatch != null) {
            return PrivacyCheckResult(
                allowed = false,
                reason = "Foreground window title matches sensitive privacy pattern.",
                matchedRule = "title:${titleMatch.value}",
            )
        }
        return PrivacyCheckResult(allowed = true, reason = "ok")
    }

    fun isTier2ClickLabel(label: String?): Boolean {
        if (label.isNullOrBlank()) return false
        return TIER_2_CLICK_KEYWORDS.containsMatchIn(label)
    }

    fun isTier3ClickLabel(label: String?): Boolean {
        if (label.isNullOrBlank()) return false
        return TIER_3_CLICK_KEYWORDS.containsMatchIn(label)
    }

    fun isTier3ElevatedApp(appIdentifier: String): Boolean {
        return TIER_3_APP_IDENTIFIERS.containsMatchIn(appIdentifier)
    }
}

data class UiNodeSnapshot(
    val nodeId: String,
    val role: String,
    val label: String,
    val enabled: Boolean,
    val bounds: List<Int>,
)

data class UiTreeSnapshot(
    val windowTitle: String,
    val processName: String,
    val isFlagSecure: Boolean,
    val elements: List<UiNodeSnapshot>,
)

data class UiClickOutcome(
    val clicked: Boolean,
    val resolvedLabel: String?,
    val methodUsed: String,
)

data class ResolvedUiClickTarget(
    val node: AccessibilityNodeInfo?,
    val resolvedLabel: String?,
    val methodUsed: String,
    val tapX: Float?,
    val tapY: Float?,
)

data class AppLaunchOutcome(
    val launched: Boolean,
    val appIdentifier: String,
    val pidOrPackage: String?,
    val windowTitle: String?,
)

class OmniAccessibilityService : AccessibilityService() {

    @Volatile
    private var lastForegroundPackage: String = ""

    @Volatile
    private var lastWindowTitle: String = ""

    override fun onServiceConnected() {
        super.onServiceConnected()
        activeInstance.set(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString()
        if (!pkg.isNullOrBlank()) {
            lastForegroundPackage = pkg
        }
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            val titleText = event.text.firstOrNull()?.toString()
            if (!titleText.isNullOrBlank()) {
                lastWindowTitle = titleText
            }
        }
    }

    override fun onInterrupt() {
        // Accessibility interruption requires no persistent audio teardown here.
    }

    override fun onDestroy() {
        activeInstance.compareAndSet(this, null)
        super.onDestroy()
    }

    fun currentForegroundMetadata(): Triple<String, String, Boolean> {
        val root = rootInActiveWindow
        val pkg = root?.packageName?.toString()?.takeIf { it.isNotBlank() } ?: lastForegroundPackage
        val activeWindow = windows?.firstOrNull { it.isActive }
        val apiWindowTitle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            activeWindow?.title?.toString()
        } else {
            null
        }
        val title = apiWindowTitle?.takeIf { it.isNotBlank() }
            ?: lastWindowTitle.takeIf { it.isNotBlank() }
            ?: resolveAppLabel(pkg)
        val flagSecure = activeWindow?.let { isSecureWindowHeuristic(it) } ?: false
        return Triple(pkg, title, flagSecure)
    }

    fun inspectActiveTree(
        maxDepth: Int = 4,
        maxNodes: Int = 60,
        roleFilter: String? = null,
    ): UiTreeSnapshot? {
        val root = rootInActiveWindow ?: return null
        val (pkg, title, flagSecure) = currentForegroundMetadata()

        val boundedDepth = maxDepth.coerceIn(1, 8)
        val boundedNodes = maxNodes.coerceIn(1, 150)
        val normalizedRoleFilter = roleFilter?.trim()?.lowercase()?.takeIf { it.isNotBlank() }

        val elements = ArrayList<UiNodeSnapshot>(boundedNodes)
        val queue = ArrayDeque<Pair<AccessibilityNodeInfo, Int>>()
        queue.add(root to 0)
        var nodeCounter = 0

        while (queue.isNotEmpty() && elements.size < boundedNodes) {
            val (node, depth) = queue.removeFirst()
            val role = mapNodeRole(node)
            val matchesRole = normalizedRoleFilter == null || role.lowercase().contains(normalizedRoleFilter)

            val rawLabel = when {
                node.isPassword -> PASSWORD_MASK
                !node.text.isNullOrBlank() -> node.text.toString()
                !node.contentDescription.isNullOrBlank() -> node.contentDescription.toString()
                else -> ""
            }
            val safeLabel = if (rawLabel == PASSWORD_MASK) {
                PASSWORD_MASK
            } else {
                TextQuarantineSanitizer.neutralizeBreakoutTags(
                    TextQuarantineSanitizer.stripControlAndAnsi(rawLabel),
                )
            }

            if (matchesRole && (safeLabel.isNotBlank() || node.isClickable || node.isFocusable)) {
                val rect = Rect()
                node.getBoundsInScreen(rect)
                val nodeId = node.viewIdResourceName?.takeIf { it.isNotBlank() } ?: "node_$nodeCounter"
                elements.add(
                    UiNodeSnapshot(
                        nodeId = nodeId,
                        role = role,
                        label = safeLabel,
                        enabled = node.isEnabled,
                        bounds = listOf(rect.left, rect.top, rect.right, rect.bottom),
                    ),
                )
            }
            nodeCounter++

            if (depth < boundedDepth) {
                for (i in 0 until node.childCount) {
                    val child = node.getChild(i) ?: continue
                    queue.add(child to (depth + 1))
                }
            }
        }

        return UiTreeSnapshot(
            windowTitle = TextQuarantineSanitizer.stripControlAndAnsi(title),
            processName = pkg,
            isFlagSecure = flagSecure,
            elements = elements,
        )
    }

    fun resolveClickTarget(
        nodeId: String? = null,
        labelQuery: String? = null,
        coordinates: List<Int>? = null,
    ): ResolvedUiClickTarget? {
        val root = rootInActiveWindow
        if (root != null && (!nodeId.isNullOrBlank() || !labelQuery.isNullOrBlank())) {
            val matched = findNode(root, nodeId, labelQuery)
            if (matched != null) {
                val label = extractNodeLabel(matched)
                val rect = Rect()
                matched.getBoundsInScreen(rect)
                val tapX = if (!rect.isEmpty) rect.centerX().toFloat() else null
                val tapY = if (!rect.isEmpty) rect.centerY().toFloat() else null
                if (matched.isClickable || matched.isLongClickable || !rect.isEmpty) {
                    return ResolvedUiClickTarget(
                        node = matched,
                        resolvedLabel = label,
                        methodUsed = "accessibility_node",
                        tapX = tapX,
                        tapY = tapY,
                    )
                }
            }
        }

        if (coordinates != null && coordinates.size == 2) {
            val x = coordinates[0]
            val y = coordinates[1]
            val nodeAtPoint = root?.let { findNodeAtPoint(it, x, y) }
            val resolvedLabel = nodeAtPoint?.let { extractNodeLabel(it) }
            return ResolvedUiClickTarget(
                node = null,
                resolvedLabel = resolvedLabel,
                methodUsed = "coordinate_fallback",
                tapX = x.toFloat(),
                tapY = y.toFloat(),
            )
        }

        return null
    }

    fun executeResolvedClick(
        target: ResolvedUiClickTarget,
        clickType: String = "single",
    ): UiClickOutcome {
        val node = target.node
        if (node != null) {
            val action = if (clickType == "right") {
                AccessibilityNodeInfo.ACTION_LONG_CLICK
            } else {
                AccessibilityNodeInfo.ACTION_CLICK
            }
            if (node.isClickable || node.isLongClickable) {
                val ok = node.performAction(action)
                if (clickType == "double" && ok) {
                    node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                }
                return UiClickOutcome(
                    clicked = ok,
                    resolvedLabel = target.resolvedLabel,
                    methodUsed = target.methodUsed,
                )
            }
        }

        val x = target.tapX
        val y = target.tapY
        if (x != null && y != null) {
            val ok = dispatchTapGesture(x, y, clickType)
            return UiClickOutcome(
                clicked = ok,
                resolvedLabel = target.resolvedLabel,
                methodUsed = target.methodUsed,
            )
        }

        return UiClickOutcome(
            clicked = false,
            resolvedLabel = target.resolvedLabel,
            methodUsed = target.methodUsed,
        )
    }

    private fun extractNodeLabel(node: AccessibilityNodeInfo): String? {
        return if (node.isPassword) {
            PASSWORD_MASK
        } else {
            val raw = node.text?.toString()
                ?: node.contentDescription?.toString()
                ?: node.viewIdResourceName
            raw?.let { TextQuarantineSanitizer.stripControlAndAnsi(it) }
        }
    }

    private fun findNodeAtPoint(
        root: AccessibilityNodeInfo,
        x: Int,
        y: Int,
    ): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var bestMatch: AccessibilityNodeInfo? = null
        var bestArea = Long.MAX_VALUE
        var visited = 0
        val rect = Rect()
        while (queue.isNotEmpty() && visited < MAX_A11Y_TRAVERSAL_NODES) {
            val current = queue.removeFirst()
            visited++
            current.getBoundsInScreen(rect)
            if (!rect.isEmpty && rect.contains(x, y)) {
                val area = rect.width().toLong() * rect.height().toLong()
                if (area <= bestArea && !extractNodeLabel(current).isNullOrBlank()) {
                    bestArea = area
                    bestMatch = current
                }
                for (i in 0 until current.childCount) {
                    val child = current.getChild(i) ?: continue
                    queue.add(child)
                }
            }
        }
        return bestMatch
    }

    fun performGlobalNavigation(actionName: String): Boolean {
        return when (actionName) {
            "back" -> performGlobalAction(GLOBAL_ACTION_BACK)
            "home", "minimize" -> performGlobalAction(GLOBAL_ACTION_HOME)
            "recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
            "lock", "display_off", "sleep" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN)
                } else {
                    false
                }
            }
            else -> false
        }
    }

    fun captureScreenshotBitmap(onResult: (Bitmap?) -> Unit) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            onResult(null)
            return
        }
        takeScreenshot(
            Display.DEFAULT_DISPLAY,
            mainExecutor,
            object : TakeScreenshotCallback {
                override fun onSuccess(screenshot: ScreenshotResult) {
                    val hardwareBitmap = Bitmap.wrapHardwareBuffer(
                        screenshot.hardwareBuffer,
                        screenshot.colorSpace,
                    )
                    val softwareBitmap = hardwareBitmap?.copy(Bitmap.Config.ARGB_8888, false)
                    screenshot.hardwareBuffer.close()
                    hardwareBitmap?.recycle()
                    onResult(softwareBitmap)
                }

                override fun onFailure(errorCode: Int) {
                    onResult(null)
                }
            },
        )
    }

    private fun findNode(
        root: AccessibilityNodeInfo,
        nodeId: String?,
        labelQuery: String?,
    ): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var idx = 0
        while (queue.isNotEmpty() && idx < MAX_A11Y_TRAVERSAL_NODES) {
            val current = queue.removeFirst()
            val syntheticId = current.viewIdResourceName?.takeIf { it.isNotBlank() } ?: "node_$idx"
            val idMatch = !nodeId.isNullOrBlank() &&
                (syntheticId == nodeId || current.viewIdResourceName == nodeId)
            val labelText = if (current.isPassword) "" else current.text?.toString().orEmpty()
            val descText = if (current.isPassword) "" else current.contentDescription?.toString().orEmpty()
            val labelMatch = !labelQuery.isNullOrBlank() && (
                labelText.contains(labelQuery, ignoreCase = true) ||
                    descText.contains(labelQuery, ignoreCase = true)
                )
            if (idMatch || labelMatch) {
                return current
            }
            idx++
            for (i in 0 until current.childCount) {
                val child = current.getChild(i) ?: continue
                queue.add(child)
            }
        }
        return null
    }

    private fun dispatchTapGesture(x: Float, y: Float, clickType: String): Boolean {
        val path = Path().apply { moveTo(x, y) }
        val durationMs = if (clickType == "right") 650L else 50L
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
        val builder = GestureDescription.Builder().addStroke(stroke)
        if (clickType == "double") {
            val secondPath = Path().apply { moveTo(x, y) }
            builder.addStroke(GestureDescription.StrokeDescription(secondPath, 110L, 50L))
        }
        return dispatchGesture(builder.build(), null, null)
    }

    private fun isSecureWindowHeuristic(window: AccessibilityWindowInfo): Boolean {
        // Android AccessibilityWindowInfo does not expose FLAG_SECURE directly on all APIs;
        // check accessibility visibility attributes and fail closed on private/credential layers.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val title = window.title?.toString().orEmpty()
            if (title.contains("private", ignoreCase = true) || title.contains("incognito", ignoreCase = true)) {
                return true
            }
        }
        return false
    }

    private fun mapNodeRole(node: AccessibilityNodeInfo): String {
        val className = node.className?.toString() ?: return "View"
        return className.substringAfterLast('.').ifBlank { className }
    }

    private fun resolveAppLabel(packageName: String): String {
        if (packageName.isBlank()) return ""
        return runCatching {
            val info = packageManager.getApplicationInfo(packageName, 0)
            packageManager.getApplicationLabel(info).toString()
        }.getOrDefault(packageName)
    }

    companion object {
        const val PASSWORD_MASK: String = "[REDACTED_PASSWORD]"
        const val MAX_A11Y_TRAVERSAL_NODES: Int = 1000
        private val activeInstance = AtomicReference<OmniAccessibilityService?>(null)

        fun currentInstance(): OmniAccessibilityService? = activeInstance.get()

        fun launchApplication(
            context: Context,
            appIdentifier: String,
            focusAfterLaunch: Boolean = true,
        ): AppLaunchOutcome? {
            val pm = context.packageManager
            val aliasMap = mapOf(
                "settings" to "com.android.settings",
                "chrome" to "com.android.chrome",
                "clock" to "com.google.android.deskclock",
                "calculator" to "com.google.android.calculator",
                "calendar" to "com.google.android.calendar",
                "camera" to "com.android.camera2",
                "files" to "com.google.android.documentsui",
                "youtube" to "com.google.android.youtube",
                "spotify" to "com.spotify.music",
                "maps" to "com.google.android.apps.maps",
            )
            val directPackage = aliasMap[appIdentifier.trim().lowercase()] ?: appIdentifier.trim()

            var resolvedPackage: String? = null
            var launchIntent: Intent? = pm.getLaunchIntentForPackage(directPackage)
            if (launchIntent != null) {
                resolvedPackage = directPackage
            } else {
                val installed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledApplications(0)
                }
                for (app in installed) {
                    val label = pm.getApplicationLabel(app).toString()
                    if (label.equals(appIdentifier, ignoreCase = true) ||
                        label.contains(appIdentifier, ignoreCase = true)
                    ) {
                        val candidateIntent = pm.getLaunchIntentForPackage(app.packageName)
                        if (candidateIntent != null) {
                            resolvedPackage = app.packageName
                            launchIntent = candidateIntent
                            break
                        }
                    }
                }
            }

            if (launchIntent == null || resolvedPackage == null) {
                return null
            }

            launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (focusAfterLaunch) {
                launchIntent.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
            }
            context.startActivity(launchIntent)
            val appTitle = runCatching {
                val info = pm.getApplicationInfo(resolvedPackage, 0)
                pm.getApplicationLabel(info).toString()
            }.getOrNull()

            return AppLaunchOutcome(
                launched = true,
                appIdentifier = appIdentifier,
                pidOrPackage = resolvedPackage,
                windowTitle = appTitle,
            )
        }
    }
}
