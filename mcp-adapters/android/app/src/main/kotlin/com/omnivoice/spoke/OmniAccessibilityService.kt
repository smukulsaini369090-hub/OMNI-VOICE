package com.omnivoice.spoke

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Path
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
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

    fun dictateIntoFocusedNode(text: String, pressEnter: Boolean): Pair<Boolean, String> {
        val (pkg, title, flagSecure) = currentForegroundMetadata()
        val priv = PrivacyGuard.checkForeground(pkg, title, flagSecure)
        if (!priv.allowed) {
            return Pair(false, "TIER_3:${priv.reason}")
        }
        val pkgLow = pkg.lowercase()
        val titleLow = title.lowercase()
        if (pkgLow.contains("termux") || pkgLow.contains("androidterm") || pkgLow.contains("terminal") ||
            titleLow.contains("password") || titleLow.contains("passcode") || titleLow.contains("incognito")
        ) {
            return Pair(false, "TIER_3:Blocked dictation in sensitive or terminal app ($pkg)")
        }
        val root = rootInActiveWindow ?: return Pair(false, "PERMISSION:No active accessibility window")
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
            ?: return Pair(false, "TARGET:No editable input field currently focused")
        if (focused.isPassword) {
            return Pair(false, "TIER_3:Blocked dictation inside password input field")
        }
        if (!focused.isEditable) {
            return Pair(false, "TARGET:Focused UI node is not editable")
        }
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        }
        val setOk = focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        if (setOk && pressEnter && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            focused.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
        }
        return if (setOk) {
            Pair(true, "$pkg|$title")
        } else {
            Pair(false, "TARGET:Accessibility input action was declined by target field")
        }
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

    fun performUniversalShortcut(action: String, repeat: Int): Pair<Boolean, String> {
        val (pkg, title, flagSecure) = currentForegroundMetadata()
        val priv = PrivacyGuard.checkForeground(pkg, title, flagSecure)
        if (!priv.allowed) {
            return Pair(false, "PRIVACY:${priv.reason}")
        }

        val editActions = setOf(
            "copy",
            "paste",
            "cut",
            "select_all",
            "undo",
            "redo",
            "find",
            "save",
            "enter",
            "delete_selection",
        )
        val pkgLow = pkg.lowercase()
        val titleLow = title.lowercase()
        if (action in editActions && (
                pkgLow.contains("termux") ||
                    pkgLow.contains("androidterm") ||
                    pkgLow.contains("terminal") ||
                    titleLow.contains("password") ||
                    titleLow.contains("passcode") ||
                    titleLow.contains("incognito")
                )
        ) {
            return Pair(false, "TIER_3:Blocked Tier-3 shortcut '$action' inside restricted app ($pkg)")
        }

        val count = repeat.coerceIn(1, 5)
        val root = rootInActiveWindow
        val focused = root?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
            ?: root?.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
        if (action in editActions && focused?.isPassword == true) {
            return Pair(false, "TIER_3:Blocked Tier-3 shortcut '$action' inside password input field")
        }

        val outcome: Pair<Boolean, String> = when (action) {
            "alt_tab", "prev_window", "task_view" -> {
                var ok = false
                repeat(count) { ok = performGlobalAction(GLOBAL_ACTION_RECENTS) || ok }
                ok to "GLOBAL_ACTION_RECENTS"
            }
            "show_desktop", "minimize_window" -> {
                performGlobalAction(GLOBAL_ACTION_HOME) to "GLOBAL_ACTION_HOME"
            }
            "snap_left", "snap_right" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    performGlobalAction(GLOBAL_ACTION_TOGGLE_SPLIT_SCREEN) to "GLOBAL_ACTION_TOGGLE_SPLIT_SCREEN"
                } else {
                    return Pair(
                        false,
                        "UNSUPPORTED:Split-screen global toggle requires Android 12+ (API 31)",
                    )
                }
            }
            "escape", "back" -> {
                var ok = false
                repeat(count) { ok = performGlobalAction(GLOBAL_ACTION_BACK) || ok }
                ok to "GLOBAL_ACTION_BACK"
            }
            "copy" -> {
                val target = focused ?: return Pair(false, "TARGET:No focused node available to copy")
                target.performAction(AccessibilityNodeInfo.ACTION_COPY) to "ACTION_COPY"
            }
            "paste" -> {
                val target = focused ?: return Pair(false, "TARGET:No focused editable node available to paste")
                target.performAction(AccessibilityNodeInfo.ACTION_PASTE) to "ACTION_PASTE"
            }
            "cut" -> {
                val target = focused ?: return Pair(false, "TARGET:No focused node available to cut")
                target.performAction(AccessibilityNodeInfo.ACTION_CUT) to "ACTION_CUT"
            }
            "select_all" -> {
                val target = focused ?: return Pair(false, "TARGET:No focused node available to select")
                val len = target.text?.length ?: 0
                val bundle = Bundle().apply {
                    putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
                    putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, len)
                }
                target.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, bundle) to "ACTION_SET_SELECTION"
            }
            "enter" -> {
                val target = focused ?: return Pair(false, "TARGET:No focused input node for Enter action")
                val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    target.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                } else {
                    target.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                }
                ok to "ACTION_IME_ENTER"
            }
            "delete_selection" -> {
                val target = focused ?: return Pair(false, "TARGET:No focused editable node to delete selection")
                val clearBundle = Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, "")
                }
                val ok = target.performAction(AccessibilityNodeInfo.ACTION_CUT) ||
                    target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, clearBundle)
                ok to "ACTION_DELETE_SELECTION"
            }
            "page_down" -> {
                return performViewportScroll("down", 2 * count, null).let { (ok, detail) ->
                    if (ok) Pair(true, "ACTION_SCROLL_FORWARD|$pkg|$title") else Pair(false, detail)
                }
            }
            "page_up" -> {
                return performViewportScroll("up", 2 * count, null).let { (ok, detail) ->
                    if (ok) Pair(true, "ACTION_SCROLL_BACKWARD|$pkg|$title") else Pair(false, detail)
                }
            }
            else -> {
                return Pair(
                    false,
                    "UNSUPPORTED:Android does not expose a native global OS shortcut for '$action'",
                )
            }
        }

        return if (outcome.first) {
            Pair(true, "${outcome.second}|$pkg|$title")
        } else {
            Pair(false, "TARGET:Android Accessibility declined shortcut '${outcome.second}'")
        }
    }

    fun performViewportScroll(
        direction: String,
        amount: Int,
        coordinates: List<Int>?,
    ): Pair<Boolean, String> {
        val (pkg, title, flagSecure) = currentForegroundMetadata()
        val priv = PrivacyGuard.checkForeground(pkg, title, flagSecure)
        if (!priv.allowed) {
            return Pair(false, "PRIVACY:${priv.reason}")
        }

        val root = rootInActiveWindow
        val notches = amount.coerceIn(1, 20)
        val forward = direction == "down" || direction == "right"
        val nodeAction = if (forward) {
            AccessibilityNodeInfo.ACTION_SCROLL_FORWARD
        } else {
            AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
        }

        if (root != null && coordinates == null) {
            val scrollable = findScrollableNode(root)
            if (scrollable != null) {
                val steps = ((notches + 4) / 5).coerceIn(1, 4)
                var anyOk = false
                repeat(steps) {
                    if (scrollable.performAction(nodeAction)) {
                        anyOk = true
                    }
                }
                if (anyOk) {
                    return Pair(true, "$pkg|$title")
                }
            }
        }

        val gestureOk = dispatchScrollGesture(direction, notches, coordinates)
        return if (gestureOk) {
            Pair(true, "$pkg|$title")
        } else {
            Pair(false, "TARGET:No scrollable container or gesture target responded in active window")
        }
    }

    private fun findScrollableNode(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        while (queue.isNotEmpty() && visited < MAX_A11Y_TRAVERSAL_NODES) {
            val current = queue.removeFirst()
            visited++
            if (current.isScrollable) {
                return current
            }
            for (i in 0 until current.childCount) {
                val child = current.getChild(i) ?: continue
                queue.add(child)
            }
        }
        return null
    }

    private fun dispatchScrollGesture(
        direction: String,
        amount: Int,
        coordinates: List<Int>?,
    ): Boolean {
        val metrics = resources.displayMetrics
        val cx = (coordinates?.getOrNull(0)?.toFloat() ?: (metrics.widthPixels / 2f))
            .coerceIn(20f, (metrics.widthPixels - 20).coerceAtLeast(40).toFloat())
        val cy = (coordinates?.getOrNull(1)?.toFloat() ?: (metrics.heightPixels / 2f))
            .coerceIn(20f, (metrics.heightPixels - 20).coerceAtLeast(40).toFloat())

        val dist = ((metrics.heightPixels * 0.12f) + (amount * 18f)).coerceIn(140f, metrics.heightPixels * 0.45f)
        val (endX, endY) = when (direction) {
            "down" -> cx to (cy - dist).coerceAtLeast(20f)
            "up" -> cx to (cy + dist).coerceAtMost((metrics.heightPixels - 20).toFloat())
            "right" -> (cx - dist).coerceAtLeast(20f) to cy
            else -> (cx + dist).coerceAtMost((metrics.widthPixels - 20).toFloat()) to cy
        }
        val path = Path().apply {
            moveTo(cx, cy)
            lineTo(endX, endY)
        }
        val duration = (180L + (amount * 8L)).coerceIn(180L, 420L)
        val stroke = GestureDescription.StrokeDescription(path, 0L, duration)
        return dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }

    data class ScreenTextHit(
        val matchedText: String,
        val bounds: List<Int>,
        val center: List<Int>,
    )

    data class ScreenFindTextResult(
        val allowed: Boolean,
        val errorCode: String?,
        val errorMessage: String?,
        val pkg: String,
        val title: String,
        val hits: List<ScreenTextHit>,
        val clicked: Boolean,
    )

    fun findTextOnScreen(
        query: String,
        click: Boolean,
        clickType: String,
        occurrence: Int,
        matchCase: Boolean,
        confirmationNonce: String?,
    ): ScreenFindTextResult {
        val (pkg, title, flagSecure) = currentForegroundMetadata()
        val priv = PrivacyGuard.checkForeground(pkg, title, flagSecure)
        if (!priv.allowed) {
            return ScreenFindTextResult(false, "PRIVACY_REDACTED", priv.reason, pkg, title, emptyList(), false)
        }
        val root = rootInActiveWindow
            ?: return ScreenFindTextResult(
                false,
                "PERMISSION_REQUIRED",
                "No active accessibility window",
                pkg,
                title,
                emptyList(),
                false,
            )

        val qClean = query.trim()
        val qCmp = if (matchCase) qClean else qClean.lowercase()
        val rawMatches = ArrayList<Pair<Int, Pair<ScreenTextHit, AccessibilityNodeInfo>>>()
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        val rect = Rect()

        while (queue.isNotEmpty() && visited < MAX_A11Y_TRAVERSAL_NODES) {
            val current = queue.removeFirst()
            visited++
            if (!current.isPassword && current.isEnabled) {
                current.getBoundsInScreen(rect)
                if (!rect.isEmpty && rect.width() > 0 && rect.height() > 0) {
                    val hintVal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        current.hintText?.toString().orEmpty()
                    } else {
                        ""
                    }
                    val txt = current.text?.toString()?.takeIf { it.isNotBlank() }
                        ?: current.contentDescription?.toString()?.takeIf { it.isNotBlank() }
                        ?: hintVal.takeIf { it.isNotBlank() }
                        ?: ""
                    val cleaned = txt.trim()
                    if (cleaned.isNotEmpty()) {
                        val cmp = if (matchCase) cleaned else cleaned.lowercase()
                        if (cmp.contains(qCmp)) {
                            val rank = when {
                                cmp == qCmp -> 0
                                cmp.startsWith(qCmp) -> 1
                                else -> 2
                            }
                            val cx = (rect.left + rect.right) / 2
                            val cy = (rect.top + rect.bottom) / 2
                            val hit = ScreenTextHit(
                                matchedText = cleaned,
                                bounds = listOf(rect.left, rect.top, rect.right, rect.bottom),
                                center = listOf(cx, cy),
                            )
                            rawMatches.add(rank to (hit to current))
                        }
                    }
                }
            }
            for (i in 0 until current.childCount) {
                val child = current.getChild(i) ?: continue
                queue.add(child)
            }
        }

        val sorted = rawMatches
            .sortedWith(compareBy({ it.first }, { it.second.first.bounds[1] }, { it.second.first.bounds[0] }))
            .take(10)
        val hits = sorted.map { it.second.first }
        if (hits.isEmpty()) {
            return ScreenFindTextResult(true, null, null, pkg, title, emptyList(), false)
        }

        var didClick = false
        if (click) {
            val targetPair = sorted[(occurrence - 1).coerceIn(0, sorted.lastIndex)].second
            val hit = targetPair.first
            val targetNode = targetPair.second
            if (PrivacyGuard.isTier3ClickLabel(hit.matchedText)) {
                return ScreenFindTextResult(
                    false,
                    "POLICY_TIER_3_BLOCKED",
                    "Blocked Tier-3 financial/UAC screen text click target '${hit.matchedText}'",
                    pkg,
                    title,
                    hits,
                    false,
                )
            }
            if (PrivacyGuard.isTier2ClickLabel(hit.matchedText) && confirmationNonce.isNullOrBlank()) {
                return ScreenFindTextResult(
                    false,
                    "POLICY_TIER_2_REQUIRED",
                    "Clicking matched screen text '${hit.matchedText.take(60)}' requires voice confirmation",
                    pkg,
                    title,
                    hits,
                    false,
                )
            }
            var clickable: AccessibilityNodeInfo? = targetNode
            var hops = 0
            while (clickable != null && !clickable.isClickable && hops < 3) {
                clickable = clickable.parent
                hops++
            }
            val nodeAction = if (clickType == "right") {
                AccessibilityNodeInfo.ACTION_LONG_CLICK
            } else {
                AccessibilityNodeInfo.ACTION_CLICK
            }
            didClick = if (clickable != null && clickable.isClickable) {
                val ok = clickable.performAction(nodeAction)
                if (clickType == "double" && ok) {
                    clickable.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                }
                ok
            } else {
                dispatchTapGesture(hit.center[0].toFloat(), hit.center[1].toFloat(), clickType)
            }
        }
        return ScreenFindTextResult(true, null, null, pkg, title, hits, didClick)
    }

    fun performInAppSearch(query: String, submit: Boolean, mode: String): Pair<Boolean, String> {
        val (pkg, title, flagSecure) = currentForegroundMetadata()
        val priv = PrivacyGuard.checkForeground(pkg, title, flagSecure)
        if (!priv.allowed) {
            return Pair(false, "PRIVACY:${priv.reason}")
        }
        val pkgLow = pkg.lowercase()
        if (pkgLow.contains("termux") || pkgLow.contains("androidterm") || pkgLow.contains("terminal")) {
            return Pair(false, "TIER_3:Blocked in-app search inside terminal ($pkg)")
        }
        val root = rootInActiveWindow ?: return Pair(false, "PERMISSION:No active accessibility window")
        val searchRegex = Regex("(?i)\\b(?:search|find|filter|lookup)\\b")
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.add(root)
        var visited = 0
        var searchInput: AccessibilityNodeInfo? = null
        var searchButton: AccessibilityNodeInfo? = null

        while (queue.isNotEmpty() && visited < MAX_A11Y_TRAVERSAL_NODES) {
            val current = queue.removeFirst()
            visited++
            val hintVal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                current.hintText?.toString().orEmpty()
            } else {
                ""
            }
            val combinedText = listOfNotNull(
                current.text?.toString(),
                current.contentDescription?.toString(),
                hintVal,
                current.viewIdResourceName,
            ).joinToString(" ")
            if (!current.isPassword && current.isEnabled && searchRegex.containsMatchIn(combinedText)) {
                if (current.isEditable && searchInput == null) {
                    searchInput = current
                    break
                } else if (current.isClickable && searchButton == null) {
                    searchButton = current
                }
            }
            for (i in 0 until current.childCount) {
                val child = current.getChild(i) ?: continue
                queue.add(child)
            }
        }

        if (searchInput == null && searchButton != null && mode != "find_in_page") {
            searchButton.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            val updatedRoot = rootInActiveWindow
            searchInput = updatedRoot?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                ?.takeIf { !it.isPassword && it.isEditable }
        }

        val target = searchInput
            ?: return Pair(false, "TARGET:No editable Search field found in current Android screen")
        if (target.isPassword) {
            return Pair(false, "TIER_3:Blocked search typing into password field")
        }
        target.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, query)
        }
        val ok = target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
        if (ok && submit && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            target.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
        }
        return if (ok) {
            val strategy = if (searchButton != null) "uia_search_button" else "uia_search_input"
            Pair(true, "$strategy|$pkg|$title")
        } else {
            Pair(false, "TARGET:Android Search field rejected text input")
        }
    }

    data class QuickSettingsToggleResult(
        val ok: Boolean,
        val state: String,
        val changed: Boolean,
        val alreadyInState: Boolean,
        val detail: String,
    )

    fun controlQuickSetting(target: String, action: String): QuickSettingsToggleResult {
        val labelAliases = QS_TILE_LABELS[target]
            ?: return QuickSettingsToggleResult(
                ok = false,
                state = "unavailable",
                changed = false,
                alreadyInState = false,
                detail = "No Quick Settings tile alias configured for '$target'.",
            )
        if (!performGlobalAction(GLOBAL_ACTION_QUICK_SETTINGS)) {
            return QuickSettingsToggleResult(
                ok = false,
                state = "unknown",
                changed = false,
                alreadyInState = false,
                detail = "Failed to open Android Quick Settings shade.",
            )
        }
        SystemClock.sleep(360L)
        var tileNode = findQuickSettingsTile(labelAliases)
        if (tileNode == null) {
            // Swipe across Quick Settings pages on Pixel/AOSP, Samsung One UI, and Oppo ColorOS
            val dm = resources.displayMetrics
            val y = dm.heightPixels * 0.25f
            dispatchSwipeGesture(dm.widthPixels * 0.8f, y, dm.widthPixels * 0.2f, y)
            SystemClock.sleep(280L)
            tileNode = findQuickSettingsTile(labelAliases)
        }
        if (tileNode == null) {
            performGlobalAction(GLOBAL_ACTION_BACK)
            return QuickSettingsToggleResult(
                ok = false,
                state = "unavailable",
                changed = false,
                alreadyInState = false,
                detail = "Quick Settings tile '${labelAliases.first()}' not visible on active shade.",
            )
        }

        val currentState = inspectQsTileState(tileNode)
        if (action == "status") {
            performGlobalAction(GLOBAL_ACTION_BACK)
            return QuickSettingsToggleResult(
                ok = true,
                state = currentState,
                changed = false,
                alreadyInState = false,
                detail = "${labelAliases.first()} tile is currently $currentState.",
            )
        }

        val desired = when (action) {
            "on" -> "on"
            "off" -> "off"
            else -> if (currentState == "on") "off" else "on"
        }
        if ((action == "on" || action == "off") && currentState == desired) {
            performGlobalAction(GLOBAL_ACTION_BACK)
            return QuickSettingsToggleResult(
                ok = true,
                state = currentState,
                changed = false,
                alreadyInState = true,
                detail = "${labelAliases.first()} is already $currentState.",
            )
        }

        var clicked = tileNode.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        if (!clicked) {
            val bounds = Rect()
            tileNode.getBoundsInScreen(bounds)
            if (!bounds.isEmpty) {
                clicked = dispatchTapGesture(bounds.exactCenterX(), bounds.exactCenterY(), "single")
            }
        }
        SystemClock.sleep(220L)
        val afterTile = findQuickSettingsTile(labelAliases)
        val afterState = if (afterTile != null) {
            inspectQsTileState(afterTile).takeIf { it != "unknown" } ?: desired
        } else {
            desired
        }
        performGlobalAction(GLOBAL_ACTION_BACK)
        return if (clicked) {
            QuickSettingsToggleResult(
                ok = true,
                state = afterState,
                changed = true,
                alreadyInState = false,
                detail = "${labelAliases.first()} set to $afterState via Android Quick Settings.",
            )
        } else {
            QuickSettingsToggleResult(
                ok = false,
                state = currentState,
                changed = false,
                alreadyInState = false,
                detail = "Android Quick Settings tile '${labelAliases.first()}' declined click.",
            )
        }
    }

    private fun findQuickSettingsTile(aliases: List<String>): AccessibilityNodeInfo? {
        val candidateRoots = mutableListOf<AccessibilityNodeInfo>()
        rootInActiveWindow?.let { candidateRoots.add(it) }
        for (win in windows) {
            win.root?.let { candidateRoots.add(it) }
        }
        for (root in candidateRoots) {
            val queue = ArrayDeque<AccessibilityNodeInfo>()
            queue.add(root)
            var visited = 0
            while (queue.isNotEmpty() && visited < MAX_A11Y_TRAVERSAL_NODES) {
                val cur = queue.removeFirst()
                visited++
                val textVal = cur.text?.toString().orEmpty().trim()
                val descVal = cur.contentDescription?.toString().orEmpty().trim()
                val stateVal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    cur.stateDescription?.toString().orEmpty().trim()
                } else {
                    ""
                }
                val combined = "$textVal $descVal $stateVal".lowercase()
                if (combined.isNotBlank() && aliases.any { a ->
                        val low = a.lowercase()
                        textVal.equals(low, ignoreCase = true) ||
                            descVal.equals(low, ignoreCase = true) ||
                            descVal.startsWith("$low,", ignoreCase = true) ||
                            textVal.startsWith(low, ignoreCase = true)
                    }
                ) {
                    return cur
                }
                for (i in 0 until cur.childCount) {
                    cur.getChild(i)?.let { queue.add(it) }
                }
            }
        }
        return null
    }

    private fun inspectQsTileState(node: AccessibilityNodeInfo): String {
        if (node.isCheckable) {
            return if (node.isChecked) "on" else "off"
        }
        if (node.isSelected) {
            return "on"
        }
        val stateDesc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            node.stateDescription?.toString().orEmpty().lowercase()
        } else {
            ""
        }
        val contentDesc = node.contentDescription?.toString().orEmpty().lowercase()
        val combined = "$stateDesc $contentDesc"
        return when {
            combined.contains(" on") || stateDesc == "on" || combined.contains("active") || combined.contains("enabled") -> "on"
            combined.contains(" off") || stateDesc == "off" || combined.contains("disabled") -> "off"
            else -> "unknown"
        }
    }

    private fun dispatchSwipeGesture(x1: Float, y1: Float, x2: Float, y2: Float): Boolean {
        val path = Path().apply {
            moveTo(x1, y1)
            lineTo(x2, y2)
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, 180L)
        return dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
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

        val QS_TILE_LABELS: Map<String, List<String>> = mapOf(
            "wifi" to listOf("Wi-Fi", "Internet", "WLAN"),
            "bluetooth" to listOf("Bluetooth"),
            "airplane_mode" to listOf("Airplane mode", "Flight mode"),
            "hotspot" to listOf("Hotspot", "Mobile Hotspot", "Personal hotspot", "Wi-Fi hotspot"),
            "mobile_data" to listOf("Mobile data", "Cellular data", "5G/4G"),
            "night_light" to listOf("Night Light", "Eye comfort shield", "Eye comfort"),
            "battery_saver" to listOf("Battery Saver", "Power saving", "Power saving mode"),
            "dnd" to listOf("Do Not Disturb", "Do not disturb", "Silent mode"),
            "location" to listOf("Location", "GPS"),
            "rotation_lock" to listOf("Auto-rotate", "Portrait", "Rotation lock", "Screen rotation"),
            "cast" to listOf("Cast", "Screen cast", "Smart View", "Screencast"),
            "dark_theme" to listOf("Dark theme", "Dark mode"),
            "flashlight" to listOf("Flashlight", "Torch"),
        )

        fun currentInstance(): OmniAccessibilityService? = activeInstance.get()

        fun launchApplication(
            context: Context,
            appIdentifier: String,
            focusAfterLaunch: Boolean = true,
        ): AppLaunchOutcome? {
            val pm = context.packageManager
            val aliasMap = mapOf(
                "settings" to "com.android.settings",
                "brave" to "com.brave.browser",
                "chrome" to "com.android.chrome",
                "edge" to "com.microsoft.emmx",
                "msedge" to "com.microsoft.emmx",
                "firefox" to "org.mozilla.firefox",
                "clock" to "com.google.android.deskclock",
                "calculator" to "com.google.android.calculator",
                "calendar" to "com.google.android.calendar",
                "camera" to "com.android.camera2",
                "webcam" to "com.android.camera2",
                "on camera" to "com.android.camera2",
                "open camera" to "com.android.camera2",
                "कैमरा" to "com.android.camera2",
                "ओपन कैमरा" to "com.android.camera2",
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
                val mainIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                val resolveInfos = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.queryIntentActivities(mainIntent, PackageManager.ResolveInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.queryIntentActivities(mainIntent, 0)
                }
                for (info in resolveInfos) {
                    val pkgName = info.activityInfo?.packageName ?: continue
                    val label = info.loadLabel(pm).toString()
                    if (label.equals(appIdentifier, ignoreCase = true) ||
                        label.contains(appIdentifier, ignoreCase = true)
                    ) {
                        val candidateIntent = pm.getLaunchIntentForPackage(pkgName)
                        if (candidateIntent != null) {
                            resolvedPackage = pkgName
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
