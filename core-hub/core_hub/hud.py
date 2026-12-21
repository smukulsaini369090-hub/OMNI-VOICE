"""Self-contained Spatial Dark Glassmorphism Floating Voice HUD (/hud) for OMNI-VOICE."""

from __future__ import annotations

import html

from core_hub.version import get_app_version

FLOATING_HUD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="omni-ui-token" content="__OMNI_UI_TOKEN__">
  <title>OMNI-VOICE Floating HUD</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.ico">
  <style>
    :root {
      color-scheme: dark;
      --font-scale: 1;
      --bg: #050811;
      --bg-well: rgba(10, 15, 28, 0.78);
      --surface: rgba(16, 23, 40, 0.78);
      --surface-raised: rgba(24, 34, 58, 0.88);
      --glass-hud: rgba(11, 16, 29, 0.84);
      --glass-chip: rgba(24, 35, 58, 0.74);
      --rim-light: rgba(255, 255, 255, 0.17);
      --border: rgba(148, 163, 184, 0.22);
      --border-strong: rgba(56, 189, 248, 0.48);
      --text-primary: #f8fafc;
      --text-secondary: #cbd5e1;
      --text-muted: #9aa6ba;
      --accent: #38bdf8;
      --accent-secondary: #818cf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --btn-bg: #f8fafc;
      --btn-text: #060a14;
      --ease-island: cubic-bezier(0.22, 1, 0.36, 1);
      --font-sans: "SF Pro Display", "Segoe UI Variable Display",
        "HarmonyOS Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: "SF Mono", "Cascadia Code", "JetBrains Mono", ui-monospace, Consolas, monospace;
    }
    html[data-high-contrast="true"] {
      --bg: #000000;
      --bg-well: #05070b;
      --surface: #0a0c10;
      --surface-raised: #141820;
      --glass-hud: #0a0c10;
      --glass-chip: #141820;
      --rim-light: transparent;
      --border: rgba(255, 255, 255, 0.55);
      --border-strong: #ffffff;
      --text-primary: #ffffff;
      --text-secondary: #e2e8f0;
      --text-muted: #cbd5e1;
      --accent: #7dd3fc;
      --btn-bg: #ffffff;
      --btn-text: #000000;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      min-height: 100%;
      width: 100%;
      background:
        radial-gradient(ellipse 68% 48% at 15% 0%, rgba(56, 189, 248, 0.14), transparent 62%),
        radial-gradient(ellipse 58% 44% at 88% 8%, rgba(129, 140, 248, 0.10), transparent 60%),
        var(--bg);
      color: var(--text-primary);
      font-family: var(--font-sans);
      font-size: calc(14px * var(--font-scale, 1));
      line-height: 1.45;
      overflow-x: hidden;
    }
    .stage {
      min-height: 100vh;
      width: 100%;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: flex-start;
      padding: 20px 12px;
      gap: 12px;
    }
    .hud-island {
      width: min(500px, calc(100vw - 24px));
      border-radius: 30px;
      background: var(--glass-hud);
      backdrop-filter: blur(26px) saturate(165%);
      -webkit-backdrop-filter: blur(26px) saturate(165%);
      border: 1px solid var(--border);
      box-shadow:
        inset 0 1px 0 var(--rim-light),
        inset 0 -1px 0 rgba(255, 255, 255, 0.04),
        0 26px 56px -20px rgba(0, 0, 0, 0.90);
      padding: 10px 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      transition:
        border-color 240ms var(--ease-island),
        box-shadow 240ms var(--ease-island),
        width 240ms var(--ease-island);
    }
    .hud-island[data-tone="listening"] {
      border-color: rgba(52, 211, 153, 0.50);
      box-shadow: inset 0 1px 0 var(--rim-light), 0 16px 40px -18px rgba(52, 211, 153, 0.35);
    }
    .hud-island[data-tone="speaking"] {
      border-color: rgba(125, 211, 252, 0.56);
      box-shadow: inset 0 1px 0 var(--rim-light), 0 16px 40px -18px rgba(56, 189, 248, 0.38);
    }
    .hud-island[data-tone="warn"] {
      border-color: rgba(251, 191, 36, 0.68);
      box-shadow: inset 0 1px 0 var(--rim-light), 0 18px 44px -18px rgba(251, 191, 36, 0.36);
    }
    .hud-island[data-tone="err"] {
      border-color: rgba(248, 113, 113, 0.62);
    }
    .hud-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      min-width: 0;
    }
    .hud-identity {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
      flex: 1 1 auto;
    }
    .hud-orb {
      width: 28px;
      height: 28px;
      flex: 0 0 28px;
      border-radius: 999px;
      border: 1.5px solid var(--border-strong);
      background: rgba(56, 189, 248, 0.14);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      transition:
        transform 160ms var(--ease-island),
        border-color 200ms var(--ease-island),
        background-color 200ms var(--ease-island);
    }
    .hud-orb-dot {
      width: 10px;
      height: 10px;
      border-radius: 999px;
      background: var(--accent);
    }
    .hud-orb[data-tone="listening"] {
      border-color: var(--ok);
      background: rgba(52, 211, 153, 0.16);
    }
    .hud-orb[data-tone="listening"] .hud-orb-dot { background: var(--ok); }
    .hud-orb[data-tone="speaking"] {
      border-color: #7dd3fc;
      background: rgba(56, 189, 248, 0.22);
    }
    .hud-orb[data-tone="speaking"] .hud-orb-dot { background: #7dd3fc; }
    .hud-orb[data-tone="warn"] {
      border-color: var(--warn);
      background: rgba(251, 191, 36, 0.18);
    }
    .hud-orb[data-tone="warn"] .hud-orb-dot { background: var(--warn); }
    .hud-orb[data-tone="err"] {
      border-color: var(--err);
      background: rgba(248, 113, 113, 0.18);
    }
    .hud-orb[data-tone="err"] .hud-orb-dot { background: var(--err); }

    .hud-status-wrap {
      display: flex;
      flex-direction: column;
      min-width: 0;
    }
    .hud-state-title {
      font-size: 0.92rem;
      font-weight: 600;
      color: var(--text-primary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .hud-model-sub {
      font-size: 0.74rem;
      color: var(--text-muted);
      font-family: var(--font-mono);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .waveform {
      display: inline-flex;
      align-items: center;
      gap: 3px;
      height: 24px;
      padding: 0 6px;
      flex: 0 0 auto;
    }
    .wave-bar {
      width: 3px;
      height: 20px;
      border-radius: 999px;
      background: var(--accent);
      transform-origin: center;
      transform: scaleY(0.22);
      transition: transform 110ms linear, background-color 180ms ease;
    }
    .hud-island[data-tone="listening"] .wave-bar { background: var(--ok); }
    .hud-island[data-tone="warn"] .wave-bar { background: var(--warn); }
    .hud-island[data-tone="err"] .wave-bar { background: var(--err); }

    .hud-controls {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      flex: 0 0 auto;
    }
    .hud-btn {
      min-height: 44px;
      min-width: 44px;
      padding: 0 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--glass-chip);
      color: var(--text-primary);
      font-family: inherit;
      font-size: 0.80rem;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      text-decoration: none;
      transition:
        background-color 160ms var(--ease-island),
        border-color 160ms var(--ease-island),
        transform 140ms var(--ease-island);
    }
    .hud-btn:hover { border-color: var(--border-strong); background: rgba(34, 46, 70, 0.92); }
    .hud-btn:active { transform: scale(0.97); }
    .hud-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .hud-btn.active {
      border-color: rgba(52, 211, 153, 0.55);
      background: rgba(52, 211, 153, 0.16);
      color: var(--ok);
    }
    .hud-btn.warn {
      border-color: rgba(251, 191, 36, 0.55);
      background: rgba(251, 191, 36, 0.14);
      color: var(--warn);
    }
    .hud-btn.primary {
      background: var(--btn-bg);
      color: var(--btn-text);
      border-color: transparent;
    }
    .hud-btn.danger {
      border-color: rgba(248, 113, 113, 0.55);
      background: rgba(248, 113, 113, 0.14);
      color: var(--err);
    }
    .hud-btn svg { width: 16px; height: 16px; flex: 0 0 16px; }

    .hud-card {
      border-radius: 18px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      padding: 10px 12px;
      display: none;
      flex-direction: column;
      gap: 8px;
    }
    .hud-card.visible { display: flex; }
    .hud-card-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .hud-badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      background: rgba(56, 189, 248, 0.14);
      color: var(--accent);
      border: 1px solid rgba(56, 189, 248, 0.30);
    }
    .hud-badge.user {
      background: rgba(52, 211, 153, 0.14);
      color: var(--ok);
      border-color: rgba(52, 211, 153, 0.30);
    }
    .hud-badge.warn {
      background: rgba(251, 191, 36, 0.14);
      color: var(--warn);
      border-color: rgba(251, 191, 36, 0.35);
      font-family: var(--font-mono);
      font-variant-numeric: tabular-nums;
    }
    .hud-caption {
      font-size: 0.90rem;
      color: var(--text-primary);
      word-break: break-word;
    }
    .hud-approval {
      border-radius: 18px;
      background: #1d150a;
      border: 1px solid rgba(251, 191, 36, 0.56);
      padding: 12px;
      display: none;
      flex-direction: column;
      gap: 10px;
    }
    .hud-approval.visible { display: flex; }
    .hud-approval.headphone {
      background: #0d192b;
      border-color: rgba(56, 189, 248, 0.56);
    }
    .hud-approval-title {
      font-size: 0.92rem;
      font-weight: 700;
      color: var(--warn);
    }
    .hud-approval.headphone .hud-approval-title { color: var(--accent); }
    .hud-approval-actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .hud-approval-actions .hud-btn { flex: 1 1 130px; }

    .hud-meta-footer {
      width: min(500px, calc(100vw - 24px));
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 0 6px;
      font-size: 0.78rem;
      color: var(--text-muted);
      flex-wrap: wrap;
    }
    @media (max-width: 480px) {
      .hud-island { padding: 10px 12px; }
      .hud-btn { padding: 0 10px; }
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        transition-duration: 0.01ms !important;
        animation-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <main class="stage">
    <section
      class="hud-island"
      id="hud-island"
      data-tone="idle"
      aria-label="OMNI-VOICE Floating HUD"
    >
      <div class="hud-row">
        <div class="hud-identity">
          <div class="hud-orb" id="hud-orb" data-tone="idle" aria-hidden="true">
            <span class="hud-orb-dot"></span>
          </div>
          <div class="hud-status-wrap">
            <span
              class="hud-state-title"
              id="hud-state-label"
              role="status"
              aria-atomic="true"
            >Connecting...</span>
            <span class="hud-model-sub" id="hud-model-label">v__OMNI_VERSION__</span>
          </div>
          <span class="hud-badge warn" id="hud-timer-pill" style="display: none;">00:00</span>
        </div>

        <div class="waveform" id="hud-waveform" aria-hidden="true">
          <span class="wave-bar"></span>
          <span class="wave-bar"></span>
          <span class="wave-bar"></span>
          <span class="wave-bar"></span>
          <span class="wave-bar"></span>
          <span class="wave-bar"></span>
          <span class="wave-bar"></span>
        </div>

        <div class="hud-controls">
          <button class="hud-btn" id="hud-mute-btn" type="button" aria-label="Mute microphone">
            <svg
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <rect x="9" y="3" width="6" height="11" rx="3"/>
              <path d="M5 10a7 7 0 0 0 14 0M12 17v4"/>
            </svg>
            <span id="hud-mute-label">Mute</span>
          </button>
          <button
            class="hud-btn"
            id="hud-vision-btn"
            type="button"
            aria-label="Toggle live screen vision share"
          >
            <svg
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <rect x="2.5" y="4.5" width="19" height="13" rx="2.5"/>
              <path d="M8 20.5h8M12 17.5v3"/>
            </svg>
            <span id="hud-vision-label">Share</span>
          </button>
          <button
            class="hud-btn"
            id="hud-listen-btn"
            type="button"
            aria-label="Pause listening"
          >Pause</button>
          <button
            class="hud-btn warn"
            id="hud-interrupt-btn"
            type="button"
            aria-label="Interrupt speech"
          >Stop</button>
        </div>
      </div>

      <div class="hud-card" id="hud-subtitle-card">
        <div class="hud-card-head">
          <span class="hud-badge" id="hud-subtitle-role">OMNI</span>
          <span class="hud-model-sub" id="hud-subtitle-source">Live caption</span>
        </div>
        <div class="hud-caption" id="hud-subtitle-text"></div>
      </div>

      <div
        class="hud-approval"
        id="hud-approval-card"
        role="region"
        aria-label="Action approval prompt"
      >
        <div class="hud-card-head">
          <span class="hud-approval-title" id="hud-approval-title">Approval Required</span>
          <span class="hud-badge warn" id="hud-approval-timer">15.0s left</span>
        </div>
        <div class="hud-caption" id="hud-approval-summary"></div>
        <div class="hud-model-sub" id="hud-approval-hint">Say Yes / Haan or No / Nahi</div>
        <div class="hud-approval-actions">
          <button class="hud-btn primary" id="hud-approve-btn" type="button">Approve Action</button>
          <button class="hud-btn danger" id="hud-cancel-btn" type="button">Cancel Action</button>
        </div>
      </div>
    </section>

    <footer class="hud-meta-footer">
      <span id="hud-connection-note">Connecting to Core Hub live stream...</span>
      <span class="hud-badge" id="hud-android-telemetry" hidden></span>
      <a class="hud-btn" href="/" style="min-height: 44px;">Open Full Console</a>
    </footer>
  </main>

  <script>
    (function () {
      const FSM_LABELS = {
        IDLE_WAKEWORD: "Wake Standby",
        LISTENING: "Listening",
        STREAMING_AUDIO: "Sending Audio",
        MODEL_SPEAKING: "AI Speaking",
        BARGE_IN_FLUSH: "Interrupting",
        ASYNC_TOOL_RUNNING: "Running Action",
        FOLLOWUP_WINDOW: "Follow-Up"
      };
      const weights = [0.42, 0.72, 1.0, 0.85, 0.96, 0.65, 0.38];
      let socket = null;
      let reconnectTimer = null;
      let reconnectAttempt = 0;
      let unloaded = false;
      let latestState = null;
      let tier2DeadlineMs = 0;
      let headphoneDeadlineMs = 0;
      let activeHeadphoneId = null;
      let activeRingingReminder = null;
      let activeSoonTimerDueMs = null;
      let subtitleClearTimer = null;

      function getUiSessionToken() {
        const meta = typeof document.querySelector === "function"
          ? document.querySelector('meta[name="omni-ui-token"]')
          : null;
        if (!meta) return "";
        const raw = typeof meta.getAttribute === "function"
          ? meta.getAttribute("content")
          : meta.content;
        return String(raw || "").trim();
      }

      const islandEl = document.getElementById("hud-island");
      const orbEl = document.getElementById("hud-orb");
      const androidTelemetryEl = document.getElementById("hud-android-telemetry");
      const stateEl = document.getElementById("hud-state-label");
      const modelEl = document.getElementById("hud-model-label");
      const muteBtn = document.getElementById("hud-mute-btn");
      const muteLabelEl = document.getElementById("hud-mute-label");
      const visionBtn = document.getElementById("hud-vision-btn");
      const visionLabelEl = document.getElementById("hud-vision-label");
      const listenBtn = document.getElementById("hud-listen-btn");
      const interruptBtn = document.getElementById("hud-interrupt-btn");
      const timerPillEl = document.getElementById("hud-timer-pill");
      const connNoteEl = document.getElementById("hud-connection-note");
      const bars = Array.from(document.querySelectorAll(".wave-bar"));

      const subCard = document.getElementById("hud-subtitle-card");
      const subRole = document.getElementById("hud-subtitle-role");
      const subSrc = document.getElementById("hud-subtitle-source");
      const subText = document.getElementById("hud-subtitle-text");

      const appCard = document.getElementById("hud-approval-card");
      const appTitle = document.getElementById("hud-approval-title");
      const appTimer = document.getElementById("hud-approval-timer");
      const appSummary = document.getElementById("hud-approval-summary");
      const appHint = document.getElementById("hud-approval-hint");
      const approveBtn = document.getElementById("hud-approve-btn");
      const cancelBtn = document.getElementById("hud-cancel-btn");

      function updateWaveform(rms, fsmState, muted) {
        const speaking = fsmState === "MODEL_SPEAKING";
        const active = !muted && (
          speaking ||
          fsmState === "LISTENING" ||
          fsmState === "STREAMING_AUDIO" ||
          fsmState === "FOLLOWUP_WINDOW"
        );
        const norm = muted ? 0 : Math.min(1, Math.max(0, Number(rms || 0) / 1800));
        const baseLevel = speaking ? Math.max(0.45, norm) : norm;
        const scaleOrb = active ? (1 + baseLevel * 0.14) : 1;
        orbEl.style.transform = "scale(" + scaleOrb.toFixed(3) + ")";
        const phase = performance.now() / 160;
        bars.forEach((bar, idx) => {
          let s = 0.22;
          if (!muted) {
            if (speaking) {
              const osc = 0.5 + 0.5 * Math.sin(phase + idx * 0.9);
              s = 0.28 + 0.65 * osc * weights[idx];
            } else if (baseLevel > 0.04) {
              s = 0.22 + 0.78 * baseLevel * weights[idx];
            }
          }
          bar.style.transform = "scaleY(" + Math.min(1, s).toFixed(3) + ")";
        });
      }

      function applyAccessibility(a11y) {
        if (!a11y || typeof a11y !== "object") return;
        const root = document.documentElement;
        root.setAttribute("data-high-contrast", a11y.highContrast ? "true" : "false");
        const sc = Number(a11y.fontScale) || 100;
        const safe = (sc === 115 || sc === 130) ? sc : 100;
        root.style.setProperty("--font-scale", String(safe / 100));
      }

      function setSubtitle(roleRaw, textRaw, srcRaw) {
        const clean = String(textRaw || "").trim();
        if (!clean) {
          subCard.classList.remove("visible");
          return;
        }
        const role = String(roleRaw || "assistant").toUpperCase();
        subRole.textContent = role === "USER" ? "YOU" : (role === "TOOL" ? "ACTION" : "OMNI");
        subRole.className = "hud-badge" + (role === "USER" ? " user" : "");
        subSrc.textContent = String(srcRaw || "Live caption");
        subText.textContent = clean;
        subCard.classList.add("visible");
        clearTimeout(subtitleClearTimer);
        subtitleClearTimer = setTimeout(() => {
          subCard.classList.remove("visible");
        }, 7000);
      }

      function updateTimerPill() {
        if (!timerPillEl) return;
        if (!activeSoonTimerDueMs) {
          timerPillEl.style.display = "none";
          return;
        }
        const remMs = activeSoonTimerDueMs - Date.now();
        if (remMs < -5000 || remMs > 600000) {
          timerPillEl.style.display = "none";
          return;
        }
        const totalSec = Math.max(0, Math.floor(remMs / 1000));
        const mins = String(Math.floor(totalSec / 60)).padStart(2, "0");
        const secs = String(totalSec % 60).padStart(2, "0");
        timerPillEl.textContent = mins + ":" + secs;
        timerPillEl.style.display = "inline-flex";
      }

      function computeSoonestTimerDue(reminders) {
        if (!Array.isArray(reminders)) return null;
        const now = Date.now();
        let best = null;
        for (const r of reminders) {
          if (!r || (r.status !== "scheduled" && r.status !== "snoozed")) continue;
          const due = Number(r.dueEpochMs || 0);
          if (!due) continue;
          const diff = due - now;
          if (diff >= -5000 && diff <= 600000 && (best === null || due < best)) {
            best = due;
          }
        }
        return best;
      }

      function formatFriendlyToolLabel(toolName) {
        const key = String(toolName || "").trim();
        const labels = {
          "clipboard.manage": "Clipboard Sync",
          "device.handoff": "Phone Handoff",
          "notifications.reply": "Send Reply",
          "system.volume_brightness": "Volume & Brightness",
          "system.control_center": "Quick Settings",
          "system.power": "Device Power",
          "app.launch": "Open App",
          "app.focus": "Close App",
          "input.dictate": "Voice Typing",
          "input.shortcut": "Keyboard Action",
          "ui.click": "Tap Click",
          "screen.find_text": "Find on Screen",
          "shell.safe_run": "System Diagnostics"
        };
        if (labels[key]) return labels[key];
        if (!key) return "Action";
        return key.split(".").pop().replace(/_/g, " ");
      }

      function formatFriendlyTier2Title(t2) {
        const toolName = String((t2 && t2.toolName) || "").trim();
        const summary = String((t2 && t2.summary) || "").trim();
        if (toolName === "clipboard.manage") {
          const onPhone = /phone|android/i.test(summary);
          return onPhone ? "Phone Clipboard Approval" : "PC Clipboard Approval";
        }
        if (toolName === "notifications.reply") return "Send Reply Approval";
        if (toolName === "device.handoff") return "Phone Handoff Approval";
        if (toolName === "system.power") return "Device Power Approval";
        if (toolName === "app.focus") return "Close App Approval";
        if (toolName === "input.dictate" || toolName === "input.shortcut") {
          return "Keyboard Action Approval";
        }
        if (toolName === "ui.click" || toolName === "screen.find_text") {
          return "Sensitive Click Approval";
        }
        return "Confirm " + formatFriendlyToolLabel(toolName);
      }

      function renderApproval() {
        const now = performance.now();
        if (tier2DeadlineMs > now && latestState && latestState.pendingTier2) {
          const t2 = latestState.pendingTier2;
          appCard.className = "hud-approval visible";
          appTitle.textContent = formatFriendlyTier2Title(t2);
          appSummary.textContent = String(t2.summary || "");
          if (appHint) appHint.textContent = "Say Yes / Haan or No / Nahi";
          approveBtn.textContent = "Approve Action";
          cancelBtn.textContent = "Cancel Action";
          const t2Left = Math.max(0, (tier2DeadlineMs - now) / 1000).toFixed(1);
          appTimer.textContent = t2Left + "s left";
          return;
        }
        if (activeRingingReminder) {
          const rr = activeRingingReminder;
          const kindLabel = String(rr.kind || "reminder");
          appCard.className = "hud-approval visible";
          appTitle.textContent =
            kindLabel.charAt(0).toUpperCase() + kindLabel.slice(1) + " Ringing";
          appSummary.textContent = String(rr.title || "Reminder");
          if (appHint) appHint.textContent = "Say Snooze or Dismiss";
          approveBtn.textContent = "Snooze 5m";
          cancelBtn.textContent = "Dismiss";
          appTimer.textContent = "Ringing";
          return;
        }
        if (headphoneDeadlineMs > now && latestState && latestState.pendingHeadphoneSwitch) {
          const hp = latestState.pendingHeadphoneSwitch;
          const devName = String(hp.deviceName || "headphones");
          appCard.className = "hud-approval headphone visible";
          appTitle.textContent = "Headphones Connected";
          appSummary.textContent = String(hp.prompt || ("Switch audio to " + devName + "?"));
          if (appHint) appHint.textContent = "Say Yes / Haan to switch";
          approveBtn.textContent = "Switch to Headphones";
          cancelBtn.textContent = "Keep Speakers";
          const hpLeft = Math.max(0, (headphoneDeadlineMs - now) / 1000).toFixed(1);
          appTimer.textContent = hpLeft + "s left";
          return;
        }
        appCard.className = "hud-approval";
      }

      function applyState(data) {
        if (!data || typeof data !== "object") return;
        latestState = Object.assign({}, latestState || {}, data);
        applyAccessibility(latestState.accessibility);

        const fsm = String(latestState.fsmState || "IDLE_WAKEWORD");
        const muted = Boolean(latestState.muted);
        const paused = Boolean(latestState.paused);
        const localOnly = Boolean(
          latestState.localOnly || latestState.circuitState === "OPEN"
        );

        const visionMode = String(latestState.visionMode || "off");
        const visionPrivPaused = Boolean(latestState.visionPrivacyPaused);
        const visionActive = Boolean(latestState.visionActive);

        let tone = "idle";
        let label = FSM_LABELS[fsm] || fsm;
        if (latestState.pendingTier2 || tier2DeadlineMs > performance.now()) {
          tone = "warn";
          label = "Approval Required";
        } else if (muted) {
          tone = "warn";
          label = "Microphone Muted";
        } else if (visionMode !== "off" && visionPrivPaused) {
          tone = "warn";
          label = "Privacy Paused";
        } else if (fsm === "MODEL_SPEAKING") {
          tone = "speaking";
        } else if (
          fsm === "LISTENING" ||
          fsm === "STREAMING_AUDIO" ||
          fsm === "FOLLOWUP_WINDOW"
        ) {
          tone = "listening";
        } else if (localOnly) {
          tone = "warn";
        }

        islandEl.setAttribute("data-tone", tone);
        orbEl.setAttribute("data-tone", tone);
        stateEl.textContent = label;
        const baseModelTxt = localOnly
          ? ("Offline: " + String(latestState.ollamaModel || "Ollama"))
          : String(latestState.activeModel || latestState.primaryModel || "Gemini Live");

        muteLabelEl.textContent = muted ? "Unmute" : "Mute";
        muteBtn.className = "hud-btn" + (muted ? " danger" : "");
        muteBtn.setAttribute("aria-label", muted ? "Unmute microphone" : "Mute microphone");

        if (visionBtn && visionLabelEl) {
          visionLabelEl.textContent =
            visionMode === "screen"
              ? (visionPrivPaused ? "Priv" : "Live")
              : (visionMode === "camera" ? "Cam" : "Share");
          visionBtn.className =
            "hud-btn" +
            (visionMode === "off" ? "" : (visionPrivPaused || !visionActive ? " warn" : " active"));
          visionBtn.setAttribute(
            "aria-label",
            visionMode === "off" ? "Start live screen share" : "Stop live vision share"
          );
        }

        listenBtn.textContent = paused ? "Resume" : "Pause";
        listenBtn.className = "hud-btn" + (paused ? " primary" : " active");
        listenBtn.setAttribute("aria-label", paused ? "Resume listening" : "Pause listening");

        if (Object.prototype.hasOwnProperty.call(data, "pendingTier2")) {
          if (data.pendingTier2) {
            const ttl = Number(data.pendingTier2.ttlSeconds || 15);
            tier2DeadlineMs = performance.now() + ttl * 1000;
          } else {
            tier2DeadlineMs = 0;
          }
        }
        if (Object.prototype.hasOwnProperty.call(data, "pendingHeadphoneSwitch")) {
          if (data.pendingHeadphoneSwitch) {
            activeHeadphoneId = String(data.pendingHeadphoneSwitch.requestId || "");
            headphoneDeadlineMs = performance.now() + 20000;
          } else {
            activeHeadphoneId = null;
            headphoneDeadlineMs = 0;
          }
        }
        if (Object.prototype.hasOwnProperty.call(data, "ringingReminder")) {
          activeRingingReminder = data.ringingReminder || null;
        }
        if (Object.prototype.hasOwnProperty.call(data, "activeReminders")) {
          activeSoonTimerDueMs = computeSoonestTimerDue(data.activeReminders);
        }

        const listeningMode = String(latestState.listeningMode || "wake_word");
        const wakePhrase = String(latestState.wakePhrase || "Hey OMNI").trim() || "Hey OMNI";
        const hasBlockingPrompt =
          tier2DeadlineMs > performance.now() ||
          headphoneDeadlineMs > performance.now() ||
          Boolean(activeRingingReminder);
        if (visionMode === "screen") {
          modelEl.textContent = visionPrivPaused
            ? "Privacy Protected · Screen Paused"
            : (visionActive ? "Vision Live · Screen 1 FPS" : baseModelTxt);
        } else if (visionMode === "camera") {
          modelEl.textContent = "Vision Live · Phone Camera";
        } else if (
          fsm === "IDLE_WAKEWORD" &&
          listeningMode === "wake_word" &&
          !muted &&
          !paused &&
          !hasBlockingPrompt
        ) {
          modelEl.textContent = 'Say "' + wakePhrase + '" to activate';
        } else {
          modelEl.textContent = baseModelTxt;
        }

        updateTimerPill();
        if (Array.isArray(data.recentTranscripts) && data.recentTranscripts.length > 0) {
          const last = data.recentTranscripts[data.recentTranscripts.length - 1];
          setSubtitle(last.role || "assistant", last.text || "", last.source || "Live");
        }
        updateWaveform(latestState.rms || 0, fsm, muted);
        if (androidTelemetryEl) {
          const tel = latestState.androidTelemetry;
          if (tel && typeof tel === "object" && typeof tel.batteryPercent === "number") {
            const netLabel =
              tel.networkType === "wifi"
                ? "Wi-Fi"
                : (tel.networkType === "cellular" ? "Cellular" : "Offline");
            const chargeLabel = tel.isCharging ? " · Charging" : "";
            const telText = "Phone " + String(tel.batteryPercent) + "% · " + netLabel + chargeLabel;
            androidTelemetryEl.textContent = telText;
            androidTelemetryEl.hidden = false;
          } else {
            androidTelemetryEl.textContent = "";
            androidTelemetryEl.hidden = true;
          }
        }
        renderApproval();
      }

      function sendCmd(payload) {
        if (socket && socket.readyState === WebSocket.OPEN) {
          socket.send(JSON.stringify(payload));
          return true;
        }
        connNoteEl.textContent = "Reconnecting to Core Hub before sending command...";
        return false;
      }

      function connectWs() {
        clearTimeout(reconnectTimer);
        if (unloaded) return;
        const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
        const uiTok = getUiSessionToken();
        const wsQuery = uiTok ? ("?ui_token=" + encodeURIComponent(uiTok)) : "";
        const ws = new WebSocket(proto + "//" + window.location.host + "/ws/ui" + wsQuery);
        socket = ws;

        ws.onopen = () => {
          if (socket !== ws) return;
          reconnectAttempt = 0;
          connNoteEl.textContent = "Synced live with Core Hub.";
        };
        ws.onmessage = (ev) => {
          if (socket !== ws) return;
          let msg = null;
          try { msg = JSON.parse(ev.data); } catch (_) { return; }
          if (!msg || typeof msg !== "object") return;
          if (msg.type === "state_snapshot") {
            applyState(msg);
          } else if (msg.type === "rms") {
            if (latestState) {
              latestState.rms = Number(msg.rms || 0);
              if (msg.fsmState) latestState.fsmState = msg.fsmState;
            }
            const activeFsm =
              msg.fsmState || (latestState && latestState.fsmState) || "IDLE_WAKEWORD";
            const isMuted = Boolean(latestState && latestState.muted);
            updateWaveform(msg.rms || 0, activeFsm, isMuted);
          } else if (msg.type === "transcript" || msg.type === "transcript_final") {
            setSubtitle(msg.role || "assistant", msg.text || "", msg.source || "Live");
          } else if (msg.type === "tool_event") {
            const summary = String(msg.toolName || "Action") + (msg.ok ? " completed" : " blocked");
            setSubtitle("tool", summary, msg.ok ? "Computer Action" : "Blocked");
          } else if (msg.type === "tier2_challenge") {
            if (!latestState) latestState = {};
            latestState.pendingTier2 = msg;
            tier2DeadlineMs = performance.now() + Number(msg.ttlSeconds || 15) * 1000;
            applyState({ pendingTier2: msg });
          } else if (msg.type === "tier2_resolved") {
            if (latestState) latestState.pendingTier2 = null;
            tier2DeadlineMs = 0;
            applyState({ pendingTier2: null });
          } else if (msg.type === "headphone_switch_prompt") {
            if (!latestState) latestState = {};
            latestState.pendingHeadphoneSwitch = msg;
            activeHeadphoneId = String(msg.requestId || "");
            headphoneDeadlineMs = performance.now() + 20000;
            applyState({ pendingHeadphoneSwitch: msg });
          } else if (msg.type === "headphone_switch_resolved") {
            if (latestState) latestState.pendingHeadphoneSwitch = null;
            activeHeadphoneId = null;
            headphoneDeadlineMs = 0;
            applyState({ pendingHeadphoneSwitch: null });
          } else if (msg.type === "reminder_fired") {
            if (msg.reminder && !msg.focusSuppressed) {
              activeRingingReminder = msg.reminder;
              if (latestState) latestState.ringingReminder = msg.reminder;
              setSubtitle("assistant", "Reminder: " + String(msg.reminder.title || ""), "Alarm");
              applyState({ ringingReminder: msg.reminder });
            }
          }
        };
        ws.onclose = (ev) => {
          if (socket !== ws) return;
          socket = null;
          if (unloaded) return;
          if (ev && ev.code === 1008) {
            islandEl.setAttribute("data-tone", "err");
            orbEl.setAttribute("data-tone", "err");
            stateEl.textContent = "Access Blocked";
            connNoteEl.textContent =
              "Open from localhost or sign in through the Operator Console.";
            return;
          }
          stateEl.textContent = "Reconnecting...";
          connNoteEl.textContent = "Connection paused. Retrying automatically...";
          const delay = Math.min(8000, Math.round(700 * Math.pow(1.6, reconnectAttempt)));
          reconnectAttempt += 1;
          reconnectTimer = setTimeout(connectWs, delay);
        };
      }

      muteBtn.addEventListener("click", () => sendCmd({ type: "toggle_mute" }));
      if (visionBtn) {
        visionBtn.addEventListener("click", () => {
          const curMode = String((latestState && latestState.visionMode) || "off");
          if (curMode === "camera") {
            sendCmd({ type: "set_vision_mode", mode: "off" });
          } else {
            sendCmd({ type: "toggle_screen_share" });
          }
        });
      }
      listenBtn.addEventListener("click", () => sendCmd({ type: "toggle_listen" }));
      interruptBtn.addEventListener("click", () => sendCmd({ type: "barge_in" }));
      approveBtn.addEventListener("click", () => {
        if (tier2DeadlineMs > performance.now()) {
          sendCmd({ type: "tier2_response", approved: true });
        } else if (activeRingingReminder) {
          sendCmd({
            type: "snooze_reminder",
            reminderId: String(activeRingingReminder.reminderId || ""),
            minutes: 5
          });
        } else if (headphoneDeadlineMs > performance.now()) {
          sendCmd({ type: "headphone_response", approved: true, requestId: activeHeadphoneId });
        }
      });
      cancelBtn.addEventListener("click", () => {
        if (tier2DeadlineMs > performance.now()) {
          sendCmd({ type: "tier2_response", approved: false });
        } else if (activeRingingReminder) {
          sendCmd({
            type: "dismiss_reminder",
            reminderId: String(activeRingingReminder.reminderId || "")
          });
        } else if (headphoneDeadlineMs > performance.now()) {
          sendCmd({ type: "headphone_response", approved: false, requestId: activeHeadphoneId });
        }
      });

      setInterval(() => {
        const now = performance.now();
        updateTimerPill();
        if (tier2DeadlineMs > 0) {
          if (tier2DeadlineMs <= now) {
            tier2DeadlineMs = 0;
            if (latestState) latestState.pendingTier2 = null;
          }
          renderApproval();
        }
        if (headphoneDeadlineMs > 0) {
          if (headphoneDeadlineMs <= now) {
            headphoneDeadlineMs = 0;
            activeHeadphoneId = null;
            if (latestState) latestState.pendingHeadphoneSwitch = null;
          }
          renderApproval();
        }
        if (latestState && latestState.fsmState === "MODEL_SPEAKING" && !latestState.muted) {
          updateWaveform(latestState.rms || 0, "MODEL_SPEAKING", false);
        }
      }, 150);

      window.addEventListener("pagehide", () => {
        unloaded = true;
        clearTimeout(reconnectTimer);
        if (socket) {
          try { socket.close(); } catch (_) {}
        }
      });

      connectWs();
    })();
  </script>
</body>
</html>
"""


def render_floating_hud_html(
    version: str | None = None,
    ui_token: str | None = None,
) -> str:
    """Return self-contained Spatial Dark Glassmorphism Dynamic-Island HUD HTML."""
    resolved = (version if version is not None else get_app_version()).strip().lstrip("vV")
    safe_ver = html.escape(resolved or "0.0.0", quote=True)
    safe_tok = html.escape((ui_token or "").strip(), quote=True)
    return (
        FLOATING_HUD_HTML.replace("__OMNI_VERSION__", safe_ver).replace(
            "__OMNI_UI_TOKEN__", safe_tok
        )
    )
