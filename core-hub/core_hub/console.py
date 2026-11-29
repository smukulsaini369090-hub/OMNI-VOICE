"""Self-contained operator console and flat geometric SVG favicon for OMNI-VOICE Core Hub."""

from __future__ import annotations

FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32">
  <rect width="32" height="32" rx="7" fill="#14161a"/>
  <rect x="0.75" y="0.75" width="30.5" height="30.5" rx="6.25"
        fill="none" stroke="rgba(255,255,255,0.12)" stroke-width="1.5"/>
  <path d="M9 19v-6M13.5 22V10M18.5 20v-8M23 18v-4"
        stroke="#f3f4f6" stroke-width="2" stroke-linecap="round"/>
</svg>
"""

OPERATOR_CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>OMNI-VOICE Core Hub</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.ico">
  <style>
    :root {
      color-scheme: dark;
      --bg: #0d0f12;
      --surface: #14171c;
      --surface-raised: #1b1f26;
      --border: rgba(255, 255, 255, 0.08);
      --border-strong: rgba(255, 255, 255, 0.14);
      --text-primary: #f1f3f5;
      --text-secondary: #a1a8b3;
      --text-muted: #6c737f;
      --accent: #38bdf8;
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --btn-bg: #f3f4f6;
      --btn-text: #0d0f12;
      --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text-primary);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
    }
    a { color: var(--text-secondary); text-decoration: none; }
    a:hover { color: var(--text-primary); }
    .shell {
      display: grid;
      grid-template-columns: 248px minmax(0, 1fr);
      max-width: 1480px;
      margin: 0 auto;
      min-height: 100vh;
      width: 100%;
    }
    @media (max-width: 880px) {
      .shell { grid-template-columns: minmax(0, 1fr); }
      .sidebar { border-right: none; border-bottom: 1px solid var(--border); padding: 16px; }
    }
    .sidebar {
      min-width: 0;
      border-right: 1px solid var(--border);
      padding: 24px 16px;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 0 8px;
    }
    .brand-name {
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    .brand-version {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-muted);
      margin-left: auto;
    }
    .nav-group-label {
      font-size: 12px;
      font-weight: 500;
      color: var(--text-muted);
      padding: 0 8px;
      margin-bottom: 8px;
    }
    .nav-list { display: flex; flex-direction: column; gap: 4px; }
    .nav-item {
      height: 34px;
      padding: 0 8px;
      border-radius: 8px;
      display: flex;
      align-items: center;
      gap: 10px;
      color: var(--text-secondary);
      font-size: 13px;
      font-weight: 500;
      transition: background-color 140ms ease, color 140ms ease;
    }
    .nav-item:hover { background: var(--surface); color: var(--text-primary); }
    .nav-item.active {
      background: var(--surface-raised);
      color: var(--text-primary);
      border: 1px solid var(--border);
    }
    .nav-icon {
      width: 16px;
      height: 16px;
      flex-shrink: 0;
      color: var(--text-muted);
    }
    .nav-item.active .nav-icon { color: var(--text-primary); }
    .sidebar-footer {
      margin-top: auto;
      padding: 12px 8px 0;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--text-muted);
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
    .main {
      min-width: 0;
      padding: 24px 32px 40px;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }
    @media (max-width: 640px) {
      .main { padding: 16px 16px 32px; gap: 16px; }
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }
    .title-block h1 {
      font-size: 20px;
      font-weight: 600;
      letter-spacing: -0.015em;
    }
    .title-block p {
      font-size: 13px;
      color: var(--text-secondary);
      margin-top: 4px;
    }
    .actions { display: flex; align-items: center; gap: 8px; }
    .btn {
      height: 34px;
      padding: 0 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text-primary);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      transition: background-color 140ms ease, border-color 140ms ease;
    }
    .btn:hover { background: var(--surface-raised); border-color: var(--border-strong); }
    .btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    .btn-primary {
      background: var(--btn-bg);
      color: var(--btn-text);
      border-color: transparent;
    }
    .btn-primary:hover { background: #e5e7eb; }
    .stats-row {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 16px;
    }
    @media (max-width: 1080px) { .stats-row { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    @media (max-width: 560px) { .stats-row { grid-template-columns: 1fr; } }
    .stat-card {
      min-width: 0;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 20px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .stat-label {
      font-size: 12px;
      color: var(--text-secondary);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .stat-value {
      font-size: 20px;
      font-weight: 500;
      letter-spacing: -0.01em;
      overflow-wrap: anywhere;
    }
    .stat-meta { font-size: 12px; color: var(--text-muted); overflow-wrap: anywhere; }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      flex-shrink: 0;
      display: inline-block;
      background: var(--text-muted);
    }
    .dot.ok { background: var(--ok); }
    .dot.warn { background: var(--warn); }
    .dot.err { background: var(--err); }
    .panel {
      min-width: 0;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    @media (max-width: 640px) { .panel { padding: 16px; } }
    .panel-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
    }
    .panel-title { font-size: 14px; font-weight: 600; }
    .panel-sub { font-size: 12px; color: var(--text-muted); }
    .fsm-rail {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 8px;
    }
    @media (max-width: 440px) { .fsm-rail { grid-template-columns: minmax(0, 1fr); } }
    .fsm-node {
      min-width: 0;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      background: var(--bg);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-muted);
      display: flex;
      align-items: center;
      gap: 8px;
      white-space: nowrap;
    }
    .fsm-node.active {
      background: var(--surface-raised);
      border-color: var(--border-strong);
      color: var(--text-primary);
    }
    .split-grid {
      display: grid;
      grid-template-columns: 1.45fr 1fr;
      gap: 16px;
    }
    @media (max-width: 1040px) { .split-grid { grid-template-columns: minmax(0, 1fr); } }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }
    th { font-size: 12px; font-weight: 500; color: var(--text-muted); }
    tr:last-child td { border-bottom: none; }
    .num { text-align: right; font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
    .status-tag {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
    }
    .form-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    .input {
      height: 34px;
      padding: 0 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text-primary);
      font-family: var(--font-mono);
      font-size: 12px;
      flex: 1 1 200px;
      min-width: 0;
    }
    .input:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
    .kv-list { display: flex; flex-direction: column; gap: 10px; }
    .kv-row {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: baseline;
      gap: 4px 12px;
      padding-bottom: 8px;
      border-bottom: 1px solid var(--border);
    }
    .kv-row:last-child { border-bottom: none; padding-bottom: 0; }
    .kv-key { font-size: 12px; color: var(--text-secondary); flex-shrink: 0; }
    .kv-val {
      font-size: 12px;
      font-family: var(--font-mono);
      color: var(--text-primary);
      text-align: right;
      overflow-wrap: anywhere;
    }
    .log-box {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      max-height: 200px;
      overflow-y: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
    }
  </style>
</head>
<body>
  <div class="shell">
    <aside class="sidebar">
      <div class="brand">
        <svg class="nav-icon" viewBox="0 0 24 24" fill="none"
             stroke="currentColor" stroke-width="1.5" stroke-linecap="round">
          <path d="M5 15V9M10 19V5M15 17V7M20 14v-4"/>
        </svg>
        <span class="brand-name">OMNI-VOICE</span>
        <span class="brand-version">v1.0.0</span>
      </div>
      <div>
        <div class="nav-group-label">Runtime</div>
        <nav class="nav-list">
          <a class="nav-item active" href="/">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="4" width="18" height="16" rx="2"/>
              <path d="M7 12h2l2-4 2 8 2-4h2"/>
            </svg>
            Overview
          </a>
          <a class="nav-item" href="/health">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 3v4M12 17v4M4.93 7.93l2.83 2.83M16.24 13.24l2.83 2.83M3 12h4M17 12h4"/>
            </svg>
            Health JSON
          </a>
          <a class="nav-item" href="/docs">
            <svg class="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 6h16M4 12h10M4 18h14"/>
            </svg>
            API Reference
          </a>
        </nav>
      </div>
      <div class="sidebar-footer">
        <div>MCP Protocol <span class="mono" id="sb-proto">-</span></div>
        <div>Legacy SSE <span class="mono">410 Gone</span></div>
      </div>
    </aside>

    <main class="main">
      <header class="topbar">
        <div class="title-block">
          <h1>Core Hub Monitor</h1>
          <p>Live voice state, Gemini Live routing, key health, and host audio devices.</p>
        </div>
        <div class="actions">
          <button class="btn" id="refresh-btn" type="button">Refresh</button>
          <a class="btn btn-primary" href="/docs">Open API docs</a>
        </div>
      </header>

      <section class="stats-row">
        <div class="stat-card">
          <div class="stat-label">Active voice model <span class="dot" id="dot-cloud"></span></div>
          <div class="stat-value mono" id="val-model">-</div>
          <div class="stat-meta" id="meta-model">-</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">API key pool <span class="dot" id="dot-keys"></span></div>
          <div class="stat-value mono" id="val-keys">-</div>
          <div class="stat-meta" id="meta-keys">-</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Offline circuit <span class="dot" id="dot-circuit"></span></div>
          <div class="stat-value mono" id="val-circuit">-</div>
          <div class="stat-meta" id="meta-circuit">-</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Host audio <span class="dot" id="dot-audio"></span></div>
          <div class="stat-value mono" id="val-audio">-</div>
          <div class="stat-meta" id="meta-audio">-</div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <span class="panel-title">Barge-in state machine</span>
          <span class="panel-sub mono" id="fsm-current">-</span>
        </div>
        <div class="fsm-rail" id="fsm-rail"></div>
      </section>

      <section class="split-grid">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">API key pool status</span>
            <span class="panel-sub mono" id="poll-time">-</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Key mask</th>
                  <th>State</th>
                  <th class="num">OCR repaired</th>
                  <th class="num">Cooldown (s)</th>
                </tr>
              </thead>
              <tbody id="keys-tbody"></tbody>
            </table>
          </div>
          <div class="panel-head" style="padding-top: 8px;">
            <span class="panel-title">Operator key reload</span>
            <span class="panel-sub">Loopback only with Bearer auth</span>
          </div>
          <div class="form-row">
            <input class="input" id="bearer-input" type="password"
                   placeholder="Paste OMNI_MCP_BEARER_TOKEN to reload keys"
                   autocomplete="off">
            <button class="btn" id="reload-keys-btn" type="button">Reload keys</button>
          </div>
          <div class="log-box" id="action-log">Ready. Polling /health every 5 seconds.</div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Endpoints and devices</span>
            <span class="panel-sub mono" id="bidi-count">0 bidi models</span>
          </div>
          <div class="kv-list" id="meta-kv"></div>
          <div class="panel-head" style="padding-top: 8px;">
            <span class="panel-title">Discovered Gemini Live candidates</span>
          </div>
          <div class="log-box" id="models-box">Waiting for /health telemetry...</div>
        </div>
      </section>
    </main>
  </div>

  <script>
    (function () {
      const FSM_STATES = [
        "IDLE_WAKEWORD",
        "LISTENING",
        "STREAMING_AUDIO",
        "MODEL_SPEAKING",
        "BARGE_IN_FLUSH",
        "ASYNC_TOOL_RUNNING",
        "FOLLOWUP_WINDOW"
      ];

      function setDot(id, level) {
        const el = document.getElementById(id);
        if (!el) return;
        el.className = "dot " + level;
      }

      function renderFsm(activeState) {
        const rail = document.getElementById("fsm-rail");
        const curLabel = document.getElementById("fsm-current");
        curLabel.textContent = activeState || "UNKNOWN";
        rail.replaceChildren();
        for (const state of FSM_STATES) {
          const node = document.createElement("div");
          node.className = "fsm-node" + (state === activeState ? " active" : "");
          const dot = document.createElement("span");
          dot.className = "dot" + (state === activeState ? " ok" : "");
          const label = document.createElement("span");
          label.textContent = state;
          node.appendChild(dot);
          node.appendChild(label);
          rail.appendChild(node);
        }
      }

      function renderKeys(keys) {
        const tbody = document.getElementById("keys-tbody");
        tbody.replaceChildren();
        if (!Array.isArray(keys) || keys.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 4;
          td.textContent = "No API keys configured";
          td.style.color = "var(--text-muted)";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }
        for (const item of keys) {
          const tr = document.createElement("tr");
          const cKey = document.createElement("td");
          cKey.className = "mono";
          cKey.textContent = String(item.maskedKey || "-");

          const cState = document.createElement("td");
          const tag = document.createElement("span");
          tag.className = "status-tag";
          const d = document.createElement("span");
          const st = String(item.state || "");
          d.className = "dot " + (st === "HEALTHY" ? "ok" : st === "COOLDOWN" ? "warn" : "err");
          const txt = document.createElement("span");
          txt.textContent = st;
          tag.appendChild(d);
          tag.appendChild(txt);
          cState.appendChild(tag);

          const cOcr = document.createElement("td");
          cOcr.className = "num";
          cOcr.textContent = item.repairedFromOcr ? "yes" : "no";

          const cCool = document.createElement("td");
          cCool.className = "num";
          cCool.textContent = Number(item.cooldownRemainingS || 0).toFixed(1);

          tr.appendChild(cKey);
          tr.appendChild(cState);
          tr.appendChild(cOcr);
          tr.appendChild(cCool);
          tbody.appendChild(tr);
        }
      }

      function renderMeta(data) {
        const kv = document.getElementById("meta-kv");
        kv.replaceChildren();
        const audio = data.audio || {};
        const rows = [
          ["Escalation model", data.escalationModel || "-"],
          ["Local Ollama model", data.ollamaModel || "-"],
          ["Active MCP sessions", String(data.activeMcpSessions ?? 0)],
          ["Default mic", audio.defaultInput || "Unavailable"],
          ["Default speaker", audio.defaultOutput || "Unavailable"],
          ["Streamable MCP", "POST /mcp"],
          ["Audio WebSocket", "WS /ws/audio"]
        ];
        for (const [k, v] of rows) {
          const row = document.createElement("div");
          row.className = "kv-row";
          const kEl = document.createElement("span");
          kEl.className = "kv-key";
          kEl.textContent = k;
          const vEl = document.createElement("span");
          vEl.className = "kv-val";
          vEl.textContent = String(v);
          row.appendChild(kEl);
          row.appendChild(vEl);
          kv.appendChild(row);
        }
      }

      async function refreshHealth() {
        try {
          const resp = await fetch("/health", { headers: { "Accept": "application/json" } });
          const data = await resp.json();
          const protoEl = document.getElementById("sb-proto");
          const valModel = document.getElementById("val-model");
          const metaModel = document.getElementById("meta-model");
          protoEl.textContent = String(data.mcpProtocolVersion || "-");
          valModel.textContent = String(data.activeModel || data.primaryModel || "-");
          metaModel.textContent = "Primary: " + String(data.primaryModel || "-");
          setDot("dot-cloud", data.healthyKeys > 0 ? "ok" : "warn");

          const hKeys = Number(data.healthyKeys || 0);
          const tKeys = Number(data.totalKeys || 0);
          document.getElementById("val-keys").textContent = hKeys + " / " + tKeys + " healthy";
          document.getElementById("meta-keys").textContent =
            tKeys > 0 ? "Masked rotation active" : "Offline only";
          setDot("dot-keys", hKeys > 0 ? "ok" : (tKeys > 0 ? "warn" : ""));

          const cState = String(data.circuitState || "CLOSED");
          document.getElementById("val-circuit").textContent = cState;
          document.getElementById("meta-circuit").textContent =
            "Fallback: " + String(data.ollamaModel || "-");
          setDot(
            "dot-circuit",
            cState === "CLOSED" ? "ok" : (cState === "HALF_OPEN" ? "warn" : "err")
          );

          const audio = data.audio || {};
          const inCnt = Number(audio.inputCount || 0);
          const outCnt = Number(audio.outputCount || 0);
          document.getElementById("val-audio").textContent =
            audio.audioAvailable ? (inCnt + " in / " + outCnt + " out") : "No capture";
          document.getElementById("meta-audio").textContent =
            audio.defaultInput || "PortAudio unconfigured";
          setDot("dot-audio", audio.audioAvailable ? "ok" : "err");

          renderFsm(data.fsmState || "IDLE_WAKEWORD");
          renderKeys(data.keys || []);
          renderMeta(data);

          const bidi = Array.isArray(data.discoveredBidiModels)
            ? data.discoveredBidiModels
            : [];
          document.getElementById("bidi-count").textContent = bidi.length + " bidi models";
          document.getElementById("models-box").textContent = bidi.length
            ? bidi.map((m) => {
                const tag = m.supportsThinking ? "  [thinking]" : "";
                return "P" + m.priorityTier + "  " + m.modelId + tag;
              }).join("\\n")
            : "No bidi models discovered yet.";
          document.getElementById("poll-time").textContent = new Date().toLocaleTimeString();
        } catch (err) {
          document.getElementById("action-log").textContent = "Health poll failed: " + String(err);
        }
      }

      document.getElementById("refresh-btn").addEventListener("click", refreshHealth);

      document.getElementById("reload-keys-btn").addEventListener("click", async () => {
        const token = document.getElementById("bearer-input").value.trim();
        const logEl = document.getElementById("action-log");
        if (!token) {
          logEl.textContent = "Enter OMNI_MCP_BEARER_TOKEN first.";
          return;
        }
        try {
          const resp = await fetch("/admin/reload-keys", {
            method: "POST",
            headers: { "Authorization": "Bearer " + token }
          });
          const body = await resp.json();
          logEl.textContent = "Reload HTTP " + resp.status + ": " + JSON.stringify(body);
          await refreshHealth();
        } catch (err) {
          logEl.textContent = "Reload request failed: " + String(err);
        }
      });

      refreshHealth();
      setInterval(refreshHealth, 5000);
    })();
  </script>
</body>
</html>
"""


def render_operator_console_html() -> str:
    """Return the self-contained dark operator console HTML."""
    return OPERATOR_CONSOLE_HTML
