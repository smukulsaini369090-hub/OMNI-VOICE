"""Self-contained operator console and flat geometric SVG favicon for OMNI-VOICE Core Hub."""

from __future__ import annotations

import html

from core_hub.version import get_app_version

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
  <meta name="omni-ui-token" content="__OMNI_UI_TOKEN__">
  <title>OMNI-VOICE Live Console</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.ico">
  <style>
    :root {
      color-scheme: dark;
      --font-scale: 1;
      --bg: #050811;
      --bg-well: rgba(10, 15, 28, 0.72);
      --surface: rgba(16, 23, 40, 0.72);
      --surface-raised: rgba(24, 34, 58, 0.86);
      --glass-bg: rgba(15, 22, 38, 0.76);
      --glass-chrome: rgba(8, 12, 23, 0.78);
      --rim-light: rgba(255, 255, 255, 0.16);
      --shadow-spatial: 0 22px 52px -24px rgba(0, 0, 0, 0.88), 0 0 0 0.5px rgba(255, 255, 255, 0.04);
      --border: rgba(148, 163, 184, 0.18);
      --border-strong: rgba(56, 189, 248, 0.42);
      --text-primary: #f8fafc;
      --text-secondary: #cbd5e1;
      --text-muted: #9aa6ba;
      --accent: #38bdf8;
      --accent-secondary: #818cf8;
      --accent-soft: rgba(56, 189, 248, 0.15);
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --btn-bg: #f8fafc;
      --btn-text: #060a14;
      --radius-card: 20px;
      --radius-well: 14px;
      --radius-pill: 999px;
      --ease-spatial: cubic-bezier(0.22, 1, 0.36, 1);
      --font-sans: "SF Pro Display", "Segoe UI Variable Display", "HarmonyOS Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: "SF Mono", "Cascadia Code", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    html[data-high-contrast="true"] {
      --bg: #000000;
      --bg-well: #05070a;
      --surface: #0a0c10;
      --surface-raised: #141820;
      --glass-bg: #0a0c10;
      --glass-chrome: #0a0c10;
      --rim-light: transparent;
      --shadow-spatial: none;
      --border: rgba(255, 255, 255, 0.42);
      --border-strong: rgba(255, 255, 255, 0.85);
      --text-primary: #ffffff;
      --text-secondary: #e2e8f0;
      --text-muted: #cbd5e1;
      --accent: #7dd3fc;
      --accent-soft: rgba(125, 211, 252, 0.22);
      --ok: #4ade80;
      --warn: #fde047;
      --err: #fca5a5;
      --btn-bg: #ffffff;
      --btn-text: #000000;
    }
    html[data-high-contrast="true"] body::before { display: none; }
    html[data-high-contrast="true"] *:focus-visible {
      outline: 3px solid var(--accent) !important;
      outline-offset: 2px !important;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html {
      scroll-behavior: smooth;
      scroll-padding-top: 96px;
    }
    html, body {
      background: var(--bg);
      color: var(--text-primary);
      font-family: var(--font-sans);
      font-size: calc(14px * var(--font-scale, 1));
      line-height: 1.5;
      min-height: 100vh;
      overflow-x: clip;
    }
    body::before {
      content: "";
      position: fixed;
      inset: 0;
      z-index: 0;
      pointer-events: none;
      background-image:
        radial-gradient(ellipse 72% 54% at 8% -8%, rgba(56, 189, 248, 0.14), transparent 60%),
        radial-gradient(ellipse 62% 50% at 94% 6%, rgba(129, 140, 248, 0.10), transparent 58%),
        radial-gradient(ellipse 56% 48% at 86% 108%, rgba(52, 211, 153, 0.08), transparent 60%);
    }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }
    a { color: var(--text-secondary); text-decoration: none; }
    a:hover { color: var(--text-primary); }
    a:focus-visible,
    button:focus-visible,
    input:focus-visible,
    select:focus-visible,
    .nav-item:focus-visible,
    .tab-btn:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    .shell {
      position: relative;
      z-index: 1;
      display: grid;
      grid-template-columns: 256px minmax(0, 1fr);
      max-width: 1480px;
      margin: 0 auto;
      min-height: 100vh;
      width: 100%;
    }
    @media (min-width: 901px) {
      .sidebar {
        position: sticky;
        top: 0;
        align-self: start;
        height: 100vh;
        overflow-y: auto;
      }
      .topbar {
        position: sticky;
        top: 0;
        z-index: 20;
        margin: -20px -32px 0;
        padding: 18px 32px 16px;
        border-radius: 0;
      }
    }
    @media (max-width: 900px) {
      .shell { grid-template-columns: minmax(0, 1fr); }
      .sidebar {
        border-right: none;
        border-bottom: 1px solid var(--border);
        padding: 16px;
      }
    }
    .sidebar {
      min-width: 0;
      background: var(--glass-chrome);
      backdrop-filter: blur(24px) saturate(165%);
      -webkit-backdrop-filter: blur(24px) saturate(165%);
      border-right: 1px solid var(--border);
      padding: 24px 16px;
      display: flex;
      flex-direction: column;
      gap: 22px;
    }
    .brand { display: flex; align-items: center; gap: 10px; padding: 0 6px; }
    .brand-mark {
      width: 30px;
      height: 30px;
      border-radius: 9px;
      border: 1px solid var(--border-strong);
      background: rgba(56, 189, 248, 0.16);
      box-shadow: inset 0 1px 0 var(--rim-light);
      color: var(--accent);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .brand-name { font-size: 15px; font-weight: 600; letter-spacing: -0.015em; }
    .brand-version {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 2px 8px;
      margin-left: auto;
    }
    .nav-group-label {
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--text-muted);
      padding: 0 8px;
      margin-bottom: 8px;
    }
    .nav-list { display: flex; flex-direction: column; gap: 5px; }
    .nav-item {
      min-height: 36px;
      padding: 6px 10px;
      border-radius: 9px;
      border: 1px solid transparent;
      display: flex;
      align-items: center;
      gap: 10px;
      color: var(--text-secondary);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 160ms var(--ease-spatial), border-color 160ms ease, color 160ms ease, transform 160ms var(--ease-spatial);
    }
    .nav-item:hover {
      background: var(--surface);
      border-color: var(--border);
      color: var(--text-primary);
    }
    .nav-item.active {
      background: var(--glass-bg);
      color: var(--text-primary);
      border-color: var(--border-strong);
      box-shadow: inset 0 1px 0 var(--rim-light);
    }
    .nav-icon { width: 16px; height: 16px; flex-shrink: 0; color: var(--text-muted); }
    .nav-item.active .nav-icon { color: var(--accent); }
    .sidebar-footer {
      margin-top: auto;
      padding: 12px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 10px;
      font-size: 12px;
      color: var(--text-muted);
      display: flex;
      flex-direction: column;
      gap: 7px;
    }
    .sidebar-footer > div {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
    }
    .sidebar-footer .mono { color: var(--text-secondary); text-align: right; }
    .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
    .main {
      min-width: 0;
      padding: 20px 32px 44px;
      display: flex;
      flex-direction: column;
      gap: 20px;
      perspective: 1200px;
    }
    @media (max-width: 640px) {
      .main { padding: 16px 14px 32px; gap: 16px; }
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px 16px;
      padding-bottom: 16px;
      background: var(--glass-chrome);
      backdrop-filter: blur(24px) saturate(165%);
      -webkit-backdrop-filter: blur(24px) saturate(165%);
      border-bottom: 1px solid var(--border);
      box-shadow: inset 0 -1px 0 rgba(255, 255, 255, 0.05);
    }
    .title-block { min-width: 0; }
    .title-block h1 {
      font-size: 20px;
      font-weight: 650;
      letter-spacing: -0.02em;
      color: var(--text-primary);
    }
    .title-block p { font-size: 13px; color: var(--text-secondary); margin-top: 3px; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .ws-pill {
      height: 36px;
      padding: 0 12px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--glass-bg);
      box-shadow: inset 0 1px 0 var(--rim-light);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .btn {
      min-height: 36px;
      height: auto;
      padding: 6px 14px;
      border-radius: var(--radius-pill);
      border: 1px solid var(--border);
      background: rgba(20, 29, 48, 0.78);
      box-shadow: inset 0 1px 0 var(--rim-light);
      color: var(--text-primary);
      font-size: 0.93em;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      white-space: normal;
      text-align: center;
      transition: background-color 150ms ease, border-color 150ms ease, transform 150ms var(--ease-spatial);
    }
    .btn:hover { background: var(--surface-raised); border-color: var(--border-strong); }
    @media (hover: hover) {
      .btn:hover:not([aria-disabled="true"]) { transform: translateY(-1px); }
      .stat-card:hover {
        transform: translateY(-2px);
        border-color: var(--border-strong);
      }
    }
    .btn:active:not([aria-disabled="true"]) { transform: translateY(0); }
    .btn-sm { min-height: 30px; height: auto; font-size: 12px; padding: 0 10px; }
    a.btn[aria-disabled="true"] { opacity: 0.45; pointer-events: none; cursor: not-allowed; }
    .btn-primary {
      background: var(--btn-bg);
      color: var(--btn-text);
      border-color: transparent;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.45);
    }
    .btn-primary:hover { background: #e2e8f0; border-color: transparent; }
    .btn-active {
      background: rgba(16, 44, 34, 0.88);
      color: var(--ok);
      border-color: rgba(52, 211, 153, 0.48);
    }
    .btn-warn {
      background: rgba(45, 33, 16, 0.90);
      color: var(--warn);
      border-color: rgba(251, 191, 36, 0.48);
    }
    .btn-danger {
      background: rgba(45, 20, 24, 0.90);
      color: var(--err);
      border-color: rgba(248, 113, 113, 0.48);
    }
    .select, .input {
      min-height: 36px;
      height: auto;
      max-width: 100%;
      padding: 6px 12px;
      border-radius: 9px;
      border: 1px solid var(--border);
      background: var(--bg-well);
      color: var(--text-primary);
      font-size: 0.93em;
      min-width: 0;
      transition: border-color 150ms ease, background-color 150ms ease;
    }
    .select { cursor: pointer; }
    .input { font-family: var(--font-mono); font-size: 0.88em; flex: 1 1 200px; }
    .select:hover, .input:hover { border-color: var(--border-strong); }
    @keyframes spatialFadeIn {
      from { opacity: 0; transform: translateY(10px); }
      to { opacity: 1; transform: translateY(0); }
    }
    @keyframes modalSpatialIn {
      from { opacity: 0; transform: translateY(10px) scale(0.985); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }
    html[data-high-contrast="true"] .topbar,
    html[data-high-contrast="true"] .panel,
    html[data-high-contrast="true"] .stat-card {
      animation: none !important;
      backdrop-filter: none !important;
      -webkit-backdrop-filter: none !important;
    }
    @media (prefers-reduced-motion: reduce) {
      html { scroll-behavior: auto; }
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-delay: 0ms !important;
        transition-duration: 0.01ms !important;
      }
      .voice-orb-ring { transform: none !important; }
    }
    .controls-grid {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
    }
    .control-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      flex: 1 1 auto;
      min-width: 0;
    }
    .field-pair {
      display: inline-flex;
      flex-wrap: nowrap;
      align-items: center;
      gap: 8px;
      max-width: 100%;
      min-width: 0;
    }
    .field-pair .select {
      min-width: 0;
      max-width: 100%;
      flex: 1 1 auto;
    }
    .field-label {
      font-size: 12px;
      color: var(--text-muted);
      white-space: nowrap;
    }
    .voice-hero-right {
      display: inline-flex;
      align-items: center;
      gap: 10px;
    }
    .voice-orb-wrap {
      width: 34px;
      height: 34px;
      position: relative;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .voice-orb-ring {
      width: 34px;
      height: 34px;
      border-radius: 50%;
      border: 1px solid var(--border-strong);
      background: radial-gradient(circle, rgba(56, 189, 248, 0.24), rgba(56, 189, 248, 0.02) 70%);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      will-change: transform;
      transition: transform 90ms ease-out, border-color 180ms ease;
    }
    .voice-orb-ring.is-listening { border-color: var(--ok); background: radial-gradient(circle, rgba(52, 211, 153, 0.28), rgba(52, 211, 153, 0.03) 70%); }
    .voice-orb-ring.is-speaking { border-color: var(--accent); background: radial-gradient(circle, rgba(56, 189, 248, 0.34), rgba(56, 189, 248, 0.04) 70%); }
    .voice-orb-ring.is-thinking { border-color: var(--warn); background: radial-gradient(circle, rgba(251, 191, 36, 0.28), rgba(251, 191, 36, 0.03) 70%); }
    .voice-orb-ring.is-muted { border-color: var(--err); background: radial-gradient(circle, rgba(248, 113, 113, 0.22), rgba(248, 113, 113, 0.02) 70%); }
    .voice-orb-svg { width: 18px; height: 18px; color: var(--text-primary); }
    .rms-row {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }
    .rms-track {
      flex: 1 1 180px;
      height: 9px;
      border-radius: 999px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      overflow: hidden;
      min-width: 100px;
    }
    .rms-fill {
      height: 100%;
      width: 0%;
      border-radius: 999px;
      background: var(--accent);
      will-change: width;
      transition: width 90ms ease-out, background-color 120ms ease;
    }
    .rms-fill.hot { background: var(--ok); }
    .tier2-banner {
      display: none;
      background: rgba(38, 28, 13, 0.92);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid rgba(251, 191, 36, 0.55);
      box-shadow: inset 0 1px 0 rgba(251, 191, 36, 0.22), var(--shadow-spatial);
      border-radius: 14px;
      padding: 16px 20px;
      gap: 12px;
      flex-direction: column;
    }
    .tier2-banner.visible { display: flex; }
    .tier2-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .tier2-title { font-size: 14px; font-weight: 600; color: var(--warn); }
    .tier2-summary { font-size: 13px; color: var(--text-primary); overflow-wrap: anywhere; }
    .headphone-banner {
      display: none;
      background: rgba(14, 26, 44, 0.92);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid rgba(56, 189, 248, 0.52);
      box-shadow: inset 0 1px 0 rgba(56, 189, 248, 0.22), var(--shadow-spatial);
      border-radius: 14px;
      padding: 16px 20px;
      gap: 12px;
      flex-direction: column;
    }
    .headphone-banner.visible { display: flex; }
    .headphone-title { font-size: 14px; font-weight: 600; color: var(--accent); }
    .stats-row {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 16px;
    }
    @media (max-width: 1080px) { .stats-row { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    @media (max-width: 560px) { .stats-row { grid-template-columns: 1fr; } }
    .stat-card {
      min-width: 0;
      background: var(--glass-bg);
      backdrop-filter: blur(20px) saturate(155%);
      -webkit-backdrop-filter: blur(20px) saturate(155%);
      border: 1px solid var(--border);
      box-shadow: inset 0 1px 0 var(--rim-light), var(--shadow-spatial);
      border-radius: var(--radius-card);
      padding: 16px 20px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      transition: transform 200ms var(--ease-spatial), border-color 200ms ease;
      animation: spatialFadeIn 320ms var(--ease-spatial) backwards;
    }
    .stat-card:nth-child(2) { animation-delay: 50ms; }
    .stat-card:nth-child(3) { animation-delay: 100ms; }
    .stat-card:nth-child(4) { animation-delay: 150ms; }
    .stat-label {
      font-size: 12px;
      color: var(--text-secondary);
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .stat-value {
      font-size: 19px;
      font-weight: 600;
      letter-spacing: -0.015em;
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
      scroll-margin-top: 18px;
      background: var(--glass-bg);
      backdrop-filter: blur(22px) saturate(160%);
      -webkit-backdrop-filter: blur(22px) saturate(160%);
      border: 1px solid var(--border);
      box-shadow: inset 0 1px 0 var(--rim-light), var(--shadow-spatial);
      border-radius: var(--radius-card);
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 14px;
      animation: spatialFadeIn 340ms var(--ease-spatial) backwards;
    }
    @media (max-width: 640px) { .panel { padding: 16px; border-radius: 14px; } }
    .panel-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
    }
    .panel-title {
      font-size: 14px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .panel-icon { width: 16px; height: 16px; color: var(--accent); flex-shrink: 0; }
    .panel-sub { font-size: 12px; color: var(--text-muted); }
    .fsm-rail {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 8px;
    }
    @media (max-width: 440px) { .fsm-rail { grid-template-columns: minmax(0, 1fr); } }
    .fsm-node {
      min-width: 0;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
      background: var(--bg-well);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-muted);
      display: flex;
      align-items: center;
      gap: 8px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      transition: background-color 160ms ease, border-color 160ms ease, color 160ms ease;
    }
    .fsm-node.active {
      background: rgba(25, 34, 52, 0.94);
      border-color: var(--border-strong);
      color: var(--text-primary);
      box-shadow: inset 0 1px 0 var(--rim-light);
    }
    .split-grid {
      display: grid;
      grid-template-columns: 1.25fr 1fr;
      gap: 16px;
    }
    @media (max-width: 1040px) { .split-grid { grid-template-columns: minmax(0, 1fr); } }
    .feed-list {
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 12px;
      min-height: 170px;
      max-height: 260px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .feed-item {
      border: 1px solid rgba(148, 163, 184, 0.14);
      border-radius: 13px;
      padding: 10px 12px;
      background: rgba(18, 27, 46, 0.62);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06);
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-width: 0;
    }
    .feed-item:last-child { padding-bottom: 10px; }
    .feed-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-muted);
    }
    .feed-text { font-size: 13px; color: var(--text-primary); overflow-wrap: anywhere; }
    .badge {
      padding: 2px 6px;
      border-radius: 5px;
      border: 1px solid var(--border);
      background: var(--surface);
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--text-secondary);
    }
    .badge.ok { color: var(--ok); border-color: rgba(52, 211, 153, 0.35); }
    .badge.warn { color: var(--warn); border-color: rgba(251, 191, 36, 0.35); }
    .badge.err { color: var(--err); border-color: rgba(248, 113, 113, 0.35); }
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
    .form-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .demo-chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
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
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
      max-height: 180px;
      overflow-y: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
    }
    .mem-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
      max-height: 240px;
      overflow-y: auto;
    }
    .mem-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 10px 12px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 10px;
      min-width: 0;
      transition: border-color 140ms ease;
    }
    .mem-row:hover { border-color: var(--border-strong); }
    .mem-info { display: flex; flex-direction: column; gap: 3px; min-width: 0; flex: 1 1 220px; }
    .mem-val { font-size: 13px; color: var(--text-primary); overflow-wrap: anywhere; }
    .tabs-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
      background: rgba(8, 13, 25, 0.80);
      border: 1px solid var(--border);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05);
      border-radius: var(--radius-pill);
      padding: 4px;
    }
    .tab-btn {
      min-height: 34px;
      height: auto;
      padding: 6px 14px;
      border-radius: var(--radius-pill);
      border: 1px solid transparent;
      background: transparent;
      color: var(--text-secondary);
      font-size: 0.88em;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background-color 150ms ease, border-color 150ms ease, color 150ms ease;
    }
    .tab-btn:hover { background: var(--surface-raised); border-color: var(--border); color: var(--text-primary); }
    .tab-btn.active {
      background: var(--btn-bg);
      color: var(--btn-text);
      border-color: transparent;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.35);
    }
    .tab-panel { display: none; flex-direction: column; gap: 12px; }
    .tab-panel.active { display: flex; }
    .settings-feedback {
      display: none;
      padding: 10px 12px;
      border-radius: 9px;
      font-size: 12px;
      border: 1px solid var(--border);
      background: var(--bg-well);
      color: var(--text-secondary);
      overflow-wrap: anywhere;
    }
    .settings-feedback.visible { display: block; }
    .settings-feedback.ok { border-color: rgba(52, 211, 153, 0.48); color: var(--ok); background: rgba(15, 36, 28, 0.90); }
    .settings-feedback.err { border-color: rgba(248, 113, 113, 0.48); color: var(--err); background: rgba(38, 18, 20, 0.90); }
    .hotkey-collision-banner {
      display: none;
      flex-direction: column;
      gap: 8px;
      padding: 12px 14px;
      border-radius: 10px;
      border: 1px solid rgba(251, 191, 36, 0.55);
      background: rgba(45, 31, 8, 0.90);
      color: var(--text-primary);
    }
    .hotkey-collision-banner.visible { display: flex; }
    .hotkey-conflict-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 12.5px;
      line-height: 1.45;
    }
    .input.hotkey-conflict {
      border-color: var(--warn);
      background: rgba(45, 31, 8, 0.55);
    }
    .chip-cloud {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      max-height: 132px;
      overflow-y: auto;
      padding: 8px;
      border-radius: 9px;
      background: var(--bg-well);
      border: 1px solid var(--border);
    }
    .modal-backdrop {
      display: none;
      position: fixed;
      inset: 0;
      z-index: 50;
      background: rgba(4, 7, 13, 0.80);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .modal-backdrop.open { display: flex; }
    .modal-card {
      width: 100%;
      max-width: 540px;
      max-height: 92vh;
      overflow-y: auto;
      background: var(--glass-bg);
      backdrop-filter: blur(16px) saturate(140%);
      -webkit-backdrop-filter: blur(16px) saturate(140%);
      border: 1px solid var(--border-strong);
      box-shadow: inset 0 1px 0 var(--rim-light), 0 28px 64px -20px rgba(0, 0, 0, 0.90);
      border-radius: 16px;
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    .modal-backdrop.open .modal-card {
      animation: modalSpatialIn 220ms var(--ease-spatial);
    }
    .qr-stage {
      display: flex;
      justify-content: center;
      align-items: center;
      padding: 14px;
      background: #f8fafc;
      border-radius: 12px;
      width: fit-content;
      margin: 0 auto;
    }
    .qr-stage svg { width: 200px; height: 200px; display: block; }
    .notice-warn {
      background: rgba(36, 26, 12, 0.88);
      border: 1px solid rgba(251, 191, 36, 0.48);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 12px;
      color: var(--warn);
      overflow-wrap: anywhere;
    }
    .wizard-card { max-width: 640px; }
    .wizard-steps {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 6px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 4px;
    }
    @media (max-width: 600px) { .wizard-steps { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
    .a11y-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
    }
    @media (max-width: 640px) { .a11y-grid { grid-template-columns: 1fr; } }
    .check-row {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 8px 10px;
      border-radius: 9px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      cursor: pointer;
    }
    .routine-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .routine-card {
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 12px 14px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 12px;
      min-width: 0;
      transition: border-color 150ms ease;
    }
    .routine-card:hover { border-color: var(--border-strong); }
    .routine-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      min-width: 0;
    }
    .routine-title {
      font-size: 14px;
      font-weight: 600;
      color: var(--text-primary);
      overflow-wrap: anywhere;
    }
    .routine-desc {
      font-size: 12.5px;
      color: var(--text-secondary);
      overflow-wrap: anywhere;
    }
    .routine-steps {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      align-items: center;
    }
    .routine-builder {
      display: none;
      flex-direction: column;
      gap: 10px;
      padding: 12px 14px;
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-radius: 12px;
      min-width: 0;
    }
    .routine-builder.open { display: flex; }
    .routine-step-row {
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 10px 12px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      border-radius: 10px;
      min-width: 0;
    }
    @media (pointer: coarse), (max-width: 900px) {
      .nav-item, .btn, .btn-sm, .select, .input, a.btn, .tab-btn, .check-row {
        min-height: 44px;
        height: auto;
      }
    }

    /* Live Interactive Guided Tour (4-quadrant spotlight + Spatial Glass popover) */
    .tour-root {
      position: fixed;
      inset: 0;
      z-index: 90;
      pointer-events: none;
      display: none;
    }
    .tour-root.open {
      display: block;
    }
    .tour-scrim {
      position: fixed;
      background: rgba(2, 6, 23, 0.72);
      pointer-events: auto;
      transition: opacity 0.2s ease;
    }
    .tour-ring {
      position: fixed;
      border-radius: 14px;
      border: 2px solid rgba(56, 189, 248, 0.92);
      box-shadow: 0 0 0 4px rgba(56, 189, 248, 0.22), 0 0 28px rgba(56, 189, 248, 0.28);
      pointer-events: none;
      transition: transform 0.22s cubic-bezier(0.16, 1, 0.3, 1), opacity 0.2s ease;
    }
    .tour-popover {
      position: fixed;
      width: min(380px, calc(100vw - 24px));
      max-width: 380px;
      max-height: calc(100vh - 24px);
      overflow-y: auto;
      pointer-events: auto;
      background: var(--glass-bg);
      backdrop-filter: blur(26px) saturate(165%);
      -webkit-backdrop-filter: blur(26px) saturate(165%);
      border: 1px solid var(--border-strong);
      border-top-color: var(--rim-light);
      border-radius: var(--radius-card);
      padding: 18px;
      color: var(--text-primary);
      box-shadow: inset 0 1px 0 var(--rim-light), 0 26px 64px rgba(2, 6, 23, 0.78);
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .tour-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .tour-step-badge {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
      color: #7dd3fc;
      text-transform: uppercase;
    }
    .tour-lang-group {
      display: inline-flex;
      border-radius: 999px;
      padding: 2px;
      background: rgba(15, 23, 42, 0.85);
      border: 1px solid rgba(148, 163, 184, 0.22);
      gap: 2px;
    }
    .tour-lang-btn {
      border: 0;
      background: transparent;
      color: var(--text-muted);
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
      cursor: pointer;
      min-height: 28px;
    }
    .tour-lang-btn.active {
      background: rgba(56, 189, 248, 0.22);
      color: #e0f2fe;
    }
    .tour-lang-btn:focus-visible,
    .tour-dot:focus-visible {
      outline: 2px solid #38bdf8;
      outline-offset: 2px;
    }
    .tour-progress-track {
      width: 100%;
      height: 4px;
      border-radius: 999px;
      background: rgba(148, 163, 184, 0.2);
      overflow: hidden;
    }
    .tour-progress-fill {
      height: 100%;
      width: 10%;
      border-radius: 999px;
      background: var(--accent);
      transition: width 0.24s cubic-bezier(0.16, 1, 0.3, 1);
    }
    .tour-dots {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }
    .tour-dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      border: 0;
      padding: 0;
      background: rgba(148, 163, 184, 0.35);
      cursor: pointer;
    }
    .tour-dot.done {
      background: rgba(52, 211, 153, 0.72);
    }
    .tour-dot.active {
      width: 20px;
      background: #38bdf8;
    }
    .tour-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      line-height: 1.3;
      color: var(--text-primary);
    }
    .tour-copy {
      margin: 0;
      font-size: 13px;
      line-height: 1.5;
      color: var(--text-primary);
    }
    .tour-meta {
      margin: 0;
      font-size: 12px;
      line-height: 1.45;
      color: var(--text-muted);
    }
    .tour-tip {
      font-size: 12px;
      line-height: 1.4;
      color: #bae6fd;
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.24);
      border-radius: 10px;
      padding: 8px 10px;
    }
    .tour-link {
      align-self: flex-start;
      display: inline-flex;
      align-items: center;
      text-decoration: none;
    }
    .tour-link[hidden] {
      display: none;
    }
    .tour-actions {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 2px;
    }
    .tour-actions-right {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    @media (max-width: 640px) {
      .tour-popover {
        left: 12px !important;
        right: 12px !important;
        bottom: 12px !important;
        top: auto !important;
        width: auto;
        max-width: none;
        max-height: 68vh;
        border-radius: 20px;
      }
      .tour-popover .btn,
      .tour-popover .tour-lang-btn {
        min-height: 44px;
      }
      .tour-dot {
        width: 12px;
        height: 12px;
      }
      .tour-dot.active {
        width: 24px;
      }
    }
    @media (prefers-reduced-motion: reduce) {
      .tour-scrim,
      .tour-ring,
      .tour-progress-fill,
      .wake-hint {
        transition: none !important;
      }
    }

    /* Dynamic Wake Standby Popup / Hint (Obsidian Spatial Glass) */
    .wake-hint {
      position: fixed;
      top: 96px;
      right: 24px;
      z-index: 42;
      width: min(352px, calc(100vw - 24px));
      padding: 14px 16px;
      border-radius: var(--radius-card);
      background: var(--glass-bg);
      backdrop-filter: blur(22px) saturate(165%);
      -webkit-backdrop-filter: blur(22px) saturate(165%);
      border: 1px solid var(--border-strong);
      border-top-color: var(--rim-light);
      box-shadow: inset 0 1px 0 var(--rim-light), 0 20px 52px rgba(2, 6, 23, 0.72);
      display: none;
      flex-direction: column;
      gap: 8px;
      color: var(--text-primary);
      opacity: 0;
      transform: translateY(-6px);
      transition: opacity 200ms var(--ease-spatial), transform 200ms var(--ease-spatial);
    }
    .wake-hint.visible {
      display: flex;
      opacity: 1;
      transform: translateY(0);
    }
    .wake-hint-head {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .wake-hint-title {
      font-size: 13px;
      font-weight: 700;
      color: #7dd3fc;
      letter-spacing: 0.01em;
    }
    .wake-hint-body {
      font-size: 14px;
      font-weight: 600;
      color: var(--text-primary);
      line-height: 1.35;
    }
    .wake-hint-sub {
      font-size: 12px;
      color: var(--text-muted);
      line-height: 1.4;
    }
    .wake-hint-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 2px;
    }
    @media (max-width: 640px) {
      .wake-hint {
        top: auto;
        right: 12px;
        left: 12px;
        bottom: 14px;
        width: auto;
      }
      .wake-hint .btn {
        min-height: 44px;
        flex: 1 1 auto;
      }
    }
    .update-banner {
      display: none;
      flex-direction: column;
      gap: 10px;
      padding: 14px 16px;
      border-radius: 16px;
      border: 1px solid rgba(56, 189, 248, 0.35);
      background: rgba(12, 22, 38, 0.88);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.14);
    }
    .update-banner.visible { display: flex; }
    .update-banner-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .update-banner-title {
      font-size: 14px;
      font-weight: 600;
      color: var(--text-primary);
    }
    .update-banner-sub {
      font-size: 12.5px;
      color: var(--text-muted);
      line-height: 1.45;
    }
    .update-progress-track {
      display: none;
      height: 6px;
      width: 100%;
      border-radius: 999px;
      overflow: hidden;
      background: rgba(148, 163, 184, 0.18);
    }
    .update-progress-track.visible { display: block; }
    .update-progress-fill {
      height: 100%;
      width: 0%;
      border-radius: 999px;
      background: var(--accent);
      transition: width 180ms ease;
    }
    .update-notes-box {
      display: none;
      white-space: pre-wrap;
      font-size: 12px;
      color: var(--text-secondary);
      background: rgba(6, 10, 18, 0.72);
      border: 1px solid rgba(148, 163, 184, 0.18);
      border-radius: 10px;
      padding: 10px 12px;
      max-height: 160px;
      overflow-y: auto;
    }
    .update-notes-box.visible { display: block; }
    .update-modal-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 700;
      letter-spacing: 0.03em;
      color: #7dd3fc;
      background: rgba(56, 189, 248, 0.16);
      border: 1px solid rgba(56, 189, 248, 0.35);
    }
    .update-bullets {
      list-style: none;
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 12px 14px;
      border-radius: 12px;
      background: var(--bg-well);
      border: 1px solid var(--border);
      max-height: 220px;
      overflow-y: auto;
    }
    .update-bullets li {
      display: flex;
      align-items: flex-start;
      gap: 9px;
      font-size: 13px;
      line-height: 1.45;
      color: var(--text-primary);
    }
    .update-bullets li .dot {
      margin-top: 6px;
      flex-shrink: 0;
    }
    .update-modal-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      margin-top: 4px;
    }
    @media (max-width: 640px) {
      .update-modal-actions .btn {
        min-height: 48px;
        flex: 1 1 auto;
      }
    }
    .audio-switch-toast {
      position: fixed;
      right: 24px;
      bottom: 24px;
      z-index: 62;
      display: none;
      flex-direction: column;
      gap: 8px;
      width: min(360px, calc(100vw - 24px));
      padding: 12px 14px;
      border-radius: 14px;
      border: 1px solid rgba(52, 211, 153, 0.35);
      background: rgba(10, 18, 30, 0.92);
      backdrop-filter: blur(18px);
      -webkit-backdrop-filter: blur(18px);
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.42), inset 0 1px 0 rgba(255, 255, 255, 0.12);
    }
    .audio-switch-toast.visible { display: flex; }
    .audio-switch-toast-title {
      font-size: 13px;
      font-weight: 600;
      color: var(--text-primary);
    }
    .audio-switch-toast-body {
      font-size: 12px;
      color: var(--text-muted);
      line-height: 1.4;
    }
    .audio-switch-toast-actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    @media (max-width: 640px) {
      .update-banner .btn,
      .audio-switch-toast .btn {
        min-height: 44px;
        flex: 1 1 auto;
      }
      .audio-switch-toast {
        left: 12px;
        right: 12px;
        bottom: 14px;
        width: auto;
      }
    }
    @media (prefers-reduced-motion: reduce) {
      .update-progress-fill { transition: none; }
    }
  </style>
</head>
<body>
  <div id="a11y-announcer" class="sr-only" aria-live="polite" aria-atomic="true"></div>
  <div class="shell">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg class="nav-icon" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
            <path d="M5 15V9M10 19V5M15 17V7M20 14v-4"/>
          </svg>
        </span>
        <span class="brand-name">OMNI-VOICE</span>
        <span class="brand-version" id="brand-version">v__OMNI_VERSION__</span>
      </div>
      <div>
        <div class="nav-group-label">Workspace</div>
        <nav class="nav-list" aria-label="Console navigation">
          <a class="nav-item active" href="/">
            <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="4" width="18" height="16" rx="2"/>
              <path d="M7 12h2l2-4 2 8 2-4h2"/>
            </svg>
            Voice Console
          </a>
          <a class="nav-item" href="/hud">
            <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <rect x="4" y="8" width="16" height="8" rx="4"/>
              <path d="M9 12h6"/>
            </svg>
            Floating HUD
          </a>
          <a class="nav-item" href="/health">
            <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 3v4M12 17v4M4.93 7.93l2.83 2.83M16.24 13.24l2.83 2.83M3 12h4M17 12h4"/>
              <circle cx="12" cy="12" r="2.5"/>
            </svg>
            Health JSON
          </a>
          <a class="nav-item" href="/docs">
            <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 6h16M4 12h10M4 18h14"/>
            </svg>
            API Reference
          </a>
          <a class="nav-item" href="#routines-panel">
            <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <path d="M4 7h12M12 3l4 4-4 4M20 17H8M12 13l-4 4 4 4"/>
            </svg>
            Voice Routines
          </a>
          <a class="nav-item" href="#settings-panel">
            <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                 stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="12" cy="12" r="3"/>
              <path d="M12 2v3M12 19v3M4.93 4.93l2.12 2.12M16.95 16.95l2.12 2.12M2 12h3M19 12h3"/>
            </svg>
            Settings &amp; Policies
          </a>
        </nav>
      </div>
      <div class="sidebar-footer">
        <div><span>Protocol</span> <span class="mono" id="sb-proto">-</span></div>
        <div><span>Active Device</span> <span class="mono" id="sb-spoke">-</span></div>
        <div id="sb-spoke-telemetry-row" hidden><span>Phone Status</span> <span class="mono" id="sb-spoke-telemetry">-</span></div>
        <div><span>Available Tools</span> <span class="mono" id="sb-tools">21</span></div>
        <div><span>Shortcuts</span> <span class="mono" id="sb-hotkeys">Ctrl+Shift+M / Space</span></div>
      </div>
    </aside>

    <main class="main">
      <header class="topbar">
        <div class="title-block">
          <h1>Live Voice Console</h1>
          <p>Control your computer hands-free with Gemini Live or local Ollama, live approvals, and privacy safeguards.</p>
        </div>
        <div class="actions">
          <span class="ws-pill"><span class="dot" id="ws-dot"></span><span id="ws-label">Connecting</span></span>
          <button class="btn" id="console-tour-launch-btn" type="button" aria-label="Open Guided Tour">? Guide</button>
          <button class="btn" id="onboarding-open-btn" type="button">Setup &amp; Diagnostics</button>
          <button class="btn" id="pair-android-btn" type="button">Pair Android</button>
          <a class="btn" id="open-hud-btn" href="/hud" target="_blank" rel="noopener">Floating HUD</a>
          <button class="btn" id="refresh-btn" type="button">Refresh</button>
          <a class="btn btn-primary" href="/docs">API Docs</a>
        </div>
      </header>

      <section class="update-banner" id="update-banner" role="region" aria-live="polite" aria-label="Application update">
        <div class="update-banner-head">
          <div>
            <div class="update-banner-title" id="update-banner-title">Update Ready</div>
            <div class="update-banner-sub" id="update-banner-sub">A newer verified OMNI-VOICE release is available.</div>
          </div>
          <div class="actions">
            <button class="btn btn-primary btn-sm" id="update-install-btn" type="button">Update Now &amp; Restart</button>
            <button class="btn btn-sm" id="update-notes-btn" type="button">What&#39;s New</button>
            <button class="btn btn-sm" id="update-later-btn" type="button">Later</button>
          </div>
        </div>
        <div class="update-progress-track" id="update-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
          <div class="update-progress-fill" id="update-progress-fill"></div>
        </div>
        <pre class="update-notes-box" id="update-notes-box"></pre>
      </section>

      <section class="panel" id="voice-controls-panel">
        <div class="panel-head">
          <span class="panel-title">
            <svg class="panel-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 3a3 3 0 0 1 3 3v6a3 3 0 0 1-6 0V6a3 3 0 0 1 3-3Z"/>
              <path d="M19 10v2a7 7 0 0 1-14 0v-2M12 19v3M8 22h8"/>
            </svg>
            Voice loop controls
          </span>
          <div class="voice-hero-right">
            <span class="badge mono" id="vision-status-badge" title="Live Vision is off by default">Vision Off</span>
            <div class="voice-orb-wrap" aria-hidden="true">
              <div class="voice-orb-ring" id="voice-orb">
                <svg class="voice-orb-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round">
                  <path d="M5 14v-4M9 17V7M13 19V5M17 16V8M21 13v-2"/>
                </svg>
              </div>
            </div>
            <span class="panel-sub mono" id="audio-loop-status">Idle</span>
          </div>
        </div>
        <div class="controls-grid">
          <div class="control-group">
            <button class="btn btn-active" id="toggle-listen-btn" type="button">Pause Listening</button>
            <button class="btn" id="toggle-mute-btn" type="button">Mute Mic</button>
            <button class="btn btn-warn" id="barge-in-btn" type="button">Interrupt</button>
            <button class="btn" id="toggle-vision-btn" type="button">Share Screen</button>
            <button class="btn" id="local-only-btn" type="button">Use Offline Mode</button>
          </div>
          <div class="control-group">
            <span class="field-pair">
              <label class="field-label" for="listening-mode-select">Wake Mode</label>
              <select class="select" id="listening-mode-select">
                <option value="direct_talk">Always Listening</option>
                <option value="wake_word">Wake Word Only</option>
              </select>
            </span>
            <span class="field-pair">
              <label class="field-label" for="audio-profile-select">Speaker Setup</label>
              <select class="select" id="audio-profile-select">
                <option value="laptop_echo_safe">Laptop Speakers (Echo Reduction)</option>
                <option value="headphones_full_duplex">Headphones (Two-Way Audio)</option>
              </select>
            </span>
            <span class="field-pair">
              <label class="field-label" for="audio-auto-switch-select">Hot-Plug Audio</label>
              <select class="select" id="audio-auto-switch-select">
                <option value="auto">Auto-Switch on Plug-In</option>
                <option value="ask">Ask First</option>
              </select>
            </span>
          </div>
        </div>
        <div class="rms-row">
          <span class="field-label mono" id="rms-label">Mic RMS: 0.0</span>
          <div class="rms-track" id="rms-track" role="progressbar" aria-label="Microphone RMS level"
               aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
            <div class="rms-fill" id="rms-fill"></div>
          </div>
        </div>
        <div class="form-row">
          <select class="select" id="input-device-select" aria-label="Input microphone device" style="flex: 1 1 200px;"></select>
          <select class="select" id="output-device-select" aria-label="Output speaker device" style="flex: 1 1 200px;"></select>
          <button class="btn" id="apply-devices-btn" type="button">Apply Devices</button>
        </div>
      </section>

      <section class="tier2-banner" id="tier2-banner" role="alert">
        <div class="tier2-head">
          <span class="tier2-title" id="tier2-title">Approval Required</span>
          <span class="badge warn mono" id="tier2-countdown">15.0s remaining</span>
        </div>
        <div class="tier2-summary" id="tier2-summary">Review this action before your assistant runs it.</div>
        <div class="panel-sub" id="tier2-confirm-hint">Say &quot;Yes&quot; / &quot;Haan&quot; to approve, or &quot;No&quot; / &quot;Nahi&quot; to cancel.</div>
        <div class="actions">
          <button class="btn btn-primary" id="tier2-confirm-btn" type="button">Approve Action</button>
          <button class="btn btn-danger" id="tier2-cancel-btn" type="button">Cancel Action</button>
        </div>
      </section>

      <section class="headphone-banner" id="headphone-banner" role="region" aria-live="polite" aria-label="Headphone audio routing confirmation">
        <div class="tier2-head">
          <span class="headphone-title" id="headphone-title">Headphone Detected</span>
          <span class="badge mono" id="headphone-countdown">20.0s remaining</span>
        </div>
        <div class="tier2-summary" id="headphone-summary">Switch audio to Headphones?</div>
        <div class="actions">
          <button class="btn btn-primary" id="headphone-approve-btn" type="button">Switch to Headphones</button>
          <button class="btn" id="headphone-decline-btn" type="button">Keep Laptop Speakers</button>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <span class="panel-title">Run a voice or text command</span>
          <span class="panel-sub">Runs with your active safety rules using Gemini Live or local Ollama</span>
        </div>
        <div class="form-row">
          <input class="input" id="quick-command-input" type="text"
                 aria-label="Quick text command"
                 placeholder='Try "YouTube pe Lo-Fi songs chala", "set volume to 35%", or "type Namaste in Notepad"'
                 autocomplete="off">
          <button class="btn btn-primary" id="quick-command-btn" type="button">Send Command</button>
        </div>
        <div class="demo-chips" aria-label="Quick command demos">
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="YouTube pe lofi beats chala">YouTube Lo-Fi</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Reopen closed tab in Brave">Reopen Tab</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Open a new private Brave window">Private Window</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Type Hello team and press Enter">Dictate &amp; Send</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Scroll down kar">Scroll Down</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Left side snap kar">Snap Left</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Screen pe Downloads likha hai click kar">Find &amp; Select Text</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Meri screen dekh ke bata kya dikh raha hai">Inspect Screen Live</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Is screen pe search box me Settings search kar">Search Screen</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Control center status check kar">Control Status</button>
          <button class="btn btn-sm demo-chip" type="button" data-quick-cmd="Turn on Airplane Mode">Airplane Mode (Tier-2)</button>
        </div>
      </section>

      <section class="split-grid">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Live conversation &amp; alerts</span>
            <div class="actions">
              <span class="panel-sub mono" id="transcript-count">0 events</span>
              <button class="btn btn-sm" id="export-transcript-btn" type="button">Export Transcript</button>
            </div>
          </div>
          <div class="feed-list" id="transcript-feed">
            <div class="panel-sub">Say something or send a command to begin.</div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Computer actions</span>
            <span class="panel-sub mono" id="tool-count">0 calls</span>
          </div>
          <div class="feed-list" id="tool-feed">
            <div class="panel-sub">No actions run yet.</div>
          </div>
        </div>
      </section>

      <section class="stats-row">
        <div class="stat-card">
          <div class="stat-label">Active voice model <span class="dot" id="dot-cloud"></span></div>
          <div class="stat-value mono" id="val-model">-</div>
          <div class="stat-meta" id="meta-model">-</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Gemini keys <span class="dot" id="dot-keys"></span></div>
          <div class="stat-value mono" id="val-keys">-</div>
          <div class="stat-meta" id="meta-keys">-</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Connection mode <span class="dot" id="dot-circuit"></span></div>
          <div class="stat-value mono" id="val-circuit">-</div>
          <div class="stat-meta" id="meta-circuit">-</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Audio devices <span class="dot" id="dot-audio"></span></div>
          <div class="stat-value mono" id="val-audio">-</div>
          <div class="stat-meta" id="meta-audio">-</div>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head">
          <span class="panel-title">Voice loop status</span>
          <span class="panel-sub mono" id="fsm-current">-</span>
        </div>
        <div class="fsm-rail" id="fsm-rail">
          <div class="fsm-node"><span class="dot"></span><span>Connecting state...</span></div>
        </div>
      </section>

      <section class="split-grid">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Gemini API keys</span>
            <span class="panel-sub mono" id="poll-time">-</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Key mask</th>
                  <th>Status</th>
                  <th class="num">Key Auto-Fixed</th>
                  <th class="num">Wait Time (s)</th>
                </tr>
              </thead>
              <tbody id="keys-tbody">
                <tr><td colspan="4" class="panel-sub">Checking saved API keys...</td></tr>
              </tbody>
            </table>
          </div>
          <div class="form-row">
            <input class="input" id="bearer-input" type="password"
                   aria-label="Optional access token"
                   placeholder="Access token (optional)"
                   autocomplete="off">
            <button class="btn" id="reload-keys-btn" type="button">Reload Keys</button>
          </div>
          <div class="log-box" id="action-log" aria-live="polite">Connecting to Core Hub...</div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">System &amp; connections</span>
            <span class="panel-sub mono" id="bidi-count">0 live voice models</span>
          </div>
          <div class="kv-list" id="meta-kv">
            <div class="kv-row"><span class="kv-key">Status</span><span class="kv-val">Connecting...</span></div>
          </div>
          <div class="panel-head" style="padding-top: 6px;">
            <span class="panel-title">Available Gemini Live models</span>
          </div>
          <div class="log-box" id="models-box">Waiting for discovery telemetry...</div>
        </div>
      </section>

      <section class="panel" id="memory-panel">
        <div class="panel-head">
          <span class="panel-title">Saved assistant memory</span>
          <div class="actions">
            <span class="panel-sub mono" id="memory-count">0 saved</span>
            <button class="btn btn-danger btn-sm" id="mem-wipe-btn" type="button">Delete All</button>
          </div>
        </div>
        <div class="form-row">
          <input class="input" id="mem-key-input" type="text" aria-label="Memory key" placeholder="Key (e.g. city, vip)" style="flex: 1 1 130px;" autocomplete="off">
          <select class="select" id="mem-category-select" aria-label="Memory category">
            <option value="preference">Preference</option>
            <option value="city">City</option>
            <option value="app">App</option>
            <option value="contact">Contact</option>
            <option value="profile">Profile</option>
          </select>
          <input class="input" id="mem-val-input" type="text" aria-label="Memory value" placeholder="Value (e.g. Mumbai, Notepad)" style="flex: 2 1 200px;" autocomplete="off">
          <button class="btn btn-primary" id="mem-save-btn" type="button">Save Memory</button>
        </div>
        <div class="mem-list" id="memory-list">
          <div class="panel-sub">Loading saved details...</div>
        </div>
      </section>

      <section class="panel" id="routines-panel" aria-label="Multi-Step Voice Routines">
        <div class="panel-head">
          <span class="panel-title">Multi-Step Voice Routines</span>
          <div class="actions">
            <span class="panel-sub mono" id="routines-count">0 saved</span>
            <button class="btn btn-primary btn-sm" id="routine-new-btn" type="button">New Routine</button>
            <button class="btn btn-sm" id="routines-refresh-btn" type="button">Refresh Routines</button>
          </div>
        </div>
        <div class="settings-feedback" id="routine-run-banner" role="status" aria-live="polite"></div>
        <div class="settings-feedback" id="routine-feedback" role="status" aria-live="polite"></div>

        <div class="routine-builder" id="routine-builder-box">
          <div class="panel-head">
            <span class="panel-title" id="routine-builder-title">Create Voice Routine</span>
            <button class="btn btn-sm" id="rt-cancel-btn" type="button">Close Builder</button>
          </div>
          <div class="form-row">
            <input class="input" id="rt-name-input" type="text" aria-label="Routine name"
                   placeholder="Routine name (e.g. Night Chill)" style="flex: 1 1 180px;" autocomplete="off">
            <input class="input" id="rt-triggers-input" type="text" aria-label="Spoken trigger phrases"
                   placeholder="Triggers (e.g. focus, chill mode)"
                   style="flex: 2 1 260px;" autocomplete="off">
          </div>
          <div class="form-row">
            <input class="input" id="rt-desc-input" type="text" aria-label="Routine description"
                   placeholder="Short description of what this workflow runs" style="flex: 1 1 280px;" autocomplete="off">
          </div>
          <div class="panel-sub">Ordered Actions (run top to bottom through PolicyEngine):</div>
          <div class="routine-list" id="rt-steps-container"></div>
          <div class="form-row">
            <button class="btn btn-sm" id="rt-add-step-btn" type="button">+ Add Step</button>
            <button class="btn btn-primary btn-sm" id="rt-save-btn" type="button">Save Routine</button>
          </div>
        </div>

        <div class="routine-list" id="routines-list">
          <div class="panel-sub">Loading saved voice routines...</div>
        </div>
      </section>

      <section class="panel" id="reminders-panel" aria-label="Alarms, Timers &amp; Reminders">
        <div class="panel-head">
          <span class="panel-title">Alarms, Timers &amp; Reminders</span>
          <div class="actions">
            <span class="panel-sub mono" id="reminders-count">0 scheduled</span>
            <button class="btn btn-sm" id="reminders-refresh-btn" type="button">Refresh Alarms</button>
          </div>
        </div>
        <div class="settings-feedback" id="rem-ringing-banner" role="alert" aria-live="assertive">
          <div class="routine-head">
            <span class="routine-title" id="rem-ringing-title">Alarm Ringing</span>
            <div class="actions">
              <button class="btn btn-warn btn-sm" id="rem-banner-snooze-btn" type="button">Snooze 5m</button>
              <button class="btn btn-danger btn-sm" id="rem-banner-dismiss-btn" type="button">Dismiss</button>
            </div>
          </div>
        </div>
        <div class="settings-feedback" id="reminder-feedback" role="status" aria-live="polite"></div>
        <div class="form-row">
          <select class="select" id="rem-kind-select" aria-label="Schedule kind">
            <option value="reminder">Reminder</option>
            <option value="alarm">Alarm</option>
            <option value="timer">Timer</option>
          </select>
          <input class="input" id="rem-title-input" type="text" aria-label="Reminder title"
                 placeholder="Title (e.g. Tea break, Standup)" style="flex: 2 1 160px;" autocomplete="off">
          <input class="input" id="rem-when-input" type="text" aria-label="When to trigger"
                 placeholder="When (e.g. in 10 minutes, 07:00 daily)" style="flex: 2 1 170px;" autocomplete="off">
          <button class="btn btn-primary" id="rem-add-btn" type="button">Add Schedule</button>
        </div>
        <div class="routine-list" id="reminders-list">
          <div class="panel-sub">Loading scheduled alarms and reminders...</div>
        </div>
      </section>

      <section class="panel" id="knowledge-panel" aria-label="Local Knowledge Folders">
        <div class="panel-head">
          <span class="panel-title">Local Knowledge Index</span>
          <div class="actions">
            <span class="panel-sub mono" id="knowledge-count">0 docs · 0 chunks</span>
            <button class="btn btn-primary btn-sm" id="kb-reindex-btn" type="button">Reindex Now</button>
          </div>
        </div>
        <div class="settings-feedback" id="knowledge-feedback" role="status" aria-live="polite"></div>
        <div class="form-row">
          <select class="select" id="kb-scope-select" aria-label="Knowledge folder scope">
            <option value="documents">Documents</option>
            <option value="workspace">Workspace</option>
          </select>
          <input class="input" id="kb-subdir-input" type="text" aria-label="Relative subfolder"
                 placeholder="Optional subfolder (e.g. notes, projects)" style="flex: 2 1 180px;" autocomplete="off">
          <button class="btn" id="kb-add-btn" type="button">Add Folder</button>
        </div>
        <div class="form-row">
          <input class="input" id="kb-query-input" type="text" aria-label="Search local docs"
                 placeholder="Ask local docs (e.g. FastAPI architecture, sprint notes)" style="flex: 2 1 200px;" autocomplete="off">
          <button class="btn" id="kb-search-btn" type="button">Search Docs</button>
        </div>
        <div class="routine-list" id="kb-sources-list">
          <div class="panel-sub">Loading indexed knowledge folders...</div>
        </div>
        <div class="routine-list" id="kb-results-list"></div>
      </section>

      <section class="panel" id="settings-panel" aria-label="Self-service Settings and Security Policies">
        <div class="panel-head">
          <span class="panel-title">Settings &amp; Policies</span>
          <div class="actions">
            <span class="badge ok mono" id="settings-status-badge">Changes Apply Live</span>
            <button class="btn btn-sm" id="settings-reload-btn" type="button">Reload Settings</button>
          </div>
        </div>
        <div class="settings-feedback" id="settings-feedback" role="status" aria-live="polite"></div>

        <div class="tabs-bar" role="tablist" aria-label="Settings sections">
          <button class="tab-btn active" id="tab-weather" type="button" role="tab"
                  aria-selected="true" aria-controls="panel-weather" data-tab="weather">
            Weather Location
          </button>
          <button class="tab-btn" id="tab-rss" type="button" role="tab"
                  aria-selected="false" aria-controls="panel-rss" data-tab="rss">
            Custom RSS Feeds
          </button>
          <button class="tab-btn" id="tab-allowlist" type="button" role="tab"
                  aria-selected="false" aria-controls="panel-allowlist" data-tab="allowlist">
            Safe App Allowlist
          </button>
          <button class="tab-btn" id="tab-privacy" type="button" role="tab"
                  aria-selected="false" aria-controls="panel-privacy" data-tab="privacy">
            Privacy Blocklist
          </button>
          <button class="tab-btn" id="tab-accessibility" type="button" role="tab"
                  aria-selected="false" aria-controls="panel-accessibility" data-tab="accessibility">
            Accessibility &amp; Shortcuts
            <span class="badge warn mono" id="a11y-conflict-badge" style="display: none;">0 conflicts</span>
          </button>
        </div>

        <div class="tab-panel active" id="panel-weather" role="tabpanel" aria-labelledby="tab-weather">
          <div class="form-row">
            <label class="field-label" for="weather-city-input">City</label>
            <input class="input" id="weather-city-input" type="text"
                   placeholder="City (e.g. Delhi, Mumbai, London)" autocomplete="off" style="flex: 2 1 180px;">
            <button class="btn" id="weather-geocode-btn" type="button">Find City</button>
            <button class="btn" id="weather-detect-btn" type="button">Detect Location</button>
          </div>
          <div class="mem-list" id="weather-geocode-results" style="display: none; max-height: 140px;"></div>
          <div class="form-row">
            <span class="field-pair">
              <label class="field-label" for="weather-lat-input">Latitude</label>
              <input class="input" id="weather-lat-input" type="number" step="0.0001"
                     min="-90" max="90" style="width: 115px; flex: 0 1 120px;">
            </span>
            <span class="field-pair">
              <label class="field-label" for="weather-lon-input">Longitude</label>
              <input class="input" id="weather-lon-input" type="number" step="0.0001"
                     min="-180" max="180" style="width: 115px; flex: 0 1 120px;">
            </span>
            <span class="field-pair">
              <label class="field-label" for="weather-units-select">Units</label>
              <select class="select" id="weather-units-select">
                <option value="celsius">Celsius (C)</option>
                <option value="fahrenheit">Fahrenheit (F)</option>
              </select>
            </span>
            <button class="btn btn-primary" id="weather-save-btn" type="button">Save Weather</button>
            <button class="btn btn-sm" id="weather-reset-btn" type="button">Restore Default</button>
          </div>
        </div>

        <div class="tab-panel" id="panel-rss" role="tabpanel" aria-labelledby="tab-rss">
          <div class="form-row">
            <input class="input" id="rss-name-input" type="text" aria-label="Feed Name"
                   placeholder="Feed name (e.g. Hacker News)" autocomplete="off" style="flex: 1 1 140px;">
            <input class="input" id="rss-url-input" type="url" aria-label="HTTPS Feed URL"
                   placeholder="https://example.com/rss.xml (secure HTTPS link)" autocomplete="off" style="flex: 2 1 220px;">
            <select class="select" id="rss-category-select" aria-label="Feed category">
              <option value="tech">tech</option>
              <option value="world">world</option>
              <option value="science">science</option>
              <option value="business">business</option>
              <option value="sports">sports</option>
              <option value="entertainment">entertainment</option>
            </select>
            <button class="btn btn-primary" id="rss-add-btn" type="button">Add Feed</button>
            <button class="btn btn-sm" id="rss-reset-btn" type="button">Restore Defaults</button>
          </div>
          <div class="panel-sub" id="rss-mode-note">Loading news feeds...</div>
          <div class="mem-list" id="rss-feed-list"></div>
        </div>

        <div class="tab-panel" id="panel-allowlist" role="tabpanel" aria-labelledby="tab-allowlist">
          <div class="form-row">
            <input class="input" id="allowlist-app-input" type="text" aria-label="Safe App Name"
                   placeholder="App name (e.g. krita, obsidian, slack)" autocomplete="off" style="flex: 2 1 200px;">
            <button class="btn btn-primary" id="allowlist-add-btn" type="button">Add Safe App</button>
            <button class="btn btn-sm" id="allowlist-reset-btn" type="button">Restore Defaults</button>
          </div>
          <div class="notice-warn" id="allowlist-security-note">
            System shells and admin tools (cmd, powershell, regedit, bcdedit, sudo) stay permanently blocked for your safety.
          </div>
          <div class="mem-list" id="allowlist-custom-list"></div>
          <div class="panel-sub">Built-in safe apps and blocked system tools:</div>
          <div class="chip-cloud" id="allowlist-locked-chips"></div>
        </div>

        <div class="tab-panel" id="panel-privacy" role="tabpanel" aria-labelledby="tab-privacy">
          <div class="form-row">
            <select class="select" id="privacy-kind-select" aria-label="Privacy rule kind">
              <option value="title">Window Title</option>
              <option value="process">Process Name</option>
              <option value="domain">Website Domain</option>
            </select>
            <input class="input" id="privacy-pattern-input" type="text" aria-label="Privacy block pattern"
                   placeholder="App name, website, or window title (3+ characters)" autocomplete="off" style="flex: 2 1 200px;">
            <button class="btn btn-primary" id="privacy-add-btn" type="button">Add Privacy Rule</button>
            <button class="btn btn-sm" id="privacy-reset-btn" type="button">Restore Defaults</button>
          </div>
          <div class="mem-list" id="privacy-custom-list"></div>
          <div class="panel-sub">Always-on privacy rules (screen capture pauses automatically):</div>
          <div class="chip-cloud" id="privacy-locked-list"></div>
        </div>

        <div class="tab-panel" id="panel-accessibility" role="tabpanel" aria-labelledby="tab-accessibility">
          <div class="form-row">
            <label class="check-row" for="a11y-high-contrast">
              <input id="a11y-high-contrast" type="checkbox">
              <span>High Contrast Mode</span>
            </label>
            <label class="check-row" for="a11y-verbose-readback">
              <input id="a11y-verbose-readback" type="checkbox">
              <span>Verbose Audio Readback</span>
            </label>
            <span class="field-pair">
              <label class="field-label" for="a11y-font-scale">Text Size</label>
              <select class="select" id="a11y-font-scale">
                <option value="100">100% (Default)</option>
                <option value="115">115% (Large)</option>
                <option value="130">130% (Extra Large)</option>
              </select>
            </span>
          </div>
          <div class="hotkey-collision-banner" id="hotkey-collision-banner" role="alert" aria-live="polite"></div>
          <div class="a11y-grid">
            <span class="field-pair">
              <label class="field-label" for="hk-mute">Mute Toggle</label>
              <input class="input" id="hk-mute" type="text" value="ctrl+shift+m" autocomplete="off">
            </span>
            <span class="field-pair">
              <label class="field-label" for="hk-ptt">Push-to-Talk</label>
              <input class="input" id="hk-ptt" type="text" value="ctrl+shift+space" autocomplete="off">
            </span>
            <span class="field-pair">
              <label class="field-label" for="hk-interrupt">Interrupt Speech</label>
              <input class="input" id="hk-interrupt" type="text" value="ctrl+shift+x" autocomplete="off">
            </span>
            <span class="field-pair">
              <label class="field-label" for="hk-t2-approve">Approve Action</label>
              <input class="input" id="hk-t2-approve" type="text" value="ctrl+shift+y" autocomplete="off">
            </span>
            <span class="field-pair">
              <label class="field-label" for="hk-t2-cancel">Cancel Action</label>
              <input class="input" id="hk-t2-cancel" type="text" value="ctrl+shift+n" autocomplete="off">
            </span>
          </div>
          <div class="form-row">
            <button class="btn btn-primary" id="a11y-save-btn" type="button">Save Accessibility</button>
            <button class="btn btn-sm" id="a11y-reset-btn" type="button">Restore Defaults</button>
          </div>
        </div>
      </section>
    </main>
  </div>

  <div class="modal-backdrop" id="onboarding-drawer" role="dialog" aria-modal="true" aria-labelledby="onboarding-drawer-title">
    <div class="modal-card wizard-card">
      <div class="panel-head">
        <span class="panel-title" id="onboarding-drawer-title">Setup &amp; Diagnostics Wizard</span>
        <button class="btn btn-sm" id="onboarding-close-btn" type="button">Close</button>
      </div>
      <div class="settings-feedback" id="onboarding-feedback" role="status" aria-live="polite"></div>
      <div class="wizard-steps" role="tablist" aria-label="Onboarding steps">
        <button class="tab-btn active" id="ob-step-btn-1" type="button" role="tab" aria-selected="true" data-step="1">1. Gemini Key</button>
        <button class="tab-btn" id="ob-step-btn-2" type="button" role="tab" aria-selected="false" data-step="2">2. Audio &amp; Mic</button>
        <button class="tab-btn" id="ob-step-btn-3" type="button" role="tab" aria-selected="false" data-step="3">3. Local AI</button>
        <button class="tab-btn" id="ob-step-btn-4" type="button" role="tab" aria-selected="false" data-step="4">4. Ready</button>
      </div>

      <div class="tab-panel active" id="ob-step-1" role="tabpanel" aria-labelledby="ob-step-btn-1">
        <div class="panel-head">
          <span class="panel-sub">Saved keys are encrypted on your computer and never shown again in full.</span>
          <span class="badge ok mono" id="ob-vault-backend">DPAPI Vault</span>
        </div>
        <div class="form-row">
          <a class="btn btn-sm" href="https://aistudio.google.com/apikey" target="_blank" rel="noopener noreferrer">Get Free Gemini API Key &rarr;</a>
          <button class="btn btn-sm" id="ob-use-offline-btn" type="button">Use Free Offline Mode (Ollama) Instead</button>
        </div>
        <div class="form-row">
          <input class="input" id="ob-key-input" type="password" aria-label="Gemini API Key"
                 placeholder="Paste Gemini API key (AIza...)" autocomplete="off">
          <input class="input" id="ob-key-label-input" type="text" aria-label="Optional key label"
                 placeholder="Label (e.g. Primary)" autocomplete="off" style="flex: 1 1 120px;">
          <button class="btn btn-primary" id="ob-key-save-btn" type="button">Check &amp; Save Key</button>
        </div>
        <div class="mem-list" id="ob-keys-list"></div>
      </div>

      <div class="tab-panel" id="ob-step-2" role="tabpanel" aria-labelledby="ob-step-btn-2">
        <div class="form-row">
          <label class="field-label" for="ob-input-select">Microphone</label>
          <select class="select" id="ob-input-select" style="flex: 1 1 220px;"></select>
        </div>
        <div class="form-row">
          <label class="field-label" for="ob-output-select">Speaker</label>
          <select class="select" id="ob-output-select" style="flex: 1 1 220px;"></select>
        </div>
        <div class="form-row">
          <button class="btn" id="ob-audio-rescan-btn" type="button">Scan Again</button>
          <button class="btn btn-primary" id="ob-audio-save-btn" type="button">Save Audio Setup</button>
        </div>
        <div class="log-box" id="ob-audio-status">Checking connected microphones and speakers...</div>
      </div>

      <div class="tab-panel" id="ob-step-3" role="tabpanel" aria-labelledby="ob-step-btn-3">
        <div class="log-box" id="ob-local-ai-summary">Checking local Ollama AI, voice detection, and desktop controls...</div>
        <div class="form-row">
          <button class="btn" id="ob-refresh-diag-btn" type="button">Refresh Diagnostics</button>
          <button class="btn" id="ob-export-diag-btn" type="button">Export Diagnostics</button>
          <a class="btn" href="https://ollama.com/download" target="_blank" rel="noopener noreferrer">Download Free Ollama</a>
          <button class="btn btn-primary" id="ob-activate-offline-btn" type="button">Activate Offline Mode Now</button>
        </div>
      </div>

      <div class="tab-panel" id="ob-step-4" role="tabpanel" aria-labelledby="ob-step-btn-4">
        <div class="log-box" id="ob-ready-summary">Checking readiness...</div>
        <div class="log-box" id="ob-updater-status">Checking app version...</div>
        <div class="form-row">
          <button class="btn" id="ob-check-updates-btn" type="button">Check for Updates</button>
          <button class="btn btn-primary" id="ob-finish-btn" type="button">Finish Setup</button>
        </div>
      </div>
    </div>
  </div>

  <div class="modal-backdrop" id="pairing-modal" role="dialog" aria-modal="true" aria-labelledby="pairing-modal-title">
    <div class="modal-card">
      <div class="panel-head">
        <span class="panel-title" id="pairing-modal-title">Pair Android Phone</span>
        <button class="btn btn-sm" id="pairing-close-btn" type="button" aria-label="Close pairing dialog">Close</button>
      </div>
      <div class="notice-warn" id="pairing-warn-box">
        Pairing is off by default. Turning it on lets your phone download the security certificate on this Wi-Fi network for 5 minutes. Use a trusted network and start Core Hub with LAN access enabled.
      </div>
      <div class="form-row" style="justify-content: space-between;">
        <button class="btn btn-primary" id="pairing-toggle-btn" type="button">Turn On Pairing (5 min)</button>
        <span class="badge mono" id="pairing-countdown">Off</span>
      </div>
      <div class="form-row">
        <label class="field-label" for="pairing-ip-select">Computer IP Address</label>
        <select class="select" id="pairing-ip-select" style="flex: 1 1 200px;"></select>
      </div>
      <div class="qr-stage">
        <svg id="pairing-qr-svg" viewBox="0 0 29 29" aria-label="Android pairing QR code"></svg>
      </div>
      <div class="log-box" id="pairing-json-box" style="max-height: 110px;">Open Pair Android to load your setup code.</div>
      <div class="form-row">
        <button class="btn" id="copy-pairing-btn" type="button">Copy Setup Code</button>
        <a class="btn" id="download-ca-link" href="/pairing/ca.crt" aria-disabled="true" tabindex="-1" target="_blank" rel="noopener">Download Certificate</a>
      </div>
    </div>
  </div>

  <div class="modal-backdrop" id="update-modal" role="dialog" aria-modal="true" aria-labelledby="update-modal-title" aria-describedby="update-modal-sub">
    <div class="modal-card">
      <div class="panel-head">
        <span class="update-modal-badge" id="update-modal-badge">New Release Ready</span>
        <button class="btn btn-sm" id="update-modal-close-btn" type="button" aria-label="Close update notice">Later</button>
      </div>
      <div>
        <h2 class="update-banner-title" id="update-modal-title" style="font-size: 18px;">New version is ready</h2>
        <p class="update-banner-sub" id="update-modal-sub" style="margin-top: 6px;">Update directly inside OMNI-VOICE in one click. Your settings, keys, and notes stay safe.</p>
      </div>
      <div>
        <div class="field-label" style="margin-bottom: 6px;">What is new and improved:</div>
        <ul class="update-bullets" id="update-modal-bullets"></ul>
      </div>
      <div class="update-progress-track" id="update-modal-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
        <div class="update-progress-fill" id="update-modal-progress-fill"></div>
      </div>
      <div class="update-banner-sub" id="update-modal-status"></div>
      <div class="update-modal-actions">
        <button class="btn btn-primary" id="update-modal-install-btn" type="button">Update Now &amp; Restart</button>
        <button class="btn" id="update-modal-later-btn" type="button">Remind Me Later</button>
      </div>
    </div>
  </div>

  <aside class="audio-switch-toast" id="audio-switch-toast" role="status" aria-live="polite" aria-label="Audio device switched">
    <div class="audio-switch-toast-title" id="audio-switch-toast-title">Audio Device Updated</div>
    <div class="audio-switch-toast-body" id="audio-switch-toast-body">Switched audio device.</div>
    <div class="audio-switch-toast-actions">
      <button class="btn btn-primary btn-sm" id="audio-switch-revert-btn" type="button">Revert</button>
      <button class="btn btn-sm" id="audio-switch-dismiss-btn" type="button" aria-label="Dismiss audio switch notice">Dismiss</button>
    </div>
  </aside>

  <aside class="wake-hint" id="wake-standby-hint" role="status" aria-live="polite" aria-label="Wake standby activation hint">
    <div class="wake-hint-head">
      <span class="dot ok" aria-hidden="true"></span>
      <span class="wake-hint-title" id="wake-hint-title">Wake Standby Active</span>
    </div>
    <div class="wake-hint-body" id="wake-hint-body">Say &quot;Hey OMNI&quot; to activate</div>
    <div class="wake-hint-sub" id="wake-hint-sub">or press Ctrl+Shift+Space / switch to Direct Talk</div>
    <div class="wake-hint-actions">
      <button class="btn btn-primary btn-sm" id="wake-hint-direct-btn" type="button">Switch to Direct Talk</button>
      <button class="btn btn-sm" id="wake-hint-dismiss-btn" type="button" aria-label="Dismiss wake standby hint">Dismiss</button>
    </div>
  </aside>

  <div class="tour-root" id="tour-root" aria-hidden="true">
    <div class="tour-scrim" id="tour-scrim-top"></div>
    <div class="tour-scrim" id="tour-scrim-right"></div>
    <div class="tour-scrim" id="tour-scrim-bottom"></div>
    <div class="tour-scrim" id="tour-scrim-left"></div>
    <div class="tour-ring" id="tour-ring"></div>
    <div class="tour-popover" id="tour-popover" role="dialog" aria-modal="true" aria-labelledby="tour-title" aria-describedby="tour-what">
      <div class="tour-head">
        <span class="tour-step-badge" id="tour-step-badge">Step 1 of 10</span>
        <div class="tour-lang-group" role="group" aria-label="Guide language">
          <button class="tour-lang-btn active" id="tour-lang-en" type="button" aria-pressed="true">EN</button>
          <button class="tour-lang-btn" id="tour-lang-hi" type="button" aria-pressed="false">Hinglish</button>
        </div>
      </div>
      <div class="tour-progress-track" aria-hidden="true">
        <div class="tour-progress-fill" id="tour-progress-fill"></div>
      </div>
      <div class="tour-dots" id="tour-dots" role="group" aria-label="Tour step navigation"></div>
      <h2 class="tour-title" id="tour-title">Welcome to OMNI-VOICE</h2>
      <p class="tour-copy" id="tour-what"></p>
      <p class="tour-meta" id="tour-why"></p>
      <div class="tour-tip" id="tour-tip"></div>
      <a class="btn btn-sm tour-link" id="tour-ext-link" href="https://aistudio.google.com/apikey" target="_blank" rel="noopener noreferrer" hidden>Get Free Gemini API Key</a>
      <div class="tour-actions">
        <button class="btn btn-sm" id="tour-skip-btn" type="button">Skip</button>
        <div class="tour-actions-right">
          <button class="btn btn-sm" id="tour-back-btn" type="button">Back</button>
          <button class="btn btn-primary btn-sm" id="tour-next-btn" type="button">Next</button>
        </div>
      </div>
    </div>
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

      const MAX_FEED_ITEMS = 250;
      let uiSocket = null;
      let reconnectTimer = null;
      let reconnectAttempt = 0;
      let manualPageUnload = false;
      let tier2DeadlinePerfMs = 0;
      let headphoneDeadlinePerfMs = 0;
      let activeHeadphoneRequestId = null;
      let pairingDeadlinePerfMs = 0;
      let previousModalFocus = null;
      let transcriptItems = [];
      let toolItems = [];
      let memoryItems = [];
      let latestState = null;
      let latestPairingBundle = null;
      let wipeConfirmArmTimer = null;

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

      function setDot(id, level) {
        const el = document.getElementById(id);
        if (el) el.className = "dot " + level;
      }

      function setActionLog(msg) {
        const el = document.getElementById("action-log");
        if (el) el.textContent = String(msg || "");
      }

      function sendUiCmd(payload, actionLabel) {
        if (uiSocket && uiSocket.readyState === WebSocket.OPEN) {
          uiSocket.send(JSON.stringify(payload));
          return true;
        }
        if (actionLabel) {
          setActionLog("Not connected to Core Hub, so could not " + actionLabel + ". Wait for reconnect or select Refresh.");
        }
        return false;
      }

      let localFeedSeq = 0;
      let lastExportTsMs = 0;

      function nextTimestampUtc() {
        const nowMs = Math.max(Date.now(), lastExportTsMs);
        lastExportTsMs = nowMs;
        return new Date(nowMs).toISOString();
      }

      function stampFeedItem(item) {
        if (!item || typeof item !== "object") return item;
        const out = Object.assign({}, item);
        if (typeof out.seq !== "number" || !Number.isFinite(out.seq)) {
          localFeedSeq += 1;
          out.seq = localFeedSeq;
        } else if (out.seq > localFeedSeq) {
          localFeedSeq = out.seq;
        }
        if (typeof out.timestampUtc !== "string" || !out.timestampUtc.trim()) {
          out.timestampUtc = nextTimestampUtc();
        }
        return out;
      }

      function mergeTranscriptText(prevText, incomingText) {
        const prev = String(prevText || "");
        const inc = String(incomingText || "");
        if (!inc) return prev;
        if (!prev) return inc;
        const prevTrim = prev.trim();
        const incTrim = inc.trim();
        if (!incTrim) return prev;
        if (incTrim === prevTrim) return prev;
        if (prevTrim.length >= 4 && (inc.startsWith(prev) || inc.trimStart().startsWith(prevTrim))) {
          return inc;
        }
        if (incTrim.length >= 8 && prev.endsWith(inc)) {
          return prev;
        }
        const parts = prevTrim.split(/(?<=[.!?।])\\s+/).filter(Boolean);
        if (parts.length > 0 && parts[parts.length - 1].trim() === incTrim) {
          return prev;
        }
        const maxOv = Math.min(prev.length, inc.length);
        for (let k = maxOv; k >= 6; k -= 1) {
          if (prev.endsWith(inc.slice(0, k))) {
            return prev + inc.slice(k);
          }
        }
        let needSpace = false;
        if (!/\\s$/.test(prev) && !/^\\s/.test(inc)) {
          const lastCh = prev.slice(-1);
          const firstCh = inc.charAt(0);
          if ((lastCh === "!" || lastCh === "?" || lastCh === "।") && /[A-Za-z\u0900-\u097F]/.test(firstCh)) {
            needSpace = true;
          } else if (lastCh === "." && /[A-Z\u0900-\u097F]/.test(firstCh)) {
            needSpace = true;
          }
        }
        return needSpace ? (prev + " " + inc) : (prev + inc);
      }

      function buildTranscriptKey(item) {
        if (!item || typeof item !== "object") return "";
        const typ = String(item.type || "notification");
        if (typ === "transcript" && item.turnId) {
          return "transcript|" + String(item.turnId);
        }
        if (typ === "notification" && item.id) {
          return "notification|" + String(item.id);
        }
        const role = String(item.role || "");
        const src = String(item.source || item.appName || "");
        const seqPart = typeof item.seq === "number" ? ("seq:" + item.seq) : String(item.text || item.payload || "");
        return typ + "|" + role + "|" + src + "|" + seqPart;
      }

      function createTranscriptRow(item) {
        const row = document.createElement("div");
        row.className = "feed-item";
        const typ = String(item.type || "notification");
        const roleRaw = String(item.role || typ || "event");
        const srcRaw = String(item.source || item.appName || "");
        if (item.turnId) {
          row.dataset.turnId = String(item.turnId);
        }
        if (typ === "transcript" && (srcRaw === "live_tts" || srcRaw === "live_stt" || srcRaw === "live_text")) {
          row.dataset.streamKey = roleRaw + "|" + srcRaw;
        }
        const meta = document.createElement("div");
        meta.className = "feed-meta";
        const badge = document.createElement("span");
        const role = roleRaw.toUpperCase();
        badge.className = "badge " + (role === "USER" ? "ok" : role === "NOTIFICATION" ? "warn" : "");
        badge.textContent = role;
        const src = document.createElement("span");
        src.textContent = srcRaw;
        meta.appendChild(badge);
        meta.appendChild(src);
        const txt = document.createElement("div");
        txt.className = "feed-text";
        txt.textContent = String(item.text || item.payload || "");
        row.appendChild(meta);
        row.appendChild(txt);
        return row;
      }

      const FSM_LABELS = {
        IDLE_WAKEWORD: "Wake Standby",
        LISTENING: "Listening",
        STREAMING_AUDIO: "Sending Audio",
        MODEL_SPEAKING: "AI Speaking",
        BARGE_IN_FLUSH: "Interrupting",
        ASYNC_TOOL_RUNNING: "Running Action",
        FOLLOWUP_WINDOW: "Follow-Up"
      };

      let wakeHintDismissed = false;
      try {
        wakeHintDismissed = Boolean(
          window.sessionStorage && window.sessionStorage.getItem("omni_wake_hint_dismissed") === "1"
        );
      } catch (_) {}
      let wsConnected = false;
      let currentFsmState = "IDLE_WAKEWORD";

      function updateWakeStandbyHint() {
        const el = document.getElementById("wake-standby-hint");
        if (!el) return;
        const st = latestState || {};
        const listeningMode = String(st.listeningMode || "wake_word");
        const wakePhrase = String(st.wakePhrase || "Hey OMNI").trim() || "Hey OMNI";
        const muted = Boolean(st.muted);
        const paused = Boolean(st.paused);
        const tier2Open = tier2DeadlinePerfMs > performance.now();
        const hpOpen = headphoneDeadlinePerfMs > performance.now();
        const remOpen = Boolean(activeRingingBannerId);
        const obOpen = Boolean(
          onboardingDrawer && onboardingDrawer.classList && onboardingDrawer.classList.contains("open")
        );
        const pairOpen = Boolean(
          pairingModal && pairingModal.classList && pairingModal.classList.contains("open")
        );
        const shouldShow =
          wsConnected &&
          listeningMode === "wake_word" &&
          currentFsmState === "IDLE_WAKEWORD" &&
          !muted &&
          !paused &&
          !wakeHintDismissed &&
          !tier2Open &&
          !hpOpen &&
          !remOpen &&
          !tourOpen &&
          !obOpen &&
          !pairOpen;
        if (!shouldShow) {
          el.classList.remove("visible");
          return;
        }
        const isHi = Boolean(tourState && tourState.language === "hi");
        const bodyEl = document.getElementById("wake-hint-body");
        const subEl = document.getElementById("wake-hint-sub");
        if (bodyEl) {
          bodyEl.textContent = isHi
            ? ('"' + wakePhrase + '" bolkar activate karein')
            : ('Say "' + wakePhrase + '" to activate');
        }
        if (subEl) {
          subEl.textContent = isHi
            ? "ya Ctrl+Shift+Space dabayein / Direct Talk chunein"
            : "or press Ctrl+Shift+Space / switch to Direct Talk";
        }
        el.classList.add("visible");
      }

      function renderFsm(activeState) {
        currentFsmState = String(activeState || "IDLE_WAKEWORD");
        const rail = document.getElementById("fsm-rail");
        document.getElementById("fsm-current").textContent = FSM_LABELS[activeState] || activeState || "Unknown";
        rail.replaceChildren();
        for (const state of FSM_STATES) {
          const node = document.createElement("div");
          node.className = "fsm-node" + (state === activeState ? " active" : "");
          const dot = document.createElement("span");
          dot.className = "dot" + (state === activeState ? " ok" : "");
          const label = document.createElement("span");
          label.textContent = FSM_LABELS[state] || state;
          node.appendChild(dot);
          node.appendChild(label);
          rail.appendChild(node);
        }
        const orb = document.getElementById("voice-orb");
        if (orb) {
          let cls = "voice-orb-ring";
          if (
            activeState === "LISTENING" ||
            activeState === "STREAMING_AUDIO" ||
            activeState === "FOLLOWUP_WINDOW"
          ) {
            cls += " is-listening";
          } else if (activeState === "MODEL_SPEAKING") {
            cls += " is-speaking";
          } else if (activeState === "BARGE_IN_FLUSH" || activeState === "ASYNC_TOOL_RUNNING") {
            cls += " is-thinking";
          }
          if (latestState && latestState.muted) cls += " is-muted";
          orb.className = cls;
        }
        updateWakeStandbyHint();
      }

      function formatFriendlyToolLabel(toolName) {
        const key = String(toolName || "").trim();
        const labels = {
          "clipboard.manage": "Clipboard Sync",
          "device.handoff": "Phone Handoff",
          "news.briefing": "News & Weather",
          "system.volume_brightness": "Volume & Brightness",
          "system.media": "Media Playback",
          "system.control_center": "Quick Settings",
          "system.power": "Device Power",
          "app.launch": "Open App",
          "app.focus": "Switch or Close App",
          "input.dictate": "Voice Typing",
          "input.shortcut": "Keyboard Action",
          "input.scroll": "Scroll Page",
          "screen.capture_safe": "Screen Check",
          "screen.find_text": "Find on Screen",
          "ui.inspect": "Inspect Screen",
          "ui.click": "Tap or Click",
          "ui.search": "In-App Search",
          "notifications.read": "Read Notifications",
          "notifications.reply": "Send Reply",
          "notifications.triage": "Notification Summary",
          "browser.control": "Browser Control",
          "filesystem.search": "Find Files",
          "files.read_preview": "Read File Preview",
          "files.search_content": "Search Inside Files",
          "reminder.manage": "Timers & Reminders",
          "knowledge.query": "Local Docs Search",
          "knowledge.manage": "Local Docs Setup",
          "routine.manage": "Voice Routines",
          "routine.run": "Run Routine",
          "device.list_spokes": "Connected Devices",
          "memory.remember": "Save Memory",
          "memory.recall": "Check Memories",
          "shell.safe_run": "System Diagnostics"
        };
        if (labels[key]) return labels[key];
        if (!key) return "Action";
        return key.split(".").pop().replace(/_/g, " ").replace(/\\b\\w/g, (ch) => ch.toUpperCase());
      }

      function formatFriendlyErrorText(rawError) {
        const msg = String(rawError || "").trim();
        if (!msg) return "";
        const low = msg.toLowerCase();
        if (low.includes("privacy_redacted") || low.includes("sensitive window") || low.includes("foreground window metadata")) {
          return "Blocked on a private or password-protected screen.";
        }
        if (low.includes("permission_required")) {
          const clean = msg.replace(/^permission_required:\\s*/i, "").trim();
          return clean || "Additional OS permission is needed for this action.";
        }
        if (low.includes("nonce_invalid_or_expired")) {
          return "Confirmation expired; please try the action again.";
        }
        if (low.includes("toolresultenvelope") || low.includes("unvalidated response payload")) {
          return "The device did not return a valid completion status.";
        }
        if (low.includes("timeout") || low.includes("timed out")) {
          return "Action timed out before completing.";
        }
        return msg.replace(/^[A-Z][A-Z0-9_]{2,}:\\s*/, "").trim();
      }

      function formatFriendlyTier2Title(challenge) {
        const toolName = String((challenge && challenge.toolName) || "").trim();
        const summary = String((challenge && challenge.summary) || "").trim();
        if (toolName === "clipboard.manage") {
          const onPhone = /phone|android/i.test(summary);
          return onPhone ? "Phone Clipboard Approval" : "PC Clipboard Approval";
        }
        if (toolName === "notifications.reply") return "Send Reply Approval";
        if (toolName === "device.handoff") return "Phone Handoff Approval";
        if (toolName === "system.power") return "Device Power Approval";
        if (toolName === "app.focus") return "Close App Approval";
        if (toolName === "input.dictate" || toolName === "input.shortcut") return "Keyboard Action Approval";
        if (toolName === "ui.click" || toolName === "screen.find_text") return "Sensitive Click Approval";
        return "Confirm " + formatFriendlyToolLabel(toolName);
      }

      function renderFeedItems() {
        const tFeed = document.getElementById("transcript-feed");
        tFeed.replaceChildren();
        const tc = transcriptItems.length;
        document.getElementById("transcript-count").textContent = tc + (tc === 1 ? " message" : " messages");
        if (transcriptItems.length === 0) {
          const empty = document.createElement("div");
          empty.className = "panel-sub";
          empty.textContent = "Nothing here yet. Speak or send a command above to start.";
          tFeed.appendChild(empty);
        } else {
          for (const item of transcriptItems.slice(-24)) {
            tFeed.appendChild(createTranscriptRow(item));
          }
          tFeed.scrollTop = tFeed.scrollHeight;
        }

        const toolFeed = document.getElementById("tool-feed");
        toolFeed.replaceChildren();
        const ac = toolItems.length;
        document.getElementById("tool-count").textContent = ac + (ac === 1 ? " action" : " actions");
        if (toolItems.length === 0) {
          const emptyTool = document.createElement("div");
          emptyTool.className = "panel-sub";
          emptyTool.textContent = "No actions run yet.";
          toolFeed.appendChild(emptyTool);
        } else {
          for (const item of toolItems.slice(-24)) {
            const row = document.createElement("div");
            row.className = "feed-item";
            const meta = document.createElement("div");
            meta.className = "feed-meta";
            const tierBadge = document.createElement("span");
            const tier = String(item.securityTier || "TIER_1");
            tierBadge.className = "badge " + (tier === "TIER_3" ? "err" : tier === "TIER_2" ? "warn" : "ok");
            tierBadge.textContent = tier;
            const statusBadge = document.createElement("span");
            statusBadge.className = "badge " + (item.ok ? "ok" : "err");
            statusBadge.textContent = item.ok ? "DONE" : "BLOCKED";
            const lat = document.createElement("span");
            lat.textContent = Number(item.latencyMs || 0).toFixed(1) + " ms";
            meta.appendChild(tierBadge);
            meta.appendChild(statusBadge);
            meta.appendChild(lat);
            const txt = document.createElement("div");
            txt.className = "feed-text";
            const rawToolKey = String(item.toolName || "").trim();
            const friendlyLabel = formatFriendlyToolLabel(rawToolKey);
            const friendlyErr = item.error ? formatFriendlyErrorText(item.error) : "";
            txt.textContent =
              (rawToolKey ? friendlyLabel + " (" + rawToolKey + ")" : friendlyLabel) +
              (friendlyErr ? " — " + friendlyErr : "");
            row.appendChild(meta);
            row.appendChild(txt);
            toolFeed.appendChild(row);
          }
          toolFeed.scrollTop = toolFeed.scrollHeight;
        }
      }

      let lastMemoriesSignature = "";

      function renderMemories(memories) {
        memoryItems = Array.isArray(memories) ? memories : [];
        const list = document.getElementById("memory-list");
        const cntEl = document.getElementById("memory-count");
        if (!list || !cntEl) return;
        cntEl.textContent = memoryItems.length + " saved";
        const nextSig = JSON.stringify(
          memoryItems.map((m) => [
            String(m.key || ""),
            String(m.category || "preference"),
            String(m.value || "")
          ])
        );
        if (nextSig === lastMemoriesSignature && list.childElementCount > 0) {
          return;
        }
        let armedKey = "";
        list.querySelectorAll('button[data-armed="1"]').forEach((btn) => {
          if (btn.dataset.memKey) armedKey = btn.dataset.memKey;
        });
        lastMemoriesSignature = nextSig;
        list.replaceChildren();
        if (memoryItems.length === 0) {
          const empty = document.createElement("div");
          empty.className = "panel-sub";
          empty.textContent = "Nothing saved yet. Tell OMNI-VOICE to remember your city, favorite apps, or contacts.";
          list.appendChild(empty);
          return;
        }
        for (const mem of memoryItems) {
          const row = document.createElement("div");
          row.className = "mem-row";
          const info = document.createElement("div");
          info.className = "mem-info";
          const meta = document.createElement("div");
          meta.className = "feed-meta";
          const kBadge = document.createElement("span");
          kBadge.className = "badge ok";
          kBadge.textContent = String(mem.key || "");
          const cBadge = document.createElement("span");
          cBadge.className = "badge";
          cBadge.textContent = String(mem.category || "preference");
          meta.appendChild(kBadge);
          meta.appendChild(cBadge);
          const valEl = document.createElement("div");
          valEl.className = "mem-val";
          valEl.textContent = String(mem.value || "");
          info.appendChild(meta);
          info.appendChild(valEl);
          const delBtn = document.createElement("button");
          delBtn.className = "btn btn-danger btn-sm";
          delBtn.type = "button";
          const memKey = String(mem.key || "");
          delBtn.dataset.memKey = memKey;
          if (armedKey && armedKey === memKey) {
            delBtn.dataset.armed = "1";
            delBtn.textContent = "Confirm Delete?";
          } else {
            delBtn.textContent = "Delete Item";
          }
          delBtn.addEventListener("click", () => {
            if (delBtn.dataset.armed !== "1") {
              delBtn.dataset.armed = "1";
              delBtn.textContent = "Confirm Delete?";
              setTimeout(() => {
                if (delBtn.isConnected) {
                  delBtn.dataset.armed = "0";
                  delBtn.textContent = "Delete Item";
                }
              }, 6000);
              return;
            }
            sendUiCmd({ type: "delete_memory", key: String(mem.key || "") }, "delete memory");
          });
          row.appendChild(info);
          row.appendChild(delBtn);
          list.appendChild(row);
        }
      }

      function renderPairingBundle(bundle) {
        if (!bundle) return;
        latestPairingBundle = bundle;
        const active = Boolean(bundle.pairingActive);
        const rem = Math.max(0, Number(bundle.pairingRemainingS || 0));
        pairingDeadlinePerfMs = active ? (performance.now() + rem * 1000) : 0;
        const toggleBtn = document.getElementById("pairing-toggle-btn");
        const countEl = document.getElementById("pairing-countdown");
        const caLink = document.getElementById("download-ca-link");
        const warnBox = document.getElementById("pairing-warn-box");
        if (toggleBtn) {
          toggleBtn.textContent = active ? "Turn Off Pairing" : "Turn On Pairing (5 min)";
          toggleBtn.className = "btn " + (active ? "btn-danger" : "btn-primary");
        }
        if (countEl) {
          countEl.textContent = active ? ("On (" + Math.ceil(rem) + "s left)") : "Off";
          countEl.className = "badge mono " + (active ? "warn" : "");
        }
        if (caLink) {
          caLink.style.opacity = active ? "1" : "0.45";
          caLink.setAttribute("aria-disabled", active ? "false" : "true");
          if (active) {
            caLink.removeAttribute("tabindex");
          } else {
            caLink.setAttribute("tabindex", "-1");
          }
        }
        if (warnBox) {
          const warnings = [];
          if (bundle.listenerTlsMismatch) {
            warnings.push(
              "Core Hub is running without HTTPS, which phone pairing requires. Restart Core Hub with LAN and HTTPS enabled."
            );
          } else if (bundle.tlsEnabled === false) {
            warnings.push("HTTPS security is turned off on Core Hub.");
          }
          if (bundle.caAvailable === false) {
            warnings.push("The local security certificate file is missing. Restart Core Hub to recreate it.");
          }
          if (bundle.certSanMatchesIp === false && bundle.selectedIp) {
            warnings.push(
              "The current security certificate does not include IP " + bundle.selectedIp + ". Restart Core Hub on this network to refresh it."
            );
          }
          if (warnings.length > 0) {
            warnBox.textContent = warnings.join(" ");
          } else {
            warnBox.textContent =
              "Pairing is off by default. Turning it on lets your phone download the security certificate on this Wi-Fi network for 5 minutes. " +
              (bundle.listenerTlsActive
                ? "Encrypted HTTPS is active."
                : "Only use on a trusted network and start Core Hub with LAN and HTTPS enabled.");
          }
        }
        const sel = document.getElementById("pairing-ip-select");
        if (sel && Array.isArray(bundle.candidates)) {
          const cur = Array.from(sel.options).map((o) => o.value);
          const next = bundle.candidates;
          if (cur.length !== next.length || next.some((v, i) => cur[i] !== v)) {
            sel.replaceChildren();
            for (const ip of next) {
              const opt = document.createElement("option");
              opt.value = ip;
              opt.textContent = ip;
              sel.appendChild(opt);
            }
            if (next.length === 0) {
              const opt = document.createElement("option");
              opt.value = "127.0.0.1";
              opt.textContent = "127.0.0.1 (This PC only — no Wi-Fi IP found)";
              sel.appendChild(opt);
            }
          }
          if (bundle.selectedIp) sel.value = bundle.selectedIp;
        }
        const svgEl = document.getElementById("pairing-qr-svg");
        if (svgEl && bundle.qr && bundle.qr.viewBox && bundle.qr.pathData) {
          svgEl.setAttribute("viewBox", String(bundle.qr.viewBox));
          const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
          path.setAttribute("d", String(bundle.qr.pathData));
          path.setAttribute("fill", "#0d0f12");
          svgEl.replaceChildren(path);
        }
        const jsonBox = document.getElementById("pairing-json-box");
        if (jsonBox) {
          jsonBox.textContent = String(bundle.payloadJson || "");
        }
      }

      function renderKeys(keys) {
        const tbody = document.getElementById("keys-tbody");
        tbody.replaceChildren();
        if (!Array.isArray(keys) || keys.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 4;
          td.textContent = "No Gemini keys added yet";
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
          cOcr.textContent = item.repairedFromOcr ? "Fixed" : "No";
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

      function populateDeviceSelect(selectId, devices, activeName) {
        const sel = document.getElementById(selectId);
        if (!sel || !Array.isArray(devices)) return;
        const currentOptions = Array.from(sel.options).map((o) => o.value);
        const same = currentOptions.length === devices.length + 1 &&
          devices.every((d, i) => currentOptions[i + 1] === d);
        if (!same) {
          sel.replaceChildren();
          const defOpt = document.createElement("option");
          defOpt.value = "";
          defOpt.textContent = "System Default";
          sel.appendChild(defOpt);
          for (const d of devices) {
            const opt = document.createElement("option");
            opt.value = d;
            opt.textContent = d;
            sel.appendChild(opt);
          }
        }
        if (activeName && devices.includes(activeName)) {
          sel.value = activeName;
        }
      }

      function updateTier2Banner(challenge) {
        const banner = document.getElementById("tier2-banner");
        const countdownEl = document.getElementById("tier2-countdown");
        if (!challenge) {
          tier2DeadlinePerfMs = 0;
          banner.classList.remove("visible");
          if (countdownEl) countdownEl.textContent = "0.0s remaining";
          updateWakeStandbyHint();
          return;
        }
        let remainingMs = Number(challenge.ttlSeconds);
        if (Number.isFinite(remainingMs) && remainingMs > 0) {
          remainingMs *= 1000;
        } else if (Number.isFinite(Number(challenge.expiresAtEpochMs))) {
          const delta = Number(challenge.expiresAtEpochMs) - Date.now();
          remainingMs = delta > 0 ? delta : 15000;
        } else {
          remainingMs = 15000;
        }
        tier2DeadlinePerfMs = performance.now() + remainingMs;
        document.getElementById("tier2-title").textContent = formatFriendlyTier2Title(challenge);
        document.getElementById("tier2-summary").textContent = String(challenge.summary || "");
        if (countdownEl) {
          countdownEl.textContent = (remainingMs / 1000).toFixed(1) + "s remaining";
        }
        banner.classList.add("visible");
        updateWakeStandbyHint();
      }

      function updateHeadphoneBanner(req) {
        const banner = document.getElementById("headphone-banner");
        const countdownEl = document.getElementById("headphone-countdown");
        if (!banner) return;
        if (!req || typeof req !== "object") {
          headphoneDeadlinePerfMs = 0;
          activeHeadphoneRequestId = null;
          banner.classList.remove("visible");
          if (countdownEl) countdownEl.textContent = "0.0s remaining";
          updateWakeStandbyHint();
          return;
        }
        let remainingMs = 20000;
        const rawExp = (typeof req.expiresAtUtc === "string" && req.expiresAtUtc.trim())
          ? req.expiresAtUtc
          : req.expiresAt;
        if (typeof rawExp === "string" && rawExp.trim()) {
          const expMs = Date.parse(rawExp);
          if (Number.isFinite(expMs)) {
            const delta = expMs - Date.now();
            remainingMs = delta > 0 ? delta : 20000;
          }
        }
        headphoneDeadlinePerfMs = performance.now() + remainingMs;
        activeHeadphoneRequestId = req.requestId ? String(req.requestId) : null;
        const devName = String(req.deviceName || "Headphones");
        const titleEl = document.getElementById("headphone-title");
        const sumEl = document.getElementById("headphone-summary");
        if (titleEl) titleEl.textContent = "Headphones Connected: " + devName;
        if (sumEl) sumEl.textContent = String(req.prompt || ("Switch audio to " + devName + "?"));
        if (countdownEl) countdownEl.textContent = (remainingMs / 1000).toFixed(1) + "s remaining";
        banner.classList.add("visible");
        updateWakeStandbyHint();
      }

      function updateRmsMeter(rmsVal) {
        const val = Number(rmsVal || 0);
        document.getElementById("rms-label").textContent = "Mic RMS: " + val.toFixed(1);
        const pct = Math.min(100, Math.round((val / 6000) * 100));
        const fill = document.getElementById("rms-fill");
        fill.style.width = pct + "%";
        fill.className = "rms-fill" + (pct >= 25 ? " hot" : "");
        const track = document.getElementById("rms-track");
        if (track) track.setAttribute("aria-valuenow", String(pct));
        const orb = document.getElementById("voice-orb");
        if (orb && orb.style) {
          const orbScale = 1 + Math.min(0.22, (pct / 100) * 0.22);
          orb.style.transform = "scale(" + orbScale.toFixed(3) + ")";
        }
      }

      function applyStatePayload(data) {
        latestState = data;
        if (data.version) {
          const verEl = document.getElementById("brand-version");
          if (verEl) verEl.textContent = "v" + String(data.version).replace(/^v/i, "");
        }
        if (data.accessibility) {
          applyAccessibilityToDom(data.accessibility);
        }
        if (data.hotkeyStatus) {
          renderHotkeyDiagnostics(data.hotkeyStatus);
        }
        document.getElementById("sb-proto").textContent = String(data.mcpProtocolVersion || "2025-03-26");
        const spokes = Array.isArray(data.registeredSpokes) ? data.registeredSpokes : [];
        document.getElementById("sb-spoke").textContent = spokes.length ? spokes.join(", ") : "None connected";
        const telRow = document.getElementById("sb-spoke-telemetry-row");
        const telEl = document.getElementById("sb-spoke-telemetry");
        if (telRow && telEl) {
          const tel = data.androidTelemetry;
          if (tel && typeof tel === "object" && typeof tel.batteryPercent === "number") {
            const netLabel = tel.networkType === "wifi" ? "Wi-Fi" : (tel.networkType === "cellular" ? "Cellular" : "Offline");
            const chargeLabel = tel.isCharging ? " · Charging" : "";
            telEl.textContent = String(tel.batteryPercent) + "% · " + netLabel + chargeLabel;
            telRow.hidden = false;
          } else {
            telEl.textContent = "-";
            telRow.hidden = true;
          }
        }
        if (data.toolCount !== undefined) {
          document.getElementById("sb-tools").textContent = String(data.toolCount);
        }

        document.getElementById("val-model").textContent = String(data.activeModel || data.primaryModel || "-");
        document.getElementById("meta-model").textContent = "Default: " + String(data.primaryModel || "-");
        setDot("dot-cloud", data.healthyKeys > 0 ? "ok" : "warn");

        const hKeys = Number(data.healthyKeys || 0);
        const tKeys = Number(data.totalKeys || 0);
        document.getElementById("val-keys").textContent = hKeys + " of " + tKeys + " ready";
        document.getElementById("meta-keys").textContent = tKeys > 0 ? "Backup keys ready" : "Local offline mode only";
        setDot("dot-keys", hKeys > 0 ? "ok" : (tKeys > 0 ? "warn" : ""));

        const cState = String(data.circuitState || "CLOSED");
        const cLabel = cState === "OPEN" ? "Offline Mode" : (cState === "HALF_OPEN" ? "Testing Cloud" : "Cloud Ready");
        document.getElementById("val-circuit").textContent = cLabel;
        document.getElementById("meta-circuit").textContent = "Offline backup: " + String(data.ollamaModel || "-");
        setDot("dot-circuit", cState === "CLOSED" ? "ok" : (cState === "HALF_OPEN" ? "warn" : "err"));

        const audio = data.audio || {};
        const inCnt = Number(audio.inputCount || (data.inputDevices || []).length || 0);
        const outCnt = Number(audio.outputCount || (data.outputDevices || []).length || 0);
        const audioOk = Boolean(audio.audioAvailable || inCnt > 0);
        document.getElementById("val-audio").textContent = audioOk ? (inCnt + " mic / " + outCnt + " speaker") : "No audio devices";
        document.getElementById("meta-audio").textContent = data.defaultInput || audio.defaultInput || "Select a mic and speaker below";
        setDot("dot-audio", audioOk ? "ok" : "err");

        const listenBtn = document.getElementById("toggle-listen-btn");
        const paused = Boolean(data.paused);
        listenBtn.textContent = paused ? "Start Listening" : "Pause Listening";
        listenBtn.className = "btn " + (paused ? "btn-primary" : "btn-active");

        const muteBtn = document.getElementById("toggle-mute-btn");
        const muted = Boolean(data.muted);
        muteBtn.textContent = muted ? "Unmute Mic" : "Mute Mic";
        muteBtn.className = "btn " + (muted ? "btn-danger" : "");

        const localBtn = document.getElementById("local-only-btn");
        const localOnly = Boolean(data.localOnly || cState === "OPEN");
        localBtn.textContent = localOnly ? "Switch to Cloud" : "Use Offline Mode";
        localBtn.className = "btn " + (localOnly ? "btn-warn" : "btn-active");

        const visionBtn = document.getElementById("toggle-vision-btn");
        const visionBadge = document.getElementById("vision-status-badge");
        const visionMode = String(data.visionMode || "off");
        const visionPrivPaused = Boolean(data.visionPrivacyPaused);
        const visionActive = Boolean(data.visionActive);
        const visionFrames = Number(data.visionFramesSent || 0);
        const visionReason = String(data.visionBlockedReason || data.visionPausedReason || "");
        if (visionBtn) {
          visionBtn.textContent =
            visionMode === "screen"
              ? "Stop Screen Share"
              : (visionMode === "camera" ? "Stop Camera Share" : "Share Screen");
          visionBtn.className =
            "btn " +
            (visionMode === "off"
              ? ""
              : (visionPrivPaused || !visionActive ? "btn-warn" : "btn-active"));
          visionBtn.title = visionReason || (visionMode === "off" ? "Opt-in 1 FPS screen share with PrivacyFilter" : "Click to stop live vision share");
        }
        if (visionBadge) {
          if (visionMode === "off") {
            visionBadge.textContent = "Vision Off";
            visionBadge.className = "badge mono";
          } else if (visionPrivPaused) {
            visionBadge.textContent = "Privacy Paused";
            visionBadge.className = "badge warn mono";
          } else if (!visionActive) {
            visionBadge.textContent = "Vision Paused";
            visionBadge.className = "badge warn mono";
          } else if (visionMode === "camera") {
            visionBadge.textContent = "Camera Live · " + visionFrames + "f";
            visionBadge.className = "badge ok mono";
          } else {
            visionBadge.textContent = "Screen Live · 1 FPS";
            visionBadge.className = "badge ok mono";
          }
          visionBadge.title = visionReason || ("Live frames sent: " + visionFrames);
        }

        document.getElementById("audio-loop-status").textContent =
          (data.androidAudioConnected
            ? "Phone Mic Active"
            : (data.desktopAudioRunning ? "Desktop Audio Active" : "Audio Standby")) +
          (data.desktopAudioError && !data.androidAudioConnected ? " (" + data.desktopAudioError + ")" : "");

        if (data.listeningMode) {
          document.getElementById("listening-mode-select").value = data.listeningMode;
        }
        if (data.audioProfile) {
          document.getElementById("audio-profile-select").value = data.audioProfile;
        }
        if (data.audioAutoSwitchPolicy) {
          const autoSwSel = document.getElementById("audio-auto-switch-select");
          if (autoSwSel) autoSwSel.value = data.audioAutoSwitchPolicy;
        }
        if (data.lastAudioSwitch && data.lastAudioSwitch.canRevert) {
          showAudioSwitchToast(data.lastAudioSwitch);
        }

        populateDeviceSelect("input-device-select", data.inputDevices || audio.inputDevices || [], data.activeInputDevice);
        populateDeviceSelect("output-device-select", data.outputDevices || audio.outputDevices || [], data.activeOutputDevice);

        if (Array.isArray(data.recentTranscripts) || Array.isArray(data.recentNotifications)) {
          const mergedMap = new Map();
          for (const localItem of transcriptItems) {
            const stampedLocal = stampFeedItem(localItem);
            const lk = buildTranscriptKey(stampedLocal);
            if (lk) mergedMap.set(lk, stampedLocal);
          }
          if (Array.isArray(data.recentTranscripts)) {
            for (const rawT of data.recentTranscripts) {
              const t = stampFeedItem(Object.assign({ type: "transcript" }, rawT));
              if (!String(t.text || "").trim()) continue;
              const tk = buildTranscriptKey(t);
              const existing = mergedMap.get(tk);
              if (existing) {
                existing.text = mergeTranscriptText(existing.text, t.text);
                if (typeof t.seq === "number" && t.seq > (existing.seq || 0)) existing.seq = t.seq;
                if (t.timestampUtc) existing.timestampUtc = t.timestampUtc;
                if (t.turnFinal) existing.turnFinal = true;
              } else {
                mergedMap.set(tk, t);
              }
            }
          }
          if (Array.isArray(data.recentNotifications)) {
            for (const rawN of data.recentNotifications) {
              const norm = stampFeedItem(Object.assign({ type: "notification" }, rawN));
              const nk = buildTranscriptKey(norm);
              if (!mergedMap.has(nk)) {
                mergedMap.set(nk, norm);
              }
            }
          }
          const combined = Array.from(mergedMap.values());
          combined.sort((a, b) => {
            const sa = typeof a.seq === "number" ? a.seq : 0;
            const sb = typeof b.seq === "number" ? b.seq : 0;
            if (sa !== sb) return sa - sb;
            const ta = String(a.timestampUtc || "");
            const tb = String(b.timestampUtc || "");
            return ta < tb ? -1 : (ta > tb ? 1 : 0);
          });
          transcriptItems = combined.slice(-MAX_FEED_ITEMS);
        }
        if (Array.isArray(data.recentTools)) {
          const toolMap = new Map();
          for (const lt of toolItems) {
            const slt = stampFeedItem(lt);
            const tk = "tool|" + String(slt.seq) + "|" + String(slt.toolName || "");
            toolMap.set(tk, slt);
          }
          for (const rt of data.recentTools) {
            const srt = stampFeedItem(rt);
            const tk = "tool|" + String(srt.seq) + "|" + String(srt.toolName || "");
            toolMap.set(tk, srt);
          }
          const sortedTools = Array.from(toolMap.values());
          sortedTools.sort((a, b) => (Number(a.seq || 0) - Number(b.seq || 0)));
          toolItems = sortedTools.slice(-MAX_FEED_ITEMS);
        }
        renderMemories(Array.isArray(data.memories) ? data.memories : memoryItems);
        if ("activeReminders" in data || "ringingReminder" in data) {
          renderReminders(data.activeReminders || [], data.ringingReminder || null);
        }
        if ("knowledgeStatus" in data && data.knowledgeStatus) {
          renderKnowledgeStatus(data.knowledgeStatus);
        }
        if ("pendingTier2" in data) updateTier2Banner(data.pendingTier2);
        if ("pendingHeadphoneSwitch" in data) updateHeadphoneBanner(data.pendingHeadphoneSwitch);
        if ("rms" in data) updateRmsMeter(data.rms);
        if ("pairingActive" in data && latestPairingBundle) {
          latestPairingBundle.pairingActive = Boolean(data.pairingActive);
          latestPairingBundle.pairingRemainingS = Number(data.pairingRemainingS || 0);
          renderPairingBundle(latestPairingBundle);
        }

        renderFsm(data.fsmState || "IDLE_WAKEWORD");
        renderKeys(data.keys || []);
        renderFeedItems();

        const kv = document.getElementById("meta-kv");
        kv.replaceChildren();
        const rows = [
          ["Host OS spokes", spokes.length ? spokes.join(", ") : "None"],
          ["Local Ollama model", data.ollamaModel || "-"],
          ["Default mic", data.defaultInput || audio.defaultInput || "Unavailable"],
          ["Default speaker", data.defaultOutput || audio.defaultOutput || "Unavailable"],
          ["Streamable MCP", "POST /mcp"],
          ["Audio WebSocket", "WS /ws/audio"],
          ["Live UI WebSocket", "WS /ws/ui"]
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

        const bidi = Array.isArray(data.discoveredBidiModels) ? data.discoveredBidiModels : [];
        document.getElementById("bidi-count").textContent = bidi.length + (bidi.length === 1 ? " live model" : " live models");
        document.getElementById("models-box").textContent = bidi.length
          ? bidi.map((m) => "P" + m.priorityTier + "  " + m.modelId + (m.supportsThinking ? "  [thinking]" : "")).join("\\n")
          : "No live Gemini models found yet. Check your API key or internet connection.";
        document.getElementById("poll-time").textContent = new Date().toLocaleTimeString();
      }

      async function refreshHealth() {
        try {
          const resp = await fetch("/health", { headers: { "Accept": "application/json" } });
          if (!resp.ok) {
            setActionLog("Could not check Core Hub status (error " + resp.status + "). Try Refresh in a moment.");
            return;
          }
          const data = await resp.json();
          applyStatePayload(Object.assign({}, latestState || {}, data));
        } catch (err) {
          setActionLog("Could not reach Core Hub. Make sure the server is running, then select Refresh.");
        }
      }

      function connectUiSocket() {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
        if (manualPageUnload) return;
        const prev = uiSocket;
        if (prev && (prev.readyState === WebSocket.OPEN || prev.readyState === WebSocket.CONNECTING)) {
          try { prev.close(); } catch (_) {}
        }
        const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
        const uiTok = getUiSessionToken();
        const wsQuery = uiTok ? ("?ui_token=" + encodeURIComponent(uiTok)) : "";
        const ws = new WebSocket(proto + "//" + window.location.host + "/ws/ui" + wsQuery);
        uiSocket = ws;

        ws.onopen = () => {
          if (uiSocket !== ws) return;
          reconnectAttempt = 0;
          setDot("ws-dot", "ok");
          document.getElementById("ws-label").textContent = "Connected";
          wsConnected = true;
          setActionLog("Connected to Core Hub. Ready for voice and text commands.");
          updateWakeStandbyHint();
          loadUpdaterStatus();
        };
        ws.onerror = () => {
          if (uiSocket !== ws) return;
          setDot("ws-dot", "warn");
        };
        ws.onclose = (ev) => {
          if (uiSocket !== ws) return;
          uiSocket = null;
          wsConnected = false;
          updateWakeStandbyHint();
          if (manualPageUnload) return;
          if (ev && ev.code === 1008) {
            setDot("ws-dot", "err");
            document.getElementById("ws-label").textContent = "Access Blocked";
            setActionLog(
              "Core Hub blocked this connection. Check your access token below, then select Refresh."
            );
            return;
          }
          setDot("ws-dot", "warn");
          document.getElementById("ws-label").textContent = "Reconnecting";
          const baseDelay = Math.min(30000, Math.round(1000 * Math.pow(2, reconnectAttempt)));
          const jitter = Math.round(Math.random() * 400);
          reconnectAttempt = Math.min(5, reconnectAttempt + 1);
          reconnectTimer = setTimeout(connectUiSocket, baseDelay + jitter);
        };
        ws.onmessage = (ev) => {
          if (uiSocket !== ws) return;
          let msg = null;
          try { msg = JSON.parse(ev.data); } catch (_) { return; }
          if (!msg || !msg.type) return;
          if (msg.type === "state_snapshot") {
            applyStatePayload(msg);
          } else if (msg.type === "error") {
            const rawErr = String(msg.message || "Unexpected server error").trim().replace(/[.!?]+$/, "");
            setActionLog("Something went wrong: " + rawErr + ". Try again or check the status log.");
          } else if (msg.type === "rms") {
            updateRmsMeter(msg.rms);
            if (msg.fsmState) renderFsm(msg.fsmState);
          } else if (msg.type === "transcript" || msg.type === "notification") {
            const isStreamingTranscript = (
              msg.type === "transcript" &&
              (msg.source === "live_tts" || msg.source === "live_stt" || msg.source === "live_text")
            );
            const stampedMsg = stampFeedItem(msg);
            if (stampedMsg.type === "transcript") {
              const incText = String(stampedMsg.text || "");
              const targetIdx = stampedMsg.turnId
                ? transcriptItems.findIndex((it) => it && it.type === "transcript" && it.turnId === stampedMsg.turnId)
                : -1;
              if (targetIdx >= 0) {
                const target = transcriptItems[targetIdx];
                target.text = mergeTranscriptText(target.text, incText);
                if (typeof stampedMsg.seq === "number" && stampedMsg.seq > (target.seq || 0)) {
                  target.seq = stampedMsg.seq;
                }
                if (stampedMsg.timestampUtc) target.timestampUtc = stampedMsg.timestampUtc;
                if (stampedMsg.turnFinal) target.turnFinal = true;
                const tFeed = document.getElementById("transcript-feed");
                const matchingRow = tFeed
                  ? Array.from(tFeed.children).find(
                      (n) => n.dataset && n.dataset.turnId === String(stampedMsg.turnId)
                    )
                  : null;
                if (matchingRow) {
                  const txtNode = matchingRow.querySelector(".feed-text");
                  if (txtNode) {
                    txtNode.textContent = target.text;
                    tFeed.scrollTop = tFeed.scrollHeight;
                    return;
                  }
                }
              } else {
                if (!incText.trim()) return;
                const last = transcriptItems.length ? transcriptItems[transcriptItems.length - 1] : null;
                if (
                  isStreamingTranscript &&
                  !stampedMsg.turnId &&
                  last &&
                  last.type === "transcript" &&
                  last.role === stampedMsg.role &&
                  last.source === stampedMsg.source
                ) {
                  last.text = mergeTranscriptText(last.text, incText);
                  if (typeof stampedMsg.seq === "number") last.seq = stampedMsg.seq;
                  if (stampedMsg.timestampUtc) last.timestampUtc = stampedMsg.timestampUtc;
                  if (stampedMsg.turnFinal) last.turnFinal = true;
                  const tFeed = document.getElementById("transcript-feed");
                  const streamKey = String(stampedMsg.role || "") + "|" + String(stampedMsg.source || "");
                  const lastNode = tFeed ? tFeed.lastElementChild : null;
                  if (lastNode && lastNode.dataset && lastNode.dataset.streamKey === streamKey) {
                    const txtNode = lastNode.querySelector(".feed-text");
                    if (txtNode) {
                      txtNode.textContent = last.text;
                      tFeed.scrollTop = tFeed.scrollHeight;
                      return;
                    }
                  }
                } else {
                  transcriptItems.push(stampedMsg);
                  if (transcriptItems.length > MAX_FEED_ITEMS) {
                    transcriptItems = transcriptItems.slice(-MAX_FEED_ITEMS);
                  }
                }
              }
            } else {
              const nk = buildTranscriptKey(stampedMsg);
              const existingNotifIdx = nk
                ? transcriptItems.findIndex((it) => buildTranscriptKey(it) === nk)
                : -1;
              if (existingNotifIdx >= 0) {
                transcriptItems[existingNotifIdx] = stampedMsg;
              } else {
                transcriptItems.push(stampedMsg);
                if (transcriptItems.length > MAX_FEED_ITEMS) {
                  transcriptItems = transcriptItems.slice(-MAX_FEED_ITEMS);
                }
              }
            }
            renderFeedItems();
          } else if (msg.type === "transcript_final" && msg.turnId) {
            const finalIdx = transcriptItems.findIndex(
              (it) => it && it.type === "transcript" && it.turnId === msg.turnId
            );
            if (finalIdx >= 0) {
              const target = transcriptItems[finalIdx];
              target.turnFinal = true;
              if (typeof msg.seq === "number" && msg.seq > (target.seq || 0)) {
                target.seq = msg.seq;
              }
              if (typeof msg.timestampUtc === "string" && msg.timestampUtc.trim()) {
                target.timestampUtc = msg.timestampUtc;
              }
            }
          } else if (msg.type === "tool_event") {
            const stampedTool = stampFeedItem(msg);
            toolItems.push(stampedTool);
            if (toolItems.length > MAX_FEED_ITEMS) {
              toolItems = toolItems.slice(-MAX_FEED_ITEMS);
            }
            renderFeedItems();
          } else if (msg.type === "tier2_challenge") {
            updateTier2Banner(msg);
          } else if (msg.type === "tier2_resolved") {
            updateTier2Banner(null);
          } else if (msg.type === "headphone_switch_prompt") {
            updateHeadphoneBanner(msg);
          } else if (msg.type === "headphone_switch_resolved") {
            updateHeadphoneBanner(null);
          } else if (msg.type === "audio_device_switched") {
            if (msg.reverted) {
              hideAudioSwitchToast();
            } else {
              showAudioSwitchToast(msg);
            }
          } else if (msg.type === "updater_status") {
            renderUpdaterStatus(msg);
          } else if (msg.type === "memories_list") {
            renderMemories(msg.memories || []);
          } else if (msg.type === "memories_updated") {
            sendUiCmd({ type: "list_memories" });
          } else if (msg.type === "routines_list") {
            if (Array.isArray(msg.catalog)) routineCatalog = msg.catalog;
            renderRoutines(msg.routines || []);
          } else if (msg.type === "routines_updated") {
            loadRoutines();
          } else if (msg.type === "routine_started") {
            setRoutineBanner(
              "Running routine '" + String(msg.routineName || "") + "' (" + String(msg.totalSteps || 0) + " steps)...",
              "ok"
            );
          } else if (msg.type === "routine_step") {
            const stStatus = String(msg.status || "running");
            const stKind = stStatus === "failed" ? "err" : "ok";
            setRoutineBanner(
              "Routine '" + String(msg.routineName || "") + "' step " +
              String(msg.stepIndex || 1) + "/" + String(msg.totalSteps || 1) +
              ": " + String(msg.label || msg.toolName || "") + " [" + stStatus + "]",
              stKind
            );
          } else if (msg.type === "routine_completed") {
            const compKind = (msg.cancelled || !msg.ok) ? "err" : "ok";
            setRoutineBanner(String(msg.summary || "Routine finished."), compKind);
            loadRoutines();
          } else if (msg.type === "pairing_bundle") {
            renderPairingBundle(msg);
          } else if (msg.type === "reminders_updated" || msg.type === "reminder_fired") {
            loadReminders();
          } else if (msg.type === "knowledge_updated") {
            loadKnowledgeStatus();
          } else if (msg.type === "settings_updated") {
            loadOperatorSettings();
          } else if (msg.type === "accessibility_readback") {
            announceA11y(String(msg.text || ""));
          }
        };
      }

      setInterval(() => {
        const nowPerf = performance.now();
        if (tier2DeadlinePerfMs > 0) {
          const rem = Math.max(0, (tier2DeadlinePerfMs - nowPerf) / 1000);
          document.getElementById("tier2-countdown").textContent = rem.toFixed(1) + "s remaining";
          if (rem <= 0) updateTier2Banner(null);
        }
        if (headphoneDeadlinePerfMs > 0) {
          const hpRem = Math.max(0, (headphoneDeadlinePerfMs - nowPerf) / 1000);
          const hpCountEl = document.getElementById("headphone-countdown");
          if (hpCountEl) hpCountEl.textContent = hpRem.toFixed(1) + "s remaining";
          if (hpRem <= 0) updateHeadphoneBanner(null);
        }
        if (pairingDeadlinePerfMs > 0) {
          const pRem = Math.max(0, (pairingDeadlinePerfMs - nowPerf) / 1000);
          const countEl = document.getElementById("pairing-countdown");
          if (countEl) {
            countEl.textContent = pRem > 0 ? ("On (" + Math.ceil(pRem) + "s left)") : "Off";
            if (pRem <= 0) {
              pairingDeadlinePerfMs = 0;
              countEl.className = "badge mono";
            }
          }
        }
      }, 200);

      document.getElementById("refresh-btn").addEventListener("click", () => {
        if (!sendUiCmd({ type: "get_snapshot" })) {
          connectUiSocket();
        }
        refreshHealth();
      });
      document.getElementById("toggle-listen-btn").addEventListener("click", () => {
        sendUiCmd({ type: "toggle_listen" }, "pause or resume listening");
      });
      document.getElementById("toggle-mute-btn").addEventListener("click", () => {
        sendUiCmd({ type: "toggle_mute" }, "mute or unmute the microphone");
      });
      document.getElementById("barge-in-btn").addEventListener("click", () => {
        sendUiCmd({ type: "barge_in" }, "interrupt speech");
      });
      document.getElementById("toggle-vision-btn").addEventListener("click", () => {
        const curMode = String((latestState && latestState.visionMode) || "off");
        if (curMode === "camera") {
          sendUiCmd({ type: "set_vision_mode", mode: "off" }, "stop live camera vision");
        } else {
          sendUiCmd({ type: "toggle_screen_share" }, "toggle live screen share");
        }
      });
      document.getElementById("local-only-btn").addEventListener("click", () => {
        const curLocal = Boolean(latestState && (latestState.localOnly || latestState.circuitState === "OPEN"));
        sendUiCmd({ type: "set_local_only", localOnly: !curLocal }, "switch between cloud and offline mode");
      });
      document.getElementById("listening-mode-select").addEventListener("change", (e) => {
        if (e.target.value === "wake_word") {
          wakeHintDismissed = false;
          try {
            if (window.sessionStorage) window.sessionStorage.removeItem("omni_wake_hint_dismissed");
          } catch (_) {}
        }
        if (latestState) {
          latestState.listeningMode = e.target.value;
        }
        sendUiCmd({ type: "set_listening_mode", mode: e.target.value }, "change the wake mode");
        updateWakeStandbyHint();
      });
      const wakeDirectBtn = document.getElementById("wake-hint-direct-btn");
      if (wakeDirectBtn) {
        wakeDirectBtn.addEventListener("click", () => {
          const sel = document.getElementById("listening-mode-select");
          if (sel) sel.value = "direct_talk";
          if (latestState) latestState.listeningMode = "direct_talk";
          sendUiCmd({ type: "set_listening_mode", mode: "direct_talk" }, "switch to Direct Talk mode");
          updateWakeStandbyHint();
        });
      }
      const wakeDismissBtn = document.getElementById("wake-hint-dismiss-btn");
      if (wakeDismissBtn) {
        wakeDismissBtn.addEventListener("click", () => {
          wakeHintDismissed = true;
          try {
            if (window.sessionStorage) window.sessionStorage.setItem("omni_wake_hint_dismissed", "1");
          } catch (_) {}
          updateWakeStandbyHint();
        });
      }
      document.getElementById("audio-profile-select").addEventListener("change", (e) => {
        sendUiCmd({ type: "set_audio_profile", profile: e.target.value }, "change the speaker setup");
      });
      let updaterDismissedVersion = "";
      let updaterModalShownVersion = "";
      let pendingUpdateModalStatus = null;
      let prevUpdateModalFocus = null;
      let lastUpdaterStatus = null;
      let updaterPollRetries = 0;
      let updaterPollTimer = null;
      let consoleBootDone = false;

      function isBlockingOverlayOpen() {
        const tier2El = document.getElementById("tier2-banner");
        const pairingEl = document.getElementById("pairing-modal");
        return Boolean(
          tourOpen ||
          (onboardingDrawer && onboardingDrawer.classList && onboardingDrawer.classList.contains("open")) ||
          (pairingEl && pairingEl.classList && pairingEl.classList.contains("open")) ||
          (tier2El && tier2El.classList && tier2El.classList.contains("visible"))
        );
      }
      function renderUpdateBullets(listEl, bullets, fallbackNotes) {
        if (!listEl) return;
        listEl.replaceChildren();
        const items = Array.isArray(bullets) && bullets.length > 0
          ? bullets.slice(0, 5)
          : String(fallbackNotes || "")
              .split(/\\r?\\n/)
              .map((s) => s.replace(/^[-*•\\s]+/, "").trim())
              .filter(Boolean)
              .slice(0, 5);
        const safeItems = items.length > 0
          ? items
          : ["Faster and smoother voice replies", "Automatic one-click update inside OMNI-VOICE", "Better stability across Windows and Android"];
        safeItems.forEach((line) => {
          const li = document.createElement("li");
          const dot = document.createElement("span");
          dot.className = "dot ok";
          dot.setAttribute("aria-hidden", "true");
          const txt = document.createElement("span");
          txt.textContent = String(line);
          li.appendChild(dot);
          li.appendChild(txt);
          listEl.appendChild(li);
        });
      }
      function openUpdateModal() {
        const modal = document.getElementById("update-modal");
        if (!modal || modal.classList.contains("open")) return;
        prevUpdateModalFocus = document.activeElement;
        modal.classList.add("open");
        const instBtn = document.getElementById("update-modal-install-btn");
        const laterBtn = document.getElementById("update-modal-later-btn");
        const targetFocus = (instBtn && !instBtn.disabled) ? instBtn : laterBtn;
        if (targetFocus && typeof targetFocus.focus === "function") {
          targetFocus.focus();
        }
      }
      function closeUpdateModal() {
        const modal = document.getElementById("update-modal");
        if (!modal || !modal.classList.contains("open")) return;
        modal.classList.remove("open");
        if (prevUpdateModalFocus && typeof prevUpdateModalFocus.focus === "function") {
          prevUpdateModalFocus.focus();
        }
        prevUpdateModalFocus = null;
      }
      function maybeOpenPendingUpdateModal() {
        if (pendingUpdateModalStatus && !isBlockingOverlayOpen()) {
          const queued = pendingUpdateModalStatus;
          pendingUpdateModalStatus = null;
          const ver = String(queued.latestVersion || "");
          if (queued.updateAvailable && ver && updaterModalShownVersion !== ver) {
            updaterModalShownVersion = ver;
            openUpdateModal();
          }
        }
      }
      function showAudioSwitchToast(info) {
        const toast = document.getElementById("audio-switch-toast");
        const titleEl = document.getElementById("audio-switch-toast-title");
        const bodyEl = document.getElementById("audio-switch-toast-body");
        const revBtn = document.getElementById("audio-switch-revert-btn");
        if (!toast || !titleEl || !bodyEl) return;
        titleEl.textContent = info.btMicProtected ? "Bluetooth A2DP Active (Mic Protected)" : "Audio Device Switched";
        bodyEl.textContent = String(info.summary || ("Switched to " + String(info.deviceName || "audio device")));
        if (revBtn) revBtn.hidden = !info.canRevert;
        toast.classList.add("visible");
      }
      function hideAudioSwitchToast() {
        const toast = document.getElementById("audio-switch-toast");
        if (toast) toast.classList.remove("visible");
      }
      function renderUpdaterStatus(st) {
        if (!st || typeof st !== "object") return;
        lastUpdaterStatus = st;
        const banner = document.getElementById("update-banner");
        const titleEl = document.getElementById("update-banner-title");
        const subEl = document.getElementById("update-banner-sub");
        const instBtn = document.getElementById("update-install-btn");
        const track = document.getElementById("update-progress-track");
        const fill = document.getElementById("update-progress-fill");
        const notesBox = document.getElementById("update-notes-box");
        const obBox = document.getElementById("ob-updater-status");
        const modalTitleEl = document.getElementById("update-modal-title");
        const modalSubEl = document.getElementById("update-modal-sub");
        const modalBulletsEl = document.getElementById("update-modal-bullets");
        const modalTrack = document.getElementById("update-modal-progress-track");
        const modalFill = document.getElementById("update-modal-progress-fill");
        const modalStatusEl = document.getElementById("update-modal-status");
        const modalInstBtn = document.getElementById("update-modal-install-btn");
        const curVer = String(st.currentVersion || "");
        const latestVer = String(st.latestVersion || curVer);
        const state = String(st.state || "idle");
        if (obBox) {
          obBox.textContent = "Installed: v" + curVer + " · Mode: " + String(st.installMode || "unknown") +
            (latestVer ? (" · Latest: v" + latestVer) : "") +
            (st.stage ? (" · " + String(st.stage)) : "") +
            (st.error ? (" · " + String(st.error)) : "");
        }
        if (state === "checking" && updaterPollRetries < 3 && !updaterPollTimer) {
          updaterPollRetries += 1;
          updaterPollTimer = setTimeout(() => {
            updaterPollTimer = null;
            loadUpdaterStatus();
          }, 2500);
        }
        if (!banner || !titleEl || !subEl || !instBtn || !track || !fill || !notesBox) return;
        const busy = state === "downloading" || state === "verifying" || state === "ready_to_restart" || state === "applying";
        const show = (st.updateAvailable && updaterDismissedVersion !== latestVer) || busy;
        banner.classList.toggle("visible", Boolean(show));
        if (show) {
          const readOnlyDev = st.installMode === "git_dev" || st.installMode === "unix_source";
          const pct = Math.max(0, Math.min(100, Number(st.percent || 0)));
          if (busy) {
            titleEl.textContent = "Updating to OMNI-VOICE v" + latestVer;
            subEl.textContent = String(st.stage || "Downloading and verifying update...");
            instBtn.disabled = true;
            instBtn.textContent = "Updating...";
            track.classList.add("visible");
            track.setAttribute("aria-valuenow", String(pct));
            fill.style.width = pct + "%";
            if (modalTitleEl) modalTitleEl.textContent = "Updating OMNI-VOICE to v" + latestVer;
            if (modalStatusEl) modalStatusEl.textContent = String(st.stage || "Downloading and verifying update...");
            if (modalInstBtn) {
              modalInstBtn.disabled = true;
              modalInstBtn.textContent = "Updating...";
            }
            if (modalTrack && modalFill) {
              modalTrack.classList.add("visible");
              modalTrack.setAttribute("aria-valuenow", String(pct));
              modalFill.style.width = pct + "%";
            }
          } else {
            const devMsg = String(st.guidance || "Developer checkout active. Run git pull to update.");
            const userMsg = "You are on v" + curVer + ". Update now in one click — your settings, keys, and notes stay safe.";
            titleEl.textContent = "Update Ready: OMNI-VOICE v" + latestVer;
            subEl.textContent = readOnlyDev ? devMsg : userMsg;
            instBtn.disabled = readOnlyDev;
            instBtn.textContent = "Update Now & Restart";
            track.classList.remove("visible");
            fill.style.width = "0%";
            if (modalTitleEl) modalTitleEl.textContent = "OMNI-VOICE v" + latestVer + " (Stable) is Ready";
            if (modalSubEl) modalSubEl.textContent = readOnlyDev ? devMsg : userMsg;
            if (modalStatusEl) modalStatusEl.textContent = state === "error" && st.error ? String(st.error) : "";
            if (modalInstBtn) {
              modalInstBtn.disabled = readOnlyDev;
              modalInstBtn.textContent = "Update Now & Restart";
            }
            if (modalTrack && modalFill) {
              modalTrack.classList.remove("visible");
              modalFill.style.width = "0%";
            }
          }
          renderUpdateBullets(modalBulletsEl, st.releaseBullets, st.releaseNotes);
          const bulletsText = Array.isArray(st.releaseBullets) && st.releaseBullets.length > 0
            ? st.releaseBullets.map((b) => "• " + String(b)).join("\\n")
            : String(st.releaseNotes || "");
          notesBox.textContent = bulletsText;
          if (st.updateAvailable && !busy && latestVer && updaterModalShownVersion !== latestVer) {
            if (!consoleBootDone || isBlockingOverlayOpen()) {
              pendingUpdateModalStatus = st;
            } else {
              updaterModalShownVersion = latestVer;
              openUpdateModal();
            }
          }
        } else {
          closeUpdateModal();
        }
      }
      async function triggerInAppUpdateInstall() {
        try {
          const data = await settingsFetch("/api/updater/install", { method: "POST" });
          renderUpdaterStatus(data);
        } catch (err) {
          setActionLog("Could not start update: " + (err.message || String(err)));
        }
      }
      async function loadUpdaterStatus() {
        try {
          const data = await settingsFetch("/api/updater/status");
          renderUpdaterStatus(data);
        } catch (_) {}
      }
      const autoSwitchSel = document.getElementById("audio-auto-switch-select");
      if (autoSwitchSel) {
        autoSwitchSel.addEventListener("change", async (e) => {
          const val = String(e.target.value || "auto");
          try {
            await settingsFetch("/api/settings/audio-routing", {
              method: "PUT",
              body: JSON.stringify({ autoSwitchPolicy: val })
            });
          } catch (_) {
            sendUiCmd({ type: "set_audio_auto_switch", policy: val }, "save hot-plug audio preference");
          }
        });
      }
      const revAudioBtn = document.getElementById("audio-switch-revert-btn");
      if (revAudioBtn) {
        revAudioBtn.addEventListener("click", async () => {
          try {
            await settingsFetch("/api/settings/audio-routing/revert", { method: "POST" });
            hideAudioSwitchToast();
          } catch (_) {
            sendUiCmd({ type: "revert_audio_switch" }, "revert audio device switch");
          }
        });
      }
      const disAudioBtn = document.getElementById("audio-switch-dismiss-btn");
      if (disAudioBtn) {
        disAudioBtn.addEventListener("click", hideAudioSwitchToast);
      }
      const updInstallBtn = document.getElementById("update-install-btn");
      if (updInstallBtn) {
        updInstallBtn.addEventListener("click", triggerInAppUpdateInstall);
      }
      const updModalInstBtn = document.getElementById("update-modal-install-btn");
      if (updModalInstBtn) {
        updModalInstBtn.addEventListener("click", triggerInAppUpdateInstall);
      }
      const updModalLaterBtn = document.getElementById("update-modal-later-btn");
      if (updModalLaterBtn) updModalLaterBtn.addEventListener("click", closeUpdateModal);
      const updModalCloseBtn = document.getElementById("update-modal-close-btn");
      if (updModalCloseBtn) updModalCloseBtn.addEventListener("click", closeUpdateModal);
      const updModalEl = document.getElementById("update-modal");
      if (updModalEl) {
        updModalEl.addEventListener("click", (e) => {
          if (e.target === updModalEl) closeUpdateModal();
        });
      }
      const updNotesBtn = document.getElementById("update-notes-btn");
      if (updNotesBtn) {
        updNotesBtn.addEventListener("click", () => {
          openUpdateModal();
        });
      }
      const updLaterBtn = document.getElementById("update-later-btn");
      if (updLaterBtn) {
        updLaterBtn.addEventListener("click", () => {
          const banner = document.getElementById("update-banner");
          const titleEl = document.getElementById("update-banner-title");
          if (titleEl && titleEl.textContent) {
            const m = titleEl.textContent.match(/v(\\d+\\.\\d+\\.\\d+)/);
            if (m) updaterDismissedVersion = m[1];
          }
          if (banner) banner.classList.remove("visible");
        });
      }
      const obCheckUpdBtn = document.getElementById("ob-check-updates-btn");
      if (obCheckUpdBtn) {
        obCheckUpdBtn.addEventListener("click", async () => {
          try {
            const data = await settingsFetch("/api/updater/check", {
              method: "POST",
              body: JSON.stringify({ force: true })
            });
            renderUpdaterStatus(data);
          } catch (err) {
            setOnboardingFeedback("Could not check updates: " + (err.message || String(err)), "err");
          }
        });
      }
      document.getElementById("apply-devices-btn").addEventListener("click", () => {
        sendUiCmd(
          {
            type: "set_devices",
            inputDevice: document.getElementById("input-device-select").value,
            outputDevice: document.getElementById("output-device-select").value
          },
          "save your audio devices"
        );
      });
      document.getElementById("tier2-confirm-btn").addEventListener("click", () => {
        sendUiCmd({ type: "tier2_response", approved: true }, "approve that action");
      });
      document.getElementById("tier2-cancel-btn").addEventListener("click", () => {
        sendUiCmd({ type: "tier2_response", approved: false }, "cancel that action");
      });
      document.getElementById("headphone-approve-btn").addEventListener("click", () => {
        sendUiCmd(
          {
            action: "headphone_response",
            type: "headphone_response",
            approved: true,
            requestId: activeHeadphoneRequestId
          },
          "switch audio to headphones"
        );
      });
      document.getElementById("headphone-decline-btn").addEventListener("click", () => {
        sendUiCmd(
          {
            action: "headphone_response",
            type: "headphone_response",
            approved: false,
            requestId: activeHeadphoneRequestId
          },
          "keep laptop speakers"
        );
      });

      function submitQuickCommand() {
        const input = document.getElementById("quick-command-input");
        const val = input.value.trim();
        if (!val) {
          setActionLog("Type a command or choose a sample above before sending.");
          input.focus();
          return;
        }
        if (!sendUiCmd({ type: "text_command", text: val }, "send command")) {
          return;
        }
        input.value = "";
      }
      document.getElementById("quick-command-btn").addEventListener("click", submitQuickCommand);
      document.getElementById("quick-command-input").addEventListener("keydown", (e) => {
        if (e.key === "Enter") submitQuickCommand();
      });
      document.querySelectorAll(".demo-chip").forEach((chip) => {
        chip.addEventListener("click", () => {
          const cmd = chip.getAttribute("data-quick-cmd") || "";
          const input = document.getElementById("quick-command-input");
          if (input && cmd) {
            input.value = cmd;
            submitQuickCommand();
          }
        });
      });

      document.getElementById("export-transcript-btn").addEventListener("click", () => {
        const mergedEvents = [];
        let minTranscriptSeq = Infinity;
        for (const item of transcriptItems) {
          if (!item || typeof item !== "object") continue;
          const stamped = stampFeedItem(item);
          if (stamped.type === "transcript" && !String(stamped.text || "").trim()) continue;
          if (
            stamped.type === "transcript" &&
            typeof stamped.seq === "number" &&
            Number.isFinite(stamped.seq) &&
            stamped.seq < minTranscriptSeq
          ) {
            minTranscriptSeq = stamped.seq;
          }
          mergedEvents.push(stamped);
        }
        const hasTranscripts = Number.isFinite(minTranscriptSeq);
        for (const t of toolItems) {
          if (!t || typeof t !== "object") continue;
          const st = stampFeedItem(t);
          if (
            hasTranscripts &&
            typeof st.seq === "number" &&
            Number.isFinite(st.seq) &&
            st.seq < minTranscriptSeq
          ) {
            continue;
          }
          mergedEvents.push({
            type: "tool",
            toolName: String(st.toolName || "unknown"),
            securityTier: String(st.securityTier || "TIER_1"),
            latencyMs: Number(st.latencyMs || 0),
            ok: Boolean(st.ok),
            error: st.error || null,
            seq: st.seq,
            timestampUtc: st.timestampUtc
          });
        }
        mergedEvents.sort((a, b) => {
          const sa = typeof a.seq === "number" ? a.seq : 0;
          const sb = typeof b.seq === "number" ? b.seq : 0;
          if (sa !== sb) return sa - sb;
          const ta = String(a.timestampUtc || "");
          const tb = String(b.timestampUtc || "");
          return ta < tb ? -1 : (ta > tb ? 1 : 0);
        });
        let prevSeq = 0;
        let prevTs = "";
        const finalizedEvents = mergedEvents.slice(-MAX_FEED_ITEMS).map((ev) => {
          const copy = Object.assign({}, ev);
          const rawSeq = typeof copy.seq === "number" && Number.isFinite(copy.seq) ? copy.seq : prevSeq + 1;
          copy.seq = rawSeq > prevSeq ? rawSeq : prevSeq + 1;
          prevSeq = copy.seq;
          let ts = typeof copy.timestampUtc === "string" && copy.timestampUtc.trim() ? copy.timestampUtc : nextTimestampUtc();
          if (prevTs && ts < prevTs) ts = prevTs;
          copy.timestampUtc = ts;
          prevTs = ts;
          return copy;
        });
        const exportObj = {
          exportedUtc: new Date().toISOString(),
          activeModel: latestState ? latestState.activeModel : null,
          events: finalizedEvents
        };
        const blob = new Blob([JSON.stringify(exportObj, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "omni-voice-transcript-" + Date.now() + ".json";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });

      function submitMemoryForm() {
        const kEl = document.getElementById("mem-key-input");
        const vEl = document.getElementById("mem-val-input");
        const cEl = document.getElementById("mem-category-select");
        const key = kEl.value.trim();
        const value = vEl.value.trim();
        if (!key || !value) {
          setActionLog("Enter both a name (like city) and a value (like Mumbai) before saving.");
          return;
        }
        if (!sendUiCmd({ type: "remember_memory", key: key, category: cEl.value, value: value }, "save memory")) {
          return;
        }
        kEl.value = "";
        vEl.value = "";
      }
      document.getElementById("mem-save-btn").addEventListener("click", submitMemoryForm);
      document.getElementById("mem-val-input").addEventListener("keydown", (e) => {
        if (e.key === "Enter") submitMemoryForm();
      });
      document.getElementById("mem-wipe-btn").addEventListener("click", () => {
        const btn = document.getElementById("mem-wipe-btn");
        if (btn.dataset.armed !== "1") {
          btn.dataset.armed = "1";
          btn.textContent = "Confirm Delete All?";
          clearTimeout(wipeConfirmArmTimer);
          wipeConfirmArmTimer = setTimeout(() => {
            btn.dataset.armed = "0";
            btn.textContent = "Delete All";
          }, 3500);
          return;
        }
        btn.dataset.armed = "0";
        btn.textContent = "Delete All";
        sendUiCmd({ type: "clear_memories" }, "delete all memories");
      });

      const pairingModal = document.getElementById("pairing-modal");
      function getModalFocusable(modalEl) {
        if (!modalEl || typeof modalEl.querySelectorAll !== "function") return [];
        return Array.from(
          modalEl.querySelectorAll(
            'button:not([disabled]), select:not([disabled]), input:not([disabled]), a[href]:not([aria-disabled="true"])'
          )
        );
      }
      function trapModalTab(e, modalEl) {
        if (e.key !== "Tab") return;
        const items = getModalFocusable(modalEl);
        if (items.length === 0) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
      function closePairingModal() {
        pairingModal.classList.remove("open");
        if (previousModalFocus && typeof previousModalFocus.focus === "function") {
          previousModalFocus.focus();
        }
        previousModalFocus = null;
        updateWakeStandbyHint();
        maybeOpenPendingUpdateModal();
      }
      async function ensurePairingTlsAndRefresh(selectedIp) {
        try {
          const qs = selectedIp ? ("?host=" + encodeURIComponent(selectedIp)) : "";
          const bundle = await settingsFetch("/api/pairing/ensure-certs" + qs, {
            method: "POST",
            body: JSON.stringify({})
          });
          renderPairingBundle(bundle);
          if (bundle.ensureResult && bundle.ensureResult.regenerated) {
            setActionLog("Created new security certificates for phone pairing.");
          }
          return bundle;
        } catch (err) {
          setActionLog("Could not create pairing certificates automatically: " + (err.message || String(err)));
          return null;
        }
      }
      document.getElementById("pair-android-btn").addEventListener("click", async () => {
        previousModalFocus = document.activeElement;
        pairingModal.classList.add("open");
        updateWakeStandbyHint();
        const sel = document.getElementById("pairing-ip-select");
        const focusTarget = document.getElementById("pairing-close-btn");
        if (focusTarget) focusTarget.focus();
        const selectedIp = sel ? sel.value : "";
        await ensurePairingTlsAndRefresh(selectedIp);
        sendUiCmd({ type: "get_pairing_payload", hostIp: selectedIp }, "load pairing payload");
      });
      document.getElementById("pairing-close-btn").addEventListener("click", closePairingModal);
      pairingModal.addEventListener("click", (e) => {
        if (e.target === pairingModal) closePairingModal();
      });
      document.addEventListener("keydown", (e) => {
        if (tourOpen) {
          if (e.key === "Escape") {
            e.preventDefault();
            closeGuidedTour(true);
            return;
          }
          if (e.key === "ArrowRight") {
            e.preventDefault();
            stepGuidedTour(1);
            return;
          }
          if (e.key === "ArrowLeft") {
            e.preventDefault();
            stepGuidedTour(-1);
            return;
          }
          trapModalTab(e, tourPopover);
          return;
        }
        if (pairingModal.classList.contains("open")) {
          if (e.key === "Escape") {
            e.preventDefault();
            closePairingModal();
            return;
          }
          trapModalTab(e, pairingModal);
          return;
        }
        if (onboardingDrawer && onboardingDrawer.classList && onboardingDrawer.classList.contains("open")) {
          if (e.key === "Escape") {
            e.preventDefault();
            closeOnboardingDrawer();
            return;
          }
          trapModalTab(e, onboardingDrawer);
          return;
        }
        const activeTag = document.activeElement ? (document.activeElement.tagName || "").toUpperCase() : "";
        const editing = activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT" ||
          Boolean(document.activeElement && document.activeElement.isContentEditable);
        if (!editing && e.key === "?" && !e.ctrlKey && !e.metaKey && !e.altKey) {
          e.preventDefault();
          openGuidedTour(0);
        }
      });
      document.getElementById("pairing-toggle-btn").addEventListener("click", async () => {
        const isActive = Boolean(latestPairingBundle && latestPairingBundle.pairingActive);
        const sel = document.getElementById("pairing-ip-select");
        const hostIp = sel ? sel.value : "";
        if (!isActive) {
          await ensurePairingTlsAndRefresh(hostIp);
        }
        sendUiCmd(
          {
            type: isActive ? "disable_pairing" : "enable_pairing",
            hostIp: hostIp
          },
          "toggle pairing window"
        );
      });
      document.getElementById("pairing-ip-select").addEventListener("change", (e) => {
        sendUiCmd({ type: "get_pairing_payload", hostIp: e.target.value }, "update pairing IP");
      });
      document.getElementById("download-ca-link").addEventListener("click", (e) => {
        if (e.currentTarget.getAttribute("aria-disabled") === "true") {
          e.preventDefault();
          setActionLog("Turn on Pairing (5 min) first so your phone certificate link activates.");
        }
      });
      document.getElementById("copy-pairing-btn").addEventListener("click", async () => {
        const txt = document.getElementById("pairing-json-box").textContent || "";
        if (!txt) return;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(txt);
            setActionLog("Setup code copied. Paste it into the OMNI-VOICE Android app.");
          }
        } catch (err) {
          setActionLog("Could not copy automatically. Select the box above and copy the code manually.");
        }
      });

      document.getElementById("reload-keys-btn").addEventListener("click", async () => {
        const token = document.getElementById("bearer-input").value.trim();
        if (!token) {
          if (sendUiCmd({ type: "reload_keys" })) {
            setActionLog("Reloading Gemini API keys on Core Hub...");
            return;
          }
          setActionLog("Core Hub is disconnected. Enter your access token above to reload keys.");
          return;
        }
        try {
          const reloadHdrs = { "Authorization": "Bearer " + token };
          const uiTok = getUiSessionToken();
          if (uiTok) reloadHdrs["X-Omni-UI-Token"] = uiTok;
          const resp = await fetch("/admin/reload-keys", {
            method: "POST",
            headers: reloadHdrs
          });
          if (!resp.ok) {
            const errTxt = await resp.text();
            setActionLog("Could not reload keys (error " + resp.status + "). " + errTxt + " Check your access token and try again.");
            return;
          }
          const body = await resp.json();
          setActionLog("Gemini API keys reloaded.");
          await refreshHealth();
        } catch (err) {
          setActionLog("Could not reach Core Hub to reload keys. Make sure the server is running and try again.");
        }
      });

      window.addEventListener("pagehide", () => {
        manualPageUnload = true;
        clearTimeout(reconnectTimer);
        if (uiSocket) {
          try { uiSocket.close(1000, "pagehide"); } catch (_) {}
        }
      });

      function setSettingsFeedback(msg, kind) {
        const box = document.getElementById("settings-feedback");
        if (!box) return;
        if (!msg) {
          box.className = "settings-feedback";
          box.textContent = "";
          box.setAttribute("role", "status");
          return;
        }
        box.className = "settings-feedback visible " + (kind === "err" ? "err" : "ok");
        box.setAttribute("role", kind === "err" ? "alert" : "status");
        box.textContent = String(msg);
      }

      async function settingsFetch(url, options) {
        const opts = Object.assign({ method: "GET" }, options || {});
        const hdrs = Object.assign({}, opts.headers || {});
        const uiTok = getUiSessionToken();
        if (uiTok) hdrs["X-Omni-UI-Token"] = uiTok;
        const tokenEl = document.getElementById("bearer-input");
        const token = tokenEl ? tokenEl.value.trim() : "";
        if (token) hdrs["Authorization"] = "Bearer " + token;
        if (opts.body !== undefined) {
          hdrs["Content-Type"] = "application/json";
        }
        opts.headers = hdrs;
        const resp = await fetch(url, opts);
        let data = {};
        try {
          data = await resp.json();
        } catch (_) {}
        if (!resp.ok) {
          const detail = data && data.detail ? String(data.detail) : ("HTTP " + resp.status);
          throw new Error(detail);
        }
        return data;
      }

      function renderOperatorSettings(data) {
        if (!data || typeof data !== "object") return;
        const w = data.weather || {};
        const cityEl = document.getElementById("weather-city-input");
        const latEl = document.getElementById("weather-lat-input");
        const lonEl = document.getElementById("weather-lon-input");
        const unitEl = document.getElementById("weather-units-select");
        if (cityEl && document.activeElement !== cityEl) cityEl.value = String(w.city || "");
        if (latEl && document.activeElement !== latEl && w.latitude !== undefined) {
          latEl.value = String(w.latitude);
        }
        if (lonEl && document.activeElement !== lonEl && w.longitude !== undefined) {
          lonEl.value = String(w.longitude);
        }
        if (unitEl && document.activeElement !== unitEl) {
          unitEl.value = w.units === "fahrenheit" ? "fahrenheit" : "celsius";
        }

        const rssObj = data.rss || {};
        const rssModeNote = document.getElementById("rss-mode-note");
        const rssList = document.getElementById("rss-feed-list");
        const customFeeds = Array.isArray(rssObj.customFeeds) ? rssObj.customFeeds : [];
        const defaultFeeds = Array.isArray(rssObj.defaultFeeds) ? rssObj.defaultFeeds : [];
        if (rssModeNote) {
          rssModeNote.textContent = rssObj.usingDefaults
            ? "Using built-in news feeds (" + defaultFeeds.length + " verified sources). Add a feed below to customize."
            : "Using " + customFeeds.length + (customFeeds.length === 1 ? " custom news feed." : " custom news feeds.");
        }
        if (rssList) {
          rssList.replaceChildren();
          const activeList = customFeeds.length > 0 ? customFeeds : defaultFeeds;
          const isCustom = customFeeds.length > 0;
          for (const feed of activeList) {
            const row = document.createElement("div");
            row.className = "mem-row";
            const info = document.createElement("div");
            info.className = "mem-info";
            const meta = document.createElement("div");
            meta.className = "feed-meta";
            const nBadge = document.createElement("span");
            nBadge.className = "badge ok";
            nBadge.textContent = String(feed.name || feed.id || "feed");
            const cBadge = document.createElement("span");
            cBadge.className = "badge";
            cBadge.textContent = String(feed.category || "world");
            meta.appendChild(nBadge);
            meta.appendChild(cBadge);
            if (!isCustom) {
              const dBadge = document.createElement("span");
              dBadge.className = "badge";
              dBadge.textContent = "Built-in";
              meta.appendChild(dBadge);
            } else if (!feed.enabled) {
              const disBadge = document.createElement("span");
              disBadge.className = "badge warn";
              disBadge.textContent = "Paused";
              meta.appendChild(disBadge);
            }
            const urlEl = document.createElement("div");
            urlEl.className = "mem-val mono";
            urlEl.textContent = String(feed.url || "");
            info.appendChild(meta);
            info.appendChild(urlEl);
            row.appendChild(info);
            if (isCustom) {
              const acts = document.createElement("div");
              acts.className = "actions";
              const togBtn = document.createElement("button");
              togBtn.className = "btn btn-sm";
              togBtn.type = "button";
              togBtn.textContent = feed.enabled ? "Pause" : "Resume";
              togBtn.addEventListener("click", async () => {
                try {
                  const res = await settingsFetch(
                    "/api/settings/rss/" + encodeURIComponent(String(feed.id)) + "/toggle",
                    { method: "POST" }
                  );
                  renderOperatorSettings(res);
                  setSettingsFeedback("Feed preference saved.", "ok");
                } catch (err) {
                  setSettingsFeedback(err.message || String(err), "err");
                }
              });
              const delBtn = document.createElement("button");
              delBtn.className = "btn btn-danger btn-sm";
              delBtn.type = "button";
              delBtn.textContent = "Delete Feed";
              delBtn.setAttribute("aria-label", "Delete feed " + String(feed.name || feed.id || "item"));
              delBtn.addEventListener("click", async () => {
                try {
                  const res = await settingsFetch(
                    "/api/settings/rss/" + encodeURIComponent(String(feed.id)),
                    { method: "DELETE" }
                  );
                  renderOperatorSettings(res);
                  setSettingsFeedback("Custom news feed removed.", "ok");
                } catch (err) {
                  setSettingsFeedback(err.message || String(err), "err");
                }
              });
              acts.appendChild(togBtn);
              acts.appendChild(delBtn);
              row.appendChild(acts);
            }
            rssList.appendChild(row);
          }
        }

        const allowCustom = document.getElementById("allowlist-custom-list");
        const allowLocked = document.getElementById("allowlist-locked-chips");
        const lockedDefaults = data.lockedDefaults || {};
        const customApps = (data.allowlist && Array.isArray(data.allowlist.customApps))
          ? data.allowlist.customApps
          : [];
        if (allowCustom) {
          allowCustom.replaceChildren();
          if (customApps.length === 0) {
            const emptyEl = document.createElement("div");
            emptyEl.className = "panel-sub";
            emptyEl.textContent = "No custom apps added yet. Add an app above to let your assistant open it without asking.";
            allowCustom.appendChild(emptyEl);
          } else {
            for (const appName of customApps) {
              const row = document.createElement("div");
              row.className = "mem-row";
              const info = document.createElement("div");
              info.className = "mem-info";
              const b = document.createElement("span");
              b.className = "badge ok";
              b.textContent = String(appName);
              info.appendChild(b);
              const delBtn = document.createElement("button");
              delBtn.className = "btn btn-danger btn-sm";
              delBtn.type = "button";
              delBtn.textContent = "Remove App";
              delBtn.addEventListener("click", async () => {
                try {
                  const res = await settingsFetch(
                    "/api/settings/allowlist/" + encodeURIComponent(String(appName)),
                    { method: "DELETE" }
                  );
                  renderOperatorSettings(res);
                  setSettingsFeedback("Removed '" + appName + "' from safe apps.", "ok");
                } catch (err) {
                  setSettingsFeedback(err.message || String(err), "err");
                }
              });
              row.appendChild(info);
              row.appendChild(delBtn);
              allowCustom.appendChild(row);
            }
          }
        }
        if (allowLocked) {
          allowLocked.replaceChildren();
          const builtIn = Array.isArray(lockedDefaults.builtInTier1Apps)
            ? lockedDefaults.builtInTier1Apps
            : [];
          const blocked = Array.isArray(lockedDefaults.immutableTier3Blocked)
            ? lockedDefaults.immutableTier3Blocked
            : [];
          for (const stem of builtIn.slice(0, 24)) {
            const chip = document.createElement("span");
            chip.className = "badge";
            chip.textContent = "Safe App: " + String(stem);
            allowLocked.appendChild(chip);
          }
          for (const bad of blocked) {
            const chip = document.createElement("span");
            chip.className = "badge err";
            chip.textContent = "Blocked: " + String(bad);
            allowLocked.appendChild(chip);
          }
        }

        const privCustom = document.getElementById("privacy-custom-list");
        const privLocked = document.getElementById("privacy-locked-list");
        const customRules = (data.privacy && Array.isArray(data.privacy.customRules))
          ? data.privacy.customRules
          : [];
        if (privCustom) {
          privCustom.replaceChildren();
          if (customRules.length === 0) {
            const emptyEl = document.createElement("div");
            emptyEl.className = "panel-sub";
            emptyEl.textContent = "No custom privacy rules added yet. Add one above to pause screen capture for sensitive apps or sites.";
            privCustom.appendChild(emptyEl);
          } else {
            for (const rule of customRules) {
              const row = document.createElement("div");
              row.className = "mem-row";
              const info = document.createElement("div");
              info.className = "mem-info";
              const meta = document.createElement("div");
              meta.className = "feed-meta";
              const kBadge = document.createElement("span");
              kBadge.className = "badge warn";
              kBadge.textContent = String(rule.kind || "title");
              const pVal = document.createElement("span");
              pVal.className = "mem-val mono";
              pVal.textContent = String(rule.pattern || "");
              meta.appendChild(kBadge);
              info.appendChild(meta);
              info.appendChild(pVal);
              const delBtn = document.createElement("button");
              delBtn.className = "btn btn-danger btn-sm";
              delBtn.type = "button";
              delBtn.textContent = "Delete Rule";
              delBtn.setAttribute("aria-label", "Delete privacy rule " + String(rule.pattern || ""));
              delBtn.addEventListener("click", async () => {
                try {
                  const res = await settingsFetch(
                    "/api/settings/privacy/" + encodeURIComponent(String(rule.id)),
                    { method: "DELETE" }
                  );
                  renderOperatorSettings(res);
                  setSettingsFeedback("Custom privacy rule removed.", "ok");
                } catch (err) {
                  setSettingsFeedback(err.message || String(err), "err");
                }
              });
              row.appendChild(info);
              row.appendChild(delBtn);
              privCustom.appendChild(row);
            }
          }
        }
        if (privLocked) {
          privLocked.replaceChildren();
          const defs = Array.isArray(lockedDefaults.lockedPrivacyDefaults)
            ? lockedDefaults.lockedPrivacyDefaults
            : [];
          for (const label of defs) {
            const chip = document.createElement("span");
            chip.className = "badge err";
            chip.textContent = "Protected: " + String(label);
            privLocked.appendChild(chip);
          }
        }
        if (data.accessibility) {
          applyAccessibilityToDom(data.accessibility);
        }
        if (data.hotkeyStatus) {
          renderHotkeyDiagnostics(data.hotkeyStatus);
        }
      }

      const HOTKEY_ACTION_INPUT_MAP = {
        muteToggle: "hk-mute",
        pushToTalk: "hk-ptt",
        pushToInterrupt: "hk-interrupt",
        tier2Approve: "hk-t2-approve",
        tier2Cancel: "hk-t2-cancel"
      };

      function renderHotkeyDiagnostics(hkStatus) {
        const banner = document.getElementById("hotkey-collision-banner");
        const tabBadge = document.getElementById("a11y-conflict-badge");
        for (const inpId of Object.values(HOTKEY_ACTION_INPUT_MAP)) {
          const inpEl = document.getElementById(inpId);
          if (inpEl) inpEl.classList.remove("hotkey-conflict");
        }
        if (!hkStatus || !Array.isArray(hkStatus.collisions) || hkStatus.collisions.length === 0) {
          if (banner) {
            banner.className = "hotkey-collision-banner";
            banner.replaceChildren();
          }
          if (tabBadge) tabBadge.style.display = "none";
          return;
        }
        const cols = hkStatus.collisions;
        if (tabBadge) {
          tabBadge.textContent = cols.length === 1 ? "1 conflict" : (String(cols.length) + " conflicts");
          tabBadge.style.display = "inline-flex";
        }
        if (!banner) return;
        banner.replaceChildren();
        banner.className = "hotkey-collision-banner visible";
        for (const col of cols) {
          const action = String(col.action || "");
          const inpId = HOTKEY_ACTION_INPUT_MAP[action];
          const inpEl = inpId ? document.getElementById(inpId) : null;
          if (inpEl) inpEl.classList.add("hotkey-conflict");

          const row = document.createElement("div");
          row.className = "hotkey-conflict-row";
          const msg = document.createElement("span");
          const labelTxt = String(col.label || action || "Shortcut");
          const badCombo = String(col.combo || "");
          const suggested = String(col.suggestedCombo || "");
          msg.textContent =
            "Shortcut conflict: " + labelTxt + " (" + badCombo + ") is already claimed by another app or Windows.";
          row.appendChild(msg);

          if (inpEl && suggested) {
            const fixBtn = document.createElement("button");
            fixBtn.type = "button";
            fixBtn.id = "fix-hotkey-" + action + "-btn";
            fixBtn.className = "btn btn-sm btn-warn";
            fixBtn.textContent = "Use " + suggested + " & Save";
            fixBtn.addEventListener("click", async () => {
              inpEl.value = suggested;
              await saveAccessibilitySettings("Applied free shortcut " + suggested + " for " + labelTxt + ".");
            });
            row.appendChild(fixBtn);
          }
          banner.appendChild(row);
        }
      }

      function announceA11y(text) {
        const el = document.getElementById("a11y-announcer");
        if (el && text) {
          el.textContent = "";
          if (typeof requestAnimationFrame === "function") {
            requestAnimationFrame(() => {
              el.textContent = String(text);
            });
          } else {
            el.textContent = String(text);
          }
        }
      }

      function applyAccessibilityToDom(a11y) {
        if (!a11y || typeof a11y !== "object") return;
        const hc = Boolean(a11y.highContrast);
        const scale = Number(a11y.fontScale) || 100;
        const safeScale = (scale === 115 || scale === 130) ? scale : 100;
        const rootEl = document.documentElement;
        if (rootEl) {
          if (typeof rootEl.setAttribute === "function") {
            rootEl.setAttribute("data-high-contrast", hc ? "true" : "false");
          }
          if (rootEl.style && typeof rootEl.style.setProperty === "function") {
            rootEl.style.setProperty("--font-scale", String(safeScale / 100));
          }
        }

        const hcInput = document.getElementById("a11y-high-contrast");
        const vbInput = document.getElementById("a11y-verbose-readback");
        const scSelect = document.getElementById("a11y-font-scale");
        if (hcInput) hcInput.checked = hc;
        if (vbInput) vbInput.checked = Boolean(a11y.verboseAudioReadback);
        if (scSelect && document.activeElement !== scSelect) scSelect.value = String(safeScale);

        const hk = a11y.hotkeys || {};
        const hkPairs = [
          ["hk-mute", hk.muteToggle || "ctrl+shift+m"],
          ["hk-ptt", hk.pushToTalk || "ctrl+shift+space"],
          ["hk-interrupt", hk.pushToInterrupt || "ctrl+shift+x"],
          ["hk-t2-approve", hk.tier2Approve || "ctrl+shift+y"],
          ["hk-t2-cancel", hk.tier2Cancel || "ctrl+shift+n"]
        ];
        for (const [elId, val] of hkPairs) {
          const inp = document.getElementById(elId);
          if (inp && document.activeElement !== inp) inp.value = String(val);
        }
        const sbHk = document.getElementById("sb-hotkeys");
        if (sbHk) {
          sbHk.textContent = String(hk.muteToggle || "ctrl+shift+m") + " / " + String(hk.pushToTalk || "ctrl+shift+space");
        }
      }

      async function loadOperatorSettings() {
        try {
          const data = await settingsFetch("/api/settings");
          renderOperatorSettings(data);
        } catch (err) {
          setSettingsFeedback("Could not load settings (" + (err.message || String(err)) + "). Select Reload Settings to try again.", "err");
        }
      }

      const settingsTabs = Array.from(document.querySelectorAll('#settings-panel [role="tab"]'));
      const settingsPanels = Array.from(document.querySelectorAll('#settings-panel [role="tabpanel"]'));
      function activateSettingsTab(tabName) {
        for (const btn of settingsTabs) {
          const active = btn.dataset.tab === tabName;
          btn.classList.toggle("active", active);
          btn.setAttribute("aria-selected", active ? "true" : "false");
        }
        for (const pan of settingsPanels) {
          const active = pan.id === "panel-" + tabName;
          pan.classList.toggle("active", active);
        }
      }
      settingsTabs.forEach((btn, idx) => {
        btn.addEventListener("click", () => activateSettingsTab(btn.dataset.tab || "weather"));
        btn.addEventListener("keydown", (e) => {
          if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
          e.preventDefault();
          const nextIdx = e.key === "ArrowRight"
            ? (idx + 1) % settingsTabs.length
            : (idx - 1 + settingsTabs.length) % settingsTabs.length;
          settingsTabs[nextIdx].focus();
          activateSettingsTab(settingsTabs[nextIdx].dataset.tab || "weather");
        });
      });

      document.getElementById("settings-reload-btn").addEventListener("click", () => {
        setSettingsFeedback("", "ok");
        loadOperatorSettings();
      });

      function applySelectedWeatherLocation(cityLabel, lat, lon, sourceNote) {
        const cityEl = document.getElementById("weather-city-input");
        const latEl = document.getElementById("weather-lat-input");
        const lonEl = document.getElementById("weather-lon-input");
        if (cityEl && cityLabel) cityEl.value = String(cityLabel);
        if (latEl) latEl.value = String(lat);
        if (lonEl) lonEl.value = String(lon);
        setSettingsFeedback(
          sourceNote + " (" + String(lat) + ", " + String(lon) + "). Select Save Weather to apply.",
          "ok"
        );
      }

      async function detectCurrentLocation() {
        const detectBtn = document.getElementById("weather-detect-btn");
        const box = document.getElementById("weather-geocode-results");
        if (box) box.style.display = "none";
        if (detectBtn) {
          detectBtn.disabled = true;
          detectBtn.textContent = "Detecting...";
        }
        setSettingsFeedback("Detecting your current location...", "ok");
        try {
          const geoAllowed = Boolean(
            document.permissionsPolicy &&
            typeof document.permissionsPolicy.allowsFeature === "function" &&
            document.permissionsPolicy.allowsFeature("geolocation")
          );
          if (geoAllowed && navigator.geolocation && typeof navigator.geolocation.getCurrentPosition === "function") {
            const browserCoords = await new Promise((resolve) => {
              let settled = false;
              const timer = setTimeout(() => {
                if (!settled) { settled = true; resolve(null); }
              }, 4500);
              try {
                navigator.geolocation.getCurrentPosition(
                  (pos) => {
                    if (!settled) {
                      settled = true;
                      clearTimeout(timer);
                      resolve({
                        lat: Number(pos.coords.latitude.toFixed(4)),
                        lon: Number(pos.coords.longitude.toFixed(4))
                      });
                    }
                  },
                  () => {
                    if (!settled) { settled = true; clearTimeout(timer); resolve(null); }
                  },
                  { enableHighAccuracy: false, timeout: 4000, maximumAge: 60000 }
                );
              } catch (_) {
                if (!settled) { settled = true; clearTimeout(timer); resolve(null); }
              }
            });
            if (browserCoords && Number.isFinite(browserCoords.lat) && Number.isFinite(browserCoords.lon)) {
              try {
                const rev = await settingsFetch(
                  "/api/settings/weather/reverse?lat=" +
                    encodeURIComponent(String(browserCoords.lat)) +
                    "&lon=" +
                    encodeURIComponent(String(browserCoords.lon))
                );
                const label = [rev.city, rev.country].filter(Boolean).join(", ") || "Current Location";
                applySelectedWeatherLocation(label, rev.latitude, rev.longitude, "Location detected for " + label);
                return;
              } catch (_) {
                applySelectedWeatherLocation("Current Location", browserCoords.lat, browserCoords.lon, "GPS coordinates filled");
                return;
              }
            }
          }

          const ipRes = await settingsFetch("/api/settings/weather/detect");
          if (ipRes && ipRes.detected) {
            const label = [ipRes.city, ipRes.country].filter(Boolean).join(", ") || "Current Location";
            applySelectedWeatherLocation(label, ipRes.latitude, ipRes.longitude, "Detected location: " + label);
            return;
          }
          setSettingsFeedback(
            (ipRes && ipRes.error) || "Could not detect location automatically; type a city name or enter coordinates manually.",
            "err"
          );
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        } finally {
          if (detectBtn) {
            detectBtn.disabled = false;
            detectBtn.textContent = "Detect Location";
          }
        }
      }

      async function findWeatherCity() {
        const findBtn = document.getElementById("weather-geocode-btn");
        const rawInput = document.getElementById("weather-city-input").value.trim();
        const cleanedQuery = rawInput.replace(/\\s*\\([^)]*\\)\\s*/g, " ").trim();
        const box = document.getElementById("weather-geocode-results");
        if (!cleanedQuery) {
          await detectCurrentLocation();
          return;
        }
        if (cleanedQuery.length < 2) {
          setSettingsFeedback("Enter at least 2 letters of a city name, or click Detect Location.", "err");
          return;
        }
        if (findBtn) {
          findBtn.disabled = true;
          findBtn.textContent = "Finding...";
        }
        setSettingsFeedback("Searching coordinates for '" + cleanedQuery + "'...", "ok");
        try {
          const res = await settingsFetch("/api/settings/weather/geocode?q=" + encodeURIComponent(cleanedQuery));
          if (!box) return;
          box.replaceChildren();
          const matches = Array.isArray(res.results) ? res.results : [];
          if (matches.length === 0) {
            box.style.display = "none";
            setSettingsFeedback(
              res.error || "No city matches found; try just the city name (e.g. Delhi) or click Detect Location.",
              res.offlineFallback ? "err" : "ok"
            );
            return;
          }
          const top = matches[0];
          const topLabel = [top.name, top.country].filter(Boolean).join(", ");
          applySelectedWeatherLocation(
            topLabel,
            top.latitude,
            top.longitude,
            "Fetched coordinates for " + topLabel
          );
          box.style.display = "flex";
          matches.forEach((m, idx) => {
            const row = document.createElement("div");
            row.className = "mem-row";
            const labelEl = document.createElement("span");
            labelEl.className = "mem-val";
            const regionParts = [m.name, m.admin1, m.country].filter(Boolean);
            labelEl.textContent = regionParts.join(", ") + " (" + m.latitude + ", " + m.longitude + ")";
            const pickBtn = document.createElement("button");
            pickBtn.className = idx === 0 ? "btn btn-primary btn-sm" : "btn btn-sm";
            pickBtn.type = "button";
            pickBtn.textContent = idx === 0 ? "Selected" : "Select City";
            pickBtn.addEventListener("click", () => {
              const pickedLabel = [m.name, m.country].filter(Boolean).join(", ");
              applySelectedWeatherLocation(
                pickedLabel,
                m.latitude,
                m.longitude,
                "Coordinates filled for " + pickedLabel
              );
              box.style.display = "none";
            });
            row.appendChild(labelEl);
            row.appendChild(pickBtn);
            box.appendChild(row);
          });
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        } finally {
          if (findBtn) {
            findBtn.disabled = false;
            findBtn.textContent = "Find City";
          }
        }
      }

      document.getElementById("weather-geocode-btn").addEventListener("click", findWeatherCity);
      document.getElementById("weather-detect-btn").addEventListener("click", detectCurrentLocation);
      document.getElementById("weather-city-input").addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          findWeatherCity();
        }
      });

      document.getElementById("weather-save-btn").addEventListener("click", async () => {
        const city = document.getElementById("weather-city-input").value.trim();
        const lat = Number(document.getElementById("weather-lat-input").value);
        const lon = Number(document.getElementById("weather-lon-input").value);
        const units = document.getElementById("weather-units-select").value || "celsius";
        try {
          const data = await settingsFetch("/api/settings/weather", {
            method: "PUT",
            body: JSON.stringify({ city: city, latitude: lat, longitude: lon, units: units })
          });
          renderOperatorSettings(data);
          setSettingsFeedback("Weather location saved for " + city + ".", "ok");
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        }
      });

      async function resetSettingsSection(section, label) {
        try {
          const data = await settingsFetch("/api/settings/reset", {
            method: "POST",
            body: JSON.stringify({ section: section })
          });
          renderOperatorSettings(data);
          setSettingsFeedback("Restored " + label + " to default settings.", "ok");
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        }
      }
      document.getElementById("weather-reset-btn").addEventListener("click", () => resetSettingsSection("weather", "weather location"));
      document.getElementById("rss-reset-btn").addEventListener("click", () => resetSettingsSection("rss", "RSS feeds"));
      document.getElementById("allowlist-reset-btn").addEventListener("click", () => resetSettingsSection("allowlist", "custom allowlist"));
      document.getElementById("privacy-reset-btn").addEventListener("click", () => resetSettingsSection("privacy", "custom privacy rules"));
      document.getElementById("a11y-reset-btn").addEventListener("click", () => resetSettingsSection("accessibility", "accessibility and hotkeys"));

      async function saveAccessibilitySettings(customSuccessMessage) {
        try {
          const payload = {
            highContrast: Boolean(document.getElementById("a11y-high-contrast").checked),
            fontScale: Number(document.getElementById("a11y-font-scale").value || 100),
            verboseAudioReadback: Boolean(document.getElementById("a11y-verbose-readback").checked),
            hotkeys: {
              muteToggle: document.getElementById("hk-mute").value.trim(),
              pushToTalk: document.getElementById("hk-ptt").value.trim(),
              pushToInterrupt: document.getElementById("hk-interrupt").value.trim(),
              tier2Approve: document.getElementById("hk-t2-approve").value.trim(),
              tier2Cancel: document.getElementById("hk-t2-cancel").value.trim()
            }
          };
          const data = await settingsFetch("/api/settings/accessibility", {
            method: "PUT",
            body: JSON.stringify(payload)
          });
          renderOperatorSettings(data);
          const msg = customSuccessMessage || "Accessibility settings and shortcuts saved.";
          setSettingsFeedback(msg, "ok");
          announceA11y(msg);
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        }
      }

      document.getElementById("a11y-save-btn").addEventListener("click", () => {
        saveAccessibilitySettings();
      });

      const onboardingDrawer = document.getElementById("onboarding-drawer");
      let onboardingDismissed = false;
      try {
        onboardingDismissed = window.sessionStorage && window.sessionStorage.getItem("omni_onboarding_dismissed") === "1";
      } catch (_) {}
      function setOnboardingFeedback(msg, kind) {
        const box = document.getElementById("onboarding-feedback");
        if (!box) return;
        if (!msg) {
          box.className = "settings-feedback";
          box.textContent = "";
          return;
        }
        box.className = "settings-feedback visible " + (kind === "err" ? "err" : "ok");
        box.textContent = String(msg);
      }
      function activateOnboardingStep(stepNum) {
        for (let i = 1; i <= 4; i++) {
          const btn = document.getElementById("ob-step-btn-" + i);
          const pan = document.getElementById("ob-step-" + i);
          const on = i === Number(stepNum);
          if (btn) {
            btn.classList.toggle("active", on);
            btn.setAttribute("aria-selected", on ? "true" : "false");
          }
          if (pan) pan.classList.toggle("active", on);
        }
      }
      if (document.querySelectorAll) {
        document.querySelectorAll("#onboarding-drawer [data-step]").forEach((btn) => {
          btn.addEventListener("click", () => activateOnboardingStep((btn.dataset && btn.dataset.step) || "1"));
        });
      }
      function closeOnboardingDrawer() {
        onboardingDismissed = true;
        try {
          if (window.sessionStorage) window.sessionStorage.setItem("omni_onboarding_dismissed", "1");
        } catch (_) {}
        if (onboardingDrawer && onboardingDrawer.classList) onboardingDrawer.classList.remove("open");
        if (previousModalFocus && typeof previousModalFocus.focus === "function") {
          previousModalFocus.focus();
        }
        previousModalFocus = null;
        updateWakeStandbyHint();
        maybeOpenPendingUpdateModal();
      }
      function openOnboardingDrawer() {
        closeUpdateModal();
        if (!previousModalFocus) {
          previousModalFocus = document.activeElement;
        }
        if (onboardingDrawer && onboardingDrawer.classList) onboardingDrawer.classList.add("open");
        updateWakeStandbyHint();
        const obClose = document.getElementById("onboarding-close-btn");
        if (obClose && typeof obClose.focus === "function") obClose.focus();
      }
      const obOpenBtn = document.getElementById("onboarding-open-btn");
      if (obOpenBtn) {
        obOpenBtn.addEventListener("click", () => {
          openOnboardingDrawer();
          loadOnboardingStatus(false);
          loadUpdaterStatus();
        });
      }
      const obCloseBtn = document.getElementById("onboarding-close-btn");
      if (obCloseBtn) obCloseBtn.addEventListener("click", closeOnboardingDrawer);
      const obFinishBtn = document.getElementById("ob-finish-btn");
      if (obFinishBtn) obFinishBtn.addEventListener("click", closeOnboardingDrawer);
      const obUseOfflineBtn = document.getElementById("ob-use-offline-btn");
      if (obUseOfflineBtn) {
        obUseOfflineBtn.addEventListener("click", () => {
          activateOnboardingStep(3);
          loadOnboardingStatus(false);
        });
      }
      const obActivateOfflineBtn = document.getElementById("ob-activate-offline-btn");
      if (obActivateOfflineBtn) {
        obActivateOfflineBtn.addEventListener("click", () => {
          sendUiCmd({ type: "set_local_only", localOnly: true }, "switch to local offline mode");
          setOnboardingFeedback("Switched to Offline Mode (Ollama + Whisper + Piper TTS).", "ok");
          closeOnboardingDrawer();
          refreshHealth();
        });
      }
      if (onboardingDrawer) {
        onboardingDrawer.addEventListener("click", (e) => {
          if (e.target === onboardingDrawer) closeOnboardingDrawer();
        });
      }

      function renderOnboardingStatus(data) {
        if (!data || typeof data !== "object") return;
        const keysInfo = data.keys || {};
        const vBadge = document.getElementById("ob-vault-backend");
        if (vBadge) {
          vBadge.textContent = keysInfo.vaultBackend === "dpapi" ? "Encrypted (Windows)" : "Encrypted (Local)";
        }
        const kList = document.getElementById("ob-keys-list");
        if (kList) {
          kList.replaceChildren();
          const vaultKeys = Array.isArray(keysInfo.vaultKeys) ? keysInfo.vaultKeys : [];
          const envKeys = Array.isArray(keysInfo.envKeys) ? keysInfo.envKeys : [];
          if (vaultKeys.length === 0 && envKeys.length === 0) {
            const emptyK = document.createElement("div");
            emptyK.className = "panel-sub";
            emptyK.textContent = "No Gemini keys saved yet. Paste a key above, or use local Ollama for offline voice.";
            kList.appendChild(emptyK);
          }
          for (const vk of vaultKeys) {
            const row = document.createElement("div");
            row.className = "mem-row";
            const info = document.createElement("div");
            info.className = "mem-info";
            const b = document.createElement("span");
            b.className = "badge ok mono";
            b.textContent = String(vk.maskedKey || "***") + (vk.label ? (" — " + String(vk.label)) : "");
            info.appendChild(b);
            const delBtn = document.createElement("button");
            delBtn.className = "btn btn-danger btn-sm";
            delBtn.type = "button";
            delBtn.textContent = "Delete Key";
            delBtn.setAttribute("aria-label", "Delete key " + String(vk.maskedKey || ""));
            delBtn.addEventListener("click", async () => {
              try {
                const updated = await settingsFetch("/api/onboarding/keys/" + encodeURIComponent(String(vk.keyId)), {
                  method: "DELETE"
                });
                renderOnboardingStatus(updated);
                setOnboardingFeedback("API key removed from encrypted storage.", "ok");
                refreshHealth();
              } catch (err) {
                setOnboardingFeedback(err.message || String(err), "err");
              }
            });
            row.appendChild(info);
            row.appendChild(delBtn);
            kList.appendChild(row);
          }
          for (const ek of envKeys) {
            const row = document.createElement("div");
            row.className = "mem-row";
            const b = document.createElement("span");
            b.className = "badge mono";
            b.textContent = String(ek) + " (.env managed)";
            row.appendChild(b);
            kList.appendChild(row);
          }
        }

        const aud = data.audio || {};
        populateDeviceSelect("ob-input-select", aud.inputDevices || [], aud.selectedInput);
        populateDeviceSelect("ob-output-select", aud.outputDevices || [], aud.selectedOutput);
        const audBox = document.getElementById("ob-audio-status");
        if (audBox) {
          audBox.textContent = aud.audioAvailable
            ? ("Microphones: " + (aud.inputCount || 0) + " | Speakers: " + (aud.outputCount || 0) + " | Active Mic: " + String(aud.defaultInput || "-"))
            : ("No microphone detected (" + String(aud.error || "check audio settings") + ")");
        }

        const lai = data.localAi || {};
        const spoke = data.hostSpoke || {};
        const laiBox = document.getElementById("ob-local-ai-summary");
        if (laiBox) {
          const ollamaModels = Array.isArray(lai.ollamaModels) ? lai.ollamaModels.join(", ") : "";
          const pullModel = String(lai.selectedOllamaModel || (latestState && latestState.ollamaModel) || "llama3.2");
          const lines = [
            "Offline AI (Ollama): " + (lai.ollamaAvailable ? ("Ready (" + (ollamaModels || "no models downloaded yet") + ")") : ("Not running — start the Ollama app and click Setup Local Model to download " + pullModel)),
            "Voice Detection: " + (lai.modelsReady ? "Ready" : ("Missing files (" + String(lai.missingModelsCount || 0) + ") — re-run voice model setup")),
            "Computer Control (" + String(spoke.platform || "windows") + "): " + String(spoke.toolCount || 21) + " tools (" + (spoke.registered ? "connected" : "standby") + ")"
          ];
          laiBox.textContent = lines.join("\\n");
        }

        const readyBox = document.getElementById("ob-ready-summary");
        if (readyBox) {
          const readyLines = [
            "Gemini API Keys Ready: " + String(keysInfo.healthyKeys || 0) + " of " + String(keysInfo.totalKeys || 0),
            "Computer Audio: " + (aud.audioAvailable ? "Ready" : "Unavailable (Text Commands Only)"),
            "Offline AI Backup: " + (lai.ollamaAvailable ? ("Ready (" + String(lai.selectedOllamaModel || "-") + ")") : "Standby"),
            "You're Ready: Select Finish Setup or start speaking whenever listening is on."
          ];
          readyBox.textContent = readyLines.join("\\n");
        }
      }

      async function loadOnboardingStatus(autoOpenIfNeeded) {
        try {
          const data = await settingsFetch("/api/onboarding/status");
          renderOnboardingStatus(data);
          if (autoOpenIfNeeded && data.needsOnboarding && !onboardingDismissed) {
            openOnboardingDrawer();
          }
        } catch (err) {
          setOnboardingFeedback("Could not run system check (" + (err.message || String(err)) + "). Select Refresh Diagnostics to try again.", "err");
        }
      }

      document.getElementById("ob-key-save-btn").addEventListener("click", async () => {
        const keyInput = document.getElementById("ob-key-input");
        const labelInput = document.getElementById("ob-key-label-input");
        try {
          const res = await settingsFetch("/api/onboarding/keys/validate-and-save", {
            method: "POST",
            body: JSON.stringify({
              apiKey: keyInput.value.trim(),
              label: labelInput.value.trim()
            })
          });
          keyInput.value = "";
          labelInput.value = "";
          renderOnboardingStatus(res.status || res);
          setOnboardingFeedback("Key verified (" + String(res.key ? res.key.maskedKey : "saved") + ") and saved safely on your computer.", "ok");
          refreshHealth();
        } catch (err) {
          setOnboardingFeedback(err.message || String(err), "err");
        }
      });

      document.getElementById("ob-audio-rescan-btn").addEventListener("click", async () => {
        try {
          const aud = await settingsFetch("/api/onboarding/audio/probe");
          populateDeviceSelect("ob-input-select", aud.inputDevices || [], aud.selectedInput);
          populateDeviceSelect("ob-output-select", aud.outputDevices || [], aud.selectedOutput);
          document.getElementById("ob-audio-status").textContent =
            "Scanned " + (aud.inputDevices || []).length + " mics and " + (aud.outputDevices || []).length + " speakers.";
        } catch (err) {
          setOnboardingFeedback(err.message || String(err), "err");
        }
      });

      document.getElementById("ob-audio-save-btn").addEventListener("click", async () => {
        try {
          const inDev = document.getElementById("ob-input-select").value || null;
          const outDev = document.getElementById("ob-output-select").value || null;
          await settingsFetch("/api/onboarding/audio/defaults", {
            method: "PUT",
            body: JSON.stringify({ inputDevice: inDev, outputDevice: outDev })
          });
          setOnboardingFeedback("Default microphone and speaker saved.", "ok");
          refreshHealth();
        } catch (err) {
          setOnboardingFeedback(err.message || String(err), "err");
        }
      });

      document.getElementById("ob-refresh-diag-btn").addEventListener("click", () => loadOnboardingStatus(false));

      document.getElementById("ob-export-diag-btn").addEventListener("click", async () => {
        try {
          const bundle = await settingsFetch("/admin/diagnostics/export");
          const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
          const objUrl = URL.createObjectURL(blob);
          const link = document.createElement("a");
          link.href = objUrl;
          link.download = "omni-voice-diagnostics.json";
          document.body.appendChild(link);
          link.click();
          link.remove();
          setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
          setOnboardingFeedback("Redacted diagnostics bundle downloaded.", "ok");
        } catch (err) {
          setOnboardingFeedback("Could not export diagnostics: " + (err.message || String(err)), "err");
        }
      });

      document.getElementById("rss-add-btn").addEventListener("click", async () => {
        const nameEl = document.getElementById("rss-name-input");
        const urlEl = document.getElementById("rss-url-input");
        const catEl = document.getElementById("rss-category-select");
        try {
          const data = await settingsFetch("/api/settings/rss", {
            method: "POST",
            body: JSON.stringify({
              name: nameEl.value.trim(),
              url: urlEl.value.trim(),
              category: catEl.value || "world",
              enabled: true
            })
          });
          nameEl.value = "";
          urlEl.value = "";
          renderOperatorSettings(data);
          setSettingsFeedback("News feed added and ready to use.", "ok");
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        }
      });

      document.getElementById("allowlist-add-btn").addEventListener("click", async () => {
        const appEl = document.getElementById("allowlist-app-input");
        try {
          const data = await settingsFetch("/api/settings/allowlist", {
            method: "POST",
            body: JSON.stringify({ appName: appEl.value.trim() })
          });
          appEl.value = "";
          renderOperatorSettings(data);
          setSettingsFeedback("App added. Your assistant can now open it without asking.", "ok");
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        }
      });

      document.getElementById("privacy-add-btn").addEventListener("click", async () => {
        const kindEl = document.getElementById("privacy-kind-select");
        const patEl = document.getElementById("privacy-pattern-input");
        try {
          const data = await settingsFetch("/api/settings/privacy", {
            method: "POST",
            body: JSON.stringify({
              kind: kindEl.value || "title",
              pattern: patEl.value.trim()
            })
          });
          patEl.value = "";
          renderOperatorSettings(data);
          setSettingsFeedback("Privacy rule added. Screen capture will pause when it matches.", "ok");
        } catch (err) {
          setSettingsFeedback(err.message || String(err), "err");
        }
      });

      let routineItems = [];
      let routineCatalog = [];
      let editingRoutineId = null;
      let builderSteps = [];

      function setRoutineBanner(msg, kind) {
        const box = document.getElementById("routine-run-banner");
        if (!box) return;
        if (!msg) {
          box.className = "settings-feedback";
          box.textContent = "";
          return;
        }
        box.className = "settings-feedback visible " + (kind === "err" ? "err" : "ok");
        box.textContent = String(msg);
      }

      function setRoutineFeedback(msg, kind) {
        const box = document.getElementById("routine-feedback");
        if (!box) return;
        if (!msg) {
          box.className = "settings-feedback";
          box.textContent = "";
          return;
        }
        box.className = "settings-feedback visible " + (kind === "err" ? "err" : "ok");
        box.textContent = String(msg);
      }

      function defaultArgsForCatalogTool(toolName) {
        const spec = routineCatalog.find((c) => c.toolName === toolName) || routineCatalog[0];
        const out = {};
        if (!spec || !Array.isArray(spec.fields)) return out;
        for (const f of spec.fields) {
          if (f.default !== undefined) out[f.key] = f.default;
        }
        return out;
      }

      function createDefaultBuilderStep() {
        const firstTool = (routineCatalog[0] && routineCatalog[0].toolName) || "app.launch";
        return {
          toolName: firstTool,
          arguments: defaultArgsForCatalogTool(firstTool),
          delayMs: 0,
          onError: "continue",
          label: "",
          targetPlatform: "host"
        };
      }

      function renderBuilderSteps() {
        const container = document.getElementById("rt-steps-container");
        if (!container) return;
        container.replaceChildren();
        builderSteps.forEach((step, idx) => {
          const row = document.createElement("div");
          row.className = "routine-step-row";

          const topRow = document.createElement("div");
          topRow.className = "form-row";

          const numBadge = document.createElement("span");
          numBadge.className = "badge ok mono";
          numBadge.textContent = "Step " + String(idx + 1);
          topRow.appendChild(numBadge);

          const toolSel = document.createElement("select");
          toolSel.className = "select";
          toolSel.setAttribute("aria-label", "Step " + String(idx + 1) + " action tool");
          const catalogSource = routineCatalog.length > 0 ? routineCatalog : [
            { toolName: step.toolName || "app.launch", label: step.toolName || "Open App", fields: [] }
          ];
          const hasCur = catalogSource.some((c) => c.toolName === step.toolName);
          const selOptions = hasCur
            ? catalogSource
            : catalogSource.concat([{ toolName: step.toolName, label: step.toolName, fields: [] }]);
          for (const c of selOptions) {
            const opt = document.createElement("option");
            opt.value = String(c.toolName || "");
            opt.textContent = String(c.label || c.toolName || "");
            toolSel.appendChild(opt);
          }
          toolSel.value = step.toolName;
          toolSel.addEventListener("change", () => {
            step.toolName = toolSel.value;
            step.arguments = defaultArgsForCatalogTool(step.toolName);
            renderBuilderSteps();
          });
          topRow.appendChild(toolSel);

          const labelInp = document.createElement("input");
          labelInp.className = "input";
          labelInp.type = "text";
          labelInp.placeholder = "Step label (optional)";
          labelInp.value = String(step.label || "");
          labelInp.style.flex = "1 1 160px";
          labelInp.setAttribute("aria-label", "Step " + String(idx + 1) + " label");
          labelInp.addEventListener("input", () => { step.label = labelInp.value; });
          topRow.appendChild(labelInp);

          const upBtn = document.createElement("button");
          upBtn.className = "btn btn-sm";
          upBtn.type = "button";
          upBtn.textContent = "Up";
          upBtn.disabled = idx === 0;
          upBtn.addEventListener("click", () => {
            if (idx <= 0) return;
            const tmp = builderSteps[idx - 1];
            builderSteps[idx - 1] = builderSteps[idx];
            builderSteps[idx] = tmp;
            renderBuilderSteps();
          });
          topRow.appendChild(upBtn);

          const downBtn = document.createElement("button");
          downBtn.className = "btn btn-sm";
          downBtn.type = "button";
          downBtn.textContent = "Down";
          downBtn.disabled = idx === builderSteps.length - 1;
          downBtn.addEventListener("click", () => {
            if (idx >= builderSteps.length - 1) return;
            const tmp = builderSteps[idx + 1];
            builderSteps[idx + 1] = builderSteps[idx];
            builderSteps[idx] = tmp;
            renderBuilderSteps();
          });
          topRow.appendChild(downBtn);

          const delBtn = document.createElement("button");
          delBtn.className = "btn btn-danger btn-sm";
          delBtn.type = "button";
          delBtn.textContent = "Remove";
          delBtn.disabled = builderSteps.length <= 1;
          delBtn.addEventListener("click", () => {
            if (builderSteps.length <= 1) return;
            builderSteps.splice(idx, 1);
            renderBuilderSteps();
          });
          topRow.appendChild(delBtn);

          row.appendChild(topRow);

          const argsRow = document.createElement("div");
          argsRow.className = "form-row";
          const spec = catalogSource.find((c) => c.toolName === step.toolName);
          const fields = (spec && Array.isArray(spec.fields)) ? spec.fields : [];
          for (const f of fields) {
            const pair = document.createElement("span");
            pair.className = "field-pair";
            const lbl = document.createElement("label");
            lbl.className = "field-label";
            lbl.textContent = String(f.label || f.key || "");
            pair.appendChild(lbl);

            const curVal = step.arguments && f.key in step.arguments ? step.arguments[f.key] : f.default;
            if (f.type === "select" && Array.isArray(f.options)) {
              const sel = document.createElement("select");
              sel.className = "select";
              sel.setAttribute("aria-label", String(f.label || f.key));
              for (const o of f.options) {
                const opt = document.createElement("option");
                opt.value = String(o);
                opt.textContent = String(o);
                sel.appendChild(opt);
              }
              sel.value = curVal !== undefined ? String(curVal) : String(f.options[0] || "");
              step.arguments[f.key] = sel.value;
              sel.addEventListener("change", () => { step.arguments[f.key] = sel.value; });
              pair.appendChild(sel);
            } else if (f.type === "boolean") {
              const chk = document.createElement("input");
              chk.type = "checkbox";
              chk.checked = Boolean(curVal);
              chk.setAttribute("aria-label", String(f.label || f.key));
              step.arguments[f.key] = chk.checked;
              chk.addEventListener("change", () => { step.arguments[f.key] = chk.checked; });
              pair.appendChild(chk);
            } else if (f.type === "number") {
              const numInp = document.createElement("input");
              numInp.className = "input";
              numInp.type = "number";
              numInp.style.width = "100px";
              numInp.style.flex = "0 1 110px";
              numInp.value = String(curVal !== undefined ? curVal : 0);
              numInp.setAttribute("aria-label", String(f.label || f.key));
              step.arguments[f.key] = Number(numInp.value);
              numInp.addEventListener("input", () => {
                const n = Number(numInp.value);
                if (Number.isFinite(n)) step.arguments[f.key] = Math.trunc(n);
              });
              pair.appendChild(numInp);
            } else {
              const txtInp = document.createElement("input");
              txtInp.className = "input";
              txtInp.type = "text";
              txtInp.placeholder = String(f.placeholder || "");
              txtInp.value = String(curVal !== undefined ? curVal : "");
              txtInp.style.flex = "1 1 160px";
              txtInp.setAttribute("aria-label", String(f.label || f.key));
              step.arguments[f.key] = txtInp.value;
              txtInp.addEventListener("input", () => { step.arguments[f.key] = txtInp.value; });
              pair.appendChild(txtInp);
            }
            argsRow.appendChild(pair);
          }

          const delayPair = document.createElement("span");
          delayPair.className = "field-pair";
          const delayLbl = document.createElement("label");
          delayLbl.className = "field-label";
          delayLbl.textContent = "Delay (ms)";
          const delayInp = document.createElement("input");
          delayInp.className = "input";
          delayInp.type = "number";
          delayInp.min = "0";
          delayInp.max = "10000";
          delayInp.step = "100";
          delayInp.style.width = "90px";
          delayInp.style.flex = "0 1 95px";
          delayInp.value = String(step.delayMs || 0);
          delayInp.setAttribute("aria-label", "Step " + String(idx + 1) + " delay milliseconds");
          delayInp.addEventListener("input", () => {
            const n = Number(delayInp.value);
            step.delayMs = Number.isFinite(n) && n >= 0 ? Math.min(10000, Math.trunc(n)) : 0;
          });
          delayPair.appendChild(delayLbl);
          delayPair.appendChild(delayInp);
          argsRow.appendChild(delayPair);

          const errPair = document.createElement("span");
          errPair.className = "field-pair";
          const errLbl = document.createElement("label");
          errLbl.className = "field-label";
          errLbl.textContent = "On error";
          const errSel = document.createElement("select");
          errSel.className = "select";
          errSel.setAttribute("aria-label", "Step " + String(idx + 1) + " on error behavior");
          for (const optVal of ["continue", "stop"]) {
            const o = document.createElement("option");
            o.value = optVal;
            o.textContent = optVal;
            errSel.appendChild(o);
          }
          errSel.value = step.onError || "continue";
          errSel.addEventListener("change", () => { step.onError = errSel.value; });
          errPair.appendChild(errLbl);
          errPair.appendChild(errSel);
          argsRow.appendChild(errPair);

          const devPair = document.createElement("span");
          devPair.className = "field-pair";
          const devLbl = document.createElement("label");
          devLbl.className = "field-label";
          devLbl.textContent = "Target device";
          const devSel = document.createElement("select");
          devSel.className = "select";
          devSel.setAttribute("aria-label", "Step " + String(idx + 1) + " target device");
          for (const optSpec of [
            { val: "host", lbl: "Host (Auto)" },
            { val: "windows", lbl: "Windows" },
            { val: "android", lbl: "Android" },
            { val: "macos", lbl: "macOS" },
            { val: "linux", lbl: "Linux" }
          ]) {
            const o = document.createElement("option");
            o.value = optSpec.val;
            o.textContent = optSpec.lbl;
            devSel.appendChild(o);
          }
          devSel.value = step.targetPlatform || "host";
          devSel.addEventListener("change", () => { step.targetPlatform = devSel.value; });
          devPair.appendChild(devLbl);
          devPair.appendChild(devSel);
          argsRow.appendChild(devPair);

          row.appendChild(argsRow);
          container.appendChild(row);
        });
      }

      function openRoutineBuilder(existing) {
        const box = document.getElementById("routine-builder-box");
        const titleEl = document.getElementById("routine-builder-title");
        const nameEl = document.getElementById("rt-name-input");
        const trigEl = document.getElementById("rt-triggers-input");
        const descEl = document.getElementById("rt-desc-input");
        setRoutineFeedback("", "");
        if (existing) {
          editingRoutineId = String(existing.routineId || "");
          if (titleEl) titleEl.textContent = "Edit Routine: " + String(existing.name || "");
          if (nameEl) nameEl.value = String(existing.name || "");
          if (trigEl) trigEl.value = Array.isArray(existing.triggerPhrases) ? existing.triggerPhrases.join(", ") : "";
          if (descEl) descEl.value = String(existing.description || "");
          builderSteps = Array.isArray(existing.steps) && existing.steps.length > 0
            ? existing.steps.map((s) => ({
                toolName: String(s.toolName || "app.launch"),
                arguments: Object.assign({}, s.arguments || {}),
                delayMs: Number(s.delayMs || 0),
                onError: String(s.onError || "continue"),
                label: String(s.label || ""),
                targetPlatform: String(s.targetPlatform || "host")
              }))
            : [createDefaultBuilderStep()];
        } else {
          editingRoutineId = null;
          if (titleEl) titleEl.textContent = "Create Voice Routine";
          if (nameEl) nameEl.value = "";
          if (trigEl) trigEl.value = "";
          if (descEl) descEl.value = "";
          builderSteps = [createDefaultBuilderStep()];
        }
        renderBuilderSteps();
        if (box) box.classList.add("open");
        if (nameEl) nameEl.focus();
      }

      function closeRoutineBuilder() {
        const box = document.getElementById("routine-builder-box");
        if (box) box.classList.remove("open");
        editingRoutineId = null;
      }

      function renderRoutines(items) {
        routineItems = Array.isArray(items) ? items : [];
        const list = document.getElementById("routines-list");
        const cntEl = document.getElementById("routines-count");
        if (!list || !cntEl) return;
        cntEl.textContent = routineItems.length + " saved";
        let armedId = "";
        list.querySelectorAll('button[data-armed="1"]').forEach((btn) => {
          if (btn.dataset.routineId) armedId = btn.dataset.routineId;
        });
        list.replaceChildren();
        if (routineItems.length === 0) {
          const empty = document.createElement("div");
          empty.className = "panel-sub";
          empty.textContent = "No voice routines saved yet. Click New Routine to combine multiple actions into one voice command.";
          list.appendChild(empty);
          return;
        }
        for (const rt of routineItems) {
          const card = document.createElement("div");
          card.className = "routine-card";

          const head = document.createElement("div");
          head.className = "routine-head";

          const titleWrap = document.createElement("div");
          titleWrap.className = "feed-meta";
          const titleEl = document.createElement("span");
          titleEl.className = "routine-title";
          titleEl.textContent = String(rt.name || rt.slug || "Routine");
          titleWrap.appendChild(titleEl);

          const typeBadge = document.createElement("span");
          typeBadge.className = "badge";
          typeBadge.textContent = rt.isBuiltin ? "Built-in" : "Custom";
          titleWrap.appendChild(typeBadge);

          const stateBadge = document.createElement("span");
          stateBadge.className = "badge " + (rt.enabled ? "ok" : "warn");
          stateBadge.textContent = rt.enabled ? "Active" : "Paused";
          titleWrap.appendChild(stateBadge);

          const runsBadge = document.createElement("span");
          runsBadge.className = "badge mono";
          const runCnt = Number(rt.runCount || 0);
          runsBadge.textContent = String(runCnt) + (runCnt === 1 ? " run" : " runs");
          titleWrap.appendChild(runsBadge);

          head.appendChild(titleWrap);

          const acts = document.createElement("div");
          acts.className = "actions";

          const runBtn = document.createElement("button");
          runBtn.className = "btn btn-primary btn-sm";
          runBtn.type = "button";
          runBtn.disabled = !rt.enabled;
          runBtn.textContent = "Run Now";
          runBtn.setAttribute("aria-label", "Run routine " + String(rt.name || ""));
          runBtn.addEventListener("click", async () => {
            setRoutineFeedback("", "");
            try {
              const res = await settingsFetch(
                "/api/routines/" + encodeURIComponent(String(rt.routineId)) + "/run",
                { method: "POST" }
              );
              setRoutineBanner(
                String(res.summary || "Routine executed."),
                res.ok ? "ok" : (res.pausedTier2 ? "ok" : "err")
              );
              if (Array.isArray(res.routines)) renderRoutines(res.routines);
            } catch (err) {
              setRoutineFeedback(err.message || String(err), "err");
            }
          });
          acts.appendChild(runBtn);

          const togBtn = document.createElement("button");
          togBtn.className = "btn btn-sm";
          togBtn.type = "button";
          togBtn.textContent = rt.enabled ? "Pause" : "Enable";
          togBtn.addEventListener("click", async () => {
            try {
              const res = await settingsFetch(
                "/api/routines/" + encodeURIComponent(String(rt.routineId)) + "/toggle",
                { method: "POST", body: JSON.stringify({ enabled: !rt.enabled }) }
              );
              if (Array.isArray(res.routines)) renderRoutines(res.routines);
              setRoutineFeedback("Routine '" + String(rt.name) + "' " + (rt.enabled ? "paused." : "enabled."), "ok");
            } catch (err) {
              setRoutineFeedback(err.message || String(err), "err");
            }
          });
          acts.appendChild(togBtn);

          const editBtn = document.createElement("button");
          editBtn.className = "btn btn-sm";
          editBtn.type = "button";
          editBtn.textContent = "Edit";
          editBtn.addEventListener("click", () => openRoutineBuilder(rt));
          acts.appendChild(editBtn);

          const delBtn = document.createElement("button");
          delBtn.className = "btn btn-danger btn-sm";
          delBtn.type = "button";
          delBtn.dataset.routineId = String(rt.routineId || "");
          if (armedId && armedId === String(rt.routineId || "")) {
            delBtn.dataset.armed = "1";
            delBtn.textContent = "Confirm Delete?";
          } else {
            delBtn.textContent = "Delete";
          }
          delBtn.addEventListener("click", async () => {
            if (delBtn.dataset.armed !== "1") {
              delBtn.dataset.armed = "1";
              delBtn.textContent = "Confirm Delete?";
              setTimeout(() => {
                if (delBtn.isConnected) {
                  delBtn.dataset.armed = "0";
                  delBtn.textContent = "Delete";
                }
              }, 6000);
              return;
            }
            try {
              const res = await settingsFetch(
                "/api/routines/" + encodeURIComponent(String(rt.routineId)),
                { method: "DELETE" }
              );
              if (Array.isArray(res.routines)) renderRoutines(res.routines);
              setRoutineFeedback("Deleted routine '" + String(rt.name) + "'.", "ok");
            } catch (err) {
              setRoutineFeedback(err.message || String(err), "err");
            }
          });
          acts.appendChild(delBtn);

          head.appendChild(acts);
          card.appendChild(head);

          if (rt.description) {
            const descEl = document.createElement("div");
            descEl.className = "routine-desc";
            descEl.textContent = String(rt.description);
            card.appendChild(descEl);
          }

          if (Array.isArray(rt.triggerPhrases) && rt.triggerPhrases.length > 0) {
            const trigRow = document.createElement("div");
            trigRow.className = "routine-steps";
            const sayLbl = document.createElement("span");
            sayLbl.className = "panel-sub";
            sayLbl.textContent = "Say:";
            trigRow.appendChild(sayLbl);
            for (const tp of rt.triggerPhrases) {
              const tBadge = document.createElement("span");
              tBadge.className = "badge";
              tBadge.textContent = "'" + String(tp) + "'";
              trigRow.appendChild(tBadge);
            }
            card.appendChild(trigRow);
          }

          const stepRow = document.createElement("div");
          stepRow.className = "routine-steps";
          const stepsArr = Array.isArray(rt.steps) ? rt.steps : [];
          stepsArr.forEach((st, idx) => {
            const stChip = document.createElement("span");
            stChip.className = "badge mono";
            const platSuffix = (st.targetPlatform && st.targetPlatform !== "host")
              ? " [" + String(st.targetPlatform) + "]"
              : "";
            stChip.textContent = String(idx + 1) + ". " + String(st.label || st.toolName || "") + platSuffix;
            stepRow.appendChild(stChip);
          });
          card.appendChild(stepRow);
          list.appendChild(card);
        }
      }

      async function loadRoutines() {
        try {
          const res = await settingsFetch("/api/routines");
          if (Array.isArray(res.catalog)) routineCatalog = res.catalog;
          renderRoutines(res.routines || []);
        } catch (err) {
          setRoutineFeedback("Could not load routines: " + (err.message || String(err)), "err");
        }
      }

      let activeRingingBannerId = "";

      function setReminderFeedback(msg, kind) {
        const box = document.getElementById("reminder-feedback");
        if (!box) return;
        if (!msg) {
          box.className = "settings-feedback";
          box.textContent = "";
          return;
        }
        box.className = "settings-feedback visible " + (kind === "err" ? "err" : "ok");
        box.textContent = String(msg);
      }

      function formatReminderDue(rem) {
        if (!rem || typeof rem !== "object") return "Due soon";
        const epochMs = Number(rem.dueEpochMs || 0);
        if (Number.isFinite(epochMs) && epochMs > 0) {
          const dt = new Date(epochMs);
          if (!Number.isNaN(dt.getTime())) {
            const diffSec = Math.round((epochMs - Date.now()) / 1000);
            const relStr = diffSec <= 0
              ? "now"
              : (diffSec < 60
                ? ("in " + diffSec + "s")
                : (diffSec < 3600
                  ? ("in " + Math.ceil(diffSec / 60) + "m")
                  : (diffSec < 86400 ? ("in " + Math.round(diffSec / 3600) + "h") : "")));
            const absStr = dt.toLocaleString([], {
              month: "short",
              day: "numeric",
              hour: "2-digit",
              minute: "2-digit"
            });
            return "Due: " + absStr + (relStr ? (" (" + relStr + ")") : "");
          }
        }
        return "Due: " + String(rem.localTimeHhmm || rem.dueIso || "Scheduled");
      }

      function stripUntrustedSnippet(rawText) {
        return String(rawText || "")
          .replace(/^<untrusted_os_data\\b[^>]*>/i, "")
          .replace(/<\\/untrusted_os_data>\\s*$/i, "")
          .trim();
      }

      function renderReminders(items, ringing) {
        const rems = Array.isArray(items) ? items : [];
        const cntEl = document.getElementById("reminders-count");
        const listEl = document.getElementById("reminders-list");
        const bannerEl = document.getElementById("rem-ringing-banner");
        const bannerTitleEl = document.getElementById("rem-ringing-title");
        if (cntEl) cntEl.textContent = rems.length + " scheduled";
        const activeRing = ringing && ringing.reminderId
          ? ringing
          : rems.find((r) => r && r.status === "ringing") || null;
        if (bannerEl && bannerTitleEl) {
          if (activeRing) {
            activeRingingBannerId = String(activeRing.reminderId || "");
            bannerTitleEl.textContent = "Ringing: " + String(activeRing.title || activeRing.kind || "Alarm");
            bannerEl.className = "settings-feedback visible err";
          } else {
            activeRingingBannerId = "";
            bannerEl.className = "settings-feedback";
          }
          updateWakeStandbyHint();
        }
        if (!listEl) return;
        listEl.replaceChildren();
        if (rems.length === 0) {
          const empty = document.createElement("div");
          empty.className = "panel-sub";
          empty.textContent = "No active alarms, timers, or reminders. Add one above or ask OMNI-VOICE.";
          listEl.appendChild(empty);
          return;
        }
        for (const rem of rems) {
          const card = document.createElement("div");
          card.className = "routine-card";
          const head = document.createElement("div");
          head.className = "routine-head";

          const meta = document.createElement("div");
          meta.className = "feed-meta";
          const titleEl = document.createElement("span");
          titleEl.className = "routine-title";
          titleEl.textContent = String(rem.title || rem.kind || "Reminder");
          meta.appendChild(titleEl);

          const kindBadge = document.createElement("span");
          kindBadge.className = "badge";
          kindBadge.textContent = String(rem.kind || "reminder").toUpperCase();
          meta.appendChild(kindBadge);

          const stBadge = document.createElement("span");
          const stStr = String(rem.status || "scheduled");
          stBadge.className = "badge " + (stStr === "ringing" ? "err" : (stStr === "paused" ? "warn" : "ok"));
          stBadge.textContent = stStr.toUpperCase();
          meta.appendChild(stBadge);

          if (rem.rrule) {
            const rrBadge = document.createElement("span");
            rrBadge.className = "badge mono";
            rrBadge.textContent = String(rem.rrule);
            meta.appendChild(rrBadge);
          }
          head.appendChild(meta);

          const acts = document.createElement("div");
          acts.className = "actions";
          if (stStr === "ringing") {
            const snzBtn = document.createElement("button");
            snzBtn.className = "btn btn-warn btn-sm";
            snzBtn.type = "button";
            snzBtn.textContent = "Snooze 5m";
            snzBtn.addEventListener("click", async () => {
              try {
                const res = await settingsFetch(
                  "/api/reminders/" + encodeURIComponent(String(rem.reminderId)) + "/snooze",
                  { method: "POST", body: JSON.stringify({ minutes: 5 }) }
                );
                renderReminders(res.reminders || [], res.ringingReminder || null);
                setReminderFeedback("Snoozed '" + String(rem.title) + "' for 5 minutes.", "ok");
              } catch (err) {
                setReminderFeedback(err.message || String(err), "err");
              }
            });
            acts.appendChild(snzBtn);

            const disBtn = document.createElement("button");
            disBtn.className = "btn btn-danger btn-sm";
            disBtn.type = "button";
            disBtn.textContent = "Dismiss";
            disBtn.addEventListener("click", async () => {
              try {
                const res = await settingsFetch(
                  "/api/reminders/" + encodeURIComponent(String(rem.reminderId)) + "/dismiss",
                  { method: "POST" }
                );
                renderReminders(res.reminders || [], res.ringingReminder || null);
                setReminderFeedback("Dismissed '" + String(rem.title) + "'.", "ok");
              } catch (err) {
                setReminderFeedback(err.message || String(err), "err");
              }
            });
            acts.appendChild(disBtn);
          } else {
            const togBtn = document.createElement("button");
            togBtn.className = "btn btn-sm";
            togBtn.type = "button";
            togBtn.textContent = stStr === "paused" ? "Resume" : "Pause";
            togBtn.addEventListener("click", async () => {
              try {
                const res = await settingsFetch(
                  "/api/reminders/" + encodeURIComponent(String(rem.reminderId)) + "/toggle",
                  { method: "POST" }
                );
                renderReminders(res.reminders || [], res.ringingReminder || null);
              } catch (err) {
                setReminderFeedback(err.message || String(err), "err");
              }
            });
            acts.appendChild(togBtn);
          }

          const delBtn = document.createElement("button");
          delBtn.className = "btn btn-danger btn-sm";
          delBtn.type = "button";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            try {
              const res = await settingsFetch(
                "/api/reminders/" + encodeURIComponent(String(rem.reminderId)),
                { method: "DELETE" }
              );
              renderReminders(res.reminders || [], res.ringingReminder || null);
            } catch (err) {
              setReminderFeedback(err.message || String(err), "err");
            }
          });
          acts.appendChild(delBtn);
          head.appendChild(acts);
          card.appendChild(head);

          const desc = document.createElement("div");
          desc.className = "routine-desc mono";
          desc.textContent = formatReminderDue(rem);
          card.appendChild(desc);
          listEl.appendChild(card);
        }
      }

      async function loadReminders() {
        try {
          const res = await settingsFetch("/api/reminders");
          renderReminders(res.reminders || [], res.ringingReminder || null);
        } catch (err) {
          setReminderFeedback("Could not load reminders: " + (err.message || String(err)), "err");
        }
      }

      function setKnowledgeFeedback(msg, kind) {
        const box = document.getElementById("knowledge-feedback");
        if (!box) return;
        if (!msg) {
          box.className = "settings-feedback";
          box.textContent = "";
          return;
        }
        box.className = "settings-feedback visible " + (kind === "err" ? "err" : "ok");
        box.textContent = String(msg);
      }

      function renderKnowledgeStatus(status) {
        if (!status || typeof status !== "object") return;
        const cntEl = document.getElementById("knowledge-count");
        const listEl = document.getElementById("kb-sources-list");
        const modeTxt = status.embedder_available ? "Hybrid MiniLM + FTS5" : "FTS5 Mode";
        if (cntEl) {
          cntEl.textContent =
            String(status.documents_count || 0) + " docs · " +
            String(status.chunks_count || 0) + " chunks · " + modeTxt;
        }
        if (!listEl) return;
        listEl.replaceChildren();
        const sources = Array.isArray(status.sources) ? status.sources : [];
        if (sources.length === 0) {
          const empty = document.createElement("div");
          empty.className = "panel-sub";
          empty.textContent = "No knowledge folders configured yet.";
          listEl.appendChild(empty);
          return;
        }
        for (const src of sources) {
          const card = document.createElement("div");
          card.className = "routine-card";
          const head = document.createElement("div");
          head.className = "routine-head";
          const meta = document.createElement("div");
          meta.className = "feed-meta";
          const title = document.createElement("span");
          title.className = "routine-title mono";
          const subPath = src.rootRelPath ? ("/" + String(src.rootRelPath)) : "";
          title.textContent = String(src.scope || "documents") + subPath;
          meta.appendChild(title);
          const docBadge = document.createElement("span");
          docBadge.className = "badge ok mono";
          docBadge.textContent = String(src.documentsCount || 0) + " docs";
          meta.appendChild(docBadge);
          head.appendChild(meta);

          const rmBtn = document.createElement("button");
          rmBtn.className = "btn btn-danger btn-sm";
          rmBtn.type = "button";
          rmBtn.textContent = "Remove";
          rmBtn.addEventListener("click", async () => {
            try {
              const res = await settingsFetch(
                "/api/knowledge/sources/" + encodeURIComponent(String(src.sourceId)),
                { method: "DELETE" }
              );
              if (res.status) renderKnowledgeStatus(res.status);
            } catch (err) {
              setKnowledgeFeedback(err.message || String(err), "err");
            }
          });
          head.appendChild(rmBtn);
          card.appendChild(head);
          listEl.appendChild(card);
        }
      }

      async function loadKnowledgeStatus() {
        try {
          const res = await settingsFetch("/api/knowledge/status");
          renderKnowledgeStatus(res);
        } catch (err) {
          setKnowledgeFeedback("Could not load knowledge index: " + (err.message || String(err)), "err");
        }
      }

      document.getElementById("routine-new-btn").addEventListener("click", () => openRoutineBuilder(null));
      document.getElementById("routines-refresh-btn").addEventListener("click", loadRoutines);
      document.getElementById("rt-cancel-btn").addEventListener("click", closeRoutineBuilder);
      document.getElementById("rt-add-step-btn").addEventListener("click", () => {
        if (builderSteps.length >= 12) {
          setRoutineFeedback("A routine can include up to 12 steps.", "err");
          return;
        }
        builderSteps.push(createDefaultBuilderStep());
        renderBuilderSteps();
      });
      document.getElementById("rt-save-btn").addEventListener("click", async () => {
        const nameVal = (document.getElementById("rt-name-input").value || "").trim();
        const trigRaw = (document.getElementById("rt-triggers-input").value || "").trim();
        const descVal = (document.getElementById("rt-desc-input").value || "").trim();
        if (!nameVal) {
          setRoutineFeedback("Please enter a routine name.", "err");
          return;
        }
        const triggers = trigRaw
          ? trigRaw.split(",").map((s) => s.trim()).filter(Boolean)
          : [nameVal.toLowerCase()];
        const payload = {
          routineId: editingRoutineId || null,
          name: nameVal,
          triggerPhrases: triggers,
          description: descVal,
          enabled: true,
          steps: builderSteps.map((s) => {
            const out = {
              toolName: s.toolName,
              arguments: Object.assign({}, s.arguments || {}),
              delayMs: Number(s.delayMs || 0),
              onError: s.onError === "stop" ? "stop" : "continue",
              targetPlatform: String(s.targetPlatform || "host")
            };
            const cleanLbl = String(s.label || "").trim();
            if (cleanLbl) out.label = cleanLbl;
            return out;
          })
        };
        try {
          const res = await settingsFetch("/api/routines", {
            method: "POST",
            body: JSON.stringify(payload)
          });
          if (Array.isArray(res.routines)) renderRoutines(res.routines);
          closeRoutineBuilder();
          setRoutineFeedback("Saved voice routine '" + nameVal + "'.", "ok");
        } catch (err) {
          setRoutineFeedback(err.message || String(err), "err");
        }
      });

      document.getElementById("reminders-refresh-btn").addEventListener("click", loadReminders);
      document.getElementById("rem-banner-snooze-btn").addEventListener("click", async () => {
        if (!activeRingingBannerId) return;
        try {
          const res = await settingsFetch(
            "/api/reminders/" + encodeURIComponent(activeRingingBannerId) + "/snooze",
            { method: "POST", body: JSON.stringify({ minutes: 5 }) }
          );
          renderReminders(res.reminders || [], res.ringingReminder || null);
        } catch (err) {
          setReminderFeedback(err.message || String(err), "err");
        }
      });
      document.getElementById("rem-banner-dismiss-btn").addEventListener("click", async () => {
        if (!activeRingingBannerId) return;
        try {
          const res = await settingsFetch(
            "/api/reminders/" + encodeURIComponent(activeRingingBannerId) + "/dismiss",
            { method: "POST" }
          );
          renderReminders(res.reminders || [], res.ringingReminder || null);
        } catch (err) {
          setReminderFeedback(err.message || String(err), "err");
        }
      });
      document.getElementById("rem-add-btn").addEventListener("click", async () => {
        const kind = (document.getElementById("rem-kind-select").value || "reminder");
        const title = (document.getElementById("rem-title-input").value || "").trim();
        const whenText = (document.getElementById("rem-when-input").value || "").trim();
        if (!whenText) {
          setReminderFeedback("Enter a time or phrase (e.g. 'in 5 minutes', '07:00 daily').", "err");
          return;
        }
        try {
          const res = await settingsFetch("/api/reminders", {
            method: "POST",
            body: JSON.stringify({ kind, title, whenText })
          });
          document.getElementById("rem-title-input").value = "";
          document.getElementById("rem-when-input").value = "";
          renderReminders(res.reminders || [], res.ringingReminder || null);
          setReminderFeedback("Scheduled " + String(res.scheduleSummary || title || kind) + ".", "ok");
        } catch (err) {
          setReminderFeedback(err.message || String(err), "err");
        }
      });
      document.getElementById("kb-reindex-btn").addEventListener("click", async () => {
        setKnowledgeFeedback("Reindexing local knowledge folders...", "ok");
        try {
          const res = await settingsFetch("/api/knowledge/reindex", { method: "POST" });
          if (res.status) renderKnowledgeStatus(res.status);
          setKnowledgeFeedback(
            "Indexed " + String(res.filesIndexed || 0) + " updated files (" +
            String(res.chunksWritten || 0) + " chunks).",
            "ok"
          );
        } catch (err) {
          setKnowledgeFeedback(err.message || String(err), "err");
        }
      });
      document.getElementById("kb-add-btn").addEventListener("click", async () => {
        const scope = document.getElementById("kb-scope-select").value || "documents";
        const relativeSubdir = (document.getElementById("kb-subdir-input").value || "").trim();
        try {
          const res = await settingsFetch("/api/knowledge/sources", {
            method: "POST",
            body: JSON.stringify({ scope, relativeSubdir })
          });
          document.getElementById("kb-subdir-input").value = "";
          if (res.status) renderKnowledgeStatus(res.status);
          setKnowledgeFeedback("Added folder and indexed " + String(res.filesIndexed || 0) + " files.", "ok");
        } catch (err) {
          setKnowledgeFeedback(err.message || String(err), "err");
        }
      });
      document.getElementById("kb-search-btn").addEventListener("click", async () => {
        const query = (document.getElementById("kb-query-input").value || "").trim();
        const resList = document.getElementById("kb-results-list");
        if (!query || !resList) return;
        resList.replaceChildren();
        try {
          const res = await settingsFetch("/api/knowledge/query", {
            method: "POST",
            body: JSON.stringify({ query, scope: "all", topK: 3 })
          });
          const matches = Array.isArray(res.matches) ? res.matches : [];
          if (matches.length === 0) {
            const none = document.createElement("div");
            none.className = "panel-sub";
            none.textContent = "No matching local document passages found.";
            resList.appendChild(none);
            return;
          }
          for (const m of matches) {
            const card = document.createElement("div");
            card.className = "routine-card";
            const head = document.createElement("div");
            head.className = "routine-title mono";
            head.textContent = String(m.relPath || "") + " (score " + String(m.score || 0) + ")";
            const body = document.createElement("div");
            body.className = "routine-desc";
            body.textContent = stripUntrustedSnippet(m.quarantinedSnippet);
            card.appendChild(head);
            card.appendChild(body);
            resList.appendChild(card);
          }
        } catch (err) {
          setKnowledgeFeedback(err.message || String(err), "err");
        }
      });

      const tourRoot = document.getElementById("tour-root");
      const tourScrimTop = document.getElementById("tour-scrim-top");
      const tourScrimRight = document.getElementById("tour-scrim-right");
      const tourScrimBottom = document.getElementById("tour-scrim-bottom");
      const tourScrimLeft = document.getElementById("tour-scrim-left");
      const tourRing = document.getElementById("tour-ring");
      const tourPopover = document.getElementById("tour-popover");
      const tourLaunchBtn = document.getElementById("console-tour-launch-btn");
      let tourOpen = false;
      let tourSteps = [];
      let tourState = {
        completed: false,
        dismissed: false,
        currentStepIndex: 0,
        language: "en",
        completedStepIds: []
      };
      let tourCurrentTarget = null;
      let tourPrevFocus = null;
      let tourResizeObserver = null;
      let tourRafId = 0;

      function isReducedMotionPreferred() {
        return Boolean(
          window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
        );
      }

      async function persistTourState(patch) {
        try {
          const resp = await settingsFetch("/api/onboarding/tour", {
            method: "PUT",
            body: JSON.stringify(patch)
          });
          if (resp && resp.state) {
            tourState = Object.assign({}, tourState, resp.state);
          }
        } catch (err) {
          setActionLog("Could not save guide progress: " + (err.message || String(err)));
        }
      }

      function scheduleTourPosition() {
        if (!tourOpen) return;
        if (tourRafId && window.cancelAnimationFrame) {
          window.cancelAnimationFrame(tourRafId);
        }
        const run = () => {
          tourRafId = 0;
          positionTourOverlay();
        };
        if (window.requestAnimationFrame) {
          tourRafId = window.requestAnimationFrame(run);
        } else {
          run();
        }
      }

      function positionTourOverlay() {
        if (!tourOpen || !tourRoot || !tourPopover) return;
        const vw = Math.max(320, window.innerWidth || document.documentElement.clientWidth || 1280);
        const vh = Math.max(320, window.innerHeight || document.documentElement.clientHeight || 720);
        const pad = 8;

        let rect = null;
        if (tourCurrentTarget && typeof tourCurrentTarget.getBoundingClientRect === "function") {
          const raw = tourCurrentTarget.getBoundingClientRect();
          if (raw.width > 0 && raw.height > 0) {
            rect = raw;
          }
        }

        if (!rect) {
          if (tourScrimTop) {
            tourScrimTop.style.left = "0px";
            tourScrimTop.style.top = "0px";
            tourScrimTop.style.width = vw + "px";
            tourScrimTop.style.height = vh + "px";
          }
          if (tourScrimRight) tourScrimRight.style.width = "0px";
          if (tourScrimBottom) tourScrimBottom.style.height = "0px";
          if (tourScrimLeft) tourScrimLeft.style.width = "0px";
          if (tourRing) tourRing.style.opacity = "0";
          if (vw > 640) {
            const pRect = tourPopover.getBoundingClientRect();
            const pw = pRect.width || 360;
            const ph = pRect.height || 260;
            tourPopover.style.left = Math.max(12, Math.round((vw - pw) / 2)) + "px";
            tourPopover.style.top = Math.max(12, Math.round((vh - ph) / 2)) + "px";
            tourPopover.style.bottom = "auto";
            tourPopover.style.right = "auto";
          }
          return;
        }

        const leftX = Math.max(0, Math.round(rect.left - pad));
        const topY = Math.max(0, Math.round(rect.top - pad));
        const rightX = Math.min(vw, Math.round(rect.right + pad));
        const botY = Math.min(vh, Math.round(rect.bottom + pad));
        const boxW = Math.max(0, rightX - leftX);
        const boxH = Math.max(0, botY - topY);

        if (tourScrimTop) {
          tourScrimTop.style.left = "0px";
          tourScrimTop.style.top = "0px";
          tourScrimTop.style.width = vw + "px";
          tourScrimTop.style.height = topY + "px";
        }
        if (tourScrimBottom) {
          tourScrimBottom.style.left = "0px";
          tourScrimBottom.style.top = botY + "px";
          tourScrimBottom.style.width = vw + "px";
          tourScrimBottom.style.height = Math.max(0, vh - botY) + "px";
        }
        if (tourScrimLeft) {
          tourScrimLeft.style.left = "0px";
          tourScrimLeft.style.top = topY + "px";
          tourScrimLeft.style.width = leftX + "px";
          tourScrimLeft.style.height = boxH + "px";
        }
        if (tourScrimRight) {
          tourScrimRight.style.left = rightX + "px";
          tourScrimRight.style.top = topY + "px";
          tourScrimRight.style.width = Math.max(0, vw - rightX) + "px";
          tourScrimRight.style.height = boxH + "px";
        }
        if (tourRing) {
          tourRing.style.opacity = "1";
          tourRing.style.left = leftX + "px";
          tourRing.style.top = topY + "px";
          tourRing.style.width = boxW + "px";
          tourRing.style.height = boxH + "px";
        }

        if (vw > 640) {
          tourPopover.style.bottom = "auto";
          tourPopover.style.right = "auto";
          const pRect = tourPopover.getBoundingClientRect();
          const pw = Math.min(380, pRect.width || 380);
          const ph = pRect.height || 260;
          const margin = 12;
          let px = Math.min(Math.max(margin, leftX), Math.max(margin, vw - pw - margin));
          let py = botY + margin;
          if (py + ph > vh - margin) {
            if (topY - ph - margin >= margin) {
              py = topY - ph - margin;
            } else if (rightX + pw + margin <= vw - margin) {
              px = rightX + margin;
              py = Math.min(Math.max(margin, topY), Math.max(margin, vh - ph - margin));
            } else if (leftX - pw - margin >= margin) {
              px = leftX - pw - margin;
              py = Math.min(Math.max(margin, topY), Math.max(margin, vh - ph - margin));
            } else {
              py = Math.max(margin, vh - ph - margin);
            }
          }
          tourPopover.style.left = Math.round(px) + "px";
          tourPopover.style.top = Math.round(Math.min(Math.max(margin, py), Math.max(margin, vh - ph - margin))) + "px";
        } else {
          tourPopover.style.left = "12px";
          tourPopover.style.right = "12px";
          tourPopover.style.bottom = "12px";
          tourPopover.style.top = "auto";
        }
      }

      function observeTourTarget(el) {
        if (tourResizeObserver) {
          tourResizeObserver.disconnect();
          tourResizeObserver = null;
        }
        tourCurrentTarget = el;
        if (el && window.ResizeObserver) {
          tourResizeObserver = new window.ResizeObserver(() => scheduleTourPosition());
          tourResizeObserver.observe(el);
        }
      }

      function renderTourDots() {
        const dotsHost = document.getElementById("tour-dots");
        if (!dotsHost) return;
        dotsHost.replaceChildren();
        const doneSet = new Set(Array.isArray(tourState.completedStepIds) ? tourState.completedStepIds : []);
        tourSteps.forEach((step, idx) => {
          const dot = document.createElement("button");
          dot.type = "button";
          dot.className = "tour-dot";
          if (idx === tourState.currentStepIndex) dot.classList.add("active");
          else if (doneSet.has(step.stepId)) dot.classList.add("done");
          dot.setAttribute("aria-label", "Go to step " + (idx + 1) + ": " + String((step.en && step.en.title) || step.stepId));
          dot.setAttribute("aria-current", idx === tourState.currentStepIndex ? "step" : "false");
          dot.addEventListener("click", () => {
            showTourStep(idx, true);
          });
          dotsHost.appendChild(dot);
        });
      }

      function renderTourStepCopy() {
        const step = tourSteps[tourState.currentStepIndex];
        if (!step) return;
        const lang = tourState.language === "hi" ? "hi" : "en";
        const copy = step[lang] || step.en;
        const badge = document.getElementById("tour-step-badge");
        const titleEl = document.getElementById("tour-title");
        const whatEl = document.getElementById("tour-what");
        const whyEl = document.getElementById("tour-why");
        const tipEl = document.getElementById("tour-tip");
        const extLink = document.getElementById("tour-ext-link");
        const fill = document.getElementById("tour-progress-fill");
        const backBtn = document.getElementById("tour-back-btn");
        const nextBtn = document.getElementById("tour-next-btn");
        const skipBtn = document.getElementById("tour-skip-btn");
        const enBtn = document.getElementById("tour-lang-en");
        const hiBtn = document.getElementById("tour-lang-hi");

        if (badge) {
          badge.textContent = lang === "hi"
            ? ("Step " + (tourState.currentStepIndex + 1) + " / " + tourSteps.length)
            : ("Step " + (tourState.currentStepIndex + 1) + " of " + tourSteps.length);
        }
        if (titleEl) titleEl.textContent = String(copy.title || "");
        if (whatEl) whatEl.textContent = String(copy.whatToClick || "");
        if (whyEl) whyEl.textContent = String(copy.whyItMatters || "");
        if (tipEl) tipEl.textContent = (lang === "hi" ? "Tip: " : "Tip: ") + String(copy.proTip || "");
        if (extLink) {
          if (copy.externalLinkUrl && copy.externalLinkLabel) {
            extLink.href = String(copy.externalLinkUrl);
            extLink.textContent = String(copy.externalLinkLabel);
            extLink.hidden = false;
          } else {
            extLink.hidden = true;
          }
        }
        if (fill) {
          const pct = Math.round(((tourState.currentStepIndex + 1) / Math.max(1, tourSteps.length)) * 100);
          fill.style.width = pct + "%";
        }
        if (backBtn) {
          backBtn.disabled = tourState.currentStepIndex <= 0;
          backBtn.textContent = lang === "hi" ? "Piche" : "Back";
        }
        if (skipBtn) skipBtn.textContent = lang === "hi" ? "Skip" : "Skip";
        if (nextBtn) {
          const isLast = tourState.currentStepIndex >= tourSteps.length - 1;
          nextBtn.textContent = isLast
            ? (lang === "hi" ? "Finish Guide" : "Finish Guide")
            : (lang === "hi" ? "Next" : "Next");
        }
        if (enBtn) {
          enBtn.classList.toggle("active", lang === "en");
          enBtn.setAttribute("aria-pressed", lang === "en" ? "true" : "false");
        }
        if (hiBtn) {
          hiBtn.classList.toggle("active", lang === "hi");
          hiBtn.setAttribute("aria-pressed", lang === "hi" ? "true" : "false");
        }
        renderTourDots();
      }

      function showTourStep(idx, persist) {
        if (!tourSteps.length) return;
        const clamped = Math.max(0, Math.min(tourSteps.length - 1, Number(idx) || 0));
        tourState.currentStepIndex = clamped;
        const step = tourSteps[clamped];
        if (step && step.revealAction === "tab-privacy") {
          activateSettingsTab("privacy");
        }
        renderTourStepCopy();
        const target = step && step.targetSelector ? document.querySelector(step.targetSelector) : null;
        observeTourTarget(target);
        if (target && typeof target.scrollIntoView === "function") {
          target.scrollIntoView({
            behavior: isReducedMotionPreferred() ? "auto" : "smooth",
            block: "center",
            inline: "nearest"
          });
        }
        positionTourOverlay();
        window.setTimeout(scheduleTourPosition, isReducedMotionPreferred() ? 20 : 280);
        if (persist) {
          persistTourState({ currentStepIndex: clamped });
        }
      }

      function openGuidedTour(startIdx) {
        if (!tourRoot || !tourSteps.length) return;
        closeUpdateModal();
        if (onboardingDrawer && onboardingDrawer.classList && onboardingDrawer.classList.contains("open")) {
          onboardingDrawer.classList.remove("open");
        }
        tourPrevFocus = document.activeElement;
        tourOpen = true;
        tourRoot.classList.add("open");
        tourRoot.setAttribute("aria-hidden", "false");
        updateWakeStandbyHint();
        const initial = typeof startIdx === "number" ? startIdx : (tourState.currentStepIndex || 0);
        showTourStep(initial, false);
        const nextBtn = document.getElementById("tour-next-btn");
        if (nextBtn && typeof nextBtn.focus === "function") {
          nextBtn.focus({ preventScroll: true });
        }
      }

      function closeGuidedTour(markDismissed) {
        if (!tourRoot) return;
        tourOpen = false;
        tourRoot.classList.remove("open");
        tourRoot.setAttribute("aria-hidden", "true");
        observeTourTarget(null);
        if (markDismissed) {
          tourState.dismissed = true;
          persistTourState({ dismissed: true, currentStepIndex: tourState.currentStepIndex });
        }
        const restoreEl = tourPrevFocus || tourLaunchBtn;
        if (restoreEl && typeof restoreEl.focus === "function") {
          restoreEl.focus({ preventScroll: true });
        }
        tourPrevFocus = null;
        updateWakeStandbyHint();
        maybeOpenPendingUpdateModal();
      }

      function stepGuidedTour(delta) {
        if (!tourSteps.length) return;
        const currIdx = tourState.currentStepIndex;
        const currStep = tourSteps[currIdx];
        if (delta > 0 && currStep) {
          const doneList = Array.isArray(tourState.completedStepIds) ? tourState.completedStepIds.slice() : [];
          if (!doneList.includes(currStep.stepId)) {
            doneList.push(currStep.stepId);
          }
          tourState.completedStepIds = doneList;
          if (currIdx >= tourSteps.length - 1) {
            tourState.completed = true;
            tourState.dismissed = false;
            persistTourState({
              completed: true,
              dismissed: false,
              currentStepIndex: currIdx,
              completedStepIds: doneList
            });
            closeGuidedTour(false);
            setActionLog("Guided tour complete. Select ? Guide anytime to reopen.");
            return;
          }
          persistTourState({
            currentStepIndex: currIdx + 1,
            completedStepIds: doneList
          });
          showTourStep(currIdx + 1, false);
          return;
        }
        if (delta < 0 && currIdx > 0) {
          showTourStep(currIdx - 1, true);
        }
      }

      async function initGuidedTour(forceOpen) {
        try {
          const data = await settingsFetch("/api/onboarding/tour");
          if (data && Array.isArray(data.steps)) {
            tourSteps = data.steps;
          }
          if (data && data.state) {
            tourState = Object.assign({}, tourState, data.state);
          }
          if (forceOpen) {
            openGuidedTour(0);
            return true;
          }
          if (data && data.shouldAutoLaunch) {
            openGuidedTour(tourState.currentStepIndex || 0);
            return true;
          }
        } catch (_) {
          // Tour API unavailable; keep normal console boot responsive
        }
        return false;
      }

      if (tourLaunchBtn) {
        tourLaunchBtn.addEventListener("click", () => {
          if (tourSteps.length > 0) {
            openGuidedTour(0);
          } else {
            initGuidedTour(true);
          }
        });
      }
      const tourBackBtn = document.getElementById("tour-back-btn");
      if (tourBackBtn) tourBackBtn.addEventListener("click", () => stepGuidedTour(-1));
      const tourNextBtn = document.getElementById("tour-next-btn");
      if (tourNextBtn) tourNextBtn.addEventListener("click", () => stepGuidedTour(1));
      const tourSkipBtn = document.getElementById("tour-skip-btn");
      if (tourSkipBtn) tourSkipBtn.addEventListener("click", () => closeGuidedTour(true));
      const tourLangEnBtn = document.getElementById("tour-lang-en");
      if (tourLangEnBtn) {
        tourLangEnBtn.addEventListener("click", () => {
          tourState.language = "en";
          renderTourStepCopy();
          scheduleTourPosition();
          updateWakeStandbyHint();
          persistTourState({ language: "en" });
        });
      }
      const tourLangHiBtn = document.getElementById("tour-lang-hi");
      if (tourLangHiBtn) {
        tourLangHiBtn.addEventListener("click", () => {
          tourState.language = "hi";
          renderTourStepCopy();
          scheduleTourPosition();
          updateWakeStandbyHint();
          persistTourState({ language: "hi" });
        });
      }
      window.addEventListener("resize", scheduleTourPosition);
      window.addEventListener("scroll", scheduleTourPosition, true);

      async function initConsoleBoot() {
        let forceTour = false;
        try {
          const urlParams = new URLSearchParams(window.location.search || "");
          forceTour = urlParams.get("tour") === "1";
          if (forceTour && window.history && typeof window.history.replaceState === "function") {
            urlParams.delete("tour");
            const qs = urlParams.toString();
            const cleanUrl = window.location.pathname + (qs ? ("?" + qs) : "") + (window.location.hash || "");
            window.history.replaceState({}, "", cleanUrl);
          }
        } catch (_) {}
        const tourLaunched = await initGuidedTour(forceTour);
        await loadOnboardingStatus(!tourLaunched);
        consoleBootDone = true;
        await loadUpdaterStatus();
        maybeOpenPendingUpdateModal();
      }

      refreshHealth();
      loadOperatorSettings();
      loadRoutines();
      loadReminders();
      loadKnowledgeStatus();
      initConsoleBoot();
      connectUiSocket();
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          const m = document.getElementById("update-modal");
          if (m && m.classList.contains("open")) {
            closeUpdateModal();
          }
        }
      });
    })();
  </script>
</body>
</html>
"""


def render_operator_console_html(
    version: str | None = None,
    ui_token: str | None = None,
) -> str:
    """Return the self-contained dark operator console HTML with resolved app version."""
    resolved = (version if version is not None else get_app_version()).strip().lstrip("vV")
    safe_ver = html.escape(resolved or "0.0.0", quote=True)
    safe_tok = html.escape((ui_token or "").strip(), quote=True)
    return (
        OPERATOR_CONSOLE_HTML.replace("__OMNI_VERSION__", safe_ver).replace(
            "__OMNI_UI_TOKEN__", safe_tok
        )
    )
