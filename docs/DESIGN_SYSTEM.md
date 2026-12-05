# OMNI-VOICE Design System & Spatial Architecture Specification (`v2.5.0`)

**Design Philosophy:** **Spatial Dark Glassmorphism Mission Control** — weightless layered translucent surfaces anchored over an obsidian telemetry canvas (`#080C14`), pairing calm scannability for voice/latency streams with strict offline-first operation and WCAG 2.1/2.2 AA/AAA accessibility parity across **Web Operator Console** ([`console.py`](../core-hub/core_hub/console.py)), **Dynamic Island Floating HUD** ([`hud.py`](../core-hub/core_hub/hud.py), [`floating_hud.py`](../scripts/floating_hud.py)), and **Android 14+ Companion Spoke** ([`themes.xml`](../mcp-adapters/android/app/src/main/res/values/themes.xml), [`colors.xml`](../mcp-adapters/android/app/src/main/res/values/colors.xml), [`MainActivity.kt`](../mcp-adapters/android/app/src/main/kotlin/com/omnivoice/spoke/MainActivity.kt)).

---

## 1. Design Dials & Architectural Constraints

| Parameter | Setting | Rationale |
| :--- | :--- | :--- |
| **Visual Style** | Spatial Glassmorphism (`blur(12px) saturate(135%)`) | Separates foreground control surfaces, transient Tier-2 alerts, and background telemetry without harsh borders. |
| **Pattern** | Real-Time Operations Mission Control | Highlights live connection state, audio loop FSM, API pool health, and actionable confirmation gates. |
| **Design Variance** | `7 / 10` (Balanced / Modern) | Structured sticky sidebar + asymmetric split streams (`1.25fr / 1fr`) + 4-up telemetry stat cards. |
| **Motion Intensity** | `6 / 10` (Restrained Composited Motion) | GPU-only `transform` + `opacity` transitions (`140–320ms`), real-time RMS acoustic orb scaling, instant snap under `prefers-reduced-motion`. |
| **Visual Density** | `6 / 10` (Standard Scannable Telemetry) | `16px–20px` card padding, generous `16px` grid gutters, `>= 44px` coarse/mobile touch targets. |
| **Offline-First Rule** | Zero External CDNs | Zero remote font fetches, GSAP CDNs, or external icon sheets; renders cleanly on air-gapped `127.0.0.1:8765` and Android offline LANs. |
| **XSS / CSP Parity** | Zero `innerHTML` | All dynamic Web DOM nodes constructed via `document.createElement` + `textContent`. |

---

## 2. Three-Tier Color Token Catalog

### 2.1 Primitive Palette

| Token | Hex / Value | Usage |
| :--- | :--- | :--- |
| `obsidian-950` | `#080C14` | Primary spatial void canvas behind floating glass shells |
| `obsidian-900` | `#0D0F12` | Deep inset input wells, transcript feed background, legacy dark floor |
| `slate-850` | `#121826` | Primary glass card base |
| `slate-800` | `#192234` | Elevated glass surface (`--surface-raised`, active FSM node, hover panel) |
| `sky-400` | `#38BDF8` | Primary brand accent, focus ring, headphone routing prompt, RMS gauge |
| `sky-300` | `#7DD3FC` | High-Contrast mode accent focus ring |
| `indigo-500` | `#6366F1` | Secondary radial atmospheric light source (alpha `<= 0.09`, background only) |
| `emerald-400` | `#34D399` | Healthy status (`--ok`), active listening pill, hot speech RMS bar |
| `amber-400` | `#FBBF24` | Degraded / Tier-2 cryptographic challenge banner (`--warn`) |
| `rose-400` | `#F87171` | Blocked / destructive / WebSocket auth rejection (`--err`) |
| `slate-50` | `#F8FAFC` | Crisp headline & primary body text |
| `slate-300` | `#CBD5E1` | Secondary descriptions & labels |
| `slate-400-aa` | `#9AA3B2` | Muted metadata & timestamps (calibrated for `>= 4.5:1` on all dark surfaces) |

### 2.2 Semantic Tokens (Web CSS Custom Properties vs Android Material 3)

| Semantic Role | Web Default (`:root`) | Web High Contrast (`[data-high-contrast="true"]`) | Android Resource (`colors.xml`) |
| :--- | :--- | :--- | :--- |
| Canvas Background | `--bg: #080c14` | `--bg: #000000` | `omni_bg_obsidian` (`#080C14`) |
| Glass Surface | `--surface: #121826` (`--glass-bg: rgba(18, 25, 40, 0.80)`) | `--surface: #0a0c10` (opaque flat) | `omni_surface_glass` (`#121826`) |
| Raised Glass Surface | `--surface-raised: #192234` | `--surface-raised: #141820` | `omni_surface_raised` (`#192234`) |
| Subtle Specular Border | `--border: rgba(148, 163, 184, 0.16)` | `--border: rgba(255, 255, 255, 0.45)` | `omni_border_subtle` (`#2994A3B8`) |
| Elevated Border | `--border-strong: rgba(56, 189, 248, 0.34)` | `--border-strong: rgba(255, 255, 255, 0.85)` | `omni_border_strong` (`#5738BDF8`) |
| Top Specular Rim Light | `--rim-light: rgba(255, 255, 255, 0.11)` | `transparent` | `omni_border_specular` (`#1CFFFFFF`) |
| Text Primary | `--text-primary: #f8fafc` | `--text-primary: #ffffff` | `omni_text_primary` (`#F8FAFC`) |
| Text Secondary | `--text-secondary: #cbd5e1` | `--text-secondary: #e2e8f0` | `omni_text_secondary` (`#CBD5E1`) |
| Text Muted (`>= 4.5:1`) | `--text-muted: #9aa3b2` | `--text-muted: #cbd5e1` | `omni_text_muted` (`#9AA3B2`) |
| Primary CTA Fill / Ink | `--btn-bg: #f8fafc` / `--btn-text: #080c14` | `--btn-bg: #ffffff` / `--btn-text: #000000` | `omni_accent_sky` / `omni_bg_obsidian` |
| Interactive Focus Ring | `2px solid var(--accent)`, `offset: 2px` | `3px solid #7dd3fc`, `offset: 2px` | Ripple + M3 stroke highlight |

---

## 3. Elevation, Spatial Depth & Glassmorphism Scale

| Level | Component | Backdrop / Fill | Rim & Shadow Treatment |
| :--- | :--- | :--- | :--- |
| **Z0 (Canvas)** | Body / Root Scroll | Obsidian `#080C14` + static radial cyan/indigo ambient mist (`pointer-events: none`) | Stripped cleanly in `data-high-contrast="true"` |
| **Z1 (Chrome)** | Sidebar Rail & Topbar | `rgba(14, 19, 30, 0.82)` + `blur(14px)` | `1px` specular divider, `scroll-padding-top: 96px` so focused controls never hide |
| **Z2 (Surface)** | Panels & Stat Cards | `rgba(18, 25, 40, 0.80)` + `blur(12px) saturate(135%)` | `inset 0 1px 0 var(--rim-light)`, `0 18px 40px -24px rgba(0,0,0,0.82)` |
| **Z3 (Urgent)** | Tier-2 & Headphone Banners | Amber `#22190D` (`0.55` border) / Sky `#0E1A2B` (`0.55` border) | High-salience alert container, countdown badge with `tabular-nums` |
| **Z4 (Modal)** | Onboarding & QR Modals | Scrim `rgba(4, 7, 13, 0.82)` + `blur(8px)`, Modal `blur(16px)` | `max-height: 92vh`, focus-trapped, Esc dismissal, restored focus on close |

---

## 4. Typography, Scaling & Touch Targets

- **Web Font Stack (100% Local):**
  - UI Sans: `"Segoe UI Variable Text", "Inter", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`
  - Monospace Telemetry: `"Cascadia Code", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` with `font-variant-numeric: tabular-nums` on every counter, latency ms figure, and countdown timer.
- **Dynamic Accessibility Scaling:**
  - Root base: `calc(14px * var(--font-scale, 1))`, driven cleanly by SQLite-persisted `100%`, `115%`, and `130%` presets (`1.0`, `1.15`, `1.3`).
- **Responsive Breakpoints & Minimum Targets:**
  - Desktop wide: `1440px` (`256px` sticky glass sidebar + fluid `1fr` workspace grid, 4-column stat cards, `1.25fr / 1fr` split feeds).
  - Tablet / compact: `<= 1080px` (`2x2` stat grid), `<= 900px` (top nav collapses cleanly above main column, all controls enforce `min-height: 44px`).
  - Mobile / Android compact: `<= 640px` (compact `16px 14px` gutter, `390px` zero horizontal overflow), Android buttons & switches enforce `minHeight = 48dp`.

---

## 5. Motion & Reduced-Motion Safety Rules

1. **Composited Properties Only:** Hover lifts (`translateY(-2px)`), modal entrances (`translateY(10px) scale(0.985)`), staggered initial card entrances (`animation-delay: 0..160ms`), and the Voice Telemetry Harmonic Orb (`scale`/`opacity`) strictly animate `transform` and `opacity`. Zero continuous `box-shadow` or `filter` pulse loops.
2. **Real Telemetry Binding:** The acoustic ring responds directly to WebSocket RMS amplitude and FSM state (`IDLE_WAKEWORD`, `LISTENING`, `STREAMING_AUDIO`, `MODEL_SPEAKING`, `BARGE_IN_FLUSH`, `ASYNC_TOOL_RUNNING`, `FOLLOWUP_WINDOW`) — never faked when disconnected.
3. **Reduced-Motion & Accessibility Overrides:**
   - Web `@media (prefers-reduced-motion: reduce)` AND `html[data-high-contrast="true"]` disable entrance keyframe delays and clamp transitions to `0.01ms`, rendering the crisp static final layout immediately.
   - Android `MainActivity` inspects `Settings.Global.ANIMATOR_DURATION_SCALE` before playing the `220ms` card reveal fade/translation.

---

## 6. Vector Iconography & WCAG Contrast Matrix

- **Icon Standard:** Crisp inline monochrome `<svg viewBox="0 0 24 24">` (`stroke="currentColor"`, `stroke-width="1.75"`, `aria-hidden="true"`) on Web; Material 3 vector badges & chips on Android. **Zero structural UI emojis.**
- **Verified Dark-Surface Contrast Ratios:**
  - `#F8FAFC` (`--text-primary`) on `#192234` (`--surface-raised`): `> 14.5:1` (AAA)
  - `#CBD5E1` (`--text-secondary`) on `#192234`: `> 10.2:1` (AAA)
  - `#9AA3B2` (`--text-muted`) on `#080C14` / `#121826` / `#1B1F26`: `> 5.0:1` across every dark card and inset well (exceeds `4.5:1` WCAG AA floor verified in `test_v2_pairing_and_ui.py`).
  - `#080C14` (`--btn-text`) on `#F8FAFC` (`--btn-bg`) / `#38BDF8` (`omni_accent_sky`): `> 8.5:1` (AAA)

---

## 7. Pre-Delivery Cross-Surface QA Gate

- [ ] Desktop (`1440x900`) and Mobile (`390x844`) Playwright render captures updated in `docs/assets/console-desktop.png` and `docs/assets/console-mobile.png`.
- [ ] `High Contrast` + `130%` text scaling verified with zero clipping or horizontal overflow (`scrollWidth <= innerWidth`).
- [ ] `prefers-reduced-motion: reduce` verified: zero running transitions/animations, static snapshot clear.
- [ ] Keyboard `Tab` navigation & modal focus-trap verified (`previousModalFocus` restored on Esc/Close).
- [ ] Zero `innerHTML` anywhere in `core-hub/core_hub/console.py` (`tests/unit/test_self_service_settings.py`), Node VM harnesses green, and zero temporary Hub listeners left bound to port `8765`.
