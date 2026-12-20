export type VoiceModeId = "standby" | "listening" | "speaking" | "barge_in" | "tier2";

export interface VoiceModeSpec {
  id: VoiceModeId;
  label: string;
  fsmState: string;
  badgeText: string;
  description: string;
  accentHex: string;
  energy: number;
  ringSpeed: number;
}

export const VOICE_MODES: VoiceModeSpec[] = [
  {
    id: "standby",
    label: "Wake Standby",
    fsmState: "IDLE_WAKEWORD",
    badgeText: "< 2% CPU ONNX",
    description:
      "openWakeWord ONNX awaits 'Hey Jarvis' (energy fallback: 'Hey OMNI') while keeping cloud audio sockets idle.",
    accentHex: "#38BDF8",
    energy: 0.28,
    ringSpeed: 0.25,
  },
  {
    id: "listening",
    label: "Active Listening",
    fsmState: "STREAMING_AUDIO",
    badgeText: "16 kHz / 20 ms PCM",
    description: "Captures 640-byte deterministic PCM frames through Silero VAD and AEC/NS/AGC.",
    accentHex: "#38BDF8",
    energy: 0.72,
    ringSpeed: 0.7,
  },
  {
    id: "speaking",
    label: "Gemini Live S2S",
    fsmState: "MODEL_SPEAKING",
    badgeText: "24 kHz Ring Buffer",
    description: "Native bidirectional speech-to-speech playback with live vision streaming.",
    accentHex: "#34D399",
    energy: 0.95,
    ringSpeed: 0.95,
  },
  {
    id: "barge_in",
    label: "Barge-In Flush",
    fsmState: "BARGE_IN_FLUSH",
    badgeText: "0.0285 ms max halt",
    description:
      "Flushes lock-free SPSC PCM buffer and cancels in-flight tool futures immediately.",
    accentHex: "#F87171",
    energy: 1.35,
    ringSpeed: 1.4,
  },
  {
    id: "tier2",
    label: "Tier-2 Challenge",
    fsmState: "ASYNC_TOOL_RUNNING",
    badgeText: "15 s CSPRNG Nonce",
    description:
      "Pauses sensitive actions until a fresh spoken confirmation matches the SHA-256 digest.",
    accentHex: "#FBBF24",
    energy: 0.62,
    ringSpeed: 0.45,
  },
];

export interface OsSpokeSpec {
  id: "windows" | "android" | "macos" | "linux";
  name: string;
  targetOs: string;
  transport: string;
  highlights: string[];
  driverStack: string;
}

export const OS_SPOKES: OsSpokeSpec[] = [
  {
    id: "windows",
    name: "Windows 11",
    targetOs: "win32 · Primary Host",
    transport: "MCP stdio JSON-RPC 2.0 (22.03 ms p50)",
    driverStack: "PyWinRT · WinUI Automation · OmniWinOcr · WASAPI · CoreAudio",
    highlights: [
      "Real-time UIA accessibility tree + WinRT pixel OCR button clicking",
      "Hardware quick toggles for Wi-Fi, Bluetooth, DND, Night Light, and Volume",
      "DPAPI vault encryption, native OMNI-VOICE.exe launcher & tray watchdog",
    ],
  },
  {
    id: "android",
    name: "Android 14+",
    targetOs: "API 35 · Companion Spoke",
    transport: "TLS 1.3 Streamable HTTP (/mcp) + /ws/audio",
    driverStack: "LiteRT TFLite Wake-Word · AccessibilityService · Quick Tile · CameraX",
    highlights: [
      "Reverse Streamable HTTP SSE push lets Windows Hub invoke all 21 Android tools",
      "3-stage LiteRT TFLite keyword spotting with Notification Quick Tile & Home Widget",
      "SAN-pinned ECDSA P-256 mTLS QR Pairing + live phone CameraX vision",
    ],
  },
  {
    id: "macos",
    name: "macOS 14+",
    targetOs: "Apple Silicon & Intel",
    transport: "MCP stdio JSON-RPC 2.0",
    driverStack: "AXUIElement · AppleScript · CoreAudio · Keychain · pmset",
    highlights: [
      "Exact 21-tool schema parity enforced against SCHEMAS.json",
      "Accessibility tree inspection with password field redaction",
      "TCC permission probing with explicit actionable remediation",
    ],
  },
  {
    id: "linux",
    name: "Linux",
    targetOs: "Wayland & X11",
    transport: "MCP stdio JSON-RPC 2.0",
    driverStack: "AT-SPI2 · PipeWire · D-Bus · ydotool / xdotool · grim / scrot",
    highlights: [
      "Full 21-tool MCP spoke tested cleanly in CI on Ubuntu runners",
      "Safe command enum allowlist with shell=False enforcement",
      "Seamless local Ollama + Piper TTS zero-cloud air-gapped operation",
    ],
  },
];

export interface BenchmarkRow {
  stage: string;
  budget: string;
  p50: string;
  p99: string;
  max: string;
}

export const BENCHMARKS: BenchmarkRow[] = [
  {
    stage: "Wake-Word Frame (640 B, ONNX)",
    budget: "<= 20 ms p99",
    p50: "0.0065 ms",
    p99: "3.3056 ms",
    max: "3.6948 ms",
  },
  {
    stage: "Acoustic Frontend + Silero VAD",
    budget: "<= 20 ms p99",
    p50: "0.3185 ms",
    p99: "1.0216 ms",
    max: "1.1198 ms",
  },
  {
    stage: "Lock-Free SPSC Ring Buffer Flush",
    budget: "< 50 ms max",
    p50: "0.0126 ms",
    p99: "0.0230 ms",
    max: "0.0293 ms",
  },
  {
    stage: "Barge-In FSM Total Speaker Halt",
    budget: "< 100 ms max",
    p50: "0.0084 ms",
    p99: "0.0205 ms",
    max: "0.0285 ms",
  },
  {
    stage: "PolicyEngine + SHA-256 Audit Ledger",
    budget: "<= 25 ms p99",
    p50: "1.0979 ms",
    p99: "3.2313 ms",
    max: "7.9642 ms",
  },
  {
    stage: "Windows MCP stdio Round-Trip",
    budget: "<= 150 ms p95",
    p50: "22.0330 ms",
    p99: "27.6816 ms",
    max: "29.2178 ms",
  },
  {
    stage: "Simulated Full E2E Active Turn (Local Hot Path + Cloud RTT Baseline)",
    budget: "<= 800 ms Turn SLA (Synthetic RTT)",
    p50: "550.3404 ms",
    p99: "551.4336 ms",
    max: "551.5533 ms",
  },
];

export interface RoutineStepSim {
  id: string;
  toolName: string;
  label: string;
  tier: "TIER_1" | "TIER_2";
  delayMs: number;
  detail: string;
}

export interface RoutineScenarioSpec {
  id: string;
  name: string;
  triggers: string[];
  summary: string;
  steps: RoutineStepSim[];
}

export const ROUTINE_SCENARIOS: RoutineScenarioSpec[] = [
  {
    id: "rtn_coding_mode",
    name: "Coding Mode",
    triggers: ["Coding mode chalu kar", "Start coding mode"],
    summary: "Opens VS Code, silences distractions with DND, and dims display brightness.",
    steps: [
      {
        id: "c1",
        toolName: "app.launch",
        label: "Open VS Code",
        tier: "TIER_1",
        delayMs: 320,
        detail: "appIdentifier='vscode', focusAfterLaunch=true",
      },
      {
        id: "c2",
        toolName: "system.control_center",
        label: "Enable Do Not Disturb",
        tier: "TIER_1",
        delayMs: 240,
        detail: "target='dnd', action='on'",
      },
      {
        id: "c3",
        toolName: "system.volume_brightness",
        label: "Set Brightness 45%",
        tier: "TIER_1",
        delayMs: 240,
        detail: "target='brightness', mode='set', value=45",
      },
    ],
  },
  {
    id: "rtn_morning_briefing",
    name: "Morning Briefing",
    triggers: ["Morning briefing", "Subah ka briefing"],
    summary: "Fetches local weather, top headlines, and Focus-triaged notifications.",
    steps: [
      {
        id: "m1",
        toolName: "news.briefing",
        label: "Fetch Local Weather",
        tier: "TIER_1",
        delayMs: 280,
        detail: "category='weather', maxItems=3",
      },
      {
        id: "m2",
        toolName: "news.briefing",
        label: "Read World Headlines",
        tier: "TIER_1",
        delayMs: 260,
        detail: "category='world', maxItems=3",
      },
      {
        id: "m3",
        toolName: "notifications.triage",
        label: "Summarize Unread Digest",
        tier: "TIER_1",
        delayMs: 260,
        detail: "mode='get_digest'",
      },
    ],
  },
  {
    id: "rtn_flight_prep",
    name: "Flight Prep (Tier-2 Pause)",
    triggers: ["Flight prep mode", "Travel routine"],
    summary: "Demonstrates mid-routine Tier-2 security pause with spoken nonce resume.",
    steps: [
      {
        id: "f1",
        toolName: "app.launch",
        label: "Open Boarding Notes",
        tier: "TIER_1",
        delayMs: 260,
        detail: "appIdentifier='notepad'",
      },
      {
        id: "f2",
        toolName: "system.control_center",
        label: "Turn Off Wi-Fi Radio",
        tier: "TIER_2",
        delayMs: 300,
        detail: "target='wifi', action='off' · Requires 15s spoken nonce",
      },
      {
        id: "f3",
        toolName: "system.volume_brightness",
        label: "Mute System Audio",
        tier: "TIER_1",
        delayMs: 260,
        detail: "target='volume', mode='mute'",
      },
    ],
  },
  {
    id: "rtn_cross_device_mesh",
    name: "Cross-Device Mesh (PC + Phone)",
    triggers: ["Presentation mesh", "Phone aur PC sync kar"],
    summary:
      "Coordinates Windows desktop tools with paired Android spokes via Reverse Streamable HTTP /mcp.",
    steps: [
      {
        id: "x1",
        toolName: "app.launch",
        label: "Open VS Code [windows]",
        tier: "TIER_1",
        delayMs: 260,
        detail: "targetPlatform='windows', appIdentifier='vscode'",
      },
      {
        id: "x2",
        toolName: "system.control_center",
        label: "Phone Torch On [android]",
        tier: "TIER_1",
        delayMs: 280,
        detail: "targetPlatform='android', target='flashlight', action='on'",
      },
      {
        id: "x3",
        toolName: "system.control_center",
        label: "Quiet Phone Wi-Fi [android]",
        tier: "TIER_2",
        delayMs: 300,
        detail: "targetPlatform='android', target='wifi', action='off' · Device-bound nonce",
      },
    ],
  },
];

export interface SecurityRuleExample {
  tier: "TIER_1" | "TIER_2" | "TIER_3" | "PRIVACY";
  badge: string;
  title: string;
  command: string;
  outcome: string;
  reason: string;
}

export const SECURITY_EXAMPLES: SecurityRuleExample[] = [
  {
    tier: "TIER_1",
    badge: "Auto-Execute",
    title: "Safe Hardware & Read-Only Tools",
    command: "system.volume_brightness(target='brightness', mode='set', value=45)",
    outcome: "ALLOW (< 3 ms PolicyEngine)",
    reason:
      "Deterministic allowlisted parameters execute right away without interrupting voice flow.",
  },
  {
    tier: "TIER_2",
    badge: "Voice Nonce Gate",
    title: "Radio Kill-Switch or Send/Enter",
    command: "system.control_center(target='wifi', action='off')",
    outcome: "REQUIRE_NONCE (15 s TTL, SHA-256 Digest)",
    reason:
      "Halts pending action until a verified USER_MIC or ANDROID_MIC turn speaks 'haan' / 'confirm'.",
  },
  {
    tier: "TIER_3",
    badge: "Hard Blocked",
    title: "Destructive Shells, Registry & Save Guard",
    command: "input.dictate(text='Remove-Item -Recurse C:\\\\data')",
    outcome: "DENY_TIER_3 (POLICY_TIER_3_BLOCKED)",
    reason:
      "Blocked both live and at Voice Routine save-time (HTTP 403) before any MCP spoke is touched.",
  },
  {
    tier: "PRIVACY",
    badge: "Fail-Closed Redaction",
    title: "Sensitive Windows & Banking Protection",
    command: "screen.capture_safe() while 1Password or Private Tab active",
    outcome: "PRIVACY_REDACTED (Zero pixels read)",
    reason:
      "Aborts capture before touching pixels when foreground title/process matches sensitive filters.",
  },
];

export const RELEASE_VERSION = "2.10.1";
const RELEASE_TAG = `v${RELEASE_VERSION}`;
const RELEASE_BASE = `https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/download/${RELEASE_TAG}`;

export const RELEASE_LINKS = {
  version: RELEASE_VERSION,
  tag: RELEASE_TAG,
  releasesPage: `https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/tag/${RELEASE_TAG}`,
  latestPage: "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/latest",
  windowsSetupExe: `${RELEASE_BASE}/omni-voice-windows-setup-${RELEASE_VERSION}.exe`,
  windowsSetupFilename: `omni-voice-windows-setup-${RELEASE_VERSION}.exe`,
  windowsPortableZip: `${RELEASE_BASE}/omni-voice-windows-portable-${RELEASE_VERSION}.zip`,
  androidApk: `${RELEASE_BASE}/omni-voice-android-spoke-${RELEASE_VERSION}.apk`,
  checksums: `${RELEASE_BASE}/SHA256SUMS.txt`,
  smartScreenNote:
    "Unsigned open-source installer: if Windows SmartScreen prompts once, choose More info -> Run anyway, or verify against SHA256SUMS.txt.",
} as const;
