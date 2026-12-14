"use client";

import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Monitor,
  Package,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Terminal,
} from "lucide-react";
import Image from "next/image";
import { useState } from "react";
import { RELEASE_LINKS } from "@/data/omniData";
import { HubHealthPayloadSchema } from "@/lib/mcpContracts";

const INSTALL_SNIPPET = `git clone https://github.com/smukulsaini369090-hub/OMNI-VOICE.git
cd OMNI-VOICE
uv sync --all-groups
uv run python scripts/setup_models.py
Copy-Item .env.example .env
.\\start_omni_voice.ps1 -Tray`;

export default function HubConnector() {
  const [hubStatus, setHubStatus] = useState<string>(
    "Not checked yet. Start Core Hub locally on port 8765.",
  );
  const [hubReachable, setHubReachable] = useState<boolean | null>(null);
  const [checking, setChecking] = useState(false);
  const [copied, setCopied] = useState(false);

  const probeLocalHub = async () => {
    setChecking(true);
    setHubStatus("Probing http://127.0.0.1:8765/health ...");
    try {
      const ctrl = new AbortController();
      const t = window.setTimeout(() => ctrl.abort(), 3000);
      const resp = await fetch("http://127.0.0.1:8765/health", {
        signal: ctrl.signal,
        headers: { Accept: "application/json" },
      });
      window.clearTimeout(t);
      if (!resp.ok) {
        setHubReachable(false);
        setHubStatus(
          `Local Core Hub responded HTTP ${resp.status}. Open http://127.0.0.1:8765/ directly.`,
        );
        return;
      }
      const rawPayload: unknown = await resp.json();
      const parsed = HubHealthPayloadSchema.safeParse(rawPayload);
      setHubReachable(true);
      const health = parsed.success ? parsed.data : {};
      const stateLabel = String(health.fsmState || "READY");
      const modeLabel = health.localOnly
        ? "Local Ollama"
        : String(health.activeModel || "Gemini Live");
      setHubStatus(`Connected to local Hub · ${modeLabel} · FSM: ${stateLabel}`);
    } catch {
      setHubReachable(false);
      setHubStatus(
        "No active Hub reachable from browser (start Core Hub locally or open http://127.0.0.1:8765 directly if your browser blocks HTTPS -> HTTP loopback calls).",
      );
    } finally {
      setChecking(false);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(INSTALL_SNIPPET);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section id="console" className="mx-auto max-w-6xl px-4 sm:px-6 py-20 space-y-20">
      {/* Real Hardware Bezel Showcase */}
      <div>
        <div className="mb-10 max-w-2xl">
          <p className="text-xs font-mono uppercase tracking-[0.18em] text-sky-300">
            Operator Console &amp; Companion UI
          </p>
          <h2 className="mt-2 text-3xl sm:text-5xl font-semibold apple-section-title">
            Mission Control on desktop and mobile.
          </h2>
          <p className="mt-3 text-base text-slate-300 leading-relaxed">
            Built with zero external CDNs, SHA-256 CSP headers, live WebSocket RMS metering, Visual
            Routine Builder, and 1-click QR TLS Android pairing.
          </p>
        </div>

        <div className="grid gap-8 lg:grid-cols-[1.45fr_0.55fr] items-center">
          <div className="rounded-3xl p-3 sm:p-4 apple-glass">
            <div className="flex items-center gap-2 px-3 pb-3 text-xs font-mono text-slate-400">
              <Monitor className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              <span>Desktop Operator Console · 1280x800</span>
            </div>
            <Image
              src="/images/console-desktop.webp"
              alt="OMNI-VOICE Desktop Operator Console displaying live FSM pipeline, transcripts, and voice routines"
              width={960}
              height={600}
              className="w-full h-auto rounded-2xl border border-white/10"
              unoptimized
            />
          </div>

          <div className="rounded-3xl p-3 sm:p-4 apple-glass max-w-[340px] mx-auto w-full">
            <div className="flex items-center gap-2 px-3 pb-3 text-xs font-mono text-slate-400">
              <Smartphone className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span>Mobile Responsive · 390x844</span>
            </div>
            <Image
              src="/images/console-mobile.webp"
              alt="OMNI-VOICE Mobile Responsive Operator Console at 390x844 viewport"
              width={390}
              height={844}
              className="w-full h-auto rounded-2xl border border-white/10"
              unoptimized
            />
          </div>
        </div>
      </div>

      {/* One-Click Direct Installers */}
      <div id="quickstart" className="rounded-3xl p-6 sm:p-8 apple-glass space-y-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-[0.16em] text-sky-300">
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              One-Click Install · v{RELEASE_LINKS.version}
            </div>
            <h3 className="mt-2 text-2xl sm:text-3xl font-semibold text-white">
              Install OMNI-VOICE on Windows or Android
            </h3>
            <p className="mt-2 max-w-2xl text-sm text-slate-300 leading-relaxed">
              The Windows Setup installer automatically configures{" "}
              <code className="text-slate-100">uv</code>, Python 3.12, locked dependencies, Silero
              VAD / openWakeWord / Piper ONNX voice models, and Start Menu shortcuts without
              administrator privileges.
            </p>
          </div>
          <a
            href={RELEASE_LINKS.checksums}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-white/5 px-4 py-2 text-xs font-mono text-slate-200 hover:bg-white/10 cta-touch self-start"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            <span>Verify SHA256SUMS.txt</span>
          </a>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          <a
            href={RELEASE_LINKS.windowsSetupExe}
            download={RELEASE_LINKS.windowsSetupFilename}
            className="rounded-2xl border border-sky-400/35 bg-sky-400/10 p-5 flex flex-col justify-between gap-4 hover:bg-sky-400/15 transition-colors cta-touch"
          >
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider text-sky-300">
                  <Monitor className="h-3.5 w-3.5" aria-hidden="true" />
                  Recommended
                </span>
                <span className="rounded-full bg-white text-slate-950 px-2.5 py-0.5 text-[11px] font-semibold">
                  .EXE
                </span>
              </div>
              <div className="text-lg font-semibold text-white">Windows Setup Installer</div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Full automatic setup on Windows 10/11 (x64) with Setup Wizard auto-launch.
              </p>
            </div>
            <div className="inline-flex items-center gap-2 text-xs font-semibold text-sky-200">
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>Download {RELEASE_LINKS.windowsSetupFilename}</span>
            </div>
          </a>

          <a
            href={RELEASE_LINKS.windowsPortableZip}
            download={`omni-voice-windows-portable-${RELEASE_LINKS.version}.zip`}
            className="rounded-2xl border border-white/15 bg-black/45 p-5 flex flex-col justify-between gap-4 hover:bg-white/[0.06] transition-colors cta-touch"
          >
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider text-slate-300">
                  <Package className="h-3.5 w-3.5" aria-hidden="true" />
                  Portable Bundle
                </span>
                <span className="rounded-full border border-white/20 bg-white/10 px-2.5 py-0.5 text-[11px] font-mono text-slate-200">
                  .ZIP
                </span>
              </div>
              <div className="text-lg font-semibold text-white">Windows Portable Archive</div>
              <p className="text-xs text-slate-300 leading-relaxed">
                Extract anywhere and run{" "}
                <code className="text-slate-100">bootstrap_windows_install.ps1</code> or{" "}
                <code className="text-slate-100">OMNI-VOICE.exe</code>.
              </p>
            </div>
            <div className="inline-flex items-center gap-2 text-xs font-semibold text-slate-200">
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>Download Portable .zip</span>
            </div>
          </a>

          <a
            href={RELEASE_LINKS.androidApk}
            download={`omni-voice-android-spoke-${RELEASE_LINKS.version}.apk`}
            className="rounded-2xl border border-white/15 bg-black/45 p-5 flex flex-col justify-between gap-4 hover:bg-white/[0.06] transition-colors cta-touch"
          >
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-mono uppercase tracking-wider text-emerald-300">
                  <Smartphone className="h-3.5 w-3.5" aria-hidden="true" />
                  Companion Spoke
                </span>
                <span className="rounded-full border border-emerald-400/30 bg-emerald-400/15 px-2.5 py-0.5 text-[11px] font-mono text-emerald-200">
                  .APK
                </span>
              </div>
              <div className="text-lg font-semibold text-white">Android 14+ Spoke</div>
              <p className="text-xs text-slate-300 leading-relaxed">
                LiteRT TFLite wake-word, Quick Tile, Home Widget, CameraX &amp; TLS 1.3 QR pairing.
              </p>
            </div>
            <div className="inline-flex items-center gap-2 text-xs font-semibold text-emerald-200">
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>Download Companion .apk</span>
            </div>
          </a>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="rounded-2xl border border-sky-400/25 bg-black/45 p-4 space-y-2 text-xs text-slate-300 leading-relaxed">
            <div className="font-mono uppercase tracking-wider text-sky-300">
              Windows SmartScreen &amp; Root-CA Trust
            </div>
            <p>
              {RELEASE_LINKS.smartScreenNote} First-run setup also prompts to trust your
              self-generated local CA certificate (
              <code className="text-slate-100">certutil -user</code>) for a green padlock on{" "}
              <code className="text-slate-100">https://127.0.0.1:8765</code>—approve it once or skip
              to run local HTTP mode (
              <code className="text-slate-100">--loopback-only --no-tls</code>).
            </p>
          </div>

          <div className="rounded-2xl border border-emerald-400/25 bg-black/45 p-4 space-y-2 text-xs text-slate-300 leading-relaxed">
            <div className="font-mono uppercase tracking-wider text-emerald-300">
              Android Companion · 3-Step Setup
            </div>
            <ol className="list-decimal list-inside space-y-1">
              <li>
                <strong className="text-white">Enable Unknown Apps:</strong> Allow browser/Files
                installs (Android 13–15+: App Info <code className="text-slate-100">⋮</code> -&gt;
                Allow restricted settings).
              </li>
              <li>
                <strong className="text-white">Install APK:</strong> Open{" "}
                <code className="text-slate-100">
                  omni-voice-android-spoke-{RELEASE_LINKS.version}.apk
                </code>{" "}
                and verify <code className="text-slate-100">SHA256SUMS.txt</code>.
              </li>
              <li>
                <strong className="text-white">Scan Hub QR:</strong> In Windows Console click{" "}
                <strong className="text-white">Pair Android</strong> and scan the QR code over LAN
                or Tailscale.
              </li>
            </ol>
          </div>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          <a
            href={RELEASE_LINKS.releasesPage}
            target="_blank"
            rel="noopener noreferrer"
            className="text-sky-300 hover:text-sky-200 underline underline-offset-2"
          >
            View v{RELEASE_LINKS.version} release notes
          </a>{" "}
          · All installers &amp; APKs are published cleanly via GitHub Releases CI.
        </p>
      </div>

      {/* Local Hub Bridge + 5-Minute ₹0 Developer Setup */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-3xl p-6 sm:p-8 apple-glass flex flex-col justify-between gap-6 min-w-0">
          <div>
            <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-[0.16em] text-sky-300">
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Local Hub Bridge
            </div>
            <h3 className="mt-2 text-2xl font-semibold text-white">
              Connect this portal to your PC
            </h3>
            <p className="mt-3 text-sm text-slate-300 leading-relaxed">
              Your Core Hub runs locally on your computer to control OS hardware securely without
              cloud relay fees. Check whether your local daemon is awake on port{" "}
              <code className="font-mono text-sky-300">8765</code>.
            </p>
          </div>

          <div className="space-y-4">
            <div
              className={`rounded-2xl border px-4 py-3 text-xs sm:text-sm font-mono ${
                hubReachable === true
                  ? "border-emerald-400/40 bg-emerald-950/30 text-emerald-200"
                  : hubReachable === false
                    ? "border-amber-400/35 bg-amber-950/25 text-amber-200"
                    : "border-white/10 bg-black/50 text-slate-300"
              }`}
              role="status"
              aria-live="polite"
            >
              {hubStatus}
            </div>

            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={probeLocalHub}
                disabled={checking}
                className="inline-flex items-center gap-2 rounded-full bg-white px-5 py-2.5 text-xs sm:text-sm font-semibold text-slate-950 hover:opacity-90 disabled:opacity-60 cursor-pointer"
              >
                <RefreshCw
                  className={`h-4 w-4 ${checking ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                <span>{checking ? "Checking..." : "Check Local Hub"}</span>
              </button>
              <a
                href="http://127.0.0.1:8765/"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/5 px-5 py-2.5 text-xs sm:text-sm font-medium text-white hover:bg-white/10 cta-touch"
              >
                <span>Open Console</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            </div>
          </div>
        </div>

        <div className="rounded-3xl p-6 sm:p-8 apple-glass flex flex-col justify-between gap-5 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-[0.16em] text-emerald-300">
                <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                Zero-Cost Stack (₹0 Self-Hosted)
              </div>
              <h3 className="mt-1.5 text-2xl font-semibold text-white">5-Minute Setup</h3>
            </div>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-white/5 px-3.5 py-2 text-xs font-mono text-slate-200 hover:bg-white/10 cursor-pointer"
            >
              {copied ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copied ? "Copied" : "Copy Script"}</span>
            </button>
          </div>

          <pre className="rounded-2xl border border-white/10 bg-black/75 p-4 text-xs sm:text-sm font-mono text-slate-200 overflow-x-auto leading-relaxed">
            {INSTALL_SNIPPET}
          </pre>

          <p className="text-xs text-slate-400 leading-relaxed">
            Runs free on Gemini API free tier or 100% offline with local{" "}
            <code className="text-slate-200">Sherpa-ONNX / faster-whisper</code> +{" "}
            <code className="text-slate-200">Ollama</code> +{" "}
            <code className="text-slate-200">Kokoro-ONNX / Piper TTS</code>.
          </p>
        </div>
      </div>
    </section>
  );
}
