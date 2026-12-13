"use client";

import { ArrowRight, Download, Github } from "lucide-react";
import { useState } from "react";
import EcosystemSection from "@/components/EcosystemSection";
import HubConnector from "@/components/HubConnector";
import Navbar from "@/components/Navbar";
import OmniSpatialStage from "@/components/OmniSpatialStage";
import RoutineSimulator from "@/components/RoutineSimulator";
import SecurityExplorer from "@/components/SecurityExplorer";
import { RELEASE_LINKS, type VoiceModeId } from "@/data/omniData";

export default function HomePage() {
  const [voiceMode, setVoiceMode] = useState<VoiceModeId>("listening");

  return (
    <div className="min-h-dvh flex flex-col">
      <Navbar />

      <main className="flex-1">
        {/* Hero Stage */}
        <section
          id="overview"
          className="mx-auto max-w-6xl px-4 sm:px-6 pt-12 sm:pt-16 pb-16 flex flex-col items-center text-center"
        >
          <div className="inline-flex flex-wrap items-center justify-center gap-2 rounded-full border border-white/15 bg-white/[0.04] px-4 py-1.5 text-xs font-mono text-slate-300">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
            <span>
              v{RELEASE_LINKS.version} · 21 MCP + 5 Hub Tools · &lt; 800 ms Turn SLA (Simulated
              Cloud RTT) · ₹0 Local Offline Stack
            </span>
          </div>

          <h1 className="mt-6 max-w-4xl text-4xl sm:text-6xl lg:text-7xl font-semibold apple-display">
            Speak naturally. Control every OS.
          </h1>

          <p className="mt-5 max-w-2xl text-base sm:text-xl text-slate-300 leading-relaxed">
            OMNI-VOICE pairs native Gemini 3.8 Live Speech-to-Speech and local ONNX barge-in with
            universal Model Context Protocol spokes across Windows 11, Android 14+, macOS, and
            Linux.
          </p>

          <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
            <a
              href={RELEASE_LINKS.windowsSetupExe}
              download={RELEASE_LINKS.windowsSetupFilename}
              className="inline-flex items-center gap-2 rounded-full bg-white px-6 py-3 text-sm font-semibold text-slate-950 transition-opacity hover:opacity-90 cta-touch"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              <span>Download Windows (.exe)</span>
            </a>
            <a
              href="#routines"
              className="inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/5 px-6 py-3 text-sm font-medium text-white transition-colors hover:bg-white/10 cta-touch"
            >
              <span>Explore Voice Routines</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </a>
            <a
              href="https://github.com/smukulsaini369090-hub/OMNI-VOICE"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-full border border-white/20 bg-white/5 px-6 py-3 text-sm font-medium text-white transition-colors hover:bg-white/10 cta-touch"
            >
              <Github className="h-4 w-4" aria-hidden="true" />
              <span>GitHub Source</span>
            </a>
          </div>

          {/* 3D Interactive Three.js Spatial Stage */}
          <div className="mt-10 sm:mt-12 w-full">
            <OmniSpatialStage activeMode={voiceMode} onModeChange={setVoiceMode} />
          </div>

          {/* Apple Key-Spec Bento Strip */}
          <div className="mt-8 grid w-full gap-4 sm:grid-cols-2 lg:grid-cols-4 text-left">
            {[
              {
                metric: "0.0285 ms",
                label: "Max Barge-In Halt",
                sub: "Flush + DAC cutoff (< 100 ms budget)",
              },
              {
                metric: "22.03 ms",
                label: "Windows stdio p50",
                sub: "JSON-RPC 2.0 direct local execution",
              },
              {
                metric: "21 + 5",
                label: "MCP + Hub Tools",
                sub: "Cross-Device Reverse MCP Mesh & Routines",
              },
              {
                metric: "₹0 Offline",
                label: "Circuit Breaker",
                sub: "Kokoro / Sherpa-ONNX + Ollama + Faster-Whisper",
              },
            ].map((card) => (
              <div key={card.label} className="rounded-2xl p-5 apple-glass-card">
                <div className="text-2xl sm:text-3xl font-semibold tracking-tight text-white tabular-nums">
                  {card.metric}
                </div>
                <div className="mt-1 text-sm font-medium text-sky-300">{card.label}</div>
                <p className="mt-1 text-xs text-slate-400 leading-relaxed">{card.sub}</p>
              </div>
            ))}
          </div>
        </section>

        <RoutineSimulator onVoiceStateSync={setVoiceMode} />
        <SecurityExplorer />
        <EcosystemSection />
        <HubConnector />
      </main>

      <footer className="border-t border-white/10 bg-black/80 py-10">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div>OMNI-VOICE v{RELEASE_LINKS.version} · MIT License · Crafted by Mukul Saini</div>
          <div className="flex flex-wrap items-center gap-5">
            <a
              href="https://github.com/smukulsaini369090-hub/OMNI-VOICE/blob/main/ARCHITECTURE.md"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-white transition-colors"
            >
              Architecture
            </a>
            <a
              href="https://github.com/smukulsaini369090-hub/OMNI-VOICE/blob/main/SECURITY_MATRIX.md"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-white transition-colors"
            >
              Security Matrix
            </a>
            <a
              href="https://github.com/smukulsaini369090-hub/OMNI-VOICE"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-white transition-colors"
            >
              Repository
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
