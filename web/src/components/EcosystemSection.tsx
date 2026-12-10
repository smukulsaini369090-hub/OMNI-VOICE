"use client";

import { Activity, Cpu, Layers } from "lucide-react";
import { useState } from "react";
import { BENCHMARKS, OS_SPOKES, type OsSpokeSpec } from "@/data/omniData";

export default function EcosystemSection() {
  const [activeOs, setActiveOs] = useState<OsSpokeSpec["id"]>("windows");
  const currentOs = OS_SPOKES.find((s) => s.id === activeOs) ?? OS_SPOKES[0];

  return (
    <section id="ecosystem" className="mx-auto max-w-6xl px-4 sm:px-6 py-20 space-y-16">
      {/* 4-OS Cross-Platform MCP Mesh */}
      <div>
        <div className="mb-8 flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div>
            <p className="text-xs font-mono uppercase tracking-[0.18em] text-sky-300">
              Model Context Protocol · 2025-03-26
            </p>
            <h2 className="mt-2 text-3xl sm:text-5xl font-semibold apple-section-title">
              21 universal tools across four platforms.
            </h2>
          </div>

          <div
            className="flex flex-wrap gap-2"
            role="tablist"
            aria-label="Target operating systems"
          >
            {OS_SPOKES.map((spoke) => {
              const selected = spoke.id === activeOs;
              return (
                <button
                  key={spoke.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveOs(spoke.id)}
                  className={`rounded-full px-4 py-2 text-xs sm:text-sm font-medium transition-colors cursor-pointer ${
                    selected
                      ? "bg-white text-slate-950"
                      : "apple-glass text-slate-300 hover:text-white"
                  }`}
                >
                  {spoke.name}
                </button>
              );
            })}
          </div>
        </div>

        <div className="rounded-3xl p-6 sm:p-8 apple-glass grid gap-6 md:grid-cols-[1fr_1.15fr] items-center">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-sky-400/30 bg-sky-400/10 px-3 py-1 text-xs font-mono text-sky-300">
              <Layers className="h-3.5 w-3.5" aria-hidden="true" />
              {currentOs.targetOs}
            </div>
            <h3 className="mt-3 text-2xl sm:text-3xl font-semibold text-white">
              {currentOs.name} MCP Spoke
            </h3>
            <p className="mt-3 text-sm font-mono text-slate-300">
              Transport: <span className="text-white">{currentOs.transport}</span>
            </p>
            <p className="mt-2 text-xs sm:text-sm font-mono text-slate-400">
              Drivers: {currentOs.driverStack}
            </p>
          </div>

          <ul className="space-y-3">
            {currentOs.highlights.map((h) => (
              <li
                key={h}
                className="rounded-2xl border border-white/10 bg-black/45 px-4 py-3 text-sm text-slate-200 flex items-start gap-3"
              >
                <Cpu className="h-4 w-4 text-sky-400 mt-0.5 shrink-0" aria-hidden="true" />
                <span>{h}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Empirical Windows 11 Benchmarks */}
      <div>
        <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-[0.18em] text-emerald-300">
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              Measured on Windows 11 Hardware
            </div>
            <h3 className="mt-1.5 text-2xl sm:text-3xl font-semibold apple-section-title">
              Verified audio and dispatch latency.
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">
            scripts/benchmark_latency.py · 200 iterations / 40 stdio
          </span>
        </div>

        <div className="rounded-3xl apple-glass overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-white/10 text-xs font-mono uppercase text-slate-400 bg-black/35">
                  <th className="py-3.5 px-5 font-medium">Pipeline Stage</th>
                  <th className="py-3.5 px-4 font-medium">Budget</th>
                  <th className="py-3.5 px-4 font-medium text-right">p50</th>
                  <th className="py-3.5 px-4 font-medium text-right">p99</th>
                  <th className="py-3.5 px-5 font-medium text-right">Max</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/10 text-sm">
                {BENCHMARKS.map((row) => (
                  <tr key={row.stage} className="hover:bg-white/[0.03] transition-colors">
                    <td className="py-3.5 px-5 font-medium text-white">{row.stage}</td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-300">{row.budget}</td>
                    <td className="py-3.5 px-4 font-mono text-right tabular-nums text-emerald-300">
                      {row.p50}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-right tabular-nums text-sky-300">
                      {row.p99}
                    </td>
                    <td className="py-3.5 px-5 font-mono text-right tabular-nums text-slate-200">
                      {row.max}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
