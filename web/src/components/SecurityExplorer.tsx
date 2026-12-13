"use client";

import { Lock, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { SECURITY_EXAMPLES, type SecurityRuleExample } from "@/data/omniData";

export default function SecurityExplorer() {
  const [selectedTier, setSelectedTier] = useState<SecurityRuleExample["tier"]>("TIER_2");

  const active = SECURITY_EXAMPLES.find((e) => e.tier === selectedTier) ?? SECURITY_EXAMPLES[0];

  return (
    <section id="security" className="mx-auto max-w-6xl px-4 sm:px-6 py-20">
      <div className="rounded-3xl p-6 sm:p-10 apple-glass">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-8 border-b border-white/10">
          <div className="max-w-xl">
            <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-[0.18em] text-emerald-300">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Deterministic PolicyEngine Sandbox
            </div>
            <h2 className="mt-2 text-3xl sm:text-4xl font-semibold apple-section-title">
              Every action evaluated before it runs.
            </h2>
            <p className="mt-3 text-sm sm:text-base text-slate-300 leading-relaxed">
              Safety rules live in Python synchronously ahead of the MCP bus—never prompt-only
              promises. Every decision appends to a SHA-256 hash-chained audit ledger
              (`logs/actions.jsonl`).
            </p>
          </div>

          <div
            className="flex flex-wrap lg:flex-nowrap shrink-0 gap-2"
            role="tablist"
            aria-label="Security sandbox tiers"
          >
            {SECURITY_EXAMPLES.map((item) => {
              const isSelected = item.tier === selectedTier;
              return (
                <button
                  key={item.tier}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  onClick={() => setSelectedTier(item.tier)}
                  className={`whitespace-nowrap rounded-full px-3.5 py-2 text-xs font-mono font-medium transition-colors cursor-pointer ${
                    isSelected
                      ? "bg-white text-slate-950"
                      : "border border-white/15 bg-black/40 text-slate-300 hover:text-white"
                  }`}
                >
                  {item.tier}
                </button>
              );
            })}
          </div>
        </div>

        <div className="mt-8 grid gap-6 md:grid-cols-[1.2fr_0.8fr]">
          <div className="rounded-2xl border border-white/10 bg-black/55 p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-lg font-semibold text-white">{active.title}</span>
              <span className="rounded-full border border-white/15 bg-white/10 px-3 py-1 text-xs font-mono text-sky-300">
                {active.badge}
              </span>
            </div>
            <p className="mt-4 text-xs font-mono uppercase tracking-wider text-slate-400">
              Proposed MCP Call
            </p>
            <div className="mt-2 rounded-xl border border-white/10 bg-slate-950 px-4 py-3 text-xs sm:text-sm font-mono text-slate-100 break-words">
              {active.command}
            </div>
            <p className="mt-5 text-xs font-mono uppercase tracking-wider text-slate-400">
              PolicyEngine Decision
            </p>
            <div className="mt-2 rounded-xl border border-sky-400/30 bg-sky-950/25 px-4 py-3 text-xs sm:text-sm font-mono text-sky-200">
              {active.outcome}
            </div>
            <p className="mt-4 text-sm text-slate-300 leading-relaxed">{active.reason}</p>
          </div>

          <div className="grid gap-3">
            {[
              {
                title: "Untrusted OS Data Quarantine",
                desc: "Strips ANSI escapes, zero-width spoofing & tag breakouts inside <untrusted_os_data>.",
              },
              {
                title: "Zero Shell=True or Eval",
                desc: "No subprocess shells, pickle, eval, exec, or unguarded YAML across runtime packages.",
              },
              {
                title: "Strict Header & CSRF Guards",
                desc: "SHA-256 CSP, X-Frame-Options: DENY, cross-origin loopback lockdown & LAN Bearer gating.",
              },
            ].map((card) => (
              <div
                key={card.title}
                className="rounded-2xl border border-white/10 bg-black/40 p-4 flex items-start gap-3"
              >
                <Lock className="h-4 w-4 text-sky-400 mt-1 shrink-0" aria-hidden="true" />
                <div>
                  <h3 className="text-sm font-semibold text-white">{card.title}</h3>
                  <p className="mt-1 text-xs sm:text-sm text-slate-300 leading-relaxed">
                    {card.desc}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
