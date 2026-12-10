"use client";

import { CheckCircle2, PauseCircle, Play, ShieldAlert, Square } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { VoiceModeId } from "@/data/omniData";
import { ROUTINE_SCENARIOS, type RoutineScenarioSpec } from "@/data/omniData";

type StepStatus = "pending" | "running" | "done" | "paused_tier2" | "cancelled";

interface RoutineSimulatorProps {
  onVoiceStateSync?: (mode: VoiceModeId) => void;
}

export default function RoutineSimulator({ onVoiceStateSync }: RoutineSimulatorProps) {
  const [selectedId, setSelectedId] = useState<string>(ROUTINE_SCENARIOS[0].id);
  const [statuses, setStatuses] = useState<Record<string, StepStatus>>({});
  const [phase, setPhase] = useState<
    "idle" | "running" | "paused_tier2" | "completed" | "cancelled"
  >("idle");
  const [statusLine, setStatusLine] = useState<string>(
    "Select a saved routine and run it step-by-step.",
  );
  const runTokenRef = useRef(0);
  const timerRef = useRef<number | null>(null);

  const scenario: RoutineScenarioSpec =
    ROUTINE_SCENARIOS.find((r) => r.id === selectedId) ?? ROUTINE_SCENARIOS[0];

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const resetScenario = (nextId?: string) => {
    clearTimer();
    runTokenRef.current += 1;
    if (nextId) setSelectedId(nextId);
    setStatuses({});
    setPhase("idle");
    setStatusLine("Ready to execute sequentially through PolicyEngine.");
    onVoiceStateSync?.("standby");
  };

  const executeFromIndex = (
    startIndex: number,
    token: number,
    initialMap: Record<string, StepStatus>,
  ) => {
    const map = { ...initialMap };
    const stepNext = (idx: number) => {
      if (runTokenRef.current !== token) return;
      if (idx >= scenario.steps.length) {
        setPhase("completed");
        setStatusLine(
          `Completed '${scenario.name}' (${scenario.steps.length} of ${scenario.steps.length} steps verified).`,
        );
        onVoiceStateSync?.("speaking");
        return;
      }
      const st = scenario.steps[idx];
      map[st.id] = "running";
      setStatuses({ ...map });
      setStatusLine(`Running Step ${idx + 1}/${scenario.steps.length}: ${st.label}`);

      if (st.tier === "TIER_2" && initialMap[st.id] !== "done") {
        timerRef.current = window.setTimeout(() => {
          if (runTokenRef.current !== token) return;
          map[st.id] = "paused_tier2";
          setStatuses({ ...map });
          setPhase("paused_tier2");
          setStatusLine(
            `Paused at Step ${idx + 1}: Speak "Haan" or click Confirm Nonce to execute ${st.toolName}.`,
          );
          onVoiceStateSync?.("tier2");
        }, st.delayMs);
        return;
      }

      timerRef.current = window.setTimeout(() => {
        if (runTokenRef.current !== token) return;
        map[st.id] = "done";
        setStatuses({ ...map });
        stepNext(idx + 1);
      }, st.delayMs);
    };

    stepNext(startIndex);
  };

  const handleRun = () => {
    clearTimer();
    const token = runTokenRef.current + 1;
    runTokenRef.current = token;
    const init: Record<string, StepStatus> = {};
    for (const s of scenario.steps) init[s.id] = "pending";
    setStatuses(init);
    setPhase("running");
    onVoiceStateSync?.("listening");
    executeFromIndex(0, token, init);
  };

  const handleConfirmTier2 = () => {
    if (phase !== "paused_tier2") return;
    const pausedIdx = scenario.steps.findIndex((s) => statuses[s.id] === "paused_tier2");
    if (pausedIdx < 0) return;
    const token = runTokenRef.current + 1;
    runTokenRef.current = token;
    const updated = { ...statuses, [scenario.steps[pausedIdx].id]: "done" as StepStatus };
    setStatuses(updated);
    setPhase("running");
    onVoiceStateSync?.("listening");
    executeFromIndex(pausedIdx + 1, token, updated);
  };

  const handleBargeInCancel = () => {
    clearTimer();
    runTokenRef.current += 1;
    const next = { ...statuses };
    for (const k of Object.keys(next)) {
      if (next[k] === "running" || next[k] === "paused_tier2" || next[k] === "pending") {
        next[k] = "cancelled";
      }
    }
    setStatuses(next);
    setPhase("cancelled");
    setStatusLine("Barge-In triggered (< 50 ms). Remaining steps aborted safely.");
    onVoiceStateSync?.("barge_in");
  };

  return (
    <section id="routines" className="mx-auto max-w-6xl px-4 sm:px-6 py-20">
      <div className="mb-10 max-w-2xl">
        <p className="text-xs font-mono uppercase tracking-[0.18em] text-sky-300">
          Saved Multi-Step Voice Routines
        </p>
        <h2 className="mt-2 text-3xl sm:text-5xl font-semibold apple-section-title">
          One phrase. Coordinated workflow.
        </h2>
        <p className="mt-4 text-base sm:text-lg text-slate-300 leading-relaxed">
          Chain any combination of OMNI-VOICE MCP tools under natural Hinglish or English triggers.
          Each step evaluates PolicyEngine live—pausing mid-workflow for Tier-2 voice nonces and
          halting cleanly on barge-in.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[0.92fr_1.08fr]">
        {/* Scenario Picker */}
        <div className="flex flex-col gap-3">
          {ROUTINE_SCENARIOS.map((item) => {
            const selected = item.id === selectedId;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => resetScenario(item.id)}
                className={`text-left rounded-2xl p-5 border transition-all cursor-pointer ${
                  selected
                    ? "bg-slate-900/90 border-sky-400/50 shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]"
                    : "apple-glass-card"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-base font-semibold text-white">{item.name}</span>
                  <span className="rounded-full bg-white/10 px-2.5 py-0.5 text-xs font-mono text-slate-300 tabular-nums">
                    {item.steps.length} steps
                  </span>
                </div>
                <p className="mt-2 text-sm text-slate-300">{item.summary}</p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {item.triggers.map((t) => (
                    <span
                      key={t}
                      className="rounded-lg border border-white/10 bg-black/50 px-2.5 py-1 text-xs font-mono text-sky-300"
                    >
                      &ldquo;{t}&rdquo;
                    </span>
                  ))}
                </div>
              </button>
            );
          })}
        </div>

        {/* Live Step Pipeline */}
        <div className="rounded-3xl p-5 sm:p-6 apple-glass flex flex-col justify-between gap-5 min-w-0">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-white/10">
              <div>
                <h3 className="text-lg font-semibold text-white">{scenario.name}</h3>
                <p className="text-xs font-mono text-slate-400 mt-0.5">
                  routine.run(routine=&ldquo;{scenario.name}&rdquo;)
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleRun}
                  disabled={phase === "running"}
                  className="inline-flex items-center gap-1.5 rounded-full bg-white px-4 py-2 text-xs font-semibold text-slate-950 transition-opacity hover:opacity-90 disabled:opacity-50 cursor-pointer"
                >
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{phase === "running" ? "Executing..." : "Run Routine"}</span>
                </button>
                {(phase === "running" || phase === "paused_tier2") && (
                  <button
                    type="button"
                    onClick={handleBargeInCancel}
                    className="inline-flex items-center gap-1.5 rounded-full border border-rose-400/40 bg-rose-500/15 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-500/25 cursor-pointer"
                  >
                    <Square className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Barge-In Stop</span>
                  </button>
                )}
              </div>
            </div>

            <div className="mt-4 space-y-3">
              {scenario.steps.map((step, idx) => {
                const st = statuses[step.id] ?? "pending";
                const isDone = st === "done";
                const isPaused = st === "paused_tier2";
                const isRunning = st === "running";
                const isCancelled = st === "cancelled";

                return (
                  <div
                    key={step.id}
                    className={`rounded-2xl border p-4 transition-colors ${
                      isPaused
                        ? "border-amber-400/55 bg-amber-950/35"
                        : isDone
                          ? "border-emerald-400/40 bg-emerald-950/20"
                          : isRunning
                            ? "border-sky-400/55 bg-sky-950/25"
                            : isCancelled
                              ? "border-rose-400/35 bg-rose-950/20"
                              : "border-white/10 bg-black/40"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-white/10 text-xs font-mono text-white tabular-nums">
                          {idx + 1}
                        </span>
                        <span className="text-sm font-semibold text-white truncate">
                          {step.label}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-md px-2 py-0.5 text-[11px] font-mono ${
                            step.tier === "TIER_2"
                              ? "bg-amber-400/15 text-amber-300 border border-amber-400/30"
                              : "bg-emerald-400/15 text-emerald-300 border border-emerald-400/30"
                          }`}
                        >
                          {step.tier}
                        </span>
                        <span className="text-xs font-mono text-slate-300 flex items-center gap-1">
                          {isDone && (
                            <CheckCircle2
                              className="h-3.5 w-3.5 text-emerald-400"
                              aria-hidden="true"
                            />
                          )}
                          {isPaused && (
                            <PauseCircle
                              className="h-3.5 w-3.5 text-amber-400"
                              aria-hidden="true"
                            />
                          )}
                          {st}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1.5 text-xs font-mono text-slate-400 break-words">
                      {step.toolName} · {step.detail}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>

          {phase === "paused_tier2" && (
            <div className="rounded-2xl border border-amber-400/50 bg-amber-950/40 p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 text-xs sm:text-sm text-amber-100">
                <ShieldAlert className="h-4 w-4 text-amber-400 shrink-0" aria-hidden="true" />
                <span>Tier-2 nonce active (15 s TTL). Confirm to continue Step 3.</span>
              </div>
              <button
                type="button"
                onClick={handleConfirmTier2}
                className="rounded-full bg-amber-300 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-amber-200 cursor-pointer"
              >
                &ldquo;Haan, Confirm&rdquo;
              </button>
            </div>
          )}

          <div
            className="rounded-xl border border-white/10 bg-black/50 px-4 py-3 text-xs font-mono text-slate-300"
            role="status"
            aria-live="polite"
          >
            {statusLine}
          </div>
        </div>
      </div>
    </section>
  );
}
