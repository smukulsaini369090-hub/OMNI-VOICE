---
trigger: always_on
description: "4-ID accuracy-first workspace harness: blast-radius hygiene, zero placeholders, PS 5.1 verification, 3-attempt circuit breaker, and zero-loss .agents/HANDOFF.md rotation."
---

# Antigravity Accuracy-First Harness (4-Account Pro/Hydrogen Pool)

## 1. Accuracy-First Reasoning & Blast-Radius Protocol
1. **Strongest-Model Execution:** Optimize for first-pass correctness, complete edge-case handling, and clean architecture over token austerity. Never downgrade logic, refactoring, or debugging to weak heuristics when deep reasoning is required.
2. **Locate Before Reading:** Map symbols and call-sites first with `rg`, `fd`, or `ast-grep`, then read targeted line ranges (`<=150` lines) in parallel batches. Never scan `node_modules/`, `.venv/`, `venv/`, `__pycache__/`, `.git/`, `dist/`, `build/`, `.next/`, `.gradle/`, or `.idea/`.
3. **Cross-File Contracts First:** Trace callers, shared types, and schemas before multi-file edits. Prefer minimal, surgical diffs over blind full-file rewrites.
4. **Live Docs Grounding:** Resolve current library APIs via `context7` before writing unfamiliar framework/SDK code.

## 2. Zero-Placeholder Production Mandate
1. **Strict Completeness:** Never emit `// TODO`, `// rest of code`, `...`, `pass`, `NotImplementedError`, stubbed handlers, or silent mock fallbacks unless explicitly requested.
2. **Resource & Boundary Safety:** Validate inputs at system boundaries, emit explicit typed errors, and release subprocesses, temp files, and GPU/VRAM allocations cleanly on failure.

## 3. Closed-Loop Verification & 3-Attempt Circuit Breaker
1. **Empirical Post-Edit Gate:** Never report Done until exact typecheck, lint, unit/integration tests, and build/smoke checks run **after** the final edit and pass with zero failures.
2. **Clean Signal Output (`rtk`):** Use `rtk` (`rtk git status`, `rtk git diff`, `rtk rg`, `rtk tsc`, `rtk vitest`, `rtk pytest`) to keep verification output crisp and prevent context noise; re-run raw if any trace truncates.
3. **Windows PowerShell 5.1 Hygiene:** Never chain commands with `&&` or `||`; use `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`. Never write UTF-8 files via `Set-Content -Encoding UTF8` (adds BOM); use `UTF8Encoding($false)` or Python `encoding="utf-8"`. Pass multi-line Python via `@' ... '@ | python -`.
4. **3-Attempt Circuit Breaker -> Escalate to ID 4:** If the exact same failure persists across **3 consecutive fix attempts**, STOP editing immediately. Update `.agents/HANDOFF.md` with exact error output, failed hypotheses, and target symbols, then instruct rotating to **ID 4 (Debugger)** in a fresh session.

## 4. Zero-Context-Rot & Cross-Account Handoff (`.agents/HANDOFF.md`)
1. **Anti-Rot Rotation Threshold:** Context accuracy degrades long before hard limits. Proactively suggest `/compact <milestone>` after major green builds, and mandate a **Session / ID Handoff** via `.agents/HANDOFF.md` at **`~150k–200k` tokens** (hard ceiling `250k`), after `20+` heavy edit turns, on 3-strike escalation, or whenever switching Gemini Advanced IDs.
2. **Side-Thread Isolation:** Use `/btw` (or **ID 4**) for syntax lookups, doc checks, and side debugging so primary build context stays clean.
3. **Mandatory `.agents/HANDOFF.md` Schema (`<45` lines):** Before ending any multi-step work block or switching accounts, write/overwrite `.agents/HANDOFF.md` containing ONLY:
   - `Role & Target ID`: Current ID -> Next recommended ID (`ID 1`–`ID 4`)
   - `Goal & Phase`: 1-line objective and milestone state
   - `Completed`: Verified finished items only
   - `Edited Files & Locks`: Exact relative paths changed + active `git worktree` / file-ownership lock
   - `Checks (Pass / Fail)`: Exact commands last run and real outcomes (mark unrun checks explicitly)
   - `Blockers / Hypotheses`: Active 3-strike trace or `None`
   - `Next Action (10s Resume)`: Exact command/prompt for the incoming ID

## 5. Safety, Hardware & Git Boundaries
1. **App Runtime vs. Coding Pool:** Keep target app runtime stacks zero-cost/local-first where specified (e.g., RTX 3050 6 GB VRAM bounds, Ollama/FFmpeg local pipelines); use full 4-ID Pro/Hydrogen agent intelligence during development.
2. **Secret & Git Safety:** Never print/commit `.env`, `*.key`, `*.pem`, `*.jks`, or `google-services.json` (mask `XXXX...YYYY`). Never execute `git push`, force-reset, branch delete, or destructive disk/DB drops without explicit confirmation.
