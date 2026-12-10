---
name: fullstack-genai-free-tier
description: >-
  Type-safe Next.js App Router, FastAPI, Pydantic v2, Zod, and zero-cost google-genai + local Ollama cascade patterns.
  Trigger when implementing API routes, DB schemas, structured LLM outputs, caching, or 429/offline rate-limit fallbacks.
  Do NOT load for GLSL shaders, FFmpeg transcoding, CSS color tokens, or C++ NDK/JNI.
---

# Full-Stack Web & Zero-Cost AI Orchestration

## 1. Stack Patterns & API Hygiene
- **Contract-First Validation:** Define Pydantic v2 (`model_config = ConfigDict(strict=True, extra="forbid")`) or Zod schemas before route logic. Return deterministic HTTP codes (`400`, `401`, `403`, `404`, `422`, `429`, `500`) and uniform JSON errors (`{"error":{"code":"...","message":"..."}}`).
- **Official `google-genai` SDK Only:** Use `google-genai` (`from google import genai` / `@google/genai`). Never import deprecated `google-generativeai`. Enforce structured JSON via `response_schema`.
- **Zero-Cost 429 Survival Cascade:**
  1. Check local SQLite/LRU TTL cache first (hash normalized prompt + model + schema version).
  2. Enforce `<=15s` request timeouts and bounded jittered retry (max 2 retries on transient `503`, fail fast on quota exhaustion).
  3. Cascade automatically on `429`/missing key to local `Ollama` (`http://127.0.0.1:11434`, `<=4B`/`7B` Q4 models fitting 6 GB VRAM) or deterministic heuristic fallback.
- **Async Non-Blocking:** Never call `time.sleep`, sync `requests`, or blocking disk I/O inside `async def` FastAPI routes or Next.js Edge handlers.

## 2. Anti-Pattern & Bug-Prevention Checklist
- [ ] **No Deprecated SDKs or Raw Prompt Parsing:** Reject regex-parsed LLM JSON; use native `response_schema` + strict Pydantic/Zod validation.
- [ ] **No Unbounded LLM Loops:** Cap automated tool/retry loops and stream responses cleanly with `AbortController` / cancellation handling.
- [ ] **No Secret Leakage to Client Bundles:** Keep keys strictly server-side (`process.env` / `.env` excluded from `NEXT_PUBLIC_*`).
- [ ] **Context7 Grounding:** Query `context7` (`resolve-library-id` -> `query-docs`) before writing unfamiliar Next.js/FastAPI/`google-genai` signatures.

## 3. Domain Verification Commands (PowerShell 5.1)
```powershell
rtk tsc --noEmit
rtk vitest run
rtk pytest -q
rg -n "google-generativeai|NEXT_PUBLIC_.*KEY" src app api
```
- Run smoke test verifying `422` on malformed payload and graceful `429`/missing-key fallback without unhandled stack traces.
