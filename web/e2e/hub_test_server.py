"""Isolated ephemeral OMNI-VOICE Core Hub server for Playwright E2E tests."""

from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


def _ensure_repo_sys_path() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    for rel in (
        "shared-contracts",
        "security-policy",
        "audio-pipeline",
        "core-hub",
        "workers",
        "mcp-adapters/windows",
        "mcp-adapters/macos",
        "mcp-adapters/linux",
    ):
        pkg_dir = str(repo_root / rel)
        if pkg_dir not in sys.path:
            sys.path.insert(0, pkg_dir)


async def _seed_e2e_state(
    store: Any,
    kb: Any,
    orch: Any,
    *,
    seed_tour_done: bool = False,
) -> None:
    await store.initialize()
    await kb.ensure_default_documents_source()
    await kb.reindex_all()
    await store.create_reminder(
        kind="timer",
        title="Playwright Tea Timer",
        due_epoch_ms=int(time.time() * 1000) + 420_000,
        tz_name="UTC",
    )
    if seed_tour_done:
        await store.save_onboarding_tour_state(
            {
                "tourVersion": "1.0",
                "completed": True,
                "dismissed": False,
                "currentStepIndex": 9,
                "language": "en",
                "completedStepIds": [
                    "welcome_overview",
                    "connect_ai_brain",
                    "audio_and_mic_setup",
                    "voice_controls_and_bargein",
                    "first_live_command",
                    "security_and_tier2_gate",
                    "reminders_and_routines",
                    "local_knowledge_rag",
                    "pair_android_phone",
                    "hud_tray_and_diagnostics",
                ],
                "updatedUtc": "2026-12-19T00:00:00+00:00",
            }
        )
    await orch.refresh_reminders_cache()
    await orch.refresh_knowledge_status_cache()
    await store.close()


def main() -> None:
    """Parse CLI port and serve an isolated Core Hub on 127.0.0.1."""
    parser = argparse.ArgumentParser(description="Run isolated OMNI-VOICE Core Hub for E2E.")
    parser.add_argument("--port", type=int, default=18765)
    parser.add_argument(
        "--seed-tour-done",
        action="store_true",
        help="Seed Guided Tour as completed so legacy console E2E avoids auto-launching the tour.",
    )
    args = parser.parse_args()

    _ensure_repo_sys_path()

    import uvicorn
    from core_hub.app import create_app
    from core_hub.config import HubSettings
    from core_hub.memory_store import AsyncSQLiteMemoryStore
    from core_hub.orchestrator import OmniOrchestrator
    from core_hub.vector_index import HybridKnowledgeStore, LocalOnnxEmbedder
    from security_policy import PathGuard
    from shared_contracts import FileScope

    with tempfile.TemporaryDirectory(prefix="omni_pw_e2e_") as tmp_str:
        tmp_dir = Path(tmp_str)
        docs_dir = tmp_dir / "Documents"
        docs_dir.mkdir(parents=True)
        (docs_dir / "omni_notes.md").write_text(
            "OMNI-VOICE Architecture Guide: FastAPI Core Hub runs locally on SQLite WAL.",
            encoding="utf-8",
        )
        (docs_dir / "sprint_goals.txt").write_text(
            "Wave 1 ships persistent reminders, local knowledge search, and Hindi Piper TTS.",
            encoding="utf-8",
        )

        settings = HubSettings(
            sqlite_db_path=tmp_dir / "omni.db",
            audit_log_path=tmp_dir / "audit.jsonl",
            secret_vault_path=tmp_dir / "secrets.enc",
            local_only_mode=True,
            enable_mdns_discovery=False,
            auto_register_host_spoke=False,
        )
        store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
        guard = PathGuard(roots={FileScope.DOCUMENTS: docs_dir, FileScope.WORKSPACE: tmp_dir})
        kb = HybridKnowledgeStore(store, guard, embedder=LocalOnnxEmbedder(embed_fn=None))
        orch = OmniOrchestrator(
            settings=settings,
            memory_store=store,
            path_guard=guard,
            knowledge_store=kb,
        )
        asyncio.run(_seed_e2e_state(store, kb, orch, seed_tour_done=bool(args.seed_tour_done)))

        app = create_app(
            settings=settings,
            orchestrator=orch,
            probe_keys_on_start=False,
            enable_mdns_on_start=False,
        )
        uvicorn.run(app, host="127.0.0.1", port=int(args.port), log_level="warning")


if __name__ == "__main__":
    main()
