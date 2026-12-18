"""Wave 1 HTTP, WebSocket, CSP, and HUD integration tests for reminders, knowledge & models."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from core_hub.app import _inspect_local_models_status, create_app
from core_hub.config import HubSettings
from core_hub.console import OPERATOR_CONSOLE_HTML, render_operator_console_html
from core_hub.hud import FLOATING_HUD_HTML, render_floating_hud_html
from core_hub.memory_store import AsyncSQLiteMemoryStore, VoiceRoutineStepData
from core_hub.orchestrator import OmniOrchestrator
from core_hub.vector_index import HybridKnowledgeStore, LocalOnnxEmbedder
from fastapi.testclient import TestClient
from security_policy import PathGuard
from shared_contracts import FileScope


def _make_settings(tmp_path: Path) -> HubSettings:
    return HubSettings(
        sqlite_db_path=tmp_path / "omni.db",
        audit_log_path=tmp_path / "audit.jsonl",
        secret_vault_path=tmp_path / "secrets.enc",
        local_only_mode=True,
        enable_mdns_discovery=False,
        auto_register_host_spoke=False,
    )


def test_wave1_csp_zero_innerhtml_and_ui_markup_present(tmp_path: Path) -> None:
    assert "innerHTML" not in OPERATOR_CONSOLE_HTML
    assert "innerHTML" not in FLOATING_HUD_HTML
    rendered_console = render_operator_console_html("2.8.2", ui_token="tok-abc")
    rendered_hud = render_floating_hud_html("2.8.2", ui_token="tok-abc")
    assert 'id="reminders-panel"' in rendered_console
    assert 'id="knowledge-panel"' in rendered_console
    assert 'id="hud-timer-pill"' in rendered_hud
    assert "/api/reminders" in rendered_console
    assert "/api/knowledge/" in rendered_console
    assert "scroll-margin-top:" in rendered_console
    assert "stripUntrustedSnippet" in rendered_console
    assert "\x08" not in rendered_console
    assert "formatReminderDue" in rendered_console
    assert "omni_onboarding_dismissed" in rendered_console
    assert "ollama pull qwen2.5:3b" not in rendered_console
    assert "snooze_reminder" in rendered_hud
    assert "dismiss_reminder" in rendered_hud

    # Inspect local optional model readiness helper without crashing when absent
    status_dict = _inspect_local_models_status()
    assert "piperHiTtsReady" in status_dict
    assert "minilmReady" in status_dict


@pytest.mark.asyncio
async def test_reminders_and_knowledge_http_ui_token_read_and_crud(tmp_path: Path) -> None:
    docs_root = tmp_path / "Documents"
    sub = docs_root / "notes"
    sub.mkdir(parents=True)
    (docs_root / "guide.md").write_text("Wave 1 reminder and knowledge hub.", encoding="utf-8")
    (sub / "sprint.md").write_text("Secret plan token sk-proj-not-logged.", encoding="utf-8")

    settings = _make_settings(tmp_path)
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    guard = PathGuard(roots={FileScope.DOCUMENTS: docs_root, FileScope.WORKSPACE: tmp_path})
    kb = HybridKnowledgeStore(store, guard, embedder=LocalOnnxEmbedder(embed_fn=None))
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        path_guard=guard,
        knowledge_store=kb,
    )
    app = create_app(
        settings=settings,
        orchestrator=orch,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
        require_ui_token=True,
    )
    ui_tok = str(app.state.ui_session_token)
    headers = {"X-Omni-UI-Token": ui_tok}

    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 54321))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client,
    ):
        # X-Omni-UI-Token MUST be enforced even on sensitive GET routes
        r_unauth_rem = await client.get("/api/reminders")
        assert r_unauth_rem.status_code == 401
        r_unauth_kb = await client.get("/api/knowledge/status")
        assert r_unauth_kb.status_code == 401

        # Create Tier-2 routine and verify reminder rejection (403)
        await store.upsert_routine(
            name="Shutdown",
            trigger_phrases=["shutdown"],
            description="Tier 2",
            steps=[
                VoiceRoutineStepData(
                    tool_name="system.power",
                    arguments={"action": "shutdown"},
                )
            ],
            routine_id="rtn_t2",
        )
        r_bad_rtn = await client.post(
            "/api/reminders",
            headers=headers,
            json={"kind": "reminder", "title": "Bad", "durationSeconds": 60, "routineId": "rtn_t2"},
        )
        assert r_bad_rtn.status_code == 403

        # Reminder full CRUD lifecycle
        r_create = await client.post(
            "/api/reminders",
            headers=headers,
            json={"kind": "timer", "title": "Coffee", "whenText": "in 5 minutes"},
        )
        assert r_create.status_code == 200
        rid = str(r_create.json()["reminder"]["reminderId"])

        r_list = await client.get("/api/reminders", headers=headers)
        assert r_list.status_code == 200
        assert any(item["reminderId"] == rid for item in r_list.json()["reminders"])

        r_tog = await client.post(f"/api/reminders/{rid}/toggle", headers=headers)
        assert r_tog.status_code == 200
        assert r_tog.json()["reminder"]["status"] == "paused"

        r_tog2 = await client.post(f"/api/reminders/{rid}/toggle", headers=headers)
        assert r_tog2.status_code == 200
        assert r_tog2.json()["reminder"]["status"] == "scheduled"

        r_snooze = await client.post(
            f"/api/reminders/{rid}/snooze",
            headers=headers,
            json={"minutes": 7},
        )
        assert r_snooze.status_code == 200
        assert r_snooze.json()["reminder"]["status"] == "snoozed"

        r_dismiss = await client.post(f"/api/reminders/{rid}/dismiss", headers=headers)
        assert r_dismiss.status_code == 200
        assert r_dismiss.json()["reminder"]["status"] == "dismissed"

        r_del = await client.delete(f"/api/reminders/{rid}", headers=headers)
        assert r_del.status_code == 200
        assert r_del.json()["deleted"] is True

        # Knowledge source + traversal block + reindex + query + remove
        r_bad_src = await client.post(
            "/api/knowledge/sources",
            headers=headers,
            json={"scope": "documents", "relativeSubdir": "../../etc"},
        )
        assert r_bad_src.status_code in {403, 422}

        r_add_src = await client.post(
            "/api/knowledge/sources",
            headers=headers,
            json={"scope": "documents", "relativeSubdir": "notes"},
        )
        assert r_add_src.status_code == 200
        src_id = str(r_add_src.json()["source"]["sourceId"])

        r_reidx = await client.post("/api/knowledge/reindex", headers=headers)
        assert r_reidx.status_code == 200
        assert int(r_reidx.json()["status"]["documents_count"]) >= 1

        r_query = await client.post(
            "/api/knowledge/query",
            headers=headers,
            json={"query": "reminder knowledge hub", "scope": "documents"},
        )
        assert r_query.status_code == 200
        assert int(r_query.json()["count"]) >= 1

        r_rm_src = await client.delete(f"/api/knowledge/sources/{src_id}", headers=headers)
        assert r_rm_src.status_code == 200

        # CSP header check on rendered Console & HUD
        r_console = await client.get("/")
        assert r_console.status_code == 200
        assert "'sha256-" in r_console.headers.get("Content-Security-Policy", "")
        r_hud = await client.get("/hud")
        assert r_hud.status_code == 200
        assert "'sha256-" in r_hud.headers.get("Content-Security-Policy", "")


def test_ws_ui_and_ws_audio_reminder_controls_and_floating_hud(tmp_path: Path) -> None:
    import scripts.floating_hud as fh

    docs_root = tmp_path / "Documents"
    docs_root.mkdir()
    settings = _make_settings(tmp_path)
    store = AsyncSQLiteMemoryStore(settings.sqlite_db_path)
    guard = PathGuard(roots={FileScope.DOCUMENTS: docs_root, FileScope.WORKSPACE: tmp_path})
    kb = HybridKnowledgeStore(store, guard, embedder=LocalOnnxEmbedder(embed_fn=None))
    orch = OmniOrchestrator(
        settings=settings,
        memory_store=store,
        path_guard=guard,
        knowledge_store=kb,
    )
    app = create_app(
        settings=settings,
        orchestrator=orch,
        probe_keys_on_start=False,
        enable_mdns_on_start=False,
    )
    ui_tok = str(app.state.ui_session_token)
    bearer = settings.streamable_http_bearer_token

    with TestClient(app) as client:
        r_rem = client.post(
            "/api/reminders",
            headers={"X-Omni-UI-Token": ui_tok},
            json={"kind": "alarm", "title": "Standup", "durationSeconds": 5},
        )
        assert r_rem.status_code == 200
        rid = str(r_rem.json()["reminder"]["reminderId"])

        with (
            client.websocket_connect(f"/ws/ui?ui_token={ui_tok}") as ws_ui,
            client.websocket_connect(
                "/ws/audio", headers={"Authorization": f"Bearer {bearer}"}
            ) as ws_audio,
        ):
            init_msg: dict[str, Any] = {}
            for _ in range(6):
                candidate = json.loads(ws_ui.receive_text())
                if candidate.get("type") == "state_snapshot":
                    init_msg = candidate
                    break
            assert init_msg.get("type") == "state_snapshot"
            assert "activeReminders" in init_msg

            # Verify /ws/audio ping + real 1s scheduled alarm firing -> best-effort alarm_ring push
            ws_audio.send_text(json.dumps({"type": "ping"}))
            assert json.loads(ws_audio.receive_text())["type"] == "pong"

            r_due = client.post(
                "/api/reminders",
                headers={"X-Omni-UI-Token": ui_tok},
                json={"kind": "alarm", "title": "QuickRing", "durationSeconds": 1},
            )
            assert r_due.status_code == 200
            due_rid = str(r_due.json()["reminder"]["reminderId"])

            # Wait up to ~3s for background ReminderSchedulerWorker tick_once to emit alarm_ring
            got_alarm_ring = False
            saw_chime_pcm = False
            for _ in range(20):
                ws_audio.send_text(json.dumps({"type": "ping"}))
                # Drain any queued alarm_ring / binary chime / pong frames from this tick
                while True:
                    msg_ev = ws_audio.receive()
                    raw_txt = msg_ev.get("text")
                    raw_bin = msg_ev.get("bytes")
                    if raw_bin:
                        saw_chime_pcm = True
                    if raw_txt:
                        parsed = json.loads(raw_txt)
                        if parsed.get("type") == "alarm_ring":
                            got_alarm_ring = True
                        elif parsed.get("type") == "pong":
                            break
                if got_alarm_ring:
                    break
                time.sleep(0.15)
            assert got_alarm_ring is True
            assert saw_chime_pcm is True

            ws_ui.send_text(json.dumps({"type": "dismiss_reminder", "reminderId": due_rid}))
            snap_msg = json.loads(ws_ui.receive_text())
            assert "type" in snap_msg
            ws_ui.send_text(
                json.dumps({"type": "snooze_reminder", "reminderId": rid, "minutes": 5})
            )

    # Verify floating_hud reminder approval + action mapping cleanly
    st = fh.HudState(connected=True)
    due_epoch = int(time.time() * 1000) + 180_000
    st2 = fh.reduce_hud_event(
        st,
        {
            "type": "state_snapshot",
            "ringingReminder": {"reminderId": "rem-1", "kind": "alarm", "title": "Wake"},
            "activeReminders": [
                {"reminderId": "rem-1", "kind": "alarm", "title": "Wake", "dueEpochMs": due_epoch}
            ],
        },
        now_mono=100.0,
    )
    assert st2.approval is not None
    assert st2.approval.kind == "reminder"
    assert st2.next_timer_label is not None
    action_snooze = fh.build_approval_action_payload(st2.approval, approved=True)
    action_dismiss = fh.build_approval_action_payload(st2.approval, approved=False)
    assert action_snooze["type"] == "snooze_reminder"
    assert action_dismiss["type"] == "dismiss_reminder"
