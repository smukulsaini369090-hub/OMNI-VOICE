"""Phase 2 soak, chaos, and fuzz regression tests for OMNI-VOICE."""

from __future__ import annotations

import asyncio
import time
import zipfile
from pathlib import Path

import pytest
from core_hub.mcp_router import McpRouter, ReverseMcpSessionTransport
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.vector_index import (
    DocumentExtractionError,
    decode_vector_blob,
    extract_document_text,
)
from core_hub.vision_stream import validate_jpeg_payload
from shared_contracts import OsPlatform
from workers.focus_guard import FocusGuard, FocusState
from workers.scheduler import ReminderFireEvent, ReminderSchedulerWorker


async def test_soak_reverse_mcp_sse_connect_disconnect_cycles_no_leaks() -> None:
    router = McpRouter()
    baseline_tasks = {t for t in asyncio.all_tasks() if not t.done()}

    for i in range(120):
        session_id = f"sess_soak_{i}"
        out_q: asyncio.Queue[str] = asyncio.Queue(maxsize=64)
        pending: dict[str, asyncio.Future[dict[str, object]]] = {}
        sse_ready = asyncio.Event()
        sse_ready.set()
        closed = asyncio.Event()
        transport = ReverseMcpSessionTransport(
            platform=OsPlatform.ANDROID,
            session_id=session_id,
            outbound_queue=out_q,
            pending_outbound=pending,
            sse_ready_event=sse_ready,
            closed_event=closed,
            device_id=f"dev_{i % 4}",
            device_label=f"Pixel-{i % 4}",
        )
        router.register_spoke(OsPlatform.ANDROID, transport)

        # Launch a pending outbound call then disconnect abruptly
        pending_task = asyncio.create_task(
            transport.call_tool("system.media", {"command": "pause"})
        )
        await asyncio.sleep(0)
        transport.fail_pending(f"disconnect_{i}")
        res = await pending_task
        assert res.ok is False
        router.unregister_spoke(OsPlatform.ANDROID)
        await transport.close()
        assert len(pending) == 0

    await router.close()
    await asyncio.sleep(0)
    remaining_tasks = {t for t in asyncio.all_tasks() if not t.done()} - baseline_tasks
    assert remaining_tasks == set()


async def test_soak_concurrent_sqlite_wal_writes_and_pruning(tmp_path: Path) -> None:
    store = AsyncSQLiteMemoryStore(tmp_path / "wal_soak.db")
    await store.initialize()
    try:
        src = await store.upsert_knowledge_source(
            source_id="src_docs",
            scope="documents",
            root_rel_path="",
            enabled=True,
        )
        now_ms = int(time.time() * 1000)

        async def _writer(worker_id: int) -> None:
            for step in range(4):
                await store.upsert_memory(
                    f"mem_{worker_id}_{step}",
                    f"value-{worker_id}-{step}",
                    category="note",
                )
                await store.create_reminder(
                    kind="reminder",
                    title=f"Rem {worker_id}-{step}",
                    due_epoch_ms=now_ms + 60_000 + step,
                )
                await store.replace_file_chunks(
                    source_id=src.source_id,
                    scope="documents",
                    rel_path=f"doc_{worker_id}.md",
                    mtime_ns=step + 1,
                    sha256=f"{worker_id:02d}{step:02d}" + ("0" * 60),
                    chunks=[f"chunk {worker_id} {step}"],
                    embedding_blobs=[None],
                )
                await store.append_turn("s1", "user", f"hello {worker_id} {step}")
                if step % 2 == 0:
                    await store.prune_stale_records(
                        max_recent_turns=40,
                        now_epoch_ms=now_ms,
                        checkpoint_wal=False,
                    )

        await asyncio.gather(*[_writer(i) for i in range(12)])
        await store.prune_stale_records(
            max_recent_turns=40,
            now_epoch_ms=now_ms,
            checkpoint_wal=True,
        )
        counts = await store.get_table_row_counts()
        assert counts["user_memories"] == 48
        assert counts["scheduled_reminders"] == 48
        assert counts["knowledge_chunks"] == 12
        assert counts["recent_turns"] == 40
    finally:
        await store.close()


def test_chaos_malformed_pdf_docx_jpeg_and_vector_inputs(tmp_path: Path) -> None:
    # 1. Truncated/corrupt PDF
    bad_pdf = tmp_path / "corrupt.pdf"
    bad_pdf.write_bytes(b"%PDF-1.7\nnot-a-valid-xref-table")
    with pytest.raises(DocumentExtractionError):
        extract_document_text(bad_pdf)

    # 2. Corrupt non-ZIP DOCX
    bad_zip_docx = tmp_path / "bad.docx"
    bad_zip_docx.write_bytes(b"NOT_A_ZIP_HEADER")
    with pytest.raises(DocumentExtractionError):
        extract_document_text(bad_zip_docx)

    # 3. DOCX missing word/document.xml
    missing_xml_docx = tmp_path / "missing.docx"
    with zipfile.ZipFile(missing_xml_docx, "w") as zf:
        zf.writestr("other.xml", "<root/>")
    with pytest.raises(DocumentExtractionError):
        extract_document_text(missing_xml_docx)

    # 4. DOCX with XXE / malformed XML
    xxe_docx = tmp_path / "xxe.docx"
    with zipfile.ZipFile(xxe_docx, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<w:document><w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>",
        )
    with pytest.raises(DocumentExtractionError):
        extract_document_text(xxe_docx)

    # 5. Malformed JPEG payloads
    for bad_jpeg in (b"", b"not-a-jpeg", b"\xff\xd8\xff\xe0" + b"\x00" * 16):
        with pytest.raises(ValueError):
            validate_jpeg_payload(bad_jpeg, max_payload_bytes=4096, verify_decode=True)

    # 6. Corrupted vector blob
    with pytest.raises(ValueError):
        decode_vector_blob(b"\x00\x01\x02")


async def test_chaos_corrupted_jsonrpc_response_on_reverse_mcp(tmp_path: Path) -> None:
    from core_hub.app import create_app
    from core_hub.config import HubSettings
    from fastapi.testclient import TestClient

    bearer = "soak_test_bearer_token_123456"
    settings = HubSettings(
        sqlite_db_path=tmp_path / "fuzz.db",
        audit_log_path=tmp_path / "actions.jsonl",
        secret_vault_path=tmp_path / "vault.bin",
        streamable_http_bearer_token=bearer,
        local_only_mode=True,
        auto_register_host_spoke=False,
        enable_mdns_discovery=False,
    )
    app = create_app(settings=settings, probe_keys_on_start=False, enable_mdns_on_start=False)
    with TestClient(app) as client:
        headers = {
            "Authorization": f"Bearer {bearer}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        # Malformed JSON body must fail closed cleanly with 4xx, never 5xx
        bad_json = client.post("/mcp", headers=headers, content=b"{corrupt")
        assert 400 <= bad_json.status_code < 500
        # Unknown JSON-RPC response shape must fail closed cleanly with 4xx
        bad_rpc = client.post(
            "/mcp",
            headers=headers,
            json={"not": "valid", "id": "ghost"},
        )
        assert 400 <= bad_rpc.status_code < 500


async def test_chaos_reminder_focusguard_toggle_and_cancel_races(tmp_path: Path) -> None:
    store = AsyncSQLiteMemoryStore(tmp_path / "race.db")
    await store.initialize()
    try:
        active_flag = [True]
        now_ms = [1_700_000_000_000]
        fired: list[ReminderFireEvent] = []

        class _ToggleFocus(FocusGuard):
            async def aevaluate(self) -> FocusState:
                reason = "meeting" if active_flag[0] else None
                return FocusState(active=active_flag[0], reason=reason)

        async def _on_due(event: ReminderFireEvent) -> None:
            fired.append(event)

        scheduler = ReminderSchedulerWorker(
            store=store,
            on_due=_on_due,
            focus_guard=_ToggleFocus(),
            now_ms_fn=lambda: now_ms[0],
            tick_seconds=0.05,
        )
        rem = await store.create_reminder(
            kind="reminder",
            title="Stretch Break",
            due_epoch_ms=now_ms[0],
        )

        # Repeated ticks while FocusGuard is ON must emit focus_suppressed ONCE, never storm
        for _ in range(5):
            await scheduler.tick_once()
        suppressed = [e for e in fired if e.focus_suppressed]
        assert len(suppressed) == 1

        # Flip FocusGuard OFF -> reminder rings cleanly once
        active_flag[0] = False
        await scheduler.tick_once()
        await scheduler.tick_once()
        ringing_events = [e for e in fired if not e.focus_suppressed]
        assert len(ringing_events) == 1

        # Concurrent dismiss + snooze race leaves consistent non-ringing state
        await asyncio.gather(
            scheduler.dismiss_active(rem.reminder_id),
            scheduler.snooze_active(rem.reminder_id, minutes=5),
        )
        assert not scheduler.has_ringing_reminder()
        final_rec = await store.get_reminder(rem.reminder_id)
        assert final_rec is not None
        assert final_rec.status in {"dismissed", "snoozed"}
        await scheduler.stop()
    finally:
        await store.close()
