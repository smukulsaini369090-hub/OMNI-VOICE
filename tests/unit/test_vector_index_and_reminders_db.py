"""Unit tests for Wave 1 C1 reminder persistence and C3 hybrid semantic memory & knowledge RAG."""

from __future__ import annotations

import io
import sys
import time
import types
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from core_hub.memory_store import AsyncSQLiteMemoryStore
from core_hub.vector_index import (
    HybridKnowledgeStore,
    LocalOnnxEmbedder,
    WordPieceTokenizer,
    build_fts5_match_query,
    chunk_text,
    cosine_top_k,
    decode_vector_blob,
    encode_vector_blob,
    extract_document_text,
    reciprocal_rank_fusion,
)
from security_policy.path_guard import PathGuard, PathSecurityError
from shared_contracts.tool_schemas import FileScope


def _build_minimal_vocab(tmp_path: Path) -> Path:
    vocab_tokens = [
        "[PAD]",
        "[UNK]",
        "[CLS]",
        "[SEP]",
        "hello",
        "world",
        "omni",
        "voice",
        "##ing",
        "python",
        "doc",
        "alarm",
        "coffee",
    ]
    vocab_path = tmp_path / "vocab.txt"
    vocab_path.write_text("\n".join(vocab_tokens) + "\n", encoding="utf-8")
    return vocab_path


def _write_minimal_docx(
    path: Path, paragraphs: list[str], *, xml_override: str | None = None
) -> None:
    body_xml = xml_override or (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>"
        + "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
        + "</w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", body_xml.encode("utf-8"))


def _write_text_pdf(path: Path, text: str, *, password: str | None = None) -> None:
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_ref = writer._add_object(font)
    resources = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
    )
    page[NameObject("/Resources")] = resources
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = DecodedStreamObject()
    stream.set_data(f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("ascii"))
    stream_ref = writer._add_object(stream)
    page[NameObject("/Contents")] = stream_ref
    if password is not None:
        writer.encrypt(password)
    buf = io.BytesIO()
    writer.write(buf)
    path.write_bytes(buf.getvalue())


def _deterministic_embed(texts: Any) -> np.ndarray[Any, np.dtype[np.float32]]:
    vectors: list[np.ndarray[Any, np.dtype[np.float32]]] = []
    for txt in texts:
        low = str(txt).lower()
        vec = np.zeros(384, dtype=np.float32)
        if any(tok in low for tok in ("chai", "tea", "beverage", "masala", "coffee")):
            vec[0] += 1.0
        if any(tok in low for tok in ("resume", "engineer", "fastapi", "python", "architecture")):
            vec[1] += 1.0
        if any(tok in low for tok in ("alarm", "morning", "schedule", "timer")):
            vec[2] += 1.0
        if np.linalg.norm(vec) <= 1e-6:
            vec[3] = 1.0
        vec /= np.float32(np.linalg.norm(vec))
        vectors.append(vec)
    return np.stack(vectors, axis=0)


def test_wordpiece_tokenizer_and_onnx_embedder_idle_unload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vocab_path = _build_minimal_vocab(tmp_path)
    tok = WordPieceTokenizer.from_vocab_file(vocab_path, max_length=16)
    pieces = tok.tokenize("Hello OMNI voicing!")
    assert "hello" in pieces
    assert "omni" in pieces
    assert tok.vocab_size == 13

    ids, mask, ttypes = tok.encode_batch(["hello", "world python"])
    assert ids.shape == (2, 16)
    assert mask.shape == (2, 16)
    assert int(mask[0].sum()) == 3
    assert int(ttypes.sum()) == 0

    model_file = tmp_path / "minilm.onnx"
    model_file.write_bytes(b"fake-onnx")
    providers_used: list[list[str]] = []

    class _FakeSess:
        def get_inputs(self) -> list[Any]:
            return [
                types.SimpleNamespace(name="input_ids"),
                types.SimpleNamespace(name="attention_mask"),
                types.SimpleNamespace(name="token_type_ids"),
            ]

        def run(self, _out: Any, feed: dict[str, Any]) -> list[Any]:
            batch, seq = feed["input_ids"].shape
            out = np.ones((batch, seq, 384), dtype=np.float32)
            return [out]

    class _FakeSessOpts:
        intra_op_num_threads: int = 0
        inter_op_num_threads: int = 0

    def _make_session(_path: str, *, sess_options: Any, providers: list[str]) -> _FakeSess:
        assert sess_options.intra_op_num_threads == 1
        providers_used.append(providers)
        return _FakeSess()

    monkeypatch.setitem(
        sys.modules,
        "onnxruntime",
        types.SimpleNamespace(SessionOptions=_FakeSessOpts, InferenceSession=_make_session),
    )

    embedder = LocalOnnxEmbedder(model_file, vocab_path, max_length=16, idle_unload_seconds=0.01)
    assert embedder.available() is True
    assert embedder.is_loaded is False

    vec = embedder.embed_text("hello world")
    assert vec.shape == (384,)
    assert abs(float(np.linalg.norm(vec)) - 1.0) < 1e-4
    assert providers_used == [["CPUExecutionProvider"]]
    assert embedder.is_loaded is True

    time.sleep(0.02)
    assert embedder.unload_if_idle() is True
    assert embedder.is_loaded is False

    top_cos = cosine_top_k(
        [1.0, 0.0],
        ["a", "b"],
        np.array([[1.0, 0.0], [0.0, 1.0]], dtype=np.float32),
    )
    assert top_cos[0][0] == "a"
    fused = reciprocal_rank_fusion(["c1", "c2"], ["c2", "c3"])
    assert fused[0][0] == "c2"
    assert '"hello"' in build_fts5_match_query("hello; DROP TABLE knowledge_chunks;")


def test_document_extractors_docx_zipbomb_pdf_and_chunking(tmp_path: Path) -> None:
    docx_ok = tmp_path / "notes.docx"
    _write_minimal_docx(docx_ok, ["First project goal.", "Second architecture detail."])
    text_docx = extract_document_text(docx_ok)
    assert "First project goal." in text_docx
    assert "Second architecture detail." in text_docx

    # Oversized uncompressed XML must fail closed cleanly before parsing
    bomb_docx = tmp_path / "bomb.docx"
    _write_minimal_docx(
        bomb_docx,
        [],
        xml_override="<w:document>" + ("A" * 10_500_000) + "</w:document>",
    )
    with pytest.raises(Exception, match="zip-bomb|exceeds"):
        extract_document_text(bomb_docx)

    pdf_ok = tmp_path / "resume.pdf"
    _write_text_pdf(pdf_ok, "Mukul Saini FastAPI Voice Systems")
    text_pdf = extract_document_text(pdf_ok)
    assert "FastAPI" in text_pdf

    pdf_enc = tmp_path / "secret.pdf"
    _write_text_pdf(pdf_enc, "Top secret", password="1234")
    with pytest.raises(Exception, match="Encrypted PDF"):
        extract_document_text(pdf_enc)

    chunks = chunk_text(" ".join(f"word{i}" for i in range(120)), max_chars=120, overlap_chars=25)
    assert len(chunks) >= 4
    assert all(len(c) <= 120 for c in chunks)

    raw_vec = np.arange(384, dtype=np.float32)
    assert np.allclose(decode_vector_blob(encode_vector_blob(raw_vec)), raw_vec)


async def test_memory_store_reminders_crud_and_hybrid_user_memory_recall(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "omni_wave1.db"
    embedder = LocalOnnxEmbedder(embed_fn=_deterministic_embed)
    store = AsyncSQLiteMemoryStore(db_path, embedder=embedder)
    await store.initialize()
    try:
        # 1. Reminder CRUD lifecycle
        now_ms = 1_765_000_000_000
        created = await store.create_reminder(
            kind="timer",
            title="Turn off oven\x1b[31m",
            due_epoch_ms=now_ms - 5_000,
            local_time_hhmm="07:30",
            tz_name="Asia/Kolkata",
            rrule=None,
            target_device="host",
        )
        assert created.kind == "timer"
        assert "Turn off oven" in created.title
        assert "\x1b" not in created.title

        due = await store.list_due_reminders(now_ms)
        assert [r.reminder_id for r in due] == [created.reminder_id]

        ringing = await store.update_reminder_state(created.reminder_id, status="ringing")
        assert ringing is not None and ringing.status == "ringing"
        assert await store.list_due_reminders(now_ms) == []

        snoozed = await store.update_reminder_state(
            created.reminder_id,
            status="snoozed",
            due_epoch_ms=now_ms + 300_000,
            snooze_count=1,
        )
        assert snoozed is not None and snoozed.snooze_count == 1
        assert len(await store.list_reminders(statuses=("snoozed",))) == 1

        dismissed = await store.update_reminder_state(created.reminder_id, status="dismissed")
        assert dismissed is not None and dismissed.status == "dismissed"
        assert await store.delete_reminder(created.reminder_id) is True
        assert await store.get_reminder(created.reminder_id) is None

        # 2. Hybrid user memory recall (semantic + FTS5 + LIKE backwards compat)
        await store.upsert_memory(
            "morning_drink",
            "Hot masala chai without sugar",
            category="preference",
        )
        await store.upsert_memory("editor", "VS Code", category="app")

        like_hits = await store.recall_memories("VS C")
        assert [m.memory_key for m in like_hits] == ["editor"]

        semantic_hits = await store.recall_memories("coffee beverage")
        assert semantic_hits and semantic_hits[0].memory_key == "morning_drink"

        assert await store.delete_memory("morning_drink") is True
        assert await store.clear_memories() == 1
    finally:
        await store.close()


async def test_hybrid_knowledge_store_end_to_end_security_incremental_and_fts5_fallback(
    tmp_path: Path,
) -> None:
    docs_root = tmp_path / "Documents"
    docs_root.mkdir()
    ws_root = tmp_path / "Workspace"
    ws_root.mkdir()
    dl_root = tmp_path / "Downloads"
    dl_root.mkdir()

    safe_md = docs_root / "architecture_notes.md"
    safe_md.write_text(
        "OMNI-VOICE uses local FastAPI Hub and synthetic secret AIzaSyDummySecretKey1234567890ABCD "
        "which must be redacted before SQLite storage.\n\nFastAPI backend serves voice tools.",
        encoding="utf-8",
    )
    safe_pdf = docs_root / "mukul_resume.pdf"
    _write_text_pdf(safe_pdf, "Mukul Saini Senior Python Engineer")

    # Forbidden files/dirs that must be skipped safely
    git_dir = docs_root / ".git"
    git_dir.mkdir()
    (git_dir / "config.txt").write_text("should never index", encoding="utf-8")
    (docs_root / "secrets.key").write_text("PRIVATE KEY DATA", encoding="utf-8")
    (docs_root / "bad_enc.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")

    path_guard = PathGuard(
        roots={
            FileScope.DOCUMENTS: docs_root,
            FileScope.WORKSPACE: ws_root,
            FileScope.DOWNLOADS: dl_root,
        }
    )
    db_path = tmp_path / "kb.db"
    embedder = LocalOnnxEmbedder(embed_fn=_deterministic_embed)
    store = AsyncSQLiteMemoryStore(db_path)
    await store.initialize()
    try:
        kb = HybridKnowledgeStore(store, path_guard, embedder=embedder)

        # Downloads rejected by default
        with pytest.raises(PathSecurityError):
            await kb.add_source(FileScope.DOWNLOADS)

        src = await kb.ensure_default_documents_source()
        assert src is not None and src.scope == "documents"

        stats1 = await kb.reindex_all()
        assert stats1.files_indexed >= 2
        assert stats1.chunks_written >= 2

        # Verify incremental skip on unchanged files
        stats2 = await kb.reindex_all()
        assert stats2.files_indexed == 0
        assert stats2.files_skipped_unchanged >= 2

        # Secret must never persist raw in SQLite chunks
        matches = await kb.query("FastAPI architecture", scope="documents", top_k=3)
        assert matches
        assert any("<untrusted_os_data source=\"doc:" in m.quarantined_snippet for m in matches)
        assert all("AIzaSyDummy" not in m.snippet for m in matches)

        pdf_matches = await kb.query("Senior Python Engineer", scope="documents", top_k=3)
        assert any("mukul_resume.pdf" in m.rel_path for m in pdf_matches)

        # Graceful FTS5-only mode when embedder unavailable
        kb_fts_only = HybridKnowledgeStore(store, path_guard, embedder=None)
        fts_matches = await kb_fts_only.query("FastAPI", scope="documents", top_k=2)
        assert fts_matches

        # Pruning removed files
        safe_pdf.unlink()
        stats3 = await kb.reindex_all()
        assert stats3.files_pruned >= 1
        snap = await kb.status()
        assert snap.sources_count == 1
        assert snap.chunks_count >= 1
    finally:
        await store.close()
