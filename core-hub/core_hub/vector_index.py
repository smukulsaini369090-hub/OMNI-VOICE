"""Hybrid local semantic memory, ONNX MiniLM embedder, document readers, and knowledge index."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import importlib.util
import os
import re
import sys
import threading
import time
import unicodedata
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

import numpy as np
import structlog
from numpy.typing import NDArray
from security_policy.path_guard import PathGuard, PathSecurityError
from security_policy.sanitizer import quarantine_untrusted_text, redact_secrets
from shared_contracts.tool_schemas import FileScope

if TYPE_CHECKING:
    from core_hub.memory_store import (
        AsyncSQLiteMemoryStore,
        KnowledgeChunkRecord,
        KnowledgeSourceRecord,
    )

_LOGGER = structlog.get_logger(__name__)

EMBEDDING_DIM = 384
DEFAULT_MAX_SEQ_LENGTH = 128
MAX_DOCX_XML_BYTES = 10_485_760
_DOCX_READ_CHUNK_BYTES = 65_536
_FTS5_TOKEN_RE = re.compile(r"[\w]+", re.UNICODE)
_PLAIN_TEXT_EXTS: frozenset[str] = frozenset({".txt", ".md", ".py", ".json", ".csv", ".rst"})

EmbedCallback = Callable[[Sequence[str]], Sequence[Sequence[float]] | NDArray[np.float32]]


class DocumentExtractionError(ValueError):
    """Controlled skip error raised when a document cannot be safely extracted."""


def _is_whitespace(ch: str) -> bool:
    if ch in {" ", "\t", "\n", "\r"}:
        return True
    return unicodedata.category(ch) == "Zs"


def _is_control(ch: str) -> bool:
    if ch in {"\t", "\n", "\r"}:
        return False
    return unicodedata.category(ch) in {"Cc", "Cf"}


def _is_punctuation(ch: str) -> bool:
    cp = ord(ch)
    if (33 <= cp <= 47) or (58 <= cp <= 64) or (91 <= cp <= 96) or (123 <= cp <= 126):
        return True
    return unicodedata.category(ch).startswith("P")


def _is_cjk_char(cp: int) -> bool:
    return (
        (0x4E00 <= cp <= 0x9FFF)
        or (0x3400 <= cp <= 0x4DBF)
        or (0x20000 <= cp <= 0x2A6DF)
        or (0x2A700 <= cp <= 0x2B73F)
        or (0x2B740 <= cp <= 0x2B81F)
        or (0x2B820 <= cp <= 0x2CEAF)
        or (0xF900 <= cp <= 0xFAFF)
        or (0x2F800 <= cp <= 0x2FA1F)
    )


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


class WordPieceTokenizer:
    """Pure-Python BERT/MiniLM WordPiece tokenizer with zero native Rust dependencies."""

    def __init__(
        self,
        vocab_path: Path | str | None = None,
        *,
        vocab: Mapping[str, int] | Sequence[str] | None = None,
        max_length: int = DEFAULT_MAX_SEQ_LENGTH,
        do_lower_case: bool = True,
        max_input_chars_per_word: int = 200,
    ) -> None:
        if max_length < 4:
            raise ValueError(f"max_length must be >= 4, got {max_length}")
        self._max_length = max_length
        self._do_lower_case = do_lower_case
        self._max_input_chars_per_word = max_input_chars_per_word
        self._vocab: dict[str, int] = {}

        if vocab is not None:
            if isinstance(vocab, Mapping):
                self._vocab = {str(k): int(v) for k, v in vocab.items()}
            else:
                self._vocab = {str(tok): idx for idx, tok in enumerate(vocab) if str(tok)}
        elif vocab_path is not None:
            self._vocab = self._load_vocab_file(Path(vocab_path))

        if not self._vocab:
            raise ValueError("WordPieceTokenizer requires a non-empty vocabulary")

        self._pad_marker = "[PAD]"
        self._unk_marker = "[UNK]"
        self._cls_marker = "[CLS]"
        self._sep_marker = "[SEP]"
        self._pad_id = self._vocab.get(self._pad_marker, 0)
        self._unk_id = self._vocab.get(self._unk_marker, 100 if len(self._vocab) > 100 else 0)
        self._cls_id = self._vocab.get(self._cls_marker, 101 if len(self._vocab) > 101 else 0)
        self._sep_id = self._vocab.get(self._sep_marker, 102 if len(self._vocab) > 102 else 0)

    @staticmethod
    def _load_vocab_file(vocab_path: Path) -> dict[str, int]:
        if not vocab_path.is_file():
            raise FileNotFoundError(f"Vocabulary file not found: {vocab_path}")
        vocab: dict[str, int] = {}
        with vocab_path.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, raw_line in enumerate(fh):
                token = raw_line.rstrip("\r\n")
                if token:
                    vocab[token] = idx
        return vocab

    @classmethod
    def from_vocab_file(
        cls,
        vocab_path: Path | str,
        *,
        max_length: int = DEFAULT_MAX_SEQ_LENGTH,
        do_lower_case: bool = True,
    ) -> WordPieceTokenizer:
        """Load a WordPieceTokenizer directly from a HuggingFace vocab.txt file."""
        return cls(vocab_path=vocab_path, max_length=max_length, do_lower_case=do_lower_case)

    @property
    def vocab_size(self) -> int:
        """Return total number of tokens in the loaded vocabulary."""
        return len(self._vocab)

    @property
    def pad_id(self) -> int:
        """Return token ID for [PAD]."""
        return self._pad_id

    @property
    def unk_id(self) -> int:
        """Return token ID for [UNK]."""
        return self._unk_id

    @property
    def cls_id(self) -> int:
        """Return token ID for [CLS]."""
        return self._cls_id

    @property
    def sep_id(self) -> int:
        """Return token ID for [SEP]."""
        return self._sep_id

    def _clean_text(self, text: str) -> str:
        out: list[str] = []
        for ch in text:
            cp = ord(ch)
            if cp == 0 or cp == 0xFFFD or _is_control(ch):
                continue
            if _is_whitespace(ch):
                out.append(" ")
            elif _is_cjk_char(cp):
                out.append(f" {ch} ")
            else:
                out.append(ch)
        return "".join(out)

    @staticmethod
    def _split_punctuation(token: str) -> list[str]:
        parts: list[str] = []
        current: list[str] = []
        for ch in token:
            if _is_punctuation(ch):
                if current:
                    parts.append("".join(current))
                    current = []
                parts.append(ch)
            else:
                current.append(ch)
        if current:
            parts.append("".join(current))
        return parts

    def _basic_tokenize(self, text: str) -> list[str]:
        cleaned = self._clean_text(text)
        tokens: list[str] = []
        for raw_tok in cleaned.strip().split():
            tok = raw_tok
            if self._do_lower_case:
                tok = _strip_accents(tok.lower())
            tokens.extend(self._split_punctuation(tok))
        return [tok for tok in tokens if tok]

    def _wordpiece_tokenize(self, word: str) -> list[str]:
        if len(word) > self._max_input_chars_per_word:
            return [self._unk_marker]
        sub_tokens: list[str] = []
        start = 0
        word_len = len(word)
        while start < word_len:
            end = word_len
            matched_sub: str | None = None
            while start < end:
                substr = word[start:end] if start == 0 else f"##{word[start:end]}"
                if substr in self._vocab:
                    matched_sub = substr
                    break
                end -= 1
            if matched_sub is None:
                return [self._unk_marker]
            sub_tokens.append(matched_sub)
            start = end
        return sub_tokens

    def tokenize(self, text: str) -> list[str]:
        """Tokenize input text into WordPiece subword tokens."""
        pieces: list[str] = []
        for basic_tok in self._basic_tokenize(text):
            pieces.extend(self._wordpiece_tokenize(basic_tok))
        return pieces

    def encode(
        self,
        text: str,
        *,
        max_length: int | None = None,
    ) -> tuple[NDArray[np.int64], NDArray[np.int64], NDArray[np.int64]]:
        """Encode text into padded (input_ids, attention_mask, token_type_ids) int64 arrays."""
        eff_max = max_length if max_length is not None else self._max_length
        if eff_max < 4:
            raise ValueError(f"max_length must be >= 4, got {eff_max}")

        pieces = self.tokenize(text)[: eff_max - 2]
        token_ids = [
            self._cls_id,
            *(self._vocab.get(piece, self._unk_id) for piece in pieces),
            self._sep_id,
        ]
        active_len = len(token_ids)
        pad_len = eff_max - active_len

        input_ids = np.array(token_ids + [self._pad_id] * pad_len, dtype=np.int64)
        attention_mask = np.array([1] * active_len + [0] * pad_len, dtype=np.int64)
        token_type_ids = np.zeros(eff_max, dtype=np.int64)
        return input_ids, attention_mask, token_type_ids

    def encode_batch(
        self,
        texts: Sequence[str],
        *,
        max_length: int | None = None,
    ) -> tuple[NDArray[np.int64], NDArray[np.int64], NDArray[np.int64]]:
        """Encode a batch of texts into 2D int64 arrays of shape (batch, max_length)."""
        eff_max = max_length if max_length is not None else self._max_length
        if not texts:
            empty = np.zeros((0, eff_max), dtype=np.int64)
            return empty, empty.copy(), empty.copy()

        ids_list: list[NDArray[np.int64]] = []
        mask_list: list[NDArray[np.int64]] = []
        type_list: list[NDArray[np.int64]] = []
        for text in texts:
            ids, mask, ttypes = self.encode(text, max_length=eff_max)
            ids_list.append(ids)
            mask_list.append(mask)
            type_list.append(ttypes)
        return np.stack(ids_list, axis=0), np.stack(mask_list, axis=0), np.stack(type_list, axis=0)


def _l2_normalize_rows(matrix: NDArray[np.float32]) -> NDArray[np.float32]:
    arr = np.asarray(matrix, dtype=np.float32)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    safe_norms = np.where(norms > 1e-12, norms, np.float32(1.0))
    normalized = arr / safe_norms
    return np.asarray(normalized, dtype=np.float32)


class LocalOnnxEmbedder:
    """Lazy-loaded CPU ONNX Runtime MiniLM embedder with idle unloading and test hook."""

    EMBEDDING_DIM: ClassVar[int] = EMBEDDING_DIM

    def __init__(
        self,
        model_path: Path | str | None = None,
        vocab_path: Path | str | None = None,
        *,
        max_length: int = DEFAULT_MAX_SEQ_LENGTH,
        idle_unload_seconds: float = 120.0,
        embed_fn: EmbedCallback | None = None,
    ) -> None:
        self._model_path = Path(model_path) if model_path is not None else None
        self._vocab_path = Path(vocab_path) if vocab_path is not None else None
        self._max_length = max_length
        self._idle_unload_seconds = idle_unload_seconds
        self._embed_fn = embed_fn
        self._lock = threading.Lock()
        self._session: Any = None
        self._tokenizer: WordPieceTokenizer | None = None
        self._last_used_monotonic: float = 0.0

    @property
    def last_used_monotonic(self) -> float:
        """Return monotonic timestamp of the latest load or inference call."""
        return self._last_used_monotonic

    @property
    def is_loaded(self) -> bool:
        """Return True if the ONNX InferenceSession is currently resident in memory."""
        with self._lock:
            return self._session is not None

    def available(self) -> bool:
        """Return True when embeddings can be computed via ONNX assets or injected embed_fn."""
        if self._embed_fn is not None:
            return True
        if self._model_path is None or self._vocab_path is None:
            return False
        if not (self._model_path.is_file() and self._vocab_path.is_file()):
            return False
        if "onnxruntime" in sys.modules:
            return True
        return importlib.util.find_spec("onnxruntime") is not None

    def _ensure_loaded_locked(self) -> tuple[Any, WordPieceTokenizer]:
        if self._session is not None and self._tokenizer is not None:
            return self._session, self._tokenizer
        if self._model_path is None or self._vocab_path is None:
            raise RuntimeError("ONNX model_path and vocab_path are not configured")
        if not self._model_path.is_file() or not self._vocab_path.is_file():
            raise FileNotFoundError(
                f"ONNX embedding assets missing: model={self._model_path}, vocab={self._vocab_path}"
            )

        import onnxruntime as ort

        tokenizer = WordPieceTokenizer.from_vocab_file(
            self._vocab_path,
            max_length=self._max_length,
        )
        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = 1
        sess_opts.inter_op_num_threads = 1
        session = ort.InferenceSession(
            str(self._model_path),
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self._tokenizer = tokenizer
        self._session = session
        self._last_used_monotonic = time.monotonic()
        return session, tokenizer

    def embed_texts(self, texts: Sequence[str]) -> NDArray[np.float32]:
        """Compute L2-normalized float32[N, 384] embeddings for a sequence of texts."""
        if not texts:
            return np.zeros((0, self.EMBEDDING_DIM), dtype=np.float32)

        if self._embed_fn is not None:
            raw = self._embed_fn(texts)
            arr = np.asarray(raw, dtype=np.float32)
            if arr.ndim == 1:
                arr = arr.reshape(1, -1)
            if arr.shape != (len(texts), self.EMBEDDING_DIM):
                raise ValueError(
                    f"embed_fn returned shape {arr.shape}, "
                    f"expected ({len(texts)}, {self.EMBEDDING_DIM})"
                )
            self._last_used_monotonic = time.monotonic()
            return _l2_normalize_rows(arr)

        with self._lock:
            session, tokenizer = self._ensure_loaded_locked()
            input_ids, attention_mask, token_type_ids = tokenizer.encode_batch(texts)
            input_names = {inp.name for inp in session.get_inputs()}
            feed: dict[str, NDArray[np.int64]] = {}
            if "input_ids" in input_names:
                feed["input_ids"] = input_ids
            if "attention_mask" in input_names:
                feed["attention_mask"] = attention_mask
            if "token_type_ids" in input_names:
                feed["token_type_ids"] = token_type_ids

            outputs = session.run(None, feed)
            raw_out = np.asarray(outputs[0], dtype=np.float32)
            if raw_out.ndim == 3:
                mask_f = attention_mask[:, :, None].astype(np.float32)
                summed = np.sum(raw_out * mask_f, axis=1)
                counts = np.clip(np.sum(mask_f, axis=1), np.float32(1e-9), None)
                pooled = np.asarray(summed / counts, dtype=np.float32)
            elif raw_out.ndim == 2:
                pooled = raw_out
            else:
                raise ValueError(f"Unexpected ONNX embedding output rank: {raw_out.ndim}")

            self._last_used_monotonic = time.monotonic()
            return _l2_normalize_rows(pooled)

    def embed_text(self, text: str) -> NDArray[np.float32]:
        """Compute a single L2-normalized float32[384] embedding vector."""
        return np.asarray(self.embed_texts([text])[0], dtype=np.float32)

    async def aembed_texts(self, texts: Sequence[str]) -> NDArray[np.float32]:
        """Async wrapper executing ONNX batch inference off the event loop."""
        return await asyncio.to_thread(self.embed_texts, texts)

    async def aembed_text(self, text: str) -> NDArray[np.float32]:
        """Async wrapper executing single-text ONNX inference off the event loop."""
        return await asyncio.to_thread(self.embed_text, text)

    def unload_if_idle(self, idle_seconds: float | None = None) -> bool:
        """Unload ONNX InferenceSession and tokenizer if idle longer than idle_seconds."""
        threshold = self._idle_unload_seconds if idle_seconds is None else idle_seconds
        with self._lock:
            if self._session is None:
                return False
            if (time.monotonic() - self._last_used_monotonic) >= threshold:
                self._session = None
                self._tokenizer = None
                return True
            return False

    def close(self) -> None:
        """Release any loaded ONNX InferenceSession and tokenizer immediately."""
        with self._lock:
            self._session = None
            self._tokenizer = None


def _extract_docx_text(path: Path, *, max_chars: int) -> str:
    defused_et = importlib.import_module("defusedxml.ElementTree")
    try:
        with zipfile.ZipFile(path, "r") as zf:
            try:
                info = zf.getinfo("word/document.xml")
            except KeyError as exc:
                raise DocumentExtractionError(
                    f"DOCX missing word/document.xml: {path.name}"
                ) from exc

            if info.file_size > MAX_DOCX_XML_BYTES:
                raise DocumentExtractionError(
                    f"DOCX uncompressed XML size ({info.file_size}) exceeds 10 MiB guard"
                )

            chunks: list[bytes] = []
            total_read = 0
            with zf.open(info, "r") as xml_stream:
                while True:
                    piece = xml_stream.read(_DOCX_READ_CHUNK_BYTES)
                    if not piece:
                        break
                    total_read += len(piece)
                    if total_read > MAX_DOCX_XML_BYTES:
                        raise DocumentExtractionError(
                            f"DOCX XML stream exceeds {MAX_DOCX_XML_BYTES} byte zip-bomb limit"
                        )
                    chunks.append(piece)
            xml_bytes = b"".join(chunks)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise DocumentExtractionError(f"Failed to read DOCX archive {path.name}: {exc}") from exc

    try:
        root = defused_et.fromstring(xml_bytes)
    except Exception as exc:
        raise DocumentExtractionError(
            f"Failed to parse DOCX XML safely for {path.name}: {exc}"
        ) from exc

    paragraphs: list[str] = []
    for elem in root.iter():
        tag = str(elem.tag)
        if tag == "p" or tag.endswith("}p"):
            para_parts: list[str] = []
            for sub in elem.iter():
                sub_tag = str(sub.tag)
                if sub_tag == "t" or sub_tag.endswith("}t"):
                    if sub.text:
                        para_parts.append(sub.text)
                elif sub_tag == "tab" or sub_tag.endswith("}tab"):
                    para_parts.append("\t")
                elif sub_tag == "br" or sub_tag.endswith("}br"):
                    para_parts.append("\n")
            para_text = "".join(para_parts).strip()
            if para_text:
                paragraphs.append(para_text)

    combined = "\n".join(paragraphs) if paragraphs else "".join(root.itertext())
    return combined[:max_chars]


def _extract_pdf_text(path: Path, *, max_pdf_pages: int, max_chars: int) -> str:
    pypdf_mod = importlib.import_module("pypdf")
    try:
        reader = pypdf_mod.PdfReader(str(path), strict=False)
        if getattr(reader, "is_encrypted", False):
            raise DocumentExtractionError(f"Encrypted PDF skipped: {path.name}")

        parts: list[str] = []
        total_chars = 0
        for page in reader.pages[:max_pdf_pages]:
            extracted = str(page.extract_text() or "").strip()
            if not extracted:
                continue
            parts.append(extracted)
            total_chars += len(extracted) + 1
            if total_chars >= max_chars:
                break
        return "\n".join(parts)[:max_chars]
    except DocumentExtractionError:
        raise
    except Exception as exc:
        raise DocumentExtractionError(
            f"Failed to extract PDF text from {path.name}: {exc}"
        ) from exc


def extract_document_text(
    path: Path,
    *,
    max_pdf_pages: int = 100,
    max_chars: int = 250_000,
) -> str:
    """Extract UTF-8 text from .txt/.md/.py/.json/.csv/.rst, .docx, or .pdf safely."""
    if max_pdf_pages < 1:
        raise ValueError("max_pdf_pages must be >= 1")
    if max_chars < 1:
        raise ValueError("max_chars must be >= 1")

    suffix = path.suffix.lower()
    if suffix in _PLAIN_TEXT_EXTS:
        try:
            with path.open("rb") as fh:
                raw_bytes = fh.read(max_chars * 4)
        except OSError as exc:
            raise DocumentExtractionError(f"Failed to read file {path.name}: {exc}") from exc
        return raw_bytes.decode("utf-8", errors="replace").replace("\x00", "")[:max_chars]

    if suffix == ".docx":
        return _extract_docx_text(path, max_chars=max_chars).replace("\x00", "")

    if suffix == ".pdf":
        return _extract_pdf_text(path, max_pdf_pages=max_pdf_pages, max_chars=max_chars).replace(
            "\x00", ""
        )

    raise DocumentExtractionError(f"Unsupported document extension {suffix!r} for {path.name}")


def chunk_text(
    text: str,
    max_chars: int = 350,
    overlap_chars: int = 60,
) -> list[str]:
    """Split text into overlapping sliding-window chunks bounded by max_chars."""
    if max_chars < 1:
        raise ValueError("max_chars must be >= 1")
    if overlap_chars < 0 or overlap_chars >= max_chars:
        raise ValueError("overlap_chars must satisfy 0 <= overlap_chars < max_chars")

    normalized = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        return []
    if len(normalized) <= max_chars:
        return [normalized]

    chunks: list[str] = []
    text_len = len(normalized)
    start = 0
    min_break_offset = max(1, (max_chars * 3) // 4)

    while start < text_len:
        end = min(text_len, start + max_chars)
        if end < text_len:
            window = normalized[start:end]
            split_idx = max(window.rfind("\n"), window.rfind(" "), window.rfind("\t"))
            if split_idx >= min_break_offset:
                end = start + split_idx

        piece = normalized[start:end].strip()
        if piece:
            chunks.append(piece)

        if end >= text_len:
            break
        next_start = max(start + 1, end - overlap_chars)
        while next_start < text_len and normalized[next_start].isspace():
            next_start += 1
        start = next_start if next_start < text_len else end

    return chunks


def encode_vector_blob(vec: NDArray[np.float32] | Sequence[float]) -> bytes:
    """Serialize a 1D float32 embedding vector to raw bytes for SQLite BLOB storage."""
    arr = np.asarray(vec, dtype=np.float32).reshape(-1)
    return arr.tobytes()


def decode_vector_blob(blob: bytes) -> NDArray[np.float32]:
    """Deserialize raw SQLite BLOB bytes into a 1D float32 NumPy array."""
    if not blob:
        raise ValueError("Vector blob is empty")
    if len(blob) % 4 != 0:
        raise ValueError(
            f"Corrupted float32 vector blob length {len(blob)}: must be a multiple of 4"
        )
    return np.frombuffer(blob, dtype=np.float32).copy()


def cosine_top_k(
    query_vec: NDArray[np.float32] | Sequence[float],
    candidate_ids: Sequence[str],
    candidate_vecs: NDArray[np.float32],
    *,
    top_k: int = 15,
    assume_normalized: bool = False,
) -> list[tuple[str, float]]:
    """Compute top-k cosine similarity matches using vectorized NumPy matrix dot products."""
    if top_k <= 0 or not candidate_ids or candidate_vecs.size == 0:
        return []

    q = np.asarray(query_vec, dtype=np.float32).reshape(-1)
    mat = np.asarray(candidate_vecs, dtype=np.float32)
    if mat.ndim == 1:
        mat = mat.reshape(1, -1)
    if mat.shape[0] != len(candidate_ids):
        raise ValueError(
            f"candidate_ids length ({len(candidate_ids)}) != candidate_vecs rows ({mat.shape[0]})"
        )
    if mat.shape[1] != q.shape[0]:
        raise ValueError(f"Dimension mismatch: query={q.shape[0]}, matrix={mat.shape[1]}")

    q_norm = float(np.linalg.norm(q))
    if q_norm <= 1e-12:
        return []
    q_unit = q / np.float32(q_norm)

    dots = mat @ q_unit
    if assume_normalized:
        scores = dots
    else:
        row_sq = np.einsum("ij,ij->i", mat, mat)
        row_norms = np.sqrt(np.maximum(row_sq, np.float32(0.0)))
        safe_norms = np.where(row_norms > 1e-12, row_norms, np.float32(1.0))
        scores = np.where(row_norms > 1e-12, dots / safe_norms, np.float32(0.0))

    count = min(top_k, len(candidate_ids))
    if count < len(candidate_ids):
        top_idx = np.argpartition(-scores, count)[:count]
        top_idx = top_idx[np.argsort(-scores[top_idx])]
    else:
        top_idx = np.argsort(-scores)

    return [(candidate_ids[int(idx)], float(scores[int(idx)])) for idx in top_idx]


def reciprocal_rank_fusion(
    fts_ranks: Sequence[str],
    vec_ranks: Sequence[str] = (),
    k: int = 60,
) -> list[tuple[str, float]]:
    """Merge ranked ID lists via Reciprocal Rank Fusion (RRF)."""
    if k < 1:
        raise ValueError("RRF constant k must be >= 1")
    scores: dict[str, float] = {}
    first_seen: dict[str, int] = {}
    seen_counter = 0

    for ranked_list in (fts_ranks, vec_ranks):
        for rank, item_id in enumerate(ranked_list, start=1):
            if item_id not in first_seen:
                first_seen[item_id] = seen_counter
                seen_counter += 1
            scores[item_id] = scores.get(item_id, 0.0) + (1.0 / float(k + rank))

    ordered = sorted(
        scores.items(),
        key=lambda pair: (-pair[1], first_seen[pair[0]]),
    )
    return ordered


def build_fts5_match_query(raw_query: str, *, max_terms: int = 12) -> str:
    """Convert arbitrary user text into a safe, injection-free FTS5 MATCH expression."""
    tokens = _FTS5_TOKEN_RE.findall(raw_query.strip())
    if not tokens:
        return ""
    deduped: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            deduped.append(f'"{low}"')
            if len(deduped) >= max_terms:
                break
    return " OR ".join(deduped)


@dataclass(frozen=True, slots=True)
class KnowledgeMatch:
    """A single quarantined knowledge-base snippet returned by HybridKnowledgeStore.query()."""

    chunk_id: str
    rel_path: str
    scope: str
    snippet: str
    quarantined_snippet: str
    score: float
    chunk_index: int = 0


@dataclass(frozen=True, slots=True)
class KnowledgeReindexStats:
    """Summary counters produced by HybridKnowledgeStore reindexing."""

    sources_scanned: int
    files_seen: int
    files_indexed: int
    files_skipped_unchanged: int
    files_skipped_unsafe_or_error: int
    chunks_written: int
    files_pruned: int


@dataclass(frozen=True, slots=True)
class KnowledgeStatusSnapshot:
    """Read-only status metrics for the local HybridKnowledgeStore."""

    sources_count: int
    documents_count: int
    chunks_count: int
    vectors_count: int
    skipped_files_count: int
    embedder_available: bool
    embedder_loaded: bool
    sources: list[dict[str, Any]]


@dataclass(frozen=True, slots=True)
class _ScannedFilePayload:
    rel_path: str
    mtime_ns: int
    sha256: str
    chunks: list[str] | None  # None means unchanged


@dataclass(frozen=True, slots=True)
class _WalkOutcome:
    seen_rel_paths: set[str]
    files_seen: int
    files_skipped_unchanged: int
    files_skipped_unsafe_or_error: int
    payloads: list[_ScannedFilePayload]


class HybridKnowledgeStore:
    """Local-first hybrid FTS5 + NumPy cosine knowledge base over PathGuard-safe scopes."""

    _ALLOWED_INDEX_SCOPES: ClassVar[frozenset[FileScope]] = frozenset(
        {FileScope.DOCUMENTS, FileScope.WORKSPACE, FileScope.DESKTOP}
    )

    def __init__(
        self,
        memory_store: AsyncSQLiteMemoryStore,
        path_guard: PathGuard,
        embedder: LocalOnnxEmbedder | None = None,
        *,
        max_file_bytes: int = 5_242_880,
        max_pdf_pages: int = 100,
        max_doc_chars: int = 250_000,
        chunk_max_chars: int = 350,
        chunk_overlap_chars: int = 60,
    ) -> None:
        self._memory_store = memory_store
        self._path_guard = path_guard
        self._embedder = embedder
        self._max_file_bytes = max_file_bytes
        self._max_pdf_pages = max_pdf_pages
        self._max_doc_chars = max_doc_chars
        self._chunk_max_chars = chunk_max_chars
        self._chunk_overlap_chars = chunk_overlap_chars
        self._last_skipped_files_count = 0

    @staticmethod
    def _coerce_scope(scope: FileScope | str) -> FileScope:
        if isinstance(scope, FileScope):
            return scope
        try:
            return FileScope(str(scope).strip().lower())
        except ValueError as exc:
            raise PathSecurityError(f"Unsupported file scope: {scope!r}") from exc

    @staticmethod
    def _source_id_for(scope: FileScope, rel_subdir: str) -> str:
        if not rel_subdir:
            return f"src_{scope.value}"
        digest = hashlib.sha256(rel_subdir.encode("utf-8")).hexdigest()[:10]
        return f"src_{scope.value}_{digest}"

    async def add_source(
        self,
        scope: FileScope | str,
        relative_subdir: str = "",
        *,
        allow_downloads: bool = False,
    ) -> KnowledgeSourceRecord:
        """Register and validate a PathGuard-safe directory scope for knowledge indexing."""
        scope_enum = self._coerce_scope(scope)
        if scope_enum == FileScope.DOWNLOADS and not allow_downloads:
            raise PathSecurityError(
                "Indexing 'downloads' scope is blocked unless explicitly opted in"
            )
        if scope_enum not in self._ALLOWED_INDEX_SCOPES and not (
            allow_downloads and scope_enum == FileScope.DOWNLOADS
        ):
            raise PathSecurityError(f"Scope {scope_enum.value!r} is not permitted for indexing")

        scope_root = self._path_guard.resolve_scope_root(scope_enum)
        cleaned_sub = relative_subdir.strip()
        if cleaned_sub:
            target_dir = self._path_guard.resolve_in_scope(scope_enum, cleaned_sub)
            rel_subdir = target_dir.relative_to(scope_root).as_posix()
        else:
            target_dir = scope_root
            rel_subdir = ""

        if not self._path_guard.is_safe_index_dir(scope_enum, target_dir):
            raise PathSecurityError(
                f"Directory {target_dir} rejected by PathGuard indexing rules"
            )

        source_id = self._source_id_for(scope_enum, rel_subdir)
        return await self._memory_store.upsert_knowledge_source(
            source_id=source_id,
            scope=scope_enum.value,
            root_rel_path=rel_subdir,
            enabled=True,
        )

    async def ensure_default_documents_source(self) -> KnowledgeSourceRecord | None:
        """Seed the user's Documents root as a knowledge source if no sources exist yet."""
        existing = await self._memory_store.list_knowledge_sources()
        if existing:
            return existing[0]
        try:
            docs_root = self._path_guard.resolve_scope_root(FileScope.DOCUMENTS)
        except PathSecurityError:
            return None
        if not docs_root.is_dir():
            return None
        if not self._path_guard.is_safe_index_dir(FileScope.DOCUMENTS, docs_root):
            return None
        return await self.add_source(FileScope.DOCUMENTS, "")

    async def remove_source(self, source_id: str) -> bool:
        """Remove a knowledge source and all of its indexed chunks."""
        return await self._memory_store.remove_knowledge_source(source_id)

    def unload_embedder_if_idle(self, idle_seconds: float | None = None) -> bool:
        """Unload the optional local ONNX embedder if idle past idle_seconds."""
        if self._embedder is None:
            return False
        return self._embedder.unload_if_idle(idle_seconds=idle_seconds)

    async def list_sources(self) -> list[KnowledgeSourceRecord]:
        """List all registered knowledge sources."""
        return await self._memory_store.list_knowledge_sources()

    def _walk_and_extract_sync(
        self,
        scope_enum: FileScope,
        scope_root: Path,
        start_dir: Path,
        existing_hashes: Mapping[str, tuple[int, str]],
    ) -> _WalkOutcome:
        if not start_dir.is_dir() or not self._path_guard.is_safe_index_dir(scope_enum, start_dir):
            return _WalkOutcome(
                seen_rel_paths=set(),
                files_seen=0,
                files_skipped_unchanged=0,
                files_skipped_unsafe_or_error=0,
                payloads=[],
            )

        seen_rel_paths: set[str] = set()
        files_seen = 0
        skipped_unchanged = 0
        skipped_unsafe_or_error = 0
        payloads: list[_ScannedFilePayload] = []

        for dirpath, dirnames, filenames in os.walk(start_dir, topdown=True, followlinks=False):
            current_dir = Path(dirpath)
            safe_dirs: list[str] = []
            for dname in dirnames:
                candidate_dir = current_dir / dname
                if self._path_guard.is_safe_index_dir(scope_enum, candidate_dir):
                    safe_dirs.append(dname)
            dirnames[:] = safe_dirs

            for fname in filenames:
                files_seen += 1
                file_path = current_dir / fname
                if not self._path_guard.is_safe_index_candidate(
                    scope_enum,
                    file_path,
                    max_bytes=self._max_file_bytes,
                ):
                    skipped_unsafe_or_error += 1
                    continue

                try:
                    rel_path = file_path.resolve(strict=False).relative_to(scope_root).as_posix()
                    st = file_path.stat()
                    mtime_ns = int(st.st_mtime_ns)
                    with file_path.open("rb") as fh:
                        raw_file_bytes = fh.read(self._max_file_bytes + 1)
                    if len(raw_file_bytes) > self._max_file_bytes:
                        _LOGGER.warning(
                            "knowledge_file_exceeded_max_bytes",
                            rel_path=rel_path,
                            max_bytes=self._max_file_bytes,
                        )
                        skipped_unsafe_or_error += 1
                        continue
                    sha256_hex = hashlib.sha256(raw_file_bytes).hexdigest()
                except (OSError, ValueError) as exc:
                    _LOGGER.warning(
                        "knowledge_file_stat_failed",
                        path=str(file_path),
                        error=str(exc),
                    )
                    skipped_unsafe_or_error += 1
                    continue

                seen_rel_paths.add(rel_path)
                prev = existing_hashes.get(rel_path)
                if prev is not None and prev == (mtime_ns, sha256_hex):
                    skipped_unchanged += 1
                    payloads.append(
                        _ScannedFilePayload(
                            rel_path=rel_path,
                            mtime_ns=mtime_ns,
                            sha256=sha256_hex,
                            chunks=None,
                        )
                    )
                    continue

                try:
                    extracted = extract_document_text(
                        file_path,
                        max_pdf_pages=self._max_pdf_pages,
                        max_chars=self._max_doc_chars,
                    )
                except DocumentExtractionError as exc:
                    _LOGGER.warning(
                        "knowledge_document_skipped",
                        rel_path=rel_path,
                        reason=str(exc),
                    )
                    skipped_unsafe_or_error += 1
                    continue

                redacted = redact_secrets(extracted)
                chunks = chunk_text(
                    redacted,
                    max_chars=self._chunk_max_chars,
                    overlap_chars=self._chunk_overlap_chars,
                )
                payloads.append(
                    _ScannedFilePayload(
                        rel_path=rel_path,
                        mtime_ns=mtime_ns,
                        sha256=sha256_hex,
                        chunks=chunks,
                    )
                )

        return _WalkOutcome(
            seen_rel_paths=seen_rel_paths,
            files_seen=files_seen,
            files_skipped_unchanged=skipped_unchanged,
            files_skipped_unsafe_or_error=skipped_unsafe_or_error,
            payloads=payloads,
        )

    async def _reindex_one_source(self, source: KnowledgeSourceRecord) -> KnowledgeReindexStats:
        scope_enum = self._coerce_scope(source.scope)
        scope_root = self._path_guard.resolve_scope_root(scope_enum)
        start_dir = (
            self._path_guard.resolve_in_scope(scope_enum, source.root_rel_path)
            if source.root_rel_path
            else scope_root
        )
        existing_hashes = await self._memory_store.get_source_chunk_hashes(source.source_id)
        outcome = await asyncio.to_thread(
            self._walk_and_extract_sync,
            scope_enum,
            scope_root,
            start_dir,
            existing_hashes,
        )

        files_indexed = 0
        chunks_written = 0
        embedder_ready = self._embedder is not None and self._embedder.available()

        for item in outcome.payloads:
            if item.chunks is None:
                continue
            blobs: list[bytes | None] = [None] * len(item.chunks)
            if embedder_ready and item.chunks and self._embedder is not None:
                vectors = await self._embedder.aembed_texts(item.chunks)
                blobs = [encode_vector_blob(vectors[idx]) for idx in range(len(item.chunks))]

            await self._memory_store.replace_file_chunks(
                source_id=source.source_id,
                scope=scope_enum.value,
                rel_path=item.rel_path,
                mtime_ns=item.mtime_ns,
                sha256=item.sha256,
                chunks=item.chunks,
                embedding_blobs=blobs,
            )
            files_indexed += 1
            chunks_written += len(item.chunks)

        pruned = await self._memory_store.prune_missing_files(
            source.source_id,
            outcome.seen_rel_paths,
        )
        await self._memory_store.mark_knowledge_source_indexed(source.source_id)

        return KnowledgeReindexStats(
            sources_scanned=1,
            files_seen=outcome.files_seen,
            files_indexed=files_indexed,
            files_skipped_unchanged=outcome.files_skipped_unchanged,
            files_skipped_unsafe_or_error=outcome.files_skipped_unsafe_or_error,
            chunks_written=chunks_written,
            files_pruned=pruned,
        )

    async def reindex_source(self, source_id: str) -> KnowledgeReindexStats:
        """Reindex a single registered knowledge source by source_id."""
        sources = await self._memory_store.list_knowledge_sources()
        match = next((s for s in sources if s.source_id == source_id), None)
        if match is None:
            raise ValueError(f"Unknown knowledge source_id: {source_id!r}")
        stats = await self._reindex_one_source(match)
        self._last_skipped_files_count = stats.files_skipped_unsafe_or_error
        return stats

    async def reindex_all(self) -> KnowledgeReindexStats:
        """Reindex all enabled knowledge sources incrementally."""
        sources = [s for s in await self._memory_store.list_knowledge_sources() if s.enabled]
        total_sources = 0
        files_seen = 0
        files_indexed = 0
        skipped_unchanged = 0
        skipped_unsafe = 0
        chunks_written = 0
        files_pruned = 0

        for source in sources:
            stats = await self._reindex_one_source(source)
            total_sources += stats.sources_scanned
            files_seen += stats.files_seen
            files_indexed += stats.files_indexed
            skipped_unchanged += stats.files_skipped_unchanged
            skipped_unsafe += stats.files_skipped_unsafe_or_error
            chunks_written += stats.chunks_written
            files_pruned += stats.files_pruned

        self._last_skipped_files_count = skipped_unsafe
        return KnowledgeReindexStats(
            sources_scanned=total_sources,
            files_seen=files_seen,
            files_indexed=files_indexed,
            files_skipped_unchanged=skipped_unchanged,
            files_skipped_unsafe_or_error=skipped_unsafe,
            chunks_written=chunks_written,
            files_pruned=files_pruned,
        )

    async def query(
        self,
        query_text: str,
        *,
        scope: str = "all",
        top_k: int = 3,
    ) -> list[KnowledgeMatch]:
        """Hybrid FTS5 + cosine vector search returning quarantined snippets (k <= 5)."""
        clean_query = query_text.strip()
        if not clean_query:
            return []
        bounded_k = max(1, min(5, int(top_k)))
        norm_scope = scope.strip().lower() or "all"

        fts_records = await self._memory_store.search_knowledge_fts(
            clean_query,
            scope=norm_scope,
            limit=15,
        )
        by_chunk_id: dict[str, KnowledgeChunkRecord] = {
            rec.chunk_id: rec for rec in fts_records
        }
        fts_ranks = [rec.chunk_id for rec in fts_records]

        vec_ranks: list[str] = []
        if self._embedder is not None and self._embedder.available():
            vector_rows = await self._memory_store.load_knowledge_vectors(scope=norm_scope)
            if vector_rows:
                query_vec = await self._embedder.aembed_text(clean_query)
                candidate_ids: list[str] = []
                vectors_list: list[NDArray[np.float32]] = []
                expected_dim = int(query_vec.shape[0])
                for rec, blob in vector_rows:
                    try:
                        decoded = decode_vector_blob(blob)
                    except (ValueError, TypeError) as exc:
                        _LOGGER.warning(
                            "knowledge_corrupted_vector_skipped",
                            chunk_id=rec.chunk_id,
                            error=str(exc),
                        )
                        continue
                    if decoded.shape[0] != expected_dim:
                        continue
                    candidate_ids.append(rec.chunk_id)
                    vectors_list.append(decoded)
                    by_chunk_id[rec.chunk_id] = rec

                if candidate_ids:
                    mat = np.stack(vectors_list, axis=0)
                    top_vec = cosine_top_k(query_vec, candidate_ids, mat, top_k=15)
                    vec_ranks = [cid for cid, score in top_vec if score > 0.05]

        if not fts_ranks and not vec_ranks:
            return []

        fused = reciprocal_rank_fusion(fts_ranks, vec_ranks, k=60)[:bounded_k]
        matches: list[KnowledgeMatch] = []
        for chunk_id, score in fused:
            chunk = by_chunk_id.get(chunk_id)
            if chunk is None:
                continue
            snippet = chunk.content_text[:350]
            quarantined = quarantine_untrusted_text(
                f"doc:{chunk.rel_path}",
                snippet,
                max_chars=350,
            )
            matches.append(
                KnowledgeMatch(
                    chunk_id=chunk.chunk_id,
                    rel_path=chunk.rel_path,
                    scope=chunk.scope,
                    snippet=snippet,
                    quarantined_snippet=quarantined,
                    score=score,
                    chunk_index=chunk.chunk_index,
                )
            )
        return matches

    async def status(self) -> KnowledgeStatusSnapshot:
        """Return counts of indexed sources, documents, chunks, vectors, and embedder readiness."""
        counts = await self._memory_store.get_knowledge_counts()
        sources = await self._memory_store.list_knowledge_sources()
        embedder_avail = self._embedder.available() if self._embedder is not None else False
        embedder_loaded = self._embedder.is_loaded if self._embedder is not None else False
        return KnowledgeStatusSnapshot(
            sources_count=counts["sources"],
            documents_count=counts["documents"],
            chunks_count=counts["chunks"],
            vectors_count=counts["vectors"],
            skipped_files_count=self._last_skipped_files_count,
            embedder_available=embedder_avail,
            embedder_loaded=embedder_loaded,
            sources=[
                {
                    "sourceId": s.source_id,
                    "scope": s.scope,
                    "rootRelPath": s.root_rel_path,
                    "enabled": s.enabled,
                    "lastIndexedUtc": s.last_indexed_utc,
                    "createdUtc": s.created_utc,
                }
                for s in sources
            ],
        )
