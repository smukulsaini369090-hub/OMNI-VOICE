"""Native Windows 10/11 WinRT OCR runner and pixel-accurate text match ranker."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image
from security_policy import PrivacyFilter, redact_secrets, sanitize_plain_text
from shared_contracts.mcp_types import ToolErrorCode
from shared_contracts.tool_schemas import ScreenTextSource

from omni_mcp_windows.uia_control import WindowsToolError

_PACKAGE_DIR = Path(__file__).resolve().parent
_CS_SOURCE_PATH = _PACKAGE_DIR / "OmniWinOcr.cs"
_FX_DIR = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319")
_WINMD_DIR = Path(r"C:\Windows\System32\WinMetadata")


@dataclass(frozen=True, slots=True)
class OcrWordBox:
    """Single word bounding box returned by Windows.Media.Ocr."""

    text: str
    x: int
    y: int
    w: int
    h: int


@dataclass(frozen=True, slots=True)
class OcrLine:
    """Single recognized OCR line containing ordered word boxes."""

    text: str
    words: tuple[OcrWordBox, ...]


@dataclass(frozen=True, slots=True)
class OcrDocument:
    """Complete WinRT OCR output document."""

    text: str
    lines: tuple[OcrLine, ...]


@dataclass(frozen=True, slots=True)
class RawScreenTextMatch:
    """Internal unquarantined text hit with exact desktop coordinates and ranking key."""

    matched_text: str
    bounds: tuple[int, int, int, int]
    center: tuple[int, int]
    source: ScreenTextSource
    rank: int
    is_clickable: bool = False


def parse_winrt_ocr_json(raw_json: str) -> OcrDocument:
    """Parse UTF-8 JSON emitted by OmniWinOcr.cs into immutable dataclasses."""
    payload: dict[str, Any] = json.loads(raw_json)
    lines: list[OcrLine] = []
    for line_raw in payload.get("lines", []):
        if not isinstance(line_raw, dict):
            continue
        words: list[OcrWordBox] = []
        for word_raw in line_raw.get("words", []):
            if not isinstance(word_raw, dict):
                continue
            words.append(
                OcrWordBox(
                    text=str(word_raw.get("text") or ""),
                    x=max(0, int(word_raw.get("x") or 0)),
                    y=max(0, int(word_raw.get("y") or 0)),
                    w=max(1, int(word_raw.get("w") or 1)),
                    h=max(1, int(word_raw.get("h") or 1)),
                )
            )
        lines.append(
            OcrLine(
                text=str(line_raw.get("text") or ""),
                words=tuple(words),
            )
        )
    return OcrDocument(text=str(payload.get("text") or ""), lines=tuple(lines))


def _normalize_token(token: str, match_case: bool) -> str:
    return token if match_case else token.lower()


def normalize_screen_search_text(text: str, *, match_case: bool = False) -> str:
    """Normalize whitespace and '&' vs 'and' connectors for resilient UI/OCR matching."""
    collapsed = " ".join(text.strip().split())
    if not match_case:
        collapsed = collapsed.lower()
    replaced = re.sub(r"\s*&\s*", " and ", collapsed)
    return " ".join(replaced.split())


def _strip_outer_punct(text: str) -> str:
    return re.sub(r"^[\W_]+|[\W_]+$", "", text, flags=re.UNICODE)


def _scale_box(
    x: int,
    y: int,
    w: int,
    h: int,
    *,
    offset_x: int,
    offset_y: int,
    scale_x: float,
    scale_y: float,
) -> tuple[tuple[int, int, int, int], tuple[int, int]]:
    left = offset_x + int(round(x * scale_x))
    top = offset_y + int(round(y * scale_y))
    right = offset_x + int(round((x + w) * scale_x))
    bottom = offset_y + int(round((y + h) * scale_y))
    right = max(left + 1, right)
    bottom = max(top + 1, bottom)
    cx = (left + right) // 2
    cy = (top + bottom) // 2
    return (left, top, right, bottom), (cx, cy)


def find_text_matches_in_ocr(
    doc: OcrDocument,
    query: str,
    *,
    offset_x: int = 0,
    offset_y: int = 0,
    scale_x: float = 1.0,
    scale_y: float = 1.0,
    match_case: bool = False,
    max_results: int = 10,
) -> list[RawScreenTextMatch]:
    """Locate single-word or multi-word query spans inside OCR results with click coordinates."""
    q_clean = " ".join(query.strip().split())
    if not q_clean:
        return []
    q_tokens = q_clean.split(" ")
    q_norm = _normalize_token(q_clean, match_case)
    q_norm_conn = normalize_screen_search_text(q_clean, match_case=match_case)
    q_conn_tokens = q_norm_conn.split(" ")
    q_tokens_norm = [_normalize_token(_strip_outer_punct(t) or t, match_case) for t in q_tokens]
    n_tok = len(q_tokens_norm)

    candidates: list[RawScreenTextMatch] = []
    for line in doc.lines:
        words = line.words
        if not words:
            continue

        # 1. Exact/boundary contiguous word-span matches across words on this OCR line.
        if len(words) >= n_tok:
            for start in range(len(words) - n_tok + 1):
                span = words[start : start + n_tok]
                span_raw_text = " ".join(w.text for w in span)
                span_conn_tokens = normalize_screen_search_text(
                    span_raw_text, match_case=match_case
                ).split(" ")
                span_clean = [
                    _normalize_token(_strip_outer_punct(w.text) or w.text, match_case)
                    for w in span
                ]
                span_exact = [_normalize_token(w.text, match_case) for w in span]

                rank: int | None = None
                if span_exact == [_normalize_token(t, match_case) for t in q_tokens]:
                    rank = 0
                elif span_clean == q_tokens_norm or span_conn_tokens == q_conn_tokens:
                    rank = 1
                elif n_tok == 1 and q_norm in _normalize_token(span[0].text, match_case):
                    rank = 2 if _normalize_token(span[0].text, match_case).startswith(q_norm) else 3
                elif n_tok > 1 and (
                    q_norm in _normalize_token(span_raw_text, match_case)
                    or q_norm_conn in normalize_screen_search_text(
                        span_raw_text, match_case=match_case
                    )
                ):
                    rank = 2

                if rank is not None:
                    min_x = min(w.x for w in span)
                    min_y = min(w.y for w in span)
                    max_r = max(w.x + w.w for w in span)
                    max_b = max(w.y + w.h for w in span)
                    bounds, center = _scale_box(
                        min_x,
                        min_y,
                        max_r - min_x,
                        max_b - min_y,
                        offset_x=offset_x,
                        offset_y=offset_y,
                        scale_x=scale_x,
                        scale_y=scale_y,
                    )
                    candidates.append(
                        RawScreenTextMatch(
                            matched_text=span_raw_text,
                            bounds=bounds,
                            center=center,
                            source=ScreenTextSource.SCREEN_OCR,
                            rank=rank,
                        )
                    )

        # 2. Whole-line substring fallback (helps when OCR splits/merges punctuation/&).
        line_norm = _normalize_token(line.text, match_case)
        line_conn = normalize_screen_search_text(line.text, match_case=match_case)
        if q_norm in line_norm or q_norm_conn in line_conn:
            min_x = min(w.x for w in words)
            min_y = min(w.y for w in words)
            max_r = max(w.x + w.w for w in words)
            max_b = max(w.y + w.h for w in words)
            bounds, center = _scale_box(
                min_x,
                min_y,
                max_r - min_x,
                max_b - min_y,
                offset_x=offset_x,
                offset_y=offset_y,
                scale_x=scale_x,
                scale_y=scale_y,
            )
            candidates.append(
                RawScreenTextMatch(
                    matched_text=line.text,
                    bounds=bounds,
                    center=center,
                    source=ScreenTextSource.SCREEN_OCR,
                    rank=4,
                )
            )

    # Deduplicate overlapping centers within 12px while keeping highest-ranked match first.
    candidates.sort(key=lambda item: (item.rank, item.bounds[1], item.bounds[0]))
    deduped: list[RawScreenTextMatch] = []
    for item in candidates:
        cx, cy = item.center
        if any(
            abs(cx - prev.center[0]) <= 12 and abs(cy - prev.center[1]) <= 12
            for prev in deduped
        ):
            continue
        deduped.append(item)
        if len(deduped) >= max_results:
            break
    return deduped


def _ocr_cache_exe_path(source_bytes: bytes) -> Path:
    digest = hashlib.sha256(source_bytes).hexdigest()[:12]
    local_app_data = (os.environ.get("LOCALAPPDATA") or "").strip()
    if local_app_data:
        base_root = Path(local_app_data)
    else:
        try:
            base_root = Path.home() / ".cache"
        except Exception:
            base_root = Path(tempfile.gettempdir())
    base_dir = base_root / "OMNI-VOICE" / "bin"
    return base_dir / f"omni_win_ocr_{digest}.exe"


def _ocr_manifest_path(exe_path: Path) -> Path:
    return exe_path.with_suffix(".exe.sha256")


def _is_valid_cached_ocr_binary(exe_path: Path, source_sha256: str) -> bool:
    manifest_path = _ocr_manifest_path(exe_path)
    if (
        exe_path.parent.is_symlink()
        or exe_path.is_symlink()
        or manifest_path.is_symlink()
        or not exe_path.is_file()
        or not manifest_path.is_file()
    ):
        return False
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            return False
        expected_src = str(manifest.get("sourceSha256") or "")
        expected_exe = str(manifest.get("exeSha256") or "")
        if len(expected_src) != 64 or len(expected_exe) != 64:
            return False
        if not hmac.compare_digest(expected_src, source_sha256):
            return False
        actual_exe = hashlib.sha256(exe_path.read_bytes()).hexdigest()
        return hmac.compare_digest(expected_exe, actual_exe)
    except Exception:
        return False


def _prepare_ocr_paths_and_check_cache(
    source_path: Path,
    fx_dir: Path,
) -> tuple[Path | None, Path, Path, Path, str]:
    source_bytes = source_path.read_bytes()
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    exe_path = _ocr_cache_exe_path(source_bytes)
    if _is_valid_cached_ocr_binary(exe_path, source_sha256):
        return exe_path, exe_path, _ocr_manifest_path(exe_path), exe_path, source_sha256

    if exe_path.is_symlink():
        exe_path.unlink(missing_ok=True)
    manifest_path = _ocr_manifest_path(exe_path)
    if manifest_path.is_symlink():
        manifest_path.unlink(missing_ok=True)

    csc = fx_dir / "csc.exe"
    if not csc.is_file():
        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            ".NET Framework csc.exe is unavailable to initialize Windows OCR",
        )
    if exe_path.parent.is_symlink():
        raise WindowsToolError(
            ToolErrorCode.POLICY_TIER_3_BLOCKED,
            f"Refusing to compile OCR binary inside symlink directory: {exe_path.parent}",
        )
    exe_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        dir=exe_path.parent,
        prefix="omni_ocr_",
        suffix=".exe.tmp",
    )
    os.close(tmp_fd)
    return None, exe_path, manifest_path, Path(tmp_name), source_sha256


def _finalize_ocr_compiled_binary(
    *,
    tmp_exe: Path,
    exe_path: Path,
    manifest_path: Path,
    source_sha256: str,
    returncode: int | None,
    err_detail: str,
) -> Path:
    if returncode != 0 or not tmp_exe.is_file():
        raise WindowsToolError(
            ToolErrorCode.INTERNAL_ERROR,
            f"Failed compiling Windows WinRT OCR helper: {err_detail[:240]}",
        )
    exe_sha256 = hashlib.sha256(tmp_exe.read_bytes()).hexdigest()
    os.replace(tmp_exe, exe_path)
    m_fd, m_name = tempfile.mkstemp(
        dir=exe_path.parent,
        prefix="omni_ocr_",
        suffix=".sha256.tmp",
    )
    tmp_manifest = Path(m_name)
    try:
        manifest_payload = json.dumps(
            {"sourceSha256": source_sha256, "exeSha256": exe_sha256},
            separators=(",", ":"),
        )
        with os.fdopen(m_fd, "w", encoding="utf-8") as handle:
            handle.write(manifest_payload)
        os.replace(tmp_manifest, manifest_path)
    finally:
        tmp_manifest.unlink(missing_ok=True)
    return exe_path


async def ensure_omni_win_ocr_exe() -> Path:
    """Ensure the WinRT OCR helper binary compiled from OmniWinOcr.cs exists cleanly."""
    if sys.platform != "win32":
        raise WindowsToolError(
            ToolErrorCode.UNSUPPORTED_ON_PLATFORM,
            "Windows WinRT OCR requires a Windows 10/11 host",
        )
    if not await asyncio.to_thread(_CS_SOURCE_PATH.is_file):
        raise WindowsToolError(
            ToolErrorCode.INTERNAL_ERROR,
            f"WinRT OCR C# source missing at {_CS_SOURCE_PATH}",
        )
    cached, exe_path, manifest_path, tmp_exe, source_sha256 = await asyncio.to_thread(
        _prepare_ocr_paths_and_check_cache,
        _CS_SOURCE_PATH,
        _FX_DIR,
    )
    if cached is not None:
        return cached

    csc = _FX_DIR / "csc.exe"
    refs = [
        f"/r:{_FX_DIR / 'System.Runtime.dll'}",
        f"/r:{_FX_DIR / 'System.Runtime.WindowsRuntime.dll'}",
        f"/r:{_WINMD_DIR / 'Windows.Foundation.winmd'}",
        f"/r:{_WINMD_DIR / 'Windows.Graphics.winmd'}",
        f"/r:{_WINMD_DIR / 'Windows.Media.winmd'}",
        f"/r:{_WINMD_DIR / 'Windows.Storage.winmd'}",
        f"/r:{_WINMD_DIR / 'Windows.Globalization.winmd'}",
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            str(csc),
            "/nologo",
            "/optimize+",
            "/target:exe",
            f"/out:{tmp_exe}",
            *refs,
            str(_CS_SOURCE_PATH),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=45.0)
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise WindowsToolError(
                ToolErrorCode.TIMEOUT,
                "Windows WinRT OCR compiler timed out",
                retryable=True,
            ) from exc
        err_detail = (stderr_b or stdout_b).decode("utf-8", errors="replace").strip()
        return await asyncio.to_thread(
            _finalize_ocr_compiled_binary,
            tmp_exe=tmp_exe,
            exe_path=exe_path,
            manifest_path=manifest_path,
            source_sha256=source_sha256,
            returncode=proc.returncode,
            err_detail=err_detail,
        )
    finally:
        await asyncio.to_thread(tmp_exe.unlink, True)


async def run_winrt_ocr_on_image(image: Image.Image) -> OcrDocument:
    """Run Windows WinRT OcrEngine via stdin PNG stream (zero temp files left on disk)."""
    exe_path = await ensure_omni_win_ocr_exe()
    buf = io.BytesIO()
    image.convert("RGB").save(buf, format="PNG")
    png_bytes = buf.getvalue()

    proc = await asyncio.create_subprocess_exec(
        str(exe_path),
        "--stdin",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(png_bytes), timeout=8.0)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise WindowsToolError(
            ToolErrorCode.TIMEOUT,
            "Windows WinRT OCR timed out",
            retryable=True,
        ) from exc

    if proc.returncode != 0:
        err_msg = stderr_b.decode("utf-8", errors="replace").strip()
        raise WindowsToolError(
            ToolErrorCode.INTERNAL_ERROR,
            f"Windows WinRT OCR failed (rc={proc.returncode}): {err_msg[:200]}",
        )
    return parse_winrt_ocr_json(stdout_b.decode("utf-8"))


MAX_SAFE_SCREEN_OCR_CHARS = 1500


def extract_safe_screen_ocr_text(
    raw_text: str,
    *,
    process_name: str | None = None,
    window_title: str | None = None,
    privacy_filter: PrivacyFilter | None = None,
    max_chars: int = MAX_SAFE_SCREEN_OCR_CHARS,
) -> tuple[str, str | None]:
    """Enforce PrivacyFilter fail-closed window gate, secret redaction, and <=1500-char OCR cap."""
    pf = privacy_filter or PrivacyFilter()
    decision = pf.check_window(process_name, window_title)
    if not decision.allowed:
        return "", (decision.reason or "Foreground window blocked by PrivacyFilter.")
    bounded = min(max(1, int(max_chars)), MAX_SAFE_SCREEN_OCR_CHARS)
    redacted = redact_secrets(str(raw_text or ""))
    safe = sanitize_plain_text(redacted, max_chars=bounded).strip()
    return safe, None
