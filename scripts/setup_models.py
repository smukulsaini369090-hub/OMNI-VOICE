"""Bootstrap and verify local ONNX voice models from allowlisted HTTPS sources."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urljoin, urlparse

import httpx

_DEFAULT_MODELS_DIR: Final[Path] = Path(__file__).resolve().parents[1] / "models"
_MAX_REDIRECTS: Final[int] = 5
_DOWNLOAD_CHUNK_BYTES: Final[int] = 65536
_MAX_ARTIFACT_BYTES: Final[int] = 256 * 1024 * 1024
_DEFAULT_TIMEOUT_SECONDS: Final[float] = 120.0

ALLOWED_MODEL_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "huggingface.co",
        "cdn-lfs.huggingface.co",
        "cdn-lfs-us-1.huggingface.co",
        "cas-bridge.xethub.hf.co",
    }
)

_ALLOWED_HOST_SUFFIXES: Final[tuple[str, ...]] = (
    ".githubusercontent.com",
    ".huggingface.co",
    ".hf.co",
)


@dataclass(frozen=True, slots=True)
class ModelArtifactSpec:
    """Definition of a required or optional local ONNX/config model artifact."""

    name: str
    relative_path: str
    url: str
    optional: bool = False
    min_bytes: int = 1024
    is_json: bool = False
    sha256: str | None = None
    opt_in_only: bool = False


@dataclass(frozen=True, slots=True)
class ArtifactStatus:
    """Verification or download outcome for a single model artifact."""

    name: str
    relativePath: str
    path: str
    optional: bool
    status: str
    sizeBytes: int
    sourceUrl: str | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ModelBootstrapReport:
    """Structured summary returned by check/bootstrap execution."""

    ready: bool
    checkOnly: bool
    skipPiper: bool
    modelsDir: str
    missingCount: int
    downloadedCount: int
    artifacts: tuple[ArtifactStatus, ...]
    includeOptional: bool = False

    def to_dict(self) -> dict[str, object]:
        """Serialize report into a JSON-friendly dictionary."""
        return {
            "ready": self.ready,
            "checkOnly": self.checkOnly,
            "skipPiper": self.skipPiper,
            "includeOptional": self.includeOptional,
            "modelsDir": self.modelsDir,
            "missingCount": self.missingCount,
            "downloadedCount": self.downloadedCount,
            "artifacts": [asdict(item) for item in self.artifacts],
        }


MODEL_SPECS: Final[tuple[ModelArtifactSpec, ...]] = (
    ModelArtifactSpec(
        name="silero_vad",
        relative_path="silero_vad.onnx",
        url="https://github.com/snakers4/silero-vad/raw/master/src/silero_vad/data/silero_vad.onnx",
        optional=False,
        min_bytes=1024,
    ),
    ModelArtifactSpec(
        name="openwakeword_melspectrogram",
        relative_path="openwakeword/melspectrogram.onnx",
        url=(
            "https://github.com/dscripka/openWakeWord/releases/download/"
            "v0.5.1/melspectrogram.onnx"
        ),
        optional=False,
        min_bytes=1024,
    ),
    ModelArtifactSpec(
        name="openwakeword_embedding",
        relative_path="openwakeword/embedding_model.onnx",
        url=(
            "https://github.com/dscripka/openWakeWord/releases/download/"
            "v0.5.1/embedding_model.onnx"
        ),
        optional=False,
        min_bytes=1024,
    ),
    ModelArtifactSpec(
        name="openwakeword_hey_jarvis",
        relative_path="openwakeword/hey_jarvis_v0.1.onnx",
        url=(
            "https://github.com/dscripka/openWakeWord/releases/download/"
            "v0.5.1/hey_jarvis_v0.1.onnx"
        ),
        optional=False,
        min_bytes=1024,
    ),
    ModelArtifactSpec(
        name="piper_en_us_lessac_onnx",
        relative_path="en_US-lessac-medium.onnx",
        url=(
            "https://huggingface.co/rhasspy/piper-voices/resolve/main/"
            "en/en_US/lessac/medium/en_US-lessac-medium.onnx"
        ),
        optional=True,
        min_bytes=1024,
    ),
    ModelArtifactSpec(
        name="piper_en_us_lessac_json",
        relative_path="en_US-lessac-medium.onnx.json",
        url=(
            "https://huggingface.co/rhasspy/piper-voices/resolve/main/"
            "en/en_US/lessac/medium/en_US-lessac-medium.onnx.json"
        ),
        optional=True,
        min_bytes=64,
        is_json=True,
    ),
    ModelArtifactSpec(
        name="piper_hi_in_rohan_onnx",
        relative_path="hi_IN-rohan-medium.onnx",
        url=(
            "https://huggingface.co/rhasspy/piper-voices/resolve/main/"
            "hi/hi_IN/rohan/medium/hi_IN-rohan-medium.onnx"
        ),
        optional=True,
        min_bytes=1024,
        sha256="e82106e40596a508ee0fabea75cdcd0386cb2a7df87a26e81aef9b08d79eb592",
        opt_in_only=True,
    ),
    ModelArtifactSpec(
        name="piper_hi_in_rohan_json",
        relative_path="hi_IN-rohan-medium.onnx.json",
        url=(
            "https://huggingface.co/rhasspy/piper-voices/resolve/main/"
            "hi/hi_IN/rohan/medium/hi_IN-rohan-medium.onnx.json"
        ),
        optional=True,
        min_bytes=64,
        is_json=True,
        sha256="1432f8a0649ffdd1ef43a78f2289028a5e2a9eecb9e4d3cb0071da26badc90ec",
        opt_in_only=True,
    ),
    ModelArtifactSpec(
        name="minilm_l6_v2_onnx",
        relative_path="minilm/all-MiniLM-L6-v2-int8.onnx",
        url=(
            "https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/"
            "onnx/model_quantized.onnx"
        ),
        optional=True,
        min_bytes=1024,
        sha256="afdb6f1a0e45b715d0bb9b11772f032c399babd23bfc31fed1c170afc848bdb1",
        opt_in_only=True,
    ),
    ModelArtifactSpec(
        name="minilm_l6_v2_vocab",
        relative_path="minilm/vocab.txt",
        url="https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/vocab.txt",
        optional=True,
        min_bytes=1024,
        sha256="07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3",
        opt_in_only=True,
    ),
)


def is_allowed_model_host(hostname: str) -> bool:
    """Return True only if hostname matches the explicit HTTPS model host allowlist."""
    normalized = hostname.strip().rstrip(".").lower()
    if not normalized:
        return False
    try:
        ipaddress.ip_address(normalized)
        return False
    except ValueError:
        pass
    if normalized in ALLOWED_MODEL_HOSTS:
        return True
    return normalized.endswith(_ALLOWED_HOST_SUFFIXES)


def validate_model_url(raw_url: str) -> str:
    """Enforce HTTPS-only allowlisted URLs with no embedded credentials or path tricks."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Model URL must not be empty")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Only HTTPS URLs are permitted for model downloads: {raw_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Credentials in model URL are forbidden: {raw_url!r}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Non-443 port in model URL is forbidden: {raw_url!r}")
    host = parsed.hostname
    if host is None or not is_allowed_model_host(host):
        raise ValueError(f"Model download host {host!r} is not in allowlist")
    if not parsed.path or ".." in parsed.path.split("/"):
        raise ValueError(f"Invalid model URL path: {raw_url!r}")
    return cleaned


def select_model_specs(
    *,
    skip_piper: bool = False,
    include_optional: bool = False,
) -> tuple[ModelArtifactSpec, ...]:
    """Return active model specs respecting --skip-piper and --include-optional."""
    selected: list[ModelArtifactSpec] = []
    for spec in MODEL_SPECS:
        if spec.opt_in_only and not include_optional:
            continue
        if skip_piper and (
            spec.name.startswith("piper_") or (not include_optional and spec.optional)
        ):
            continue
        selected.append(spec)
    return tuple(selected)


def _resolve_safe_destination(models_dir: Path, relative_path: str) -> Path:
    base = models_dir.resolve()
    rel = Path(relative_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Unsafe relative model path: {relative_path!r}")
    candidate = (base / rel).resolve()
    if not candidate.is_relative_to(base):
        raise ValueError(f"Model path escapes target directory: {relative_path!r}")
    return candidate


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_DOWNLOAD_CHUNK_BYTES):
            hasher.update(chunk)
    return hasher.hexdigest()


def _validate_existing_file(path: Path, spec: ModelArtifactSpec) -> tuple[bool, int, str | None]:
    if path.is_symlink():
        return False, 0, "symlink artifact destination rejected"
    if not path.is_file():
        return False, 0, "missing"
    size = path.stat().st_size
    if size < spec.min_bytes:
        return False, size, f"file too small ({size} < {spec.min_bytes} bytes)"
    if spec.sha256:
        expected = spec.sha256.strip().lower()
        actual = _sha256_file(path)
        if actual != expected:
            return (
                False,
                size,
                f"SHA-256 mismatch (expected {expected[:12]}..., got {actual[:12]}...)",
            )
    if spec.is_json:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return False, size, f"invalid JSON metadata: {exc}"
        if not isinstance(payload, dict):
            return False, size, "JSON metadata root must be an object"
    return True, size, None


def _download_with_allowlisted_redirects(
    client: httpx.Client,
    url: str,
    dest: Path,
    spec: ModelArtifactSpec,
) -> int:
    current_url = validate_model_url(url)
    if dest.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlink model destination: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    for _hop in range(_MAX_REDIRECTS + 1):
        with client.stream("GET", current_url, follow_redirects=False) as response:
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location", "").strip()
                if not location:
                    raise RuntimeError(
                        f"Redirect status {response.status_code} missing Location header"
                    )
                current_url = validate_model_url(urljoin(current_url, location))
                continue

            response.raise_for_status()
            written = 0
            hasher = hashlib.sha256()
            tmp_fd, tmp_name = tempfile.mkstemp(
                dir=dest.parent,
                prefix=f".{dest.name}.",
                suffix=".part",
            )
            tmp_path = Path(tmp_name)
            try:
                with open(tmp_fd, "wb") as handle:
                    for chunk in response.iter_bytes(chunk_size=_DOWNLOAD_CHUNK_BYTES):
                        if chunk:
                            written += len(chunk)
                            if written > _MAX_ARTIFACT_BYTES:
                                raise RuntimeError(
                                    f"Downloaded artifact {spec.name} exceeded "
                                    f"{_MAX_ARTIFACT_BYTES} bytes"
                                )
                            handle.write(chunk)
                            hasher.update(chunk)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

            if written < spec.min_bytes:
                tmp_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Downloaded artifact {spec.name} is too small "
                    f"({written} < {spec.min_bytes} bytes)"
                )
            if spec.sha256:
                expected = spec.sha256.strip().lower()
                actual = hasher.hexdigest()
                if actual != expected:
                    tmp_path.unlink(missing_ok=True)
                    raise RuntimeError(
                        f"SHA-256 verification failed for {spec.name}: "
                        f"expected {expected}, got {actual}"
                    )
            if spec.is_json:
                try:
                    parsed = json.loads(tmp_path.read_text(encoding="utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    tmp_path.unlink(missing_ok=True)
                    raise RuntimeError(
                        f"Downloaded JSON config for {spec.name} is invalid: {exc}"
                    ) from exc
                if not isinstance(parsed, dict):
                    tmp_path.unlink(missing_ok=True)
                    raise RuntimeError(
                        f"Downloaded JSON config for {spec.name} must be an object"
                    )

            tmp_path.replace(dest)
            return written

    raise RuntimeError(f"Exceeded {_MAX_REDIRECTS} redirects while downloading {spec.name}")


def ensure_models(
    *,
    models_dir: Path = _DEFAULT_MODELS_DIR,
    check_only: bool = False,
    skip_piper: bool = False,
    include_optional: bool = False,
    force: bool = False,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    http_client: httpx.Client | None = None,
) -> ModelBootstrapReport:
    """Verify and optionally download ONNX models into models_dir."""
    resolved_dir = models_dir.resolve()
    specs = select_model_specs(skip_piper=skip_piper, include_optional=include_optional)
    statuses: list[ArtifactStatus] = []
    missing_count = 0
    downloaded_count = 0

    managed_client: httpx.Client | None = None
    active_client = http_client

    try:
        for spec in specs:
            validated_url = validate_model_url(spec.url)
            dest = _resolve_safe_destination(resolved_dir, spec.relative_path)
            valid, size, err_msg = _validate_existing_file(dest, spec)

            if valid and (check_only or not force):
                statuses.append(
                    ArtifactStatus(
                        name=spec.name,
                        relativePath=spec.relative_path,
                        path=str(dest),
                        optional=spec.optional,
                        status="present",
                        sizeBytes=size,
                        sourceUrl=validated_url,
                    )
                )
                continue

            if check_only:
                missing_count += 1
                statuses.append(
                    ArtifactStatus(
                        name=spec.name,
                        relativePath=spec.relative_path,
                        path=str(dest),
                        optional=spec.optional,
                        status="missing" if err_msg == "missing" else "invalid",
                        sizeBytes=size,
                        sourceUrl=validated_url,
                        error=err_msg,
                    )
                )
                continue

            if active_client is None:
                managed_client = httpx.Client(
                    timeout=httpx.Timeout(timeout_seconds, connect=20.0),
                    headers={"User-Agent": "omni-voice-model-bootstrap/2.3.0"},
                )
                active_client = managed_client

            try:
                written = _download_with_allowlisted_redirects(
                    active_client,
                    validated_url,
                    dest,
                    spec,
                )
                downloaded_count += 1
                statuses.append(
                    ArtifactStatus(
                        name=spec.name,
                        relativePath=spec.relative_path,
                        path=str(dest),
                        optional=spec.optional,
                        status="downloaded",
                        sizeBytes=written,
                        sourceUrl=validated_url,
                    )
                )
            except Exception as exc:
                missing_count += 1
                statuses.append(
                    ArtifactStatus(
                        name=spec.name,
                        relativePath=spec.relative_path,
                        path=str(dest),
                        optional=spec.optional,
                        status="error",
                        sizeBytes=size,
                        sourceUrl=validated_url,
                        error=str(exc),
                    )
                )
    finally:
        if managed_client is not None:
            managed_client.close()

    return ModelBootstrapReport(
        ready=missing_count == 0,
        checkOnly=check_only,
        skipPiper=skip_piper,
        includeOptional=include_optional,
        modelsDir=str(resolved_dir),
        missingCount=missing_count,
        downloadedCount=downloaded_count,
        artifacts=tuple(statuses),
    )


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for local voice model bootstrap and verification."""
    parser = argparse.ArgumentParser(
        description=(
            "Verify or download local Silero VAD, openWakeWord, and optional Piper TTS "
            "ONNX models from allowlisted HTTPS sources."
        )
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=_DEFAULT_MODELS_DIR,
        help="Target directory for local voice models (default: ./models).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify local model files without downloading; exit non-zero if missing.",
    )
    parser.add_argument(
        "--skip-piper",
        action="store_true",
        help="Skip optional Piper TTS voice models (piper_*).",
    )
    parser.add_argument(
        "--include-optional",
        action="store_true",
        help=(
            "Include optional bilingual Hindi Piper (hi_IN-rohan-medium) and "
            "MiniLM-L6-v2 INT8 embedding models."
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download models even when already present locally (ignored with --check).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_TIMEOUT_SECONDS,
        help="HTTP timeout in seconds per download request (default: 120).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint reporting JSON model readiness and returning 0 when ready."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = ensure_models(
        models_dir=args.models_dir,
        check_only=bool(args.check),
        skip_piper=bool(args.skip_piper),
        include_optional=bool(args.include_optional),
        force=bool(args.force),
        timeout_seconds=float(args.timeout),
    )
    sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    return 0 if report.ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
