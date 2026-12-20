"""Zero-trust supply-chain-hardened in-app auto-updater for OMNI-VOICE."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import inspect
import os
import re
import shutil
import stat
import subprocess  # noqa: S404
import sys
import time
import zipfile
from collections.abc import Awaitable, Callable
from pathlib import Path, PurePosixPath
from typing import Any, Final, Literal
from urllib.parse import urljoin, urlparse

import httpx
import structlog
from pydantic import BaseModel, ConfigDict, Field
from security_policy import sanitize_plain_text

_LOGGER = structlog.get_logger(__name__)

GITHUB_REPO_SLUG: Final[str] = "smukulsaini369090-hub/OMNI-VOICE"
RELEASES_LATEST_API_URL: Final[str] = (
    f"https://api.github.com/repos/{GITHUB_REPO_SLUG}/releases/latest"
)
RELEASES_PAGE_URL: Final[str] = f"https://github.com/{GITHUB_REPO_SLUG}/releases"
ALLOWED_GITHUB_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
MAX_REDIRECT_HOPS: Final[int] = 5
MAX_DOWNLOAD_BYTES: Final[int] = 250 * 1024 * 1024  # 250 MiB hard ceiling
_SHA256_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^([a-fA-F0-9]{64})\s+\*?(.+)$")
_SEMVER_RE: Final[re.Pattern[str]] = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)(?:[-+][^\s]+)?$")
_SAFE_FILENAME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]+$")
_HTML_TAG_RE: Final[re.Pattern[str]] = re.compile(r"<[^>]{0,200}>")
_SCRIPT_STYLE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>"
)
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")

_CONVENTIONAL_PREFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:feat|fix|chore|refactor|perf|docs|style|test|build|ci|security)(?:\([^)]{1,40}\))?:\s*",
    re.IGNORECASE,
)
_PR_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(r"\s*\(#\d+\)\s*$")
_BY_AUTHOR_RE: Final[re.Pattern[str]] = re.compile(r"\s+by\s+@[A-Za-z0-9_-]+\b.*$", re.IGNORECASE)
_CODE_MODULE_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:[a-z0-9_-]+/)+[a-z0-9_.-]+\.[a-z0-9]{1,8}\b",
    re.IGNORECASE,
)
_PARENS_PATHS_RE: Final[re.Pattern[str]] = re.compile(r"\(\s*(?:[^()]*\.[a-z]{1,4}[^()]*)\s*\)")

InstallMode = Literal["inno_setup", "portable_zip", "git_dev", "unix_source"]
UpdateState = Literal[
    "idle",
    "checking",
    "up_to_date",
    "update_available",
    "downloading",
    "verifying",
    "ready_to_restart",
    "applying",
    "error",
    "readonly_dev",
]


class ReleaseAssetInfo(BaseModel):
    """Metadata for a validated GitHub release asset."""

    model_config = ConfigDict(strict=True, extra="forbid")

    name: str = Field(min_length=1, max_length=180)
    size_bytes: int = Field(default=0, ge=0)
    download_url: str = Field(min_length=8, max_length=1024)


class UpdateStatusResponse(BaseModel):
    """Serialized snapshot of auto-updater state returned by /api/updater/* and /ws/ui."""

    model_config = ConfigDict(strict=True, extra="forbid")

    state: UpdateState = "idle"
    installMode: InstallMode = "git_dev"
    currentVersion: str = "0.0.0"
    latestVersion: str | None = None
    tagName: str | None = None
    updateAvailable: bool = False
    assetName: str | None = None
    releaseUrl: str = RELEASES_PAGE_URL
    releaseNotes: str = ""
    releaseBullets: list[str] = Field(default_factory=list)
    stage: str = ""
    downloadedBytes: int = Field(default=0, ge=0)
    totalBytes: int = Field(default=0, ge=0)
    percent: int = Field(default=0, ge=0, le=100)
    checksumVerified: bool = False
    error: str | None = None
    errorCode: str | None = None
    guidance: str | None = None
    lastCheckedEpochMs: int | None = None


class UpdateCheckRequest(BaseModel):
    """Strict request schema for POST /api/updater/check."""

    model_config = ConfigDict(strict=True, extra="forbid")

    force: bool = True


class UpdateInstallRequest(BaseModel):
    """Strict request schema for POST /api/updater/install."""

    model_config = ConfigDict(strict=True, extra="forbid")

    targetVersion: str | None = Field(default=None, max_length=32)


def parse_semver_tuple(raw: str) -> tuple[int, int, int]:
    """Parse major.minor.patch SemVer string cleanly, returning (0, 0, 0) if invalid."""
    match = _SEMVER_RE.match(raw.strip())
    if match is None:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def compare_semver(candidate: str, current: str) -> int:
    """Compare two SemVer strings: >0 if candidate newer, 0 if equal, <0 if older."""
    a = parse_semver_tuple(candidate)
    b = parse_semver_tuple(current)
    if a > b:
        return 1
    if a < b:
        return -1
    return 0


def validate_github_update_url(raw_url: str) -> bool:
    """Enforce exact GitHub HTTPS host allowlist, port 443, zero credentials, and no traversal."""
    cleaned = raw_url.strip()
    if not cleaned:
        return False
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username or parsed.password:
        return False
    if parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if host not in ALLOWED_GITHUB_HOSTS:
        return False
    raw_path = parsed.path or ""
    return ".." not in raw_path and "\\\\" not in raw_path


def sanitize_release_notes_text(raw_body: str, *, max_chars: int = 1200) -> str:
    """Strip HTML/script tags, markdown noise, and control chars from release notes."""
    without_scripts = _SCRIPT_STYLE_RE.sub(" ", raw_body)
    without_tags = _HTML_TAG_RE.sub(" ", without_scripts)
    cleaned = sanitize_plain_text(without_tags, max_chars=max_chars)
    cleaned = cleaned.replace("**", "").replace("`", "")
    lines = [re.sub(r"^#{1,6}\s*", "", ln).strip() for ln in cleaned.splitlines()]
    normalized = "\n".join(ln for ln in lines if ln)
    if not normalized:
        return "Bug fixes, reliability, and security improvements."
    if len(normalized) > max_chars:
        return normalized[: max_chars - 3].rstrip() + "..."
    return normalized


def format_friendly_update_bullets(raw_body: str, *, max_bullets: int = 5) -> list[str]:
    """Extract short, plain-language bullet highlights from GitHub release notes."""
    default_bullets = [
        "Faster and smoother voice replies across desktop and phone",
        "One-click updates right inside OMNI-VOICE while keeping your data safe",
        "Stability and security improvements across Windows and Android",
    ]
    cleaned = sanitize_release_notes_text(raw_body, max_chars=2400)
    bullets: list[str] = []
    seen: set[str] = set()
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        skip_headings = {
            "what's changed",
            "new contributors",
            "added",
            "fixed",
            "changed",
            "release",
            "bug fixes, reliability, and security improvements.",
        }
        if low.startswith("full changelog:") or low in skip_headings:
            continue
        line = line.lstrip("-*• ").strip()
        line = _CONVENTIONAL_PREFIX_RE.sub("", line).strip()
        line = _PR_SUFFIX_RE.sub("", line).strip()
        line = _BY_AUTHOR_RE.sub("", line).strip()
        line = _PARENS_PATHS_RE.sub("", line).strip()
        line = _CODE_MODULE_RE.sub("", line).strip()
        line = re.sub(r"\s{2,}", " ", line).strip(" :;-")
        if len(line) < 12:
            continue
        line = line[0].upper() + line[1:]
        if len(line) > 115:
            line = line[:112].rstrip() + "..."
        key = line.lower()
        if key not in seen:
            seen.add(key)
            bullets.append(line)
        if len(bullets) >= max_bullets:
            break
    return bullets or default_bullets[:max_bullets]


def extract_expected_sha256(sha256_sums_text: str, target_filename: str) -> str | None:
    """Parse SHA256SUMS.txt and return lowercase 64-char hex digest for exact target filename."""
    target_lower = target_filename.strip().lower()
    if not target_lower or not _SAFE_FILENAME_RE.match(target_filename.strip()):
        return None
    for line in sha256_sums_text.splitlines():
        match = _SHA256_LINE_RE.match(line.strip())
        if match is None:
            continue
        digest = match.group(1).lower()
        raw_name = match.group(2).strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
        if raw_name == target_lower:
            return digest
    return None


def detect_install_mode(
    app_root: Path,
    *,
    platform_name: str | None = None,
    env_override: str | None = None,
) -> InstallMode:
    """Detect whether OMNI-VOICE is running as Inno Setup, portable ZIP, git dev, or Unix."""
    root = Path(app_root)
    if (root / ".git").exists():
        return "git_dev"
    plat = sys.platform if platform_name is None else platform_name.strip().lower()
    override = (
        (env_override if env_override is not None else os.environ.get("OMNI_INSTALL_MODE", ""))
        .strip()
        .lower()
    )
    if override == "inno_setup":
        return "inno_setup"
    if override == "portable_zip":
        return "portable_zip"
    if plat != "win32":
        return "unix_source"
    if (root / "unins000.exe").is_file():
        return "inno_setup"
    if (root / "start_omni_voice.ps1").is_file() or (root / "OMNI-VOICE.exe").is_file():
        return "portable_zip"
    return "git_dev"


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[Path]:
    """Extract a ZIP archive strictly enforcing Zip-Slip and symlink containment."""
    resolved_dest = dest_dir.resolve()
    resolved_dest.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError(f"Unsafe ZIP symlink entry rejected: {info.filename!r}")
            raw_name = info.filename.replace("\\", "/")
            if (
                not raw_name
                or raw_name.startswith("/")
                or _WINDOWS_DRIVE_RE.match(raw_name) is not None
                or "\x00" in raw_name
            ):
                raise ValueError(f"Unsafe ZIP entry path rejected: {info.filename!r}")
            parts = PurePosixPath(raw_name).parts
            if any(part in {"..", ""} for part in parts):
                raise ValueError(f"Unsafe ZIP entry traversal rejected: {info.filename!r}")
            target_path = (resolved_dest / Path(*parts)).resolve()
            if not target_path.is_relative_to(resolved_dest):
                raise ValueError(f"Unsafe ZIP entry escaped staging root: {info.filename!r}")
            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted.append(target_path)
    return extracted


def _resolve_extracted_staging_root(staging_dir: Path) -> Path:
    """Unwrap a single top-level wrapper folder (e.g., OMNI-VOICE/) inside portable ZIPs."""
    entries = list(staging_dir.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return staging_dir


def _default_spawn_detached(argv: list[str], cwd: Path) -> None:
    creation_flags = 0
    if sys.platform == "win32":
        creation_flags = (
            int(getattr(subprocess, "DETACHED_PROCESS", 0))
            | int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            | int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
        )
    subprocess.Popen(  # noqa: S603
        argv,
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=(sys.platform != "win32"),
        creationflags=creation_flags,
    )


def _create_owner_only_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


class AppUpdaterService:
    """Async GitHub Releases checker and zero-trust SHA-256 verified installer handoff."""

    def __init__(
        self,
        *,
        current_version: str,
        app_root: Path,
        data_dir: Path,
        local_only_mode: bool = False,
        http_client: httpx.AsyncClient | None = None,
        platform_name: str | None = None,
        check_cooldown_s: float = 60.0,
        ui_broadcaster: Callable[[dict[str, Any]], Any] | None = None,
        launcher_fn: Callable[[list[str], Path], Any] | None = None,
        shutdown_fn: Callable[[], Awaitable[Any] | Any] | None = None,
        audit_callback: Callable[[str, dict[str, Any]], Any] | None = None,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._current_version = current_version.strip().lstrip("vV") or "0.0.0"
        self._app_root = Path(app_root).resolve()
        self._data_dir = Path(data_dir).resolve()
        self._local_only_mode = bool(local_only_mode)
        self._http_client = http_client
        self._platform_name = platform_name
        self._check_cooldown_s = max(0.0, float(check_cooldown_s))
        self._ui_broadcaster = ui_broadcaster
        self._launcher_fn: Callable[[list[str], Path], Any] = (
            launcher_fn or _default_spawn_detached
        )
        self._shutdown_fn = shutdown_fn
        self._audit_callback = audit_callback
        self._clock_fn = clock_fn

        self._install_mode: InstallMode = detect_install_mode(
            self._app_root,
            platform_name=platform_name,
        )
        self._lock = asyncio.Lock()
        self._last_check_mono: float | None = None
        self._target_asset: ReleaseAssetInfo | None = None
        self._checksum_asset: ReleaseAssetInfo | None = None
        self._install_task: asyncio.Task[UpdateStatusResponse] | None = None
        self._status = UpdateStatusResponse(
            state="idle",
            installMode=self._install_mode,
            currentVersion=self._current_version,
            releaseUrl=RELEASES_PAGE_URL,
            guidance=self._guidance_for_mode(self._install_mode),
        )

    @staticmethod
    def _guidance_for_mode(mode: InstallMode) -> str | None:
        if mode == "git_dev":
            return "Git development checkout detected. Run 'git pull' to update safely."
        if mode == "unix_source":
            return "Source install detected. Pull latest release tag and run 'uv sync --locked'."
        return None

    def _emit_status(self) -> None:
        if self._ui_broadcaster is None:
            return
        payload = {"type": "updater_status", **self._status.model_dump()}
        with contextlib.suppress(Exception):
            self._ui_broadcaster(payload)

    def _audit(self, event_name: str, details: dict[str, Any]) -> None:
        if self._audit_callback is not None:
            with contextlib.suppress(Exception):
                self._audit_callback(event_name, details)
        _LOGGER.info(f"updater.{event_name}", **details)

    def status_snapshot(self) -> UpdateStatusResponse:
        """Return a copy of the latest auto-updater status."""
        return self._status.model_copy(deep=True)

    async def _get_with_safe_redirects(
        self,
        client: httpx.AsyncClient,
        start_url: str,
        *,
        accept: str,
    ) -> httpx.Response:
        current_url = start_url
        for _hop in range(MAX_REDIRECT_HOPS + 1):
            if not validate_github_update_url(current_url):
                raise ValueError(f"Blocked untrusted update URL host: {current_url}")
            resp = await client.get(
                current_url,
                headers={
                    "Accept": accept,
                    "User-Agent": f"OMNI-VOICE/{self._current_version}",
                },
                follow_redirects=False,
            )
            if resp.status_code in {301, 302, 303, 307, 308}:
                loc = (resp.headers.get("location") or "").strip()
                await resp.aclose()
                if not loc:
                    raise ValueError("Empty redirect Location from GitHub.")
                current_url = urljoin(current_url, loc)
                continue
            return resp
        raise ValueError("Exceeded maximum GitHub redirect hops.")

    async def _stream_download_verified(
        self,
        client: httpx.AsyncClient,
        start_url: str,
        dest_file: Path,
        *,
        declared_size: int,
    ) -> str:
        current_url = start_url
        for _hop in range(MAX_REDIRECT_HOPS + 1):
            if not validate_github_update_url(current_url):
                raise ValueError(f"Blocked untrusted download host: {current_url}")
            async with client.stream(
                "GET",
                current_url,
                headers={
                    "Accept": "application/octet-stream",
                    "User-Agent": f"OMNI-VOICE/{self._current_version}",
                },
                follow_redirects=False,
            ) as resp:
                if resp.status_code in {301, 302, 303, 307, 308}:
                    loc = (resp.headers.get("location") or "").strip()
                    if not loc:
                        raise ValueError("Empty redirect Location during download.")
                    current_url = urljoin(current_url, loc)
                    continue
                if resp.status_code != 200:
                    raise RuntimeError(f"Release download failed with HTTP {resp.status_code}.")
                content_len_raw = resp.headers.get("content-length")
                total_bytes = (
                    int(content_len_raw)
                    if content_len_raw and content_len_raw.isdigit()
                    else declared_size
                )
                if total_bytes > MAX_DOWNLOAD_BYTES:
                    raise ValueError("Release asset exceeds maximum permitted size.")
                hasher = hashlib.sha256()
                downloaded = 0
                last_pct = -1
                with dest_file.open("wb") as out:
                    async for chunk in resp.aiter_bytes(chunk_size=65_536):
                        downloaded += len(chunk)
                        if downloaded > MAX_DOWNLOAD_BYTES:
                            raise ValueError("Downloaded payload exceeded maximum permitted size.")
                        hasher.update(chunk)
                        out.write(chunk)
                        pct = (
                            min(100, int((downloaded * 100) / total_bytes))
                            if total_bytes > 0
                            else 0
                        )
                        if pct != last_pct:
                            last_pct = pct
                            self._status = self._status.model_copy(
                                update={
                                    "state": "downloading",
                                    "stage": f"Downloading {dest_file.name} ({pct}%)...",
                                    "downloadedBytes": downloaded,
                                    "totalBytes": total_bytes,
                                    "percent": pct,
                                }
                            )
                            self._emit_status()
                return hasher.hexdigest().lower()
        raise ValueError("Exceeded maximum GitHub redirect hops during download.")

    def _select_target_assets(
        self, raw_assets: list[Any], version_str: str
    ) -> tuple[ReleaseAssetInfo | None, ReleaseAssetInfo | None]:
        parsed_assets: list[ReleaseAssetInfo] = []
        for item in raw_assets:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            dl_url = str(item.get("browser_download_url") or "").strip()
            raw_size = item.get("size")
            size_bytes = int(raw_size) if isinstance(raw_size, int) and raw_size >= 0 else 0
            if (
                not name
                or not _SAFE_FILENAME_RE.match(name)
                or not validate_github_update_url(dl_url)
            ):
                continue
            parsed_assets.append(
                ReleaseAssetInfo(name=name, size_bytes=size_bytes, download_url=dl_url)
            )

        checksum_asset = next(
            (a for a in parsed_assets if a.name.lower() == "sha256sums.txt"),
            None,
        )
        setup_name = f"omni-voice-windows-setup-{version_str}.exe".lower()
        portable_name = f"omni-voice-windows-portable-{version_str}.zip".lower()

        target_asset: ReleaseAssetInfo | None = None
        if self._install_mode == "inno_setup":
            target_asset = next(
                (a for a in parsed_assets if a.name.lower() == setup_name),
                None,
            ) or next(
                (a for a in parsed_assets if a.name.lower().endswith(".exe")),
                None,
            )
        elif self._install_mode == "portable_zip":
            target_asset = next(
                (a for a in parsed_assets if a.name.lower() == portable_name),
                None,
            ) or next(
                (a for a in parsed_assets if a.name.lower().endswith(".zip")),
                None,
            )
        else:
            target_asset = next(
                (a for a in parsed_assets if a.name.lower() == setup_name),
                None,
            ) or next(
                (a for a in parsed_assets if a.name.lower() == portable_name),
                None,
            )
        return target_asset, checksum_asset

    async def check_for_updates(self, *, force: bool = False) -> UpdateStatusResponse:
        """Query GitHub Releases latest metadata with cooldown, SemVer, and host checks."""
        async with self._lock:
            now_mono = self._clock_fn()
            if (
                not force
                and self._last_check_mono is not None
                and (now_mono - self._last_check_mono) < self._check_cooldown_s
            ):
                return self.status_snapshot()

            if self._local_only_mode and not force:
                return self.status_snapshot()

            self._status = self._status.model_copy(
                update={
                    "state": "checking",
                    "stage": "Checking GitHub Releases...",
                    "error": None,
                    "errorCode": None,
                }
            )
            self._emit_status()

            owns_client = self._http_client is None
            client = self._http_client or httpx.AsyncClient(
                timeout=httpx.Timeout(10.0),
                follow_redirects=False,
                verify=True,
            )
            try:
                resp = await self._get_with_safe_redirects(
                    client,
                    RELEASES_LATEST_API_URL,
                    accept="application/vnd.github+json",
                )
                try:
                    self._last_check_mono = self._clock_fn()
                    if resp.status_code == 404:
                        self._status = self._status.model_copy(
                            update={
                                "state": "up_to_date",
                                "updateAvailable": False,
                                "latestVersion": self._current_version,
                                "tagName": f"v{self._current_version}",
                                "stage": f"Up to date (v{self._current_version}).",
                                "lastCheckedEpochMs": int(time.time() * 1000),
                            }
                        )
                        self._emit_status()
                        return self.status_snapshot()
                    if resp.status_code != 200:
                        raise RuntimeError(f"GitHub API returned HTTP {resp.status_code}.")
                    data = resp.json()
                finally:
                    await resp.aclose()
                if not isinstance(data, dict):
                    raise ValueError("Unexpected GitHub Release JSON payload.")
                if bool(data.get("draft")) or bool(data.get("prerelease")):
                    self._status = self._status.model_copy(
                        update={
                            "state": "up_to_date",
                            "updateAvailable": False,
                            "stage": f"Up to date (v{self._current_version}).",
                            "lastCheckedEpochMs": int(time.time() * 1000),
                        }
                    )
                    self._emit_status()
                    return self.status_snapshot()

                tag_name = str(data.get("tag_name") or "").strip()
                latest_ver = tag_name.lstrip("vV").strip()
                if parse_semver_tuple(latest_ver) == (0, 0, 0):
                    raise ValueError("GitHub release tag is not a valid SemVer version.")

                raw_html_url = str(data.get("html_url") or "").strip()
                release_url = (
                    raw_html_url
                    if validate_github_update_url(raw_html_url)
                    else RELEASES_PAGE_URL
                )
                notes = sanitize_release_notes_text(str(data.get("body") or ""))
                bullets = format_friendly_update_bullets(str(data.get("body") or ""))
                raw_assets = data.get("assets")
                target_asset, checksum_asset = self._select_target_assets(
                    raw_assets if isinstance(raw_assets, list) else [],
                    latest_ver,
                )
                is_newer = compare_semver(latest_ver, self._current_version) > 0
                self._target_asset = target_asset if is_newer else None
                self._checksum_asset = checksum_asset if is_newer else None

                self._status = UpdateStatusResponse(
                    state="update_available" if is_newer else "up_to_date",
                    installMode=self._install_mode,
                    currentVersion=self._current_version,
                    latestVersion=latest_ver,
                    tagName=tag_name or f"v{latest_ver}",
                    updateAvailable=is_newer,
                    assetName=target_asset.name if (is_newer and target_asset) else None,
                    releaseUrl=release_url,
                    releaseNotes=notes,
                    releaseBullets=bullets if is_newer else [],
                    stage=(
                        f"OMNI-VOICE {tag_name} is ready to install."
                        if is_newer
                        else f"Up to date (v{self._current_version})."
                    ),
                    totalBytes=target_asset.size_bytes if (is_newer and target_asset) else 0,
                    guidance=self._guidance_for_mode(self._install_mode),
                    lastCheckedEpochMs=int(time.time() * 1000),
                )
                self._emit_status()
                return self.status_snapshot()
            except Exception as exc:
                self._status = self._status.model_copy(
                    update={
                        "state": "error",
                        "stage": "Update check failed.",
                        "error": sanitize_plain_text(str(exc), max_chars=240)
                        or type(exc).__name__,
                        "errorCode": "CHECK_FAILED",
                        "lastCheckedEpochMs": int(time.time() * 1000),
                    }
                )
                self._emit_status()
                return self.status_snapshot()
            finally:
                if owns_client:
                    await client.aclose()

    def schedule_install(self) -> UpdateStatusResponse:
        """Start the verified download/apply pipeline asynchronously if not already running."""
        if self._install_task is not None and not self._install_task.done():
            return self.status_snapshot()
        self._install_task = asyncio.create_task(self.run_install_pipeline())
        return self.status_snapshot()

    async def run_install_pipeline(
        self,
        *,
        target_version: str | None = None,
    ) -> UpdateStatusResponse:
        """Download, verify SHA-256, stage safely, and hand off update without data loss."""
        async with self._lock:
            if self._install_mode == "git_dev":
                self._status = self._status.model_copy(
                    update={
                        "state": "readonly_dev",
                        "errorCode": "DEV_CHECKOUT_READONLY",
                        "error": (
                            "Refusing to overwrite a git development checkout. "
                            "Run 'git pull' to update."
                        ),
                        "stage": "Developer checkout protected.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()

            if self._install_mode == "unix_source":
                self._status = self._status.model_copy(
                    update={
                        "state": "readonly_dev",
                        "errorCode": "UNIX_SOURCE_UPDATE",
                        "error": "Pull the latest release tag and run 'uv sync --locked'.",
                        "stage": "Manual source update required on macOS/Linux.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()

            if not self._status.updateAvailable or self._target_asset is None:
                self._status = self._status.model_copy(
                    update={
                        "state": "error",
                        "errorCode": "NO_UPDATE_AVAILABLE",
                        "error": "No newer verified release is currently available to install.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()

            latest_ver = self._status.latestVersion or ""
            if target_version and target_version.strip().lstrip("vV") != latest_ver:
                self._status = self._status.model_copy(
                    update={
                        "state": "error",
                        "errorCode": "VERSION_MISMATCH",
                        "error": "Requested version does not match the discovered latest release.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()

            if compare_semver(latest_ver, self._current_version) <= 0:
                self._status = self._status.model_copy(
                    update={
                        "state": "error",
                        "errorCode": "DOWNGRADE_BLOCKED",
                        "error": "Refused downgrade or equal-version install.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()

            target_asset = self._target_asset
            checksum_asset = self._checksum_asset
            if checksum_asset is None:
                self._status = self._status.model_copy(
                    update={
                        "state": "error",
                        "errorCode": "MISSING_CHECKSUMS",
                        "error": "Release is missing SHA256SUMS.txt; update aborted fail-closed.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()

            updates_root = self._data_dir / "updates" / latest_ver
            _create_owner_only_dir(updates_root)
            dest_file = (updates_root / target_asset.name).resolve()
            if not dest_file.is_relative_to(updates_root.resolve()):
                raise ValueError("Unsafe staging target path rejected.")

            owns_client = self._http_client is None
            client = self._http_client or httpx.AsyncClient(
                timeout=httpx.Timeout(120.0),
                follow_redirects=False,
                verify=True,
            )
            try:
                self._status = self._status.model_copy(
                    update={
                        "state": "downloading",
                        "stage": "Fetching SHA256SUMS.txt manifest...",
                        "downloadedBytes": 0,
                        "totalBytes": target_asset.size_bytes,
                        "percent": 0,
                        "checksumVerified": False,
                        "error": None,
                        "errorCode": None,
                    }
                )
                self._emit_status()

                sums_resp = await self._get_with_safe_redirects(
                    client,
                    checksum_asset.download_url,
                    accept="text/plain",
                )
                try:
                    if sums_resp.status_code != 200:
                        raise RuntimeError(
                            f"Failed to download SHA256SUMS.txt (HTTP {sums_resp.status_code})."
                        )
                    sums_text = sums_resp.text
                finally:
                    await sums_resp.aclose()

                expected_sha = extract_expected_sha256(sums_text, target_asset.name)
                if expected_sha is None:
                    raise ValueError(
                        f"SHA256SUMS.txt has no valid entry for {target_asset.name}."
                    )

                computed_sha = await self._stream_download_verified(
                    client,
                    target_asset.download_url,
                    dest_file,
                    declared_size=target_asset.size_bytes,
                )

                self._status = self._status.model_copy(
                    update={
                        "state": "verifying",
                        "stage": "Verifying SHA-256 integrity...",
                        "percent": 100,
                    }
                )
                self._emit_status()

                if not hmac.compare_digest(expected_sha.lower(), computed_sha.lower()):
                    with contextlib.suppress(OSError):
                        dest_file.unlink(missing_ok=True)
                    self._audit(
                        "checksum_mismatch",
                        {"version": latest_ver, "asset": target_asset.name},
                    )
                    self._status = self._status.model_copy(
                        update={
                            "state": "error",
                            "errorCode": "CHECKSUM_MISMATCH",
                            "error": (
                                "SHA-256 verification failed. "
                                "Downloaded file was deleted and not executed."
                            ),
                            "stage": "Integrity check failed.",
                            "checksumVerified": False,
                        }
                    )
                    self._emit_status()
                    return self.status_snapshot()

                self._status = self._status.model_copy(
                    update={
                        "state": "ready_to_restart",
                        "stage": f"Verified {target_asset.name}. Applying update...",
                        "checksumVerified": True,
                    }
                )
                self._emit_status()

                if self._install_mode == "inno_setup":
                    inno_helper = self._app_root / "scripts" / "apply_inno_update.ps1"
                    relaunch_exe = self._app_root / "OMNI-VOICE.exe"
                    if inno_helper.is_file():
                        ps_exe = shutil.which("powershell.exe") or "powershell.exe"
                        argv = [
                            ps_exe,
                            "-NoProfile",
                            "-ExecutionPolicy",
                            "Bypass",
                            "-WindowStyle",
                            "Hidden",
                            "-File",
                            str(inno_helper),
                            "-ParentPid",
                            str(os.getpid()),
                            "-InstallerExe",
                            str(dest_file),
                            "-InstallDir",
                            str(self._app_root),
                            "-RelaunchExe",
                            str(relaunch_exe),
                        ]
                        self._launcher_fn(argv, self._app_root)
                    else:
                        argv = [
                            str(dest_file),
                            "/SILENT",
                            "/SUPPRESSMSGBOXES",
                            "/NORESTART",
                            "/CLOSEAPPLICATIONS",
                            "/RESTARTAPPLICATIONS",
                            f"/DIR={self._app_root}",
                        ]
                        self._launcher_fn(argv, updates_root)
                else:
                    staging_dir = updates_root / "extracted"
                    if staging_dir.exists():
                        shutil.rmtree(staging_dir, ignore_errors=True)
                    safe_extract_zip(dest_file, staging_dir)
                    effective_staging = _resolve_extracted_staging_root(staging_dir)
                    helper_ps1 = self._app_root / "scripts" / "apply_portable_update.ps1"
                    relaunch_exe = self._app_root / "OMNI-VOICE.exe"
                    ps_exe = shutil.which("powershell.exe") or "powershell.exe"
                    argv = [
                        ps_exe,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(helper_ps1),
                        "-ParentPid",
                        str(os.getpid()),
                        "-InstallDir",
                        str(self._app_root),
                        "-StagingDir",
                        str(effective_staging),
                        "-RelaunchExe",
                        str(relaunch_exe),
                    ]
                    self._launcher_fn(argv, self._app_root)

                self._status = self._status.model_copy(
                    update={
                        "state": "applying",
                        "stage": f"Restarting into OMNI-VOICE v{latest_ver}...",
                        "checksumVerified": True,
                    }
                )
                self._audit(
                    "install_handoff_started",
                    {
                        "version": latest_ver,
                        "mode": self._install_mode,
                        "asset": target_asset.name,
                    },
                )
                self._emit_status()
                if self._shutdown_fn is not None:
                    res = self._shutdown_fn()
                    if inspect.isawaitable(res):
                        await res
                return self.status_snapshot()
            except Exception as exc:
                with contextlib.suppress(OSError):
                    dest_file.unlink(missing_ok=True)
                self._status = self._status.model_copy(
                    update={
                        "state": "error",
                        "errorCode": "INSTALL_FAILED",
                        "error": sanitize_plain_text(str(exc), max_chars=260)
                        or type(exc).__name__,
                        "stage": "Update failed safely.",
                    }
                )
                self._emit_status()
                return self.status_snapshot()
            finally:
                if owns_client:
                    await client.aclose()
