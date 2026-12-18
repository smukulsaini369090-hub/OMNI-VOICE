"""Canonical path-traversal, UNC, ADS, symlink-escape, and credential-path guard."""

from __future__ import annotations

import re
import stat
from collections.abc import Mapping
from pathlib import Path

from shared_contracts.tool_schemas import FileScope

_BLOCKED_SEGMENT_NAMES: frozenset[str] = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        "cookies",
        "cookies.sqlite",
        "login data",
        "web data",
        "sam",
        "ntds.dit",
        "shadow",
        "security",
        "system",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "ntuser.dat",
        "authorized_keys",
        "kubeconfig",
    }
)
_BLOCKED_ENV_RE = re.compile(r"(?i)^\.env(?:\..+)?$")
_BLOCKED_KEY_PREFIX_RE = re.compile(r"(?i)^id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$")
_BLOCKED_SECRET_EXT_RE = re.compile(r"(?i)\.(?:pem|key|p12|pfx|kdbx)$")
_BLOCKED_SUBPATH_RE = re.compile(
    r"(?i)(?:^|/)(?:etc/(?:shadow|passwd)|windows/system32/config(?:/(?:sam|security|system|software|default))?|"
    r"\.ssh/|\.aws/|\.gnupg/)"
)

_BLOCKED_FILENAMES: frozenset[str] = _BLOCKED_SEGMENT_NAMES | frozenset(
    {
        "credentials",
        "credentials.json",
        "secrets.json",
        "secret.json",
        "client_secret.json",
        "service_account.json",
        "service-account.json",
        ".htpasswd",
        "passwd",
        "master.key",
        "keystore.jks",
    }
)

INDEX_BLOCKED_DIRS: frozenset[str] = _BLOCKED_SEGMENT_NAMES | frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".gradle",
        ".idea",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "logs",
        "data",
        "certs",
        ".agents",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".secrets",
        ".terraform",
        ".env",
    }
)

INDEX_BLOCKED_EXTS: frozenset[str] = frozenset(
    {
        ".db",
        ".sqlite",
        ".sqlite3",
        ".wal",
        ".shm",
        ".bin",
        ".jsonl",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".crt",
        ".cer",
        ".der",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".onnx",
        ".tflite",
        ".zip",
        ".7z",
        ".tar",
        ".gz",
        ".env",
    }
)

INDEX_ALLOWED_EXTS: frozenset[str] = frozenset(
    {
        ".txt",
        ".md",
        ".py",
        ".json",
        ".csv",
        ".rst",
        ".docx",
        ".pdf",
    }
)


def _normalize_segment(segment: str) -> str:
    return segment.strip().rstrip(". \t").lower()


def _is_blocked_index_dir_segment(segment: str) -> bool:
    normalized = _normalize_segment(segment)
    if not normalized:
        return False
    if normalized in INDEX_BLOCKED_DIRS:
        return True
    if normalized.startswith("."):
        return True
    return _BLOCKED_ENV_RE.match(normalized) is not None


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction_fn = getattr(path, "is_junction", None)
    if callable(is_junction_fn):
        try:
            return bool(is_junction_fn())
        except OSError:
            return False
    return False


class PathSecurityError(ValueError):
    """Raised when a path or search query violates canonical scope or credential rules."""


def _default_scope_roots() -> dict[FileScope, Path]:
    home = Path.home()
    return {
        FileScope.DOCUMENTS: home / "Documents",
        FileScope.DOWNLOADS: home / "Downloads",
        FileScope.DESKTOP: home / "Desktop",
        FileScope.MUSIC: home / "Music",
        FileScope.WORKSPACE: Path.cwd(),
    }


def _has_blocked_segment(parts: tuple[str, ...]) -> str | None:
    joined_lower = "/".join(p.rstrip(". \t").lower() for p in parts if p.rstrip(". \t"))
    if _BLOCKED_SUBPATH_RE.search(joined_lower):
        return joined_lower

    for part in parts:
        # Windows treats trailing dots/spaces as equivalent to the stripped filename.
        lower = part.strip().rstrip(". \t").lower()
        if not lower:
            continue
        if lower in _BLOCKED_SEGMENT_NAMES:
            return part
        if _BLOCKED_ENV_RE.match(lower):
            return part
        if _BLOCKED_KEY_PREFIX_RE.match(lower):
            return part
        if _BLOCKED_SECRET_EXT_RE.search(lower):
            return part
    return None


class PathGuard:
    """Strict scope-confined path resolver preventing traversal, UNC, ADS, and symlink escapes."""

    def __init__(self, roots: Mapping[FileScope, Path] | None = None) -> None:
        raw_roots = dict(roots) if roots is not None else _default_scope_roots()
        self._raw_roots: dict[FileScope, Path] = {
            FileScope(scope): path.expanduser().absolute()
            for scope, path in raw_roots.items()
        }
        self._roots: dict[FileScope, Path] = {
            scope_enum: raw_path.resolve(strict=False)
            for scope_enum, raw_path in self._raw_roots.items()
        }

    def get_root(self, scope: FileScope | str) -> Path:
        """Return the resolved root directory for a FileScope."""
        try:
            scope_enum = scope if isinstance(scope, FileScope) else FileScope(scope)
        except ValueError as exc:
            raise PathSecurityError(f"Unsupported file scope: {scope!r}") from exc
        if scope_enum not in self._roots:
            raise PathSecurityError(f"Scope {scope_enum.value!r} is not configured")
        return self._roots[scope_enum]

    def resolve_scope_root(self, scope: FileScope | str) -> Path:
        """Return the resolved canonical root directory for a FileScope."""
        return self.get_root(scope)

    def resolve_in_scope(self, scope: FileScope | str, query_or_relative: str) -> Path:
        """Validate and canonically resolve a relative path or filename inside scope root."""
        root = self.get_root(scope)

        if not query_or_relative or not query_or_relative.strip():
            raise PathSecurityError("Empty path or search query is not permitted")
        if "\x00" in query_or_relative or any(ord(ch) < 32 for ch in query_or_relative):
            raise PathSecurityError("Control character or null byte rejected in path")
        if query_or_relative.startswith(("\\\\", "//")):
            raise PathSecurityError("UNC or network share paths are forbidden")
        if ":" in query_or_relative:
            raise PathSecurityError("Drive letters and alternate data streams are forbidden")
        if query_or_relative.startswith(("/", "\\")):
            raise PathSecurityError("Root-anchored absolute paths are forbidden")

        raw_parts = [p for p in re.split(r"[\\/]+", query_or_relative) if p]
        if not raw_parts:
            raise PathSecurityError("Empty relative path segments")
        if raw_parts[0].startswith("~"):
            raise PathSecurityError("Home directory tilde expansion is forbidden")
        if any(
            part.strip(" \t") == ".."
            or (len(part.strip(" \t")) >= 2 and set(part.strip(" \t")) == {"."})
            for part in raw_parts
        ):
            raise PathSecurityError("Parent directory traversal ('..') is forbidden")

        blocked = _has_blocked_segment(tuple(raw_parts))
        if blocked is not None:
            raise PathSecurityError(f"Access to sensitive path segment {blocked!r} is blocked")

        # Verify intermediate segments do not traverse an escaping symlink or junction.
        current = root
        for part in raw_parts:
            current = current / part
            if _is_symlink_or_junction(current):
                target = current.resolve(strict=False)
                if not target.is_relative_to(root):
                    raise PathSecurityError(
                        "Symlink or junction target escapes configured scope root"
                    )

        resolved_candidate = (root / Path(*raw_parts)).resolve(strict=False)
        if not resolved_candidate.is_relative_to(root):
            raise PathSecurityError("Resolved path escapes configured scope root")

        rel_parts = resolved_candidate.relative_to(root).parts
        post_blocked = _has_blocked_segment(rel_parts)
        if post_blocked is not None:
            raise PathSecurityError(
                f"Resolved symlink target accesses sensitive segment {post_blocked!r}"
            )

        return resolved_candidate

    def is_safe_match(self, scope: FileScope | str, candidate_path: Path) -> bool:
        """Return True iff an existing discovered file stays inside scope and is non-sensitive."""
        try:
            root = self.get_root(scope)
            resolved = candidate_path.resolve(strict=False)
        except (OSError, PathSecurityError):
            return False

        if not resolved.is_relative_to(root):
            return False
        if _is_symlink_or_junction(candidate_path):
            return False
        rel_parts = resolved.relative_to(root).parts
        return _has_blocked_segment(rel_parts) is None

    def is_safe_index_dir(self, scope: FileScope | str, dir_path: Path) -> bool:
        """Return True iff dir_path stays inside scope with no symlinks or blocked segments."""
        try:
            raw_str = str(dir_path)
            if raw_str.startswith(("\\\\", "//")) or "\x00" in raw_str:
                return False
            scope_enum = scope if isinstance(scope, FileScope) else FileScope(scope)
            root = self.resolve_scope_root(scope_enum)
            raw_root = self._raw_roots[scope_enum]
            expanded = dir_path.expanduser()
            non_anchor_parts = expanded.parts[1:] if expanded.anchor else expanded.parts
            if any(":" in part for part in non_anchor_parts):
                return False
            if ".." in expanded.parts:
                return False
            resolved = expanded.resolve(strict=False)
        except (OSError, PathSecurityError, ValueError):
            return False

        if not resolved.is_relative_to(root):
            return False

        cur = expanded if expanded.is_absolute() else (Path.cwd() / expanded)
        segments: list[str] = []
        while cur != root and cur != raw_root:
            if _is_symlink_or_junction(cur):
                return False
            try:
                if cur.resolve(strict=False) == root:
                    break
            except OSError:
                return False
            segments.append(cur.name)
            parent = cur.parent
            if parent == cur:
                return False
            cur = parent

        segments.reverse()
        resolved_rel = resolved.relative_to(root).parts
        all_segments = (*segments, *resolved_rel)
        if any(_is_blocked_index_dir_segment(seg) for seg in all_segments):
            return False
        return _has_blocked_segment(tuple(all_segments)) is None

    def is_safe_index_candidate(
        self,
        scope: FileScope | str,
        candidate_path: Path,
        *,
        max_bytes: int = 5_242_880,
    ) -> bool:
        """Return True iff candidate_path is a safe, regular, size-bounded indexable file."""
        if max_bytes < 0:
            return False
        try:
            raw_str = str(candidate_path)
            if raw_str.startswith(("\\\\", "//")) or "\x00" in raw_str:
                return False
            expanded = candidate_path.expanduser()
            non_anchor_parts = expanded.parts[1:] if expanded.anchor else expanded.parts
            if any(":" in part for part in non_anchor_parts):
                return False
            if ".." in expanded.parts:
                return False
            if not self.is_safe_index_dir(scope, expanded.parent):
                return False
            if _is_symlink_or_junction(expanded):
                return False

            normalized_name = _normalize_segment(expanded.name)
            if not normalized_name:
                return False
            if normalized_name in _BLOCKED_FILENAMES:
                return False
            if _BLOCKED_ENV_RE.match(normalized_name):
                return False
            if _BLOCKED_KEY_PREFIX_RE.match(normalized_name):
                return False
            if _BLOCKED_SECRET_EXT_RE.search(normalized_name):
                return False

            suffix = Path(normalized_name).suffix.lower()
            if suffix not in INDEX_ALLOWED_EXTS or suffix in INDEX_BLOCKED_EXTS:
                return False

            if not self.is_safe_match(scope, expanded):
                return False
            st = expanded.lstat()
            if not stat.S_ISREG(st.st_mode):
                return False
            file_size = st.st_size
        except (OSError, PathSecurityError, ValueError):
            return False

        return 0 <= file_size <= max_bytes
