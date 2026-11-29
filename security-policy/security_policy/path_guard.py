"""Canonical path-traversal, UNC, ADS, symlink-escape, and credential-path guard."""

from __future__ import annotations

import re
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
        self._roots: dict[FileScope, Path] = {
            FileScope(scope): path.expanduser().resolve(strict=False)
            for scope, path in raw_roots.items()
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
