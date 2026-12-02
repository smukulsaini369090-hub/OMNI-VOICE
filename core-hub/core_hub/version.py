"""Dynamic application version resolver backed by pyproject.toml and package metadata."""

from __future__ import annotations

import tomllib
from functools import lru_cache
from importlib import metadata
from pathlib import Path

_DEFAULT_PYPROJECT_PATH = Path(__file__).resolve().parents[2] / "pyproject.toml"


def resolve_app_version(pyproject_path: Path | None = None) -> str:
    """Resolve OMNI-VOICE version from pyproject.toml with installed package metadata fallback."""
    target = pyproject_path if pyproject_path is not None else _DEFAULT_PYPROJECT_PATH
    if target.is_file():
        try:
            parsed = tomllib.loads(target.read_text(encoding="utf-8"))
            project_tbl = parsed.get("project")
            if isinstance(project_tbl, dict):
                raw_ver = project_tbl.get("version")
                if isinstance(raw_ver, str) and raw_ver.strip():
                    return raw_ver.strip().lstrip("vV")
        except (OSError, tomllib.TOMLDecodeError):
            pass

    if pyproject_path is None:
        try:
            pkg_ver = metadata.version("omni-voice")
            if isinstance(pkg_ver, str) and pkg_ver.strip():
                return pkg_ver.strip().lstrip("vV")
        except metadata.PackageNotFoundError:
            pass

    return "0.0.0"


@lru_cache(maxsize=1)
def get_app_version() -> str:
    """Return cached OMNI-VOICE application version string."""
    return resolve_app_version()
