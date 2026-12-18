"""Unit tests for PathGuard recursive indexing safety guards (C3)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from security_policy import (
    INDEX_ALLOWED_EXTS,
    INDEX_BLOCKED_DIRS,
    INDEX_BLOCKED_EXTS,
    PathGuard,
    PathSecurityError,
)
from shared_contracts import FileScope


def _make_guard(tmp_path: Path) -> tuple[PathGuard, dict[FileScope, Path]]:
    roots: dict[FileScope, Path] = {}
    for scope in FileScope:
        scope_dir = tmp_path / scope.value
        scope_dir.mkdir(parents=True, exist_ok=True)
        roots[scope] = scope_dir
    return PathGuard(roots=roots), roots


def test_index_constants_cover_required_dirs_and_exts() -> None:
    expected_dirs = {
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
    }
    assert expected_dirs.issubset(INDEX_BLOCKED_DIRS)

    expected_blocked_exts = {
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
    assert expected_blocked_exts.issubset(INDEX_BLOCKED_EXTS)

    expected_allowed_exts = {".txt", ".md", ".py", ".json", ".csv", ".rst", ".docx", ".pdf"}
    assert expected_allowed_exts.issubset(INDEX_ALLOWED_EXTS)
    assert INDEX_ALLOWED_EXTS.isdisjoint(INDEX_BLOCKED_EXTS)


def test_is_safe_index_dir_allows_root_and_clean_subdirs(tmp_path: Path) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]
    workspace = roots[FileScope.WORKSPACE]

    nested_docs = docs / "projects" / "notes"
    nested_docs.mkdir(parents=True)
    nested_ws = workspace / "src" / "docs"
    nested_ws.mkdir(parents=True)

    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, docs) is True
    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, nested_docs) is True
    assert guard.is_safe_index_dir(FileScope.WORKSPACE, workspace) is True
    assert guard.is_safe_index_dir(FileScope.WORKSPACE, nested_ws) is True


@pytest.mark.parametrize(
    "blocked_dir",
    [
        ".git",
        ".GIT",
        ".hg",
        ".svn",
        "node_modules",
        "Node_Modules",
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
        "LOGS",
        "data",
        "certs",
        ".agents",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".hidden_secrets",
        ".docker",
    ],
)
def test_is_safe_index_dir_blocks_repo_secret_and_hidden_dirs(
    tmp_path: Path, blocked_dir: str
) -> None:
    guard, roots = _make_guard(tmp_path)
    workspace = roots[FileScope.WORKSPACE]

    direct = workspace / blocked_dir
    nested = workspace / "sub" / blocked_dir / "inner"
    nested.mkdir(parents=True)

    assert guard.is_safe_index_dir(FileScope.WORKSPACE, direct) is False
    assert guard.is_safe_index_dir(FileScope.WORKSPACE, nested) is False


def test_is_safe_index_dir_rejects_outside_and_traversal_paths(tmp_path: Path) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]
    outside = tmp_path / "outside"
    outside.mkdir()

    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, outside) is False
    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, docs / ".." / "outside") is False
    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, docs / "sub" / ".." / "notes") is False


def test_is_safe_index_candidate_allows_supported_files_in_documents_and_workspace(
    tmp_path: Path,
) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]
    workspace = roots[FileScope.WORKSPACE]

    allowed_files = [
        docs / "notes.md",
        docs / "sub" / "todo.txt",
        docs / "resume.pdf",
        docs / "brief.docx",
        workspace / "app.py",
        workspace / "config.json",
        workspace / "metrics.csv",
        workspace / "guide.rst",
    ]
    for path in allowed_files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("safe content", encoding="utf-8")
        scope = FileScope.DOCUMENTS if path.is_relative_to(docs) else FileScope.WORKSPACE
        assert guard.is_safe_index_candidate(scope, path) is True, f"Expected safe: {path}"


@pytest.mark.parametrize(
    "filename",
    [
        "memory.db",
        "omni_voice.sqlite",
        "omni_voice.sqlite3",
        "omni_voice.db-wal",
        "state.wal",
        "state.shm",
        "weights.bin",
        "actions.jsonl",
        "server.pem",
        "private.key",
        "cert.p12",
        "bundle.pfx",
        "vault.kdbx",
        "ca.crt",
        "root.cer",
        "ca.der",
        "tool.exe",
        "native.dll",
        "libfoo.so",
        "libbar.dylib",
        "model.onnx",
        "model.tflite",
        "archive.zip",
        "archive.7z",
        "archive.tar",
        "archive.gz",
        ".env",
        ".env.local",
        ".env.production",
        ".env.json",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        "secrets.json",
        "unknown.xyz",
    ],
)
def test_is_safe_index_candidate_blocks_binary_secret_and_unlisted_files(
    tmp_path: Path, filename: str
) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]
    candidate = docs / filename
    candidate.write_bytes(b"payload")

    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, candidate) is False


@pytest.mark.parametrize(
    "blocked_dir",
    [".git", "node_modules", ".venv", "logs", "data", "certs", ".agents"],
)
def test_is_safe_index_candidate_rejects_allowed_ext_inside_blocked_dir(
    tmp_path: Path, blocked_dir: str
) -> None:
    guard, roots = _make_guard(tmp_path)
    workspace = roots[FileScope.WORKSPACE]
    candidate = workspace / blocked_dir / "readme.md"
    candidate.parent.mkdir(parents=True, exist_ok=True)
    candidate.write_text("should never be indexed", encoding="utf-8")

    assert guard.is_safe_index_candidate(FileScope.WORKSPACE, candidate) is False


def test_is_safe_index_candidate_enforces_max_bytes_and_regular_file(tmp_path: Path) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]

    exact_file = docs / "exact.txt"
    exact_file.write_bytes(b"a" * 1024)
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, exact_file, max_bytes=1024) is True

    oversized_file = docs / "too_big.txt"
    oversized_file.write_bytes(b"a" * 1025)
    assert (
        guard.is_safe_index_candidate(FileScope.DOCUMENTS, oversized_file, max_bytes=1024) is False
    )

    default_over_5mb = docs / "over_5mb.md"
    default_over_5mb.write_bytes(b"x" * 5_242_881)
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, default_over_5mb) is False

    missing_file = docs / "missing.txt"
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, missing_file) is False

    dir_named_txt = docs / "folder.txt"
    dir_named_txt.mkdir()
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, dir_named_txt) is False


def test_is_safe_index_rejects_intermediate_dir_and_file_symlinks_and_junctions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.md").write_text("secret", encoding="utf-8")

    # Deterministic junction simulation covering intermediate dir and leaf file.
    real_dir = docs / "real_dir"
    real_dir.mkdir()
    (real_dir / "notes.md").write_text("inside", encoding="utf-8")

    junc_dir = docs / "junc_escape" / "nested"
    junc_dir.mkdir(parents=True)
    junc_child_file = junc_dir / "notes.md"
    junc_child_file.write_text("via junction", encoding="utf-8")

    junc_leaf_file = real_dir / "junc_file.md"
    junc_leaf_file.write_text("leaf junction", encoding="utf-8")

    orig_is_junction = getattr(Path, "is_junction", None)

    def _fake_is_junction(self_path: Path) -> bool:
        if self_path.name in {"junc_escape", "junc_file.md"}:
            return True
        return bool(orig_is_junction(self_path)) if orig_is_junction else False

    monkeypatch.setattr(Path, "is_junction", _fake_is_junction, raising=False)

    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, docs / "junc_escape") is False
    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, junc_dir) is False
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, junc_child_file) is False
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, junc_leaf_file) is False
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, real_dir / "notes.md") is True

    # Real OS symlink test when OS privilege allows.
    sym_dir = docs / "sym_dir"
    sym_file = docs / "sym_file.md"
    try:
        os.symlink(outside, sym_dir, target_is_directory=True)
        os.symlink(real_dir / "notes.md", sym_file)
    except OSError:
        return

    assert guard.is_safe_index_dir(FileScope.DOCUMENTS, sym_dir) is False
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, sym_dir / "secret.md") is False
    assert guard.is_safe_index_candidate(FileScope.DOCUMENTS, sym_file) is False


def test_existing_path_guard_compatibility(tmp_path: Path) -> None:
    guard, roots = _make_guard(tmp_path)
    docs = roots[FileScope.DOCUMENTS]
    ok_file = docs / "reports" / "q4.txt"
    ok_file.parent.mkdir()
    ok_file.write_text("ok", encoding="utf-8")

    assert guard.get_root(FileScope.DOCUMENTS) == docs.resolve()
    assert guard.resolve_scope_root(FileScope.DOCUMENTS) == docs.resolve()
    assert guard.resolve_in_scope(FileScope.DOCUMENTS, "reports/q4.txt") == ok_file.resolve()
    assert guard.is_safe_match(FileScope.DOCUMENTS, ok_file) is True
    assert guard.is_safe_match(FileScope.DOCUMENTS, docs / ".env") is False

    with pytest.raises(PathSecurityError):
        guard.resolve_in_scope(FileScope.DOCUMENTS, "../outside.txt")
