"""AST and comment zero-stub, banned-primitive, legacy-SSE, and model-policy auditor."""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

DEFAULT_PRODUCTION_DIRS: Final[tuple[str, ...]] = (
    "shared-contracts/shared_contracts",
    "security-policy/security_policy",
    "audio-pipeline/audio_pipeline",
    "core-hub/core_hub",
    "workers/workers",
    "mcp-adapters/windows/omni_mcp_windows",
    "mcp-adapters/macos/omni_mcp_macos",
    "mcp-adapters/linux/omni_mcp_linux",
    "scripts",
)

_COMMENT_MARKER_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:TODO|FIXME|XXX|HACK)\b",
    re.IGNORECASE,
)

_BANNED_BUILTIN_CALLS: Final[frozenset[str]] = frozenset({"eval", "exec", "compile"})
_BANNED_ATTR_CALLS: Final[frozenset[str]] = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "marshal.loads",
        "marshal.load",
        "os.system",
        "os.popen",
        "yaml.unsafe_load",
        "asyncio.create_subprocess_shell",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
    }
)
_SUBPROCESS_CALLS: Final[frozenset[str]] = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }
)
_SAFE_YAML_LOADERS: Final[frozenset[str]] = frozenset({"SafeLoader", "CSafeLoader"})

_LEGACY_SSE_IMPORT_MODULES: Final[frozenset[str]] = frozenset(
    {
        "mcp.server.sse",
        "mcp.client.sse",
        "sse_starlette",
        "sse_starlette.sse",
    }
)
_LEGACY_SSE_IMPORT_NAMES: Final[frozenset[str]] = frozenset(
    {
        "SseServerTransport",
        "sse_client",
        "EventSourceResponse",
    }
)
_ROUTE_DECORATOR_ATTRS: Final[frozenset[str]] = frozenset(
    {"get", "post", "put", "delete", "patch", "options", "api_route", "websocket"}
)
_EXCEPTION_BASE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "BaseException",
        "Exception",
        "ValueError",
        "TypeError",
        "RuntimeError",
        "KeyError",
        "LookupError",
        "OSError",
        "IOError",
        "PermissionError",
        "TimeoutError",
        "ConnectionError",
    }
)


@dataclass(frozen=True, slots=True)
class AuditViolation:
    """Single rule violation detected during static AST or comment auditing."""

    file: str
    line: int
    rule: str
    detail: str


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent is not None:
            return f"{parent}.{node.attr}"
        return node.attr
    return None


def _is_docstring_expr(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _is_noop_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _effective_body(body: list[ast.stmt]) -> list[ast.stmt]:
    if body and _is_docstring_expr(body[0]):
        return body[1:]
    return body


def _is_protocol_base(base: ast.expr) -> bool:
    target = base.value if isinstance(base, ast.Subscript) else base
    dotted = _dotted_name(target)
    return dotted is not None and (dotted == "Protocol" or dotted.endswith(".Protocol"))


def _is_abc_base(base: ast.expr) -> bool:
    target = base.value if isinstance(base, ast.Subscript) else base
    dotted = _dotted_name(target)
    return dotted is not None and (dotted in {"ABC", "ABCMeta"} or dotted.endswith(".ABC"))


def _is_protocol_class(cls_node: ast.ClassDef) -> bool:
    return any(_is_protocol_base(base) for base in cls_node.bases)


def _is_abc_class(cls_node: ast.ClassDef) -> bool:
    if any(_is_abc_base(base) for base in cls_node.bases):
        return True
    for kw in cls_node.keywords:
        if kw.arg == "metaclass":
            dotted = _dotted_name(kw.value)
            if dotted is not None and dotted.endswith("ABCMeta"):
                return True
    return False


def _is_exception_subclass(cls_node: ast.ClassDef) -> bool:
    for base in cls_node.bases:
        dotted = _dotted_name(base)
        if dotted is None:
            continue
        leaf = dotted.rsplit(".", 1)[-1]
        if leaf in _EXCEPTION_BASE_NAMES or leaf.endswith(("Error", "Exception")):
            return True
    return False


def _decorator_leaf(dec: ast.expr) -> str | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    dotted = _dotted_name(target)
    return dotted.rsplit(".", 1)[-1] if dotted is not None else None


def _has_decorator(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> bool:
    return any(_decorator_leaf(dec) == name for dec in fn_node.decorator_list)


def _is_not_implemented_exc(exc: ast.expr | None) -> bool:
    if exc is None:
        return False
    target = exc.func if isinstance(exc, ast.Call) else exc
    dotted = _dotted_name(target)
    return dotted is not None and dotted.rsplit(".", 1)[-1] == "NotImplementedError"


def _is_safe_yaml_loader(loader_expr: ast.expr) -> bool:
    dotted = _dotted_name(loader_expr)
    if dotted is None:
        return False
    return dotted.rsplit(".", 1)[-1] in _SAFE_YAML_LOADERS


def _is_explicit_sse_ban_handler(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Allow explicit HTTP 404/410 rejection handlers (e.g. banned_legacy_sse)."""
    has_ban_status = False
    for child in ast.walk(fn_node):
        if isinstance(child, ast.Call):
            fn_name = _dotted_name(child.func) or ""
            leaf = fn_name.rsplit(".", 1)[-1]
            if leaf in {"StreamingResponse", "EventSourceResponse"}:
                return False
            if leaf == "JSONResponse":
                for kw in child.keywords:
                    if (
                        kw.arg == "status_code"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value in {404, 410}
                    ):
                        has_ban_status = True
                if (
                    child.args
                    and isinstance(child.args[0], ast.Constant)
                    and child.args[0].value in {404, 410}
                ):
                    has_ban_status = True
    return has_ban_status and "banned" in fn_node.name.lower()


def load_banned_live_models(repo_root: Path) -> tuple[str, ...]:
    """Load canonical banned Gemini model identifiers from SCHEMAS.json."""
    script_repo_root = Path(__file__).resolve().parents[1]
    for candidate_root in (repo_root, script_repo_root):
        schemas_path = candidate_root / "SCHEMAS.json"
        if schemas_path.is_file():
            payload = json.loads(schemas_path.read_text(encoding="utf-8"))
            raw_models = payload.get("geminiLiveIntegration", {}).get("bannedModels", [])
            if isinstance(raw_models, list) and all(isinstance(m, str) for m in raw_models):
                return tuple(raw_models)

    shared_dir = str((script_repo_root / "shared-contracts").resolve())
    if shared_dir not in sys.path:
        sys.path.insert(0, shared_dir)
    from shared_contracts.security_types import BANNED_LIVE_MODELS

    return BANNED_LIVE_MODELS


class _AstZeroStubVisitor(ast.NodeVisitor):
    """AST inspector enforcing zero stubs, banned primitives, SSE ban, and model ban."""

    def __init__(
        self,
        *,
        rel_path: str,
        banned_models: tuple[str, ...],
        is_canonical_model_policy_file: bool,
    ) -> None:
        self._rel_path = rel_path
        self._banned_models = banned_models
        self._is_canonical_model_policy_file = is_canonical_model_policy_file
        self._class_stack: list[ast.ClassDef] = []
        self._in_banned_policy_assign = False
        self._symbol_aliases: dict[str, str] = {}
        self.violations: list[AuditViolation] = []

    def _add(self, line: int, rule: str, detail: str) -> None:
        self.violations.append(
            AuditViolation(file=self._rel_path, line=line, rule=rule, detail=detail)
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        is_banned_def = self._is_canonical_model_policy_file and any(
            isinstance(t, ast.Name) and t.id == "BANNED_LIVE_MODELS" for t in node.targets
        )
        prev = self._in_banned_policy_assign
        self._in_banned_policy_assign = prev or is_banned_def
        try:
            self.generic_visit(node)
        finally:
            self._in_banned_policy_assign = prev

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        is_banned_def = (
            self._is_canonical_model_policy_file
            and isinstance(node.target, ast.Name)
            and node.target.id == "BANNED_LIVE_MODELS"
        )
        prev = self._in_banned_policy_assign
        self._in_banned_policy_assign = prev or is_banned_def
        try:
            self.generic_visit(node)
        finally:
            self._in_banned_policy_assign = prev

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        eff = _effective_body(node.body)
        if (not eff or all(_is_noop_stmt(stmt) for stmt in eff)) and not (
            _is_protocol_class(node) or _is_abc_class(node) or _is_exception_subclass(node)
        ):
            self._add(
                node.lineno,
                "empty_class_stub",
                f"Class '{node.name}' has an empty/pass/ellipsis body",
            )

        self._class_stack.append(node)
        try:
            self.generic_visit(node)
        finally:
            self._class_stack.pop()

    def _check_function_node(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        eff = _effective_body(node.body)
        enclosing = self._class_stack[-1] if self._class_stack else None
        in_protocol = bool(enclosing is not None and _is_protocol_class(enclosing))
        in_abc = bool(enclosing is not None and _is_abc_class(enclosing))
        is_exempt_interface = (
            in_protocol
            or (in_abc and _has_decorator(node, "abstractmethod"))
            or _has_decorator(node, "overload")
        ) and (not eff or all(_is_noop_stmt(stmt) for stmt in eff))
        if (not eff or all(_is_noop_stmt(stmt) for stmt in eff)) and not is_exempt_interface:
            self._add(
                node.lineno,
                "empty_stub_body",
                f"Function '{node.name}' contains only pass/ellipsis/empty body",
            )

        for dec in node.decorator_list:
            if isinstance(dec, ast.Call):
                leaf = _decorator_leaf(dec)
                if leaf in _ROUTE_DECORATOR_ATTRS and dec.args:
                    first_arg = dec.args[0]
                    if (
                        isinstance(first_arg, ast.Constant)
                        and isinstance(first_arg.value, str)
                        and "/sse" in first_arg.value.lower()
                        and not _is_explicit_sse_ban_handler(node)
                    ):
                        self._add(
                            node.lineno,
                            "legacy_sse_route",
                            f"Banned legacy HTTP+SSE route {first_arg.value!r} on '{node.name}'",
                        )

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function_node(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function_node(node)

    def visit_Raise(self, node: ast.Raise) -> None:
        if _is_not_implemented_exc(node.exc):
            self._add(
                node.lineno,
                "not_implemented_error",
                "Forbidden 'raise NotImplementedError' stub detected",
            )
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound_name = alias.asname or alias.name.split(".", 1)[0]
            if alias.asname is not None or "." not in alias.name:
                self._symbol_aliases[bound_name] = alias.name
            mod_lower = alias.name.lower()
            if (
                alias.name in _LEGACY_SSE_IMPORT_MODULES
                or "legacy_sse" in mod_lower
                or mod_lower.endswith(".sse")
            ):
                self._add(
                    node.lineno,
                    "legacy_sse_import",
                    f"Banned legacy SSE import '{alias.name}'",
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        mod_lower = mod.lower()
        if (
            mod in _LEGACY_SSE_IMPORT_MODULES
            or "legacy_sse" in mod_lower
            or mod_lower.endswith(".sse")
        ):
            self._add(
                node.lineno,
                "legacy_sse_import",
                f"Banned legacy SSE import from '{mod}'",
            )
        for alias in node.names:
            bound_name = alias.asname or alias.name
            if mod:
                self._symbol_aliases[bound_name] = f"{mod}.{alias.name}"
            if alias.name in _LEGACY_SSE_IMPORT_NAMES or "legacy_sse" in alias.name.lower():
                self._add(
                    node.lineno,
                    "legacy_sse_import",
                    f"Banned legacy SSE symbol import '{alias.name}' from '{mod}'",
                )
        self.generic_visit(node)

    def _resolve_call_target(self, func: ast.expr) -> str | None:
        dotted = _dotted_name(func)
        if dotted is None:
            return None
        parts = dotted.split(".", 1)
        head = self._symbol_aliases.get(parts[0], parts[0])
        return f"{head}.{parts[1]}" if len(parts) == 2 else head

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in _BANNED_BUILTIN_CALLS:
            self._add(
                node.lineno,
                "banned_runtime_primitive",
                f"Forbidden builtin call '{node.func.id}(...)'",
            )
        else:
            resolved = self._resolve_call_target(node.func)
            if resolved in _BANNED_ATTR_CALLS:
                self._add(
                    node.lineno,
                    "banned_runtime_primitive",
                    f"Forbidden runtime primitive '{resolved}(...)'",
                )
            elif resolved == "yaml.load":
                loader_expr: ast.expr | None = None
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        loader_expr = kw.value
                        break
                if loader_expr is None and len(node.args) >= 2:
                    loader_expr = node.args[1]
                if loader_expr is None or not _is_safe_yaml_loader(loader_expr):
                    self._add(
                        node.lineno,
                        "unsafe_yaml_load",
                        "Unsafe yaml.load(...) call without SafeLoader/CSafeLoader",
                    )
            elif resolved in _SUBPROCESS_CALLS:
                for kw in node.keywords:
                    if kw.arg == "shell" and not (
                        isinstance(kw.value, ast.Constant) and kw.value.value is False
                    ):
                        self._add(
                            node.lineno,
                            "unsafe_subprocess_shell",
                            f"Forbidden '{resolved}(..., shell=True/non-False)' call",
                        )
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and not self._in_banned_policy_assign:
            for banned in self._banned_models:
                if banned in node.value:
                    self._add(
                        node.lineno,
                        "banned_gemini_model",
                        f"Banned deprecated Gemini Live model ID {banned!r}",
                    )
        self.generic_visit(node)


def audit_python_file(
    path: Path,
    *,
    repo_root: Path,
    banned_models: tuple[str, ...],
) -> list[AuditViolation]:
    """Run comment marker scan and AST audit on a single Python source file."""
    rel_path = path.relative_to(repo_root).as_posix()
    source = path.read_text(encoding="utf-8")
    violations: list[AuditViolation] = []

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                match = _COMMENT_MARKER_RE.search(tok.string)
                if match is not None:
                    violations.append(
                        AuditViolation(
                            file=rel_path,
                            line=tok.start[0],
                            rule="stub_comment_marker",
                            detail=f"Forbidden comment marker '{match.group(0)}'",
                        )
                    )
                for banned in banned_models:
                    if banned in tok.string:
                        violations.append(
                            AuditViolation(
                                file=rel_path,
                                line=tok.start[0],
                                rule="banned_gemini_model",
                                detail=f"Banned deprecated model ID {banned!r} in comment",
                            )
                        )
    except tokenize.TokenError as exc:
        violations.append(
            AuditViolation(
                file=rel_path,
                line=1,
                rule="tokenize_error",
                detail=f"Failed to tokenize file: {exc}",
            )
        )

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        violations.append(
            AuditViolation(
                file=rel_path,
                line=exc.lineno or 1,
                rule="syntax_error",
                detail=f"SyntaxError: {exc.msg}",
            )
        )
        return violations

    is_policy_file = rel_path == "shared-contracts/shared_contracts/security_types.py"
    visitor = _AstZeroStubVisitor(
        rel_path=rel_path,
        banned_models=banned_models,
        is_canonical_model_policy_file=is_policy_file,
    )
    visitor.visit(tree)
    violations.extend(visitor.violations)
    return violations


def run_audit(
    repo_root: Path,
    *,
    target_dirs: tuple[str, ...] = DEFAULT_PRODUCTION_DIRS,
    strict_dirs: bool = False,
) -> dict[str, object]:
    """Audit all target production directories and return a structured JSON-ready summary."""
    banned_models = load_banned_live_models(repo_root)
    scanned_files: list[str] = []
    skipped_dirs: list[str] = []
    violations: list[AuditViolation] = []

    for rel_dir in target_dirs:
        dir_path = repo_root / rel_dir
        if not dir_path.is_dir():
            skipped_dirs.append(rel_dir)
            if strict_dirs:
                violations.append(
                    AuditViolation(
                        file=rel_dir,
                        line=0,
                        rule="missing_target_directory",
                        detail=f"Required production directory missing: {rel_dir}",
                    )
                )
            continue

        py_files = sorted(
            p for p in dir_path.rglob("*.py") if "__pycache__" not in p.parts and p.is_file()
        )
        for py_file in py_files:
            scanned_files.append(py_file.relative_to(repo_root).as_posix())
            violations.extend(
                audit_python_file(
                    py_file,
                    repo_root=repo_root,
                    banned_models=banned_models,
                )
            )

    passed = len(violations) == 0
    return {
        "passed": passed,
        "strictDirs": strict_dirs,
        "scannedFilesCount": len(scanned_files),
        "scannedDirectories": [d for d in target_dirs if d not in skipped_dirs],
        "skippedDirectories": skipped_dirs,
        "violationCount": len(violations),
        "violations": [asdict(v) for v in violations],
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint printing JSON audit summary and exiting non-zero on violations."""
    parser = argparse.ArgumentParser(
        description="OMNI-VOICE AST zero-stub, banned-primitive, and model-policy audit."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory.",
    )
    parser.add_argument(
        "--strict-dirs",
        action="store_true",
        help="Fail if any expected production directory does not exist yet.",
    )
    args = parser.parse_args(argv)

    summary = run_audit(args.root.resolve(), strict_dirs=args.strict_dirs)
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0 if bool(summary["passed"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
