"""AST-based security scanner for Python source code."""

import ast
from pathlib import Path

from mcp_code_auditor.models import SecurityFinding

DANGEROUS_BUILTINS = frozenset({"eval", "exec"})
UNSAFE_DESERIALIZATION_MODS = frozenset({"pickle", "cPickle", "marshal"})
UNSAFE_DESERIALIZATION_FUNCS = frozenset({"load", "loads"})
SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
SQL_EXEC_METHODS = frozenset({"execute", "executemany"})

SECRET_NAME_TOKENS = (
    "SECRET",
    "API_KEY",
    "APIKEY",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH_KEY",
)

PLACEHOLDER_VALUES = frozenset(
    {"", "changeme", "todo", "replace_me", "your-key-here", "example", "dummy", "test"}
)


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    """Return True if an AST expression builds a string dynamically (f-string, +, %, .format)."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _looks_like_secret_name(name: str) -> bool:
    upper = name.upper()
    return any(token in upper for token in SECRET_NAME_TOKENS)


def _is_hardcoded_secret_value(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    val = node.value.strip()
    if len(val) < 6 or val.lower() in PLACEHOLDER_VALUES:
        return False
    if val.startswith("<") and val.endswith(">"):
        return False
    return True


class SecurityVisitor(ast.NodeVisitor):
    """Walks a Python AST to flag high-confidence security anti-patterns."""

    def __init__(self, filepath: str, lines: list[str]) -> None:
        self.filepath = filepath
        self.lines = lines
        self.findings: list[SecurityFinding] = []

    def _add_finding(
        self,
        node: ast.AST,
        severity: str,
        rule_id: str,
        message: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        snippet = self.lines[lineno - 1].strip() if 1 <= lineno <= len(self.lines) else ""
        self.findings.append(
            SecurityFinding(
                file=self.filepath,
                line=lineno,
                column=col,
                severity=severity,  # type: ignore[arg-type]
                rule_id=rule_id,
                message=message,
                snippet=snippet,
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        # SEC001: eval() / exec()
        if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_BUILTINS:
            self._add_finding(
                node,
                "high",
                "SEC001",
                f"Dangerous dynamic code execution via `{node.func.id}()`.",
            )

        elif isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            owner_id = node.func.value.id if isinstance(node.func.value, ast.Name) else None

            # SEC002: pickle / marshal deserialization
            if owner_id in UNSAFE_DESERIALIZATION_MODS and attr in UNSAFE_DESERIALIZATION_FUNCS:
                self._add_finding(
                    node,
                    "high",
                    "SEC002",
                    f"Unsafe deserialization via `{owner_id}.{attr}()`; untrusted data can execute arbitrary code.",
                )

            # SEC003: subprocess(..., shell=True) or os.system / os.popen
            elif owner_id == "subprocess" and attr in SUBPROCESS_FUNCS:
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        self._add_finding(
                            node,
                            "high",
                            "SEC003",
                            f"`subprocess.{attr}(..., shell=True)` is vulnerable to shell injection.",
                        )
            elif owner_id == "os" and attr in {"system", "popen"}:
                self._add_finding(
                    node,
                    "high",
                    "SEC003",
                    f"`os.{attr}()` invokes a shell and is vulnerable to command injection.",
                )

            # SEC004: SQL injection via dynamic query construction in .execute()
            elif attr in SQL_EXEC_METHODS and node.args and _is_dynamic_sql_arg(node.args[0]):
                self._add_finding(
                    node,
                    "high",
                    "SEC004",
                    f"Potential SQL injection: dynamic string passed to `.{attr}()`; use parameterized queries.",
                )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_hardcoded_secret_value(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name) and _looks_like_secret_name(target.id):
                    self._add_finding(
                        node,
                        "medium",
                        "SEC005",
                        f"Possible hardcoded secret assigned to `{target.id}`.",
                    )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if (
            isinstance(node.target, ast.Name)
            and _looks_like_secret_name(node.target.id)
            and _is_hardcoded_secret_value(node.value)
        ):
            self._add_finding(
                node,
                "medium",
                "SEC005",
                f"Possible hardcoded secret assigned to `{node.target.id}`.",
            )
        self.generic_visit(node)


def scan_file(file_path: Path, display_path: str | None = None) -> list[SecurityFinding]:
    """Parse a single Python file and return its security findings."""
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))
    visitor = SecurityVisitor(
        filepath=display_path or str(file_path),
        lines=source.splitlines(),
    )
    visitor.visit(tree)
    return visitor.findings
