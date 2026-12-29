"""AST-based cyclomatic complexity and dead-code analyzer."""

import ast
from dataclasses import dataclass
from pathlib import Path

from mcp_code_auditor.models import ComplexityReport, DeadCodeSymbol, FunctionComplexity
from mcp_code_auditor.utils import iter_python_files

BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.With,
    ast.AsyncWith,
    ast.IfExp,
)


@dataclass(frozen=True)
class FileComplexityStats:
    """Summary complexity metrics for a single Python file."""

    max_complexity: int
    avg_complexity: float


def compute_cyclomatic_complexity(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute McCabe-style branch complexity for a function without descending into inner defs."""
    complexity = 1
    stack: list[ast.AST] = list(ast.iter_child_nodes(node))
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(current, BRANCH_NODES):
            complexity += 1
        elif isinstance(current, ast.BoolOp):
            complexity += max(0, len(current.values) - 1)
        elif isinstance(current, ast.comprehension):
            complexity += len(current.ifs)
        stack.extend(ast.iter_child_nodes(current))
    return complexity


class _ModuleAnalyzer(ast.NodeVisitor):
    """Collects function complexities, top-level definitions, and symbol references."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.scope_stack: list[str] = []
        self.functions: list[FunctionComplexity] = []
        self.definitions: list[DeadCodeSymbol] = []
        self.referenced_names: set[str] = set()

    def _qualified(self, name: str) -> str:
        return ".".join([*self.scope_stack, name]) if self.scope_stack else name

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if not self.scope_stack and not node.decorator_list and not node.name.startswith("_"):
            self.definitions.append(
                DeadCodeSymbol(file=self.rel_path, name=node.name, kind="class", line=node.lineno)
            )
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def _handle_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qname = self._qualified(node.name)
        score = compute_cyclomatic_complexity(node)
        self.functions.append(
            FunctionComplexity(file=self.rel_path, name=qname, line=node.lineno, complexity=score)
        )
        # Only flag undecorated, non-dunder, non-test, non-main top-level/class functions
        is_entrypoint = (
            node.name == "main"
            or node.name.startswith("test_")
            or (node.name.startswith("__") and node.name.endswith("__"))
            or bool(node.decorator_list)
        )
        if not is_entrypoint:
            self.definitions.append(
                DeadCodeSymbol(
                    file=self.rel_path,
                    name=node.name,
                    kind="function",
                    line=node.lineno,
                )
            )
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.referenced_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.referenced_names.add(node.attr)
        self.generic_visit(node)


def analyze_codebase(
    target: Path,
    complexity_threshold: int = 10,
) -> tuple[ComplexityReport, dict[str, FileComplexityStats]]:
    """Analyze complexity and potential dead code across all Python files under `target`."""
    py_files = iter_python_files(target)
    all_functions: list[FunctionComplexity] = []
    all_definitions: list[DeadCodeSymbol] = []
    all_references: set[str] = set()
    per_file_stats: dict[str, FileComplexityStats] = {}
    analyzed = 0

    for file_path in py_files:
        rel = (
            file_path.relative_to(target).as_posix()
            if target.is_dir()
            else file_path.name
        )
        try:
            source = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(file_path))
        except (SyntaxError, UnicodeDecodeError):
            continue

        analyzed += 1
        analyzer = _ModuleAnalyzer(rel)
        analyzer.visit(tree)

        all_functions.extend(analyzer.functions)
        all_definitions.extend(analyzer.definitions)
        all_references.update(analyzer.referenced_names)

        if analyzer.functions:
            scores = [f.complexity for f in analyzer.functions]
            per_file_stats[rel] = FileComplexityStats(
                max_complexity=max(scores),
                avg_complexity=round(sum(scores) / len(scores), 2),
            )
        else:
            per_file_stats[rel] = FileComplexityStats(max_complexity=1, avg_complexity=1.0)

    high_complexity = sorted(
        (f for f in all_functions if f.complexity >= complexity_threshold),
        key=lambda f: f.complexity,
        reverse=True,
    )
    unused_symbols = [d for d in all_definitions if d.name not in all_references]

    report = ComplexityReport(
        target_path=str(target),
        files_analyzed=analyzed,
        high_complexity_functions=high_complexity,
        unused_symbols=unused_symbols,
    )
    return report, per_file_stats
