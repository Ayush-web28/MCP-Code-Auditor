"""AST-based structural outline generator for Python files."""

import ast
from pathlib import Path
from urllib.parse import unquote


def _format_arg(arg: ast.arg) -> str:
    if arg.annotation:
        return f"{arg.arg}: {ast.unparse(arg.annotation)}"
    return arg.arg


def _format_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    params = [_format_arg(a) for a in node.args.posonlyargs + node.args.args]
    if node.args.vararg:
        params.append(f"*{_format_arg(node.args.vararg)}")
    if node.args.kwonlyargs:
        if not node.args.vararg:
            params.append("*")
        params.extend(_format_arg(a) for a in node.args.kwonlyargs)
    if node.args.kwarg:
        params.append(f"**{_format_arg(node.args.kwarg)}")
    ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    return f"{prefix} {node.name}({', '.join(params)}){ret}"


def build_file_outline(filepath: str) -> str:
    """Return a structural outline (imports, classes, functions, docstrings) of a Python file."""
    resolved = Path(unquote(filepath)).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Python file not found: {resolved}")

    source = resolved.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(resolved))

    lines: list[str] = [f"# Outline: {resolved.name}", ""]

    mod_doc = ast.get_docstring(tree)
    if mod_doc:
        lines.append(f"> {mod_doc.splitlines()[0]}")
        lines.append("")

    imports: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            names = ", ".join(
                f"{a.name} as {a.asname}" if a.asname else a.name for a in node.names
            )
            imports.append(f"import {names}")
        elif isinstance(node, ast.ImportFrom):
            mod = "." * node.level + (node.module or "")
            names = ", ".join(
                f"{a.name} as {a.asname}" if a.asname else a.name for a in node.names
            )
            imports.append(f"from {mod} import {names}")

    if imports:
        lines.append("## Imports")
        lines.extend(f"- `{imp}`" for imp in imports)
        lines.append("")

    classes = [n for n in tree.body if isinstance(n, ast.ClassDef)]
    if classes:
        lines.append("## Classes")
        for cls in classes:
            bases = f"({', '.join(ast.unparse(b) for b in cls.bases)})" if cls.bases else ""
            lines.append(f"- `class {cls.name}{bases}` (line {cls.lineno})")
            cls_doc = ast.get_docstring(cls)
            if cls_doc:
                lines.append(f"  - Docstring: {cls_doc.splitlines()[0]}")
            for item in cls.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    lines.append(f"  - `{_format_signature(item)}` (line {item.lineno})")
                    m_doc = ast.get_docstring(item)
                    if m_doc:
                        lines.append(f"    - {m_doc.splitlines()[0]}")
        lines.append("")

    funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if funcs:
        lines.append("## Functions")
        for fn in funcs:
            lines.append(f"- `{_format_signature(fn)}` (line {fn.lineno})")
            fn_doc = ast.get_docstring(fn)
            if fn_doc:
                lines.append(f"  - {fn_doc.splitlines()[0]}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
