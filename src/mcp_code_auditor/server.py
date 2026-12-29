"""MCP server entrypoint and STDIO transport setup for mcp-code-auditor."""

import logging
import sys
from pathlib import Path
from mcp.server.mcpserver import Context, MCPServer

from mcp_code_auditor.complexity import analyze_codebase
from mcp_code_auditor.git_churn import analyze_git_churn
from mcp_code_auditor.models import (
    AuditReport,
    ChurnReport,
    ComplexityReport,
    SecurityFinding,
)
from mcp_code_auditor.outline import build_file_outline
from mcp_code_auditor.security_scanner import scan_file
from mcp_code_auditor.utils import iter_python_files

# Configure logging strictly to stderr so stdout remains clean for JSON-RPC frames.
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("mcp-code-auditor")

mcp = MCPServer("mcp-code-auditor")


@mcp.tool()
async def scan_security(path: str, ctx: Context) -> AuditReport:
    """Scan Python files at `path` using AST analysis for security vulnerabilities.

    Detects eval/exec, unsafe pickle/marshal deserialization, subprocess shell=True,
    dynamic SQL string formatting in .execute(), and hardcoded secrets.
    """
    target = Path(path).resolve()
    py_files = iter_python_files(target)
    total = len(py_files)
    await ctx.info(f"Scanning {total} Python file(s) under {target}")

    findings: list[SecurityFinding] = []
    skipped: list[str] = []

    for idx, file_path in enumerate(py_files, start=1):
        await ctx.report_progress(progress=idx, total=total)
        rel = str(file_path.relative_to(target)) if target.is_dir() else file_path.name
        try:
            findings.extend(scan_file(file_path, display_path=rel))
        except (SyntaxError, UnicodeDecodeError) as exc:
            logger.warning("Skipping %s: %s", file_path, exc)
            skipped.append(rel)

    return AuditReport(
        target_path=str(target),
        files_scanned=total - len(skipped),
        skipped_files=skipped,
        findings=findings,
    )


@mcp.tool()
async def analyze_complexity_and_dead_code(
    path: str,
    ctx: Context,
    complexity_threshold: int = 10,
) -> ComplexityReport:
    """Analyze cyclomatic complexity and flag potentially unused functions or classes."""
    target = Path(path).resolve()
    await ctx.info(f"Analyzing complexity and dead code under {target}")
    report, _ = analyze_codebase(target, complexity_threshold=complexity_threshold)
    await ctx.report_progress(progress=1, total=1)
    return report


@mcp.tool()
async def git_churn_hotspots(
    path: str,
    ctx: Context,
    limit: int = 10,
) -> ChurnReport:
    """Find frequently modified Python files via `git log` and correlate churn with complexity."""
    target = Path(path).resolve()
    await ctx.info(f"Analyzing git churn hotspots in {target}")
    report = analyze_git_churn(target, limit=limit)
    await ctx.report_progress(progress=1, total=1)
    return report


@mcp.resource("ast://outline/{filepath}")
def get_file_outline(filepath: str) -> str:
    """Return a clean structural outline (imports, classes, functions, docstrings) of a Python file."""
    return build_file_outline(filepath)


@mcp.prompt()
def security_and_architecture_audit(target_path: str) -> str:
    """Reusable workflow guiding the AI through a full security, complexity, and churn audit."""
    return (
        f"Perform a thorough security and architecture audit of `{target_path}`:\n\n"
        "1. Run `scan_security` on the target path to identify vulnerabilities "
        "(eval/exec, unsafe deserialization, shell=True, SQL injection, hardcoded secrets).\n"
        "2. Run `analyze_complexity_and_dead_code` to surface high-complexity functions "
        "and potentially unused symbols.\n"
        "3. Run `git_churn_hotspots` (if inside a git repository) to correlate "
        "frequently edited files with high complexity.\n"
        "4. For any high-risk files, inspect `ast://outline/{filepath}` before reading full code.\n"
        "5. Produce a prioritized report grouped by severity (High / Medium / Low) "
        "citing exact file paths, line numbers, and concrete remediation steps."
    )


def main() -> None:
    """Run the MCP server over STDIO transport."""
    logger.info("Starting mcp-code-auditor over STDIO transport")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
