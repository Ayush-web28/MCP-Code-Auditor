"""MCP server entrypoint and STDIO transport setup for mcp-code-auditor."""

import logging
import sys
from pathlib import Path
from mcp.server.mcpserver import Context, MCPServer

from mcp_code_auditor.models import AuditReport, SecurityFinding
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


def main() -> None:
    """Run the MCP server over STDIO transport."""
    logger.info("Starting mcp-code-auditor over STDIO transport")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
