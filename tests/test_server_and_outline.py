"""Tests for the AST outline resource, audit prompt, and MCP server registration."""

import asyncio
from pathlib import Path

from mcp_code_auditor.outline import build_file_outline
from mcp_code_auditor.server import mcp, security_and_architecture_audit


def test_build_file_outline(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        '''"""Sample module docstring."""

import os
from pathlib import Path

class Greeter:
    """Says hello."""

    def greet(self, name: str) -> str:
        """Return greeting."""
        return f"Hello {name}"

async def fetch_data(url: str, timeout: int = 5) -> dict:
    """Fetch JSON."""
    return {}
''',
        encoding="utf-8",
    )

    outline = build_file_outline(str(sample))
    assert "# Outline: sample.py" in outline
    assert "> Sample module docstring." in outline
    assert "`import os`" in outline
    assert "`from pathlib import Path`" in outline
    assert "`class Greeter`" in outline
    assert "`def greet(self, name: str) -> str`" in outline
    assert "`async def fetch_data(url: str, timeout: int) -> dict`" in outline


def test_mcp_server_primitives_registered() -> None:
    async def _inspect() -> tuple[set[str], set[str], set[str]]:
        tools = {t.name for t in await mcp.list_tools()}
        templates = {rt.uri_template for rt in await mcp.list_resource_templates()}
        prompts = {p.name for p in await mcp.list_prompts()}
        return tools, templates, prompts

    tools, templates, prompts = asyncio.run(_inspect())
    assert tools == {
        "scan_security",
        "analyze_complexity_and_dead_code",
        "git_churn_hotspots",
    }
    assert "ast://outline/{filepath}" in templates
    assert "security_and_architecture_audit" in prompts
    assert "scan_security" in security_and_architecture_audit("./src")
