# MCP Code Auditor (`mcp-code-auditor`)

An **AST Code Intelligence & Security Auditor MCP Server** built in Python with `uv` and the official `mcp` SDK (`MCPServer`). It gives AI assistants deterministic, compiler-level insight into any Python repository over STDIO transport.

## Capabilities

### Tools (Model-controlled)
- **`scan_security(path)`**: Walks `.py` files using Python's `ast` module to detect `eval`/`exec` (`SEC001`), unsafe `pickle`/`marshal` deserialization (`SEC002`), `subprocess(..., shell=True)` / `os.system` (`SEC003`), dynamic SQL string formatting in `.execute()` (`SEC004`), and hardcoded secrets (`SEC005`) with exact file and line numbers. Streams progress via `Context`.
- **`analyze_complexity_and_dead_code(path, complexity_threshold=10)`**: Computes McCabe-style branch complexity per function and flags potentially unused functions or classes.
- **`git_churn_hotspots(path, limit=10)`**: Correlates `git log` commit frequency with AST cyclomatic complexity to rank high-risk hotspot files.

### Resource Template (Application-controlled)
- **`ast://outline/{filepath}`**: Returns a clean structural outline (module docstring, imports, classes, methods, functions, type annotations, and docstrings) of any Python file.

### Prompt (User-controlled)
- **`security_and_architecture_audit(target_path)`**: Reusable audit workflow guiding the AI to run all scanners and produce a prioritized report.

## Setup & Usage

```bash
# Install dependencies
uv sync

# Run unit tests
uv run pytest -v

# Start the MCP server (STDIO transport)
uv run mcp-code-auditor
```

### MCP Client Configuration

Add this to your MCP client configuration (e.g. Claude Desktop, Cursor, or Antigravity):

```json
{
  "mcpServers": {
    "mcp-code-auditor": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/MCP-Code-Auditor",
        "run",
        "mcp-code-auditor"
      ]
    }
  }
}
```
