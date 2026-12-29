"""MCP server entrypoint and STDIO transport setup for mcp-code-auditor."""

import logging
import sys
from mcp.server.mcpserver import MCPServer

# Configure logging strictly to stderr so stdout remains clean for JSON-RPC frames.
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("mcp-code-auditor")

mcp = MCPServer("mcp-code-auditor")


def main() -> None:
    """Run the MCP server over STDIO transport."""
    logger.info("Starting mcp-code-auditor over STDIO transport")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
