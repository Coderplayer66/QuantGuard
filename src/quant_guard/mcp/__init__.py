"""Zero-dependency tiered JSON-RPC 2.0 STDIO MCP Server for QuantGuard."""

from .server import MCP_PROTOCOL_VERSION, QuantGuardMCPServer

__all__ = ["MCP_PROTOCOL_VERSION", "QuantGuardMCPServer"]
