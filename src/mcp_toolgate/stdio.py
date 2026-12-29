"""The stdio bridge for clients that start a command. It has no policy or upstream access of its own."""

from typing import Any

import anyio.to_thread
from mcp import types
from mcp.server.stdio import stdio_server

from mcp_toolgate.config import Config
from mcp_toolgate.proxy import Relay, service_url, tool_server
from mcp_toolgate.store import Clients


async def run_bridge(config: Config, clients: Clients, client: str, service: str) -> None:
    """Relay tools between stdin and stdout and the running gateway, until stdin closes."""
    config.service(service)
    relay = Relay(service_url(config.gateway.port, service), to_gateway=True)

    async def key() -> str:  # Read it for each operation, so that a rotated key works without a restart.
        return await anyio.to_thread.run_sync(clients.bearer, client, service)

    async def list_tools(_: Any, cursor: str | None) -> types.ListToolsResult:
        return await relay.list_tools(await key(), cursor)

    async def call_tool(_: Any, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        return await relay.call_tool(await key(), name, arguments)

    await key()
    server = tool_server(f"mcp-toolgate-{service}", list_tools, call_tool)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())
