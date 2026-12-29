"""The stdio bridge, mostly as a real subprocess."""

import asyncio
import json
import sys
from contextlib import nullcontext

import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters
from mcp.shared.exceptions import MCPError
from mcp.shared.memory import create_client_server_memory_streams

from conftest import child_environment, gateway, write_config
from mcp_toolgate import config, stdio
from mcp_toolgate.store import Clients, FileStore
from synthetic import Browser


def command(path, client="agent") -> list[str]:
    return ["-m", "mcp_toolgate.cli", "stdio", "notes", "--client", client, "--config", str(path)]


def bridge(path, mode) -> Client:
    parameters = StdioServerParameters(command=sys.executable, args=command(path), env=child_environment())
    return Client(parameters, mode=mode, cache=None)


@pytest.fixture
async def bridged(upstream, tmp_path, state):
    """A gateway and a configuration that names its real port."""
    async with gateway(write_config(tmp_path, upstream.url, state)) as gate:
        gate.clients.add("agent", ["notes"])
        await gate.auth().login(Browser(upstream))
        yield write_config(tmp_path, upstream.url, state, port=gate.port)


@pytest.mark.loopback
@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_list_call_and_block(bridged, upstream, mode):
    async with bridge(bridged, mode) as client:
        first = await client.list_tools()
        second = await client.list_tools(cursor=first.next_cursor)
        assert [tool.name for tool in first.tools + second.tools] == ["read_note", "search_notes", "update_note"]
        result = await client.call_tool("read_note", {"id": "a"})
        assert not result.is_error and result.content[0].text == "read_note done"
        blocked = await client.call_tool("delete_note", {"id": "a"})
        assert blocked.is_error and blocked.content[0].text.startswith("blocked_never:")
    assert upstream.calls == {"read_note": 1}


@pytest.mark.loopback
@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_bridge_in_process(bridged, upstream, monkeypatch, mode):
    """The same relay without a subprocess, including a key that is rotated while the bridge runs."""
    settings = config.load(bridged)
    clients = Clients(FileStore(f"{settings.gateway.state_dir}/clients"))
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        monkeypatch.setattr(stdio, "stdio_server", lambda: nullcontext(server_streams))
        running = asyncio.create_task(stdio.run_bridge(settings, clients, "agent", "notes"))
        async with Client(nullcontext(client_streams), mode=mode, cache=None) as client:
            assert [tool.name for tool in (await client.list_tools()).tools] == ["read_note"]
            clients.add("agent", ["notes"], replace=True)
            assert (await client.call_tool("read_note", {"id": "a"})).content[0].text == "read_note done"
            assert (await client.call_tool("delete_note", {})).content[0].text.startswith("blocked_never:")
        running.cancel()
        await asyncio.gather(running, return_exceptions=True)
    assert upstream.calls == {"read_note": 1}


async def exchange(path, messages) -> tuple[list[bytes], bytes, int]:
    process = await asyncio.create_subprocess_exec(
        sys.executable, *command(path), env=child_environment(),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )  # fmt: skip
    lines = []
    for message in messages:
        process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        await process.stdin.drain()
        if "id" in message:
            lines.append(await asyncio.wait_for(process.stdout.readline(), 30))
    rest, errors = await asyncio.wait_for(process.communicate(), 30)
    return [*lines, *rest.splitlines()], errors, process.returncode


HANDSHAKE = [
    {
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
    },
    {"method": "notifications/initialized"},
]


@pytest.mark.loopback
async def test_raw_framing(bridged):
    call = {"id": 2, "method": "tools/call", "params": {"name": "read_note", "arguments": {"id": "a\nb"}}}
    lines, errors, code = await exchange(bridged, [*HANDSHAKE, call])
    replies = [json.loads(line) for line in lines]
    assert [reply["id"] for reply in replies] == [1, 2]
    assert replies[0]["result"]["protocolVersion"] == "2025-06-18"
    assert replies[1]["result"]["content"][0]["text"] == "read_note done"
    assert errors == b"" and code == 0


@pytest.mark.loopback
async def test_framing_without_a_gateway(tmp_path, state, closed_port):
    """The bridge answers the handshake itself, and reports an unreachable gateway as a clean tool error."""
    Clients(FileStore(str(state / "clients"))).add("agent", ["notes"])
    path = write_config(tmp_path, "https://mcp.example.com/mcp", state, port=closed_port)
    call = {"id": 2, "method": "tools/call", "params": {"name": "read_note", "arguments": {}}}
    lines, errors, code = await exchange(path, [*HANDSHAKE, call])
    assert [json.loads(line)["id"] for line in lines] == [1, 2]
    assert json.loads(lines[1])["result"]["content"][0]["text"].startswith("gateway_unavailable:")
    assert errors == b"" and code == 0

    async with bridge(path, "auto") as client:
        with pytest.raises(MCPError) as error:
            await client.list_tools()
        assert error.value.data == {"toolgate": "gateway_unavailable"}


async def test_unknown_client_fails_on_stderr(tmp_path, state):
    path = write_config(tmp_path, "https://mcp.example.com/mcp", state)
    lines, errors, code = await exchange(path, [])
    assert lines == [] and code == 1
    assert errors.startswith(b"mcp-toolgate: client_unknown:")
