"""The gateway over real HTTP, with the official SDK as client and as service."""

import asyncio
import json
import time

import httpx2
import pytest
from mcp.client import Client
from mcp.client.oauth import BearerAuth
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from conftest import gateway, write_config
from mcp_toolgate import proxy
from synthetic import Browser, listener_that

pytestmark = pytest.mark.loopback
MODES = ["legacy", "2026-07-28", "auto"]
ALLOWED = ["read_note", "search_notes", "update_note", "broken_tool"]


def connect(gate, mode="auto", client="agent"):
    return Client(gate.url(), auth=BearerAuth(gate.clients.bearer(client, "notes")), mode=mode, cache=None)


async def all_tools(client) -> list:
    tools, cursor = [], None
    while True:
        page = await client.list_tools(cursor=cursor)
        tools += page.tools
        if (cursor := page.next_cursor) is None:
            return tools


def text(result) -> str:
    return result.content[0].text


def events(gate) -> list[dict]:
    return [json.loads(line) for line in gate.audit_log.read_text().splitlines()]


@pytest.mark.parametrize("mode", MODES)
async def test_list_and_call(gate, upstream, mode):
    async with connect(gate, mode) as client:
        assert client.session.protocol_version == ("2025-11-25" if mode == "legacy" else "2026-07-28")
        tools = await all_tools(client)
        assert [tool.name for tool in tools] == ALLOWED
        assert tools[0].input_schema["required"] == ["id"]
        result = await client.call_tool("read_note", {"id": "a"})
        assert not result.is_error and text(result) == "read_note done"
        assert upstream.arguments == [{"id": "a"}]


@pytest.mark.parametrize("mode", MODES)
async def test_blocked_calls_never_reach_the_service(gate, upstream, mode):
    async with connect(gate, mode) as client:
        for tool, code in [("delete_note", "blocked_never"), ("export_all", "blocked_not_allowed")]:
            result = await client.call_tool(tool, {"id": "a"})
            assert result.is_error and text(result).startswith(f"{code}:")
    assert upstream.calls["delete_note"] == 0
    assert upstream.posts["tools/call"] == 0


async def test_tool_that_the_service_adds_stays_blocked(gate, upstream):
    upstream.tools.append("purge_notes")
    async with connect(gate) as client:
        assert "purge_notes" not in [tool.name for tool in await all_tools(client)]
        assert (await client.call_tool("purge_notes", {})).is_error
    assert upstream.posts["tools/call"] == 0


async def test_never_wins_and_constraints_apply(upstream, tmp_path, state):
    extra = (
        "[services.notes.constraints.read_note]\n"
        'type = "object"\nrequired = ["id"]\nproperties.id.pattern = "^public-"\nadditionalProperties = false'
    )
    path = write_config(tmp_path, upstream.url, state, allow=["read_note", "delete_note"], extra=extra)
    async with gateway(path) as gate:
        gate.clients.add("agent", ["notes"])
        await gate.auth().login(Browser(upstream))
        async with connect(gate) as client:
            assert [tool.name for tool in await all_tools(client)] == ["read_note"]
            assert text(await client.call_tool("delete_note", {})).startswith("blocked_never")
            assert text(await client.call_tool("read_note", {"id": "private-1"})).startswith("blocked_arguments")
            assert text(await client.call_tool("read_note", {})).startswith("blocked_arguments")
            assert not (await client.call_tool("read_note", {"id": "public-1"})).is_error
    assert upstream.calls == {"read_note": 1}


async def test_tool_errors_pass_through(gate):
    async with connect(gate) as client:
        result = await client.call_tool("broken_tool", {})
        assert result.is_error and text(result) == "broken_tool done"
    assert events(gate)[-1]["outcome"] == "tool_error"


INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
}


async def post(gate, service="notes", **headers) -> httpx2.Response:
    key = gate.clients.bearer("agent", "notes")
    defaults = {"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {key}"}
    async with httpx2.AsyncClient(trust_env=False) as http:
        return await http.post(gate.url(service), json=INITIALIZE, headers=defaults | headers)


async def test_host_origin_and_key_are_checked(gate, upstream):
    before = sum(upstream.posts.values())
    assert (await post(gate)).status_code == 200
    assert (await post(gate, Origin=f"http://127.0.0.1:{gate.port}")).status_code == 200
    assert (await post(gate, Host="attacker.example")).status_code == 421
    assert (await post(gate, Host=f"localhost:{gate.port}")).status_code == 421
    assert (await post(gate, Origin="https://attacker.example")).status_code == 403
    assert (await post(gate, Origin="null")).status_code == 403
    for value in ("", "Bearer", "Bearer agent.", "Bearer nobody.", "Bearer agent.wrong", "Basic YTpi"):
        refused = await post(gate, Authorization=value)
        assert refused.status_code == 401 and refused.headers["www-authenticate"] == "Bearer"
    assert sum(upstream.posts.values()) == before


async def test_service_scope(upstream, tmp_path, state):
    extra = f'[services.other]\nurl = "{upstream.url}"\nallow = []'
    async with gateway(write_config(tmp_path, upstream.url, state, extra=extra)) as gate:
        gate.clients.add("agent", ["notes"])
        assert (await post(gate)).status_code == 200
        assert (await post(gate, "other")).status_code == 403
        assert (await post(gate, "unknown")).status_code == 403
        gate.clients.add("agent", ["other"], replace=True)
        with pytest.raises(Exception, match="may not use"):
            gate.clients.bearer("agent", "notes")


async def test_rotated_key_stops_working(gate):
    old = gate.clients.bearer("agent", "notes")
    gate.clients.add("agent", ["notes"], replace=True)
    assert (await post(gate, Authorization=f"Bearer {old}")).status_code == 401
    assert (await post(gate)).status_code == 200


async def test_local_headers_are_not_forwarded(gate, upstream):
    key = gate.clients.bearer("agent", "notes")
    async with httpx2.AsyncClient(auth=BearerAuth(key), headers={"X-Private": "local"}, trust_env=False) as http:
        async with Client(streamable_http_client(gate.url(), http_client=http), cache=None) as client:
            await client.call_tool("read_note", {"id": "a"})
    assert upstream.headers
    assert not any("x-private" in headers or key in str(headers) for headers in upstream.headers)


async def test_one_write_at_most(gate, upstream):
    async with connect(gate) as client:
        cases = [
            ("401", "token_rejected", 0),
            ("scope", "insufficient_scope", 0),
            ("redirect", "outcome_unknown", 0),
            ("drop", "outcome_unknown", 1),
            ("input", "input_required", 1),
        ]
        for fault, code, ran in cases:
            upstream.fault = fault
            before = upstream.posts["tools/call"]
            upstream.calls.clear()
            result = await client.call_tool("update_note", {"id": "a"})
            assert result.is_error and text(result).startswith(f"{code}:"), fault
            assert upstream.posts["tools/call"] == before + 1, fault
            assert upstream.calls["update_note"] == ran, fault
        assert not (await client.call_tool("update_note", {"id": "a"})).is_error
    assert upstream.seen["refresh_token"] == 1  # Only for the 401. A refresh can't add a scope.


async def test_missing_login_is_reported_without_a_request(upstream, tmp_path, state):
    async with gateway(write_config(tmp_path, upstream.url, state)) as gate:
        gate.clients.add("agent", ["notes"])
        async with connect(gate) as client:
            with pytest.raises(MCPError) as error:
                await client.list_tools()
            assert error.value.data == {"toolgate": "login_required"}
            assert text(await client.call_tool("read_note", {"id": "a"})).startswith("login_required:")
    assert not upstream.posts and not upstream.seen


async def test_audit_has_only_safe_fields(gate, upstream):
    async with connect(gate) as client:
        await client.call_tool("read_note", {"id": "argument-marker"})
        await client.call_tool("tool-marker", {})
    await post(gate, Authorization="Bearer key-marker")
    log = events(gate)
    assert [event.get("tool") for event in log if event["operation"] == "call"] == ["read_note", None]
    assert {key for event in log for key in event} <= {"time", "client", "service", "tool", "operation", "outcome"}
    raw = gate.audit_log.read_text()
    markers = {"marker", "http", "Bearer", gate.clients.bearer("agent", "notes").partition(".")[2]}
    assert not any(marker in raw for marker in markers | upstream.secrets)
    assert gate.audit_log.stat().st_mode & 0o777 == 0o600


# Identifying the gateway


async def test_gateway_is_identified_without_a_key(gate):
    assert await proxy.is_gateway(gate.port)
    assert events(gate)[-1].items() >= {"operation": "authenticate", "outcome": "client_rejected"}.items()


def answer(status: str, body: str, *headers: str) -> bytes:
    lines = [f"HTTP/1.1 {status}", *headers, f"Content-Length: {len(body)}", "Connection: close", "", body]
    return "\r\n".join(lines).encode()


REFUSAL = json.dumps({"error": {"data": {"toolgate": "client_rejected"}}})
CHALLENGE = "WWW-Authenticate: Bearer"


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (answer("401 Unauthorized", REFUSAL, CHALLENGE), True),
        (answer("200 OK", "ok"), False),
        (answer("200 OK", REFUSAL, CHALLENGE), False),
        (answer("401 Unauthorized", REFUSAL), False),
        (answer("401 Unauthorized", REFUSAL, 'WWW-Authenticate: Bearer realm="x"'), False),
        (answer("401 Unauthorized", "[1]", CHALLENGE), False),
        (answer("401 Unauthorized", json.dumps({"error": {"data": {"toolgate": "other"}}}), CHALLENGE), False),
        (answer("401 Unauthorized", REFUSAL + " " * 5000, CHALLENGE), False),
        (b"not http\r\n\r\n", False),
        (b"", False),
    ],
)
async def test_other_listeners_are_not_the_gateway(reply, expected):
    async with listener_that(reply) as (port, seen):
        assert await proxy.is_gateway(port) is expected
    assert len(seen) == 1 and seen[0].startswith(b"GET / HTTP/1.1") and b"authorization" not in seen[0].lower()


async def test_redirect_to_a_gateway_is_not_followed(gate):
    async with listener_that(answer("307 Moved", "", f"Location: http://127.0.0.1:{gate.port}/")) as (port, _):
        assert not await proxy.is_gateway(port)


async def test_silent_and_closed_ports_are_not_the_gateway(closed_port):
    assert not await proxy.is_gateway(closed_port)
    async with listener_that(None) as (port, _):
        started = time.monotonic()
        assert not await proxy.is_gateway(port, seconds=0.3)
        assert time.monotonic() - started < 2


async def test_repeated_headers_over_http(gate, upstream):
    """An HTTP client would not send these, so write the requests by hand."""
    before = sum(upstream.posts.values())
    host = f"127.0.0.1:{gate.port}"
    base = {
        "Host": host, "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
        "Authorization": f"Bearer {gate.clients.bearer('agent', 'notes')}",
    }  # fmt: skip
    body = json.dumps(INITIALIZE)

    async def status(*extra: tuple[str, str]) -> int:
        headers = [*base.items(), *extra, ("Content-Length", str(len(body))), ("Connection", "close")]
        lines = ["POST /services/notes/mcp HTTP/1.1", *(f"{name}: {value}" for name, value in headers), "", body]
        reader, writer = await asyncio.open_connection("127.0.0.1", gate.port)
        writer.write("\r\n".join(lines).encode())
        reply = await asyncio.wait_for(reader.read(), 10)
        writer.close()
        return int(reply.split()[1])

    assert await status() == 200
    assert await status(("Host", host)) in (400, 421)  # The HTTP parser can be the first to refuse it.
    assert await status(("Origin", f"http://{host}"), ("Origin", f"http://{host}")) == 403
    assert await status(("Content-Type", "application/json")) == 415
    assert await status(("Authorization", base["Authorization"])) == 401
    assert sum(upstream.posts.values()) == before
