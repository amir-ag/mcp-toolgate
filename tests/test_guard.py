"""Header checks of the gateway, with real SDK clients in memory. An HTTP parser would reject some of these requests."""

import asyncio
import json
from contextlib import asynccontextmanager

import httpx2
import pytest
from mcp import types
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

from conftest import write_config
from mcp_toolgate import audit, config, proxy
from mcp_toolgate.audit import Audit
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.store import Clients, FileStore

PORT = 8765
ORIGIN = f"http://127.0.0.1:{PORT}"
MODES = ["legacy", "2026-07-28", "auto"]


class Memory:
    """The gateway as an ASGI application, with a service that only counts."""

    def __init__(self, app, key: str, state) -> None:
        self.app = app
        self.key = key
        self.state = state
        self.forwarded: list[str] = []

    @asynccontextmanager
    async def client(self, mode: str, requests: list | None = None):
        async def keep(request):
            if requests is not None:
                requests.append(request)

        headers = {"Authorization": f"Bearer {self.key}"}
        transport = httpx2.ASGITransport(self.app)
        async with httpx2.AsyncClient(transport=transport, headers=headers, event_hooks={"request": [keep]}) as http:
            url = proxy.service_url(PORT, "notes")
            async with Client(streamable_http_client(url, http_client=http), mode=mode, cache=None) as client:
                yield client

    async def send(self, headers: list[tuple[str, str]], body: bytes, method: str = "POST") -> tuple[int, bytes]:
        """Send exactly these headers, also repeated ones."""
        messages = []
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
            "path": "/services/notes/mcp", "raw_path": b"/services/notes/mcp", "root_path": "", "query_string": b"",
            "headers": [(name.encode(), value.encode("latin-1")) for name, value in headers],
            "client": ("127.0.0.1", 1), "server": ("127.0.0.1", PORT),
        }  # fmt: skip
        sent = False

        async def receive():
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            messages.append(message)

        await self.app(scope, receive, send)
        return messages[0]["status"], b"".join(message.get("body", b"") for message in messages[1:])


@pytest.fixture
async def memory(tmp_path, state, monkeypatch):
    settings = config.load(write_config(tmp_path, "https://mcp.example.com/mcp", state, port=PORT))
    clients = Clients(FileStore(str(state / "clients")))
    clients.add("agent", ["notes"])
    app = proxy.create_app(settings, FileStore(str(state / "tokens")), clients, Audit(str(state)), PORT)
    memory = Memory(app, clients.bearer("agent", "notes"), state)

    async def list_tools(self, token, cursor):
        memory.forwarded.append("list")
        return types.ListToolsResult(tools=[types.Tool(name="read_note", input_schema={"type": "object"})])

    async def access_token(self):
        return "token"

    monkeypatch.setattr(proxy.Relay, "list_tools", list_tools)
    monkeypatch.setattr(ServiceAuth, "access_token", access_token)
    ready, done = asyncio.Event(), asyncio.Event()

    async def live() -> None:  # Start and end have to be in the same task.
        async with app.router.lifespan_context(app):
            ready.set()
            await done.wait()

    living = asyncio.create_task(live())
    await ready.wait()
    yield memory
    done.set()
    await living


@pytest.mark.parametrize("mode", MODES)
async def test_supported_clients_pass(memory, mode):
    async with memory.client(mode) as client:
        assert client.session.protocol_version == ("2025-11-25" if mode == "legacy" else "2026-07-28")
        assert [tool.name for tool in (await client.list_tools()).tools] == ["read_note"]


@pytest.fixture(params=["legacy", "2026-07-28"])
async def request_(request, memory) -> tuple[list[tuple[str, str]], bytes]:
    """A valid request of an SDK client, as it was sent."""
    requests = []
    async with memory.client(request.param, requests) as client:
        await client.list_tools()
    [sent] = [sent for sent in requests if sent.content and json.loads(sent.content).get("method") == "tools/list"]
    memory.forwarded.clear()
    return [(name.lower(), value) for name, value in sent.headers.multi_items()], sent.content


def change(headers, name, *values):
    return [header for header in headers if header[0] != name] + [(name, value) for value in values]


async def test_valid_variants_pass(memory, request_):
    headers, body = request_
    variants = [
        headers,
        change(headers, "origin", ORIGIN),
        change(headers, "content-type", "application/json; charset=utf-8"),
        change(headers, "content-type", 'application/json;charset="UTF-8"'),
        change(headers, "authorization", f"bearer {memory.key}"),
    ]
    for variant in variants:
        status, answer = await memory.send(variant, body)
        assert status == 200 and b"read_note" in answer
    assert len(memory.forwarded) == len(variants)


async def test_invalid_and_repeated_headers_are_refused(memory, request_):
    headers, body = request_
    host, key = f"127.0.0.1:{PORT}", f"Bearer {memory.key}"
    cases = [
        ("host", 421, [(), ("attacker.example",), ("",), (f"localhost:{PORT}",)], host, "attacker.example"),
        ("origin", 403, [("",), (" ",), ("null",), ("https://attacker.example",)], ORIGIN, "https://attacker.example"),
        (
            "content-type", 415,
            [(), ("",), ("text/plain",), ("application/jsonp",), ("application/json, text/plain",),
             ("application/json; charset=latin-1",), ("application/json; charset=utf-8; x=1",),
             ("application/json;",), ("application/json-patch+json",)],
            "application/json", "text/plain",
        ),
        (
            "authorization", 401,
            [(), ("",), ("Bearer",), (f"Bearer  {memory.key}",), (f"{key} ",), (f"{key}, {key}",), (f"{key} x",),
             (memory.key,), (f"Basic {memory.key}",), ("Bearer agent.\u00fc",)],
            key, "Bearer agent.wrong",
        ),
    ]  # fmt: skip
    for name, expected, invalid, good, bad in cases:
        for values in [*invalid, (good, good), (good, bad), (bad, good)]:
            status, answer = await memory.send(change(headers, name, *values), body)
            assert status == expected, (name, values)
            assert memory.key.encode() not in answer and b"attacker" not in answer
    assert not memory.forwarded
    assert (await memory.send(headers, body))[0] == 200  # The gateway still works.


async def test_other_methods_need_no_content_type(memory, request_):
    headers, _ = request_
    for method in ("GET", "DELETE"):
        assert (await memory.send(change(headers, "content-type"), b"", method))[0] in (400, 405)
    assert not memory.forwarded


async def test_refusals_are_audited_without_the_values(memory, request_):
    headers, body = request_
    await memory.send(change(headers, "origin", ""), body)
    await memory.send(change(headers, "authorization", "Bearer agent.secret-marker"), body)
    first, second = audit.read(str(memory.state), 2)
    assert (first["outcome"], first["client"]) == ("request_rejected", "agent")
    assert second["outcome"] == "client_rejected" and "client" not in second
