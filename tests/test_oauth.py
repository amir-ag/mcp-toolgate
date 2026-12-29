"""Login, refresh and restart against a synthetic authorization server, over real HTTP."""

import asyncio
import json
import webbrowser

import pytest
from mcp.client import Client
from mcp.client.oauth import BearerAuth

from conftest import Gate, gateway, serve_process, write_config
from mcp_toolgate import config, proxy
from mcp_toolgate.errors import ToolgateError
from synthetic import Browser

pytestmark = pytest.mark.loopback


@pytest.fixture(autouse=True)
def no_real_browser(monkeypatch):
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, *args: opened.append(url) or True)
    yield
    assert not opened


async def read(gate) -> str:
    async with Client(gate.url(), auth=BearerAuth(gate.clients.bearer("agent", "notes")), cache=None) as client:
        return (await client.call_tool("read_note", {"id": "a"})).content[0].text


async def test_dynamic_login(gate, upstream):
    assert upstream.seen == {"register": 1, "authorize": 1, "authorization_code": 1}
    assert await gate.auth().state() == "authorized"
    assert await read(gate) == "read_note done"


async def test_preregistered_login(upstream, tmp_path, state):
    upstream.preregistered = "known-client"
    extra = f'[services.notes.oauth]\nissuer = "{upstream.origin}"\nclient_id = "known-client"'
    gate = Gate(config.load(write_config(tmp_path, upstream.url, state, extra=extra)), 0)
    browser = Browser(upstream)
    await gate.auth().login(browser)
    assert upstream.seen == {"authorize": 1, "authorization_code": 1}
    assert len(browser.opened) == 1
    assert browser.opened[0].startswith("http://127.0.0.1:") and "state" not in browser.opened[0]


@pytest.mark.parametrize(
    ("behavior", "code"), [({"consent": False}, "consent_denied"), ({"state": "forged"}, "login_timeout")]
)
async def test_failed_consent_stores_nothing(upstream, tmp_path, state, behavior, code):
    async with gateway(write_config(tmp_path, upstream.url, state)) as gate:
        gate.clients.add("agent", ["notes"])
        browser = Browser(upstream, **behavior)
        with pytest.raises(ToolgateError) as error:
            await gate.auth().login(browser, timeout=1)
        assert error.value.code == code and str(upstream.origin) not in str(error.value)
        assert len(browser.opened) == 1
        assert upstream.seen["authorization_code"] == 0
        assert await gate.auth().state() == "not_authorized"
        assert (await read(gate)).startswith("login_required:")
        assert len(browser.opened) == 1


async def test_four_clients_share_one_refresh(upstream, tmp_path, state):
    upstream.lifetime = 2
    async with gateway(write_config(tmp_path, upstream.url, state)) as gate:
        names = ["claude-code", "codex", "cursor", "windsurf"]
        for name in names:
            gate.clients.add(name, ["notes"])
        keys = [gate.clients.bearer(name, "notes") for name in names]
        assert len({key.partition(".")[2] for key in keys}) == 4
        await gate.auth().login(Browser(upstream))
        await asyncio.sleep(2.1)
        upstream.lifetime = 3600
        ready = asyncio.Barrier(4)

        async def use(key: str) -> str:
            async with Client(gate.url(), auth=BearerAuth(key), cache=None) as client:
                await ready.wait()
                return (await client.call_tool("read_note", {"id": "a"})).content[0].text

        assert await asyncio.gather(*map(use, keys)) == ["read_note done"] * 4
        log = [json.loads(line) for line in gate.audit_log.read_text().splitlines()]
        assert {event["client"] for event in log if event["operation"] == "call"} == set(names)
        assert upstream.seen["refresh_token"] == 1
        assert upstream.calls["read_note"] == 4


async def test_restart_keeps_the_login(upstream, tmp_path, state):
    path = write_config(tmp_path, upstream.url, state)
    upstream.lifetime = 2
    async with gateway(path) as gate:
        gate.clients.add("agent", ["notes"])
        await gate.auth().login(Browser(upstream))
        assert await read(gate) == "read_note done"
    await asyncio.sleep(2.1)
    for refreshes in (1, 2):  # The second round needs the refresh token that the first one stored.
        async with gateway(path) as gate:
            assert await read(gate) == "read_note done"
        assert upstream.seen["refresh_token"] == refreshes
        await asyncio.sleep(2.1)
    assert upstream.seen["authorize"] == 1


async def test_new_process_uses_the_stored_login(upstream, tmp_path, state):
    """Nothing but the files connects the login and the two server processes. The token is still valid."""
    with proxy.bind(0) as listener:
        port = listener.getsockname()[1]
        path = write_config(tmp_path, upstream.url, state, port=port)
        gate = Gate(config.load(path), port)
        gate.clients.add("agent", ["notes"])
        await gate.auth().login(Browser(upstream))
        for _ in range(2):
            async with serve_process(path, listener) as reply:
                assert reply["ok"] and await read(gate) == "read_note done"
    assert upstream.seen == {"register": 1, "authorize": 1, "authorization_code": 1}
    assert upstream.calls["read_note"] == 2


async def test_changed_configuration_needs_a_new_consent(gate, upstream, tmp_path, state):
    changes = [
        {"scopes": ["notes.read"]},
        {"extra": f'[services.notes.oauth]\nissuer = "{upstream.origin}"'},
        {"extra": f'[services.notes.oauth]\nissuer = "{upstream.origin}"\nclient_id = "x"'},
    ]
    for change in changes:
        other = Gate(config.load(write_config(tmp_path, upstream.url, state, **change)), gate.port)
        with pytest.raises(ToolgateError) as error:
            await other.auth().access_token()
        assert error.value.code == "login_required"
    assert await gate.auth().state() == "authorized"


async def test_refused_refresh_asks_for_a_login(gate, upstream):
    upstream.revoke_access_tokens()
    upstream.refuse_refresh = True
    assert (await read(gate)).startswith("token_rejected:")
    assert (await read(gate)).startswith("login_required:")
    assert upstream.calls["read_note"] == 0
    assert upstream.seen["authorize"] == 1


async def test_rejected_token_is_replaced_for_the_next_call(gate, upstream):
    upstream.revoke_access_tokens()
    assert (await read(gate)).startswith("token_rejected:")
    assert upstream.seen["refresh_token"] == 0
    assert await read(gate) == "read_note done"
    assert upstream.seen["refresh_token"] == 1 and upstream.calls["read_note"] == 1
