"""Login, refresh and restart against a synthetic authorization server, over real HTTP."""

import asyncio
import json
import logging
import time
import webbrowser

import pytest
from mcp.client import Client
from mcp.client.oauth import BearerAuth

from conftest import Gate, gateway, save_tokens, serve_process, write_config
from mcp_toolgate import cli, config, proxy
from mcp_toolgate.errors import ToolgateError
from synthetic import Browser, Upstream

pytestmark = pytest.mark.loopback


@pytest.fixture(autouse=True)
def no_real_browser(monkeypatch):
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda url, *args: opened.append(url) or True)
    yield
    assert not opened


@pytest.fixture(autouse=True)
def no_gateway_check(monkeypatch):
    """`status` would look for the gateway on the port in the file, but these gateways have another one."""
    monkeypatch.setattr(cli, "_gateway_ready", lambda settings: False)


async def read(gate, service="notes") -> str:
    async with Client(gate.url(service), auth=BearerAuth(gate.clients.bearer("agent", service)), cache=None) as client:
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


# Logout


async def command(capsys, *argv: str, path) -> dict:
    code = await asyncio.to_thread(cli.main, [*argv, "--config", str(path), "--json"])
    logging.disable(logging.NOTSET)
    reply = json.loads(capsys.readouterr().out)
    assert code == 0 and reply["ok"]
    return reply["result"]


async def test_logout_applies_to_a_running_gateway_and_after_a_restart(upstream, tmp_path, state, capsys):
    extra = f'[services.other]\nurl = "{upstream.url}"\nallow = ["read_note"]'
    path = write_config(tmp_path, upstream.url, state, extra=extra)
    async with gateway(path) as gate:
        gate.clients.add("agent", ["notes", "other"])
        for name in ("notes", "other"):
            await gate.auth(name).login(Browser(upstream))
        assert await read(gate) == "read_note done" and await read(gate, "other") == "read_note done"
        assert (await command(capsys, "logout", "notes", path=path))["revoked_at_provider"] is False
        assert (await read(gate)).startswith("login_required:") and await read(gate, "other") == "read_note done"
    async with gateway(path) as gate:
        assert (await read(gate)).startswith("login_required:") and await read(gate, "other") == "read_note done"
        await gate.auth().login(Browser(upstream))  # The client key still works.
        assert await read(gate) == "read_note done"


# Services that fail while another one works


@pytest.mark.parametrize("problem", ["offline", "hanging", "rejected", "expired"])
async def test_one_failing_service_leaves_the_other_usable(tmp_path, state, capsys, monkeypatch, problem):
    monkeypatch.setattr(cli, "_HEALTH_SECONDS", 2)
    bad, good = Upstream(), Upstream()
    async with bad.run(), good.run():
        extra = f'[services.good]\nurl = "{good.url}"\nallow = ["read_note", "delete_note", "absent"]'
        path = write_config(tmp_path, bad.url, state, extra=extra)
        if problem == "expired":
            bad.lifetime = 1
        await Gate(config.load(path), 0).auth().login(Browser(bad))
        await Gate(config.load(path), 0).auth("good").login(Browser(good))
        match problem:
            case "offline":
                bad.offline = True
            case "hanging":
                bad.hang_on = "tools/list"
            case "rejected":
                bad.revoke_access_tokens()
            case "expired":
                await asyncio.sleep(1.1)
        async with gateway(path) as gate:
            gate.clients.add("agent", ["notes", "good"])
            started = time.monotonic()
            result = await command(capsys, "status", path=path)
            assert time.monotonic() - started < 10
            assert result["health"]["good"] == {
                "reachable": True, "authenticated": True, "expired": False, "missing_allowed_tools": ["absent"],
                "reason": "ok",
            }  # fmt: skip
            health = result["health"]["notes"]
            assert health["missing_allowed_tools"] is None
            assert (health["reachable"], health["authenticated"], health["expired"], health["reason"]) == {
                "offline": (True, None, False, "upstream_rejected"),
                "hanging": (None, None, False, "timeout"),
                "rejected": (True, False, False, "token_rejected"),
                "expired": (None, None, True, "token_expired"),
            }[problem]
            assert await read(gate, "good") == "read_note done"
            assert bad.seen["refresh_token"] == good.seen["refresh_token"] == 0  # Status never refreshes.
            assert bad.seen["authorize"] == good.seen["authorize"] == 1


async def test_closed_port_is_unreachable(tmp_path, state, capsys, closed_port, monkeypatch):
    # The system may drop the attempt instead of refusing it. The connect timeout then has to end before the deadline.
    monkeypatch.setattr(proxy, "_CONNECT_SECONDS", 1)
    path = write_config(tmp_path, f"http://127.0.0.1:{closed_port}/mcp", state)
    await save_tokens(Gate(config.load(path), 0).auth(), "token")
    health = (await command(capsys, "status", path=path))["health"]["notes"]
    assert (health["reachable"], health["authenticated"], health["reason"]) == (False, None, "upstream_unavailable")
