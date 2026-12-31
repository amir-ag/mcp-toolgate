"""What `status` reports about services that redirect, hang or read slowly. Real HTTP messages, but in memory."""

import json
import logging
import os
import subprocess
import sys
import threading
import time
from functools import partial

import anyio
import httpx2
import pytest
from mcp import types
from mcp.server import Server

from conftest import child_environment, save_tokens, write_config
from mcp_toolgate import auth, cli, config, proxy
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import Catalogs, Clients, FileStore, ReadOnlyRecords, _record_name

KEY = "5a" * 32  # Synthetic.
UNKNOWN = {"reachable": None, "authenticated": None, "expired": None, "missing_allowed_tools": None}
GOOD = {"reachable": True, "authenticated": True, "expired": False, "missing_allowed_tools": [], "reason": "ok"}


class Web:
    """Answers the requests of `proxy` without a socket. The host name chooses the behavior."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str]] = []  # Host and JSON-RPC method.
        self.redirect_on: str | None = None  # Redirect only this JSON-RPC method, and serve the others.

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        host = request.url.host.partition(".")[0]
        method = json.loads(request.content or b"{}").get("method", request.method)
        self.requests.append((host, method))
        if host == "refused":
            raise httpx2.ConnectError("Refused", request=request)
        if host == "unanswered":
            raise httpx2.ConnectTimeout("Timed out", request=request)
        if host == "hanging":
            await anyio.sleep(60)
        if host == "moved" and self.redirect_on in (None, method):
            return httpx2.Response(302, headers={"Location": "https://good.example.com/mcp"})
        return await self._serve(request)

    async def _serve(self, request: httpx2.Request) -> httpx2.Response:
        """Let the SDK's own server answer. It has no state, so each request can have its own server."""

        async def on_list(ctx, params) -> types.ListToolsResult:
            return types.ListToolsResult(tools=[types.Tool(name="read_note", input_schema={"type": "object"})])

        async def on_call(ctx, params) -> types.CallToolResult:
            return types.CallToolResult(content=[])

        server = Server("synthetic", on_list_tools=on_list, on_call_tool=on_call)
        security = proxy.TransportSecuritySettings(enable_dns_rebinding_protection=False)
        app = server.streamable_http_app(json_response=True, stateless_http=True, transport_security=security)
        async with server.session_manager.run():
            response = await httpx2.ASGITransport(app).handle_async_request(request)
            return httpx2.Response(response.status_code, headers=response.headers, content=await response.aread())


class InMemory:
    """Replaces the HTTP library, and sends every request to a `Web`."""

    def __init__(self, web: Web) -> None:
        self.AsyncClient = partial(httpx2.AsyncClient, transport=httpx2.MockTransport(web))

    def __getattr__(self, name):
        return getattr(httpx2, name)


@pytest.fixture(autouse=True)
def web(monkeypatch) -> Web:
    web = Web()
    monkeypatch.setattr(proxy, "httpx2", InMemory(web))  # Only what `proxy` uses.
    monkeypatch.setattr(cli, "_gateway_ready", lambda settings: False)
    monkeypatch.setattr(cli, "_HEALTH_SECONDS", 1)
    yield web
    logging.disable(logging.NOTSET)


@pytest.fixture
def status(tmp_path, state, capsys):
    """Log in to a good service and to the one with this name, and return what `status` says about them."""

    def status(name: str) -> dict:
        extra = f'[services.good]\nurl = "https://good.example.com/mcp"\nallow = ["read_note"]'
        path = write_config(tmp_path, f"https://{name}.example.com/mcp", state, extra=extra)
        settings = config.load(path)
        for service in ("notes", "good"):
            access = ServiceAuth(service, settings.service(service), FileStore(str(state / "tokens")))
            anyio.run(save_tokens, access, f"{service}-marker")
        started = time.monotonic()
        assert cli.main(["status", "--config", str(path), "--json"]) == 0
        assert time.monotonic() - started < 10
        output = capsys.readouterr().out
        assert "marker" not in output and "example.com" not in output
        return json.loads(output)["result"]

    return status


def test_redirect_is_an_answer_and_is_not_followed(status, web):
    result = status("moved")
    assert result["health"] == {
        "notes": UNKNOWN | {"reachable": True, "expired": False, "reason": "upstream_rejected"},
        "good": GOOD,
    }
    assert [host for host, _ in web.requests].count("moved") == 1


@pytest.mark.parametrize("name", ["refused", "unanswered"])
def test_failed_connection_is_unreachable(status, web, name):
    """The transport reports both before the deadline, so neither is a timeout of `status`."""
    result = status(name)
    assert result["health"] == {
        "notes": UNKNOWN | {"reachable": False, "expired": False, "reason": "upstream_unavailable"},
        "good": GOOD,
    }
    assert name in {host for host, _ in web.requests}


def test_hanging_service_times_out_alone(status, web):
    result = status("hanging")
    assert result["health"] == {"notes": UNKNOWN | {"expired": False, "reason": "timeout"}, "good": GOOD}
    assert [host for host, _ in web.requests].count("hanging") == 1


async def test_redirected_call_has_an_unknown_outcome_and_is_not_repeated(web):
    """A redirect of a read shows that nothing was listed. After a call was sent, it proves nothing."""
    web.redirect_on = "tools/call"
    with pytest.raises(ToolgateError) as error:
        await proxy.Relay("https://moved.example.com/mcp").call_tool("token", "update_note", {})
    assert error.value.code == "outcome_unknown"
    assert [host for host, method in web.requests if method == "tools/call"] == ["moved"]
    assert {host for host, _ in web.requests} == {"moved"}


@pytest.mark.parametrize("blocked_read", [1, 2])
def test_slow_storage_of_one_service_uses_only_its_own_time(status, web, monkeypatch, blocked_read):
    """The deadline includes the read of the login state (1) and that of the tokens (2)."""
    release, reads = threading.Event(), []

    class Slow:
        def __init__(self, store) -> None:
            self._store = store

        def get(self, record):
            reads.append(record)
            if len(reads) == blocked_read:
                release.wait(20)
            return self._store.get(record)

    class Records(ReadOnlyRecords):
        def __init__(self, store, binding) -> None:
            slow = binding[0] == "notes" and armed
            super().__init__(Slow(store) if slow else store, binding)

    armed = []
    monkeypatch.setattr(auth, "ReadOnlyRecords", Records)
    monkeypatch.setattr(cli, "_token_store", lambda settings, token_store=cli._token_store: armed.append(1)
                        or token_store(settings))  # fmt: skip
    try:
        result = status("blocked")
        assert not release.is_set() and len(reads) == blocked_read  # It still waits, and the other one is done.
    finally:
        release.set()
    assert result["health"] == {"notes": UNKNOWN | {"reason": "timeout"}, "good": GOOD}
    assert result["services"] == {"notes": "unknown" if blocked_read == 1 else "authorized", "good": "authorized"}
    assert {host for host, _ in web.requests} == {"good"}


# Runs the real command in its own process. The chosen read waits until the test closes the pipe.
# It is either every read of the record with the name in argv[3], or the key read with the number in argv[3].
_BLOCKED = """
import os, sys, time
sys.path.insert(0, sys.argv.pop(1))
from test_health import InMemory, Web
from mcp_toolgate import cli, proxy, store
kind, blocked, pipe = sys.argv.pop(1), sys.argv.pop(1), int(sys.argv.pop(1))
read, read_key, keys, entered = store.FileStore.get, store.load_key, [], []

def wait():
    entered.append(1)
    os.read(pipe, 1)

def get(self, record):
    if kind == "record" and store._record_name(record) == blocked:
        wait()
    return read(self, record)

def load_key(path):
    keys.append(1)
    if kind == "key" and len(keys) == int(blocked):
        wait()
    return read_key(path)

store.FileStore.get, store.load_key = get, load_key
store.KeychainStore = store._load_keyring = None  # Nothing may even try the keychain.
proxy.httpx2 = InMemory(Web())
cli._gateway_ready = lambda settings: False
cli._HEALTH_SECONDS = 1
started = time.monotonic()
code = cli.main(sys.argv[1:])
seconds = time.monotonic() - started
assert entered and 0.8 <= seconds <= 8, (entered, seconds)
sys.exit(code)
"""


def blocked_status(path, kind: str, blocked: str) -> subprocess.CompletedProcess:
    """Run `status` while one read hangs. It has to end although the pipe is still open."""
    reader, writer = os.pipe()
    try:
        tests = os.path.dirname(__file__)
        return subprocess.run(
            [sys.executable, "-c", _BLOCKED, tests, kind, blocked, str(reader), "status", "--config", str(path),
             "--json"],
            env=child_environment(), pass_fds=[reader], capture_output=True, timeout=30,
        )  # fmt: skip
    finally:
        os.close(writer)
        os.close(reader)


def add_key_file(path):
    """Configure a synthetic storage key outside the state directory. Return its file."""
    directory = path.parent.resolve() / "keys"
    directory.mkdir(mode=0o700)
    key_file = directory / "storage.key"
    key_file.write_text(KEY)
    key_file.chmod(0o600)
    path.write_text(path.read_text().replace("[storage]\n", f'[storage]\nkey_file = "{key_file}"\n'))
    return key_file


@pytest.mark.parametrize("backend", ["file", "keychain"])
def test_status_process_ends_while_a_read_hangs(tmp_path, state, backend):
    """Look at the exit of a real process, because Python waits for ordinary threads after the output."""
    extra = '[services.good]\nurl = "https://good.example.com/mcp"\nallow = ["read_note"]'
    path = write_config(tmp_path, "https://blocked.example.com/mcp", state, extra=extra, backend=backend)
    settings = config.load(path)
    for name in ("notes", "good"):  # The blocked one is asked first.
        service, tokens = settings.service(name), FileStore(str(state / "tokens"))
        if backend == "keychain":
            catalogs, binding = Catalogs(FileStore(str(state / "catalogs"))), auth.binding(name, service)
            assert catalogs.publish(binding, catalogs.begin(binding), ["read_note"])
        else:
            anyio.run(save_tokens, ServiceAuth(name, service, tokens), f"{name}-marker")
        if name == "notes":
            [record] = [entry.name for entry in (state / ("catalogs" if backend == "keychain" else "tokens")).iterdir()
                        if entry.name != ".lock"]  # fmt: skip
    done = blocked_status(path, "record", record)
    assert done.returncode == 0 and done.stderr == b""
    result = json.loads(done.stdout)["result"]
    if backend == "file":
        assert result["health"] == {"notes": UNKNOWN | {"reason": "timeout"}, "good": GOOD}
        assert result["services"] == {"notes": "unknown", "good": "authorized"}
    else:
        age = result["health"]["good"].pop("snapshot_age_seconds")
        assert 0 <= age < 30 and result["health"] == {
            "notes": UNKNOWN | {"reason": "timeout", "snapshot_age_seconds": None},
            "good": UNKNOWN | {"reason": "needs_foreground"},
        }
        assert set(result["services"].values()) == {"needs_foreground"}


@pytest.mark.parametrize("backend", ["file", "keychain"])
@pytest.mark.parametrize(
    ("kind", "blocked"),
    [("record", _record_name(Clients._RECORD)), ("key", "1"), ("key", "2")],
    ids=["clients", "first-key", "clients-key"],
)
def test_status_process_ends_while_shared_storage_hangs(tmp_path, state, backend, kind, blocked):
    """The key is read once for the logins or catalogs, and once more for the clients."""
    path = write_config(tmp_path, "https://good.example.com/mcp", state, backend=backend)
    if kind == "key":
        add_key_file(path)
    done = blocked_status(path, kind, blocked)
    assert done.returncode == 1 and done.stderr == b""
    message = "The storage operation failed. Shared storage did not answer in time."
    error = {"code": "storage_failed", "message": message}
    assert json.loads(done.stdout) == {"ok": False, "command": "status", "error": error}
    assert not state.exists()


@pytest.mark.parametrize("backend", ["file", "keychain"])
def test_status_reads_clients_with_a_key_file(tmp_path, state, capsys, monkeypatch, backend):
    monkeypatch.setattr(cli.store, "KeychainStore", None)
    monkeypatch.setattr(cli.store, "_load_keyring", None)
    path = write_config(tmp_path, "https://good.example.com/mcp", state, backend=backend)
    key_file = add_key_file(path)
    clients = cli._client_store(config.load(path))
    clients.add("agent", ["notes"])
    secret = clients.bearer("agent", "notes").removeprefix("agent.")
    argv = ["status", "--config", str(path), "--json"]
    assert cli.main(argv) == 0
    output = capsys.readouterr()
    assert json.loads(output.out)["result"]["clients"] == {"agent": ["notes"]}
    assert output.err == "" and KEY not in output.out and secret not in output.out
    key_file.write_text("short")
    assert cli.main(argv) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "bad_key_file"


def test_snapshots_are_read_at_the_same_time(tmp_path, state, capsys, monkeypatch):
    """Each read waits for the other one, so one after the other would end in two timeouts."""
    extra = '[services.good]\nurl = "https://good.example.com/mcp"\nallow = []'
    path = write_config(tmp_path, "https://slow.example.com/mcp", state, extra=extra, backend="keychain")
    both = threading.Barrier(2)
    monkeypatch.setattr(Catalogs, "load", lambda self, binding: both.wait(10) and None or (int(time.time()), []))
    monkeypatch.setattr(cli, "_HEALTH_SECONDS", 5)
    assert cli.main(["status", "--config", str(path), "--json"]) == 0
    health = json.loads(capsys.readouterr().out)["result"]["health"]
    assert [entry["reason"] for entry in health.values()] == ["needs_foreground"] * 2
    assert all(entry["snapshot_age_seconds"] is not None for entry in health.values())


async def test_records_for_status_can_not_write(tmp_path):
    """Abandoned work must never be a write."""
    store = FileStore(str(tmp_path / "state/tokens"))
    with pytest.raises(ToolgateError):
        await ReadOnlyRecords(store, ["notes"]).compare_and_set("key", None, "value", None)
    assert not list(tmp_path.iterdir())
