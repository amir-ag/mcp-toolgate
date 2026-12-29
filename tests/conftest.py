"""Network guard and shared fixtures. All servers are synthetic and listen on ephemeral 127.0.0.1 ports."""

import asyncio
import json
import os
import signal
import socket
import sys
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp.client.oauth import AuthorizationServerMetadata, Tokens

from mcp_toolgate import config, proxy
from mcp_toolgate.audit import Audit
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.store import Clients, FileStore
from synthetic import Browser, Upstream, running

FORBIDDEN_PORT = 8080
DEFAULT_PORT = 8765  # A real gateway of the person who runs the tests could listen there.


def _guard(name, marked, violations):
    original = getattr(socket.socket, name)

    def guarded(self, address, *args):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            if not marked:
                violations.append("a test without the loopback marker used the network")
            if address[0] != "127.0.0.1" or address[1] in (FORBIDDEN_PORT, DEFAULT_PORT):
                violations.append("a test used a forbidden address")
            assert not violations, violations[0]
        return original(self, address, *args)

    return guarded


@pytest.fixture(autouse=True)
def network_guard(request, monkeypatch):
    marked = request.node.get_closest_marker("loopback") is not None
    violations = []
    for name in ("bind", "connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, _guard(name, marked, violations))
    yield
    assert not violations, violations[0]  # The code under test can catch the first error.


@pytest.fixture
def closed_port():
    """A port that refuses connections. It stays reserved during the test, so nothing else can listen on it."""
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        yield reserved.getsockname()[1]


@pytest.fixture
def state(tmp_path) -> Path:
    return tmp_path.resolve() / "state"


def write_config(
    directory: Path, url: str, state: Path, *, port: int = 8765, backend: str = "file", extra: str = "", **values
) -> Path:
    fields = {"allow": ["read_note", "update_note", "search_notes", "broken_tool"], "never": ["delete_note"], **values}
    lines = "\n".join(f"{name} = {_toml(value)}" for name, value in fields.items())
    path = directory / "config.toml"
    path.write_text(
        f'[gateway]\nstate_dir = "{state}"\nport = {port}\n\n[storage]\nbackend = "{backend}"\n\n'
        f'[services.notes]\nurl = "{url}"\n{lines}\n{extra}\n'
    )
    path.chmod(0o600)
    return path


@pytest.fixture
def two_files(tmp_path) -> tuple[str, Path]:
    """Two valid configurations with their own state. Return a path that `abspath` confuses, and the file it opens."""
    base = tmp_path.resolve()
    (base / "target/sub").mkdir(parents=True)
    (base / "link").symlink_to(base / "target/sub")
    write_config(base, "https://mcp.example.com/mcp", base / "state-b")
    return f"{base}/link/../config.toml", write_config(base / "target", "https://mcp.example.com/mcp", base / "state-a")


def _toml(value) -> str:
    return "[" + ", ".join(map(_toml, value)) + "]" if isinstance(value, list) else f'"{value}"'


class Gate:
    """A running gateway, and the parts that a test inspects."""

    def __init__(self, settings: config.Config, port: int) -> None:
        self.settings = settings
        self.port = port
        directory = Path(settings.gateway.state_dir)
        self.tokens = FileStore(str(directory / "tokens"))
        self.clients = Clients(FileStore(str(directory / "clients")))
        self.audit_log = directory / "audit.jsonl"

    def url(self, service: str = "notes") -> str:
        return proxy.service_url(self.port, service)

    def auth(self, service: str = "notes") -> ServiceAuth:
        return ServiceAuth(service, self.settings.service(service), self.tokens)


@asynccontextmanager
async def gateway(path: Path) -> AsyncGenerator[Gate]:
    """Run the real gateway in this process, on a port that the system chooses."""
    with proxy.bind(0) as listener:
        port = listener.getsockname()[1]
        gate = Gate(config.load(path), port)
        app = proxy.create_app(gate.settings, gate.tokens, gate.clients, Audit(gate.settings.gateway.state_dir), port)
        async with running(proxy.create_server(app), listener):
            yield gate


@pytest.fixture
async def upstream() -> AsyncGenerator[Upstream]:
    upstream = Upstream()
    async with upstream.run():
        yield upstream


@pytest.fixture
async def gate(upstream, tmp_path, state) -> AsyncGenerator[Gate]:
    """A gateway with one client, `agent`, and a finished login."""
    async with gateway(write_config(tmp_path, upstream.url, state)) as gate:
        gate.clients.add("agent", ["notes"])
        await gate.auth().login(Browser(upstream))
        yield gate


async def save_tokens(access: ServiceAuth, token: str, expires_in: float | None = 3600) -> None:
    """Store a login without a browser or a network."""
    server = AuthorizationServerMetadata(issuer="https://auth.example.com", token_endpoint="https://auth.example.com/t")
    now = time.time()
    tokens = Tokens(
        access_token=token, refresh_token=f"refresh-{token}", authorization_server=server,
        issued_at=now - 7200, expires_at=None if expires_in is None else now + expires_in,
    )  # fmt: skip
    await (await access._user._manager()).save_authorization(token, tokens, None)


def child_environment() -> dict[str, str]:
    source = str(Path(__file__).parents[1] / "src")
    return {**os.environ, "PYTHONPATH": source, "PYTHONDONTWRITEBYTECODE": "1"}


# The parent keeps the listening socket, so that no other process can take the port before or between two starts.
_SERVE = """
import socket, sys
from mcp_toolgate import cli, proxy
listener = socket.socket(fileno=int(sys.argv[1]))
proxy.bind = lambda port: listener
sys.exit(cli.main(sys.argv[2:]))
"""


@asynccontextmanager
async def serve_process(path: Path, listener: socket.socket) -> AsyncGenerator[dict]:
    """Run `serve` in its own process on `listener`. Yield its first line, and check that it writes nothing else."""
    fd = listener.fileno()
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-c", _SERVE, str(fd), "serve", "--config", str(path), "--json",
        env=child_environment(), pass_fds=[fd], stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )  # fmt: skip
    try:
        yield json.loads(await asyncio.wait_for(process.stdout.readline(), 30))
        process.send_signal(signal.SIGTERM)
        assert await asyncio.wait_for(process.communicate(), 20) == (b"", b"")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
