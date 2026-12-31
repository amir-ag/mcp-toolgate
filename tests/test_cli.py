"""The command line, the example configuration and the client setup in the README."""

import ast
import asyncio
import io
import json
import logging
import os
import re
import shlex
import subprocess
import sys
import textwrap
import tomllib
import warnings
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import types
from mcp.client import Client
from mcp.client.oauth import BearerAuth

from conftest import FORBIDDEN_PORT, child_environment, serve_process, write_config
from mcp_toolgate import auth, cli, config, proxy, service, store
from mcp_toolgate.errors import MESSAGES, ToolgateError
from mcp_toolgate.store import Clients, FileStore
from synthetic import Browser, listener_that
from test_service import Manager
from test_store import FakeKeyring

ROOT = Path(__file__).parents[1]
URL = "https://mcp.example.com/mcp"
LAUNCHER = "/opt/tool gate/bin/mcp-toolgate"


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """Undo `silence_logging`, and fail if anything opens a browser or loads a real credential store."""

    def forbidden(*args):
        raise AssertionError("a test reached the desktop")

    monkeypatch.setattr(webbrowser, "open", forbidden)
    monkeypatch.setattr(store, "_load_keyring", forbidden)
    monkeypatch.setattr(service, "launcher", lambda: LAUNCHER)  # The package may not be installed.
    with warnings.catch_warnings():
        yield
    logging.disable(logging.NOTSET)


@pytest.fixture
def run(capsys):
    """Run a command with `--json`, and return its exit code and its only line of output."""

    def run(*argv) -> tuple[int, dict]:
        code = cli.main([*map(str, argv), "--json"])
        output = capsys.readouterr()
        assert output.err == "" and output.out.count("\n") == 1
        return code, json.loads(output.out)

    return run


@pytest.fixture
def path(tmp_path, state, no_gateway) -> Path:
    return write_config(tmp_path, URL, state)


@pytest.fixture
def no_gateway(monkeypatch):
    """Answer the gateway check of `status` and `doctor` without a connection."""
    monkeypatch.setattr(cli, "_gateway_ready", lambda settings: False)


@pytest.fixture
def local_terminal(monkeypatch):
    monkeypatch.setattr(store, "in_foreground", lambda: True)
    for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)


def edit(path: Path, *changes: tuple[str, str]) -> None:
    text = path.read_text()
    for old, new in changes:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    path.write_text(text)


def copy_example(directory: Path, url: str = URL) -> Path:
    """Do what the README says: copy the example, protect it and set the URL. Nothing else."""
    path = directory / "config.toml"
    path.write_bytes((ROOT / "examples/config.toml").read_bytes())
    path.chmod(0o600)
    edit(path, ("https://mcp.example.com/mcp", url))
    return path


def activate_constraint(path: Path) -> None:
    head, marker, constraint = path.read_text().partition("# [services.notes.constraints.search_notes]")
    path.write_text(head + "\n".join(line.removeprefix("# ") for line in (marker + constraint).splitlines()) + "\n")


def test_setup_commands(run, path, state):
    code, reply = run("validate", "--config", path)
    assert code == 0 and reply["ok"] and reply["command"] == "validate"
    assert reply["result"]["services"]["notes"]["never"] == ["delete_note"]

    code, reply = run("client", "add", "cursor", "--service", "notes", "--config", path)
    key = Clients(FileStore(str(state / "clients"))).bearer("cursor", "notes").partition(".")[2]
    assert code == 0 and key not in json.dumps(reply)
    assert reply["result"].items() >= {"client": "cursor", "services": ["notes"], "key_ref": "clients/cursor"}.items()
    code, reply = run("client", "add", "cursor", "--service", "notes", "--config", path)
    assert code == 1 and reply["error"]["code"] == "client_exists"
    assert run("client", "add", "cursor", "--service", "notes", "--replace", "--config", path)[0] == 0

    code, reply = run("status", "--config", path)
    assert code == 0 and reply["result"] == {
        "gateway_listening": False,
        "services": {"notes": "not_authorized"},
        "health": {"notes": {
            "reachable": None, "authenticated": None, "expired": None, "missing_allowed_tools": None,
            "reason": "login_required",
        }},
        "clients": {"cursor": ["notes"]},
    }  # fmt: skip
    code, reply = run("doctor", "--config", path)
    assert code == 0 and reply["result"]["checks"]["logins"]["status"] == "warn"
    assert run("audit", "--config", path)[1]["result"] == {"events": []}

    (state / "clients").chmod(0o755)
    code, reply = run("doctor", "--config", path)
    assert code == 1 and not reply["ok"]
    assert reply["result"]["checks"]["clients"]["code"] == "unsafe_storage"


def test_client_add_checks_the_state_directory(run, path, state):
    state.mkdir()
    state.chmod(0o755)  # Whatever the umask is.
    code, reply = run("client", "add", "cursor", "--service", "notes", "--config", path)
    assert code == 1 and reply["error"]["code"] == "unsafe_storage" and not list(state.iterdir())


def test_first_start_from_the_example(run, tmp_path, monkeypatch, no_gateway):
    """The documented steps up to the login, and then the choice of tools, with the shipped file and its defaults."""
    monkeypatch.setenv("HOME", str(tmp_path.resolve()))
    path = copy_example(tmp_path)
    code, reply = run("validate", "--config", path)
    assert code == 0 and reply["result"]["backend"] == "file"
    assert reply["result"]["services"]["notes"]["allow"] == reply["result"]["services"]["notes"]["constrained"] == []
    assert run("client", "add", "cursor", "--service", "notes", "--config", path)[0] == 0
    code, reply = run("doctor", "--config", path)
    checks = reply["result"]["checks"]
    assert code == 0 and {name: check["status"] for name, check in checks.items()} == {
        "clients": "ok", "logins": "warn", "audit": "ok", "gateway": "warn",
    }  # fmt: skip
    assert run("tools", "notes", "--config", path)[1]["error"]["code"] == "login_required"
    assert not config.load(path).service("notes").policy.decide("read_note").allowed

    original = path.read_text()
    activate_constraint(path)
    assert run("validate", "--config", path)[1]["error"]["code"] == "config_invalid"  # Not in `allow`.
    edit(path, ("allow = []", 'allow = ["read_note", "search_notes"]'))
    assert run("validate", "--config", path)[1]["result"]["services"]["notes"]["constrained"] == ["search_notes"]
    for arguments, reason in (('{"query": "plan"}', "allowed"), ("{}", "blocked_arguments")):
        command = ("test-policy", "notes", "search_notes", "--arguments", arguments, "--config", path)
        assert run(*command)[1]["result"]["reason"] == reason
    path.write_text(original)
    edit(path, ("allow = []", 'allow = ["read_note"]'))
    assert run("test-policy", "notes", "read_note", "--config", path)[1]["result"]["allowed"]
    assert not run("test-policy", "notes", "delete_note", "--config", path)[1]["result"]["allowed"]


def test_read_only_commands_create_nothing(run, path, state):
    for command in ("validate", "status", "doctor", "audit"):
        assert run(command, "--config", path)[0] == 0
    assert not state.exists()


def test_policy_simulation(run, path, monkeypatch):
    def decide(tool, *arguments):
        code, reply = run("test-policy", "notes", tool, *arguments, "--config", path)
        assert code == 0
        return reply["result"]["listed"], reply["result"]["allowed"], reply["result"]["reason"]

    assert decide("read_note") == (True, True, "allowed")
    assert decide("delete_note") == (False, False, "blocked_never")
    assert decide("other", "--arguments", '{"a": 1}') == (False, False, "blocked_not_allowed")
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"a": 1}'))
    assert decide("read_note", "--arguments", "-") == (True, True, "allowed")


def test_errors_are_json_and_quote_nothing(run, path, tmp_path):
    cases = [
        (("test-policy", "notes", "read_note", "--arguments", "[marker"), 2, "arguments_not_json"),
        (("test-policy", "notes", "read_note", "--arguments", "[]"), 2, "arguments_not_json"),
        (("test-policy", "marker", "read_note"), 2, "unknown_service"),
        (("client", "add", "x", "--service", "marker"), 2, "unknown_service"),
        (("client", "add", "Marker!", "--service", "notes"), 2, "usage"),
        (("tools", "notes"), 1, "login_required"),
        (("login", "notes"), 1, "interactive_required"),
        (("status", "--marker"), 2, "usage"),
        (("marker",), 2, "usage"),
        ((), 2, "usage"),
    ]
    for argv, expected, error in cases:
        code, reply = run(*argv, *(("--config", path) if argv else ()))
        assert (code, reply["ok"], reply["error"]["code"]) == (expected, False, error), argv
        assert "marker" not in json.dumps(reply).lower()
    code, reply = run("validate", "--config", tmp_path / "marker")
    assert (code, reply["error"]["code"]) == (2, "config_missing") and "marker" not in json.dumps(reply)


def test_unexpected_error_is_not_quoted(run, path, monkeypatch):
    def crash(*args):
        raise RuntimeError("secret-marker")

    monkeypatch.setattr(cli, "_token_states", crash)
    code, reply = run("doctor", "--config", path)
    assert code == 1 and reply["error"]["code"] == "internal_error" and "marker" not in json.dumps(reply)


def test_keychain_is_never_opened_unattended(run, path, monkeypatch, local_terminal):
    edit(path, ('backend = "file"', 'backend = "keychain"'))
    assert run("client", "add", "agent", "--service", "notes", "--config", path)[0] == 0
    assert run("validate", "--config", path)[1]["result"]["backend"] == "keychain"
    assert run("status", "--config", path)[1]["result"]["services"] == {"notes": "needs_foreground"}
    assert run("doctor", "--config", path)[1]["result"]["checks"]["logins"]["status"] == "warn"
    assert run("tools", "notes", "--config", path)[1]["error"]["code"] == "catalog_missing"
    for command in (["serve"], ["login", "notes"]):  # Without --keychain, even in a terminal.
        assert run(*command, "--config", path)[1]["error"]["code"] == "keychain_refused"
    monkeypatch.setattr(store, "in_foreground", lambda: False)
    assert run("serve", "--keychain", "--config", path)[1]["error"]["code"] == "keychain_refused"
    assert run("login", "notes", "--keychain", "--config", path)[1]["error"]["code"] == "interactive_required"


def test_keychain_login_leaves_tool_names_for_unattended_commands(run, path, state, monkeypatch, local_terminal):
    pages = {None: (["read_note", "delete_note"], "2"), "2": (["search_notes"], None)}
    failure = []

    async def login(self, open_url):
        pass

    async def access_token(self):
        return "token-marker"

    async def list_tools(self, token, cursor):
        if failure:
            raise ToolgateError(failure[0])
        names, following = pages[cursor]
        tools = [types.Tool(name=name, description="text-marker", input_schema={"type": "object"}) for name in names]
        return types.ListToolsResult(tools=tools, next_cursor=following)

    monkeypatch.setattr(auth.ServiceAuth, "login", login)
    monkeypatch.setattr(auth.ServiceAuth, "access_token", access_token)
    monkeypatch.setattr(proxy.Relay, "list_tools", list_tools)
    edit(path, ('backend = "file"', 'backend = "keychain"'))
    login_command = ("login", "notes", "--keychain", "--config", path)
    assert run(*login_command)[1]["result"] == {"service": "notes", "state": "authorized", "catalog": "saved"}

    monkeypatch.setattr(store, "in_foreground", lambda: False)  # `isolated` also forbids to load a keyring.
    now = store.time.time()
    monkeypatch.setattr(store.time, "time", lambda: now + 90)
    code, reply = run("tools", "notes", "--config", path)
    result = reply["result"]
    assert code == 0 and result["source"] == "login_snapshot"
    assert 90 <= result["age_seconds"] <= 95 and abs(result["captured_at"] - now) < 5
    assert [(tool["name"], tool["allowed"]) for tool in result["tools"]] == [
        ("read_note", True), ("delete_note", False), ("search_notes", True),
    ]  # fmt: skip
    assert result["configured_but_missing"] == ["broken_tool", "update_note"]
    files = [file for file in (state / "catalogs").iterdir() if file.name != ".lock"]
    assert len(files) == 1 and files[0].stat().st_mode & 0o777 == 0o600
    assert b"marker" not in files[0].read_bytes() and b"example" not in files[0].read_bytes()

    edit(path, (".com/mcp", ".com/other"))  # Another service configuration.
    assert run("tools", "notes", "--config", path)[1]["error"]["code"] == "catalog_missing"
    edit(path, (".com/other", ".com/mcp"))
    assert run("tools", "notes", "--config", path)[0] == 0

    monkeypatch.setattr(store, "in_foreground", lambda: True)
    failure.append("upstream_unavailable")
    code, reply = run(*login_command)
    assert code == 0 and reply["result"]["state"] == "authorized"
    assert reply["result"]["catalog"] == "upstream_unavailable"
    assert run("tools", "notes", "--config", path)[1]["error"]["code"] == "catalog_missing"  # Not the old names.
    events = run("audit", "--config", path)[1]["result"]["events"]
    assert [(event["operation"], event["outcome"]) for event in events] == [("login", "ok")] * 2


@pytest.mark.loopback
@pytest.mark.parametrize("backend", ["file", "keychain"])
async def test_whole_setup(upstream, tmp_path, state, monkeypatch, capsys, local_terminal, backend):
    """Follow the README from the example to an allowed call, and then search everything it wrote for secrets."""
    keyring = FakeKeyring()
    browser = Browser(upstream)
    servers = []
    written = []
    create_server = proxy.create_server
    flag = ["--keychain"] if backend == "keychain" else []
    path = copy_example(tmp_path, upstream.url)
    edit(path, ("~/.local/state/mcp-toolgate", str(state)), ('backend = "file"', f'backend = "{backend}"'))
    monkeypatch.setattr(store, "_load_keyring", lambda: keyring)
    monkeypatch.setattr(auth, "open_browser", browser)
    monkeypatch.setattr(proxy, "create_server", lambda app: servers.append(create_server(app)) or servers[-1])

    async def run(*argv) -> tuple[int, dict]:
        code = await asyncio.to_thread(cli.main, [*argv, "--config", str(path), "--json"])
        output = capsys.readouterr()
        written.append(output.out)
        assert output.err == ""
        return code, json.loads(output.out.splitlines()[-1])

    @asynccontextmanager
    async def serving():
        servers.clear()
        command = ["serve", *flag, "--config", str(path), "--json"]
        serving = asyncio.create_task(asyncio.to_thread(cli.main, command))
        while not (servers and servers[0].started):
            assert not serving.done()
            await asyncio.sleep(0.01)
        yield
        servers[0].should_exit = True
        assert await serving == 0

    with proxy.bind(0) as listener:  # Reserved for both starts.
        port = listener.getsockname()[1]
        edit(path, ("port = 8765", f"port = {port}"))
        monkeypatch.setattr(proxy, "bind", lambda port: listener.dup())

        assert (await run("validate"))[0] == 0
        assert (await run("client", "add", "agent", "--service", "notes"))[0] == 0
        key = Clients(FileStore(str(state / "clients"))).bearer("agent", "notes")
        async with serving():
            code, reply = await run("doctor")
            assert code == 0 and reply["result"]["checks"]["logins"]["status"] == "warn"
            assert reply["result"]["checks"]["gateway"]["status"] == "ok"
            assert not browser.opened
            code, reply = await run("login", "notes", *flag)
            assert code == 0 and reply["result"].get("catalog") == ("saved" if flag else None)
            async with Client(proxy.service_url(port, "notes"), auth=BearerAuth(key), cache=None) as client:
                assert (await client.list_tools()).tools == []  # The MCP list stays filtered.
        with monkeypatch.context() as unattended:
            unattended.setattr(store, "in_foreground", lambda: False)
            code, reply = await run("tools", "notes")
        tools = reply["result"]
        assert code == 0 and tools["source"] == ("login_snapshot" if flag else "live")
        assert [tool["name"] for tool in tools["tools"]] == upstream.tools
        assert {"name": "delete_note", "allowed": False, "reason": "blocked_never"} in tools["tools"]

        edit(path, ("allow = []", 'allow = ["read_note"]'))
        assert (await run("test-policy", "notes", "read_note"))[1]["result"]["allowed"]
        async with serving():
            async with Client(proxy.service_url(port, "notes"), auth=BearerAuth(key), cache=None) as client:
                result = await client.call_tool("read_note", {"id": "argument-marker"})
                assert result.content[0].text == "read_note done"
                assert (await client.call_tool("delete_note", {})).content[0].text.startswith("blocked_never:")
        code, reply = await run("audit")

    operations = [(event["operation"], event["outcome"]) for event in reply["result"]["events"]]
    # `doctor` identified the gateway by its refusal of a request without a key.
    assert operations[:4] == [("authenticate", "client_rejected"), ("login", "ok"), ("list", "ok"), ("call", "ok")]
    assert ("call", "blocked_never") in operations and upstream.calls == {"read_note": 1}
    assert len(browser.opened) == 1
    assert bool(keyring.values) == (backend == "keychain")
    everything = "".join(written) + (state / "audit.jsonl").read_text()
    secrets = upstream.secrets | {key.partition(".")[2]}
    markers = secrets | {"argument-marker", upstream.url, "Bearer", "Traceback"}
    assert len(upstream.secrets) > 4 and not any(marker in everything for marker in markers)
    assert not any(secret in value for secret in secrets for value in [*os.environ.values(), *sys.argv])


@pytest.mark.loopback
async def test_serve_process(tmp_path, state):
    """The real process listens, keeps its output clean and stops on SIGTERM."""
    with proxy.bind(0) as listener:
        path = write_config(tmp_path, URL, state, port=listener.getsockname()[1])

        async def run(command: str) -> dict:
            argv = [sys.executable, "-m", "mcp_toolgate.cli", command, "--config", str(path), "--json"]
            done = await asyncio.to_thread(
                subprocess.run, argv, env=child_environment(), capture_output=True, text=True, timeout=30
            )
            return json.loads(done.stdout)

        async with serve_process(path, listener) as reply:
            assert reply["result"]["services"] == ["notes"]
            assert (await run("status"))["result"]["gateway_listening"] is True
            assert (await run("serve"))["error"]["code"] == "port_unavailable"


@pytest.mark.loopback
def test_status_without_a_gateway(run, tmp_path, state, closed_port):
    path = write_config(tmp_path, URL, state, port=closed_port)
    assert run("status", "--config", path)[1]["result"]["gateway_listening"] is False


@pytest.mark.loopback
async def test_unrelated_listener_is_not_the_gateway(tmp_path, state, capsys):
    async with listener_that(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") as (port, _):
        path = write_config(tmp_path, URL, state, port=port)
        for command in ("status", "doctor"):
            assert await asyncio.to_thread(cli.main, [command, "--config", str(path), "--json"]) == 0
        status, doctor = map(json.loads, capsys.readouterr().out.splitlines())
    assert status["result"]["gateway_listening"] is False
    assert doctor["result"]["checks"]["gateway"]["status"] == "warn"


# Client setup


def setup(run, path, client, *services) -> dict:
    options = [option for name in services for option in ("--service", name)]
    code, reply = run("client", "add", client, *options, "--config", path)
    assert code == 0
    return reply["result"]


@pytest.fixture
def two_services(tmp_path, state, no_gateway) -> Path:
    directory = tmp_path / "with $pace 'quote'"
    directory.mkdir()
    extra = f'[services.mail]\nurl = "{URL}"\nallow = ["send_it", "read_mail"]\nnever_prefixes = ["send_"]'
    return write_config(directory, URL, state, extra=extra)


CLIENTS = ["claude", "claude-code", "codex", "cursor", "windsurf", "antigravity", "my-own-client"]


@pytest.mark.parametrize("client", CLIENTS)
def test_client_setup_starts_the_bridge(run, two_services, client):
    result = setup(run, two_services, client, "notes", "mail")
    found = result["setup"]
    if client in ("claude", "claude-code", "codex"):
        starts = {}
        for command in found["commands"]:
            words = shlex.split(command)
            split = words.index("--")
            options = [] if client == "codex" else ["--transport", "stdio"]
            program, name = "codex" if client == "codex" else "claude", words[split - 1]
            assert words[:split] == [program, "mcp", "add", *options, name]
            starts[name] = words[split + 1 :]
    elif client == "my-own-client":
        starts = found["stdio"]
    else:
        starts = {name: [entry["command"], *entry["args"]] for name, entry in found["config"]["mcpServers"].items()}
    assert set(starts) == {"notes", "mail"}
    for name, (command, *arguments) in starts.items():
        parsed = cli.parser().parse_args(arguments)
        assert command == LAUNCHER and (parsed.name, parsed.service, parsed.client) == ("stdio", name, client)
        assert parsed.config == two_services and parsed.config.is_absolute()


def test_client_setup_can_be_verified(run, two_services):
    result = setup(run, two_services, "codex", "notes", "mail")
    status, *own = result["verify"]["commands"]
    command, *arguments = shlex.split(status)
    assert command == LAUNCHER and own == ["codex mcp get mail", "codex mcp get notes"]
    code, reply = run(*(argument for argument in arguments if argument != "--json"))
    assert code == 0 and reply["result"]["clients"] == {"codex": ["mail", "notes"]}
    assert {"gateway_listening", "health"} <= set(reply["result"])
    assert result["verify"]["visible_tools"]["mail"] == ["read_mail"]  # Not the blocked one.


def test_client_setup_shows_no_key(run, two_services, state):
    replies = [setup(run, two_services, client, "notes") for client in CLIENTS]
    clients = Clients(FileStore(str(state / "clients")))
    keys = {clients.bearer(client, "notes").partition(".")[2] for client in CLIENTS}
    assert len(keys) == len(CLIENTS) and not any(key in json.dumps(replies) for key in keys)
    assert all(reply["key_ref"] == f"clients/{client}" for reply, client in zip(replies, CLIENTS, strict=True))


def test_relative_configuration_path_becomes_absolute(run, two_services, monkeypatch):
    monkeypatch.chdir(two_services.parent)
    [start] = setup(run, "config.toml", "mine", "notes")["setup"]["stdio"].values()
    assert Path(start[-1]).samefile(two_services) and os.path.isabs(start[-1])


def test_generated_commands_use_the_file_that_was_checked(run, two_files, no_gateway):
    """The registration, the bridge and the check have to use one file and one state directory."""
    given, checked = two_files
    assert os.path.abspath(given) != str(checked) and Path(given).samefile(checked)
    for client in ("claude", "cursor", "mine"):
        result = setup(run, given, client, "notes")
        assert str(checked) in json.dumps(result["setup"])
        [status, *_] = result["verify"]["commands"]
        args = cli.parser().parse_args(shlex.split(status)[1:])
        assert args.config == checked
        assert client in run("status", "--config", args.config)[1]["result"]["clients"]
        bridge = config.load(args.config)
        assert cli._client_store(bridge).bearer(client, "notes")  # What `stdio` reads first.
    assert (checked.parent.parent / "state-a/clients").exists() and not (checked.parent.parent / "state-b").exists()


def test_symlinked_configuration_is_resolved_once(run, path, tmp_path):
    link = tmp_path / "link.toml"
    link.symlink_to(path)
    [start] = setup(run, link, "mine", "notes")["setup"]["stdio"].values()
    assert start[-1] == str(path.resolve())
    link.unlink()
    link.symlink_to(tmp_path / "missing")
    assert run("validate", "--config", link)[1]["error"]["code"] == "config_missing"


def test_init_reports_the_file_that_it_wrote(run, tmp_path):
    base = tmp_path.resolve()
    (base / "target/sub").mkdir(parents=True)
    (base / "link").symlink_to(base / "target/sub")
    code, reply = run("init", "--url", URL, "--config", f"{base}/link/../new.toml")
    assert code == 0 and reply["result"]["config"] == str(base / "target/new.toml")
    assert (base / "target/new.toml").exists() and not (base / "new.toml").exists()


@pytest.mark.parametrize(("backend", "expected"), [("file", "health must be ok"), ("keychain", "needs_foreground")])
def test_verification_fits_the_storage(run, path, backend, expected):
    edit(path, ('backend = "file"', f'backend = "{backend}"'))
    text = setup(run, path, "claude", "notes")["verify"]["next"]
    assert expected in text and ("must be ok" in text) == (backend == "file")
    reason = run("status", "--config", path)[1]["result"]["health"]["notes"]["reason"]
    assert (reason == "needs_foreground") == (backend == "keychain")
    hint = run("doctor", "--config", path)[1]["result"]["checks"]["logins"]["hint"]
    assert ("logout" in hint and "--keychain" in hint) == (backend == "keychain")


def test_client_add_without_an_installed_command_stores_nothing(run, path, state, monkeypatch):
    def missing():
        raise ToolgateError("launcher_missing")

    monkeypatch.setattr(service, "launcher", missing)
    code, reply = run("client", "add", "cursor", "--service", "notes", "--config", path)
    assert code == 1 and reply["error"]["code"] == "launcher_missing" and not state.exists()


def test_plain_output_and_module_start(path):
    command = [sys.executable, "-m", "mcp_toolgate.cli"]
    done = subprocess.run(
        [*command, "tools", "notes", "--config", path], env=child_environment(), capture_output=True, text=True
    )
    assert done.returncode == 1 and done.stdout == ""
    assert done.stderr.startswith("mcp-toolgate: login_required:") and done.stderr.count("\n") == 1


# Documentation


def readme_blocks(language: str) -> list[str]:
    return re.findall(rf"^```{language}\n(.*?)^```$", (ROOT / "README.md").read_text(), re.MULTILINE | re.DOTALL)


def commands(text: str) -> list[list[str]]:
    """Return the arguments of every mcp-toolgate command in the shell blocks of a document."""
    blocks = re.findall(r"^```sh\n(.*?)^```$", text, re.MULTILINE | re.DOTALL)
    lines = [line for block in blocks for line in block.replace("\\\n", " ").splitlines()]
    start = ".venv/bin/mcp-toolgate "
    return [shlex.split(line, comments=True)[1:] for line in lines if line.startswith(start)]


def test_example_configuration_is_valid(tmp_path):
    settings = config.load(copy_example(tmp_path))
    assert settings.storage.backend == "file" and settings.gateway.port != FORBIDDEN_PORT
    service = settings.service("notes")
    assert service.allow == [] and service.never == ["delete_note"] and service.constraints == {}
    assert service.never_prefixes == ["send_", "reply", "forward", "delete_"] and service.pre_login is None


def test_client_setup_in_readme():
    starts = {}
    for block in readme_blocks("json"):
        for entry in json.loads(block).get("mcpServers", {}).values():
            starts[entry["args"][3]] = [entry["command"], *entry["args"]]
    for block in readme_blocks("toml"):
        for entry in tomllib.loads(block).get("mcp_servers", {}).values():
            starts[entry["args"][3]] = [entry["command"], *entry["args"]]
    for block in readme_blocks("sh"):
        for line in block.replace("\\\n", " ").splitlines():
            if line.startswith("claude mcp add"):
                command = shlex.split(line.partition(" -- ")[2])
                starts[command[4]] = command
    assert set(starts) == {"claude", "codex", "antigravity", "cursor", "windsurf"}
    for command, *arguments in starts.values():
        assert command.startswith("/") and command.endswith("/.venv/bin/mcp-toolgate")
        parsed = cli.parser().parse_args(arguments)
        assert parsed.name == "stdio" and parsed.service == "notes" and parsed.config.is_absolute()


def test_clients_in_readme_are_registered_under_the_same_name(run, path):
    """Do what the README says, and start the bridge with the name from its example."""
    text = (ROOT / "README.md").read_text()
    [claude] = [line for block in readme_blocks("sh") for line in block.replace("\\\n", "").splitlines()
                if line.startswith("claude mcp add")]  # fmt: skip
    registered = [arguments for arguments in commands(text) if arguments[:2] == ["client", "add"]]
    assert {arguments[2] for arguments in registered} == {"cursor", "claude"}
    known = cli._client_store(config.load(path))
    for arguments in registered:
        code, reply = run(*(argument for argument in arguments if argument != "--json"), "--config", path)
        assert code == 0 and known.bearer(arguments[2], "notes")
        if arguments[2] == "claude":
            [command] = reply["result"]["setup"]["commands"]
            example, generated = shlex.split(claude), shlex.split(command)
            assert len(example) == len(generated)
            different = {old for old, new in zip(example, generated, strict=True) if old != new}
            assert different == {word for word in example if word.startswith("/ABSOLUTE/")}
    example = shlex.split(claude)
    assert known.bearer(example[example.index("--client") + 1], "notes")


def test_commands_in_readme_exist():
    found = [cli.parser().parse_args(arguments) for arguments in commands((ROOT / "README.md").read_text())]
    names = [args.name for args in found]
    assert names[:8] == ["init", "validate", "client add", "serve", "doctor", "login", "tools", "test-policy"]
    assert set(names) >= {"status", "audit", "logout", "service install", "service status", "service uninstall"}
    # The attended alternative names its opt-in in every command that a person has to run.
    assert {args.name for args in found if getattr(args, "keychain", False)} == {"serve", "login"}


def test_readme_names_no_settings_file_that_can_move():
    text = (ROOT / "README.md").read_text()
    assert ".codeium" not in text and "mcp_config.json" not in text and "--desktop" not in text


DOCUMENTS = ["README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "docs/agent-setup.md"]


@pytest.mark.parametrize("document", DOCUMENTS)
def test_links_in_documents_lead_somewhere(document):
    text = (ROOT / document).read_text()
    for target in re.findall(r"\]\(([^)]+)\)", text):
        if target.startswith("#"):
            headings = re.findall(r"^#+ (.*)$", text, re.MULTILINE)
            assert target[1:] in {heading.lower().replace(" ", "-") for heading in headings}
        elif not target.startswith("https://"):
            assert (ROOT / document).parent.joinpath(target).exists(), target


def test_readme_leads_agents_to_the_guide():
    link = "[Point your AI agent to this repo and ask it to set up mcp-toolgate](docs/agent-setup.md)"
    assert link in (ROOT / "README.md").read_text().partition("## Set up")[0]


GUIDE = ROOT / "docs/agent-setup.md"


BACKGROUND, TERMINAL = "if the person agreed to the background service", "if the gateway runs in a terminal"


def guide_for(choice: str) -> list[tuple[str, str]]:
    """Return the parts that an agent follows after this choice of the person, each with its heading."""
    parts = [part.partition("\n") for part in re.split(r"^##+ ", GUIDE.read_text(), flags=re.MULTILINE)[1:]]
    other = TERMINAL if choice == BACKGROUND else BACKGROUND
    return [(heading, text) for heading, _, text in parts if not heading.lower().endswith(other)]


@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize("choice", [BACKGROUND, TERMINAL])
def test_commands_of_the_agent_guide_work(run, tmp_path, monkeypatch, choice, platform):
    """Do what the guide says, in the documented order, for both ways to run the gateway. Nobody logs in."""
    monkeypatch.setenv("HOME", str(tmp_path.resolve()))
    manager = Manager(platform)
    monkeypatch.setattr(service, "_PLATFORM", platform)
    monkeypatch.setattr(service.process, "exit_code", manager)
    monkeypatch.setattr(service.process, "output", manager.output)
    monkeypatch.setattr(cli, "_gateway_ready", lambda settings, seconds=2: manager.ready(seconds))
    ran, by_person = [], []
    for heading, text in guide_for(choice):
        for arguments in commands(text):
            args = arguments if arguments == ["--version"] else cli.parser().parse_args(arguments)
            if args is arguments or args.name in ("logout", "tools"):
                continue
            if args.name in ("login", "serve"):
                assert "Stop and ask the person" in text, heading
                by_person.append(args.name)
                manager.other_gateway |= args.name == "serve"  # It has the port from now on.
                continue
            assert args.json, arguments
            code, reply = run(*arguments[:-1])
            if args.name == "init" and args.template:
                assert reply["error"]["code"] == "config_exists"  # The guide shows it as an alternative.
            else:
                assert code == 0, reply
            if args.name == "status":
                assert reply["result"]["gateway_listening"] is True
            ran.append(args.name + (" --dry-run" if getattr(args, "dry_run", False) else ""))
    assert ran[:4] == ["init", "validate", "init", "service install --dry-run"]
    assert {"doctor", "test-policy", "client add", "status"} <= set(ran)
    if choice == BACKGROUND:  # The start, the restart and the end.
        assert ran.count("service install") == 2 and ran[-1] == "service uninstall" and by_person == ["login"]
        assert not manager.active and manager.calls
    else:
        assert by_person == ["serve", "login", "serve"]
        assert not {"service install", "service uninstall"} & set(ran) and not manager.calls


def test_agent_guide_never_installs_a_declined_service():
    text = GUIDE.read_text()
    assert text.lower().count(BACKGROUND) == text.lower().count(TERMINAL) == 3
    for heading, part in guide_for(TERMINAL):
        for line in part.splitlines():
            allowed = "--dry-run" in line or line.startswith("Never run")
            assert "service install" not in line or allowed, (heading, line)
    recovery = text.partition("## Recovery")[2].partition("## Roll back")[0]
    assert "service install" not in recovery and "the choice from step 3" in recovery


def test_agent_guide_leaves_the_login_to_a_person():
    for section in GUIDE.read_text().split("\n## ")[1:]:
        for arguments in commands(section):
            assert arguments[0] != "login" or ("Person" in section.splitlines()[0] and "Stop and ask" in section)
            assert "--keychain" not in arguments and "--allow-drafts" not in arguments


def test_codes_in_the_agent_guide_exist():
    table = GUIDE.read_text().partition("## Recovery")[2].partition("## Roll back")[0]
    codes = [code for row in re.findall(r"^\| (`.*?) \|", table, re.MULTILINE) for code in re.findall(r"`(\w+)`", row)]
    assert len(codes) > 10 and set(codes) - {"token_expired", "health"} <= set(MESSAGES)


def test_ci_runs_every_supported_version_and_publishes_nothing():
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "os: [ubuntu-latest, macos-latest]" in text and 'python: ["3.12", "3.13", "3.14"]' in text
    *documented, block = re.findall(r"run: (.*)", text)
    assert documented == ["uv sync --locked", "uv run --locked pytest", "uv build --no-sources"] and block == "|"
    assert "secrets." not in text and "write" not in text and "publish" not in text
    for command in documented:
        assert command in (ROOT / "CONTRIBUTING.md").read_text()

    # Compare whole steps, so that none can be added, skipped by a condition or allowed to fail.
    checkout, setup, *plain, wheel = re.split(r"^      - ", text.partition("    steps:\n")[2], flags=re.MULTILINE)[1:]
    assert checkout.startswith("uses: actions/checkout@") and setup.startswith("uses: astral-sh/setup-uv@")
    assert plain == [f"run: {command}\n" for command in documented]
    header, _, script = wheel.partition("        run: |\n")
    name, *options = [line.strip() for line in header.splitlines()]
    assert name.startswith("name: ")
    assert options == ["shell: bash", "env:", 'UV_OFFLINE: "1"', "UV_PYTHON_DOWNLOADS: never"]

    # The step installs the one built wheel offline and outside the checkout, and runs nothing else.
    shell, _, check = script.partition(" - <<'EOF'\n")
    lines = [line.strip() for line in shell.splitlines()]
    assert [line for line in lines if line and not line.startswith("#")] == [
        "set -euo pipefail",
        "shopt -s nullglob",
        "wheels=(dist/*.whl)",
        "if [[ ${#wheels[@]} -ne 1 || ! -f ${wheels[0]} || -L ${wheels[0]} "
        "|| ${wheels[0]##*/} != mcp_toolgate-*.whl ]]; then",
        'echo "Expected exactly one mcp_toolgate wheel in dist." >&2',
        "exit 1",
        "fi",
        'smoke=$(mktemp -d "$RUNNER_TEMP/toolgate.XXXXXXXX")',
        "trap 'rm -rf -- \"$smoke\"' EXIT",
        'cp -- "${wheels[0]}" "$smoke/"',
        "unset VIRTUAL_ENV PYTHONPATH PYTHONHOME",
        "export PYTHONNOUSERSITE=1 PYTHONSAFEPATH=1",
        'UV_PROJECT_ENVIRONMENT="$smoke/venv" uv sync --offline --locked --no-dev --no-install-project',
        'cd "$smoke"',
        'uv pip install --offline --no-index --no-deps --python venv/bin/python "./${wheels[0]##*/}"',
        "uv pip check --offline --python venv/bin/python",
        "venv/bin/mcp-toolgate --help",
        "venv/bin/python -I",
    ]
    # The inline check ends the file. It starts only the installed command, and rejects imports from the checkout.
    assert check.count("EOF") == 1 and check.endswith("\n          EOF\n")
    assert re.findall(r"subprocess\.\w+", check) == ["subprocess.run", "subprocess.PIPE"]
    assert 'command = ["venv/bin/mcp-toolgate", *argv, ' in check and "subprocess.run(command, check=True, " in check
    tree = ast.parse(textwrap.dedent(check.removesuffix("          EOF\n")))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and ast.unparse(node.func) == "run"]
    calls.sort(key=lambda call: (call.lineno, call.col_offset))
    assert [ast.literal_eval(call.args[0]) for call in calls] == ["init", "validate"]
    assert "assert Path(module.__file__).resolve().is_relative_to(purelib)" in check
    assert "assert not any(Path(entry).resolve().is_relative_to(checkout) for entry in sys.path)" in check
    assert 'assert set(templates) == {f"{name}.toml" for name in names}' in check


def test_distribution_has_the_documents_but_no_local_instructions():
    targets = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["hatch"]["build"]["targets"]
    include = targets["sdist"]["include"]
    assert {"/docs", "/src", "/tests", *(f"/{name}" for name in DOCUMENTS if "/" not in name)} <= set(include)
    assert all((ROOT / entry.removeprefix("/")).exists() for entry in include)
    assert "AGENTS.md" in targets["sdist"]["exclude"] and "AGENTS.md" in targets["wheel"]["exclude"]
    for directory in ("src", "tests", "docs", "examples"):
        assert not list((ROOT / directory).rglob("AGENTS.md"))
