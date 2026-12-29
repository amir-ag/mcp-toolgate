"""The command line, the example configuration and the client setup in the README."""

import asyncio
import io
import json
import logging
import os
import re
import shlex
import subprocess
import sys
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
from mcp_toolgate import auth, cli, config, proxy, store
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import Clients, FileStore
from synthetic import Browser
from test_store import FakeKeyring

ROOT = Path(__file__).parents[1]
URL = "https://mcp.example.com/mcp"


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """Undo `silence_logging`, and fail if anything opens a browser or loads a real credential store."""

    def forbidden(*args):
        raise AssertionError("a test reached the desktop")

    monkeypatch.setattr(webbrowser, "open", forbidden)
    monkeypatch.setattr(store, "_load_keyring", forbidden)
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
    """Answer the port check of `status` and `doctor` without a connection."""
    monkeypatch.setattr(cli, "_is_listening", lambda settings: False)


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
    assert reply["result"] == {"client": "cursor", "services": ["notes"], "key_ref": "clients/cursor"}
    code, reply = run("client", "add", "cursor", "--service", "notes", "--config", path)
    assert code == 1 and reply["error"]["code"] == "client_exists"
    assert run("client", "add", "cursor", "--service", "notes", "--replace", "--config", path)[0] == 0

    code, reply = run("status", "--config", path)
    assert code == 0 and reply["result"] == {
        "gateway_listening": False,
        "services": {"notes": "not_authorized"},
        "clients": {"cursor": ["notes"]},
    }
    code, reply = run("doctor", "--config", path)
    assert code == 0 and reply["result"]["checks"]["logins"]["status"] == "warn"
    assert run("audit", "--config", path)[1]["result"] == {"events": []}

    (state / "clients").chmod(0o755)
    code, reply = run("doctor", "--config", path)
    assert code == 1 and not reply["ok"]
    assert reply["result"]["checks"]["clients"]["code"] == "unsafe_storage"


def test_client_add_checks_the_state_directory(run, path, state):
    state.mkdir(mode=0o755)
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
    code, reply = run("status", "--config", path)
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
    assert operations[:3] == [("login", "ok"), ("list", "ok"), ("call", "ok")]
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


def test_example_configuration_is_valid(tmp_path):
    settings = config.load(copy_example(tmp_path))
    assert settings.storage.backend == "file" and settings.gateway.port != FORBIDDEN_PORT
    service = settings.service("notes")
    assert service.allow == [] and service.never == ["delete_note"] and service.constraints == {}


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
    assert set(starts) == {"claude-code", "codex", "antigravity", "cursor", "windsurf"}
    for command, *arguments in starts.values():
        assert command.startswith("/") and command.endswith("/.venv/bin/mcp-toolgate")
        parsed = cli.parser().parse_args(arguments)
        assert parsed.name == "stdio" and parsed.service == "notes" and parsed.config.is_absolute()


def test_commands_in_readme_exist():
    found = []
    for block in readme_blocks("sh"):
        for line in block.replace("\\\n", " ").splitlines():
            if line.startswith(".venv/bin/mcp-toolgate "):
                found.append(cli.parser().parse_args(shlex.split(line, comments=True)[1:]))
    names = [args.name for args in found]
    assert names[:7] == ["validate", "client add", "serve", "doctor", "login", "tools", "test-policy"]
    assert set(names) >= {"status", "audit"}
    # The attended alternative names its opt-in in every command that a person has to run.
    assert {args.name for args in found if getattr(args, "keychain", False)} == {"serve", "login"}


def test_readme_names_no_settings_file_that_can_move():
    text = (ROOT / "README.md").read_text()
    assert ".codeium" not in text and "mcp_config.json" not in text and "--desktop" not in text


def test_readme_repeats_the_local_agent_instructions():
    local = ROOT / "AGENTS.md"
    if not local.exists():
        pytest.skip("AGENTS.md is a local file")
    assert local.read_text().partition("\n")[2].strip() in (ROOT / "README.md").read_text()
