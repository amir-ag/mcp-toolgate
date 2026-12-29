"""Login, tool name snapshots, the local command before a login, logout and service health, without a network."""

import argparse
import json
import logging
import os
import subprocess
import sys
import threading
import time
import webbrowser

import anyio
import pytest
from mcp import types

from conftest import child_environment, save_tokens, write_config
from mcp_toolgate import auth, cli, config, process, proxy, store
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import Catalogs, FileStore, KeychainStore
from test_store import FakeKeyring

URL = "https://mcp.example.com/mcp"
OTHER = "https://other.example.com/mcp"


@pytest.fixture(autouse=True)
def keyring(monkeypatch) -> FakeKeyring:
    """A local terminal with a fake keychain, and no browser."""
    keyring = FakeKeyring()
    monkeypatch.setattr(webbrowser, "open", lambda *args: pytest.fail("a test opened a browser"))
    monkeypatch.setattr(store, "_load_keyring", lambda: keyring)
    monkeypatch.setattr(store, "in_foreground", lambda: True)
    monkeypatch.setattr(cli, "_gateway_ready", lambda settings: False)
    for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)
    yield keyring
    logging.disable(logging.NOTSET)


@pytest.fixture
def run(capsys):
    def run(*argv) -> tuple[int, dict]:
        code = cli.main([*map(str, argv), "--json"])
        output = capsys.readouterr()
        assert output.err == "" and output.out.count("\n") == 1 and "marker" not in output.out
        reply = json.loads(output.out)
        return code, reply.get("result") or reply["error"]

    return run


def catalogs(path) -> tuple[Catalogs, list]:
    settings = config.load(path)
    return cli._catalogs(settings), auth.binding("notes", settings.service("notes"))


def outcomes(run, path, operation) -> list[str]:
    events = run("audit", "--config", path)[1]["events"]
    return [event["outcome"] for event in events if event["operation"] == operation]


class Upstream:
    """Replaces the login and the list request. Tests set what happens."""

    def __init__(self) -> None:
        self.logins = 0
        self.error: str | None = None
        self.list_error: str | None = None
        self.during_list = lambda: None

    def install(self, monkeypatch) -> None:
        async def login(access, open_url):
            self.logins += 1
            if self.error:
                raise ToolgateError(self.error)

        async def access_token(access):
            return "token-marker"

        async def list_tools(relay, token, cursor):
            self.during_list()
            if self.list_error:
                raise ToolgateError(self.list_error)
            return types.ListToolsResult(tools=[types.Tool(name="new_name", input_schema={"type": "object"})])

        monkeypatch.setattr(ServiceAuth, "login", login)
        monkeypatch.setattr(ServiceAuth, "access_token", access_token)
        monkeypatch.setattr(proxy.Relay, "list_tools", list_tools)


@pytest.fixture
def upstream(monkeypatch) -> Upstream:
    upstream = Upstream()
    upstream.install(monkeypatch)
    return upstream


@pytest.fixture
def path(tmp_path, state):
    """A keychain configuration that has names from an earlier login."""
    path = write_config(tmp_path, URL, state, backend="keychain")
    known, binding = catalogs(path)
    known.publish(binding, known.begin(binding), ["old_name"])
    return path


def names(run, path) -> list[str] | str:
    _, reply = run("tools", "notes", "--config", path)
    return reply.get("code") or [tool["name"] for tool in reply["tools"]]


def login(run, path):
    return run("login", "notes", "--keychain", "--config", path)


def test_login_replaces_the_names(run, path, upstream):
    assert names(run, path) == ["old_name"]
    assert login(run, path) == (0, {"service": "notes", "state": "authorized", "catalog": "saved"})
    assert names(run, path) == ["new_name"]


@pytest.mark.parametrize("error", ["consent_denied", "login_timeout", "keychain_timeout", "storage_failed"])
def test_failed_login_does_not_leave_the_old_names(run, path, upstream, error):
    upstream.error = error
    assert login(run, path)[1]["code"] == error
    assert names(run, path) == "catalog_missing" and outcomes(run, path, "login") == [error]


@pytest.mark.parametrize("error", ["upstream_unavailable", "token_rejected", "insufficient_scope"])
def test_failed_list_is_reported_separately(run, path, upstream, error):
    upstream.list_error = error
    assert login(run, path) == (0, {"service": "notes", "state": "authorized", "catalog": error})
    assert names(run, path) == "catalog_missing" and outcomes(run, path, "login") == ["ok"]


def test_failed_save_does_not_leave_the_old_names(run, path, upstream, monkeypatch):
    def fail(*args):
        raise ToolgateError("storage_failed")

    with monkeypatch.context() as patch:
        patch.setattr(Catalogs, "publish", fail)
        assert login(run, path)[1]["catalog"] == "storage_failed"
    assert names(run, path) == "catalog_missing"


def test_no_consent_if_the_old_names_cannot_be_withdrawn(run, path, upstream, state):
    (state / "catalogs").chmod(0o750)
    code, error = login(run, path)
    assert code == 1 and error["code"] == "unsafe_storage" and upstream.logins == 0
    assert outcomes(run, path, "login") == ["unsafe_storage"]


def test_overtaken_login_does_not_publish(run, path, upstream):
    known, binding = catalogs(path)
    upstream.during_list = lambda: known.begin(binding)
    assert login(run, path)[1]["catalog"] == "superseded"
    assert names(run, path) == "catalog_missing"


# Logins and logouts at the same time


class Flow:
    """A login that runs in a thread, with the SDK's own storage. The person finishes it with `finish`."""

    def __init__(self, path, token: str, name: str = "notes") -> None:
        self.token = token
        self.waiting, self.finish = threading.Event(), threading.Event()
        self.result: dict | str | None = None
        self._arguments = config.load(path), argparse.Namespace(service=name, keychain=True)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        flows.flow = self
        try:
            self.result = cli._login(*self._arguments)
        except ToolgateError as exc:
            self.result = exc.code

    def start(self) -> "Flow":
        self._thread.start()
        assert self.waiting.wait(10)
        return self

    def end(self) -> dict | str | None:
        self.finish.set()
        self._thread.join(10)
        assert not self._thread.is_alive()
        return self.result


flows = threading.local()


@pytest.fixture
def overlapping(monkeypatch) -> dict[str, str]:
    """Let each `Flow` store its own token, and let the service answer with names that belong to the token."""
    problems: dict[str, str] = {}

    async def login(access, open_url):
        flow = flows.flow
        flow.waiting.set()
        assert await anyio.to_thread.run_sync(flow.finish.wait, 10)
        await save_tokens(access, flow.token)

    async def list_tools(relay, token, cursor):
        if token in problems:
            raise ToolgateError(problems[token])
        return types.ListToolsResult(tools=[types.Tool(name=f"tools_for_{token}", input_schema={"type": "object"})])

    monkeypatch.setattr(ServiceAuth, "login", login)
    monkeypatch.setattr(proxy.Relay, "list_tools", list_tools)
    monkeypatch.setattr(store, "_LOCK_SECONDS", 0.1)
    return problems


def current_token(path, name="notes") -> str | None:
    tokens = anyio.run(access(path, name).stored_tokens)
    return tokens and tokens.access_token


def test_overlapping_logins_cannot_mix_tokens_and_names(run, path, overlapping):
    """Without the lock, the second login would finish first, and its names would stay with the first one's token."""
    first = Flow(path, "A").start()
    code, error = login(run, path)
    assert code == 1 and error["code"] == "login_busy" and "still running" in error["message"]
    assert current_token(path) is None and names(run, path) == "catalog_missing"
    assert first.end() == {"service": "notes", "state": "authorized", "catalog": "saved"}
    assert current_token(path) == "A" and names(run, path) == ["tools_for_A"]

    assert Flow(path, "B").start().end()["catalog"] == "saved"  # In the other order, one after the other.
    assert current_token(path) == "B" and names(run, path) == ["tools_for_B"]
    assert outcomes(run, path, "login") == ["login_busy", "ok", "ok"]


def test_failed_list_of_a_later_login_leaves_no_names(run, path, overlapping):
    Flow(path, "A").start().end()
    overlapping["B"] = "upstream_unavailable"
    second = Flow(path, "B").start()
    assert login(run, path)[1]["code"] == "login_busy"
    assert second.end()["catalog"] == "upstream_unavailable"
    assert current_token(path) == "B" and names(run, path) == "catalog_missing"


def test_login_keeps_the_lock_until_the_names_are_stored(run, path, overlapping, monkeypatch):
    publish, seen = Catalogs.publish, []

    def slow(*args):
        seen.extend([login(run, path)[1]["code"], run("logout", "notes", "--keychain", "--config", path)[1]["code"]])
        return publish(*args)

    monkeypatch.setattr(Catalogs, "publish", slow)
    assert Flow(path, "A").start().end()["catalog"] == "saved" and seen == ["login_busy", "login_busy"]


def test_logout_during_a_login_is_refused(run, path, overlapping):
    """A login could otherwise store its token after a logout that reported success."""
    first = Flow(path, "A").start()
    code, error = run("logout", "notes", "--keychain", "--config", path)
    assert code == 1 and error["code"] == "login_busy" and "Nothing was removed" in error["message"]
    first.end()
    assert current_token(path) == "A" and names(run, path) == ["tools_for_A"]
    assert run("logout", "notes", "--keychain", "--config", path)[0] == 0
    assert current_token(path) is None and names(run, path) == "catalog_missing"


def test_login_during_a_logout_is_refused(run, two, monkeypatch, overlapping):
    seen, logout = [], ServiceAuth.logout

    async def slow(self):
        seen.append(await anyio.to_thread.run_sync(lambda: run("login", "notes", *flags(two), "--config", two)))
        await logout(self)

    monkeypatch.setattr(ServiceAuth, "logout", slow)
    assert run("logout", "notes", *flags(two), "--config", two)[0] == 0
    [(code, error)] = seen
    assert code == 1 and error["code"] == "login_busy" and current_token(two) is None


def test_lock_of_a_login_blocks_nothing_else(run, two, overlapping):
    first = Flow(two, "A").start()
    assert Flow(two, "B", "other").start().end()["state"] == "authorized"  # The same URL, but another service.
    assert current_token(two, "other") == "B"
    anyio.run(save_tokens, access(two), "refreshed")  # A running gateway can store tokens, and use the log.
    assert current_token(two) == "refreshed"
    assert outcomes(run, two, "login") == ["ok"]
    assert first.end()["state"] == "authorized" and current_token(two) == "A"


def test_lock_is_released_after_a_failure(run, path, upstream):
    upstream.error = "consent_denied"
    assert login(run, path)[1]["code"] == "consent_denied"
    upstream.error = None
    assert login(run, path)[1]["catalog"] == "saved"


def test_lock_works_between_processes_and_ends_with_them(path, state, monkeypatch):
    monkeypatch.setattr(store, "_LOCK_SECONDS", 0.1)
    code = """
import sys, time
from mcp_toolgate.store import login_lock
with login_lock(sys.argv[1], ["notes"]):
    print("locked", flush=True)
    time.sleep(60)
"""
    command = [sys.executable, "-c", code, str(state)]
    with subprocess.Popen(command, env=child_environment(), stdout=subprocess.PIPE, text=True) as child:
        try:
            assert child.stdout.readline() == "locked\n"
            with pytest.raises(ToolgateError) as error, store.login_lock(str(state), ["notes"]):
                pass
            assert error.value.code == "login_busy"
            with store.login_lock(str(state), ["other"]):
                pass
        finally:
            child.kill()
    with store.login_lock(str(state), ["notes"]):
        pass


@pytest.mark.parametrize("problem", ["directory", "file", "symlink"])
def test_unsafe_lock_stops_the_login_and_the_logout(run, path, upstream, state, tmp_path, problem):
    login(run, path)
    [lock] = (state / "logins").iterdir()
    assert lock.stat().st_mode & 0o777 == 0o600 and lock.stat().st_size == 0
    match problem:
        case "directory":
            (state / "logins").chmod(0o750)
        case "file":
            lock.chmod(0o640)
        case "symlink":
            lock.unlink()
            lock.symlink_to(tmp_path / "elsewhere")
    before = upstream.logins
    assert login(run, path)[1]["code"] == "unsafe_storage" and upstream.logins == before
    assert run("logout", "notes", "--keychain", "--config", path)[1]["code"] == "unsafe_storage"
    assert names(run, path) == ["new_name"] and not (tmp_path / "elsewhere").exists()


def test_refused_login_changes_nothing(run, path, upstream, monkeypatch):
    assert run("login", "notes", "--config", path)[1]["code"] == "keychain_refused"
    monkeypatch.setattr(store, "in_foreground", lambda: False)
    assert login(run, path)[1]["code"] == "interactive_required"
    assert names(run, path) == ["old_name"] and upstream.logins == 0


# The local command before a login


@pytest.fixture
def hook(tmp_path):
    """Write an executable that records how it was started."""

    def hook(end: str = "exit 0"):
        script, record = tmp_path / "before login", tmp_path / "record"
        script.write_text(f'#!/bin/sh\necho output-marker\necho output-marker >&2\n{{ echo "$#" "$@"; pwd; env; }} >> '
                          f"'{record}'\n{end}\n")  # fmt: skip
        script.chmod(0o700)
        return script, record

    return hook


def with_hook(tmp_path, state, script, backend="file"):
    return write_config(tmp_path, URL, state, backend=backend, pre_login=str(script))


def test_hook_runs_once_before_the_login(run, tmp_path, state, upstream, hook, monkeypatch):
    monkeypatch.setenv("SECRET_MARKER", "marker")
    script, record = hook()
    path = with_hook(tmp_path, state, script)
    for command in (["validate"], ["status"], ["doctor"], ["tools", "notes"], ["test-policy", "notes", "x"]):
        run(*command, "--config", path)
    assert not record.exists()
    assert run("login", "notes", "--config", path)[0] == 0 and upstream.logins == 1
    count, directory, *environment = record.read_text().splitlines()
    assert (count, directory) == ("1 notes", "/")
    assert {line.partition("=")[0] for line in environment} <= {"PATH", "LC_ALL", "PWD", "OLDPWD", "SHLVL", "_"}


@pytest.mark.parametrize("problem", ["exit", "late", "missing", "mode", "writable", "directory"])
def test_failed_hook_stops_the_login(run, tmp_path, state, upstream, hook, monkeypatch, problem):
    monkeypatch.setattr(auth, "_PRE_LOGIN_SECONDS", 0.5)
    script, record = hook({"exit": "exit 3", "late": "sleep 60"}.get(problem, "exit 0"))
    match problem:
        case "missing":
            script.unlink()
        case "mode":
            script.chmod(0o600)
        case "writable":
            script.chmod(0o722)
        case "directory":
            script.unlink()
            script.mkdir()
    path = with_hook(tmp_path, state, script)
    code, error = run("login", "notes", "--config", path)
    assert code == 1 and error["code"] == "pre_login_failed" and upstream.logins == 0
    assert record.exists() == (problem in ("exit", "late"))
    assert outcomes(run, path, "login") == ["pre_login_failed"]


def test_no_hook_without_a_foreground_or_the_opt_in(run, tmp_path, state, upstream, hook, monkeypatch):
    script, record = hook()
    path = with_hook(tmp_path, state, script, backend="keychain")
    assert run("login", "notes", "--config", path)[1]["code"] == "keychain_refused"
    monkeypatch.setattr(store, "in_foreground", lambda: False)
    assert run("login", "notes", "--keychain", "--config", path)[1]["code"] == "interactive_required"
    assert not record.exists()


def test_hook_path_must_be_absolute(tmp_path, state):
    with pytest.raises(ToolgateError, match="pre_login"):
        config.load(with_hook(tmp_path, state, "relative/command"))


# Logout


def access(path, name="notes") -> ServiceAuth:
    settings = config.load(path)
    directory = f"{settings.gateway.state_dir}/tokens"
    if settings.storage.backend == "keychain":
        tokens = KeychainStore(directory, opted_in=True)
    else:
        tokens = FileStore(directory)
    return ServiceAuth(name, settings.service(name), tokens)


def state_of(path, name="notes") -> str:
    return anyio.run(access(path, name).state)


@pytest.fixture(params=["file", "keychain"])
def two(request, tmp_path, state):
    """Two services with the same URL, a login and names for each, and a client."""
    extra = f'[services.other]\nurl = "{URL}"\nallow = []'
    path = write_config(tmp_path, URL, state, backend=request.param, extra=extra)
    settings = config.load(path)
    for name in ("notes", "other"):
        anyio.run(save_tokens, access(path, name), f"{name}-marker")
        known, binding = cli._catalogs(settings), auth.binding(name, settings.service(name))
        known.publish(binding, known.begin(binding), [f"{name}_tool"])
    cli._client_store(settings).add("agent", ["notes", "other"])
    path.with_suffix(".flags").write_text("--keychain" if request.param == "keychain" else "")
    return path


def flags(path) -> list[str]:
    return path.with_suffix(".flags").read_text().split()


def test_logout_removes_only_one_service(run, two):
    settings = config.load(two)
    key = cli._client_store(settings).bearer("agent", "notes")
    assert state_of(two) == "authorized"
    expected = {"service": "notes", "state": "not_authorized", "revoked_at_provider": False}
    assert run("logout", "notes", *flags(two), "--config", two) == (0, expected)
    assert (state_of(two), state_of(two, "other")) == ("not_authorized", "authorized")
    with pytest.raises(ToolgateError) as error:
        cli._catalogs(settings).load(auth.binding("notes", settings.service("notes")))
    assert error.value.code == "catalog_missing"
    assert cli._catalogs(settings).load(auth.binding("other", settings.service("other")))[1] == ["other_tool"]
    assert cli._client_store(settings).bearer("agent", "notes") == key
    assert run("logout", "notes", *flags(two), "--config", two) == (0, expected)  # Again.
    assert outcomes(run, two, "logout") == ["ok", "ok"]


def test_keychain_logout_needs_the_opt_in_and_a_terminal(run, tmp_path, state, keyring, monkeypatch):
    path = write_config(tmp_path, URL, state, backend="keychain")
    anyio.run(save_tokens, access(path), "a-marker")
    before = dict(keyring.values)
    assert run("logout", "notes", "--config", path)[1]["code"] == "keychain_refused"
    monkeypatch.setattr(store, "in_foreground", lambda: False)
    assert run("logout", "notes", "--keychain", "--config", path)[1]["code"] == "keychain_refused"
    assert keyring.values == before


def test_partial_logout_is_reported(run, two, state, monkeypatch):
    async def fail(self):
        raise ToolgateError("storage_busy")

    with monkeypatch.context() as patch:
        patch.setattr(ServiceAuth, "logout", fail)
        code, error = run("logout", "notes", *flags(two), "--config", two)
    assert code == 1 and error["code"] == "storage_busy" and "login may still be stored" in error["message"]
    assert outcomes(run, two, "logout") == ["storage_busy"] and state_of(two) == "authorized"

    (state / "catalogs").chmod(0o750)
    code, error = run("logout", "notes", *flags(two), "--config", two)
    assert error["code"] == "unsafe_storage" and "Nothing was removed" in error["message"]
    assert state_of(two) == "authorized"


def test_logout_removes_names_of_a_login_that_ran_at_the_same_time(run, two, monkeypatch):
    settings = config.load(two)
    known, binding = cli._catalogs(settings), auth.binding("notes", settings.service("notes"))
    logout = ServiceAuth.logout

    async def slow(self):
        await logout(self)
        known.publish(binding, known.begin(binding), ["late"])

    monkeypatch.setattr(ServiceAuth, "logout", slow)
    assert run("logout", "notes", *flags(two), "--config", two)[0] == 0
    with pytest.raises(ToolgateError):
        known.load(binding)


# Health


UNKNOWN = {"reachable": None, "authenticated": None, "expired": None, "missing_allowed_tools": None}


@pytest.fixture
def services(tmp_path, state, monkeypatch):
    """Several services, each with its own answer. Return the path and a function that sets the answers."""
    ids = ["bad", "slow", "late", "crash", "empty", "offline", "scope", "gone", "old", "open", "damaged"]
    extra = "\n".join(f'[services.{n}]\nurl = "https://{n}.example.com/mcp"\nallow = ["a", "b"]' for n in ids)
    path = write_config(tmp_path, URL, state, extra=extra, allow=["z", "a", "missing", "delete_x"],
                        never_prefixes=["delete_"])  # fmt: skip
    sent = []

    async def list_tools(relay, token, cursor):
        sent.append(token)
        page = lambda names, following=None: types.ListToolsResult(  # noqa: E731
            tools=[types.Tool(name=n, input_schema={"type": "object"}) for n in names], next_cursor=following
        )
        match token.removesuffix("-marker"):
            case "notes":
                return page(["a"], "2") if cursor is None else page(["z", "extra"])
            case "bad":
                raise ToolgateError("token_rejected")
            case "slow":
                await anyio.sleep(60)
            case "late":
                if cursor is None:
                    return page(["a"], "2")
                await anyio.sleep(60)
            case "crash":
                raise RuntimeError("secret-marker")
            case "empty":
                return page([])
            case "offline":
                raise ToolgateError("upstream_unavailable")
            case "scope":
                raise ToolgateError("insufficient_scope")
            case "open":
                return page(["a", "b"])
        raise AssertionError(token)

    async def no_refresh(*args, **kwargs):
        raise AssertionError("status refreshed a token")

    monkeypatch.setattr(proxy.Relay, "list_tools", list_tools)
    monkeypatch.setattr(ServiceAuth, "access_token", no_refresh)
    monkeypatch.setattr(cli, "_HEALTH_SECONDS", 0.3)
    for name in ("notes", "bad", "slow", "late", "crash", "empty", "offline", "scope"):
        anyio.run(save_tokens, access(path, name), f"{name}-marker")
    anyio.run(save_tokens, access(path, "old"), "old-marker", -60)
    anyio.run(save_tokens, access(path, "open"), "open-marker", None)
    before = set((state / "tokens").iterdir())
    anyio.run(save_tokens, access(path, "damaged"), "damaged-marker")
    [record] = set((state / "tokens").iterdir()) - before
    record.write_bytes(b"TG1Pdamaged")
    return path, sent


def test_health_of_each_service(run, services):
    path, sent = services
    started = time.monotonic()
    code, result = run("status", "--config", path)
    assert code == 0 and time.monotonic() - started < 5
    known = {"reachable": True, "authenticated": True, "expired": False}
    assert result["health"] == {
        "notes": known | {"missing_allowed_tools": ["missing"], "reason": "ok"},  # Not `delete_x`, which is blocked.
        "bad": UNKNOWN | {"reachable": True, "authenticated": False, "expired": False, "reason": "token_rejected"},
        "slow": UNKNOWN | {"expired": False, "reason": "timeout"},
        "late": known | {"missing_allowed_tools": None, "reason": "timeout"},  # An incomplete list proves nothing.
        "crash": UNKNOWN | {"expired": False, "reason": "internal_error"},
        "empty": known | {"missing_allowed_tools": ["a", "b"], "reason": "ok"},
        "offline": UNKNOWN | {"reachable": False, "expired": False, "reason": "upstream_unavailable"},
        "scope": UNKNOWN | {"reachable": True, "expired": False, "reason": "insufficient_scope"},
        "gone": UNKNOWN | {"reason": "login_required"},
        "old": UNKNOWN | {"expired": True, "reason": "token_expired"},
        "open": known | {"expired": None, "missing_allowed_tools": [], "reason": "ok"},
        "damaged": UNKNOWN | {"reason": "storage_tampered"},
    }
    assert result["services"]["old"] == "authorized"  # It can still be refreshed.
    assert result["services"]["gone"] == "not_authorized" and result["services"]["damaged"] == "unknown"
    assert "old-marker" not in sent
    code, reply = run("doctor", "--config", path)
    assert code == 1 and reply["checks"]["logins"]["code"] == "storage_tampered"


def test_health_never_opens_the_keychain(run, path, keyring, monkeypatch):
    monkeypatch.setattr(store, "_load_keyring", lambda: pytest.fail("status opened the keychain"))
    now = store.time.time()
    monkeypatch.setattr(store.time, "time", lambda: now + 60)
    [health] = run("status", "--config", path)[1]["health"].values()
    assert 60 <= health.pop("snapshot_age_seconds") <= 65
    assert health == UNKNOWN | {"reason": "needs_foreground"}
    catalogs(path)[0].remove(catalogs(path)[1])
    [health] = run("status", "--config", path)[1]["health"].values()
    assert health["snapshot_age_seconds"] is None


def test_environment_of_the_hook_is_fixed(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(process, "exit_code", lambda argv, environment, seconds: seen.append(environment) or 0)
    script = tmp_path / "x"
    script.touch(0o700)
    auth.run_pre_login(str(script), "notes")
    assert seen == [{"PATH": process.SYSTEM_PATH, "LC_ALL": "C"}] and "HOME" in os.environ
