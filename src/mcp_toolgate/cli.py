"""The command line. Every command can print one JSON object, and no output contains a secret, URL or raw error."""

import argparse
import json
import os
import re
import shlex
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from functools import partial
from importlib import resources
from pathlib import Path
from typing import Any, NoReturn

import anyio
from mcp import types

from mcp_toolgate import __version__, audit, auth, config, permissions, proxy, service, store
from mcp_toolgate.config import Config, Service
from mcp_toolgate.errors import Interrupted, ToolgateError

_USAGE_CODES = {
    "usage", "config_missing", "config_permissions", "config_invalid", "config_exists", "unknown_service",
    "arguments_not_json",
}  # fmt: skip
_MAX_PAGES = 100
_HEALTH_SECONDS = 10  # For all pages of one service.
_TEMPLATES = ("notion-readonly", "github-readonly", "gmail-read-draft")
_DRAFTS = re.compile(r"^.*\n# With --allow-drafts: ", re.MULTILINE)  # The default line and the start of the other one.
_COMMAND_CLIENTS = {"claude": "claude", "claude-code": "claude", "codex": "codex"}
_JSON_CLIENTS = {"cursor", "windsurf", "antigravity"}


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # `message` quotes the arguments.
        raise ToolgateError("usage")


def _client_store(settings: Config) -> store.Clients:
    return store.Clients(store.FileStore(os.path.join(settings.gateway.state_dir, "clients"), _key(settings)))


def _token_store(settings: Config, *, keychain: bool = False) -> store.TokenStore:
    directory = os.path.join(settings.gateway.state_dir, "tokens")
    if settings.storage.backend == "keychain":
        return store.KeychainStore(directory, opted_in=keychain)
    return store.FileStore(directory, _key(settings))


def _catalogs(settings: Config) -> store.Catalogs:
    return store.Catalogs(store.FileStore(os.path.join(settings.gateway.state_dir, "catalogs"), _key(settings)))


def _key(settings: Config) -> bytes | None:
    return store.load_key(settings.storage.key_file) if settings.storage.key_file else None


def _print(value: dict[str, Any]) -> None:
    print(json.dumps(value), flush=True)


def _serve(settings: Config, args: argparse.Namespace) -> None:
    tokens = _token_store(settings, keychain=args.keychain)
    clients = _client_store(settings)
    clients.services()  # Fail now if the storage is unsafe.
    log = audit.Audit(settings.gateway.state_dir)
    with proxy.bind(settings.gateway.port) as listener:
        app = proxy.create_app(settings, tokens, clients, log, settings.gateway.port)
        _report(args, {"listening": f"{proxy.HOST}:{settings.gateway.port}", "services": sorted(settings.services)})
        anyio.run(lambda: proxy.create_server(app).serve(sockets=[listener]))


def _stdio(settings: Config, args: argparse.Namespace) -> None:
    from mcp_toolgate.stdio import run_bridge

    anyio.run(run_bridge, settings, _client_store(settings), args.client, args.service)


def _login(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    target = settings.service(args.service)
    if not store.in_foreground():
        raise ToolgateError("interactive_required")
    access = auth.ServiceAuth(args.service, target, _token_store(settings, keychain=args.keychain))
    log = audit.Audit(settings.gateway.state_dir)
    outcome = "interrupted"
    result: dict[str, Any] = {"service": args.service, "state": "authorized"}
    marker = None
    binding = auth.binding(args.service, target)

    async def login() -> None:
        nonlocal outcome
        await access.login(auth.open_browser)
        outcome = "ok"
        if marker is not None:
            result["catalog"] = await _save_catalog(settings, args.service, access, marker)

    try:
        with store.login_lock(settings.gateway.state_dir, binding):
            if settings.storage.backend == "keychain":  # `tools` can't open the keychain later.
                marker = _catalogs(settings).begin(binding)  # Before anything can change.
            if target.pre_login:
                auth.run_pre_login(target.pre_login, args.service)
            anyio.run(login)
    except ToolgateError as exc:
        outcome = exc.code
        raise
    finally:
        log.record("login", outcome, service=args.service)
    return result


def _logout(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    target = settings.service(args.service)
    access = auth.ServiceAuth(args.service, target, _token_store(settings, keychain=args.keychain))
    catalogs, binding = _catalogs(settings), auth.binding(args.service, target)
    log = audit.Audit(settings.gateway.state_dir)
    outcome = "interrupted"
    left = "Nothing was removed."
    try:
        with store.login_lock(settings.gateway.state_dir, binding):  # A login could store its tokens after this.
            catalogs.remove(binding)
            left = "The stored tool names were removed, but the login may still be stored. Run logout again."
            anyio.run(access.logout)
            left = "The login was removed, but its tool names may still be stored. Run logout again."
            catalogs.remove(binding)  # An older version doesn't know the lock, and could have stored them.
        outcome = "ok"
    except ToolgateError as exc:
        outcome = exc.code
        raise ToolgateError(exc.code, left) from None
    finally:
        log.record("logout", outcome, service=args.service)
    return {"service": args.service, "state": "not_authorized", "revoked_at_provider": False}


async def _tool_names(fetch: Callable[[str | None], Awaitable[types.ListToolsResult]]) -> list[str]:
    """Collect the names of all tools. `fetch` gets one page."""
    names: list[str] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        page = await fetch(cursor)
        names += [tool.name for tool in page.tools]
        cursor = page.next_cursor
        if cursor is None:
            return names
    raise ToolgateError("upstream_rejected")


async def _current_names(target: Service, access: auth.ServiceAuth) -> list[str]:
    """Ask the service. This can refresh the token."""
    relay = proxy.Relay(target.url)
    return await _tool_names(
        lambda cursor: access.with_token(lambda token: relay.list_tools(token, cursor), repeat_read=True)
    )


async def _save_catalog(settings: Config, name: str, access: auth.ServiceAuth, marker: str) -> str:
    """Store the tool names after a login. The login stays valid if this fails, and there are no names then."""
    target = settings.service(name)
    try:
        names = await _current_names(target, access)
        saved = _catalogs(settings).publish(auth.binding(name, target), marker, names)
    except ToolgateError as exc:
        return exc.code
    return "saved" if saved else "superseded"


def _validate(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    return {
        "backend": settings.storage.backend,
        "services": {
            name: {
                "allow": target.allow,
                "never": target.never,
                "never_prefixes": target.never_prefixes,
                "blocked_by_overlap": sorted(tool for tool in target.allow if not target.policy.decide(tool).allowed),
                "constrained": sorted(target.constraints),
                "register_redirect_uri": auth.registered_redirect_uri(target),
            }
            for name, target in settings.services.items()
        },
    }


async def _login_states(settings: Config, tokens: store.TokenStore) -> dict[str, str | ToolgateError]:
    states: dict[str, str | ToolgateError] = {}
    for name, target in settings.services.items():
        try:
            states[name] = await auth.ServiceAuth(name, target, tokens).state()
        except ToolgateError as exc:
            states[name] = exc
    return states


def _token_states(settings: Config) -> dict[str, str | ToolgateError]:
    """Return the login state of each service from storage. Unattended commands never open the keychain."""
    if settings.storage.backend == "keychain":
        return dict.fromkeys(settings.services, "needs_foreground")
    return anyio.run(_login_states, settings, _token_store(settings))


def _gateway_ready(settings: Config, seconds: float = 2) -> bool:
    return anyio.run(partial(proxy.is_gateway, settings.gateway.port, seconds=seconds))


async def _probe(target: Service, access: auth.ServiceAuth, state: str, found: dict[str, Any]) -> None:
    """Fill in what one service answers to the stored token. This never refreshes the token."""
    stored = await access.stored_tokens()
    if stored and stored.expires_at is not None:
        found["expired"] = stored.expired
    if stored is None or state != "authorized":
        raise ToolgateError("login_required")
    if stored.expired:
        found["reason"] = "token_expired"
        return
    relay = proxy.Relay(target.url)

    async def fetch(cursor: str | None) -> types.ListToolsResult:
        page = await relay.list_tools(stored.access_token, cursor)
        found.update(reachable=True, authenticated=True)
        return page

    names = await _tool_names(fetch)
    usable = {tool for tool in target.allow if target.policy.decide(tool).allowed}
    found.update(missing_allowed_tools=sorted(usable - set(names)), reason="ok")


def _health(settings: Config) -> tuple[dict[str, str], dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Return the login state of each service, what it answers, and the services of each client. `None` means unknown.

    What all services share is read first, with its own deadline. Without it, the command fails.
    Then all services are asked at the same time. The deadline of each one also covers reading its login from storage.
    """
    states = dict.fromkeys(settings.services, "unknown")
    health: dict[str, dict[str, Any]] = {
        name: dict.fromkeys(("reachable", "authenticated", "expired", "missing_allowed_tools", "reason"))
        for name in settings.services
    }

    async def check(name: str, target: Service, tokens: store.TokenStore) -> None:
        found = health[name]
        try:
            with anyio.move_on_after(_HEALTH_SECONDS) as deadline:
                access = auth.ServiceAuth(name, target, tokens, read_only=True)
                states[name] = await access.state()
                await _probe(target, access, states[name], found)
            if deadline.cancelled_caught:
                found["reason"] = "timeout"
        except ToolgateError as exc:
            found["reason"] = exc.code
            if exc.code in ("token_rejected", "insufficient_scope", "upstream_rejected"):
                found["reachable"] = True  # It answered.
            elif exc.code == "upstream_unavailable" and found["reachable"] is None:
                found["reachable"] = False
            if exc.code == "token_rejected":
                found["authenticated"] = False
        except Exception:  # Its message could contain a secret, and the other services still count.
            found["reason"] = "internal_error"

    async def check_snapshot(name: str, target: Service, catalogs: store.Catalogs) -> None:
        """Only read how old the stored names are. Nothing opens the keychain."""
        states[name] = "needs_foreground"
        found = health[name]
        found |= {"reason": "needs_foreground", "snapshot_age_seconds": None}
        with anyio.move_on_after(_HEALTH_SECONDS) as deadline, suppress(ToolgateError):
            captured_at, _ = await store.read_only(catalogs.load, auth.binding(name, target))
            found["snapshot_age_seconds"] = max(0, int(time.time()) - captured_at)
        if deadline.cancelled_caught:
            found["reason"] = "timeout"

    async def check_all() -> dict[str, list[str]]:
        store.use_daemon_threads()  # The command has to end at the deadline, also if a read still hangs.
        run: Callable[..., Awaitable[None]]
        source: store.Catalogs | store.TokenStore
        with anyio.move_on_after(_HEALTH_SECONDS) as deadline:  # Each store also reads the key file.
            if settings.storage.backend == "keychain":
                run, source = check_snapshot, await store.read_only(_catalogs, settings)
            else:
                run, source = check, await store.read_only(_token_store, settings)
            clients = await store.read_only(lambda: _client_store(settings).services())
        if deadline.cancelled_caught:
            raise ToolgateError("storage_failed", "Shared storage did not answer in time.")
        async with anyio.create_task_group() as group:
            for name, target in settings.services.items():
                group.start_soon(run, name, target, source)
        return clients

    clients = anyio.run(check_all)
    return states, health, clients


def _status(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    states, health, clients = _health(settings)
    return {
        "gateway_listening": _gateway_ready(settings),
        "services": states,
        "health": health,
        "clients": clients,
    }


def _doctor(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    checks: dict[str, dict[str, str]] = {}

    def check(name: str, run: Callable[[], Any], problem: Callable[[Any], str | None]) -> None:
        try:
            hint = problem(run())
            checks[name] = {"status": "warn", "hint": hint} if hint else {"status": "ok"}
        except ToolgateError as exc:
            checks[name] = {"status": "fail", "code": exc.code, "hint": exc.message}

    def logins(states: dict[str, str | ToolgateError]) -> str | None:
        for state in states.values():
            if isinstance(state, ToolgateError):
                raise state
        missing = sorted(name for name, state in states.items() if state != "authorized")
        if settings.storage.backend == "keychain":
            return "Logins are in the keychain. Only serve, login and logout can open it, each with --keychain."
        return f"A person has to run mcp-toolgate login for: {', '.join(missing)}" if missing else None

    def clients(known: dict[str, list[str]]) -> str | None:
        return None if known else "Run mcp-toolgate client add."

    check("clients", _client_store(settings).services, clients)
    check("logins", lambda: _token_states(settings), logins)
    check("audit", lambda: audit.read(settings.gateway.state_dir, 1), lambda _: None)
    check("gateway", lambda: _gateway_ready(settings), lambda on: None if on else "Run mcp-toolgate serve.")
    return {"healthy": all(entry["status"] != "fail" for entry in checks.values()), "checks": checks}


def _tools(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    target = settings.service(args.service)
    source: dict[str, Any] = {"source": "live"}
    if settings.storage.backend == "keychain":
        captured_at, names = _catalogs(settings).load(auth.binding(args.service, target))
        age = max(0, int(time.time()) - captured_at)
        source = {"source": "login_snapshot", "captured_at": captured_at, "age_seconds": age}
    else:
        names = anyio.run(_current_names, target, auth.ServiceAuth(args.service, target, _token_store(settings)))
    found = {name: target.policy.decide(name) for name in names}
    return {
        "service": args.service,
        **source,
        "tools": [{"name": name, "allowed": d.allowed, "reason": d.reason} for name, d in found.items()],
        "configured_but_missing": sorted(set(target.allow) - set(found)),
    }


def _test_policy(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    policy = settings.service(args.service).policy
    try:
        arguments = json.loads(sys.stdin.read() if args.arguments == "-" else args.arguments)
    except (ValueError, RecursionError):
        arguments = None
    if not isinstance(arguments, dict):
        raise ToolgateError("arguments_not_json")
    listed, called = policy.decide(args.tool), policy.decide(args.tool, arguments)
    return {"service": args.service, "listed": listed.allowed, "allowed": called.allowed, "reason": called.reason}


def _client_add(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    services = sorted(set(args.service))
    for name in services:
        settings.service(name)
    setup = _client_setup(settings, args.client, services, str(args.config))  # Before anything is stored.
    _client_store(settings).add(args.client, args.service, replace=args.replace)
    return {"client": args.client, "services": services, "key_ref": f"clients/{args.client}", **setup}


def _client_setup(settings: Config, client: str, services: list[str], path: str) -> dict[str, Any]:
    """Return how to connect a client and how to check it. The bridge reads the key itself, so it is not shown."""
    command = service.launcher()
    starts = {name: [command, "stdio", name, "--client", client, "--config", path] for name in services}
    verify: dict[str, Any] = {"commands": [shlex.join([command, "status", "--config", path, "--json"])]}
    setup: dict[str, Any]
    if program := _COMMAND_CLIENTS.get(client):
        options = ["--transport", "stdio"] if program == "claude" else []
        setup = {"commands": [shlex.join([program, "mcp", "add", *options, n, "--", *s]) for n, s in starts.items()]}
        verify["commands"] += [shlex.join([program, "mcp", "get", name]) for name in services]
    elif client in _JSON_CLIENTS:
        setup = {"config": {"mcpServers": {name: {"command": s[0], "args": s[1:]} for name, s in starts.items()}}}
    else:
        setup = {"stdio": starts}
    if settings.storage.backend == "keychain":  # `status` never opens it.
        health = "health must be needs_foreground for each service, which is normal with the keychain"
        tools = "Only its tool list and a call that reads show that the login works. The list"
    else:
        health, tools = "health must be ok for each service", "It"
    verify["next"] = (
        f"In status, gateway_listening must be true, {health}, and clients must name this client. "
        f"Then open the tool list in the application. {tools} must not show more than visible_tools."
    )
    policies = {name: settings.service(name) for name in services}
    verify["visible_tools"] = {
        name: sorted(tool for tool in target.allow if target.policy.decide(tool).allowed)
        for name, target in policies.items()
    }
    return {"setup": setup, "verify": verify}


def _init(args: argparse.Namespace) -> dict[str, Any]:
    """Write a new configuration. Nothing is created unless all of it is valid."""
    if args.allow_drafts and args.template != "gmail-read-draft":
        raise ToolgateError("usage")
    text = (resources.files("mcp_toolgate") / "templates" / f"{args.template or 'empty'}.toml").read_text("utf-8")
    if args.allow_drafts:
        text = _DRAFTS.sub("", text)
    if args.service:
        text = re.sub(r"^\[services\..*\]$", f"[services.{args.service}]", text, flags=re.MULTILINE)
    data = text.replace('"SERVICE_URL"', json.dumps(args.url)).encode()
    [(name, target)] = config.parse(data).services.items()
    path = _new_path(args.config)
    _create(path, data)
    return {
        "config": path, "template": args.template, "service": name, "allow": target.allow, "never": target.never,
        "never_prefixes": target.never_prefixes, "scopes": target.scopes,
    }  # fmt: skip


def _new_path(path: Path) -> str:
    """Return the real path of a file to create. Keep its own name, because `_create` must see a symlink there."""
    try:
        path = path.expanduser()
        return str(path.parent.resolve() / path.name)
    except (OSError, ValueError, RuntimeError):
        raise ToolgateError("storage_failed") from None


def _create(path: str, data: bytes) -> None:
    """Write a file that only its owner can use. Never replace one, and leave none behind after a failure."""
    if os.path.lexists(path):
        raise ToolgateError("config_exists")
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    except OSError:
        raise ToolgateError("storage_failed") from None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except FileExistsError:
        raise ToolgateError("config_exists") from None
    except (OSError, ValueError):
        raise ToolgateError("storage_failed") from None
    try:
        with os.fdopen(fd, "wb") as file:
            if not permissions.only_owner_can_write(file.fileno()):  # It can inherit an ACL from its directory.
                raise ToolgateError("config_permissions")
            file.write(data)
    except BaseException as exc:
        os.unlink(path)
        if isinstance(exc, OSError):
            raise ToolgateError("storage_failed") from None
        raise


def _service_install(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    if settings.storage.backend == "keychain":
        raise ToolgateError("service_keychain")
    ready = partial(_gateway_ready, settings)
    return service.install(service.launcher(), str(args.config), ready, dry_run=args.dry_run)


def _service_uninstall(args: argparse.Namespace) -> dict[str, Any]:
    return service.uninstall(dry_run=args.dry_run)


def _service_status(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    return service.status(partial(_gateway_ready, settings), dry_run=args.dry_run)


def _audit(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    return {"events": audit.read(settings.gateway.state_dir, args.limit)}


def _client_id(value: str) -> str:
    if not re.fullmatch(config.ID_PATTERN, value):
        raise ValueError
    return value


def _positive(value: str) -> int:
    if (number := int(value)) < 1:
        raise ValueError
    return number


def parser() -> argparse.ArgumentParser:
    common = _Parser(add_help=False)
    common.add_argument("--config", type=Path, default=config.DEFAULT_PATH, help=f"default: {config.DEFAULT_PATH}")
    common.add_argument("--json", action="store_true", help="print one JSON object, also for errors")
    root = _Parser(prog="mcp-toolgate", description="Give MCP clients access to explicitly allowed tools only.")
    root.add_argument("--version", action="version", version=__version__)
    commands = root.add_subparsers(dest="command", required=True)

    def add(
        name: str, run: Callable[..., Any], text: str, parent: Any = commands, *, group: str = "", loads: bool = True
    ) -> argparse.ArgumentParser:
        """Add a command. `loads` says whether it needs a valid configuration, which it then gets."""
        command = parent.add_parser(name, parents=[common], help=text, description=text)
        command.set_defaults(run=run, name=f"{group} {name}".strip(), loads=loads)
        return command

    keychain = "allow access to the keychain from this foreground terminal"
    init = add("init", _init, "write a new configuration that allows nothing, or what a template lists", loads=False)
    init.add_argument("--url", required=True, help="the MCP endpoint that the service's provider documents")
    init.add_argument("--template", choices=_TEMPLATES, help="start with the read tools of a template")
    init.add_argument("--service", type=_client_id, help="a name for the service")
    init.add_argument("--allow-drafts", action="store_true", help="with gmail-read-draft: also allow creating drafts")
    serve = add("serve", _serve, "run the gateway in the foreground")
    serve.add_argument("--keychain", action="store_true", help=keychain)
    bridge = add("stdio", _stdio, "bridge one service to stdin and stdout")
    bridge.add_argument("service")
    bridge.add_argument("--client", type=_client_id, required=True)
    login = add("login", _login, "log a person in to one service in the browser")
    login.add_argument("service")
    login.add_argument("--keychain", action="store_true", help=keychain)
    logout = add("logout", _logout, "delete the stored login of one service")
    logout.add_argument("service")
    logout.add_argument("--keychain", action="store_true", help=keychain)
    add("validate", _validate, "check the configuration file")
    add("doctor", _doctor, "check storage, clients, logins and the gateway")
    add("status", _status, "show the gateway, clients, logins and what each service answers")
    add("tools", _tools, "list a service's tools with the policy decision").add_argument("service")
    test = add("test-policy", _test_policy, "decide about a call without making it")
    test.add_argument("service")
    test.add_argument("tool")
    test.add_argument("--arguments", default="{}", help="a JSON object, or - to read it from stdin")
    client = commands.add_parser("client", help="manage local clients").add_subparsers(dest="action", required=True)
    new = add("add", _client_add, "create a local client, and show how to connect it", client, group="client")
    new.add_argument("client", type=_client_id)
    new.add_argument("--service", action="append", required=True, help="repeat for several services")
    new.add_argument("--replace", action="store_true", help="rotate the key and replace the services")
    background = commands.add_parser("service", help="run the gateway in the background")
    actions = background.add_subparsers(dest="action", required=True)
    for name, run, text in (
        ("install", _service_install, "install and start the background service"),
        ("uninstall", _service_uninstall, "stop and remove the background service, and keep all data"),
        ("status", _service_status, "show the background service"),
    ):
        command = add(name, run, text, actions, group="service", loads=name != "uninstall")
        command.add_argument("--dry-run", action="store_true", help="show what would happen, and change nothing")
    add("audit", _audit, "show the latest audit events").add_argument("--limit", type=_positive, default=20)
    return root


def _report(args: argparse.Namespace, result: dict[str, Any], *, ok: bool = True) -> None:
    if args.json:
        _print({"ok": ok, "command": args.name, "result": result})
    else:
        print(json.dumps(result, indent=2), flush=True)


def _fail(error: ToolgateError, command: str | None, *, as_json: bool) -> int:
    if as_json:
        _print({"ok": False, "command": command, "error": {"code": error.code, "message": error.message}})
    else:
        print(f"mcp-toolgate: {error.code}: {error.message}", file=sys.stderr)
    return 2 if error.code in _USAGE_CODES else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command. Return 0 for success, 1 for a failure, and 2 for a wrong command line or configuration."""
    audit.silence_logging()
    argv = sys.argv[1:] if argv is None else argv
    command = None
    as_json = "--json" in argv and argv[0] != "stdio"  # The bridge's stdout is only for MCP.
    try:
        args = parser().parse_args(argv)
        command = args.name
        if args.loads:
            args.config = config.locate(args.config)  # Generated commands name the same file.
            result = args.run(config.load(args.config), args)
        else:
            result = args.run(args)
        if result is None:
            return 0
        healthy = result.get("healthy", True)
        _report(args, result, ok=healthy)
        return 0 if healthy else 1
    except ToolgateError as exc:
        return _fail(exc, command, as_json=as_json)
    except KeyboardInterrupt as exc:
        if isinstance(exc, Interrupted):
            _fail(exc.error, command, as_json=as_json)
        return 130
    except Exception:  # Its message could contain a secret.
        return _fail(ToolgateError("internal_error"), command, as_json=as_json)


if __name__ == "__main__":
    sys.exit(main())
