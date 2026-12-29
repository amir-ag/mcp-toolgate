"""The command line. Every command can print one JSON object, and no output contains a secret, URL or raw error."""

import argparse
import json
import os
import re
import socket
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NoReturn

import anyio

from mcp_toolgate import __version__, audit, auth, config, proxy, store
from mcp_toolgate.config import Config, Service
from mcp_toolgate.errors import ToolgateError

_USAGE_CODES = {
    "usage", "config_missing", "config_permissions", "config_invalid", "unknown_service", "arguments_not_json",
}  # fmt: skip
_MAX_PAGES = 100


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
    service = settings.service(args.service)
    if not store.in_foreground():
        raise ToolgateError("interactive_required")
    access = auth.ServiceAuth(args.service, service, _token_store(settings, keychain=args.keychain))
    log = audit.Audit(settings.gateway.state_dir)
    outcome = "interrupted"
    result: dict[str, Any] = {"service": args.service, "state": "authorized"}

    async def login() -> None:
        nonlocal outcome
        await access.login(auth.open_browser)
        outcome = "ok"
        if settings.storage.backend == "keychain":  # `tools` can't open the keychain later.
            result["catalog"] = await _save_catalog(settings, args.service, access)

    try:
        anyio.run(login)
    except ToolgateError as exc:
        outcome = exc.code
        raise
    finally:
        log.record("login", outcome, service=args.service)
    return result


async def _tool_names(service: Service, access: auth.ServiceAuth) -> list[str]:
    """Ask the service for the names of all its tools."""
    relay = proxy.Relay(service.url)
    names: list[str] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        page = await access.with_token(lambda token: relay.list_tools(token, cursor), repeat_read=True)
        names += [tool.name for tool in page.tools]
        cursor = page.next_cursor
        if cursor is None:
            return names
    raise ToolgateError("upstream_rejected")


async def _save_catalog(settings: Config, name: str, access: auth.ServiceAuth) -> str:
    """Store the tool names after a login. The login stays valid if this fails, but older names are removed."""
    service = settings.service(name)
    names, outcome = None, "saved"
    try:
        names = await _tool_names(service, access)
    except ToolgateError as exc:
        outcome = exc.code
    try:
        _catalogs(settings).save(auth.binding(name, service), names)
    except ToolgateError as exc:
        outcome = exc.code
    return outcome


def _validate(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    return {
        "backend": settings.storage.backend,
        "services": {
            name: {
                "allow": service.allow,
                "never": service.never,
                "blocked_by_overlap": sorted(set(service.allow) & set(service.never)),
                "constrained": sorted(service.constraints),
                "register_redirect_uri": auth.registered_redirect_uri(service),
            }
            for name, service in settings.services.items()
        },
    }


def _token_states(settings: Config) -> dict[str, str]:
    """Return the login state of each service from storage. Unattended commands never open the keychain."""
    if settings.storage.backend == "keychain":
        return dict.fromkeys(settings.services, "needs_foreground")
    tokens = _token_store(settings)

    async def read() -> dict[str, str]:
        return {
            name: await auth.ServiceAuth(name, service, tokens).state() for name, service in settings.services.items()
        }

    return anyio.run(read)


def _is_listening(settings: Config) -> bool:
    try:
        with socket.create_connection((proxy.HOST, settings.gateway.port), timeout=2):
            return True
    except OSError:
        return False


def _status(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    return {
        "gateway_listening": _is_listening(settings),
        "services": _token_states(settings),
        "clients": _client_store(settings).services(),
    }


def _doctor(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    checks: dict[str, dict[str, str]] = {}

    def check(name: str, run: Callable[[], Any], problem: Callable[[Any], str | None]) -> None:
        try:
            hint = problem(run())
            checks[name] = {"status": "warn", "hint": hint} if hint else {"status": "ok"}
        except ToolgateError as exc:
            checks[name] = {"status": "fail", "code": exc.code, "hint": exc.message}

    def logins(states: dict[str, str]) -> str | None:
        missing = sorted(name for name, state in states.items() if state != "authorized")
        if settings.storage.backend == "keychain":
            return "Logins are in the keychain, which only serve --keychain and login --keychain can read."
        return f"A person has to run mcp-toolgate login for: {', '.join(missing)}" if missing else None

    def clients(known: dict[str, list[str]]) -> str | None:
        return None if known else "Run mcp-toolgate client add."

    check("clients", _client_store(settings).services, clients)
    check("logins", lambda: _token_states(settings), logins)
    check("audit", lambda: audit.read(settings.gateway.state_dir, 1), lambda _: None)
    check("gateway", lambda: _is_listening(settings), lambda on: None if on else "Run mcp-toolgate serve.")
    return {"healthy": all(entry["status"] != "fail" for entry in checks.values()), "checks": checks}


def _tools(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    service = settings.service(args.service)
    source: dict[str, Any] = {"source": "live"}
    if settings.storage.backend == "keychain":
        captured_at, names = _catalogs(settings).load(auth.binding(args.service, service))
        age = max(0, int(time.time()) - captured_at)
        source = {"source": "login_snapshot", "captured_at": captured_at, "age_seconds": age}
    else:
        names = anyio.run(_tool_names, service, auth.ServiceAuth(args.service, service, _token_store(settings)))
    found = {name: service.policy.decide(name) for name in names}
    return {
        "service": args.service,
        **source,
        "tools": [{"name": name, "allowed": d.allowed, "reason": d.reason} for name, d in found.items()],
        "configured_but_missing": sorted(set(service.allow) - set(found)),
    }


def _test_policy(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    service = settings.service(args.service)
    try:
        arguments = json.loads(sys.stdin.read() if args.arguments == "-" else args.arguments)
    except (ValueError, RecursionError):
        arguments = None
    if not isinstance(arguments, dict):
        raise ToolgateError("arguments_not_json")
    listed, called = service.policy.decide(args.tool), service.policy.decide(args.tool, arguments)
    return {"service": args.service, "listed": listed.allowed, "allowed": called.allowed, "reason": called.reason}


def _client_add(settings: Config, args: argparse.Namespace) -> dict[str, Any]:
    for service in args.service:
        settings.service(service)
    _client_store(settings).add(args.client, args.service, replace=args.replace)
    return {"client": args.client, "services": sorted(set(args.service)), "key_ref": f"clients/{args.client}"}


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

    def add(name: str, run: Callable[..., Any], text: str, parent: Any = commands) -> argparse.ArgumentParser:
        command = parent.add_parser(name, parents=[common], help=text, description=text)
        command.set_defaults(run=run, name=name)
        return command

    keychain = "allow access to the keychain from this foreground terminal"
    serve = add("serve", _serve, "run the gateway in the foreground")
    serve.add_argument("--keychain", action="store_true", help=keychain)
    bridge = add("stdio", _stdio, "bridge one service to stdin and stdout")
    bridge.add_argument("service")
    bridge.add_argument("--client", type=_client_id, required=True)
    login = add("login", _login, "log a person in to one service in the browser")
    login.add_argument("service")
    login.add_argument("--keychain", action="store_true", help=keychain)
    add("validate", _validate, "check the configuration file")
    add("doctor", _doctor, "check storage, clients, logins and the gateway")
    add("status", _status, "show logins, clients and whether the gateway listens")
    add("tools", _tools, "list a service's tools with the policy decision").add_argument("service")
    test = add("test-policy", _test_policy, "decide about a call without making it")
    test.add_argument("service")
    test.add_argument("tool")
    test.add_argument("--arguments", default="{}", help="a JSON object, or - to read it from stdin")
    client = commands.add_parser("client", help="manage local clients").add_subparsers(dest="action", required=True)
    new = add("add", _client_add, "create a local client and its key", client)
    new.set_defaults(name="client add")
    new.add_argument("client", type=_client_id)
    new.add_argument("--service", action="append", required=True, help="repeat for several services")
    new.add_argument("--replace", action="store_true", help="rotate the key and replace the services")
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
        result = args.run(config.load(args.config), args)
        if result is None:
            return 0
        healthy = result.get("healthy", True)
        _report(args, result, ok=healthy)
        return 0 if healthy else 1
    except ToolgateError as exc:
        return _fail(exc, command, as_json=as_json)
    except KeyboardInterrupt:
        return 130
    except Exception:  # Its message could contain a secret.
        return _fail(ToolgateError("internal_error"), command, as_json=as_json)


if __name__ == "__main__":
    sys.exit(main())
