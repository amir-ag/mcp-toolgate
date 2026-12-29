"""The gateway: one loopback HTTP server that checks key, scope and policy before anything reaches a service."""

import re
import socket
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any

import anyio.to_thread
import httpx2
import uvicorn
from mcp import types
from mcp.client import Client
from mcp.client.oauth import AuthorizationRequiredError, BearerAuth
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import ConnectionClosedError, MCPError, RequestTimeoutError
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.middleware import Middleware
from starlette.responses import JSONResponse
from starlette.routing import Mount
from starlette.types import ASGIApp, Receive, Scope, Send

from mcp_toolgate import __version__
from mcp_toolgate.audit import Audit
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.config import ID_PATTERN, Config, Service
from mcp_toolgate.errors import MESSAGES, ToolgateError, causes
from mcp_toolgate.store import Clients, TokenStore

HOST = "127.0.0.1"
_CLIENT_KEY = "mcp_toolgate.client"
_ERROR_KEY = "toolgate"
_CONNECT_SECONDS = 30
_RESPONSE_SECONDS = 300
# A service that answers a call with one of these did not run the tool.
_NOT_RUN = {types.METHOD_NOT_FOUND, types.INVALID_PARAMS, types.HEADER_MISMATCH, types.UNSUPPORTED_PROTOCOL_VERSION}


def service_url(port: int, service: str) -> str:
    return f"http://{HOST}:{port}/services/{service}/mcp"


# Forwarding, which the gateway and the stdio bridge share


class _RedirectRefused(httpx2.RequestError):
    pass


async def _refuse_redirect(response: httpx2.Response) -> None:
    if response.is_redirect:  # The SDK would send the message again to the new location.
        raise _RedirectRefused("Redirect refused", request=response.request)


@dataclass(frozen=True)
class Relay:
    """Sends one operation to one MCP endpoint, at most once, with a fixed token that is never renewed on the way."""

    url: str
    to_gateway: bool = False

    async def list_tools(self, token: str, cursor: str | None) -> types.ListToolsResult:
        async def send(client: Client) -> types.ListToolsResult:
            return await client.list_tools(cursor=cursor)

        return await self._send(token, send, may_run=False)

    async def call_tool(self, token: str, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        async def send(client: Client) -> types.CallToolResult | types.InputRequiredResult:
            # Not `client.call_tool`, which can send the call again.
            return await client.session.call_tool(name, arguments, allow_input_required=True)

        result = await self._send(token, send, may_run=True)
        if isinstance(result, types.InputRequiredResult):
            raise ToolgateError("input_required")
        return result

    async def _send[T](self, token: str, send: Callable[[Client], Awaitable[T]], *, may_run: bool) -> T:
        results: list[T] = []
        sent = False
        try:
            async with self._connect(token) as client:
                sent = may_run
                results.append(await send(client))
        except Exception as exc:
            if not results:  # Otherwise only closing the connection failed.
                raise self._error(exc, sent) from None
        return results[0]

    @asynccontextmanager
    async def _connect(self, token: str) -> AsyncGenerator[Client]:
        async with httpx2.AsyncClient(
            auth=BearerAuth(token),
            event_hooks={"response": [_refuse_redirect]},
            timeout=httpx2.Timeout(_CONNECT_SECONDS, read=_RESPONSE_SECONDS),
            trust_env=False,
        ) as http:
            transport = streamable_http_client(self.url, http_client=http, keep_open_on_network_error=True)
            async with Client(
                transport, mode="auto", cache=None, validate_tool_results=False, read_timeout_seconds=_RESPONSE_SECONDS
            ) as client:
                yield client

    def _error(self, error: Exception, sent: bool) -> ToolgateError:
        found = list(causes(error))
        for cause in found:
            if isinstance(cause, AuthorizationRequiredError):
                if self.to_gateway:
                    return ToolgateError("client_rejected")
                missing = cause.reason == "insufficient_scope"  # A new token would have the same scopes.
                return ToolgateError("insufficient_scope" if missing else "token_rejected")
        for cause in found:
            if isinstance(cause, MCPError) and not isinstance(cause, ConnectionClosedError | RequestTimeoutError):
                code = cause.data.get(_ERROR_KEY) if self.to_gateway and isinstance(cause.data, dict) else None
                if code in MESSAGES:
                    return ToolgateError(code)
                if not sent or cause.code in _NOT_RUN:
                    return ToolgateError("upstream_rejected")
        if sent:
            return ToolgateError("outcome_unknown")
        return ToolgateError("gateway_unavailable" if self.to_gateway else "upstream_unavailable")


def protocol_error(error: ToolgateError) -> MCPError:
    return MCPError(types.INTERNAL_ERROR, error.message, {_ERROR_KEY: error.code})


def tool_error(error: ToolgateError) -> types.CallToolResult:
    """Return an error that the model can read, so that it knows whether it may repeat the call."""
    text = f"{error.code}: {error.message}"
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def tool_server(
    name: str,
    list_tools: Callable[[Any, str | None], Awaitable[types.ListToolsResult]],
    call_tool: Callable[[Any, str, dict[str, Any]], Awaitable[types.CallToolResult]],
) -> Server:
    """Return an SDK server that offers only tools, and reports every failure as a `ToolgateError`."""

    async def on_list(ctx: ServerRequestContext, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        try:
            return await list_tools(ctx.request, params.cursor if params else None)
        except ToolgateError as exc:
            raise protocol_error(exc) from None
        except Exception:
            raise protocol_error(ToolgateError("internal_error")) from None

    async def on_call(ctx: ServerRequestContext, params: types.CallToolRequestParams) -> types.CallToolResult:
        try:
            return await call_tool(ctx.request, params.name, params.arguments or {})
        except ToolgateError as exc:
            return tool_error(exc)
        except Exception:  # The failure could be after the call was sent.
            return tool_error(ToolgateError("outcome_unknown"))

    # Without `get_tool_input_schema`, the SDK would run `on_list` before each call of a modern client.
    return Server(
        name, version=__version__, on_list_tools=on_list, on_call_tool=on_call, get_tool_input_schema=lambda _: None
    )


# The gateway


class ServiceProxy:
    """Applies the policy of one service, and forwards what it allows."""

    def __init__(self, name: str, service: Service, tokens: TokenStore, audit: Audit) -> None:
        self._name = name
        self._policy = service.policy
        self._auth = ServiceAuth(name, service, tokens)
        self._relay = Relay(service.url)
        self._audit = audit
        self.server = tool_server(f"mcp-toolgate-{name}", self._list, self._call)

    async def _list(self, request: Any, cursor: str | None) -> types.ListToolsResult:
        async with self._recorded(request, "list"):
            page = await self._auth.with_token(lambda token: self._relay.list_tools(token, cursor))
            tools = [tool for tool in page.tools if self._policy.decide(tool.name).allowed]
            return types.ListToolsResult(tools=tools, next_cursor=page.next_cursor)

    async def _call(self, request: Any, tool: str, arguments: dict[str, Any]) -> types.CallToolResult:
        configured = tool in self._policy.allow | self._policy.never
        async with self._recorded(request, "call", tool if configured else None) as outcome:
            decision = self._policy.decide(tool, arguments)
            if not decision.allowed:
                raise ToolgateError(decision.reason)
            result = await self._auth.with_token(lambda token: self._relay.call_tool(token, tool, arguments))
            if result.is_error:
                outcome.append("tool_error")
            return result

    @asynccontextmanager
    async def _recorded(self, request: Any, operation: str, tool: str | None = None) -> AsyncGenerator[list[str]]:
        self._audit.check()
        outcome = ["ok"]
        try:
            yield outcome
        except ToolgateError as exc:
            outcome.append(exc.code)
            raise
        except BaseException:
            outcome.append("interrupted")
            raise
        finally:
            client = request.scope[_CLIENT_KEY]
            self._audit.record(operation, outcome[-1], client=client, service=self._name, tool=tool)


class _KeyGuard:
    """Checks the local key and the client's services before any other code sees the request."""

    def __init__(self, app: ASGIApp, clients: Clients, audit: Audit) -> None:
        self._app = app
        self._clients = clients
        self._audit = audit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            return await self._app(scope, receive, send)
        try:
            client, services = await self._authenticate(Headers(scope=scope).getlist("authorization"))
            path = re.fullmatch(rf"/services/({ID_PATTERN})/mcp", scope["path"])
            if path is None or path[1] not in services:
                self._audit.record("authenticate", "scope_denied", client=client)
                raise ToolgateError("scope_denied")
        except ToolgateError as exc:
            return await _refusal(exc)(scope, receive, send)
        await self._app({**scope, _CLIENT_KEY: client}, receive, send)

    async def _authenticate(self, headers: list[str]) -> tuple[str, frozenset[str]]:
        scheme, _, key = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
        found = None
        if scheme.lower() == "bearer":
            found = await anyio.to_thread.run_sync(self._clients.authenticate, key)
        if found is None:
            self._audit.record("authenticate", "client_rejected")
            raise ToolgateError("client_rejected")
        return found


def _refusal(error: ToolgateError) -> JSONResponse:
    status = {"client_rejected": 401, "scope_denied": 403}.get(error.code, 503)
    detail = {"code": types.INVALID_REQUEST, "message": error.message, "data": {_ERROR_KEY: error.code}}
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
    return JSONResponse({"jsonrpc": "2.0", "id": None, "error": detail}, status, headers)


def create_app(config: Config, tokens: TokenStore, clients: Clients, audit: Audit, port: int) -> Starlette:
    security = TransportSecuritySettings(allowed_hosts=[f"{HOST}:{port}"], allowed_origins=[f"http://{HOST}:{port}"])
    servers = {name: ServiceProxy(name, service, tokens, audit).server for name, service in config.services.items()}
    routes = [
        Mount(
            f"/services/{name}",
            server.streamable_http_app(
                streamable_http_path="/mcp", stateless_http=True, json_response=True, transport_security=security
            ),
        )
        for name, server in servers.items()
    ]

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:  # A mounted application's own lifespan does not run.
            for server in servers.values():
                await stack.enter_async_context(server.session_manager.run())
            yield

    return Starlette(routes=routes, lifespan=lifespan, middleware=[Middleware(_KeyGuard, clients=clients, audit=audit)])


def bind(port: int) -> socket.socket:
    """Reserve the port before anything else happens."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, port))
        listener.listen()
    except OSError:
        listener.close()
        raise ToolgateError("port_unavailable") from None
    return listener


def create_server(app: Starlette) -> uvicorn.Server:
    """Return the only HTTP server. Run it with `await server.serve(sockets=[listener])`."""
    return uvicorn.Server(
        uvicorn.Config(
            app,
            access_log=False,
            lifespan="on",
            log_config=None,
            proxy_headers=False,
            server_header=False,
            timeout_graceful_shutdown=5,
            workers=1,
            ws="none",
        )
    )
