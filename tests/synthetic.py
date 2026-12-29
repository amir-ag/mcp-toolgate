"""A synthetic service: an SDK MCP server and a small OAuth authorization server on one ephemeral origin."""

import asyncio
import base64
import hashlib
import json
import secrets
import socket
import time
from collections import Counter
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager, suppress
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2
import uvicorn
from mcp import types
from mcp.server import Server
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route

OBJECT = {"type": "object"}
READ_SCHEMA = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}
PAGE_SIZE = 2


@asynccontextmanager
async def running(server: uvicorn.Server, listener: socket.socket) -> AsyncGenerator[None]:
    task = asyncio.create_task(server.serve(sockets=[listener]))
    while not server.started:
        if task.done():
            task.result()
            raise RuntimeError("the server stopped during startup")
        await asyncio.sleep(0.01)
    try:
        yield
    finally:
        server.should_exit = True
        await task


class Upstream:
    """Counts everything that reaches the service. The attributes below change its behavior."""

    def __init__(self) -> None:
        self.tools = ["read_note", "delete_note", "search_notes", "update_note", "broken_tool"]
        self.calls: Counter[str] = Counter()  # Tool handlers that ran.
        self.posts: Counter[str] = Counter()  # JSON-RPC methods that arrived with a valid token.
        self.seen: Counter[str] = Counter()  # OAuth requests.
        self.headers: list[dict[str, str]] = []
        self.arguments: list[dict] = []
        self.secrets: set[str] = set()  # Every code, token, state and verifier that existed.
        self.lifetime = 3600
        self.refuse_refresh = False
        # What happens to the next tools/call: "401", "scope", "redirect", "drop" or "input".
        self.fault: str | None = None
        self._ask_for_input = False
        self.offline = False  # Answer everything on the MCP endpoint with 503.
        self.hang_on: str | None = None  # A JSON-RPC method that gets no answer until the service stops.
        self._stopping = asyncio.Event()
        self.preregistered: str | None = None
        self._clients: dict[str, list[str]] = {}
        self._codes: dict[str, dict[str, str]] = {}
        self._access: dict[str, float] = {}
        self._refresh: set[str] = set()

    @asynccontextmanager
    async def run(self) -> AsyncGenerator[None]:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            self.origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
            self.url = f"{self.origin}/mcp"
            server = Server("synthetic", on_list_tools=self._list, on_call_tool=self._call)
            mcp = server.streamable_http_app(json_response=True, stateless_http=True)

            @asynccontextmanager
            async def lifespan(_):
                async with server.session_manager.run():
                    yield

            routes = [
                Route("/.well-known/oauth-protected-resource/mcp", self._resource),
                Route("/.well-known/oauth-authorization-server", self._metadata),
                Route("/register", self._register, methods=["POST"]),
                Route("/authorize", self._authorize),
                Route("/token", self._token, methods=["POST"]),
                Mount("/", self._protected(mcp)),
            ]
            app = Starlette(routes=routes, lifespan=lifespan)
            config = uvicorn.Config(app, log_config=None, access_log=False, ws="none")
            async with running(uvicorn.Server(config), listener):
                try:
                    yield
                finally:
                    self._stopping.set()

    def revoke_access_tokens(self) -> None:
        self._access.clear()

    # MCP

    async def _list(self, ctx, params) -> types.ListToolsResult:
        start = int(params.cursor) if params and params.cursor else 0
        end = start + PAGE_SIZE
        tools = [types.Tool(name=n, description=f"About {n}", input_schema=READ_SCHEMA) for n in self.tools[start:end]]
        return types.ListToolsResult(tools=tools, next_cursor=str(end) if end < len(self.tools) else None)

    async def _call(self, ctx, params) -> types.CallToolResult | types.InputRequiredResult:
        self.calls[params.name] += 1
        self.arguments.append(params.arguments)
        if self._ask_for_input:
            self._ask_for_input = False
            return types.InputRequiredResult(request_state="more")
        text = types.TextContent(type="text", text=f"{params.name} done")
        return types.CallToolResult(content=[text], is_error=params.name == "broken_tool")

    def _protected(self, app):
        async def guarded(scope, receive, send):
            request = Request(scope, receive)
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
            if self.offline:
                return await Response(status_code=503)(scope, receive, send)
            unauthorized = Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
            if time.time() >= self._access.get(token, 0):
                return await unauthorized(scope, receive, send)
            body = await request.body()
            method = json.loads(body).get("method", "") if body else request.method
            self.posts[method] += 1
            self.headers.append(dict(request.headers))
            if method == self.hang_on:
                await self._stopping.wait()
                return await unauthorized(scope, receive, send)
            if method == "tools/call" and (fault := self.fault):
                self.fault = None
                if fault == "401":
                    return await unauthorized(scope, receive, send)
                if fault == "scope":
                    challenge = {"WWW-Authenticate": 'Bearer error="insufficient_scope", scope="notes.write"'}
                    return await Response(status_code=403, headers=challenge)(scope, receive, send)
                if fault == "redirect":
                    return await RedirectResponse(f"{self.url}?again", 307)(scope, receive, send)
                self._ask_for_input = fault == "input"
            else:
                fault = None

            sent = False

            async def replay():
                nonlocal sent
                if sent:
                    return await receive()
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}

            async def drop(message):
                raise ConnectionError("the response is lost after the tool ran")

            await app(scope, replay, drop if fault == "drop" else send)

        return guarded

    # OAuth

    async def _resource(self, request) -> Response:
        return JSONResponse({"resource": self.url, "authorization_servers": [self.origin]})

    async def _metadata(self, request) -> Response:
        return JSONResponse(
            {
                "issuer": self.origin,
                "authorization_endpoint": f"{self.origin}/authorize",
                "token_endpoint": f"{self.origin}/token",
                "registration_endpoint": f"{self.origin}/register",
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "authorization_response_iss_parameter_supported": True,
            }
        )

    async def _register(self, request) -> Response:
        self.seen["register"] += 1
        client_id = f"dynamic-{self.seen['register']}"
        self._clients[client_id] = (await request.json())["redirect_uris"]
        return JSONResponse({"client_id": client_id, "token_endpoint_auth_method": "none"}, 201)

    async def _authorize(self, request) -> Response:
        """The consent page, which `Browser` answers like a person would."""
        self.seen["authorize"] += 1
        query = request.query_params
        if query["client_id"] != self.preregistered:
            assert query["redirect_uri"] in self._clients[query["client_id"]]
        assert query["code_challenge_method"] == "S256" and query["resource"] == self.url
        code = self._secret()
        self.secrets.add(query["state"])
        self._codes[code] = {name: query[name] for name in ("client_id", "redirect_uri", "code_challenge")}
        params = {"code": code, "state": query["state"], "iss": self.origin}
        return RedirectResponse(f"{query['redirect_uri']}?{urlencode(params)}", 302)

    async def _token(self, request) -> Response:
        form = {name: values[0] for name, values in parse_qs((await request.body()).decode()).items()}
        self.seen[form["grant_type"]] += 1
        if form["grant_type"] == "authorization_code":
            grant = self._codes.pop(form["code"], None)
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            self.secrets.add(form["code_verifier"])
            proof = {name: form[name] for name in ("client_id", "redirect_uri")} | {"code_challenge": challenge}
            if grant != proof:
                return JSONResponse({"error": "invalid_grant"}, 400)
        else:
            await asyncio.sleep(0.05)  # Leave time for a second refresh, which would be a bug.
            if self.refuse_refresh or form["refresh_token"] not in self._refresh:
                return JSONResponse({"error": "invalid_grant"}, 400)
            self._refresh.remove(form["refresh_token"])  # A refresh token works once.
        access, refresh = self._secret(), self._secret()
        self._access[access] = time.time() + self.lifetime
        self._refresh.add(refresh)
        return JSONResponse(
            {"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": self.lifetime}
        )

    def _secret(self) -> str:
        secret = secrets.token_urlsafe(32)
        self.secrets.add(secret)
        return secret


@asynccontextmanager
async def listener_that(answer: bytes | None) -> AsyncGenerator[tuple[int, list[bytes]]]:
    """Run an unrelated listener. It answers every request with these bytes, or never. Yield its port and requests."""
    seen: list[bytes] = []
    stopping = asyncio.Event()

    async def handle(reader, writer) -> None:
        seen.append(await reader.readuntil(b"\r\n\r\n"))
        if answer is None:
            await stopping.wait()
        else:
            writer.write(answer)
            with suppress(ConnectionError):  # The other side can stop reading a long answer.
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], seen
    finally:
        stopping.set()
        server.close()


class Browser:
    """An injected opener that follows the login's redirects over HTTP, and can misbehave at the callback."""

    def __init__(self, upstream: Upstream, *, consent: bool = True, state: str | None = None) -> None:
        self.opened: list[str] = []
        self._upstream = upstream
        self._consent = consent
        self._state = state

    async def __call__(self, url: str) -> None:
        self.opened.append(url)
        async with httpx2.AsyncClient(trust_env=False) as http:
            page = (await http.get(url)).headers["location"]
            assert page.startswith(f"{self._upstream.origin}/authorize?")
            callback = (await http.get(page)).headers["location"]
            query = {name: values[0] for name, values in parse_qs(urlsplit(callback).query).items()}
            if not self._consent:
                del query["code"]
                query["error"] = "access_denied"
            if self._state:
                query["state"] = self._state
            await http.get(f"{callback.partition('?')[0]}?{urlencode(query)}")  # A valid callback cancels this task.
