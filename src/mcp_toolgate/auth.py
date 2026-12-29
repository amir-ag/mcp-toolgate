"""One shared OAuth login per service. The SDK does discovery, registration, PKCE, state, exchange and refresh."""

import os
import threading
import webbrowser
from collections.abc import Awaitable, Callable
from typing import Any

import anyio
import httpx2
from mcp.client.oauth import (
    AuthorizationFailedError,
    AuthorizationRequiredError,
    OAuthApp,
    OAuthUnavailableError,
    PreRegistrationRequiredError,
    RegisteredClient,
    ServerSettings,
    Tokens,
    authorize_in_browser,
    issuer_hash,
)

from mcp_toolgate import permissions, process
from mcp_toolgate.config import Service
from mcp_toolgate.errors import ToolgateError, causes
from mcp_toolgate.store import OAuthRecords, ReadOnlyRecords, TokenStore

_OWNER = "owner"  # All local clients of a service share this login.
_BROWSER_START_SECONDS = 5
_PRE_LOGIN_SECONDS = 10

OpenUrl = Callable[[str], Awaitable[object]]


async def open_browser(url: str) -> None:
    """Open a local start page that redirects to the authorization server. Print nothing."""
    opened: list[bool] = []

    def run() -> None:
        try:
            opened.append(webbrowser.open(url))
        except Exception:
            opened.append(False)

    threading.Thread(target=run, daemon=True).start()  # Some browsers block until they are closed.
    with anyio.move_on_after(_BROWSER_START_SECONDS):
        while not opened:
            await anyio.sleep(0.05)
    if opened == [False]:
        raise ToolgateError("browser_unavailable")


def run_pre_login(path: str, service: str) -> None:
    """Run the person's own command once before a login, with the service ID as its only argument."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            safe = permissions.only_owner_can_write(fd)
        finally:
            os.close(fd)
    except OSError:
        safe = False
    environment = {"PATH": process.SYSTEM_PATH, "LC_ALL": "C"}
    if not safe or process.exit_code([path, service], environment, _PRE_LOGIN_SECONDS) != 0:
        raise ToolgateError("pre_login_failed")


def _redirect_uri(service: Service, path: str = "{issuer_hash}") -> str:
    return f"http://127.0.0.1:{service.oauth.redirect_port or 0}/{path}/callback"


def registered_redirect_uri(service: Service) -> str | None:
    """Return the redirect URI to register for a pre-registered client. Port 0 means that any port is used."""
    oauth = service.oauth
    return _redirect_uri(service, issuer_hash(oauth.issuer)) if oauth.client_id and oauth.issuer else None


def _settings(service: Service) -> ServerSettings:
    oauth, redirect_uri = service.oauth, _redirect_uri(service)
    if oauth.client_id and oauth.issuer:
        client = RegisteredClient(issuer=oauth.issuer, client_id=oauth.client_id, token_endpoint_auth_method="none")
        return ServerSettings(client=client, scopes=service.scopes, redirect_uri=redirect_uri)
    return ServerSettings(
        client_registration="dynamic", issuer=oauth.issuer, scopes=service.scopes, redirect_uri=redirect_uri
    )


def binding(name: str, service: Service) -> list[Any]:
    """Return what a login belongs to. After a change, the old records are unreachable and need a new consent."""
    oauth = service.oauth
    scopes = None if service.scopes is None else sorted(service.scopes)
    return [name, service.url, oauth.issuer, oauth.client_id, oauth.redirect_port, scopes]


class ServiceAuth:
    """Provides access tokens without ever asking a person. Only `login` can open a browser."""

    def __init__(self, name: str, service: Service, store: TokenStore, *, read_only: bool = False) -> None:
        records = ReadOnlyRecords if read_only else OAuthRecords
        app = OAuthApp(
            "MCP Toolgate",
            store=records(store, binding(name, service)),
            server_settings={service.url: _settings(service)},
            http_client_factory=lambda: httpx2.AsyncClient(trust_env=False),
        )
        self._user = app.auth(service.url, user_id=_OWNER)
        self._lock = anyio.Lock()
        self._rejected: str | None = None

    async def access_token(self) -> str:
        """Return a valid token. Concurrent callers share one refresh."""
        async with self._lock:
            try:
                return await self._user.get_access_token(rejected_token=self._rejected)
            except Exception as exc:
                raise _convert(exc) from None

    async def with_token[T](self, send: Callable[[str], Awaitable[T]], *, repeat_read: bool = False) -> T:
        """Send one operation. If the service rejects the token, the next operation gets a new one.

        `repeat_read` repeats this operation once with the new token. Never set it for a tool call.
        """
        token = await self.access_token()
        try:
            return await send(token)
        except ToolgateError as exc:
            if exc.code != "token_rejected":
                raise
            self._rejected = token
            if not repeat_read:
                raise
        return await self.with_token(send)

    async def state(self) -> str:
        """Return `authorized`, `expired` or `not_authorized` from storage alone."""
        try:
            return (await self._user.status()).state
        except Exception as exc:
            raise _convert(exc) from None

    async def stored_tokens(self) -> Tokens | None:
        """Return the stored tokens as they are, without a refresh."""
        try:
            return await self._user.get_tokens()
        except Exception as exc:
            raise _convert(exc) from None

    async def logout(self) -> None:
        """Delete the tokens of this service from storage. The authorization server is not asked to revoke them."""
        try:
            await self._user.delete_tokens(revoke=False)
        except Exception as exc:
            raise _convert(exc) from None

    async def login(self, open_url: OpenUrl, *, timeout: float = 300) -> None:
        try:
            await authorize_in_browser(self._user, open_url=open_url, timeout=timeout)
        except Exception as exc:
            raise _convert(exc) from None


def _convert(error: Exception) -> ToolgateError:
    for cause in causes(error):
        match cause:
            case ToolgateError():
                return cause
            case AuthorizationFailedError(reason="access_denied"):
                return ToolgateError("consent_denied")
            case AuthorizationFailedError(reason="expired"):
                return ToolgateError("login_timeout")
            case AuthorizationFailedError():
                return ToolgateError("login_failed")
            case AuthorizationRequiredError(reason="insufficient_scope"):
                return ToolgateError("insufficient_scope")
            case AuthorizationRequiredError():
                return ToolgateError("login_required")
            case PreRegistrationRequiredError():
                return ToolgateError("preregistration_required")
            case OAuthUnavailableError() if cause.__cause__ is None:
                return ToolgateError("auth_unavailable")
    unavailable = any(isinstance(cause, OAuthUnavailableError) for cause in causes(error))
    return ToolgateError("auth_unavailable" if unavailable else "auth_failed")
