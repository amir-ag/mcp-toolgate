"""What happens to a refused or incomplete request, without a network."""

from contextlib import asynccontextmanager

import pytest
from mcp import types
from mcp.client import Client
from mcp.client.oauth import AuthorizationRequiredError
from mcp.server import Server

from conftest import write_config
from mcp_toolgate import config, proxy
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import FileStore

URL = "https://mcp.example.com/mcp"


@pytest.mark.parametrize("sent", [False, True])
@pytest.mark.parametrize("reason", ["insufficient_scope", "token_rejected"])
def test_missing_scope_is_not_a_rejected_token(sent, reason):
    error = ExceptionGroup("closed", [AuthorizationRequiredError("marker", reason=reason)])
    assert proxy.Relay(URL)._error(error, sent).code == reason
    assert "marker" not in proxy.Relay(URL)._error(error, sent).message
    assert proxy.Relay(URL, to_gateway=True)._error(error, sent).code == "client_rejected"


class User:
    """Stands in for the SDK's `UserAuth`, and issues a new token when one was rejected."""

    def __init__(self):
        self.issued = 1

    async def get_access_token(self, *, rejected_token):
        if rejected_token == f"token-{self.issued}":
            self.issued += 1
        return f"token-{self.issued}"


@pytest.mark.parametrize(
    ("refusal", "refused", "repeat_read", "expected", "following"),
    [
        ("token_rejected", {"token-1"}, False, ["token-1"], "token-2"),
        ("token_rejected", {"token-1"}, True, ["token-1", "token-2"], "token-2"),
        ("token_rejected", {"token-1", "token-2"}, True, ["token-1", "token-2"], "token-3"),
        ("insufficient_scope", {"token-1"}, True, ["token-1"], "token-1"),
        ("outcome_unknown", {"token-1"}, True, ["token-1"], "token-1"),
    ],
)
async def test_only_a_read_is_repeated_and_only_once(
    tmp_path, state, refusal, refused, repeat_read, expected, following
):
    service = config.load(write_config(tmp_path, URL, state)).service("notes")
    access = ServiceAuth("notes", service, FileStore(str(state / "tokens")))
    access._user = User()
    sent = []

    async def send(token):
        sent.append(token)
        if token in refused:
            raise ToolgateError(refusal)
        return "done"

    if expected[-1] in refused:
        with pytest.raises(ToolgateError) as error:
            await access.with_token(send, repeat_read=repeat_read)
        assert error.value.code == refusal
    else:
        assert await access.with_token(send, repeat_read=repeat_read) == "done"
    assert sent == expected
    refused.clear()
    await access.with_token(send)
    assert sent[-1] == following  # New only if the service rejected the last one.


async def test_request_for_input_is_not_answered_or_repeated(monkeypatch):
    calls = []

    async def on_call(ctx, params):
        calls.append(params.name)
        return types.InputRequiredResult(request_state="more")

    @asynccontextmanager
    async def connect(self, token):
        async with Client(Server("synthetic", on_call_tool=on_call), cache=None) as client:
            yield client

    monkeypatch.setattr(proxy.Relay, "_connect", connect)
    with pytest.raises(ToolgateError) as error:
        await proxy.Relay(URL).call_tool("token", "update_note", {})
    assert error.value.code == "input_required" and calls == ["update_note"]
