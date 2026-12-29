"""New configurations and the shipped templates."""

import json
import tomllib
from importlib import resources

import pytest
from mcp import types

from conftest import write_config
from mcp_toolgate import cli, config, proxy
from mcp_toolgate.audit import Audit
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import FileStore

URL = "https://mcp.example.com/mcp"
TEMPLATES = {"notion-readonly": "notion", "github-readonly": "github", "gmail-read-draft": "gmail"}
READ = {"notion-readonly": "notion-fetch", "github-readonly": "issue_read", "gmail-read-draft": "get_thread"}
FORBIDDEN = [
    "send_message", "send_", "SEND_email", "reply", "reply_all", "replyToMessage", "forward", "forward_message",
    "Forwarding", "delete_file", "delete_",
]  # fmt: skip


@pytest.fixture
def path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path.resolve()))
    monkeypatch.setattr(cli.audit, "silence_logging", lambda: None)
    return tmp_path.resolve() / "new/config.toml"


@pytest.fixture
def init(capsys, path):
    def init(*argv, url=URL) -> tuple[int, dict]:
        code = cli.main(["init", "--url", url, *argv, "--config", str(path), "--json"])
        output = capsys.readouterr()
        assert output.err == "" and url not in output.out
        reply = json.loads(output.out)
        return code, reply.get("result") or reply["error"]

    return init


def test_default_is_valid_and_allows_nothing(init, path):
    code, result = init("--service", "notes")
    assert code == 0 and result["config"] == str(path) and result["allow"] == [] and result["template"] is None
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o077 == 0
    [(name, service)] = config.load(path).services.items()
    assert name == "notes" and service.url == URL and service.allow == []
    assert not service.policy.decide("read_note").allowed
    path.unlink()
    assert init()[1]["service"] == "main"


@pytest.mark.parametrize("argv", [(), ("--template", "gmail-read-draft")])
def test_nothing_is_replaced(init, path, argv):
    path.parent.mkdir()
    path.write_text("mine")
    code, error = init(*argv)
    assert code == 2 and error["code"] == "config_exists" and path.read_text() == "mine"
    path.unlink()
    path.symlink_to(path.parent / "elsewhere")
    assert init(*argv)[1]["code"] == "config_exists" and not (path.parent / "elsewhere").exists()


def test_invalid_input_writes_nothing(init, path, capsys):
    for url in ("http://mcp.example.com/mcp", "mcp", "", 'https://x/"\nallow = ["a"]', "https://u:p@mcp.example.com/"):
        code, error = init(url=url or "-")
        assert code == 2 and error["code"] == "config_invalid", url
    for argv in (["--template", "other"], ["--service", "Bad Name"], ["--allow-drafts"],
                 ["--allow-drafts", "--template", "notion-readonly"]):  # fmt: skip
        assert init(*argv)[1]["code"] == "usage", argv
    assert cli.main(["init", "--config", str(path), "--json"]) == 2  # No URL is ever guessed.
    assert "usage" in capsys.readouterr().out and not path.parent.exists()


def test_failed_write_leaves_no_file(init, path, monkeypatch):
    monkeypatch.setattr(cli.permissions, "only_owner_can_write", lambda fd: False)
    assert init()[1]["code"] == "config_permissions" and not path.exists()


def test_every_shipped_template_is_covered():
    shipped = {entry.name for entry in (resources.files("mcp_toolgate") / "templates").iterdir()}
    assert shipped == {f"{name}.toml" for name in (*cli._TEMPLATES, "empty")} and set(cli._TEMPLATES) == set(TEMPLATES)


@pytest.mark.parametrize("template", TEMPLATES)
def test_template_allows_reading_only(init, path, template):
    code, result = init("--template", template)
    assert code == 0 and result["service"] == TEMPLATES[template]
    settings = config.load(path)
    service = settings.service(TEMPLATES[template])
    assert service.allow == result["allow"] and service.policy.decide(READ[template], {}).allowed
    assert all(service.policy.decide(tool).allowed for tool in service.allow)
    writes = ("create", "update", "write", "push", "merge", "move", "duplicate", "fork", "add", "send", "delete")
    assert not any(word in tool for tool in service.allow for word in writes)
    assert set(service.never_prefixes) == {"send_", "reply", "forward", "delete_"} and service.never
    text = path.read_text()
    assert "SERVICE_URL" not in text and "Assumptions:" in text and "Scopes:" in text and "not checked" in text


def test_drafts_need_the_explicit_option(init, path):
    init("--template", "gmail-read-draft")
    service = config.load(path).service("gmail")
    assert not service.policy.decide("create_draft", {}).allowed and "gmail.compose" not in str(service.scopes)
    path.unlink()
    assert "create_draft" in init("--template", "gmail-read-draft", "--allow-drafts")[1]["allow"]
    drafts = config.load(path).service("gmail")
    assert drafts.policy.decide("create_draft", {}).allowed
    assert drafts.allow == [*service.allow, "create_draft"] and drafts.scopes[:-1] == service.scopes
    assert drafts.scopes[-1].endswith("/gmail.compose")
    for tool in (*FORBIDDEN, "send_draft"):
        assert drafts.policy.decide(tool, {}).reason == "blocked_never"
    assert "With --allow-drafts:" not in path.read_text() and tomllib.loads(path.read_text())


class Tokens:
    async def with_token(self, send, **options):
        return await send("token")


@pytest.mark.parametrize("template", TEMPLATES)
async def test_forbidden_names_stay_blocked_even_if_allowed(init, path, template, state, monkeypatch):
    """The same decision applies to the report, the simulation, the list and the call. Nothing reaches the service."""
    init("--template", template)
    text = path.read_text()
    tools = ", ".join(map(json.dumps, FORBIDDEN))
    path.write_text(text.replace("\nallow = [", f"\nallow = [{tools}, ", 1))
    settings = config.load(path)
    name = TEMPLATES[template]
    assert cli._validate(settings, None)["services"][name]["blocked_by_overlap"] == sorted(FORBIDDEN)

    sent = []

    async def list_tools(self, token, cursor):
        names = [*FORBIDDEN, READ[template], "unlisted"]
        return types.ListToolsResult(tools=[types.Tool(name=n, input_schema={"type": "object"}) for n in names])

    async def call_tool(self, token, tool, arguments):
        sent.append(tool)
        return types.CallToolResult(content=[])

    monkeypatch.setattr(proxy.Relay, "list_tools", list_tools)
    monkeypatch.setattr(proxy.Relay, "call_tool", call_tool)
    gate = proxy.ServiceProxy(name, settings.service(name), FileStore(str(state / "tokens")), Audit(str(state)))
    gate._auth = Tokens()

    class Request:
        scope = {proxy._CLIENT_KEY: "agent"}

    assert [tool.name for tool in (await gate._list(Request, None)).tools] == [READ[template]]
    for tool in FORBIDDEN:
        with pytest.raises(ToolgateError) as error:
            await gate._call(Request, tool, {})
        assert error.value.code == "blocked_never"
    assert not sent
    await gate._call(Request, READ[template], {})
    assert sent == [READ[template]]


def test_prefixes_in_a_configuration(tmp_path, state):
    service = config.load(write_config(tmp_path, URL, state, never_prefixes=["Read_"])).service("notes")
    assert service.policy.decide("read_note").reason == "blocked_never"
    assert service.policy.decide("search_notes").allowed
    for invalid in ([""], ["a", "a"]):
        with pytest.raises(ToolgateError):
            config.load(write_config(tmp_path, URL, state, never_prefixes=invalid))
