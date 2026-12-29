import pytest

from conftest import write_config
from mcp_toolgate import config
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.policy import Policy, compile_constraint


def test_never_wins_over_allow():
    policy = Policy(frozenset({"read", "delete"}), frozenset({"delete"}))
    assert policy.decide("read").allowed and policy.decide("read", {}).allowed
    for arguments in (None, {}, {"id": 1}):
        assert policy.decide("delete", arguments).reason == "blocked_never"
        for name in ("new_tool", "READ", "read ", "", "rea", "*"):
            assert policy.decide(name, arguments).reason == "blocked_not_allowed"


def test_constraints_apply_to_calls_only():
    schema = {"type": "object", "required": ["n"], "properties": {"n": {"$ref": "#/$defs/small"}}}
    schema["$defs"] = {"small": {"type": "integer", "maximum": 3}}
    policy = Policy(frozenset({"read"}), constraints={"read": compile_constraint(schema)})
    assert policy.decide("read").allowed
    assert policy.decide("read", {"n": 3}).allowed
    for arguments in ({}, {"n": 4}, {"n": "3"}, {"n": True}):
        assert policy.decide("read", arguments).reason == "blocked_arguments"


def test_constraint_that_fails_to_evaluate_blocks():
    policy = Policy(frozenset({"read"}), constraints={"read": compile_constraint({"$ref": "#"})})
    assert policy.decide("read", {}).reason == "blocked_arguments"


REMOTE = "https://schemas.example.com/a.json"


@pytest.mark.parametrize(
    "schema",
    [
        {"$ref": REMOTE},
        {"$dynamicRef": f"{REMOTE}#a"},
        {"$ref": "other.json"},
        {"$ref": "file:///etc/hosts"},
        {"properties": {"a": {"items": {"anyOf": [{"type": "string"}, {"$ref": REMOTE}]}}}},
        {"$defs": {"unused": {"not": {"$ref": REMOTE}}}},
        {"if": True, "then": {"prefixItems": [{"$ref": REMOTE}]}},
        {"$id": REMOTE, "$ref": "#"},
        {"properties": {"a": {"$id": REMOTE}}},
        {"$ref": "#/$defs/missing"},
        {"type": "nonsense"},
        {"maxlength": 3},
        {"properties": {"a": {"format": "email"}}},
        {"const": float("nan")},
    ],
)
def test_unenforceable_schemas_are_rejected(schema):
    with pytest.raises(ValueError):
        compile_constraint(schema)


def test_property_and_value_names_are_not_keywords():
    compile_constraint({"properties": {"$ref": {"enum": [{"$ref": REMOTE}]}, "format": {"default": {"x": 1}}}})


URL = "https://mcp.example.com/mcp"


def test_valid_config(tmp_path, state):
    settings = config.load(write_config(tmp_path, URL, state))
    assert settings.service("notes").policy.decide("read_note").allowed
    with pytest.raises(ToolgateError, match="not in the configuration"):
        settings.service("other")


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.com/mcp", "http://localhost/mcp", "ftp://mcp.example.com/", "https:///mcp", "mcp", "",
        "https://user:pw@mcp.example.com/mcp", "https://mcp.example.com/mcp?key=1", "https://mcp.example.com/mcp#a",
        "https://mcp.example.com/a/../b", "https://mcp.example.com/%2e%2e/b", "https://mcp.example.com:0/mcp",
        "https://mcp.example.com:99999/mcp", "https://mcp.exa mple.com/mcp", "http://127.0.0.1:8765/mcp",
    ],
)  # fmt: skip
def test_unsafe_urls_are_rejected(tmp_path, state, url):
    with pytest.raises(ToolgateError) as error:
        config.load(write_config(tmp_path, url, state))
    assert error.value.code == "config_invalid"
    assert "user:pw" not in str(error.value) and "key=1" not in str(error.value)


@pytest.mark.parametrize(
    "extra",
    [
        "unknown = 1",
        f'[services.notes]\nurl = "{URL}"',  # A second table with the same name.
        f'[services."Bad Name"]\nurl = "{URL}"\nallow = []',
        f'[services.other]\nurl = "{URL}"',  # `allow` is missing.
        f'[services.other]\nurl = "{URL}"\nallow = ["a", "a"]',
        f'[services.other]\nurl = "{URL}"\nallow = "a"',
        f'[services.other]\nurl = "{URL}"\nallow = [1]',
        '[services.notes.constraints.delete_note]\ntype = "object"',  # Not in `allow`.
        f'[services.notes.constraints.read_note]\nproperties.a.items."$ref" = "{REMOTE}"',
        '[services.notes.oauth]\nclient_id = "x"',  # `issuer` is missing.
        '[services.notes.oauth]\nclient_secret = "marker"',
        "[services.notes.oauth]\nredirect_port = 8765",  # The port of the gateway.
        "[extra]",
        "not toml",
    ],
)
def test_invalid_config_fails_closed(tmp_path, state, extra):
    with pytest.raises(ToolgateError) as error:
        config.load(write_config(tmp_path, URL, state, extra=extra))
    assert error.value.code == "config_invalid" and "marker" not in str(error.value)


def test_callback_port_next_to_the_gateway(tmp_path, state):
    extra = "[services.notes.oauth]\nredirect_port = 8766"
    assert config.load(write_config(tmp_path, URL, state, extra=extra)).service("notes").oauth.redirect_port == 8766
    with pytest.raises(ToolgateError, match="redirect_port must differ from gateway.port"):
        config.load(write_config(tmp_path, URL, state, extra=extra, port=8766))


@pytest.mark.parametrize("backend", ["file", "keychain"])
def test_backend_names(tmp_path, state, backend):
    assert config.load(write_config(tmp_path, URL, state, backend=backend)).storage.backend == backend
    with pytest.raises(ToolgateError, match="storage.backend"):
        config.load(write_config(tmp_path, URL, state, backend="desktop"))


@pytest.mark.parametrize("mode", [0o620, 0o602, 0o666])
def test_config_that_others_can_write_is_rejected(tmp_path, state, mode):
    path = write_config(tmp_path, URL, state)
    path.chmod(mode)
    with pytest.raises(ToolgateError, match="only its owner"):
        config.load(path)


def test_paths_and_missing_file(tmp_path, state):
    for unsafe in ("relative", "/a/../b"):
        with pytest.raises(ToolgateError, match="state_dir"):
            config.load(write_config(tmp_path, URL, unsafe))
    with pytest.raises(ToolgateError, match="can't be read"):
        config.load(tmp_path / "missing.toml")
