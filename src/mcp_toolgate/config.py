"""Strict TOML configuration. Anything unknown, ambiguous or unsafe is an error."""

import os
import re
import tomllib
from functools import cached_property
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator

from mcp_toolgate import permissions
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.policy import Policy, compile_constraint

DEFAULT_PATH = Path("~/.config/mcp-toolgate/config.toml")
ID_PATTERN = r"[a-z0-9][a-z0-9-]{0,62}"
_MAX_CONFIG_BYTES = 1024 * 1024


def _is_loopback(host: str) -> bool:
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _endpoint(url: str) -> str:
    message = "must be https, or http on a loopback IP address, with no credentials, query, fragment or dot segments"
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        raise ValueError(message) from None
    plain = re.fullmatch(r"[\x21-\x7e]+", url) and not re.search(r"[@?#\\%]", url)
    dotted = {".", ".."} & set(parts.path.split("/"))
    secure = parts.scheme == "https" or (parts.scheme == "http" and _is_loopback(host))
    if not (plain and host and secure) or dotted or port == 0:
        raise ValueError(message)
    return url


def _private_path(value: str) -> str:
    path = os.path.expanduser(value)
    if not os.path.isabs(path) or ".." in Path(path).parts or "\0" in path:
        raise ValueError("must be an absolute path, or start with ~/, and must not contain ..")
    return os.path.normpath(path)


def _unique(names: list[str]) -> list[str]:
    if len(set(names)) != len(names):
        raise ValueError("must not list a name twice")
    return names


Id = Annotated[str, Field(pattern=rf"^{ID_PATTERN}$")]
Endpoint = Annotated[str, AfterValidator(_endpoint)]
PrivatePath = Annotated[str, AfterValidator(_private_path)]
ToolName = Annotated[str, Field(pattern=r"^[\x21-\x7e]{1,128}$")]
ToolNames = Annotated[list[ToolName], AfterValidator(_unique)]
Scope = Annotated[str, Field(pattern=r"^[\x21\x23-\x5b\x5d-\x7e]+$")]
Port = Annotated[int, Field(ge=1024, le=65535)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True)


class GatewaySettings(_Model):
    state_dir: PrivatePath
    port: Port = 8765


class StorageSettings(_Model):
    backend: Literal["file", "keychain"]
    key_file: PrivatePath | None = None


class OAuthSettings(_Model):
    issuer: Endpoint | None = None
    client_id: Annotated[str, Field(pattern=r"^[\x20-\x7e]+$")] | None = None
    redirect_port: Port | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.client_id and not self.issuer:
            raise ValueError("client_id needs the issuer that it is registered with")
        return self


class Service(_Model):
    url: Endpoint
    allow: ToolNames
    never: ToolNames = []
    never_prefixes: ToolNames = []
    pre_login: PrivatePath | None = None
    scopes: Annotated[list[Scope], AfterValidator(_unique)] | None = None
    oauth: OAuthSettings = OAuthSettings()
    constraints: dict[ToolName, dict[str, Any]] = {}

    @model_validator(mode="after")
    def _check(self) -> Self:
        for tool, schema in self.constraints.items():
            if tool not in self.allow:
                raise ValueError(f"constraints.{tool} has no matching entry in allow")
            try:
                compile_constraint(schema)
            except ValueError as exc:
                raise ValueError(f"constraints.{tool} {exc}") from None
        return self

    @cached_property
    def policy(self) -> Policy:
        constraints = {tool: compile_constraint(schema) for tool, schema in self.constraints.items()}
        return Policy(frozenset(self.allow), frozenset(self.never), constraints, tuple(self.never_prefixes))


class Config(_Model):
    gateway: GatewaySettings
    storage: StorageSettings
    services: Annotated[dict[Id, Service], Field(min_length=1)]

    @model_validator(mode="after")
    def _check(self) -> Self:
        for name, service in self.services.items():
            parts = urlsplit(service.url)
            if _is_loopback(parts.hostname or "") and parts.port == self.gateway.port:
                raise ValueError(f"services.{name}.url must not be the gateway itself")
            if service.oauth.redirect_port == self.gateway.port:  # A login would fail while the gateway runs.
                raise ValueError(f"services.{name}.oauth.redirect_port must differ from gateway.port")
        key_file = self.storage.key_file
        if key_file and Path(key_file).is_relative_to(self.gateway.state_dir):
            raise ValueError("storage.key_file must be outside gateway.state_dir")
        return self

    def service(self, name: str) -> Service:
        try:
            return self.services[name]
        except KeyError:
            raise ToolgateError("unknown_service") from None


def locate(path: Path) -> Path:
    """Return the real path of the file, for this command and for those that it generates.

    `os.path.abspath` would remove a `..` after a symlink together with the symlink, and so name another file.
    """
    try:
        return path.expanduser().resolve(strict=True)
    except (OSError, ValueError, RuntimeError):
        raise ToolgateError("config_missing") from None


def load(path: str | Path) -> Config:
    try:
        with open(Path(path).expanduser(), "rb", opener=lambda p, f: os.open(p, f | os.O_NONBLOCK)) as file:
            if not permissions.only_owner_can_write(file.fileno()):
                raise ToolgateError("config_permissions")
            data = file.read(_MAX_CONFIG_BYTES + 1)
    except (OSError, ValueError, RuntimeError):
        raise ToolgateError("config_missing") from None
    if len(data) > _MAX_CONFIG_BYTES:
        raise ToolgateError("config_invalid", "It is too large.")
    return parse(data)


def parse(data: bytes) -> Config:
    try:
        return Config.model_validate(tomllib.loads(data.decode()))
    except tomllib.TOMLDecodeError as exc:
        position = re.search(r"\(at [^()]*\)$", str(exc))
        raise ToolgateError("config_invalid", f"TOML syntax error {position[0] if position else ''}".strip()) from None
    except UnicodeDecodeError:
        raise ToolgateError("config_invalid", "It is not UTF-8.") from None
    except ValidationError as exc:
        problems = [f"{'.'.join(map(str, error['loc'])) or 'config'}: {error['msg']}" for error in exc.errors()]
        raise ToolgateError("config_invalid", "; ".join(problems)) from None
