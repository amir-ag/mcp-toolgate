"""The one decision that listing, calling and simulation share. Nothing here does I/O."""

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from referencing import Registry
from referencing.exceptions import Unresolvable
from referencing.jsonschema import DRAFT202012

_ONE_SCHEMA = {
    "additionalProperties", "contains", "else", "if", "items", "not", "propertyNames", "then", "unevaluatedItems",
    "unevaluatedProperties",
}  # fmt: skip
_SCHEMA_LIST = {"allOf", "anyOf", "oneOf", "prefixItems"}
_SCHEMA_MAP = {"$defs", "dependentSchemas", "patternProperties", "properties"}
_REFERENCES = {"$ref", "$dynamicRef"}
_ANNOTATIONS = {"$anchor", "$comment", "$dynamicAnchor", "default", "description", "examples", "title"}
# `format` is absent because it is not reliably enforced. Use `pattern`. `$id` could give references another base.
_KNOWN = (
    (set(Draft202012Validator.VALIDATORS) - {"format"})
    | _ONE_SCHEMA | _SCHEMA_LIST | _SCHEMA_MAP | _REFERENCES | _ANNOTATIONS | {"maxContains", "minContains"}
)  # fmt: skip


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class Policy:
    allow: frozenset[str]
    never: frozenset[str] = frozenset()
    constraints: Mapping[str, Draft202012Validator] = field(default_factory=dict)
    never_prefixes: tuple[str, ...] = ()

    def decide(self, tool: str, arguments: Mapping[str, Any] | None = None) -> Decision:
        """Decide about a call, or about listing the tool if `arguments` is `None`."""
        if tool in self.never or tool.lower().startswith(tuple(prefix.lower() for prefix in self.never_prefixes)):
            return Decision(False, "blocked_never")
        if tool not in self.allow:
            return Decision(False, "blocked_not_allowed")
        constraint = self.constraints.get(tool)
        if arguments is not None and constraint is not None:
            try:
                valid = constraint.is_valid(arguments)
            except Exception:  # For example, a recursive reference that never ends.
                valid = False
            if not valid:
                return Decision(False, "blocked_arguments")
        return Decision(True, "allowed")


def compile_constraint(schema: dict[str, Any]) -> Draft202012Validator:
    """Return a validator that can never fetch anything. Raise `ValueError` for a schema it can't fully enforce."""
    try:
        json.dumps(schema, allow_nan=False)
        Draft202012Validator.check_schema(schema)
    except (TypeError, ValueError, SchemaError):
        raise ValueError("is not a valid JSON Schema (2020-12)") from None
    resolver = Registry().with_resource("", DRAFT202012.create_resource(schema)).resolver()
    for part in _subschemas(schema):
        if unknown := sorted(set(part) - _KNOWN):
            raise ValueError(f"uses unsupported keywords: {', '.join(unknown)}")
        for reference in (part[name] for name in _REFERENCES & set(part)):
            if not reference.startswith("#"):
                raise ValueError("must not refer to another document")
            try:
                resolver.lookup(reference)
            except Unresolvable:
                raise ValueError("has a reference that does not resolve") from None
    return Draft202012Validator(schema, registry=Registry())  # Without `registry`, jsonschema fetches remote schemas.


def _subschemas(schema: Any) -> Iterator[dict[str, Any]]:
    if not isinstance(schema, dict):  # `true` and `false` are schemas too.
        return
    yield schema
    for keyword, value in schema.items():
        if keyword in _ONE_SCHEMA:
            yield from _subschemas(value)
        elif keyword in _SCHEMA_LIST:
            for item in value:
                yield from _subschemas(item)
        elif keyword in _SCHEMA_MAP:
            for item in value.values():
                yield from _subschemas(item)
