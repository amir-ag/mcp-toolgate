"""An append-only log that can hold only a time, configured names, an operation and an outcome code."""

import json
import logging
import os
import time
import warnings
from collections import deque
from typing import Any

from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import open_private_file, private_directory

_FILE = "audit.jsonl"


def silence_logging() -> None:
    """Drop every log record and warning. Those of the SDK and HTTP libraries can contain URLs, arguments and tokens."""
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")


class Audit:
    """Appends events. After a failed write it refuses new operations, so that none goes unrecorded unnoticed."""

    def __init__(self, directory: str) -> None:
        try:
            with private_directory(directory, create=True) as fd:
                self._fd = open_private_file(fd, _FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        except OSError:
            raise ToolgateError("audit_unavailable") from None
        self._failed = False

    def check(self) -> None:
        if self._failed:
            raise ToolgateError("audit_unavailable")

    def record(
        self, operation: str, outcome: str, *, client: str | None = None, service: str | None = None,
        tool: str | None = None,
    ) -> None:  # fmt: skip
        """Record an event. Pass only names from the configuration, never text from a request."""
        event = {"time": round(time.time(), 3), "operation": operation, "outcome": outcome}
        event |= {k: v for k, v in (("client", client), ("service", service), ("tool", tool)) if v is not None}
        line = json.dumps(event).encode() + b"\n"
        try:
            self._failed = os.write(self._fd, line) != len(line) or self._failed
        except OSError:
            self._failed = True


def read(directory: str, limit: int) -> list[dict[str, Any]]:
    """Return the latest events, oldest first."""
    try:
        with private_directory(directory) as fd:
            file = os.fdopen(open_private_file(fd, _FILE, os.O_RDONLY), "rb")
        with file:
            return [json.loads(line) for line in deque(file, maxlen=limit)]
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        raise ToolgateError("audit_unavailable") from None
