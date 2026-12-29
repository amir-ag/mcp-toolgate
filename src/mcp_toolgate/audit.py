"""A rotated log that can hold only a time, configured names, an operation and an outcome code."""

import json
import logging
import os
import time
import warnings
from collections import deque
from collections.abc import Generator, Iterator
from contextlib import contextmanager, suppress
from functools import partial
from typing import Any, BinaryIO

import anyio
import anyio.to_thread

from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import hold_lock, open_private_file, private_directory

_MAX_BYTES = 1024 * 1024  # Of each file. A file from before the rotation can be larger.
_FILES = ("audit.jsonl", "audit.jsonl.1", "audit.jsonl.2", "audit.jsonl.3")  # Newest first.


def silence_logging() -> None:
    """Drop every log record and warning. Those of the SDK and HTTP libraries can contain URLs, arguments and tokens."""
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")


class Audit:
    """Appends events. After a failed write it refuses new operations, so that none goes unrecorded unnoticed.

    No descriptor stays open between events. The lock on `state_dir` covers other threads and processes.
    """

    def __init__(self, directory: str) -> None:
        self._directory = directory
        self._failed = False
        try:
            with _locked(directory, create=True) as fd:
                _check_files(fd)
                with _appending(fd):
                    pass
        except OSError:
            raise ToolgateError("audit_unavailable") from None

    def check(self) -> None:
        if self._failed:
            raise ToolgateError("audit_unavailable")

    def record(
        self, operation: str, outcome: str, *, client: str | None = None, service: str | None = None,
        tool: str | None = None,
    ) -> None:  # fmt: skip
        """Record an event. Pass only names from the configuration, never text from a request.

        This never raises, so that the caller can still report an outcome that is already known.
        """
        event = {"time": round(time.time(), 3), "operation": operation, "outcome": outcome}
        event |= {k: v for k, v in (("client", client), ("service", service), ("tool", tool)) if v is not None}
        try:
            with _locked(self._directory) as fd:
                _append(fd, json.dumps(event).encode() + b"\n")
        except (OSError, ToolgateError):
            self._failed = True

    async def write(self, operation: str, outcome: str, **names: str | None) -> None:
        """Do the same as `record` without blocking the event loop, also if the current task was cancelled."""
        with anyio.CancelScope(shield=True):
            await anyio.to_thread.run_sync(partial(self.record, operation, outcome, **names))


@contextmanager
def _locked(directory: str, *, create: bool = False) -> Generator[int]:
    """Yield `state_dir` while this process and thread hold its lock. Closing the descriptor releases it."""
    with private_directory(directory, create=create) as fd:
        hold_lock(fd)
        yield fd


@contextmanager
def _appending(directory: int) -> Generator[int]:
    fd = open_private_file(directory, _FILES[0], os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    try:
        yield fd
    finally:
        os.close(fd)


def _check_files(directory: int) -> None:
    for name in _FILES:
        with suppress(FileNotFoundError):
            os.close(open_private_file(directory, name, os.O_RDONLY))


def _append(directory: int, line: bytes) -> None:
    with _appending(directory) as fd:
        size = os.fstat(fd).st_size
        if size == 0 or size + len(line) <= _MAX_BYTES:
            return _write(fd, size, line)
    _rotate(directory)
    with _appending(directory) as fd:
        _write(fd, 0, line)


def _write(fd: int, size: int, line: bytes) -> None:
    if os.write(fd, line) != len(line):
        os.ftruncate(fd, size)  # Half a line would make the log unreadable.
        raise OSError("short write")


def _rotate(directory: int) -> None:
    """Move each file to the next older name. The oldest one is replaced. Check all of them before the first change."""
    _check_files(directory)
    for older, newer in zip(reversed(_FILES[1:]), reversed(_FILES[:-1]), strict=True):
        with suppress(FileNotFoundError):
            os.rename(newer, older, src_dir_fd=directory, dst_dir_fd=directory)


def read(directory: str, limit: int) -> list[dict[str, Any]]:
    """Return the latest events of all files, oldest first."""
    files: list[tuple[BinaryIO, int]] = []
    lines: deque[bytes] = deque(maxlen=limit)
    try:
        # Files only grow and move, so the lock is not needed while reading up to the sizes at this moment.
        with _locked(directory) as fd:
            for name in reversed(_FILES):
                with suppress(FileNotFoundError):
                    file = os.fdopen(open_private_file(fd, name, os.O_RDONLY), "rb")
                    files.append((file, os.fstat(file.fileno()).st_size))
        for file, size in files:
            lines.extend(_lines(file, size))
        return [json.loads(line) for line in lines]
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        raise ToolgateError("audit_unavailable") from None
    finally:
        for file, _ in files:
            file.close()


def _lines(file: BinaryIO, size: int) -> Iterator[bytes]:
    while size > 0 and (line := file.readline()):
        size -= len(line)
        yield line
