"""Runs a command of the local machine without a shell, terminal or inherited environment."""

import os
import selectors
import signal
import subprocess
import time
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager, suppress

SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


@contextmanager
def _started(argv: Sequence[str], environment: Mapping[str, str], stdout: int) -> Generator[subprocess.Popen[bytes]]:
    """Start a command. If it still runs at the end of the block, it is killed with its group."""
    process = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=subprocess.DEVNULL,
        cwd="/",
        env=dict(environment),
        start_new_session=True,  # Without a terminal, it can't write to /dev/tty either.
    )
    try:
        yield process
    finally:
        if process.stdout:
            process.stdout.close()
        if process.returncode is None:
            with suppress(OSError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def exit_code(argv: Sequence[str], environment: Mapping[str, str], seconds: float) -> int | None:
    """Return the exit code, or `None` if the command did not start or finish. Its output is dropped."""
    try:
        with _started(argv, environment, subprocess.DEVNULL) as process:
            return process.wait(seconds)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def output(argv: Sequence[str], environment: Mapping[str, str], seconds: float, limit: int) -> tuple[int | None, bytes]:
    """Return the exit code and the standard output. A late command, or one that prints too much, has neither."""
    deadline = time.monotonic() + seconds
    data = b""
    try:
        with _started(argv, environment, subprocess.PIPE) as process, selectors.DefaultSelector() as selector:
            assert process.stdout is not None
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.select(max(0, deadline - time.monotonic())):
                chunk = os.read(process.stdout.fileno(), 65536)
                if not chunk:
                    return process.wait(max(0, deadline - time.monotonic())), data
                data += chunk
                if len(data) > limit:
                    break
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None, b""
