"""Rotation, locking and failures of the audit log."""

import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import anyio
import pytest
from mcp import types

from conftest import child_environment, write_config
from mcp_toolgate import audit, config, proxy, store
from mcp_toolgate.audit import Audit
from mcp_toolgate.auth import ServiceAuth
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import FileStore

NAMES = ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2", "audit.jsonl.3"]


@pytest.fixture
def small(monkeypatch):
    """Rotate after a few events."""
    monkeypatch.setattr(audit, "_MAX_BYTES", 400)


def tools(state, limit=1000) -> list[str]:
    return [event["tool"] for event in audit.read(str(state), limit)]


def files(state) -> list[str]:
    return sorted(path.name for path in state.iterdir())


def refuses(log) -> bool:
    try:
        log.check()
    except ToolgateError as exc:
        return exc.code == "audit_unavailable"
    return False


def test_rotates_exactly_before_the_limit(state, monkeypatch):
    monkeypatch.setattr(audit.time, "time", lambda: 1000.0)
    log = Audit(str(state))
    log.record("call", "ok", tool="a")
    line = (state / NAMES[0]).stat().st_size
    monkeypatch.setattr(audit, "_MAX_BYTES", 3 * line)
    log.record("call", "ok", tool="b")
    log.record("call", "ok", tool="c")
    assert files(state) == NAMES[:1] and (state / NAMES[0]).stat().st_size == 3 * line  # Full, but not over.
    log.record("call", "ok", tool="d")
    assert files(state) == NAMES[:2] and (state / NAMES[0]).stat().st_size == line
    assert tools(state) == ["a", "b", "c", "d"] and tools(state, 2) == ["c", "d"]


def test_keeps_three_backups_in_order(state, small):
    log = Audit(str(state))
    for number in range(100):
        log.record("call", "ok", tool=f"t{number}")
    assert files(state) == NAMES
    for name in NAMES:
        info = (state / name).stat()
        assert info.st_mode & 0o777 == 0o600 and info.st_size <= 400
    kept = tools(state)
    assert kept == [f"t{number}" for number in range(100 - len(kept), 100)] and 12 < len(kept) < 100
    log.check()


def test_event_larger_than_a_file_is_still_recorded(state, monkeypatch):
    monkeypatch.setattr(audit, "_MAX_BYTES", 10)
    log = Audit(str(state))
    for tool in "abcdef":
        log.record("call", "ok", tool=tool)
    assert tools(state) == ["c", "d", "e", "f"]


def test_large_log_from_an_older_version_becomes_a_backup(state, small):
    Audit(str(state))
    old = "".join(json.dumps({"tool": f"old{number}"}) + "\n" for number in range(200))
    (state / NAMES[0]).write_text(old)
    Audit(str(state)).record("call", "ok", tool="new")
    assert (state / NAMES[1]).read_text() == old
    assert tools(state)[-2:] == ["old199", "new"] and len(tools(state)) == 201


def test_missing_state_is_empty_and_stays_missing(state):
    assert audit.read(str(state), 5) == [] and not state.exists()


def test_threads_share_the_log_with_readers(state, small, monkeypatch):
    monkeypatch.setattr(audit, "_MAX_BYTES", 4000)
    log = Audit(str(state))
    done = threading.Event()

    def watch() -> None:
        while not done.is_set():
            numbers = [int(tool) for tool in tools(state) if tool.startswith("0")]
            assert numbers == sorted(numbers)

    with ThreadPoolExecutor(6) as pool:
        watcher = pool.submit(watch)
        writers = [pool.submit(lambda w=w: [log.record("call", "ok", tool=f"{w}{n:03}") for n in range(30)])
                   for w in range(4)]  # fmt: skip
        for writer in writers:
            writer.result(30)
        done.set()
        watcher.result(30)
    log.check()
    assert sorted(tools(state)) == [f"{w}{n:03}" for w in range(4) for n in range(30)]


def test_processes_share_the_log(state):
    code = """
import sys
from mcp_toolgate import audit
audit._MAX_BYTES = 8000
log = audit.Audit(sys.argv[1])
for number in range(40):
    log.record("call", "ok", tool=f"{sys.argv[2]}-{number}")
log.check()
"""
    children = [
        subprocess.Popen([sys.executable, "-c", code, str(state), str(name)], env=child_environment())
        for name in range(4)
    ]
    while any(child.poll() is None for child in children):
        audit.read(str(state), 1000)
        time.sleep(0.01)
    assert [child.returncode for child in children] == [0] * 4
    found = tools(state)
    assert sorted(found) == sorted(f"{name}-{number}" for name in range(4) for number in range(40))
    assert len(files(state)) > 1


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("problem", ["mode", "symlink", "directory", "fifo"])
def test_unsafe_file_stops_everything_before_a_change(state, small, tmp_path, name, problem):
    log = Audit(str(state))
    for number in range(30):
        log.record("call", "ok", tool=f"t{number}")
    path = state / name
    moved = path.rename(tmp_path / "moved")
    match problem:
        case "mode":
            moved.rename(path).chmod(0o644)
        case "symlink":
            path.symlink_to(moved)
        case "directory":
            path.mkdir(0o600)
        case "fifo":
            os.mkfifo(path, 0o600)
    before = {other: (state / other).read_bytes() for other in NAMES if other != name}
    for number in range(10):  # Enough for a rotation.
        log.record("call", "ok", tool=f"late{number}")
    assert refuses(log)
    for other in set(before) - {NAMES[0]}:
        assert (state / other).read_bytes() == before[other]
    for action in (lambda: Audit(str(state)), lambda: audit.read(str(state), 5)):
        with pytest.raises(ToolgateError) as error:
            action()
        assert error.value.code in ("unsafe_storage", "audit_unavailable")


def test_failed_rotation_loses_no_event_and_stops(state, small, monkeypatch):
    log = Audit(str(state))
    for number in range(30):
        log.record("call", "ok", tool=f"t{number}")
    before = tools(state)
    rename = os.rename
    renamed = []

    def fail_second(*args, **kwargs):
        renamed.append(args)
        if len(renamed) == 2:
            raise OSError("disk failure at /private/marker")
        rename(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(audit.os, "rename", fail_second)
        for number in range(10):
            log.record("call", "ok", tool=f"late{number}")
            if refuses(log):
                break
    assert refuses(log) and len(renamed) == 2
    after = [tool for tool in tools(state) if tool.startswith("t")]
    assert after == before[-len(after) :] and len(after) >= 10  # Only the oldest file went.
    again = Audit(str(state))  # A restart continues with the gap.
    for number in range(10):
        again.record("call", "ok", tool=f"again{number}")
    again.check()
    assert files(state) == NAMES and tools(state)[-1] == "again9"


def test_short_write_stops_and_leaves_a_readable_log(state, monkeypatch):
    log = Audit(str(state))
    log.record("call", "ok", tool="first")
    write = os.write
    with monkeypatch.context() as patch:
        patch.setattr(audit.os, "write", lambda fd, data: write(fd, data[:10]))
        log.record("call", "ok", tool="lost")
    assert refuses(log)
    log.record("call", "ok", tool="later")  # Never raises.
    assert refuses(log) and tools(state) == ["first", "later"]


def test_busy_lock_stops_instead_of_waiting_forever(state, monkeypatch):
    log = Audit(str(state))
    monkeypatch.setattr(store, "_LOCK_SECONDS", 0.05)
    with audit._locked(str(state)):
        log.record("call", "ok")
        for action in (lambda: Audit(str(state)), lambda: audit.read(str(state), 1)):
            with pytest.raises(ToolgateError) as error:
                action()
            assert error.value.code == "storage_busy"
    assert refuses(log)


async def test_waiting_for_the_lock_does_not_block_the_event_loop(state):
    log = Audit(str(state))
    ticks = 0
    async with anyio.create_task_group() as group:
        with audit._locked(str(state)):
            group.start_soon(log.write, "call", "ok")
            for _ in range(5):
                await anyio.sleep(0.01)
                ticks += 1
    assert ticks == 5 and [event["outcome"] for event in audit.read(str(state), 5)] == ["ok"]


async def test_event_of_a_cancelled_request_is_recorded(state):
    log = Audit(str(state))
    with anyio.CancelScope() as scope:
        scope.cancel()
        await log.write("call", "interrupted", service="notes")
    assert [event["outcome"] for event in audit.read(str(state), 5)] == ["interrupted"]


async def test_known_outcome_survives_a_failed_write(tmp_path, state, monkeypatch):
    """The call ran, so the client gets its result. Only the next operation is refused, before it is sent."""
    sent = []

    async def with_token(self, send, **options):
        return await send("token")

    async def call_tool(self, token, tool, arguments):
        sent.append(tool)
        (state / NAMES[0]).chmod(0o644)
        return types.CallToolResult(content=[types.TextContent(type="text", text="done")])

    monkeypatch.setattr(ServiceAuth, "with_token", with_token)
    monkeypatch.setattr(proxy.Relay, "call_tool", call_tool)
    settings = config.load(write_config(tmp_path, "https://mcp.example.com/mcp", state))
    gate = proxy.ServiceProxy("notes", settings.service("notes"), FileStore(str(state / "tokens")), Audit(str(state)))

    class Request:
        scope = {proxy._CLIENT_KEY: "agent"}

    assert (await gate._call(Request, "update_note", {})).content[0].text == "done"
    with pytest.raises(ToolgateError) as error:
        await gate._call(Request, "update_note", {})
    assert error.value.code == "audit_unavailable" and sent == ["update_note"]


def test_only_safe_fields(state):
    log = Audit(str(state))
    log.record("call", "ok", client="agent", service="notes", tool=None)
    [event] = audit.read(str(state), 5)
    assert set(event) == {"time", "operation", "outcome", "client", "service"}


def open_descriptors() -> int:
    return len(os.listdir("/dev/fd"))


def test_no_descriptor_stays_open(state, small, monkeypatch):
    log = Audit(str(state))
    log.record("call", "ok")
    before = open_descriptors()
    for _ in range(50):
        log.record("call", "ok")
        audit.read(str(state), 5)
        Audit(str(state))
    assert open_descriptors() == before
    monkeypatch.setattr(store, "_LOCK_SECONDS", 0)
    (state / NAMES[2]).chmod(0o644)
    for _ in range(50):
        log.record("call", "ok")
        for action in (lambda: Audit(str(state)), lambda: audit.read(str(state), 5)):
            with pytest.raises(ToolgateError):
                action()
    with audit._locked(str(state)):
        for _ in range(5):
            log.record("call", "ok")
    assert open_descriptors() == before and refuses(log)
