"""Runs the gateway in the background of one person's session, with launchd on macOS or systemd on Linux."""

import os
import plistlib
import re
import secrets
import stat
import sys
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

from mcp_toolgate import process
from mcp_toolgate.errors import Interrupted, ToolgateError
from mcp_toolgate.store import open_private_file

NAME = "mcp-toolgate"
_PLATFORM = sys.platform
_MARKER = "Written by mcp-toolgate service install. Commands of mcp-toolgate replace and remove this file."
_MAX_DEFINITION_BYTES = 64 * 1024
_MAX_REPORT_BYTES = 256 * 1024
_COMMAND_SECONDS = 30
_STOP_SECONDS = 15
_READY_SECONDS = 15
_PROBE_SECONDS = 2
_POLL_SECONDS = 0.25
_SESSION_VARIABLES = ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")


@dataclass(frozen=True)
class _Definition:
    """A definition file. A file is only the same one if all of this is equal, because inodes are used again."""

    data: bytes
    device: int
    inode: int


@dataclass(frozen=True)
class _Job:
    """What the manager reports about the name.

    `state` is `missing`, `inactive`, `changing`, `unknown`, or the active state of the manager. `owner` is `own` only
    if the manager itself names the checked definition and its command, `other` if it names something else, and
    otherwise `unknown`.
    """

    state: str
    owner: str = "unknown"

    @property
    def stopped(self) -> bool:
        return self.state in ("missing", "inactive")


@dataclass(frozen=True)
class _Manager:
    name: str
    definition: Path
    render: Callable[[str, str], bytes]
    start: list[str]
    stop: list[str]
    reload: list[list[str]]
    probe: list[str]
    read: Callable[["_Manager", _Definition | None, int | None, str], _Job]  # Reads the answer to `probe`.
    active: str
    startable: _Job  # The only answer to `probe` that allows `start`, once the new definition is published.
    stop_codes: frozenset[int]  # Those that mean "stopped" or "stopping".


def _manager() -> _Manager:
    if os.geteuid() == 0:
        raise ToolgateError("root_refused")
    if _PLATFORM == "darwin":
        domain = f"gui/{os.geteuid()}"
        path = Path.home() / "Library/LaunchAgents" / f"{NAME}.plist"
        return _Manager(
            name="launchd",
            definition=path,
            render=render_launchd,
            start=["launchctl", "bootstrap", domain, str(path)],
            stop=["launchctl", "bootout", f"{domain}/{NAME}"],
            reload=[],
            probe=["launchctl", "print", f"{domain}/{NAME}"],
            read=_read_launchd,
            active="loaded",  # `print` also succeeds after the process ended.
            startable=_Job("missing"),
            stop_codes=frozenset({0, 3, 36, 113}),
        )
    if _PLATFORM.startswith("linux"):
        unit, control = f"{NAME}.service", ["systemctl", "--user"]
        return _Manager(
            name="systemd",
            definition=Path.home() / ".config/systemd/user" / unit,
            render=render_systemd,
            start=[*control, "enable", "--now", unit],
            stop=[*control, "disable", "--now", unit],
            reload=[[*control, "daemon-reload"]],
            probe=[*control, "show", f"--property={','.join(_PROPERTIES)},ExecStart", unit],
            read=_read_systemd,
            active="active",
            startable=_Job("inactive", "own"),  # After the reload, systemd has loaded the new file.
            stop_codes=frozenset({0}),
        )
    raise ToolgateError("service_unsupported")


# Definitions


def launcher() -> str:
    """Return the real path of the installed command, for programs that start it without this shell's PATH."""
    invoked = [sys.argv[0]] if os.path.basename(sys.argv[0]) == NAME else []
    for candidate in (*invoked, os.path.join(os.path.dirname(sys.executable), NAME)):
        try:
            path = os.path.realpath(candidate, strict=True)
        except (OSError, ValueError):
            continue
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise ToolgateError("launcher_missing")


def _check_path(path: str, forbidden: str = "") -> None:
    try:
        path.encode()
    except UnicodeEncodeError:
        raise ToolgateError("service_path_unsupported") from None
    if not os.path.isabs(path) or any(ord(c) < 32 or ord(c) == 127 or c in forbidden for c in path):
        raise ToolgateError("service_path_unsupported")


def render_launchd(command: str, config: str) -> bytes:
    """Return a property list. launchd can't limit restarts, so it starts the gateway only once per login."""
    _check_path(command)
    _check_path(config)
    definition = {
        "Label": NAME,
        "ProgramArguments": [command, "serve", "--config", config],
        "RunAtLoad": True,
        "ProcessType": "Background",
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": "/dev/null",
        "Umask": 0o077,
    }
    return plistlib.dumps(definition).replace(b"<plist ", f"<!-- {_MARKER} -->\n<plist ".encode(), 1)


def render_systemd(command: str, config: str) -> bytes:
    """Return a unit that gives up after three starts in two minutes."""
    _check_path(command, forbidden="\"'\\")  # systemd refuses these in the path of a program.
    _check_path(config)
    # systemd replaces variables in the arguments, but not in the path of the program, where `$$` would stay as it is.
    program = '"' + command.replace("%", "%%") + '"'
    arguments = " ".join(map(_quote, ["serve", "--config", config]))
    return f"""\
# {_MARKER}
[Unit]
Description=MCP Toolgate gateway
StartLimitIntervalSec=120
StartLimitBurst=3

[Service]
ExecStart={program} {arguments}
Restart=on-failure
RestartSec=5
StandardOutput=null
StandardError=null
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
""".encode()


def _quote(argument: str) -> str:
    for character, escaped in (("\\", "\\\\"), ('"', '\\"'), ("%", "%%"), ("$", "$$")):
        argument = argument.replace(character, escaped)
    return f'"{argument}"'


# Definition files


def _read_file(directory: int, name: str) -> _Definition | None:
    """Return the definition, or `None` if there is none. Refuse a file that this module didn't write."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None
    except OSError:
        raise ToolgateError("service_not_owned") from None
    try:
        info = os.fstat(fd)
        safe = stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022
        data = os.read(fd, _MAX_DEFINITION_BYTES) if safe else b""
    except OSError:
        raise ToolgateError("service_not_owned") from None
    finally:
        os.close(fd)
    if _MARKER.encode() not in data:
        raise ToolgateError("service_not_owned")
    return _Definition(data, info.st_dev, info.st_ino)


@contextmanager
def _directory(path: Path) -> Generator[int]:
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        yield fd
    finally:
        os.close(fd)


def _installed(path: Path) -> _Definition | None:
    try:
        with _directory(path) as directory:
            return _read_file(directory, path.name)
    except FileNotFoundError:
        return None
    except OSError:
        raise ToolgateError("service_not_owned") from None


def _hidden_name() -> str:
    return f".{NAME}-{secrets.token_hex(8)}"  # Without the suffix that the managers look for.


@contextmanager
def _taken(directory: int, name: str, expected: _Definition) -> Generator[None]:
    """Take exactly this file away during the block, and then delete it. After an error, it is put back.

    A check before `unlink` could be about another file than the one that is deleted. So the file is renamed first, and
    checked under a name that nobody else uses.
    """
    if _read_file(directory, name) != expected:
        raise ToolgateError("service_not_owned")
    aside, own = _hidden_name(), False
    try:
        os.rename(name, aside, src_dir_fd=directory, dst_dir_fd=directory)
        own = _read_file(directory, aside) == expected
        if not own:
            raise ToolgateError("service_not_owned")
        yield
    except BaseException:
        with suppress(FileNotFoundError):
            kept = _put_back(directory, aside, name)
            if not kept and not own:
                raise ToolgateError("service_not_owned", f"The other file is now {aside} in the same directory.")
            if not kept:
                os.unlink(aside, dir_fd=directory)
        raise
    os.unlink(aside, dir_fd=directory)


def _put_back(directory: int, aside: str, name: str) -> bool:
    """Give a file its name back, unless there is a new one. This never replaces a file."""
    try:
        os.link(aside, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        raise
    except OSError:
        return False
    os.unlink(aside, dir_fd=directory)
    return True


@dataclass
class _Attempt:
    """How far an installation got. Each step is noted before it is taken, so an interruption can't hide it."""

    previous: _Definition | None
    stopping: bool = False
    published: _Definition | None = None
    starting: bool = False
    started: bool = False


def _publish(path: Path, data: bytes, attempt: _Attempt, previous: _Definition | None) -> None:
    """Give a complete file the name, which has to be free, or to belong to `previous`. Never replace another file."""
    temporary = _hidden_name()
    try:
        os.makedirs(path.parent, exist_ok=True)
        with _directory(path) as directory:
            fd = open_private_file(directory, temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            try:
                with os.fdopen(fd, "wb") as file:
                    file.write(data)
                    file.flush()
                    os.fsync(file.fileno())
                    info = os.fstat(file.fileno())
                attempt.published = _Definition(data, info.st_dev, info.st_ino)  # From now on, the disk can have it.
                if previous is None:
                    os.link(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
                else:
                    with _taken(directory, path.name, previous):
                        os.link(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            finally:
                with suppress(OSError):
                    os.unlink(temporary, dir_fd=directory)
            os.fsync(directory)
    except FileExistsError:
        raise ToolgateError("service_not_owned") from None
    except OSError:
        raise ToolgateError("storage_failed") from None


def _remove(path: Path, expected: _Definition) -> None:
    try:
        with _directory(path) as directory:
            with _taken(directory, path.name, expected):
                pass
            os.fsync(directory)
    except OSError:
        raise ToolgateError("storage_failed") from None


# What the managers report. All of it is untrusted, and it can contain secrets of other jobs, so nothing quotes it.


def _is_path_of(manager: _Manager, reported: str) -> bool:
    return reported in (str(manager.definition), os.path.realpath(manager.definition))


def _read_launchd(manager: _Manager, definition: _Definition | None, code: int | None, text: str) -> _Job:
    """Read `launchctl print`. Its format is not a promise of macOS, so anything unexpected proves nothing."""
    if code == 113:  # There is no such job.
        return _Job("missing")
    if code != 0:
        return _Job("unknown")
    paths = re.findall(r"^\tpath = (.*)$", text, re.MULTILINE)
    programs = re.findall(r"^\tprogram = (.*)$", text, re.MULTILINE)
    arguments = re.findall(r"^\targuments = \{\n((?:\t\t.*\n)*)\t\}$", text, re.MULTILINE)
    if not len(paths) == len(arguments) == 1 or len(programs) > 1:
        return _Job(manager.active)
    if definition is None or not _is_path_of(manager, paths[0]):
        return _Job(manager.active, "other")
    try:
        expected = plistlib.loads(definition.data)["ProgramArguments"]
    except (ValueError, KeyError, TypeError, ExpatError):
        return _Job(manager.active)
    same = programs in ([], expected[:1]) and [line[2:] for line in arguments[0].split("\n")[:-1]] == expected
    return _Job(manager.active, "own" if same else "other")


_PROPERTIES = ("LoadState", "ActiveState", "FragmentPath", "NeedDaemonReload")


def _read_systemd(manager: _Manager, definition: _Definition | None, code: int | None, text: str) -> _Job:
    """Read `systemctl show`. Only an explicit `not-found` means that there is no unit."""
    lines = [line.partition("=")[::2] for line in text.removesuffix("\n").split("\n")]
    commands = [value for name, value in lines if name == "ExecStart"]
    values = {name: value for name, value in lines if name != "ExecStart"}
    if code != 0 or set(values) != set(_PROPERTIES) or len(values) + len(commands) != len(lines):
        return _Job("unknown")
    loaded, active, fragment, outdated = (values[name] for name in _PROPERTIES)
    if active not in ("active", "inactive", "failed", "activating", "deactivating", "reloading"):
        return _Job("unknown")
    state = {"active": manager.active, "inactive": "inactive", "failed": "inactive"}.get(active, "changing")
    if loaded == "not-found" and not fragment:
        # A unit that failed keeps that state after its file is gone. One that still runs is not missing.
        return _Job("missing") if state == "inactive" else _Job(state, "other")
    if definition is None or loaded == "masked" or not _is_path_of(manager, fragment):
        return _Job(state, "other")
    if loaded != "loaded" or outdated != "no":  # What systemd has loaded can be from an earlier file.
        return _Job(state)
    expected = _systemd_command(definition.data)
    same = expected is not None and len(commands) == 1 and commands[0].startswith(expected)
    return _Job(state, "own" if same else "other")


def _systemd_command(data: bytes) -> str | None:
    """Return how `systemctl show` begins the command of a definition. It joins the arguments without quotes."""
    lines = re.findall(r'^ExecStart=((?:"(?:[^"\\]|\\.)*" ?)+)$', data.decode(errors="replace"), re.MULTILINE)
    if len(lines) != 1:
        return None
    words = [re.sub(r"\\(.)", r"\1", word) for word in re.findall(r'"((?:[^"\\]|\\.)*)"', lines[0])]
    words = [word.replace("%%", "%") for word in words]  # `$$` stays until the command starts.
    return f"{{ path={words[0]} ; argv[]={' '.join(words)} ; ignore_errors=no ; "


# Commands


def _environment() -> dict[str, str]:
    session = {name: os.environ[name] for name in _SESSION_VARIABLES if name in os.environ}
    return session | {"PATH": process.SYSTEM_PATH}


def _execute(argv: list[str]) -> int | None:
    return process.exit_code(argv, _environment(), _COMMAND_SECONDS)


def _inspect(manager: _Manager, definition: _Definition | None, seconds: float = _COMMAND_SECONDS) -> _Job:
    code, data = process.output(manager.probe, _environment(), seconds, _MAX_REPORT_BYTES)
    return manager.read(manager, definition, code, os.fsdecode(data))


def _require(argv: list[str]) -> None:
    if _execute(argv) != 0:
        raise ToolgateError("service_manager_failed")


def _refuse_other(job: _Job) -> None:
    if job.owner == "other":
        raise ToolgateError("service_conflict")


def _require_free_name(manager: _Manager) -> None:
    """Refuse to install next to a job or unit that this module has no definition of."""
    state = _inspect(manager, None).state
    if state == "unknown":
        raise ToolgateError("service_manager_failed", "Nothing was changed.")
    if state != "missing":
        raise ToolgateError("service_conflict", "Nothing was changed.")


def _require_same_file(manager: _Manager, definition: _Definition, detail: str | None = None) -> None:
    """Refuse to go on if the path no longer has exactly this file. Managers only know the path or the name."""
    if not _is_at(manager.definition, definition):
        raise ToolgateError("service_not_owned", detail)


def _require_startable(manager: _Manager, definition: _Definition) -> None:
    """Refuse to start without a clear report that the start is about this definition.

    An unclear answer is no permission here. Only the wait for readiness can ask again. The file is checked last,
    because it can change while the manager answers. It can still change between this check and the start.
    """
    job = _inspect(manager, definition)
    _refuse_other(job)
    if job != manager.startable:
        raise ToolgateError("service_manager_failed")
    _require_same_file(manager, definition)


def _stop(manager: _Manager, definition: _Definition, attempt: _Attempt | None = None) -> None:
    """Stop the job of exactly this definition and wait for its end. `bootout` returns before that."""
    job = _inspect(manager, definition)
    if job.state == "missing":
        return
    if job.state == "unknown":
        raise ToolgateError("service_manager_failed", "Nothing was changed.")
    if job.owner != "own":
        raise ToolgateError("service_conflict", "Nothing was changed.")
    _require_same_file(manager, definition, "Nothing was changed.")  # `disable` makes systemd read the file again.
    if attempt:
        attempt.stopping = True
    # systemd also has to forget a unit that is enabled, or that waits for its next restart.
    if _execute(manager.stop) in manager.stop_codes:
        deadline = time.monotonic() + _STOP_SECONDS
        while time.monotonic() < deadline:
            job = _inspect(manager, definition)
            _refuse_other(job)
            if job.stopped:
                return
            time.sleep(_POLL_SECONDS)
    raise ToolgateError("service_manager_failed")


def _wait(manager: _Manager, definition: _Definition, ready: Callable[[float], bool]) -> dict[str, Any]:
    """Wait until the gateway answers and the manager has the job, and return both. A late answer doesn't count."""
    deadline = time.monotonic() + _READY_SECONDS
    result: dict[str, Any] = {"healthy": False, "state": "unknown", "job_verified": False, "gateway_ready": False}
    while (left := deadline - time.monotonic()) > 0:
        answered = ready(min(left, _PROBE_SECONDS))
        if (left := deadline - time.monotonic()) <= 0:
            break
        result["gateway_ready"] = answered
        job = _inspect(manager, definition, min(left, _COMMAND_SECONDS))  # After the answer, which can be another's.
        _refuse_other(job)
        if (left := deadline - time.monotonic()) <= 0:
            break
        result |= _public(job)
        if answered and job == _Job(manager.active, "own"):
            return {**result, "healthy": True}
        time.sleep(min(left, _POLL_SECONDS))
    return result


def _public(job: _Job) -> dict[str, Any]:
    return {"state": "inactive" if job.stopped else job.state, "job_verified": job.owner == "own"}


def install(command: str, config: str, ready: Callable[[float], bool], *, dry_run: bool) -> dict[str, Any]:
    """Install and start the service. It stops only a job that the manager reports as that of the own definition."""
    manager = _manager()
    data = manager.render(command, config)
    previous = _installed(manager.definition)
    result: dict[str, Any] = {"manager": manager.name, "definition": str(manager.definition)}
    if dry_run:
        commands = [*([manager.stop] if previous else []), *manager.reload, manager.start]
        return {**result, "dry_run": True, "content": data.decode(), "commands": commands, **_condition(previous)}
    if previous is None:
        _require_free_name(manager)
    attempt = _Attempt(previous)
    try:
        if previous:
            _stop(manager, previous, attempt)
        if ready(_PROBE_SECONDS):  # Something answers, so this gateway could not listen. The answer proves no owner.
            raise ToolgateError("port_unavailable", "Check the port, and who is responsible for what answers there.")
        _publish(manager.definition, data, attempt, previous)
        assert attempt.published is not None
        for argv in manager.reload:
            _require(argv)
        _require_startable(manager, attempt.published)
        attempt.starting = True
        _require(manager.start)
        attempt.started = True
        outcome = _wait(manager, attempt.published, ready)
        _require_same_file(manager, attempt.published)  # The answers were about a file that can be gone by now.
        return {**result, **outcome}
    except BaseException as exc:
        try:
            notes = _undo(manager, attempt)
        except KeyboardInterrupt:  # Also the first one, after another error.
            notes = ["The installation was not cleaned up completely.", *_warning(attempt)]
            raise Interrupted(" ".join(notes)) from None
        if isinstance(exc, ToolgateError):
            raise ToolgateError(exc.code, " ".join(filter(None, [exc.detail, *notes]))) from None
        if isinstance(exc, KeyboardInterrupt) and notes:
            raise Interrupted(" ".join(notes)) from None
        raise


def _condition(definition: _Definition | None) -> dict[str, str]:
    """Say what a preview can't know, because it doesn't ask the manager."""
    if definition is None:
        return {}
    return {"condition": "The stop command runs only if the service manager confirms that the job is this service."}


def _undo(manager: _Manager, attempt: _Attempt) -> list[str]:
    """Clean up on disk, and return what the person has to know.

    This never stops a job. The definition on disk is what a later command compares the job with. So the new one stays
    if its job can be running, and the earlier one comes back only if nothing else has the name.
    """
    path, previous, published = manager.definition, attempt.previous, attempt.published
    if published is None or _is_at(path, previous):  # The new definition never got the name.
        return _warning(attempt)
    notes = []
    if _is_at(path, published):
        job = _inspect(manager, published)
        ours = job.owner == "own" or attempt.starting and job.owner != "other"
        if ours and (attempt.started or not job.stopped):
            stopped = ["The earlier service was stopped."] if attempt.stopping else []
            return ["The new definition was kept, because its service may be running.", *stopped, _CHECK]
        free = job.stopped and job.owner != "other"
        with suppress(ToolgateError):  # Also raised if only the last step failed, so look at the result.
            _remove(path, published)
        with suppress(ToolgateError):
            if previous and free:
                _publish(path, previous.data, _Attempt(None), None)
        if not free:
            notes.append("Something else may have the name mcp-toolgate now. It was not stopped.")
        for argv in manager.reload:
            _execute(argv)
    elif attempt.starting:
        notes.append("The new service may be running, and it was not stopped.")
    if previous and not _has_data(path, previous.data):
        notes.append("The earlier definition is no longer installed.")
    if _is_at(path, published):
        notes.append("The new definition could not be removed.")
    return [*notes, *_warning(attempt)]


_CHECK = "Check service status, and fix the cause before you repeat service install."


def _has_data(path: Path, data: bytes) -> bool:
    try:
        definition = _installed(path)
    except ToolgateError:
        return False
    return definition is not None and definition.data == data


def _is_at(path: Path, definition: _Definition | None) -> bool:
    try:
        return _installed(path) == definition
    except ToolgateError:
        return False


def _warning(attempt: _Attempt) -> list[str]:
    if not attempt.stopping:
        return []
    return ["The service that was installed before may be stopped now, and it was not started again.", _CHECK]


def uninstall(*, dry_run: bool) -> dict[str, Any]:
    """Stop the service and remove its definition. Logins, client keys, the configuration and the log stay."""
    manager = _manager()
    definition = _installed(manager.definition)
    result: dict[str, Any] = {"manager": manager.name, "definition": str(manager.definition)}
    if dry_run:
        commands = [manager.stop, *manager.reload] if definition else []
        would = {"would_remove": definition is not None, "commands": commands}
        return {**result, "dry_run": True, **would, **_condition(definition)}
    if definition:  # Without the definition, a job with this name is someone else's.
        _stop(manager, definition)
        try:
            _remove(manager.definition, definition)
        except ToolgateError as exc:
            raise ToolgateError(exc.code, " ".join(filter(None, [exc.detail, "The service was stopped."]))) from None
        for argv in manager.reload:
            if _execute(argv) != 0:
                raise ToolgateError("service_manager_failed", "The service was stopped, and its definition is removed.")
    return {**result, "removed": definition is not None}


def status(ready: Callable[[float], bool], *, dry_run: bool) -> dict[str, Any]:
    manager = _manager()
    definition = _installed(manager.definition)
    result: dict[str, Any] = {
        "manager": manager.name, "definition": str(manager.definition), "installed": definition is not None,
    }  # fmt: skip
    if dry_run:
        return {**result, "dry_run": True, "commands": [manager.probe]}
    return {**result, **_public(_inspect(manager, definition)), "gateway_ready": ready(_PROBE_SECONDS)}
