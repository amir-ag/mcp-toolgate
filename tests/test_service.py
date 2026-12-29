"""The background service, with fakes for both managers, the home directory, the command and the gateway."""

import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import write_config
from mcp_toolgate import cli, permissions, process, service
from mcp_toolgate.errors import ToolgateError

URL = "https://mcp.example.com/mcp"
PLATFORM = sys.platform
ODD = "/opt/tool gate/50% of $HOME/${x}"


PROBES = {"print", "show"}
ELSEWHERE = "/elsewhere/mcp-toolgate"


class Manager:
    """Keeps the state that `launchctl` or `systemctl` would have, and lets the gateway answer while it is active.

    There is one job with the name. It can belong to someone else, and then the real commands could still stop it.
    """

    def __init__(self, platform: str) -> None:
        self.platform = platform
        self.calls: list[list[str]] = []
        self.active = False
        self.loaded: bytes | None = None  # The definition that the manager has read.
        self.foreign: str | bool = False  # Whether the job is someone else's. "command": it came from the same path.
        self.intruder = False  # Whether someone else's job takes the name right before the start.
        self.broken: set[str] = set()  # Subcommands that fail.
        self.reply: tuple[int | None, str] | None = None  # What a probe gets instead of the truth.
        self.answers = True  # Whether the started gateway answers.
        self.other_gateway = False
        self.stopped_foreign = False
        self.environments: list[dict[str, str]] = []
        self.before = lambda action: None  # Runs before each command.
        self.after = lambda action: None  # Runs when an answer is complete, but before anyone gets it.

    def __call__(self, argv, environment, seconds) -> int | None:
        assert 0 < seconds <= 60
        self.calls.append(list(argv))
        self.environments.append(dict(environment))
        action = self.actions[-1]
        assert action not in PROBES, "only `output` can read what the manager reports"
        self.before(action)
        if action in ("bootstrap", "enable") and self.intruder:
            self.active = self.foreign = True
        if action in self.broken:
            return 1
        if action == "daemon-reload":
            self.loaded = definition().read_bytes() if definition().exists() else None
        if action in ("bootstrap", "enable"):
            if self.active:
                return 5 if self.platform == "darwin" else 0  # systemd has nothing to do then.
            self.loaded, self.active = definition().read_bytes(), True
        if action in ("bootout", "disable"):
            self.stopped_foreign |= bool(self.foreign)
            self.active = False
        return 0

    def output(self, argv, environment, seconds, limit) -> tuple[int | None, bytes]:
        assert 0 < seconds <= 60 and 0 < limit <= 1024 * 1024
        self.calls.append(list(argv))
        self.environments.append(dict(environment))
        self.before(self.actions[-1])
        if self.actions[-1] in self.broken:
            return 1, b"secret-marker"
        code, text = self.reply or self.report()
        self.after(self.actions[-1])
        return code, text.encode()

    def report(self) -> tuple[int, str]:
        return self._print() if self.platform == "darwin" else self._show()

    def _job(self) -> tuple[str, list[str]]:
        path = ELSEWHERE if self.foreign and self.foreign != "command" else str(definition())
        if self.foreign or self.loaded is None:
            return path, ["/foreign/program", "secret-marker"]
        return path, arguments(self.loaded, self.platform)

    def _print(self) -> tuple[int, str]:
        if not self.active:
            return 113, ""
        path, command = self._job()
        lines = "".join(f"\t\t{word}\n" for word in command)
        return 0, (
            f"gui/501/mcp-toolgate = {{\n\tactive count = 1\n\tpath = {path}\n\ttype = LaunchAgent\n"
            f"\tstate = running\n\n\tprogram = {command[0]}\n\targuments = {{\n{lines}\t}}\n\n"
            "\tinherited environment = {\n\t\tTOKEN => secret-marker\n\t\tpath = /x\n\t}\n\n\tpid = 7\n}\n"
        )

    def _show(self) -> tuple[int, str]:
        if not self.active and not self.foreign and not definition().exists():
            return 0, MISSING
        if self.loaded is None and not self.foreign:
            self.loaded = definition().read_bytes()
        outdated = not self.foreign and definition().exists() and definition().read_bytes() != self.loaded
        path, command = self._job()
        command = [command[0], *(word.replace("$", "$$") for word in command[1:])]
        return 0, unit(
            "loaded", "active" if self.active else "inactive", path,
            outdated="yes" if outdated else "no",
            start=f"{{ path={command[0]} ; argv[]={' '.join(command)} ; ignore_errors=no ; start_time=[n/a] ; pid=0 }}",
        )  # fmt: skip

    @property
    def actions(self) -> list[str]:
        return [argv[1] if argv[0] == "launchctl" else argv[2] for argv in self.calls]

    @property
    def changes(self) -> list[str]:
        return [action for action in self.actions if action not in PROBES]

    def ready(self, seconds: float = 2) -> bool:
        assert 0 < seconds <= 2
        answered = self.other_gateway or (self.active and self.answers)
        self.after("ready")
        return answered


def unit(load: str, active: str, path: str = "", *, outdated: str = "no", start: str = "") -> str:
    """Return what `systemctl show` prints for these properties."""
    text = f"LoadState={load}\nActiveState={active}\nFragmentPath={path}\nNeedDaemonReload={outdated}\n"
    return f"ExecStart={start}\n{text}" if start else text


MISSING = unit("not-found", "inactive")


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SECRET_MARKER", "marker")
    return home


@pytest.fixture(params=["darwin", "linux"])
def manager(request, home, monkeypatch) -> Manager:
    manager = Manager(request.param)
    monkeypatch.setattr(service, "_PLATFORM", request.param)  # Everything else still sees the real one.
    monkeypatch.setattr(service.os, "geteuid", lambda uid=os.geteuid(): uid or 501)
    monkeypatch.setattr(process, "exit_code", manager)
    monkeypatch.setattr(process, "output", manager.output)
    monkeypatch.setattr(service, "launcher", lambda: f"{ODD}/bin/mcp-toolgate")
    monkeypatch.setattr(service, "_READY_SECONDS", 0.05)
    monkeypatch.setattr(service, "_STOP_SECONDS", 0.05)
    monkeypatch.setattr(service, "_POLL_SECONDS", 0.01)
    monkeypatch.setattr(cli, "_gateway_ready", lambda settings, seconds: manager.ready(seconds))
    monkeypatch.setattr(cli.audit, "silence_logging", lambda: None)
    yield manager
    assert not manager.stopped_foreign


@pytest.fixture
def path(tmp_path, state) -> Path:
    directory = tmp_path.resolve() / "with space"
    directory.mkdir()
    return write_config(directory, URL, state)


@pytest.fixture
def run(capsys, path):
    def run(*argv) -> tuple[int, dict]:
        code = cli.main(["service", *argv, "--config", str(path), "--json"])
        output = capsys.readouterr()
        assert output.err == "" and "marker" not in output.out
        reply = json.loads(output.out)
        assert reply["command"] in (None, f"service {argv[0]}")
        return code, reply.get("result") or reply["error"]

    return run


def definition() -> Path:
    return service._manager().definition


def systemd_words(line: str) -> list[str]:
    """Undo the quoting like systemd does: words, specifiers, and then variables, which it skips in the program path."""
    words = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
    assert " ".join(f'"{word}"' for word in words) == line
    words = [re.sub(r"\\(.)", r"\1", word) for word in words]
    for word in words:
        assert "%" not in word.replace("%%", "")
    for word in words[1:]:
        assert "$" not in word.replace("$$", "")
    words = [word.replace("%%", "%") for word in words]
    return [words[0], *(word.replace("$$", "$") for word in words[1:])]


def arguments(data: bytes, platform: str) -> list[str]:
    if platform == "darwin":
        return plistlib.loads(data)["ProgramArguments"]
    [line] = re.findall(r"^ExecStart=(.*)$", data.decode(), re.MULTILINE)
    return systemd_words(line)


@pytest.mark.parametrize("config", ["/home/a/config.toml", f"{ODD}/config.toml", '/a "b" \\c/ü&<>.toml'])
@pytest.mark.parametrize("command", ["/usr/bin/mcp-toolgate", f"{ODD}/bin/mcp-toolgate"])
def test_paths_survive_both_formats(command, config):
    expected = [command, "serve", "--config", config]
    assert arguments(service.render_launchd(command, config), "darwin") == expected
    assert arguments(service.render_systemd(command, config), "linux") == expected


@pytest.mark.parametrize("render", [service.render_launchd, service.render_systemd])
def test_paths_that_no_format_can_hold_are_refused(render):
    for command, config in [
        ("/bin/x", "/a\nExecStart=/bin/y"), ("/bin/x\n", "/a"), ("/bin/x", "/\udcff"), ("bin/x", "/a"), ("/bin/x", "a"),
    ]:  # fmt: skip
        with pytest.raises(ToolgateError) as error:
            render(command, config)
        assert error.value.code == "service_path_unsupported"


def test_systemd_refuses_quotes_in_the_program_path():
    for command in ('/a"b', "/a'b", "/a\\b"):
        with pytest.raises(ToolgateError):
            service.render_systemd(command, "/a")


def test_restarts_are_bounded():
    unit = service.render_systemd("/bin/x", "/a").decode()
    assert "Restart=on-failure\n" in unit and "StartLimitBurst=3\n" in unit and "StartLimitIntervalSec=120\n" in unit
    assert "User=" not in unit and "Environment" not in unit and "keychain" not in unit
    definition = plistlib.loads(service.render_launchd("/bin/x", "/a"))
    assert definition["RunAtLoad"] is True and "KeepAlive" not in definition
    assert "EnvironmentVariables" not in definition and "UserName" not in definition


def test_install_status_uninstall(manager, run, path, state):
    code, result = run("install")
    assert code == 0 and result["healthy"] and result["gateway_ready"]
    assert manager.changes == (["bootstrap"] if manager.platform == "darwin" else ["daemon-reload", "enable"])
    installed = definition()
    assert installed.is_relative_to(Path.home()) and installed.stat().st_mode & 0o777 == 0o600
    expected = [f"{ODD}/bin/mcp-toolgate", "serve", "--config", str(path)]
    assert arguments(installed.read_bytes(), manager.platform) == expected
    code, result = run("status")
    assert code == 0 and result["installed"] and result["gateway_ready"]
    assert result["state"] == ("loaded" if manager.platform == "darwin" else "active") and result["job_verified"]

    state.mkdir(mode=0o700)
    (state / "kept").write_text("login")
    manager.calls.clear()
    code, result = run("uninstall")
    assert code == 0 and result["removed"] and not installed.exists()
    assert manager.changes == (["bootout"] if manager.platform == "darwin" else ["disable", "daemon-reload"])
    assert (state / "kept").read_text() == "login" and path.exists()
    assert run("uninstall")[1]["removed"] is False
    assert run("status")[1]["installed"] is False
    assert not any("marker" in str(environment) for environment in manager.environments)


def test_commands_only_address_the_session_of_this_person(manager, run):
    run("install")
    run("uninstall")
    for argv in manager.calls:
        if manager.platform == "darwin":
            assert argv[0] == "launchctl" and argv[2].startswith("gui/")
        else:
            assert argv[:2] == ["systemctl", "--user"]


def test_dry_run_changes_nothing(manager, run, home):
    for action in ("install", "status", "uninstall"):
        code, result = run(action, "--dry-run")
        assert code == 0 and result["dry_run"] and not manager.calls and not list(home.iterdir())
    code, result = run("install", "--dry-run")
    planned = result["commands"]
    content = result["content"].encode()
    run("install")
    assert [argv for argv in manager.calls if argv in planned] == planned
    assert definition().read_bytes() == content
    manager.calls.clear()
    assert run("uninstall", "--dry-run")[1]["would_remove"] and not manager.calls and definition().exists()


def test_second_install_replaces_the_first(manager, run, tmp_path):
    run("install")
    manager.calls.clear()
    code, result = run("install")
    assert code == 0 and result["healthy"]
    if manager.platform == "darwin":
        assert manager.changes == ["bootout", "bootstrap"]
    else:
        assert manager.changes == ["disable", "daemon-reload", "enable"]
    assert [entry.name for entry in definition().parent.iterdir()] == [definition().name]


def test_failed_start_leaves_nothing_new(manager, run):
    start = "bootstrap" if manager.platform == "darwin" else "enable"
    manager.broken = {start}
    code, error = run("install")
    assert code == 1 and error["code"] == "service_manager_failed" and not definition().exists()
    manager.broken = set()
    run("install")
    before = definition().read_bytes()
    manager.broken = {start}
    code, error = run("install")
    assert code == 1 and definition().read_bytes() == before
    # The earlier service was stopped for the replacement. The error says so, and what to check.
    assert not manager.active and "may be stopped now" in error["message"] and "service status" in error["message"]


# Jobs of someone else with the same name


def snapshot(home: Path) -> list[Path]:
    return sorted(home.rglob("*"))


def test_uninstall_without_a_definition_does_nothing(manager, run, home):
    manager.active = manager.foreign = True
    assert run("uninstall", "--dry-run")[1]["commands"] == []
    code, result = run("uninstall")
    assert code == 0 and result["removed"] is False
    assert not manager.calls and manager.active and not snapshot(home)


def test_first_install_refuses_an_active_job(manager, run, home):
    manager.active = manager.foreign = True
    code, error = run("install")
    assert code == 1 and error["code"] == "service_conflict" and "Nothing was changed" in error["message"]
    assert not {"bootout", "disable", "launchctl", "systemctl"} & set(re.findall(r"\w+", error["message"]))
    assert not manager.changes and manager.active and not snapshot(home)


def test_first_install_refuses_an_unclear_state(manager, run, home):
    manager.active = manager.foreign = True
    manager.broken = PROBES
    code, error = run("install")
    assert code == 1 and error["code"] == "service_manager_failed" and "Nothing was changed" in error["message"]
    assert not manager.changes and manager.active and not snapshot(home)


def test_first_install_refuses_a_unit_that_is_only_not_active(manager, run, home):
    manager.foreign = True
    code, reply = run("install")
    if manager.platform == "linux":
        assert code == 1 and reply["code"] == "service_conflict" and not manager.changes and not snapshot(home)
    else:
        assert "bootout" not in manager.changes and not definition().exists()


def test_failure_before_the_start_stops_nothing(manager, run, monkeypatch):
    def fail(*args):
        manager.active = manager.foreign = True  # Someone else was faster.
        raise OSError("marker")

    monkeypatch.setattr(service, "open_private_file", fail)
    code, error = run("install")
    assert code == 1 and error["code"] == "storage_failed"
    assert not {"bootout", "disable", "bootstrap", "enable"} & set(manager.changes)
    assert manager.active and not definition().exists()


def test_conflict_at_the_start_stops_nothing(manager, run):
    manager.intruder = True
    code, error = run("install")
    # launchd refuses the start. systemd has nothing to do, so only the check of the job finds it.
    assert code == 1 and error["code"] == {"darwin": "service_manager_failed", "linux": "service_conflict"}[
        manager.platform
    ] and "It was not stopped" in error["message"]
    assert not {"bootout", "disable"} & set(manager.changes)
    assert manager.active and not definition().exists()


def test_failed_first_command_stops_nothing(manager, run):
    manager.broken = {"daemon-reload", "bootstrap"}
    code, error = run("install")
    assert code == 1 and error["message"].endswith("Check service status.")  # Nothing else to report.
    assert not {"enable", "disable", "bootout"} & set(manager.changes) and not definition().exists()


def test_conflict_during_a_replacement_lasts(manager, run, home):
    """The earlier definition must not come back, because the job with the name is someone else's."""
    run("install")
    manager.calls.clear()
    manager.intruder = True
    code, error = run("install")
    stop, start = ("bootout", "bootstrap") if manager.platform == "darwin" else ("disable", "enable")
    assert code == 1 and "may be stopped now" in error["message"]
    assert manager.changes.count(stop) == 1 and manager.changes.index(stop) < manager.changes.index(start)
    assert "no longer installed" in error["message"] and manager.active and not definition().exists()
    for _ in range(2):
        manager.calls.clear()
        assert stop not in str(run("install", "--dry-run")[1]["commands"])
        assert run("uninstall", "--dry-run")[1]["commands"] == [] and not manager.calls
        assert run("install")[1]["code"] == "service_conflict"
        assert run("uninstall")[1]["removed"] is False
        assert run("status")[1]["job_verified"] is False and not manager.changes
    assert manager.active and not [path for path in snapshot(home) if path.is_file()]
    manager.active = manager.foreign = manager.intruder = False  # The other program ends by itself.
    assert run("install")[1]["healthy"] is True


@pytest.mark.parametrize("foreign", [True, "command"])
def test_replaced_job_is_never_stopped(manager, run, foreign):
    """The definition is still the own one, but someone loaded another job, maybe even from the same path."""
    run("install")
    before = service._installed(definition())
    manager.foreign = foreign
    manager.calls.clear()
    for action in ("install", "uninstall"):
        code, preview = run(action, "--dry-run")
        assert code == 0 and not manager.calls and "only if the service manager confirms" in preview["condition"]
    for action in ("install", "uninstall", "install"):
        code, error = run(action)
        assert code == 1 and error["code"] == "service_conflict" and "Nothing was changed" in error["message"]
        assert "may be stopped" not in error["message"]
    code, result = run("status")
    assert code == 0 and result["installed"] and result["job_verified"] is False and result["state"] != "inactive"
    assert not manager.changes and manager.active and service._installed(definition()) == before


def test_job_that_is_replaced_during_the_stop_stays(manager, run):
    run("install")
    manager.calls.clear()

    def replace(action):
        if action in PROBES and manager.changes:
            manager.active = manager.foreign = True

    manager.before = replace
    assert run("uninstall")[1]["code"] == "service_conflict"
    assert len(manager.changes) == 1 and manager.active and definition().exists()


def ambiguous(platform: str) -> list[tuple[int | None, str]]:
    """Return reports about an active job that don't prove whose it is."""
    if platform == "darwin":
        path, command = f"\tpath = {definition()}\n", "\targuments = {\n\t\t/x\n\t}\n"
        return [(None, ""), (1, ""), (-9, ""), (0, ""), (0, path), (0, command), (0, path * 2 + command)]
    path = str(definition())
    return [
        (None, ""), (1, ""), (-9, MISSING), (0, ""), (0, unit("loaded", "active", path)),
        (0, unit("error", "active", path)), (0, unit("loaded", "active", path) * 2),
        (0, unit("not-found", "active")), (0, unit("loaded", "strange", path)),
        (0, unit("loaded", "active", path, outdated="yes", start="{ path=/x ; argv[]=/x ; ignore_errors=no ; }")),
    ]  # fmt: skip


def test_job_without_clear_evidence_is_not_stopped(manager, run):
    run("install")
    before = service._installed(definition())
    manager.calls.clear()
    for reply in ambiguous(manager.platform):
        manager.reply = reply
        for action in ("install", "uninstall"):
            code, error = run(action)
            assert code == 1 and error["code"] in ("service_conflict", "service_manager_failed"), reply
        assert run("status")[1]["job_verified"] is False
    assert not manager.changes and manager.active and service._installed(definition()) == before


@pytest.mark.parametrize("manager", ["linux"], indirect=True)
def test_outdated_unit_is_not_stopped(manager, run):
    """Everything looks right, but systemd says that the file is not the one that it has loaded."""
    run("install")
    _, text = manager._show()
    manager.calls.clear()
    manager.reply = 0, text.replace("NeedDaemonReload=no", "NeedDaemonReload=yes")
    assert run("uninstall")[1]["code"] == "service_conflict" and not manager.changes and definition().exists()


def test_start_without_a_clear_result_keeps_the_new_definition(manager, run):
    """The job can be running. Without its definition, nothing could ever stop it."""

    def lose_contact(action):
        if action in ("bootstrap", "enable"):
            manager.active, manager.loaded = True, definition().read_bytes()
            manager.broken = {action, *PROBES}

    manager.before = lose_contact
    code, error = run("install")
    assert code == 1 and "The new definition was kept" in error["message"] and definition().exists()
    manager.broken, manager.before = set(), lambda action: None
    assert run("uninstall")[1]["removed"] is True and not manager.active


# Only `not-found` frees a name


UNCLEAR = [
    (None, ""), (None, MISSING), (-9, MISSING), (1, ""), (2, MISSING), (4, MISSING), (0, ""),
    (0, "LoadState=not-found\n"), (0, "ActiveState=inactive\n"), (0, MISSING * 2), (0, unit("", "inactive")),
    (0, unit("not-found", "")),
    (0, unit("not-found", "active")), (0, unit("not-found", "activating")), (0, unit("not-found", "inactive", "/x")),
    (0, unit("masked", "inactive")), (0, unit("masked", "inactive", "/dev/null")), (0, unit("error", "inactive")),
    (0, unit("bad-setting", "inactive", ELSEWHERE)), (0, unit("loaded", "inactive", ELSEWHERE)),
    (0, unit("loaded", "failed", ELSEWHERE)), (0, unit("stub", "inactive")), (0, f"{MISSING}noise\n"),
]  # fmt: skip


@pytest.mark.parametrize("manager", ["linux"], indirect=True)
@pytest.mark.parametrize("reply", UNCLEAR)
def test_systemd_name_is_not_free_without_proof(manager, run, home, reply):
    manager.reply = reply
    code, error = run("install")
    assert code == 1 and error["code"] in ("service_conflict", "service_manager_failed")
    assert "Nothing was changed" in error["message"] and not manager.changes and not snapshot(home)


@pytest.mark.parametrize("manager", ["linux"], indirect=True)
def test_unit_that_failed_and_was_removed_is_missing(manager, run):
    """systemd remembers the failure of a unit without a file. That does not take the name."""
    manager.reply = 0, unit("not-found", "failed")

    def load(action):
        if action in PROBES and manager.changes == ["daemon-reload"]:  # Now it has the new file, but still failed.
            code, text = manager.report()
            assert "LoadState=loaded\n" in text and "ActiveState=inactive\n" in text
            manager.reply = code, text.replace("ActiveState=inactive", "ActiveState=failed")
        elif action == "enable":
            manager.reply = None

    manager.before = load
    assert run("install")[1]["healthy"] is True and manager.changes == ["daemon-reload", "enable"]


@pytest.mark.parametrize("manager", ["darwin"], indirect=True)
@pytest.mark.parametrize("code", [None, -9, 1, 5, 64, 125])
def test_launchd_name_is_not_free_without_proof(manager, run, home, code):
    manager.reply = code, ""
    error = run("install")[1]
    assert error["code"] == "service_manager_failed" and not manager.changes and not snapshot(home)


# The start needs its own clear answer, after the new definition has its name


def owned(text: str) -> tuple[int, str]:
    """Return the report about a loaded job with exactly the installed definition."""
    words = arguments(definition().read_bytes(), "darwin")
    lines = "".join(f"\t\t{word}\n" for word in words)
    return 0, f"\tpath = {definition()}\n\tprogram = {words[0]}\n\targuments = {{\n{lines}\t}}\n"


SECOND = {  # What only the probe between the publication and the start gets, made from the true report.
    "darwin": {
        "timeout": lambda text: (None, ""), "signal": lambda text: (-9, text), "error": lambda text: (1, text),
        "refused": lambda text: (125, text), "empty": lambda text: (0, ""), "loaded": owned,
        "no path": lambda text: (0, owned(text)[1].replace("path", "other")),
        "twice": lambda text: (0, owned(text)[1] * 2),
    },
    "linux": {
        "timeout": lambda text: (None, ""), "signal": lambda text: (-9, text), "error": lambda text: (2, ""),
        "error with a report": lambda text: (2, text), "empty": lambda text: (0, ""),
        "twice": lambda text: (0, text * 2), "not found": lambda text: (0, MISSING),
        "noise": lambda text: (0, f"{text}noise\n"),
        "outdated": lambda text: (0, text.replace("NeedDaemonReload=no", "NeedDaemonReload=yes")),
        "not loaded": lambda text: (0, text.replace("LoadState=loaded", "LoadState=error")),
        "active": lambda text: (0, text.replace("ActiveState=inactive", "ActiveState=active")),
        "changing": lambda text: (0, text.replace("ActiveState=inactive", "ActiveState=activating")),
        "strange": lambda text: (0, text.replace("ActiveState=inactive", "ActiveState=strange")),
    },
}  # fmt: skip


def at_the_second_probe(manager, act) -> list[int]:
    """Run `act` once, right before the probe that decides about the start. Return a list that then has one entry."""
    before, seen = service._installed(definition()), []

    def check(action):
        if action in PROBES and not seen and service._installed(definition()) not in (None, before):
            seen.append(len(manager.calls))
            act()

    manager.before = check
    return seen


@pytest.mark.parametrize("replaced", [False, True])
@pytest.mark.parametrize(
    ("manager", "answer"),
    [(platform, answer) for platform, answers in SECOND.items() for answer in answers],
    indirect=["manager"],
)
def test_unclear_answer_before_the_start_starts_nothing(manager, run, monkeypatch, answer, replaced):
    """All other answers are true, so a later check would find nothing wrong."""
    if replaced:
        run("install")
        before = definition().read_bytes()
        monkeypatch.setattr(service, "launcher", lambda: "/another/mcp-toolgate")
        manager.calls.clear()

    def act():
        manager.reply = SECOND[manager.platform][answer](manager.report()[1])

    seen = at_the_second_probe(manager, act)
    manager.after = lambda action: action in PROBES and setattr(manager, "reply", None)
    code, error = run("install")
    assert code == 1 and error["code"] == "service_manager_failed" and len(seen) == 1
    assert not started(manager) and not manager.active
    assert ("may be stopped now" in error["message"]) == replaced and "was kept" not in error["message"]
    assert (definition().read_bytes() == before and only_file()) if replaced else not definition().exists()


@pytest.mark.parametrize("visible", [False, True])
@pytest.mark.parametrize("replaced", [False, True])
def test_job_that_takes_the_name_before_the_start_stays_as_it_is(manager, run, visible, replaced):
    """On Linux, a unit from another directory has priority after the reload. It must not be enabled."""
    if replaced:
        run("install")
        manager.calls.clear()

    def act():
        manager.foreign, manager.active = True, manager.platform == "darwin"
        if not visible:
            manager.reply = 2, ""

    seen = at_the_second_probe(manager, act)
    manager.after = lambda action: action in PROBES and setattr(manager, "reply", None)
    code, error = run("install")
    assert code == 1 and error["code"] == ("service_conflict" if visible else "service_manager_failed")
    assert "It was not stopped" in error["message"] and len(seen) == 1 and not started(manager)
    assert manager.active == (manager.platform == "darwin") and not definition().exists()
    assert len({"bootout", "disable"} & set(manager.changes)) == replaced


def test_own_job_that_already_runs_before_the_start_keeps_its_definition(manager, run):
    """Someone else started the new definition. Without the file, nothing could ever stop that job."""

    def act():
        manager.active, manager.loaded = True, definition().read_bytes()

    at_the_second_probe(manager, act)
    code, error = run("install")
    assert code == 1 and error["code"] == "service_manager_failed" and "definition was kept" in error["message"]
    assert not started(manager) and manager.active and definition().exists()
    assert run("uninstall")[1]["removed"] is True and not manager.active


# Files of someone else that appear in between


def put(text: str) -> tuple[int, str]:
    """Replace the definition like another program would, and return what must still be there afterwards."""
    path = definition()
    path.parent.mkdir(parents=True, exist_ok=True)
    other = path.with_name("other")
    other.write_text(text)
    other.chmod(0o600)
    other.rename(path)
    return path.stat().st_ino, text


def now_there() -> tuple[int, str]:
    return definition().stat().st_ino, definition().read_text()


def only_file() -> bool:
    return os.listdir(definition().parent) == [definition().name]


FOREIGN = ["foreign", service._MARKER]  # The mark alone proves nothing.


@pytest.mark.parametrize("text", FOREIGN)
def test_file_that_appears_before_the_first_publication_stays(manager, path, text):
    found = []

    def ready(seconds):
        found.append(put(text))
        return False

    with pytest.raises(ToolgateError) as error:
        install(path, ready)
    assert error.value.code == "service_not_owned" and not started(manager)
    assert now_there() == found[0] and only_file()


@pytest.mark.parametrize("text", FOREIGN)
def test_failure_before_the_publication_removes_nothing(manager, run, monkeypatch, text):
    found = []

    def fail(*args):
        found.append(put(text))
        raise OSError("marker")

    monkeypatch.setattr(service, "open_private_file", fail)
    assert run("install")[1]["code"] == "storage_failed"
    assert now_there() == found[0] and only_file() and not started(manager)


@pytest.mark.parametrize("copy", [False, True])
def test_file_that_was_replaced_before_the_new_publication_stays(manager, run, path, copy):
    """Also an exact copy with another inode is not the file that was checked."""
    run("install")
    text = definition().read_text() if copy else "foreign"
    found = []

    def ready(seconds):
        found.append(put(text))
        return False

    manager.calls.clear()
    with pytest.raises(ToolgateError) as error:
        install(path, ready)
    assert error.value.code == "service_not_owned" and "may be stopped now" in error.value.message
    assert not started(manager) and now_there() == found[0] and only_file()


@pytest.mark.parametrize("replaced", [False, True])
def test_file_that_appears_during_the_start_survives_the_rollback(manager, run, replaced):
    if replaced:
        run("install")
    found = []

    def swap(action):
        if action in ("bootstrap", "enable"):
            found.append(put("foreign"))

    manager.before, manager.broken = swap, {"bootstrap", "enable"}
    code, error = run("install")
    assert code == 1 and ("no longer installed" in error["message"]) == replaced
    assert now_there() == found[0] and only_file()


def test_file_that_appears_during_the_stop_survives_uninstall(manager, run):
    run("install")
    found = []
    manager.before = lambda action: action in ("bootout", "disable") and found.append(put("foreign"))
    code, error = run("uninstall")
    assert code == 1 and error["code"] == "service_not_owned" and "The service was stopped" in error["message"]
    assert now_there() == found[0] and only_file()


def put_from_another_process(kind: str) -> tuple[int, bytes]:
    """Let another program replace the definition, and wait for its end. Return what must still be there afterwards.

    `foreign` is a valid definition with the same name and another program. `copy` only has another inode.
    """
    path = definition()
    data = path.read_bytes()
    if kind == "foreign":
        render = service.render_launchd if path.suffix == ".plist" else service.render_systemd
        data = render("/foreign/program", "/foreign/config").replace(service._MARKER.encode(), b"Someone else's.")
    code = (
        "import os, sys; path, other = sys.argv[1], sys.argv[1] + '.other'\n"
        "with open(os.open(other, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:\n"
        "    file.write(sys.stdin.buffer.read())\n"
        "os.replace(other, path)"
    )
    before = path.stat().st_ino
    subprocess.run([sys.executable, "-I", "-S", "-c", code, str(path)], input=data, check=True, timeout=30)
    assert path.stat().st_ino != before
    return path.stat().st_ino, data


def still_there() -> tuple[int, bytes]:
    return definition().stat().st_ino, definition().read_bytes()


@pytest.mark.parametrize("kind", ["foreign", "copy"])
@pytest.mark.parametrize("replaced", [False, True])
def test_file_that_is_swapped_while_the_manager_answers_is_not_started(manager, run, kind, replaced):
    """The answer is complete and right, but the file is another one before the answer arrives."""
    if replaced:
        run("install")
        manager.calls.clear()
    before, found = service._installed(definition()), []

    def swap(action):
        if action in PROBES and not found and service._installed(definition()) not in (None, before):
            found.append(put_from_another_process(kind))

    manager.after = swap
    code, error = run("install")
    assert code == 1 and error["code"] == "service_not_owned" and len(found) == 1
    assert not started(manager) and not manager.active
    assert ("may be stopped now" in error["message"]) == replaced and "was kept" not in error["message"]
    assert "may be running" not in error["message"]
    assert still_there() == found[0] and only_file()


@pytest.mark.parametrize("kind", ["foreign", "copy"])
@pytest.mark.parametrize("moment", ["ready", "probe"])
@pytest.mark.parametrize("answers", [False, True])
def test_file_that_is_swapped_during_the_wait_is_no_success(manager, run, kind, moment, answers):
    manager.answers, found = answers, []

    def swap(action):
        if not found and started(manager) and action in (PROBES if moment == "probe" else {"ready"}):
            found.append(put_from_another_process(kind))

    manager.after = swap
    code, error = run("install")
    assert code == 1 and error["code"] == "service_not_owned" and len(found) == 1
    assert "new service may be running, and it was not stopped" in error["message"]
    assert manager.active and manager.changes[-1] in ("bootstrap", "enable")
    assert still_there() == found[0] and only_file()


@pytest.mark.parametrize("kind", ["foreign", "copy"])
@pytest.mark.parametrize("action", ["install", "uninstall"])
def test_file_that_is_swapped_before_the_stop_stops_nothing(manager, run, kind, action):
    run("install")
    manager.calls.clear()
    found = []
    manager.after = lambda name: name in PROBES and not found and found.append(put_from_another_process(kind))
    code, error = run(action)
    assert code == 1 and error["code"] == "service_not_owned" and "Nothing was changed" in error["message"]
    assert not manager.changes and manager.active and still_there() == found[0] and only_file()


@pytest.mark.parametrize("newer", [False, True])
def test_file_that_is_swapped_after_the_last_check_is_kept(manager, run, monkeypatch, newer):
    """The rename takes a file that nobody checked. It gets its name back, unless there is an even newer one."""
    run("install")
    rename, found = os.rename, []

    def swap(old, new, **directories):
        found.append(put("foreign"))
        rename(old, new, **directories)
        if newer:
            put("newer")

    with monkeypatch.context() as patch:
        patch.setattr(service.os, "rename", lambda *args, **kwargs: swap(*args, **kwargs) if kwargs else rename(*args))
        code, error = run("uninstall")
    assert code == 1 and error["code"] == "service_not_owned"
    if newer:
        assert definition().read_text() == "newer"
        [aside] = [entry for entry in definition().parent.iterdir() if entry != definition()]
        assert aside.name in error["message"] and (aside.stat().st_ino, aside.read_text()) == found[0]
    else:
        assert now_there() == found[0] and only_file()


@pytest.mark.parametrize("replaced", [False, True])
def test_failure_after_the_publication_is_taken_back(manager, run, monkeypatch, replaced):
    """The file already has its name when the directory can't be written to the disk."""
    if replaced:
        run("install")
        before = definition().read_bytes()
        monkeypatch.setattr(service, "launcher", lambda: "/another/mcp-toolgate")
    sync, failed = os.fsync, []

    def fail(fd):
        if os.path.isdir(f"/dev/fd/{fd}") or stat.S_ISDIR(os.fstat(fd).st_mode):
            failed.append(definition().exists())
            raise OSError("marker")
        sync(fd)

    monkeypatch.setattr(service.os, "fsync", fail)
    code, error = run("install")
    assert code == 1 and error["code"] == "storage_failed" and failed[0]
    assert (definition().read_bytes() == before and only_file()) if replaced else not definition().exists()
    assert ("may be stopped now" in error["message"]) == replaced and "could not be" not in error["message"]


@pytest.mark.parametrize("mode", [0o620, 0o602])
def test_definition_that_others_can_write_is_refused(manager, run, mode):
    run("install")
    definition().chmod(mode)
    manager.calls.clear()
    for action in ("install", "uninstall", "status"):
        assert run(action)[1]["code"] == "service_not_owned"
    assert not manager.calls and definition().exists()


# Ctrl-C


def interrupt() -> None:
    raise KeyboardInterrupt


def interrupted_message(capsys, as_json: bool) -> str:
    """Check that the report is only on its own channel, and return its message."""
    output = capsys.readouterr()
    if as_json:
        reply = json.loads(output.out)
        assert output.err == "" and reply["ok"] is False and reply["command"] == "service install"
        assert reply["error"]["code"] == "interrupted"
        return reply["error"]["message"]
    assert output.out == "" and output.err.startswith("mcp-toolgate: interrupted: ")
    return output.err


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("moment", ["port", "stop", "start", "wait", "cleanup"])
def test_interrupted_replacement_warns(manager, run, path, monkeypatch, capsys, as_json, moment):
    run("install")
    before = definition().read_bytes()
    manager.calls.clear()

    def ready(settings, seconds):
        if moment in ("port", "cleanup") or moment == "wait" and started(manager):
            interrupt()
        return False

    def command(action):
        if action in {"stop": ("bootout", "disable"), "start": ("bootstrap", "enable")}.get(moment, ()):
            interrupt()

    if moment == "cleanup":
        monkeypatch.setattr(service, "_undo", lambda *args: interrupt())
    monkeypatch.setattr(cli, "_gateway_ready", ready)
    manager.before = command
    assert cli.main(["service", "install", "--config", str(path), *["--json"] * as_json]) == 130
    message = interrupted_message(capsys, as_json)
    assert ("The earlier service was stopped" if moment == "wait" else "may be stopped now") in message
    assert "service status" in message and "marker" not in message and "Traceback" not in message
    assert definition().read_bytes() == before and only_file()


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("replaced", [False, True])
def test_first_interruption_during_the_cleanup_warns(manager, run, path, capsys, as_json, replaced):
    """The start fails by itself. Only then comes the first and only Ctrl-C."""
    if replaced:
        run("install")
        manager.calls.clear()
    interruptions = []

    def command(action):
        if action in PROBES and started(manager):
            interruptions.append(action)
            interrupt()

    manager.before, manager.broken = command, {"bootstrap", "enable"}
    assert cli.main(["service", "install", "--config", str(path), *["--json"] * as_json]) == 130
    message = interrupted_message(capsys, as_json)
    assert len(interruptions) == 1 and "not cleaned up completely" in message
    assert ("may be stopped now" in message) == ("service status" in message) == replaced
    assert "marker" not in message and "Traceback" not in message and "service_manager_failed" not in message
    assert len({"bootout", "disable"} & set(manager.changes)) == replaced


def test_interruption_before_the_stop_says_nothing(manager, run, path, capsys):
    run("install")
    manager.before = lambda action: interrupt()
    assert cli.main(["service", "install", "--config", str(path), "--json"]) == 130
    assert capsys.readouterr() == ("", "") and manager.active


@pytest.mark.parametrize("problem", ["port", "write", "restore"])
def test_failed_replacement_says_that_the_old_service_may_be_stopped(manager, run, monkeypatch, problem):
    run("install")
    before = definition().read_bytes()
    create, sync = service.open_private_file, os.fsync

    def fail(*args):
        if problem == "restore" and not failed:
            failed.append(1)
            return create(*args)
        raise OSError("marker")

    def fail_after_publication(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("marker")
        sync(fd)

    failed = []
    if problem == "port":
        manager.other_gateway = True
    else:
        monkeypatch.setattr(service, "open_private_file", fail)
        if problem == "restore":
            monkeypatch.setattr(service.os, "fsync", fail_after_publication)
        monkeypatch.setattr(service, "launcher", lambda: "/another/mcp-toolgate")
    code, error = run("install")
    assert code == 1 and error["code"] == ("port_unavailable" if problem == "port" else "storage_failed")
    assert not manager.active and "may be stopped now" in error["message"] and "marker" not in str(error)
    assert ("no longer installed" in error["message"]) == (problem == "restore")
    assert (definition().read_bytes() == before) if problem != "restore" else not definition().exists()


def test_simulated_manager_keeps_the_real_permission_checks(manager, run, monkeypatch):
    """A simulated macOS must not ask Linux for its access control lists, and a simulated Linux must not skip them."""
    checks = []
    monkeypatch.setattr(permissions, "_acl_grants_others", lambda fd: bool(checks.append(fd)))
    assert run("status", "--dry-run")[0] == 0 and run("install")[0] == 0
    assert bool(checks) == (sys.platform == "darwin") and sys.platform == PLATFORM


# Readiness


class Clock:
    """Replaces the clock of the module, so that a wait takes no time."""

    def __init__(self, monkeypatch) -> None:
        self.now = 1000.0
        monkeypatch.setattr(service, "time", self)
        monkeypatch.setattr(service, "_READY_SECONDS", 15)
        monkeypatch.setattr(service, "_POLL_SECONDS", 0.25)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds > 0
        self.now += seconds


def install(path, ready) -> dict:
    return service.install("/bin/x", str(path), ready, dry_run=False)


def started(manager) -> bool:
    return bool({"bootstrap", "enable"} & set(manager.actions))


@pytest.mark.parametrize("state", ["inactive", "unknown"])
def test_answer_without_a_running_job_is_not_healthy(manager, path, monkeypatch, state):
    clock = Clock(monkeypatch)

    def ready(seconds):
        if started(manager):  # Then the job ends, and another process answers.
            manager.active = False
            manager.broken = PROBES if state == "unknown" else set()
        return started(manager)

    result = install(path, ready)
    assert (result["healthy"], result["state"], result["gateway_ready"]) == (False, state, True)
    assert clock.now <= 1015


def test_running_job_without_an_answer_is_not_healthy(manager, path, monkeypatch):
    clock = Clock(monkeypatch)
    result = install(path, lambda seconds: False)
    assert result["healthy"] is result["gateway_ready"] is False and result["state"] in ("loaded", "active")
    assert clock.now == 1015


@pytest.mark.parametrize(("answers_after", "healthy"), [(13, True), (15.5, False)])
def test_answer_after_the_deadline_does_not_count(manager, path, monkeypatch, answers_after, healthy):
    clock = Clock(monkeypatch)
    limits = []

    def ready(seconds):
        if not started(manager):
            return False
        limits.append((clock.now, seconds))
        clock.now += 2  # Always as long as a whole request, whatever the limit is.
        return clock.now >= 1000 + answers_after

    result = install(path, ready)
    assert result["healthy"] is result["gateway_ready"] is healthy
    assert all(0 < seconds <= min(2, 1015 - now) for now, seconds in limits) and limits[-1][0] < 1015


def test_slow_manager_after_the_deadline_does_not_count(manager, path, monkeypatch):
    clock = Clock(monkeypatch)
    limits = []

    def slow(argv, environment, seconds, limit):
        if started(manager):
            limits.append((clock.now, seconds))
            clock.now += 16
        return manager.output(argv, environment, seconds, limit)

    monkeypatch.setattr(process, "output", slow)
    result = install(path, lambda seconds: started(manager))
    assert result["healthy"] is False and result["gateway_ready"] is True and result["state"] == "unknown"
    assert limits == [(1000, 15)]


def test_healthy_needs_both_at_the_same_time(manager, path, monkeypatch):
    Clock(monkeypatch)
    # Whether something answers, and whether the job is active then. The first pair is from before the start.
    moments = iter([(False, False), (False, True), (True, False), (True, True)])

    def ready(seconds):
        answered, manager.active = next(moments)
        return answered

    assert install(path, ready)["healthy"] is True and next(moments, None) is None


def test_silent_gateway_is_not_healthy(manager, run):
    manager.answers = False
    code, result = run("install")
    assert code == 1 and result["healthy"] is False and result["gateway_ready"] is False and definition().exists()


def test_manager_that_does_not_answer(manager, run):
    manager.broken = PROBES  # Neither active nor inactive.
    assert run("install")[1]["code"] == "service_manager_failed" and not definition().exists()
    assert run("status")[1]["state"] == "unknown"


def test_job_that_never_ends_is_not_replaced(manager, run):
    run("install")
    before = definition().read_bytes()
    manager.broken = {"bootout", "disable"}
    assert run("uninstall")[1]["code"] == "service_manager_failed" and definition().read_bytes() == before


def test_other_gateway_on_the_port_stops_the_installation(manager, run):
    manager.other_gateway = True
    assert run("install")[1]["code"] == "port_unavailable"
    assert not definition().exists() and not manager.active


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("replaced", [False, True])
def test_used_port_is_no_reason_to_stop_something(manager, run, path, capsys, as_json, replaced):
    """The answer on the port doesn't prove who listens there."""
    if replaced:
        run("install")
        manager.calls.clear()
    manager.other_gateway = True
    assert cli.main(["service", "install", "--config", str(path), *["--json"] * as_json]) == 1
    output = capsys.readouterr()
    if as_json:
        error = json.loads(output.out)["error"]
        assert output.err == "" and error["code"] == "port_unavailable"
        message = error["message"]
    else:
        assert output.out == "" and output.err.startswith("mcp-toolgate: port_unavailable: ")
        message = output.err
    assert "Check the port, and who is responsible" in message
    assert not re.search(r"\b(stop|kill|end|quit|another gateway)\b", message, re.IGNORECASE)
    assert ("may be stopped now" in message) == replaced and not started(manager)
    assert len({"bootout", "disable"} & set(manager.changes)) == replaced


@pytest.mark.parametrize("kind", ["file", "symlink", "directory"])
def test_definition_of_someone_else_is_kept(manager, run, tmp_path, kind):
    path = definition()
    path.parent.mkdir(parents=True)
    if kind == "file":
        path.write_text("mine")
    elif kind == "symlink":
        (tmp_path / "target").write_bytes(service.render_systemd("/bin/x", "/a"))
        path.symlink_to(tmp_path / "target")
    else:
        path.mkdir()
    for action in ("install", "uninstall", "status"):
        assert run(action)[1]["code"] == "service_not_owned"
    assert not manager.calls and os.path.lexists(path)


def test_refusals(manager, run, path, monkeypatch):
    path.write_text(path.read_text().replace('backend = "file"', 'backend = "keychain"'))
    for options in ([], ["--dry-run"]):
        assert run("install", *options)[1]["code"] == "service_keychain"
    path.write_text(path.read_text().replace('backend = "keychain"', 'backend = "file"'))

    def missing():
        raise ToolgateError("launcher_missing")

    with monkeypatch.context() as patch:
        patch.setattr(service, "launcher", missing)
        assert run("install")[1]["code"] == "launcher_missing"
    monkeypatch.setattr(service.os, "geteuid", lambda: 0)
    for action in (
        lambda: service.install("/bin/x", str(path), manager.ready, dry_run=True),
        lambda: service.uninstall(dry_run=False),
        lambda: service.status(manager.ready, dry_run=False),
    ):
        with pytest.raises(ToolgateError) as error:
            action()
        assert error.value.code == "root_refused"
    assert not manager.calls


def test_uninstall_works_without_a_valid_configuration(manager, run, path):
    run("install")
    path.write_text("damaged")
    assert run("status")[1]["code"] == "config_invalid"
    assert run("uninstall")[1]["removed"] is True


def test_other_platforms_are_refused(manager, run, monkeypatch):
    monkeypatch.setattr(service, "_PLATFORM", "win32")
    assert run("install")[1]["code"] == "service_unsupported"


def test_launcher_is_the_installed_command(tmp_path, monkeypatch):
    directory = tmp_path.resolve() / "bin"
    directory.mkdir()
    monkeypatch.setattr(sys, "executable", str(directory / "python"))
    monkeypatch.setattr(sys, "argv", ["-c"])
    with pytest.raises(ToolgateError) as error:
        service.launcher()
    assert error.value.code == "launcher_missing"
    command = directory / "mcp-toolgate"
    command.write_text("")
    with pytest.raises(ToolgateError):  # Not executable.
        service.launcher()
    command.chmod(0o700)
    assert service.launcher() == str(command)
    monkeypatch.setattr(sys, "executable", "/nowhere/python")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["bin/mcp-toolgate"])
    assert service.launcher() == str(command)


def test_launcher_is_the_file_that_was_started(tmp_path, monkeypatch):
    """`link/..` is the directory above the target of the link, not the one that has the link."""
    base = tmp_path.resolve()
    (base / "real/bin").mkdir(parents=True)
    (base / "link").symlink_to(base / "real/bin")
    for command in (base / "mcp-toolgate", base / "real/mcp-toolgate"):
        command.write_text("")
        command.chmod(0o700)
    monkeypatch.setattr(sys, "executable", "/nowhere/python")
    monkeypatch.setattr(sys, "argv", [str(base / "link") + "/../mcp-toolgate"])
    assert service.launcher() == str(base / "real/mcp-toolgate")
    (base / "real/bin/mcp-toolgate").symlink_to(base / "real/mcp-toolgate")
    monkeypatch.setattr(sys, "argv", [str(base / "link/mcp-toolgate")])
    assert service.launcher() == str(base / "real/mcp-toolgate")
    (base / "real/mcp-toolgate").unlink()
    with pytest.raises(ToolgateError):
        service.launcher()


def test_service_uses_the_file_that_was_checked(manager, capsys, two_files):
    given, checked = two_files
    assert cli.main(["service", "install", "--dry-run", "--config", given, "--json"]) == 0
    content = json.loads(capsys.readouterr().out)["result"]["content"].encode()
    assert arguments(content, manager.platform)[-1] == str(checked)


# The real runner, with harmless commands of the test


def test_commands_run_without_shell_output_or_environment(tmp_path, monkeypatch, capfd):
    monkeypatch.setenv("SECRET_MARKER", "marker")
    code = (
        "import json, os, sys; print('noise'); print('noise', file=sys.stderr)\n"
        "terminal = True\n"
        "try: os.open('/dev/tty', os.O_RDWR)\n"
        "except OSError: terminal = False\n"
        "open(sys.argv[1], 'w').write(json.dumps([sys.argv[2:], sorted(os.environ), terminal, os.listdir('/dev/fd')]))"
    )
    out = tmp_path / "out"
    with open(tmp_path / "held", "w") as held:
        os.set_inheritable(held.fileno(), True)
        argv = [sys.executable, "-I", "-c", code, str(out), "$HOME; echo x"]
        assert process.exit_code(argv, {"ONLY": "1"}, 20) == 0
        seen, environment, terminal, descriptors = json.loads(out.read_text())
        assert str(held.fileno()) not in descriptors
    assert seen == ["$HOME; echo x"] and "ONLY" in environment and "SECRET_MARKER" not in environment and not terminal
    assert capfd.readouterr() == ("", "")


def test_late_and_missing_commands():
    assert process.exit_code([sys.executable, "-c", "import time; time.sleep(60)"], {}, 0.3) is None
    assert process.exit_code(["/nowhere/command"], {}, 1) is None
    assert process.exit_code([sys.executable, "-c", "raise SystemExit(3)"], {}, 20) == 3


def test_output_is_bounded_and_quiet(capfd):
    def run(code: str, seconds: float = 20, limit: int = 1000):
        return process.output([sys.executable, "-I", "-c", code], {}, seconds, limit)

    assert run("import sys; print('x'); print('noise', file=sys.stderr); sys.exit(4)") == (4, b"x\n")
    assert run("print('x' * 5000)") == (None, b"")
    assert run("print('x' * 5000)", limit=6000) == (0, b"x" * 5000 + b"\n")
    started = time.monotonic()
    assert run("while True: print('x' * 5000)") == (None, b"")
    assert run("import time; print('x', flush=True); time.sleep(60)", 0.5) == (None, b"")
    assert run("import os, time; os.close(1); time.sleep(60)", 0.5) == (None, b"")
    assert time.monotonic() - started < 20
    assert process.output(["/nowhere/command"], {}, 1, 10) == (None, b"")
    assert capfd.readouterr() == ("", "")
