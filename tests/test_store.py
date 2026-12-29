import asyncio
import ctypes
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import anyio
import pytest
from mcp.client.oauth import StoreKey

from conftest import child_environment, write_config
from mcp_toolgate import audit, config, permissions, store
from mcp_toolgate.errors import ToolgateError
from mcp_toolgate.store import Catalogs, Clients, FileStore, KeychainStore, OAuthRecords

KEY = bytes(range(32))


@pytest.fixture(params=[None, KEY], ids=["plain", "sealed"])
def files(request, state) -> FileStore:
    return FileStore(str(state / "tokens"), request.param)


def record_file(state):
    return next((state / "tokens").glob("[0-9a-f]*"))


def test_round_trip_and_modes(files, state):
    old = os.umask(0)
    try:
        assert files.get("a") is None and not state.exists()
        assert files.compare_and_set("a", None, "one")
    finally:
        os.umask(old)
    assert files.get("a") == "one"
    assert not files.compare_and_set("a", None, "two") and not files.compare_and_set("a", "x", "two")
    assert files.compare_and_set("a", "one", "two") and files.get("a") == "two"
    assert state.stat().st_mode & 0o777 == 0o700
    for path in (state / "tokens").iterdir():
        assert path.stat().st_mode & 0o777 == 0o600
    assert files.compare_and_set("a", "two", None) and files.get("a") is None


def test_expiry(files, monkeypatch):
    files.compare_and_set("a", None, "one", 60)
    assert files.get("a") == "one"
    now = time.time()
    monkeypatch.setattr(store.time, "time", lambda: now + 61)
    assert files.get("a") is None and files.compare_and_set("a", None, "two")


def fails(code, action, *args):
    with pytest.raises(ToolgateError) as error:
        action(*args)
    assert error.value.code == code


def test_unsafe_modes_and_symlinks_are_refused(files, state, tmp_path):
    files.compare_and_set("a", None, "one")
    record = record_file(state)
    record.chmod(0o640)
    fails("unsafe_storage", files.get, "a")
    record.chmod(0o600)
    moved = record.rename(tmp_path / "moved")
    record.symlink_to(moved)
    fails("unsafe_storage", files.get, "a")
    fails("unsafe_storage", files.compare_and_set, "a", "one", "two")
    record.unlink()
    os.mkfifo(record, 0o600)
    fails("unsafe_storage", files.get, "a")
    record.unlink()

    (state / "tokens").chmod(0o750)
    fails("unsafe_storage", files.get, "a")
    (state / "tokens").chmod(0o700)
    link = tmp_path.resolve() / "link"
    link.symlink_to(state)
    fails("unsafe_storage", FileStore(str(link / "tokens")).get, "a")  # A parent.
    fails("unsafe_storage", FileStore(str(link / "new")).compare_and_set, "a", None, "one")
    assert not (state / "new").exists()


def test_interrupted_write_keeps_the_old_value(files, state, monkeypatch):
    files.compare_and_set("a", None, "one")

    def crash(*args, **kwargs):
        raise OSError("disk failure at /private/marker")

    for name in ("fsync", "rename"):
        with monkeypatch.context() as patch:
            patch.setattr(store.os, name, crash)
            fails("storage_failed", files.compare_and_set, "a", "one", "two")
        assert files.get("a") == "one"
    assert not list((state / "tokens").glob(".tmp-*"))


def test_concurrent_updates_are_atomic(files):
    files.compare_and_set("n", None, "0")

    def increment(_):
        while True:
            old = files.get("n")
            if files.compare_and_set("n", old, str(int(old) + 1)):
                return

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(increment, range(40)))
    assert files.get("n") == "40"


def test_concurrent_processes_are_atomic(state):
    files = FileStore(str(state / "tokens"))
    files.compare_and_set("n", None, "0")
    code = """
import sys
from mcp_toolgate.store import FileStore
files = FileStore(sys.argv[1])
for _ in range(20):
    while not files.compare_and_set("n", old := files.get("n"), str(int(old) + 1)):
        pass
"""
    command = [sys.executable, "-c", code, str(state / "tokens")]
    children = [subprocess.Popen(command, env=child_environment()) for _ in range(4)]
    assert [child.wait(30) for child in children] == [0] * 4
    assert files.get("n") == "80"


def test_state_directory_itself_must_be_private(files, state):
    state.mkdir()
    state.chmod(0o755)  # Whatever the umask is.
    fails("unsafe_storage", files.compare_and_set, "a", None, "one")
    assert not list(state.iterdir())
    state.chmod(0o700)
    assert files.compare_and_set("a", None, "one")
    state.chmod(0o750)
    fails("unsafe_storage", files.get, "a")


def test_oversized_record_keeps_the_old_value(files):
    files.compare_and_set("a", None, "one")
    fails("storage_failed", files.compare_and_set, "a", "one", "x" * (1024 * 1024))
    assert files.get("a") == "one"


# Access control lists on macOS. Only temporary files get one.

macos = pytest.mark.skipif(sys.platform != "darwin", reason="only macOS has these lists")
EVERYONE = "group:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12"


def own_identity() -> str:
    uuid = ctypes.create_string_buffer(16)
    assert ctypes.CDLL(None).mbr_uid_to_uuid(ctypes.c_uint32(os.geteuid()), uuid) == 0
    text = uuid.raw.hex().upper()
    return f"user:{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}::"


def set_acl(path, *entries: str) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_from_text.restype = ctypes.c_void_p
    libc.acl_set_file.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    acl = libc.acl_from_text("\n".join(["!#acl 1", *entries, ""]).encode())
    assert acl
    result = libc.acl_set_file(os.fsencode(path), 0x100, acl)
    libc.acl_free(acl)
    assert result == 0, os.strerror(ctypes.get_errno())


@macos
@pytest.mark.parametrize("target", ["state", "directory", "record", "lock"])
def test_acl_for_others_is_refused(files, state, target):
    files.compare_and_set("a", None, "one")
    paths = {"state": state, "directory": state / "tokens", "record": record_file(state)}
    path = paths.get(target, state / "tokens/.lock")
    mode = path.stat().st_mode
    set_acl(path, f"{EVERYONE}:allow:read")
    assert path.stat().st_mode == mode  # The mode alone looks safe.
    if target != "lock":
        fails("unsafe_storage", files.get, "a")
    fails("unsafe_storage", files.compare_and_set, "a", "one", "two")


@macos
def test_acl_that_a_new_directory_inherits_is_refused_before_a_write(files, state):
    set_acl(state.parent, f"{EVERYONE}:allow,file_inherit,directory_inherit:read")
    fails("unsafe_storage", files.compare_and_set, "a", None, "one")
    assert state.stat().st_mode & 0o777 == 0o700 and not list(state.iterdir())
    fails("unsafe_storage", audit.Audit, str(state))
    assert not list(state.iterdir())


@macos
def test_acl_that_only_affects_children_is_refused(files, state):
    files.compare_and_set("a", None, "one")
    set_acl(state / "tokens", f"{EVERYONE}:allow,file_inherit,only_inherit:read")
    fails("unsafe_storage", files.get, "a")


@macos
def test_harmless_acl_is_accepted(files, state):
    files.compare_and_set("a", None, "one")
    set_acl(state / "tokens", f"{EVERYONE}:deny:writeextattr", f"{own_identity()}:allow:read")
    assert files.get("a") == "one" and files.compare_and_set("a", "one", "two")
    set_acl(state / "tokens", f"{EVERYONE}:deny:writeextattr", f"{own_identity()}:allow:read", f"{EVERYONE}:allow:read")
    fails("unsafe_storage", files.get, "a")


@macos
@pytest.mark.parametrize("target", ["storage.key", "."])
def test_acl_on_the_key_is_refused(tmp_path, target):
    directory = tmp_path.resolve() / "keys"
    directory.mkdir(mode=0o700)
    path = directory / "storage.key"
    path.write_text(KEY.hex())
    path.chmod(0o600)
    assert store.load_key(str(path)) == KEY
    set_acl(directory / target, f"{EVERYONE}:allow:read")
    fails("unsafe_storage", store.load_key, str(path))


@macos
def test_acl_on_the_audit_log_is_refused(state):
    audit.Audit(str(state))
    set_acl(state / "audit.jsonl", f"{EVERYONE}:allow:read")
    fails("unsafe_storage", audit.Audit, str(state))
    fails("unsafe_storage", audit.read, str(state), 1)


@macos
def test_acl_on_the_configuration_is_refused(tmp_path, state):
    path = write_config(tmp_path, "https://mcp.example.com/mcp", state)
    set_acl(path, f"{EVERYONE}:deny:writeextattr", f"{own_identity()}:allow:write")
    assert config.load(path).services
    mode = path.stat().st_mode
    set_acl(path, f"{EVERYONE}:allow:write")
    assert path.stat().st_mode == mode
    fails("config_permissions", config.load, path)


def test_every_open_checks_the_acl_on_macos(files, monkeypatch):
    files.compare_and_set("a", None, "one")
    monkeypatch.setattr(permissions, "_HAS_ACLS", True)
    monkeypatch.setattr(permissions, "_acl_grants_others", lambda fd: True)
    fails("unsafe_storage", files.get, "a")


def test_sealed_records(state):
    sealed = FileStore(str(state / "tokens"), KEY)
    sealed.compare_and_set("a", None, "secret-marker")
    record = record_file(state)
    data = record.read_bytes()
    assert b"secret-marker" not in data
    fails("storage_tampered", FileStore(str(state / "tokens")).get, "a")
    fails("storage_tampered", FileStore(str(state / "tokens"), bytes(32)).get, "a")
    record.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    fails("storage_tampered", sealed.get, "a")
    record.write_bytes(b"TG1P" + json.dumps({"expires_at": None, "value": "planted"}).encode())
    fails("storage_tampered", sealed.get, "a")
    sealed.compare_and_set("b", None, "other")
    other = next(path for path in (state / "tokens").glob("[0-9a-f]*") if path != record)
    other.write_bytes(data)  # A valid record under another name.
    fails("storage_tampered", sealed.get, "b")


def test_key_file(tmp_path):
    directory = tmp_path.resolve() / "keys"
    directory.mkdir(mode=0o700)
    path = directory / "storage.key"
    fails("bad_key_file", store.load_key, str(path))
    path.write_text(KEY.hex() + "\n")
    path.chmod(0o600)
    assert store.load_key(str(path)) == KEY
    path.write_text("short")
    fails("bad_key_file", store.load_key, str(path))
    path.chmod(0o644)
    fails("unsafe_storage", store.load_key, str(path))


async def test_oauth_records_are_bound_to_the_configuration(files):
    key = StoreKey(kind="pending_authorization", id="1")
    records = OAuthRecords(files, ["notes", "https://a.example/mcp"])
    assert await records.compare_and_set(key, None, "one", None)
    assert await records.get(key) == "one"
    assert await OAuthRecords(files, ["notes", "https://b.example/mcp"]).get(key) is None
    assert await OAuthRecords(files, ["other", "https://a.example/mcp"]).get(key) is None


async def test_only_reads_are_left_behind_after_a_cancellation(files):
    """`status` doesn't wait for a slow read. Everything else always waits for a change that has started."""
    release = threading.Event()
    done = []

    class Slow:
        def get(self, record):
            release.wait(10)
            done.append("read")

        def compare_and_set(self, *args):
            time.sleep(0.3)
            done.append("changed")
            return files.compare_and_set(*args)

    key = StoreKey(kind="pending_authorization", id="1")
    records = OAuthRecords(Slow(), ["notes"])
    store.use_daemon_threads()
    with anyio.move_on_after(0.05) as scope:
        await store.ReadOnlyRecords(Slow(), ["notes"]).get(key)
    assert scope.cancelled_caught and not done
    release.set()
    with anyio.move_on_after(0.05):
        await records.compare_and_set(key, None, "one", None)
    assert "changed" in done and await OAuthRecords(files, ["notes"]).get(key) == "one"


async def test_abandoned_threads_do_not_keep_the_process(files, monkeypatch):
    """Python waits at its exit for every thread that is not a daemon. This includes the lookup of a host name."""
    store.use_daemon_threads()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args: threading.current_thread().daemon)
    assert await asyncio.get_running_loop().getaddrinfo("mcp.example.com", 443) is True
    assert await store.read_only(lambda: threading.current_thread().daemon) is True
    with pytest.raises(ToolgateError) as error:
        await store.read_only(Clients(files).bearer, "one", "notes")
    assert error.value.code == "client_unknown"


def test_clients(files):
    clients = Clients(files)
    clients.add("one", ["notes"])
    clients.add("two", ["notes", "mail"])
    fails("client_exists", clients.add, "one", ["mail"])
    key = clients.bearer("one", "notes")
    assert clients.authenticate(key) == ("one", frozenset({"notes"}))
    secret = key.partition(".")[2]
    for wrong in ("", "one", "one.", ".", f"two.{secret}", f"none.{secret}", key + "x", secret, "ü.ü"):
        assert clients.authenticate(wrong) is None
    fails("client_unknown", clients.bearer, "one", "mail")
    clients.add("one", ["mail"], replace=True)
    assert clients.authenticate(key) is None
    assert clients.services() == {"one": ["mail"], "two": ["mail", "notes"]}


class FakeKeyring:
    def __init__(self):
        self.values = {}

    def get_password(self, service, name):
        return self.values.get((service, name))

    def set_password(self, service, name, value):
        self.values[service, name] = value

    def delete_password(self, service, name):
        del self.values[service, name]


class Terminal:
    foreground = True


@pytest.fixture
def terminal(monkeypatch) -> Terminal:
    """A local foreground terminal, which a test can take away."""
    terminal = Terminal()
    monkeypatch.setattr(store, "in_foreground", lambda: terminal.foreground)
    for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)
    return terminal


def keychain(state, keyring, **options) -> KeychainStore:
    return KeychainStore(str(state / "tokens"), opted_in=True, load_keyring=lambda: keyring, **options)


def test_keychain_round_trip(terminal, state):
    keyring = FakeKeyring()
    secrets = keychain(state, keyring)
    assert not keyring.values and secrets.get("a") is None
    assert secrets.compare_and_set("a", None, "one") and not secrets.compare_and_set("a", None, "two")
    assert keychain(state, keyring).get("a") == "one"
    assert secrets.compare_and_set("a", "one", None) and not keyring.values


@pytest.mark.parametrize("blocker", ["opt-in", "terminal", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"])
def test_keychain_guard_runs_before_the_backend_loads(terminal, state, monkeypatch, blocker):
    terminal.foreground = blocker != "terminal"
    if blocker.startswith("SSH"):
        monkeypatch.setenv(blocker, "1")
    loaded = []
    with pytest.raises(ToolgateError) as error:
        KeychainStore(str(state / "tokens"), opted_in=blocker != "opt-in", load_keyring=lambda: loaded.append(1))
    assert error.value.code == "keychain_refused" and not loaded and not state.exists()


def test_keychain_guard_applies_to_the_first_and_to_later_requests(terminal, state, monkeypatch):
    loaded = []
    keyring = FakeKeyring()
    secrets = KeychainStore(str(state / "tokens"), opted_in=True, load_keyring=lambda: loaded.append(1) or keyring)
    terminal.foreground = False
    fails("keychain_refused", secrets.get, "a")
    fails("keychain_refused", secrets.compare_and_set, "a", None, "one")
    assert not loaded
    terminal.foreground = True
    assert secrets.compare_and_set("a", None, "one")
    before = dict(keyring.values)
    terminal.foreground = False
    fails("keychain_refused", secrets.get, "a")
    fails("keychain_refused", secrets.compare_and_set, "a", "one", "two")
    terminal.foreground = True
    monkeypatch.setenv("SSH_CONNECTION", "1")
    fails("keychain_refused", secrets.get, "a")
    assert keyring.values == before and loaded == [1]


def test_keychain_guard_applies_after_the_wait_for_the_lock(terminal, state, monkeypatch):
    loaded = []
    secrets = KeychainStore(str(state / "tokens"), opted_in=True, load_keyring=lambda: loaded.append(1))
    waiting = threading.Event()
    sleep = time.sleep
    monkeypatch.setattr(store.time, "sleep", lambda seconds: waiting.set() or sleep(seconds))
    with ThreadPoolExecutor(1) as pool:
        with store._locked_directory(str(state / "tokens")):
            result = pool.submit(secrets.get, "a")
            assert waiting.wait(5)
            terminal.foreground = False
        with pytest.raises(ToolgateError) as error:
            result.result()
    assert error.value.code == "keychain_refused" and not loaded


@pytest.mark.parametrize(("value", "request_name"), [("two", "set_password"), (None, "delete_password")])
def test_keychain_guard_applies_between_a_read_and_a_change(terminal, state, value, request_name):
    class Watched(FakeKeyring):
        leave = False

        def get_password(self, service, name):
            terminal.foreground = not self.leave
            return super().get_password(service, name)

    keyring = Watched()
    secrets = keychain(state, keyring)
    secrets.compare_and_set("a", None, "one")
    setattr(keyring, request_name, lambda *args: pytest.fail("the keychain was changed from the background"))
    keyring.leave = True
    fails("keychain_refused", secrets.compare_and_set, "a", "one", value)


def test_state_directories_have_separate_keychain_records(terminal, tmp_path):
    keyring = FakeKeyring()
    parent = tmp_path.resolve()
    one, two = keychain(parent / "one", keyring), keychain(parent / "two", keyring)
    assert one.compare_and_set("a", None, "first") and two.get("a") is None
    assert two.compare_and_set("a", None, "second")
    assert (one.get("a"), two.get("a")) == ("first", "second") and len(keyring.values) == 2
    shutil.copytree(parent / "one", parent / "copy")  # With the ID file, but with another lock.
    assert keychain(parent / "copy", keyring).get("a") is None
    (parent / "one/tokens/keychain-id").write_text("damaged")
    fails("storage_tampered", one.get, "a")


def test_one_of_two_competing_keychain_changes_wins(terminal, state):
    class Slow(FakeKeyring):
        def get_password(self, service, name):
            value = super().get_password(service, name)
            time.sleep(0.02)  # Without a common lock, both would see the old value.
            return value

    keyring = Slow()
    stores = [keychain(state, keyring), keychain(state, keyring)]
    for round_ in range(5):
        old = stores[0].get("a")
        start = threading.Barrier(2)

        def change(secrets, old=old, start=start, round_=round_):
            start.wait(5)
            return secrets.compare_and_set("a", old, f"{round_}-{stores.index(secrets)}")

        with ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(change, stores)) == [False, True]


def test_keychain_failure_has_no_fallback(terminal, state):
    class Broken(FakeKeyring):
        def get_password(self, service, name):
            raise RuntimeError("secret-marker")

    with pytest.raises(ToolgateError) as error:
        keychain(state, Broken()).get("a")
    assert error.value.code == "keychain_unavailable" and "marker" not in str(error.value)
    assert {path.name for path in (state / "tokens").iterdir()} == {".lock", "keychain-id"}


def test_keychain_timeout_keeps_the_lock_and_disables_access(terminal, state, monkeypatch):
    release = threading.Event()

    class Hanging(FakeKeyring):
        def get_password(self, service, name):
            release.wait(10)

    monkeypatch.setattr(store, "_LOCK_SECONDS", 0.05)
    hanging = Hanging()
    secrets = keychain(state, hanging, timeout=0.2)
    fails("keychain_timeout", secrets.compare_and_set, "a", None, "late")
    started = time.monotonic()
    fails("keychain_timeout", secrets.get, "a")
    assert time.monotonic() - started < 0.1
    other = keychain(state, FakeKeyring())
    fails("storage_busy", other.get, "a")
    release.set()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            assert other.get("a") is None
            break
        except ToolgateError:
            time.sleep(0.02)
    else:
        pytest.fail("the lock was not released")
    fails("keychain_timeout", secrets.get, "a")
    assert not hanging.values  # The late answer did not lead to a write.


def test_catalog_is_bound_and_replaced(files, monkeypatch):
    catalogs = Catalogs(files)
    binding = ["notes", "https://a.example/mcp"]
    fails("catalog_missing", catalogs.load, binding)
    monkeypatch.setattr(store.time, "time", lambda: 1000.5)
    assert catalogs.publish(binding, catalogs.begin(binding), ["read_note", "delete_note"])
    assert catalogs.load(binding) == (1000, ["read_note", "delete_note"])
    fails("catalog_missing", catalogs.load, ["notes", "https://b.example/mcp"])
    marker = catalogs.begin(binding)
    fails("catalog_missing", catalogs.load, binding)  # The old names are gone before the new ones exist.
    assert catalogs.publish(binding, marker, [])
    assert catalogs.load(binding) == (1000, [])
    catalogs.remove(binding)
    fails("catalog_missing", catalogs.load, binding)
    files.compare_and_set(f"catalog/{json.dumps(binding)}", None, '{"captured_at": "now", "names": []}')
    fails("storage_tampered", catalogs.load, binding)


def test_only_the_latest_login_publishes_names(files):
    catalogs = Catalogs(files)
    binding = ["notes", "https://a.example/mcp"]
    first, second = catalogs.begin(binding), catalogs.begin(binding)
    assert not catalogs.publish(binding, first, ["stale"])
    fails("catalog_missing", catalogs.load, binding)
    assert catalogs.publish(binding, second, ["current"]) and not catalogs.publish(binding, first, ["stale"])
    assert catalogs.load(binding)[1] == ["current"]
    late = catalogs.begin(binding)
    catalogs.remove(binding)  # A logout.
    assert not catalogs.publish(binding, late, ["stale"])
    fails("catalog_missing", catalogs.load, binding)


def test_removing_a_catalog_creates_nothing(files, state):
    Catalogs(files).remove(["notes"])
    assert not state.exists()


def test_no_terminal_means_no_foreground():
    code = "from mcp_toolgate.store import in_foreground; print(in_foreground())"
    done = subprocess.run(
        [sys.executable, "-c", code], env=child_environment(), stdin=subprocess.PIPE, capture_output=True, text=True,
        start_new_session=True, timeout=30,
    )  # fmt: skip
    assert (done.returncode, done.stdout, done.stderr) == (0, "False\n", "")
