"""Secret storage: owner-only files, or the desktop's keychain. There is no fallback between them."""

import ctypes
import errno
import fcntl
import functools
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import stat
import sys
import threading
import time
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager, suppress
from pathlib import PurePosixPath
from typing import Any, Protocol, TypeVar

import anyio.to_thread
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from mcp.client.oauth import StoreKey

from mcp_toolgate.config import ID_PATTERN
from mcp_toolgate.errors import ToolgateError

_LOCK_SECONDS = 5
_MAX_RECORD_BYTES = 1024 * 1024
_NONCE_BYTES = 12
_PLAIN, _SEALED = b"TG1P", b"TG1S"
_KEYCHAIN_SECONDS = 8  # The SDK gives a store operation 10 seconds.
_KEYCHAIN_SERVICE = "mcp-toolgate"
_KEYCHAIN_ID_FILE = "keychain-id"
_SSH_VARIABLES = ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")
# From <sys/acl.h> on macOS
_ACL_TYPE_EXTENDED = 0x100
_ACL_FIRST_ENTRY, _ACL_NEXT_ENTRY = 0, -1
_ACL_ALLOW, _ACL_DENY = 1, 2
_UUID_BYTES = 16

_T = TypeVar("_T")


class TokenStore(Protocol):
    """Named secret strings. Both methods block, and raise `ToolgateError` instead of guessing."""

    def get(self, record: str) -> str | None:
        """Return the value, or `None` if it is absent or expired."""
        ...

    def compare_and_set(self, record: str, expected: str | None, value: str | None, ttl: int | None = None) -> bool:
        """Atomically replace `expected` across processes. A `value` of `None` deletes the record."""
        ...


# Owner-only files


@contextmanager
def _storage_errors() -> Generator[None]:
    try:
        yield
    except OSError as exc:
        unsafe = exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK)
        raise ToolgateError("unsafe_storage" if unsafe else "storage_failed") from None


@functools.cache
def _acl_functions() -> ctypes.CDLL:
    libc = ctypes.CDLL(None, use_errno=True)
    pointer, integer = ctypes.c_void_p, ctypes.c_int
    libc.acl_get_fd_np.restype = libc.acl_get_qualifier.restype = pointer
    libc.acl_get_fd_np.argtypes = [integer, integer]
    libc.acl_get_entry.argtypes = [pointer, integer, pointer]
    libc.acl_get_tag_type.argtypes = [pointer, pointer]
    libc.acl_get_qualifier.argtypes = [pointer]
    libc.acl_free.argtypes = [pointer]
    libc.mbr_uid_to_uuid.argtypes = [ctypes.c_uint32, pointer]
    return libc


def _acl_grants_others(fd: int) -> bool:
    """Whether a macOS ACL allows anything to anyone but this user, now or by inheritance. The mode doesn't show it."""
    libc = _acl_functions()
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, _ACL_TYPE_EXTENDED)
    if not acl:
        return ctypes.get_errno() != errno.ENOENT  # ENOENT means that there is no ACL.
    try:
        own = ctypes.create_string_buffer(_UUID_BYTES)
        if libc.mbr_uid_to_uuid(os.geteuid(), own) != 0:
            return True
        entry, tag, position = ctypes.c_void_p(), ctypes.c_int(), _ACL_FIRST_ENTRY
        while True:
            ctypes.set_errno(0)
            if libc.acl_get_entry(acl, position, ctypes.byref(entry)) != 0:
                return ctypes.get_errno() != errno.EINVAL  # EINVAL means that there are no more entries.
            position = _ACL_NEXT_ENTRY
            if libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0:
                return True
            if tag.value == _ACL_DENY:
                continue
            identity = libc.acl_get_qualifier(entry)
            if not identity:
                return True
            is_own = ctypes.string_at(identity, _UUID_BYTES) == own.raw
            libc.acl_free(identity)
            if tag.value != _ACL_ALLOW or not is_own:
                return True
    finally:
        libc.acl_free(acl)


def _check(fd: int, kind: Callable[[int], bool], mode: int) -> None:
    info = os.fstat(fd)
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o777 != mode:
        raise ToolgateError("unsafe_storage")
    if sys.platform == "darwin" and _acl_grants_others(fd):
        raise ToolgateError("unsafe_storage")


@contextmanager
def private_directory(path: str, *, depth: int = 1, create: bool = False) -> Generator[int]:
    """Yield a descriptor of a directory. Every component is opened without following a symlink.

    The last `depth` components must be owner-only. Each is checked before anything is created in it.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    names = PurePosixPath(path).parts[1:]
    fd = os.open("/", flags)
    try:
        if len(names) < depth:
            _check(fd, stat.S_ISDIR, 0o700)
        for remaining, name in zip(reversed(range(len(names))), names, strict=True):
            try:
                child = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                with suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=fd)
                child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            if remaining < depth:
                _check(fd, stat.S_ISDIR, 0o700)
        yield fd
    finally:
        os.close(fd)


def open_private_file(directory: int, name: str, flags: int) -> int:
    """Open an owner-only regular file. `O_NONBLOCK` keeps a planted FIFO from blocking."""
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        _check(fd, stat.S_ISREG, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read(directory: int, name: str) -> bytes | None:
    try:
        fd = open_private_file(directory, name, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        data = file.read(_MAX_RECORD_BYTES + 1)
    if len(data) > _MAX_RECORD_BYTES:
        raise ToolgateError("storage_tampered")
    return data


def _replace(directory: int, name: str, data: bytes) -> None:
    """Write `data` so that a crash leaves either the old or the new file."""
    if len(data) > _MAX_RECORD_BYTES:  # `_read` would refuse it.
        raise ToolgateError("storage_failed")
    temporary = f".tmp-{secrets.token_hex(8)}"
    fd = open_private_file(directory, temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        with suppress(OSError):
            os.unlink(temporary, dir_fd=directory)
        raise
    os.fsync(directory)


@contextmanager
def _locked_directory(path: str) -> Generator[int]:
    """Yield a directory in `state_dir` while this process and thread hold its lock."""
    with private_directory(path, depth=2, create=True) as directory:
        lock = open_private_file(directory, ".lock", os.O_RDWR | os.O_CREAT)
        try:
            deadline = time.monotonic() + _LOCK_SECONDS
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > deadline:
                        raise ToolgateError("storage_busy") from None
                    time.sleep(0.01)
            yield directory
        finally:
            os.close(lock)


def load_key(path: str) -> bytes:
    """Read a 256-bit key from an owner-only file in an owner-only directory."""
    parent, name = os.path.split(path)
    with _storage_errors(), private_directory(parent) as directory:
        data = _read(directory, name)
    if data is None or not re.fullmatch(rb"[0-9a-fA-F]{64}\s*", data):
        raise ToolgateError("bad_key_file")
    return bytes.fromhex(data.decode())


def _envelope(value: str, ttl: int | None) -> str:
    return json.dumps({"expires_at": None if ttl is None else time.time() + ttl, "value": value})


def _open_envelope(data: str | bytes | None) -> str | None:
    if data is None:
        return None
    try:
        body = json.loads(data)
        value, expires_at = body["value"], body["expires_at"]
        if isinstance(value, str) and (expires_at is None or isinstance(expires_at, float)):
            return value if expires_at is None or time.time() < expires_at else None
    except (ValueError, TypeError, KeyError):
        pass
    raise ToolgateError("storage_tampered")


def _record_name(record: str) -> str:
    return hashlib.sha256(record.encode()).hexdigest()


class FileStore:
    """One file for each record, in a directory in `state_dir`. Both directories must be owner-only.

    With a key, records are sealed with AES-256-GCM and bound to their name.
    """

    def __init__(self, directory: str, key: bytes | None = None) -> None:
        self._directory = directory
        self._cipher = AESGCM(key) if key else None

    def get(self, record: str) -> str | None:
        with _storage_errors():
            try:
                with private_directory(self._directory, depth=2) as directory:
                    return self._load(directory, record)
            except FileNotFoundError:
                return None

    def compare_and_set(self, record: str, expected: str | None, value: str | None, ttl: int | None = None) -> bool:
        with _storage_errors(), _locked_directory(self._directory) as directory:
            if self._load(directory, record) != expected:
                return False
            if value is None:
                with suppress(FileNotFoundError):
                    os.unlink(_record_name(record), dir_fd=directory)
                    os.fsync(directory)
            else:
                _replace(directory, _record_name(record), self._seal(record, _envelope(value, ttl).encode()))
            return True

    def _load(self, directory: int, record: str) -> str | None:
        data = _read(directory, _record_name(record))
        return None if data is None else _open_envelope(self._unseal(record, data))

    def _seal(self, record: str, data: bytes) -> bytes:
        if self._cipher is None:
            return _PLAIN + data
        nonce = secrets.token_bytes(_NONCE_BYTES)
        return _SEALED + nonce + self._cipher.encrypt(nonce, data, record.encode())

    def _unseal(self, record: str, data: bytes) -> bytes:
        kind, body = data[:4], data[4:]
        if self._cipher is None and kind == _PLAIN:
            return body
        if self._cipher is not None and kind == _SEALED:  # Never accept plain data when a key is configured.
            with suppress(InvalidTag, ValueError):
                return self._cipher.decrypt(body[:_NONCE_BYTES], body[_NONCE_BYTES:], record.encode())
        raise ToolgateError("storage_tampered")


# Keychain


def in_foreground() -> bool:
    """Whether a person started this process in the foreground of a terminal."""
    try:
        return os.isatty(0) and os.isatty(2) and os.tcgetpgrp(0) == os.getpgrp()
    except OSError:
        return False


def _load_keyring() -> Any:
    """Load exactly one native backend. `keyring.get_keyring()` could choose another one."""
    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring
    else:
        from keyring.backends.SecretService import Keyring
    _ = Keyring.priority  # Raises if the backend can't work here.
    return Keyring()


class KeychainStore:
    """The macOS Keychain or Linux Secret Service, for a foreground process that a person opted in to.

    A shell can move a running process to the background, so each request to the keychain checks the terminal again.
    A call to the operating system can't be cancelled. After a timeout, its thread keeps the lock until the call ends,
    and this object refuses all further access.
    """

    def __init__(
        self,
        lock_directory: str,
        *,
        opted_in: bool,
        load_keyring: Callable[[], Any] | None = None,
        timeout: float = _KEYCHAIN_SECONDS,
    ) -> None:
        self._lock_directory = lock_directory
        self._opted_in = opted_in
        self._load_keyring = load_keyring or _load_keyring
        self._timeout = timeout
        self._loaded: Any = None
        self._timed_out = False
        self._guard()

    def get(self, record: str) -> str | None:
        return self._run(lambda directory: self._load(self._account(directory, record)))

    def compare_and_set(self, record: str, expected: str | None, value: str | None, ttl: int | None = None) -> bool:
        def change(directory: int) -> bool:
            account = self._account(directory, record)
            stored = self._load(account)
            if stored != expected:
                return False
            if value is not None:
                self._keyring().set_password(_KEYCHAIN_SERVICE, account, _envelope(value, ttl))
            elif stored is not None:
                self._keyring().delete_password(_KEYCHAIN_SERVICE, account)
            return True

        return self._run(change)

    def _guard(self) -> None:
        if not (self._opted_in and in_foreground()) or any(name in os.environ for name in _SSH_VARIABLES):
            raise ToolgateError("keychain_refused")
        if self._timed_out:
            raise ToolgateError("keychain_timeout")

    def _keyring(self) -> Any:
        """Return the backend for one request. Call this for each request, so that none skips the guard."""
        self._guard()
        if self._loaded is None:
            self._loaded = self._load_keyring()
            self._guard()
        return self._loaded

    def _load(self, account: str) -> str | None:
        return _open_envelope(self._keyring().get_password(_KEYCHAIN_SERVICE, account))

    def _account(self, directory: int, record: str) -> str:
        """Return the entry's name. It belongs to the directory that holds the lock, so no other lock can guard it.

        The inode makes a copy of the directory a different one, although the copy has the same ID file.
        """
        identity = _read(directory, _KEYCHAIN_ID_FILE)
        if identity is None:
            identity = secrets.token_hex(16).encode()
            _replace(directory, _KEYCHAIN_ID_FILE, identity)
        if not re.fullmatch(rb"[0-9a-f]{32}", identity):
            raise ToolgateError("storage_tampered")
        return _record_name(f"{identity.decode()}/{os.fstat(directory).st_ino}/{record}")

    def _run(self, work: Callable[[int], _T]) -> _T:
        self._guard()
        results: queue.SimpleQueue[tuple[bool, Any]] = queue.SimpleQueue()

        def run() -> None:
            try:
                with _storage_errors(), _locked_directory(self._lock_directory) as directory:
                    results.put((True, work(directory)))
            except ToolgateError as exc:
                results.put((False, exc))
            except BaseException:  # Its message could contain a secret.
                results.put((False, ToolgateError("keychain_unavailable")))

        threading.Thread(target=run, daemon=True).start()
        try:
            succeeded, result = results.get(timeout=self._timeout)
        except queue.Empty:
            self._timed_out = True
            raise ToolgateError("keychain_timeout") from None
        if not succeeded:
            raise result
        return result


# Users of a store


class OAuthRecords:
    """The SDK's `OAuthStore` on top of a `TokenStore`. Records are bound to one service configuration."""

    def __init__(self, store: TokenStore, binding: Sequence[Any]) -> None:
        self._store = store
        self._binding = json.dumps(binding)

    async def get(self, key: StoreKey) -> str | None:
        return await anyio.to_thread.run_sync(self._store.get, self._record(key))

    async def compare_and_set(self, key: StoreKey, expected: str | None, value: str | None, ttl: int | None) -> bool:
        record = self._record(key)
        return await anyio.to_thread.run_sync(self._store.compare_and_set, record, expected, value, ttl)

    def _record(self, key: StoreKey) -> str:
        return f"oauth/{hashlib.sha256(json.dumps([self._binding, str(key)]).encode()).hexdigest()}"


class Clients:
    """The local clients, their keys and the services they may use. They are always in files, even with `keychain`."""

    _RECORD = "clients"

    def __init__(self, store: FileStore) -> None:
        self._store = store

    def services(self) -> dict[str, list[str]]:
        """Return the services of each client, without keys."""
        return {name: entry["services"] for name, entry in self._load()[1].items()}

    def add(self, name: str, services: Sequence[str], *, replace: bool = False) -> None:
        while True:
            old, clients = self._load()
            if name in clients and not replace:
                raise ToolgateError("client_exists")
            clients[name] = {"secret": secrets.token_urlsafe(32), "services": sorted(set(services))}
            if self._store.compare_and_set(self._RECORD, old, json.dumps(clients)):
                return

    def bearer(self, name: str, service: str) -> str:
        """Return the key that `name` sends to the local gateway."""
        entry = self._load()[1].get(name)
        if entry is None or service not in entry["services"]:
            raise ToolgateError("client_unknown")
        return f"{name}.{entry['secret']}"

    def authenticate(self, bearer: str) -> tuple[str, frozenset[str]] | None:
        """Return the client and its services, or `None` for a wrong key."""
        name, _, secret = bearer.partition(".")
        entry = self._load()[1].get(name, {"secret": "", "services": []})
        matches = hmac.compare_digest(secret.encode(), entry["secret"].encode())
        return (name, frozenset(entry["services"])) if matches and entry["secret"] else None

    def _load(self) -> tuple[str | None, dict[str, Any]]:
        data = self._store.get(self._RECORD)
        if data is None:
            return None, {}
        try:
            clients = json.loads(data)
            for name, entry in clients.items():
                services = entry["services"]
                if not (re.fullmatch(ID_PATTERN, name) and len(entry["secret"]) >= 32 and isinstance(services, list)):
                    raise ValueError
        except (ValueError, TypeError, KeyError, AttributeError):
            raise ToolgateError("storage_tampered") from None
        return data, clients


class Catalogs:
    """The tool names that a service offered at the last `keychain` login. `tools` reads them without the keychain."""

    def __init__(self, store: FileStore) -> None:
        self._store = store

    def save(self, binding: Sequence[Any], names: Sequence[str] | None) -> None:
        """Replace the snapshot of this service configuration, or remove it if `names` is `None`."""
        record = self._record(binding)
        value = None if names is None else json.dumps({"captured_at": int(time.time()), "names": list(names)})
        while not self._store.compare_and_set(record, self._store.get(record), value):
            pass

    def load(self, binding: Sequence[Any]) -> tuple[int, list[str]]:
        """Return when the names were captured, and the names."""
        data = self._store.get(self._record(binding))
        if data is None:
            raise ToolgateError("catalog_missing")
        try:
            body = json.loads(data)
            captured_at, names = body["captured_at"], body["names"]
            if type(captured_at) is int and isinstance(names, list) and all(isinstance(name, str) for name in names):
                return captured_at, names
        except (ValueError, TypeError, KeyError):
            pass
        raise ToolgateError("storage_tampered")

    def _record(self, binding: Sequence[Any]) -> str:
        return f"catalog/{json.dumps(binding)}"
