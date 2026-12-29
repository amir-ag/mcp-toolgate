"""Checks of who else can use an open file. They use descriptors, so the file can't be swapped after the check."""

import ctypes
import errno
import functools
import os
import stat
import sys

_HAS_ACLS = sys.platform == "darwin"

# From <sys/acl.h> on macOS
_ACL_TYPE_EXTENDED = 0x100
_ACL_FIRST_ENTRY, _ACL_NEXT_ENTRY = 0, -1
_ACL_ALLOW, _ACL_DENY = 1, 2
_UUID_BYTES = 16


def only_owner_can_write(fd: int) -> bool:
    """Whether this is a regular file of this user or root, and nobody else can change it."""
    info = os.fstat(fd)
    owned = stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022
    return owned and not grants_others(fd)


def grants_others(fd: int) -> bool:
    """Whether an access control list that the mode doesn't show allows something to someone else."""
    return _HAS_ACLS and _acl_grants_others(fd)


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
    """Whether a macOS ACL allows anything to anyone but this user, now or by inheritance."""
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
