# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The operator identity a system install records (operator-socket/v3).

`operator-uid` at the install root names the one user, besides root, the
runtime admits to its operator socket. It is written only from the value given
to `--operator-uid`, and the runtime's own reader decides whether the value and
the file are acceptable. With no value given the file is left as it is.
"""

from __future__ import annotations

import contextlib
import os
import pwd
import stat
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ori.installer.linux import LinuxInstallError, SystemdServiceProfile
from ori.installer.trusted_paths import trust_failure
from ori.operator_socket import (
    OPERATOR_UID_FILE,
    REAL_FILESYSTEM,
    operator_uid_in,
    read_operator_uid,
)

_MAX_BYTES = 4096
_MODE = 0o644

Undo = Callable[[], None]


@dataclass(frozen=True)
class _File:
    content: bytes
    uid: int
    gid: int
    mode: int


def operator_recorder(
    value: str | None, profile: SystemdServiceProfile, root: Path
) -> Callable[[], Undo] | None:
    """Decide *value* before anything changes; None when none was given.

    The returned step writes the file inside the install transaction, once the
    install root is root's, and returns how to undo exactly that.
    """
    if value is None:
        return None
    if profile.scope != "system" or profile.service_user is None:
        raise _invalid("is valid only for system scope")
    service_user = profile.service_user
    # The exact bytes the file will hold, so the value is judged as written.
    content = os.fsencode(value) + b"\n"
    uid = operator_uid_in(content, service_uid=_uid_of(service_user))
    if uid is None:
        raise _invalid(
            "must be one decimal user ID, without leading zeros, that is neither "
            "root's nor the runtime service account's"
        )
    try:
        pwd.getpwuid(uid)
    except (KeyError, OverflowError):
        # Whatever account is next created with that ID would hold the grant.
        raise _invalid("names no account on this host") from None
    failure = trust_failure(root.parent)
    if failure is not None:
        raise _unsafe(
            f"--operator-uid needs an install root only root can change, but {failure}"
        )
    _existing(root)
    return lambda: _record(root, content, uid, service_user)


def remove_operator_identity(root: Path) -> None:
    """Delete the recorded identity, if any, without following a link."""
    try:
        (root / OPERATOR_UID_FILE).unlink(missing_ok=True)
    except OSError as exc:
        raise _unsafe(f"{OPERATOR_UID_FILE} could not be removed") from exc


def _record(root: Path, content: bytes, uid: int, service_user: str) -> Undo:
    previous = _existing(root)

    def undo() -> None:
        try:
            if previous is None:
                (root / OPERATOR_UID_FILE).unlink(missing_ok=True)
            else:
                _replace(root, previous)
            _sync(root)
        except OSError as exc:
            raise LinuxInstallError(
                "rollback_failed", f"{OPERATOR_UID_FILE} could not be restored"
            ) from exc

    try:
        _replace(root, _File(content, 0, 0, _MODE))
    except OSError as exc:
        raise _unsafe(f"{OPERATOR_UID_FILE} could not be written") from exc
    try:
        _sync(root)
    except OSError as exc:
        undo()
        raise _unsafe(f"{OPERATOR_UID_FILE} could not be made durable") from exc
    service_uid = _uid_of(service_user)
    if service_uid is None or uid != read_operator_uid(
        root, service_uid=service_uid, fs=REAL_FILESYSTEM
    ):
        undo()
        raise _unsafe(f"the runtime would not accept the {OPERATOR_UID_FILE} written")
    return undo


def _existing(root: Path) -> _File | None:
    """The file a rollback must restore; anything but a small file is refused."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(root / OPERATOR_UID_FILE, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _not_ours() from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise _not_ours()
        content = os.read(descriptor, _MAX_BYTES + 1)
    except OSError as exc:
        raise _not_ours() from exc
    finally:
        os.close(descriptor)
    if len(content) > _MAX_BYTES:
        raise _not_ours()
    return _File(content, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))


def _replace(root: Path, file: _File) -> None:
    """Put *file* in place by one rename; an earlier failure changes nothing."""
    temporary = root / f".{OPERATOR_UID_FILE}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        with os.fdopen(os.open(temporary, flags, 0o600), "wb") as handle:
            handle.write(file.content)
            handle.flush()
            os.fchown(handle.fileno(), file.uid, file.gid)
            os.fchmod(handle.fileno(), file.mode)
            os.fsync(handle.fileno())
        os.replace(temporary, root / OPERATOR_UID_FILE)
    except OSError:
        with contextlib.suppress(OSError):
            temporary.unlink(missing_ok=True)
        raise


def _sync(root: Path) -> None:
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _uid_of(account: str) -> int | None:
    try:
        return pwd.getpwnam(account).pw_uid
    except KeyError:
        return None


def _invalid(reason: str) -> LinuxInstallError:
    return LinuxInstallError("config_validation_failed", f"--operator-uid {reason}")


def _unsafe(detail: str) -> LinuxInstallError:
    return LinuxInstallError("unsafe_install_root", detail)


def _not_ours() -> LinuxInstallError:
    return _unsafe(
        f"{OPERATOR_UID_FILE} at the install root is not a file this installer "
        "wrote; inspect it, remove it and run this again"
    )
