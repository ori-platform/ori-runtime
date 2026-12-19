# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The variables the service receives from its environment file.

The installer's config check and its post-install doctor run with these
variables, so a `${VAR}` the service resolves from its environment file is
resolved for them too. Nothing else about the service is reproduced: not its
user, working directory or sandboxing.

The file is parsed with systemd's `EnvironmentFile=` grammar and never by a
shell: nothing is sourced, evaluated or expanded. The subprocess environment is
a fixed minimal base plus the file, so the installer's own shell variables
cannot make a check pass. Values travel only in that environment; errors name
the file and the reason, never a value.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from typing import Literal

from ori.installer.linux import LinuxInstallError
from ori.installer.trusted_paths import trust_failure
from ori.utils.path_utils import shown

# The search path systemd gives a service when nothing overrides it.
SERVICE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# A user service runs under the user's own manager, which carries the session.
# The doctor needs the bus variables to ask that manager about the unit.
_USER_SESSION = (
    "HOME",
    "USER",
    "LOGNAME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
)
MAX_ENVIRONMENT_FILE_BYTES = 1024 * 1024

_WHITESPACE = b" \t\n\r"
_NEWLINE = b"\n\r"
_COMMENTS = b"#;"
_SHELL_NEED_ESCAPE = b'"\\`$'
_NAME_CHARACTERS = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)


class _IgnoredFileError(Exception):
    """The file as a whole is one systemd would not load."""


class _AmbiguousCommentError(Exception):
    """A comment ends in a backslash, which systemd releases read differently.

    Before v254 the comment continues onto the next line, so an assignment
    there is skipped; from v254 the next line is read.
    """


def service_environment(
    env_file: Path, scope: Literal["system", "user"]
) -> dict[str, str]:
    """The environment a config check runs with: a minimal base plus the file.

    A missing file contributes nothing, as `EnvironmentFile=-` does. A system
    install refuses a file root does not control, because root then runs the
    release's validator with what it supplies.
    """
    base = {"PATH": SERVICE_PATH}
    if scope == "user":
        base.update(
            {key: os.environ[key] for key in _USER_SESSION if key in os.environ}
        )
    return {**base, **_file_variables(env_file, scope)}


def _file_variables(env_file: Path, scope: Literal["system", "user"]) -> dict[str, str]:
    if scope == "system":
        failure = trust_failure(env_file)
        if failure is not None:
            raise _refused(f"{failure}, so root will not run the config check with it")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
    if scope == "system":
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(env_file, flags)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _refused(f"{shown(env_file)} is a symlink") from None
        if scope == "user" and exc.errno == errno.EACCES:
            # The user's manager cannot read it either, and `-` skips it.
            return {}
        raise _refused(f"{shown(env_file)} could not be opened") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise _refused(f"{shown(env_file)} is not a regular file")
        if scope == "system" and (
            info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise _refused(f"{shown(env_file)} is not writable by root alone")
        content = _read_bounded(descriptor, env_file)
    finally:
        os.close(descriptor)
    try:
        return parse_environment_file(content)
    except _AmbiguousCommentError:
        raise _refused(
            f"{shown(env_file)} has a comment ending in a backslash, which "
            "systemd releases read differently; remove the backslash"
        ) from None
    except _IgnoredFileError:
        # systemd skips a file it cannot load when the unit marks it optional.
        return {}


def _read_bounded(descriptor: int, env_file: Path) -> bytes:
    chunks: list[bytes] = []
    remaining = MAX_ENVIRONMENT_FILE_BYTES + 1
    try:
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        raise _refused(f"{shown(env_file)} could not be read") from None
    if remaining <= 0:
        raise _refused(
            f"{shown(env_file)} is larger than {MAX_ENVIRONMENT_FILE_BYTES} bytes"
        )
    return b"".join(chunks)


def _refused(reason: str) -> LinuxInstallError:
    return LinuxInstallError(
        "config_validation_failed", f"the service environment file {reason}"
    )


def systemd_assignments(content: bytes) -> dict[str, str] | None:
    """What systemd reads from *content*, or None when releases disagree or it reads nothing."""
    try:
        return parse_environment_file(content)
    except (_AmbiguousCommentError, _IgnoredFileError):
        return None


def parse_environment_file(content: bytes) -> dict[str, str]:
    """Parse *content* as systemd parses an `EnvironmentFile=`.

    Follows systemd's `parse_env_file_internal`: `#` and `;` start a comment
    only where a key could start; a line without `=` is dropped; whitespace
    around the key and before the value is skipped; single quotes are literal;
    in double quotes a backslash escapes only `"`, `\\`, `` ` `` and `$`; an
    unquoted backslash makes the next character literal; a backslash before a
    newline continues the line; trailing whitespace of an unquoted value is
    dropped. An assignment whose name is not a valid variable name, such as
    `export NAME=value`, is dropped, and a later assignment replaces an earlier
    one. UTF-8 systemd refuses in an assignment's name or value, invalid or a
    noncharacter (U+FDD0 to U+FDEF, or a code point ending in FFFE or FFFF),
    makes systemd ignore the whole file, and raises `_IgnoredFileError`, even
    when the name is one that would be dropped. A comment ending in a backslash
    raises `_AmbiguousCommentError`: systemd before v254 continues it.
    """
    end = content.find(b"\0")
    data = content if end < 0 else content[:end]
    assignments: dict[str, str] = {}
    state = "pre_key"
    key = bytearray()
    value = bytearray()
    key_space = -1
    value_space = -1

    def push() -> None:
        name = bytes(key if key_space < 0 else key[:key_space])
        text = bytes(value)
        try:
            decoded_name, decoded_value = name.decode("utf-8"), text.decode("utf-8")
        except UnicodeDecodeError:
            raise _IgnoredFileError() from None
        if not (_systemd_valid(decoded_name) and _systemd_valid(decoded_value)):
            raise _IgnoredFileError()
        if _valid_name(name):
            assignments.pop(decoded_name, None)
            assignments[decoded_name] = decoded_value

    for byte in data:
        c = bytes((byte,))
        if state == "pre_key":
            if c in _COMMENTS:
                state = "comment"
            elif c not in _WHITESPACE:
                state, key_space = "key", -1
                key[:] = c
        elif state == "key":
            if c in _NEWLINE:
                state = "pre_key"
            elif c == b"=":
                state, value_space = "pre_value", -1
                value.clear()
            else:
                if c not in _WHITESPACE:
                    key_space = -1
                elif key_space < 0:
                    key_space = len(key)
                key += c
        elif state == "pre_value":
            if c in _NEWLINE:
                push()
                state = "pre_key"
            elif c == b"'":
                state = "single"
            elif c == b'"':
                state = "double"
            elif c == b"\\":
                state = "value_escape"
            elif c not in _WHITESPACE:
                state = "value"
                value += c
        elif state == "value":
            if c in _NEWLINE:
                if value_space >= 0:
                    del value[value_space:]
                push()
                state = "pre_key"
            elif c == b"\\":
                state, value_space = "value_escape", -1
            else:
                if c not in _WHITESPACE:
                    value_space = -1
                elif value_space < 0:
                    value_space = len(value)
                value += c
        elif state == "value_escape":
            state = "value"
            if c not in _NEWLINE:
                value += c
        elif state == "single":
            if c == b"'":
                state = "pre_value"
            else:
                value += c
        elif state == "double":
            if c == b'"':
                state = "pre_value"
            elif c == b"\\":
                state = "double_escape"
            else:
                value += c
        elif state == "double_escape":
            state = "double"
            if c in _SHELL_NEED_ESCAPE:
                value += c
            elif c != b"\n":
                value += b"\\" + c
        elif state == "comment":
            if c == b"\\":
                state = "comment_escape"
            elif c in _NEWLINE:
                state = "pre_key"
        elif state == "comment_escape":
            if c in _NEWLINE:
                raise _AmbiguousCommentError()
            state = "comment"
    if state in (
        "pre_value",
        "value",
        "value_escape",
        "single",
        "double",
        "double_escape",
    ):
        if state == "value" and value_space >= 0:
            del value[value_space:]
        push()
    return assignments


def _valid_name(name: bytes) -> bool:
    return (
        bool(name)
        and not name[:1].isdigit()
        and all(byte in _NAME_CHARACTERS for byte in name)
    )


def _systemd_valid(text: str) -> bool:
    """False for a noncharacter, which systemd's `unichar_is_valid` refuses.

    Python's decoder already refuses surrogates, overlong forms and code points
    past U+10FFFF, the rest of that rule.
    """
    return not any(
        0xFDD0 <= ord(ch) <= 0xFDEF or (ord(ch) & 0xFFFE) == 0xFFFE for ch in text
    )
