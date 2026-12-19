# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The evidence device secret, generated on the host when none exists.

The runtime reads its install secret from the variable `evidence.device_secret_env`
names (runtime-config/v2). The secret seals the evidence device key, so a secret
already in the service environment file is never replaced, and none is
generated while a sealed key exists or the unit has any drop-in: either could
leave that key unopenable. A generated value is written owner-only to that file
alone and is never logged or printed.

It decides read-only first, then checks and locks only when it has to write;
every case where it writes nothing is reported as a reason. It fails an install
only when the directory cannot be synced after the secret was written.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import re
import secrets
import stat
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from ori.config import ConfigValidationError, read_config_document
from ori.config._env import ENV_NAME_RE
from ori.config._evidence import EvidenceConfig, parse_evidence
from ori.installer.linux import LinuxInstallError
from ori.installer.service_environment import (
    MAX_ENVIRONMENT_FILE_BYTES,
    systemd_assignments,
)
from ori.installer.trusted_paths import trust_failure

Reason = Literal[
    "existing_secret",
    "drop_in_present",
    "key_already_sealed",
    "key_uninspectable",
    "name_unresolved",
    "name_not_allowed",
    "unparseable_env_file",
    "env_file_unreadable",
    "env_file_unsafe",
    "directory_unsafe",
    "directory_writable_by_others",
    "locked_by_another_installer",
    "write_failed",
]

_SECRET_BYTES = 32
_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH

# Variables that change how a process or its loader behaves, or that the runtime
# already reads as another secret or credential. A configured name among them is
# never written: the generated value would replace what the service relies on.
NAMES_NOT_ALLOWED = frozenset(
    {
        "PATH",
        "HOME",
        "SHELL",
        "USER",
        "LOGNAME",
        "AT_API_KEY",
        "GATEWAY_PREVIOUS_SHARED_SECRET",
        "GATEWAY_SHARED_SECRET",
        "ORI_AUTOLOAD_DOTENV",
        "ORI_CONFIG_REQUIRE_SIGNED",
        "ORI_CUSTODY_SECRET",
        "ORI_CUSTODY_SECRET_PREVIOUS",
        "ORI_DEVICE_API_KEY",
        "ORI_DEVICE_POLICY_PUBLIC_KEY_B64",
        "ORI_FW_PROVISIONER_KEY",
        "ORI_HUB_ROOT_PUBLIC_KEY_B64",
        "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64",
        "ORI_PROVISIONING_TOKEN",
        "ORI_REMOTE_COMMAND_HMAC_SECRET",
        "ORI_SMS_WEBHOOK_HMAC_SECRET",
        "ORI_SMS_WEBHOOK_TOKEN",
        "TWILIO_ACCOUNT_SID",
        "TWILIO_AUTH_TOKEN",
    }
)
NAME_PREFIXES_NOT_ALLOWED = (
    "LD_",
    "DYLD_",
    "PYTHON",
    "SYSTEMD_",
    "ORI_CONFIG_TRUST_ANCHOR_",
    "ORI_COMMISSIONING_ANCHOR_",
)


@dataclass(frozen=True)
class SecretOutcome:
    """Whether a secret was generated, and if not, why; never the value in output."""

    reason: Reason | None
    added: dict[str, str] = field(default_factory=dict[str, str], repr=False)

    @property
    def notice(self) -> str:
        return "generated" if self.reason is None else f"not_generated: {self.reason}"


class _NotGeneratedError(Exception):
    def __init__(self, reason: Reason) -> None:
        super().__init__(reason)
        self.reason: Reason = reason


def secret_variable(config_path: Path) -> str:
    """The variable the runtime will read the secret from.

    With no deployed document the installer generates one without an `evidence`
    section, so the runtime's default applies. A name the runtime would only
    learn by expanding the document is not one the installer can write.
    """
    try:
        present = config_path.exists() or config_path.is_symlink()
    except OSError:
        present = True
    if not present:
        return EvidenceConfig().device_secret_env
    try:
        document = read_config_document(str(config_path))
        section = document.get("evidence") if isinstance(document, dict) else None
        name = parse_evidence(section).device_secret_env
    except ConfigValidationError:
        raise _NotGeneratedError("name_unresolved") from None
    if not ENV_NAME_RE.match(name):
        raise _NotGeneratedError("name_unresolved")
    if name in NAMES_NOT_ALLOWED or name.startswith(NAME_PREFIXES_NOT_ALLOWED):
        raise _NotGeneratedError("name_not_allowed")
    return name


def ensure_evidence_secret(
    env_file: Path,
    unit_path: Path,
    data_dir: Path,
    scope: Literal["system", "user"],
) -> SecretOutcome:
    """Generate the secret into *env_file* when no secret exists for the service.

    An empty assignment counts as none, since the runtime refuses an empty
    secret and no key can be sealed under one; the generated line follows it
    and wins. `added` holds the value only so the config check can see what the
    service will.
    """
    try:
        name = secret_variable(data_dir / "ori.yaml")
        if _drop_in_present(unit_path):
            raise _NotGeneratedError("drop_in_present")
        content = _read_unlocked(env_file)
        _plan(content, name)
        if _sealed_key_present(data_dir):
            raise _NotGeneratedError("key_already_sealed")
        secret = secrets.token_urlsafe(_SECRET_BYTES)
        _write_locked(env_file, name, secret, scope)
    except _NotGeneratedError as not_generated:
        return SecretOutcome(not_generated.reason)
    return SecretOutcome(None, {name: secret})


def _plan(content: bytes, name: str) -> dict[str, str]:
    """The file's assignments, when a secret should be appended to it."""
    assignments = systemd_assignments(content)
    if assignments is None:
        raise _NotGeneratedError("unparseable_env_file")
    if assignments.get(name):
        raise _NotGeneratedError("existing_secret")
    if systemd_assignments(_appended(content, name, "x")) != {**assignments, name: "x"}:
        # It ends inside a value or after a NUL, so an added line would not count.
        raise _NotGeneratedError("unparseable_env_file")
    return assignments


def _appended(content: bytes, name: str, secret: str) -> bytes:
    separator = b"\n" if content and not content.endswith((b"\n", b"\r")) else b""
    return content + separator + f"{name}={secret}\n".encode("ascii")


def _drop_in_present(unit_path: Path) -> bool:
    """Whether the unit's drop-in directory holds any `*.conf` entry.

    Presence, not content: what a drop-in assigns is systemd's to decide, and a
    generated line could shadow it. An unreadable directory counts as present.
    """
    drop_ins = unit_path.with_name(unit_path.name + ".d")
    try:
        return any(entry.endswith(".conf") for entry in os.listdir(drop_ins))
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _read_unlocked(path: Path) -> bytes:
    """Read *path* as `service_environment` does, changing nothing."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return b""
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _NotGeneratedError("env_file_unsafe") from None
        raise _NotGeneratedError("env_file_unreadable") from None
    try:
        return _read_regular(descriptor)[0]
    finally:
        os.close(descriptor)


def _read_regular(descriptor: int) -> tuple[bytes, int]:
    """Content and owner of an open regular file, bounded."""
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise _NotGeneratedError("env_file_unsafe")
        chunks: list[bytes] = []
        remaining = MAX_ENVIRONMENT_FILE_BYTES + 1
        while remaining > 0 and (chunk := os.read(descriptor, remaining)):
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        raise _NotGeneratedError("env_file_unreadable") from None
    if remaining <= 0:
        raise _NotGeneratedError("env_file_unreadable")
    return b"".join(chunks), info.st_uid


def _sealed_key_present(data_dir: Path) -> bool:
    """Whether the evidence key, which the runtime anchors beside its config, exists."""
    key = data_dir / EvidenceConfig().key_path
    try:
        os.lstat(key)
    except FileNotFoundError:
        return False
    except OSError:
        raise _NotGeneratedError("key_uninspectable") from None
    return True


def _write_locked(
    env_file: Path, name: str, secret: str, scope: Literal["system", "user"]
) -> None:
    """Check, lock, re-read and write; any check that fails writes nothing."""
    if scope == "system" and trust_failure(env_file) is not None:
        raise _NotGeneratedError("directory_unsafe")
    parent = env_file.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = os.open(
            parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except OSError:
        raise _NotGeneratedError("directory_unsafe") from None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid():
            raise _NotGeneratedError("directory_unsafe")
        if info.st_mode & _OTHER_WRITE:
            raise _NotGeneratedError("directory_writable_by_others")
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise _NotGeneratedError("locked_by_another_installer") from None
        content, owner = _read_in(directory, env_file.name)
        if owner is not None and owner != os.geteuid():
            raise _NotGeneratedError("env_file_unsafe")
        _plan(content, name)
        _remove_stale_temporaries(directory, env_file.name)
        _replace(directory, env_file.name, _appended(content, name, secret))
    finally:
        os.close(directory)


def _read_in(directory: int, name: str) -> tuple[bytes, int | None]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(name, flags, dir_fd=directory)
    except FileNotFoundError:
        return b"", None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise _NotGeneratedError("env_file_unsafe") from None
        raise _NotGeneratedError("env_file_unreadable") from None
    try:
        return _read_regular(descriptor)
    finally:
        os.close(descriptor)


def _remove_stale_temporaries(directory: int, name: str) -> None:
    """Remove this account's own temporaries an interrupted run left behind."""
    pattern = re.compile(rf"\.{re.escape(name)}\.[0-9a-f]{{32}}\.tmp")
    try:
        entries = os.listdir(directory)
    except OSError:
        return
    for entry in entries:
        if not pattern.fullmatch(entry):
            continue
        try:
            info = os.stat(entry, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid():
                os.unlink(entry, dir_fd=directory)
        except OSError:
            continue


def _replace(directory: int, name: str, content: bytes) -> None:
    """Write *content* to *name* through an owner-only temporary file and a rename."""
    temporary = f".{name}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = -1
    try:
        descriptor = os.open(temporary, flags, 0o600, dir_fd=directory)
        os.fchmod(descriptor, 0o600)
        view = memoryview(content)
        while view:
            view = view[os.write(descriptor, view) :]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    except OSError:
        if descriptor >= 0:
            os.close(descriptor)
        with contextlib.suppress(OSError):
            os.unlink(temporary, dir_fd=directory)
        raise _NotGeneratedError("write_failed") from None
    try:
        os.fsync(directory)
    except OSError:
        # Written, so a re-run keeps it; only its durability is in doubt.
        raise LinuxInstallError(
            "config_validation_failed",
            "the evidence device secret was written to the service environment "
            "file, but the write could not be made durable",
        ) from None
