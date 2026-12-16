# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The configuration document an install validates and activates.

A deployed `ori.yaml` is the operator's: an upgrade or re-run installs it byte
for byte, after the new release's validator admits it. A document is generated
only when none exists.
"""

from __future__ import annotations

import json
import os
import stat
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from ori.config._document import read_config_bytes

if TYPE_CHECKING:
    from ori.installer.linux import InstallerConfigInput

# Content, mode, uid and gid of the document already at the config path.
DeployedConfig = tuple[bytes, int, int, int]

_MAX_REFUSAL_CHARS = 400


def read_deployed_config(path: Path) -> DeployedConfig | None:
    """Return the document at *path*, or None only when there is none.

    Read through the configuration loader's admission: a symlink, a non-regular
    file and an oversized one raise `ConfigValidationError` instead of being
    followed or read whole. Any other failure to inspect raises `OSError`.
    """
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return None
    content = read_config_bytes(str(path))
    return (content, stat.S_IMODE(status.st_mode), status.st_uid, status.st_gid)


def generated_config(values: InstallerConfigInput, health_socket_path: Path) -> bytes:
    """The minimal document a first install writes from the identity values."""
    document = {
        "device": {
            "id": values.device_id,
            "name": values.name.strip(),
            "location": values.location.strip(),
            "deployment_type": values.deployment_type,
            "deployment_profile": values.deployment_profile,
        },
        "sensors": [],
        "skills": [],
        "reasoning": {},
        "gateway": {"enabled": False},
        "telemetry_export": {"enabled": False},
        "device_policy": {"enabled": False},
        "actions": {
            "primary_alert_channel": "sms",
            "operator_contact": values.operator_contact.strip(),
            "sms": {"enabled": False},
            "relay": {"enabled": False},
        },
        "security": {
            "config_signature": {"require_signed": False},
            "skills": {"require_signed": False},
        },
        "health_socket": {
            "enabled": True,
            "path": str(health_socket_path),
            "mode": "0o660",
        },
    }
    return yaml.safe_dump(document, sort_keys=False).encode("utf-8")


def validator_refusal(returncode: int, stdout: str) -> str | None:
    """None when `config validate` admitted the document, else why it did not."""
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return "the validator returned output that is not JSON"
    if not isinstance(payload, dict):
        return "the validator returned a response that is not an object"
    result = payload.get("result")
    if (
        returncode == 0
        and payload.get("schema_version") == 1
        and payload.get("ok") is True
        and payload.get("command") == "config validate"
        and isinstance(result, dict)
        and result.get("valid") is True
    ):
        return None
    error = payload.get("error")
    detail = error.get("detail") if isinstance(error, dict) else None
    if isinstance(detail, str) and detail.strip():
        return detail.strip()[:_MAX_REFUSAL_CHARS]
    return "the validator did not admit it"


def restore_config(path: Path, previous: DeployedConfig | None) -> None:
    """Put back the document that was there before, or remove a generated one."""
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.rollback"
        descriptor = -1
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                previous[1],
            )
            with os.fdopen(descriptor, "wb", closefd=False) as output:
                output.write(previous[0])
                output.flush()
                os.fsync(descriptor)
            os.fchmod(descriptor, previous[1])
            os.fchown(descriptor, previous[2], previous[3])
            os.replace(temporary, path)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            temporary.unlink(missing_ok=True)
    parent_descriptor = os.open(
        path.parent, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY
    )
    try:
        os.fsync(parent_descriptor)
    finally:
        os.close(parent_descriptor)
