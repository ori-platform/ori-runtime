# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The kept release policies of one installation (runtime-release-bundle/v3).

The kept policies sit at the install root, outside `data/`, because a system
service owns `data/` and must not be able to lower or erase them. They survive
`--uninstall`, and data removal deletes them. Each release keeps the policies
its envelope declared in `RELEASE-POLICIES.json`; a release without that file
predates v3 for rollback.
"""

from __future__ import annotations

import os
import stat
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path

from ori.security.release_bundles import RELEASE_POLICIES
from ori.security.release_signature import (
    Policy,
    ReleaseBundleError,
    activation_refusal,
    decode_policies,
    encode_policies,
    rollback_refusal,
)

KEPT_POLICIES = "release-policies.json"
_MAX_BYTES = 65_536


def kept_policies_path(root: Path) -> Path:
    return root / KEPT_POLICIES


def read_kept(root: Path) -> dict[str, Policy]:
    """The installation's kept policies; none when nothing has been recorded.

    A record that exists but cannot be read refuses every activation, since no
    release can be shown to meet a policy that cannot be read.
    """
    path = kept_policies_path(root)
    try:
        raw = _read_regular(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ReleaseBundleError(
            "release_policy_rollback", "the kept release policies cannot be read"
        ) from exc
    return decode_policies(raw, code="release_policy_rollback")


def kept_reader(*roots: Path) -> Callable[[], list[dict[str, Policy]]]:
    """Read, when called, the kept policies of each root an install could target."""
    return lambda: [read_kept(root) for root in roots]


def admit_activation(root: Path, policies: Mapping[str, Policy]) -> None:
    """Refuse, as `release_policy_rollback`, a release below a kept policy."""
    refusal = activation_refusal(read_kept(root), policies)
    if refusal is not None:
        raise ReleaseBundleError(refusal, "the release is below a kept policy")


def rollback_refused(release: Path, policies: Mapping[str, Policy]) -> str | None:
    """Whether automatic rollback to *release* is refused once *policies* are
    kept: None when admitted, else the refusal's identifier."""
    try:
        declared = decode_policies(
            _read_regular(release / RELEASE_POLICIES), code="release_predates_contract"
        )
    except (OSError, ReleaseBundleError):
        return rollback_refusal(policies, None)
    return rollback_refusal(policies, declared)


def leave_policies(release: Path, policies: Mapping[str, Policy]) -> None:
    """Keep with *release* the policies its envelope declared, replacing any
    earlier record there without following a link."""
    temporary = release / f".{RELEASE_POLICIES}.{uuid.uuid4().hex}.tmp"
    temporary.write_bytes(encode_policies(policies))
    os.replace(temporary, release / RELEASE_POLICIES)


def record_kept(root: Path, policies: Mapping[str, Policy]) -> None:
    """Durably replace the kept policies with *policies*, mode 0600."""
    path = kept_policies_path(root)
    temporary = root / f".{KEPT_POLICIES}.{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(temporary, flags, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encode_policies(policies))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def remove_kept(root: Path) -> None:
    """Data removal: delete the kept policies with the rest of the state."""
    kept_policies_path(root).unlink(missing_ok=True)


def remove_lone_kept(root: Path) -> bool:
    """Delete the kept policies when they are all *root* still holds."""
    try:
        if os.listdir(root) != [KEPT_POLICIES]:
            return False
    except OSError:
        return False
    remove_kept(root)
    return True


def _read_regular(path: Path) -> bytes:
    # O_NONBLOCK: a FIFO planted at the path must not stall the install.
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise OSError("not a regular file")
    with os.fdopen(descriptor, "rb") as handle:
        raw = handle.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise OSError("the record exceeds its bound")
    return raw
