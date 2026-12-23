# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The configuration set's record: its closed format, its reader, occupancy.

The record holds positions, never bodies: the latch, the accepted provisioning
generation and its `config` member digest, and where the accepted, pending
and withdrawn bindings sit in the chain. Binding bodies stay in the state
store, which is checked against these positions. `Unlatched` and `Latched` are
separate types, so an unlatched record holding an accepted v2 document or a
withdrawn binding (a mix of the two sets) cannot be built, and reads as
`Corrupt`. The on-disk form is `docs/CONFIG_SET_RECORD.md`. Nothing here writes.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, NoReturn

from ori.utils.strict_json import unique_members

SCHEMA: Final = "ori.config-set-record.v1"
RECORD_NAME: Final = "record.json"
MAX_RECORD_BYTES: Final = 64 * 1024
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
#: The writer's uncommitted temporary file (`_commit.py`): never the record.
TEMPORARY: Final = re.compile(r"\.record\.json\.[0-9a-f]{16}\.tmp\Z")
#: A record `ori config-set retire-identity` retired, named by its device_id's
#: SHA-256 so no device_id reaches a file name.
RETIRED: Final = re.compile(r"record\.retired-[0-9a-f]{64}\.json\Z")
_MAX_DEVICE_ID = 128


def _hex64(value: object, name: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise ValueError(f"{name} is not 64 lowercase hex characters")
    return value


def _positive(value: object, name: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{name} is not an integer of at least 1")
    return value


@dataclass(frozen=True)
class BindingPosition:
    """Where one binding sits in the chain; its body is in the state store."""

    binding_seq: int
    canonical_hash: str
    inventory_generation: int
    supersedes: str | None

    def __post_init__(self) -> None:
        _positive(self.binding_seq, "binding_seq")
        _hex64(self.canonical_hash, "canonical_hash")
        _positive(self.inventory_generation, "inventory_generation")
        if self.supersedes is not None:
            _hex64(self.supersedes, "supersedes")


@dataclass(frozen=True)
class AcceptedProvisioning:
    """The accepted v2 document: its generation and canonical `config` digest."""

    generation: int
    config_sha256: str

    def __post_init__(self) -> None:
        _positive(self.generation, "generation")
        _hex64(self.config_sha256, "config_sha256")


def require_device_id(device_id: object) -> None:
    """Raise `ValueError` unless *device_id* is one a record can hold."""
    if (
        not isinstance(device_id, str)
        or not device_id
        or len(device_id) > _MAX_DEVICE_ID
    ):
        raise ValueError("device_id is not a non-empty string")


def _require_order(*positions: BindingPosition | None) -> None:
    """Each later slot is strictly fresher: withdrawn, then accepted, then pending."""
    held = [p.binding_seq for p in positions if p is not None]
    if held != sorted(set(held)):
        raise ValueError("binding positions are not strictly increasing")


@dataclass(frozen=True)
class Unlatched:
    """No v2 document accepted yet. *legacy_document*: a legacy document was
    accepted, held as the derived document at generation 1; it is decided again
    at each start."""

    device_id: str
    legacy_document: bool = False
    accepted: BindingPosition | None = None
    pending: BindingPosition | None = None

    def __post_init__(self) -> None:
        require_device_id(self.device_id)
        _require_order(self.accepted, self.pending)
        if self.accepted is not None and not self.legacy_document:
            raise ValueError("an accepted binding with no accepted document")


@dataclass(frozen=True)
class Latched:
    """A v2 document accepted; a legacy document is refused from now on."""

    device_id: str
    provisioning: AcceptedProvisioning
    accepted: BindingPosition | None = None
    pending: BindingPosition | None = None
    withdrawn: BindingPosition | None = None

    def __post_init__(self) -> None:
        require_device_id(self.device_id)
        _require_order(self.withdrawn, self.accepted, self.pending)


Record = Unlatched | Latched


@dataclass(frozen=True)
class Missing:
    """No record file in the record directory."""


@dataclass(frozen=True)
class Corrupt:
    """A record that exists and cannot be read as one: refused in every posture."""

    reason: str


ReadOutcome = Record | Missing | Corrupt

#: An unlatched record's `provisioning`: the legacy-derived document, generation 1.
_LEGACY_DERIVED: Final = {"generation": 1, "legacy_derived": True}


def _position_member(position: BindingPosition | None) -> dict[str, Any] | None:
    if position is None:
        return None
    return {
        "binding_seq": position.binding_seq,
        "canonical_hash": position.canonical_hash,
        "inventory_generation": position.inventory_generation,
        "supersedes": position.supersedes,
    }


def _canonical(members: dict[str, Any]) -> bytes:
    return json.dumps(
        members, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _members(record: Record) -> dict[str, Any]:
    latched = isinstance(record, Latched)
    return {
        "schema": SCHEMA,
        "device_id": record.device_id,
        "latched": latched,
        "provisioning": (
            {
                "generation": record.provisioning.generation,
                "config_sha256": record.provisioning.config_sha256,
            }
            if isinstance(record, Latched)
            else _LEGACY_DERIVED
            if record.legacy_document
            else None
        ),
        "bindings": {
            "accepted": _position_member(record.accepted),
            "pending": _position_member(record.pending),
            "withdrawn": _position_member(
                record.withdrawn if isinstance(record, Latched) else None
            ),
        },
    }


def encode(record: Record) -> bytes:
    """The record's bytes: canonical JSON with a digest over every other member."""
    members = _members(record)
    members["digest"] = hashlib.sha256(_canonical(members)).hexdigest()
    return _canonical(members) + b"\n"


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not JSON")


def _closed(value: object, members: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != members:
        raise ValueError(f"{name} does not hold exactly {sorted(members)}")
    return value


def _position(value: object, name: str) -> BindingPosition | None:
    if value is None:
        return None
    member = _closed(
        value,
        {"binding_seq", "canonical_hash", "inventory_generation", "supersedes"},
        name,
    )
    return BindingPosition(
        binding_seq=member["binding_seq"],
        canonical_hash=member["canonical_hash"],
        inventory_generation=member["inventory_generation"],
        supersedes=member["supersedes"],
    )


def decode(data: bytes) -> Record:
    """Parse the record's bytes; any defect raises `ValueError`."""
    if len(data) > MAX_RECORD_BYTES:
        raise ValueError("the record is larger than any record this format writes")
    parsed = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=unique_members(),
        parse_constant=_refuse_constant,
    )
    top = _closed(
        parsed,
        {"schema", "device_id", "latched", "provisioning", "bindings", "digest"},
        "the record",
    )
    if top["schema"] != SCHEMA:
        raise ValueError("the record names another schema")
    claimed = _hex64(top.pop("digest"), "digest")
    if hashlib.sha256(_canonical(top)).hexdigest() != claimed:
        raise ValueError("the digest does not match the record")
    bindings = _closed(
        top["bindings"], {"accepted", "pending", "withdrawn"}, "bindings"
    )
    accepted = _position(bindings["accepted"], "bindings.accepted")
    pending = _position(bindings["pending"], "bindings.pending")
    withdrawn = _position(bindings["withdrawn"], "bindings.withdrawn")
    latched = top["latched"]
    if latched is True:
        provisioning = _closed(
            top["provisioning"], {"generation", "config_sha256"}, "provisioning"
        )
        return Latched(
            device_id=top["device_id"],
            provisioning=AcceptedProvisioning(
                provisioning["generation"], provisioning["config_sha256"]
            ),
            accepted=accepted,
            pending=pending,
            withdrawn=withdrawn,
        )
    if latched is not False:
        raise ValueError("latched is not a boolean")
    legacy = top["provisioning"]
    if (legacy is not None and legacy != _LEGACY_DERIVED) or withdrawn is not None:
        raise ValueError("an unlatched record holds part of the migrated set")
    # `==` holds for 1.0 and True too; the format writes exactly 1 and true.
    if legacy is not None and (
        type(legacy["generation"]) is not int or legacy["legacy_derived"] is not True
    ):
        raise ValueError("the legacy-derived member is not exactly 1 and true")
    return Unlatched(
        device_id=top["device_id"],
        legacy_document=legacy is not None,
        accepted=accepted,
        pending=pending,
    )


def open_directory(directory: Path) -> int:
    """The record directory's descriptor, refusing a symlink in its place."""
    return os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def retired_name(device_id: str) -> str:
    """The file name *device_id*'s record is retired under."""
    digest = hashlib.sha256(device_id.encode("utf-8")).hexdigest()
    return f"record.retired-{digest}.json"


def _read_bytes(
    directory_fd: int, name: str = RECORD_NAME
) -> bytes | Corrupt | Missing:
    try:
        fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
    except FileNotFoundError:
        return Missing()
    except OSError as exc:
        return Corrupt(f"the record cannot be opened: {os.strerror(exc.errno or 0)}")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return Corrupt("the record is not a regular file")
        if info.st_size > MAX_RECORD_BYTES:
            return Corrupt("the record is larger than any record this format writes")
        data = os.read(fd, MAX_RECORD_BYTES + 1)
    except OSError as exc:
        return Corrupt(f"the record cannot be read: {os.strerror(exc.errno or 0)}")
    finally:
        os.close(fd)
    return data


def read_at(directory_fd: int) -> ReadOutcome:
    """Read the record inside an open record directory."""
    data = _read_bytes(directory_fd)
    if not isinstance(data, bytes):
        return data
    try:
        return decode(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        return Corrupt(f"the record is not a {SCHEMA} record: {exc}")


def read_retired(directory_fd: int, name: str) -> Record | Corrupt:
    """The retired record *name*; `Corrupt` unless it decodes and its name is
    its own device_id's `retired_name`."""
    data = _read_bytes(directory_fd, name)
    if isinstance(data, Missing):
        return Corrupt(f"the retired record {name} cannot be found")
    if isinstance(data, Corrupt):
        return Corrupt(f"the retired record {name} is refused: {data.reason}")
    try:
        record = decode(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        return Corrupt(f"the retired record {name} is not a {SCHEMA} record: {exc}")
    if retired_name(record.device_id) != name:
        return Corrupt(f"the retired record {name} is named for another device")
    return record


def read_record(directory: Path) -> ReadOutcome:
    """Read the record at *directory*; a missing directory is a missing record."""
    try:
        fd = open_directory(directory)
    except FileNotFoundError:
        return Missing()
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return Corrupt("the record directory is not a directory")
        return Corrupt(
            f"the record directory cannot be opened: {os.strerror(exc.errno or 0)}"
        )
    try:
        return read_at(fd)
    finally:
        os.close(fd)


def occupied(directory: Path, runtime_state: Iterable[Path]) -> bool:
    """Whether runtime state exists for the installation (orchestration/v1)."""
    return bool(occupants(directory, runtime_state))


def occupants(directory: Path, runtime_state: Iterable[Path]) -> list[Path]:
    """The runtime state that occupies the installation, each path once.

    Any entry in the record directory counts but the writer's own uncommitted
    temporary file, which holds nothing accepted; so does any of
    *runtime_state* (the state store, the evidence key). An empty record
    directory does not: creating it records nothing. A record directory that
    cannot be listed, or is a symlink, counts itself.
    """
    found = [path for path in runtime_state if os.path.lexists(path)]
    if not os.path.lexists(directory):
        return found
    if os.path.islink(directory):
        return [*found, directory]
    try:
        entries = os.listdir(directory)
    except OSError:
        return [*found, directory]
    held = sorted(name for name in entries if not TEMPORARY.match(name))
    return [*found, *(directory / name for name in held)]
