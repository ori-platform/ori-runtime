#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Host evidence bindings, expressed so a checked value is the value used.

Every claim this harness records depends on a binding between what was verified
and what was then acted on: the target the artifact was signed for, the
interpreter that will build it, the tooling that checks the signature, and the
boot a passing install was recorded under. Held in shell variables, each of
those is two independent facts that nothing forces to agree — verified in one
place, consumed in another, with drift between them invisible.

Here each is a function argument or a return value. Selecting an interpreter
and reporting which one was selected is a single act, so a caller cannot verify
one thing and use another without writing that down explicitly. The tests
exercise these functions directly, which means a binding that drifts changes
observable behaviour rather than only the text of the script.

Shell keeps what shell is for: `sudo`, `systemctl`, and dispatching phases.

Only the standard library is used. This runs on an operator's machine before
anything is installed, so it cannot depend on the package it is about to test.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

SUPPORTED_PYTHON = ("3.11", "3.12", "3.13")
REGISTRY_SCHEMA = "ori.runtime_release_keys.v2"

# The installer refuses a key set that is not purpose-bound, and a revoked one
# after verification. Checking less here would record a PASS for an artifact
# the installer then refuses.
RELEASE_KEY_PURPOSE = "runtime_release_bundle"

# uname reports these; the tuple names the left-hand form.
_ARCH_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}


# ed25519-key-admission/v1, restated with the standard library because this runs
# before the package is installed; a test holds it to ori.security.ed25519_keys.
_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_L = 2**252 + 27742317777372353535851937790883648493


def _refused_public_key_clause(public_key: bytes) -> str | None:
    """The clause refusing a 32-byte Ed25519 public key, or None when it is admitted."""
    if len(public_key) != 32:
        return "non_canonical"
    encoded = int.from_bytes(public_key, "little")
    sign, y = encoded >> 255, encoded & ((1 << 255) - 1)
    if y >= _P:
        return "non_canonical"
    u, v = (y * y - 1) % _P, (_D * y * y + 1) % _P
    x = u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P) % _P
    if v * x * x % _P != u:
        if v * x * x % _P != (-u) % _P:
            return "off_curve"
        x = x * _SQRT_M1 % _P
    if x == 0 and sign:
        return "invalid_sign"
    point = (x, y, 1, x * y % _P)
    if _is_identity(_scalar_mul(8, point)):
        return "small_order"
    if not _is_identity(_scalar_mul(_L, point)):
        return "mixed_order"
    return None


def _point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a, b = (y1 - x1) * (y2 - x2) % _P, (y1 + x1) * (y2 + x2) % _P
    c, d = 2 * t1 * t2 * _D % _P, 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mul(k: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    while k:
        if k & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        k >>= 1
    return result


def _is_identity(point: tuple[int, int, int, int]) -> bool:
    return point[0] % _P == 0 and (point[1] - point[2]) % _P == 0


class EvidenceError(Exception):
    """A claim could not be established. The message is for an operator."""


def _read_bytes(path: Path, description: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise EvidenceError(f"{description} is unreadable: {exc}") from exc


def _required_field(mapping: dict[str, object], field: str, description: str) -> str:
    """A registry is untrusted input; a missing field is an operator message."""
    value = mapping.get(field)
    if not isinstance(value, str) or not value:
        raise EvidenceError(f"{description} declares no {field}")
    return value


def _decode_base64(value: str, description: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceError(f"{description} is not valid base64: {exc}") from exc


def _read_json(path: Path, description: str) -> dict[str, object]:
    """Read JSON as an operator error rather than a traceback.

    A mistyped path and a truncated download are the two most likely things to
    go wrong on the host, and the shell branches on the exit status: a
    traceback is not a contract.
    """
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise EvidenceError(f"{description} is unreadable: {exc}") from exc
    if not isinstance(document, dict):
        raise EvidenceError(f"{description} is not a JSON object")
    return document


@dataclass(frozen=True)
class Target:
    """A release target tuple, parsed rather than pattern-matched in shell."""

    architecture: str
    python: str

    @classmethod
    def parse(cls, value: str) -> Target:
        match = re.fullmatch(r"linux-(x86_64|aarch64)-python(3\.\d+)", value)
        if match is None:
            raise EvidenceError(f"unsupported target tuple: {value}")
        architecture, python = match.group(1), match.group(2)
        if python not in SUPPORTED_PYTHON:
            raise EvidenceError(f"unsupported Python in target: {value}")
        return cls(architecture=architecture, python=python)

    def __str__(self) -> str:
        return f"linux-{self.architecture}-python{self.python}"

    def require_host_architecture(self, machine: str) -> None:
        """Refuse a target this machine cannot honestly build or install."""
        actual = _ARCH_ALIASES.get(machine, machine)
        if actual != self.architecture:
            raise EvidenceError(
                f"target is for {self.architecture}, this host is {actual}"
            )


def interpreter_for(target: Target, *, which=shutil.which) -> Path:
    """Return the interpreter *target* names, having asked it its own version.

    A name on PATH is not evidence: `python3.12` may be a wrapper, a shim, or a
    link to something else entirely. Selecting and validating happen together
    so a caller cannot end up building with one and claiming another.
    """
    located = which(f"python{target.python}")
    if located is None:
        raise EvidenceError(f"target needs python{target.python}, which is not on PATH")
    try:
        reported = subprocess.run(
            [
                located,
                "-c",
                "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        # A name on PATH that is a directory, a broken symlink, or a file
        # without an interpreter line. This is the check that catches it.
        raise EvidenceError(f"{located} could not be run: {exc}") from exc
    if reported.returncode != 0:
        raise EvidenceError(f"{located} could not be run: {reported.stderr.strip()}")
    version = reported.stdout.strip()
    if version != target.python:
        raise EvidenceError(f"{located} reports {version}, not {target.python}")
    return Path(located)


def envelope_target(signature: Path) -> Target:
    """The target the artifact was signed for, from the envelope itself.

    Taking it from anywhere else lets a 3.12 artifact be driven by a 3.10
    installer, which refuses before installation is attempted — a failure about
    the harness wearing the appearance of a failure about the release.
    """
    document = _read_json(signature, "signature envelope")
    if "target" not in document:
        raise EvidenceError("signature envelope declares no target")
    return Target.parse(str(document["target"]))


def _bootstrap_verifier() -> dict[str, object]:
    """The bootstrap installer's own verifier, from this checkout.

    The harness decides an envelope exactly as `install-linux.sh` does, with
    the same stdlib code and OpenSSL, rather than through a third copy.
    """
    return runpy.run_path(str(Path(__file__).with_name("install-linux.sh")))


_KEY_SET_FIELDS = frozenset({"key_id", "keys", "purpose", "status"})
_KEY_SET_STATUSES = frozenset({"active", "verify_only", "revoked"})
_RELEASE_KEY_LENGTHS = {"ed25519": 32, "ml-dsa-87": 2592}


def _key_sets(registry: Path) -> dict[str, tuple[str, dict[str, bytes]]]:
    """An `ori.runtime_release_keys.v2` registry under the installer's rules.

    Whatever the installer refuses as `invalid_release_key_registry` or
    `shared_release_key` is refused here too, so no PASS is recorded for an
    artifact the installer would then refuse.
    """
    strict_json = _bootstrap_verifier()["strict_json"]
    try:
        document = strict_json(_read_bytes(registry, "key registry"), "registry")  # type: ignore[operator]
    except Exception as exc:  # noqa: BLE001 - the bootstrap's refusal type
        raise EvidenceError(f"key registry is not strict JSON: {exc}") from exc
    if (
        not isinstance(document, dict)
        or set(document) != {"schema", "key_sets"}
        or document["schema"] != REGISTRY_SCHEMA
        or not isinstance(document["key_sets"], list)
    ):
        raise EvidenceError("key registry is not ori.runtime_release_keys.v2")
    key_sets: dict[str, tuple[str, dict[str, bytes]]] = {}
    holders: dict[tuple[str, bytes], str] = {}
    for entry in document["key_sets"]:
        if not isinstance(entry, dict) or set(entry) != _KEY_SET_FIELDS:
            raise EvidenceError(
                "a key set has exactly key_id, keys, purpose and status"
            )
        key_id, status, keys = entry["key_id"], entry["status"], entry["keys"]
        if (
            not isinstance(key_id, str)
            or entry["purpose"] != RELEASE_KEY_PURPOSE
            or status not in _KEY_SET_STATUSES
            or key_id in key_sets
        ):
            raise EvidenceError(f"key set {key_id!r} is invalid or repeated")
        if not isinstance(keys, dict) or not keys:
            raise EvidenceError(f"key set {key_id} holds no keys")
        decoded: dict[str, bytes] = {}
        for name, value in keys.items():
            raw = _decode_base64(value, name) if isinstance(value, str) else b""
            if (
                _RELEASE_KEY_LENGTHS.get(name) != len(raw)
                or base64.b64encode(raw).decode("ascii") != value
            ):
                raise EvidenceError(f"key set {key_id} holds an invalid {name!r} key")
            refused = _refused_public_key_clause(raw) if name == "ed25519" else None
            if refused is not None:
                # OpenSSL verifies a keyless signature under some small-order keys.
                raise EvidenceError(f"public key for {key_id} is refused: {refused}")
            # A key and its negation are one holder's (ori.security.ed25519_keys).
            holder = raw[:31] + bytes([raw[31] & 0x7F]) if name == "ed25519" else raw
            if (name, holder) in holders:
                raise EvidenceError(
                    f"{holders[(name, holder)]} and {key_id} share a key"
                )
            holders[(name, holder)] = key_id
            decoded[name] = raw
        key_sets[key_id] = (status, decoded)
    return key_sets


def verify_artifact(
    *,
    bundle: Path,
    signature: Path,
    registry: Path,
    expected_sha256: str,
    expected_version: str,
    workspace: Path,
) -> str:
    """Verify digest and signature with tooling that predates the artifact.

    Installing first and letting the newly installed code check its own source
    inverts the trust boundary; this runs as root, so it uses the bootstrap's
    stdlib verifier, OpenSSL and hashlib against a registry the caller supplies.
    """
    payload = _read_bytes(bundle, f"the artifact {bundle.name}")
    actual = hashlib.sha256(payload).hexdigest()
    if actual != expected_sha256:
        raise EvidenceError(
            f"artifact digest is {actual}, the record says {expected_sha256}"
        )
    key_sets = _key_sets(registry)
    verifier = _bootstrap_verifier()
    try:
        workspace.mkdir(parents=True, exist_ok=True)
        raw = _read_bytes(signature, "signature envelope")
        envelope = verifier["decide_envelope"](  # type: ignore[operator]
            raw,
            key_sets=key_sets,
            policy=verifier["POLICY"],
            kept=lambda: [],
            workspace=workspace,
        )
    except OSError as exc:
        raise EvidenceError(f"verification workspace is unusable: {exc}") from exc
    except verifier["BootstrapError"] as exc:  # type: ignore[misc]
        raise EvidenceError(f"signature did not verify: {exc}") from exc
    if envelope["runtime_version"] != expected_version:
        raise EvidenceError(
            f"envelope names {envelope['runtime_version']}, expected {expected_version}"
        )
    if envelope["artifact"] != bundle.name:
        raise EvidenceError(f"envelope names {envelope['artifact']}, got {bundle.name}")
    if envelope["artifact_size"] != len(payload):
        raise EvidenceError("artifact size does not match the envelope")
    if envelope["artifact_sha256"] != f"sha256:{actual}":
        raise EvidenceError("artifact digest does not match the envelope")
    return f"{bundle.name} verified against {envelope['key_id']}"


@dataclass(frozen=True)
class InstallRecord:
    """What an install phase proved, for a later phase to rely on."""

    boot_id: str
    version: str

    def render(self) -> str:
        return f"boot_id={self.boot_id}\nversion={self.version}\n"

    @classmethod
    def parse(cls, text: str) -> InstallRecord:
        fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        if "boot_id" not in fields or "version" not in fields:
            raise EvidenceError("install record is incomplete")
        return cls(boot_id=fields["boot_id"], version=fields["version"])


def write_record(path: Path, record: InstallRecord) -> None:
    """Write via a staged rename, so no reader sees a half-written record.

    The record's own mode is what keeps it private. Its directory is not this
    function's to reassign: the real path is `/var/lib/ori-evidence-state`, and
    tightening `/var/lib` on an operator's host would break every account on
    the machine to protect one file that is already 0600.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, staged = tempfile.mkstemp(dir=path.parent, prefix=".record-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(record.render())
        os.chmod(staged, 0o600)
        os.replace(staged, path)
    except BaseException:
        Path(staged).unlink(missing_ok=True)
        raise


def require_reboot_since(
    record_path: Path, *, expected_version: str, current_boot: str | None = None
) -> InstallRecord:
    """Establish that this host rebooted since *that* installation.

    Uptime cannot: installing shortly after an ordinary boot and running the
    next phase immediately satisfies any bound while nothing has restarted. And
    a record left by an earlier candidate would otherwise let this vouch for
    whichever release happens to be active now.
    """
    try:
        record = InstallRecord.parse(record_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EvidenceError(f"no install record at {record_path}: {exc}") from exc
    if record.version != expected_version:
        raise EvidenceError(
            f"the record is for {record.version}, asked about {expected_version}"
        )
    if current_boot is None:
        current_boot = current_boot_id()
    if not current_boot:
        raise EvidenceError("the current boot id is empty; cannot establish a reboot")
    if record.boot_id == current_boot:
        raise EvidenceError(
            f"still boot {current_boot}; reboot before running this phase"
        )
    return record


def current_boot_id(path: Path = Path("/proc/sys/kernel/random/boot_id")) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise EvidenceError(f"boot id is unavailable: {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    choose = sub.add_parser("select-python", help="resolve the artifact's interpreter")
    choose.add_argument("--signature", type=Path, required=True)

    check = sub.add_parser("verify", help="verify digest and signature")
    check.add_argument("--bundle", type=Path, required=True)
    check.add_argument("--signature", type=Path, required=True)
    check.add_argument("--registry", type=Path, required=True)
    check.add_argument("--sha256", required=True)
    check.add_argument("--version", required=True)
    check.add_argument("--workspace", type=Path, required=True)

    record = sub.add_parser("record", help="record a passing installation")
    record.add_argument("--path", type=Path, required=True)
    record.add_argument("--version", required=True)

    persisted = sub.add_parser("require-reboot", help="require a later boot")
    persisted.add_argument("--path", type=Path, required=True)
    persisted.add_argument("--version", required=True)

    sub.add_parser("boot-id", help="print the current boot id")

    args = parser.parse_args(argv)
    try:
        if args.command == "select-python":
            target = envelope_target(args.signature)
            target.require_host_architecture(os.uname().machine)
            print(interpreter_for(target))
        elif args.command == "verify":
            print(
                verify_artifact(
                    bundle=args.bundle,
                    signature=args.signature,
                    registry=args.registry,
                    expected_sha256=args.sha256,
                    expected_version=args.version,
                    workspace=args.workspace,
                )
            )
        elif args.command == "record":
            write_record(
                args.path,
                InstallRecord(boot_id=current_boot_id(), version=args.version),
            )
            print(f"recorded {args.version}")
        elif args.command == "require-reboot":
            found = require_reboot_since(args.path, expected_version=args.version)
            print(f"rebooted since {found.boot_id}")
        elif args.command == "boot-id":
            print(current_boot_id())
    except EvidenceError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
