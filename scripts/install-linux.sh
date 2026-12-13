#!/usr/bin/env bash
# This file is a bash/Python polyglot: bash runs the preamble below, selects an
# interpreter, and `exec`s it before reaching any Python. `bash -n` parses the
# whole file at once and therefore reports a syntax error on the first
# Python-only construct — that is expected, and is not a defect to repair by
# restructuring this preamble. What must hold is that bash never falls through
# into the Python: every path here ends in `exec` or `exit`, which
# `test_the_preamble_always_hands_off_before_python_begins` pins. Both dispatch
# modes are exercised by `test_shell_polyglot_help_runs_without_importing_runtime`.
""":"
if [ -z "${BASH_VERSION:-}" ]; then
  echo "unsupported_target: install-linux.sh must be run with bash; use curl ... | bash -s -- ..." >&2
  exit 2
fi
# Find an interpreter this installer can actually use. Bundles are published
# for 3.11, 3.12 and 3.13 only, and `python3` is whatever the distribution
# chose: on Pop!_OS it is 3.10 while a perfectly good python3.12 sits alongside
# it. Using `python3` alone reports the host as unsupported when it is not.
#
# Each candidate is asked its own version rather than trusted for its name. A
# `python3.13` on PATH may be a wrapper, a shim, or a broken symlink, and the
# name proves nothing about what running it produces.
ori_python=""
for ori_candidate in python3.13 python3.12 python3.11 python3; do
  command -v "${ori_candidate}" >/dev/null 2>&1 || continue
  if "${ori_candidate}" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] in ((3, 11), (3, 12), (3, 13)) else 1)' >/dev/null 2>&1; then
    ori_python="${ori_candidate}"
    break
  fi
done
if [ -z "${ori_python}" ]; then
  # Name a package only after confirming this host can install it. The previous
  # message hardcoded `python3.12`, which does not exist on Trixie at any
  # version, so the one instruction given to an operator whose host was
  # genuinely unsupported was an apt invocation guaranteed to fail. Telling
  # someone to run a command that cannot work is worse than telling them
  # nothing: it costs them a round of debugging before they reach the docs.
  ori_hint=""
  if command -v apt-cache >/dev/null 2>&1; then
    for ori_package in python3.13 python3.12 python3.11; do
      # `apt-cache policy` prints a Candidate line for a package the configured
      # sources can actually supply, and `Candidate: (none)` for one merely
      # referenced by some dependency. Only the former is installable.
      #
      # Matched with a bash `case` rather than piped through grep. This runs
      # before anything is installed, on a host whose state is unknown, and the
      # fewer external commands the failure path needs the fewer ways it has to
      # fail while explaining a failure. `case` is a shell builtin.
      ori_policy="$(apt-cache policy "${ori_package}" 2>/dev/null)"
      case "${ori_policy}" in
        *"Candidate: (none)"*) continue ;;
        *"Candidate: "*)
          ori_hint="install it with 'sudo apt install ${ori_package}'"
          break
          ;;
      esac
    done
  fi
  if [ -z "${ori_hint}" ]; then
    ori_hint="see docs/linux-install.md for a supported interpreter route"
  fi
  echo "unsupported_target: no supported Python found on PATH. Ori requires Python 3.11, 3.12 or 3.13; ${ori_hint}, then run this again." >&2
  exit 2
fi

# Dispatch on execution mode, not on filename. BASH_SOURCE[0] is the script
# path when a file is executed and unset when bash reads the program from
# stdin, so it distinguishes the two without consulting $0 — which is merely
# "bash" for piped runs and would match a readable file of that name sitting
# in the working directory.
ori_source="${BASH_SOURCE[0]-}"
if [ -n "${ori_source}" ] && [ -f "${ori_source}" ] && [ -r "${ori_source}" ]; then
  exec "${ori_python}" "${ori_source}" "$@"
fi
# No file to run, so the program must arrive on stdin. If stdin is a terminal
# there is nothing to read, and exiting quietly would look like success.
if [ -t 0 ]; then
  echo "unsupported_target: no installer source found; run the downloaded file, or pipe it with 'curl -fsSL ... | bash -s -- ...'" >&2
  exit 2
fi
exec "${ori_python}" - "$@"
":"""
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import argparse
import base64
import binascii
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any, Callable, NoReturn

ENVELOPE_SCHEMA = "ori.runtime_release_bundle_signature.v2"
PREDECESSOR_SCHEMA = "ori.runtime_release_bundle_signature.v1"
MESSAGE_DOMAIN = b"ori.runtime_release_bundle_signature.v2\0"
SUITE_DOMAIN = b"ori.signature_suite.v1"
PURPOSE = "runtime_release_bundle"
KEY_ID = "ori-runtime-release-2026-01"
PUBLIC_KEY_B64 = "aDlW3MqinQM8y96szEqNske2ytKkxbmMDl87CuLbAQ8="
PUBLIC_KEY_SHA256 = "d4f44308d60fb78a33f709eebc85271f2b8c0d4e59e50bb77bf08f5864918c90"
# The pinned key registry and this installer's own policy, migration step S1
# (runtime-release-bundle/v3). Equal to ori/installer/release-keys.json and the
# runtime's OPERATING_POLICIES; a test holds them together.
KEY_SETS = {KEY_ID: ("active", {"ed25519": base64.b64decode(PUBLIC_KEY_B64)})}
POLICY = {
    "generation": 1,
    "accepted": ["ed25519", "ml-dsa-87"],
    "required": ["ed25519"],
}
REGISTRY_ORDER = ("ed25519", "ml-dsa-65", "ml-dsa-87")
SIGNATURE_LENGTH = {"ed25519": 64, "ml-dsa-65": 3309, "ml-dsa-87": 4627}
RELEASE_ALGORITHMS = frozenset({"ed25519", "ml-dsa-87"})
SPKI_PREFIX = {
    "ed25519": bytes.fromhex("302a300506032b6570032100"),
    "ml-dsa-87": bytes.fromhex("30820a32300b060960864801650304031303820a2100"),
}
# The OpenSSL release that first verifies each identifier through pkeyutl.
OPENSSL_MINIMUM = {"ed25519": (3, 0), "ml-dsa-87": (3, 5)}
RELEASE_ORIGIN = "https://github.com/ori-platform/ori-runtime/releases/download"
MAX_ENVELOPE_BYTES = 16_384
MAX_JSON_BYTES = 1024 * 1024
MAX_INTEGER = 2**53 - 1
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 4096
MAX_EXTRACTED_BYTES = 4 * 1024 * 1024 * 1024
MAX_MEMBER_PATH_BYTES = 512
ENVELOPE_FIELDS = {
    "artifact",
    "artifact_sha256",
    "artifact_size",
    "key_id",
    "runtime_version",
    "schema",
    "signature_policies",
    "signatures",
    "target",
}
POLICY_FIELDS = {"generation", "accepted", "required"}
KEPT_POLICIES = "release-policies.json"
MANIFEST_FIELDS = {"files", "python", "runtime_version", "schema", "target"}
MANIFEST_SCHEMA = "ori.runtime_release_bundle_manifest.v1"
VERSION_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$"
)
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class BootstrapError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def fail(code: str, detail: str) -> NoReturn:
    raise BootstrapError(code, detail)


def detected_target() -> str:
    if platform.system() != "Linux":
        fail("unsupported_target", "installer requires Linux")
    architecture = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
    }.get(platform.machine().lower())
    python_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    if architecture is None or python_version not in {"3.11", "3.12", "3.13"}:
        fail(
            "unsupported_target",
            "Linux architecture or Python version is unsupported",
        )
    return f"linux-{architecture}-python{python_version}"


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            fail("invalid_signature_envelope", "JSON has duplicate fields")
        value[key] = item
    return value


def strict_json(raw: bytes, code: str) -> Any:
    """RFC 8259 UTF-8 JSON, unique names, integers 0 to 2^53 - 1 and no other number."""

    def integer(text: str) -> int:
        if text.startswith("-") or int(text) > MAX_INTEGER:
            fail(code, "an integer is out of range")
        return int(text)

    def refused(_text: str) -> NoReturn:
        fail(code, "a number is not an integer")

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_int=integer,
            parse_float=refused,
            parse_constant=refused,
        )
        # An escaped lone surrogate decodes but is not a Unicode string.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except BootstrapError as exc:
        raise BootstrapError(code, exc.detail) from exc
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise BootstrapError(code, "not strict JSON") from exc
    return value


def parse_policy(value: Any, code: str) -> tuple[int, frozenset[str], frozenset[str]]:
    """A policy under signature-suite/v1's load rules, written in registry order."""
    if not isinstance(value, dict) or set(value) != POLICY_FIELDS:
        fail(code, "a policy has exactly generation, accepted and required")
    generation, accepted, required = (
        value["generation"], value["accepted"], value["required"],
    )  # fmt: skip
    for names in (accepted, required):
        if (
            not isinstance(names, list)
            or not all(isinstance(name, str) for name in names)
            or len(set(names)) != len(names)
        ):
            fail(code, "accepted and required are lists of distinct identifiers")
        if set(names) <= set(REGISTRY_ORDER) and names != sorted(
            names, key=REGISTRY_ORDER.index
        ):
            fail(code, "accepted and required are written in registry order")
    accepted_set, required_set = frozenset(accepted), frozenset(required)
    if (
        isinstance(generation, bool)
        or not isinstance(generation, int)
        or generation < 0
        or generation > MAX_INTEGER - len(accepted_set - required_set)
        or not required_set
        or not required_set <= accepted_set
        or not accepted_set <= set(REGISTRY_ORDER)
        or {"ml-dsa-65", "ml-dsa-87"} <= accepted_set
    ):
        fail(code, "the policy breaks the suite's load rules")
    return generation, accepted_set, required_set


def parse_policies(
    value: Any, code: str
) -> dict[str, tuple[int, frozenset[str], frozenset[str]]]:
    """A `signature_policies` object, `runtime_release_bundle` among it."""
    if not isinstance(value, dict) or PURPOSE not in value:
        fail(code, "the policies do not declare runtime_release_bundle")
    policies = {purpose: parse_policy(item, code) for purpose, item in value.items()}
    if not policies[PURPOSE][1] <= RELEASE_ALGORITHMS:
        fail(code, "the runtime_release_bundle policy accepts a forbidden identifier")
    return policies


def _envelope_form(envelope: Any) -> dict[str, Any]:
    code = "invalid_signature_envelope"
    if not isinstance(envelope, dict) or set(envelope) != ENVELOPE_FIELDS:
        fail(code, "the envelope does not hold exactly v3's fields")
    if envelope["schema"] != ENVELOPE_SCHEMA:
        fail(code, "the envelope's schema is not v3's")
    strings = ("artifact", "artifact_sha256", "key_id", "runtime_version", "target")
    if any(not isinstance(envelope[name], str) for name in strings):
        fail(code, "an identity field is not a string")
    if not SHA256_RE.fullmatch(envelope["artifact_sha256"]):
        fail(code, "artifact_sha256 is not sha256: and 64 lowercase hex digits")
    size = envelope["artifact_size"]
    if isinstance(size, bool) or not isinstance(size, int):
        fail(code, "artifact_size is not a non-negative integer")
    return parse_policies(envelope["signature_policies"], code)


def _canonical_b64(text: str) -> bytes | None:
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == text else None


def _signature_set(value: Any) -> list[tuple[str, bytes]]:
    """The suite's grammar, rules 1 to 6, each over every string before the next."""
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(v, str) for v in value)
    ):
        fail("malformed_signature_set", "signatures is not a list of strings")
    split = [item.split(":", 1) for item in value]
    if any(len(pair) != 2 or pair[0] not in SIGNATURE_LENGTH for pair in split):
        fail("unknown_algorithm", "a component names an identifier the suite lacks")
    decoded = [_canonical_b64(text) for _, text in split]
    components = [
        (name, raw) for (name, _), raw in zip(split, decoded) if raw is not None
    ]
    if len(components) != len(split) or any(
        len(raw) != SIGNATURE_LENGTH[name] for name, raw in components
    ):
        fail("malformed_signature_set", "a component is not a canonical signature")
    names = [name for name, _ in components]
    if len(set(names)) != len(names) or names != sorted(
        names, key=REGISTRY_ORDER.index
    ):
        fail(
            "malformed_signature_set", "components repeat or are out of registry order"
        )
    return components


def _openssl_version() -> tuple[int, int]:
    try:
        result = subprocess.run(
            ["openssl", "version"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, check=False, timeout=30,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return (0, 0)
    match = re.match(r"^OpenSSL ([0-9]+)\.([0-9]+)\.", result.stdout)
    if result.returncode != 0 or match is None:
        return (0, 0)
    return int(match.group(1)), int(match.group(2))


def _openssl_loads(name: str, key: bytes, workspace: Path) -> bool:
    """Whether this OpenSSL can load a pinned *name* key: one that cannot lacks
    the algorithm, since every pinned key is well formed."""
    path = workspace / f"{name}.probe.der"
    try:
        path.write_bytes(SPKI_PREFIX[name] + key)
        completed = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(path), "-noout"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False, timeout=30,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _openssl_verifies(
    name: str, key: bytes, signature: bytes, data: bytes, workspace: Path
) -> bool:
    paths = [workspace / f"{name}.{part}" for part in ("der", "msg", "sig")]
    try:
        for path, content in zip(paths, (SPKI_PREFIX[name] + key, data, signature)):
            path.write_bytes(content)
        completed = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(paths[0]),
                "-keyform", "DER", "-rawin", "-in", str(paths[1]),
                "-sigfile", str(paths[2]),
            ],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False, timeout=30,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError) as exc:
        raise BootstrapError(
            "crypto_unavailable", f"OpenSSL cannot verify {name}"
        ) from exc
    return completed.returncode == 0


def decide_envelope(
    raw: bytes,
    *,
    key_sets: dict[str, tuple[str, dict[str, bytes]]],
    policy: Any,
    kept: Callable[[], list[dict[str, Any]]],
    workspace: Path,
) -> dict[str, Any]:
    """Steps 1 to 5 of runtime-release-bundle/v3's verification order. *kept*
    is read at step 5: every kept record the install could target."""
    if len(raw) > MAX_ENVELOPE_BYTES:
        fail("invalid_signature_envelope", "the envelope exceeds 16,384 bytes")
    envelope = strict_json(raw, "invalid_signature_envelope")
    if isinstance(envelope, dict) and envelope.get("schema") == PREDECESSOR_SCHEMA:
        fail("release_predates_contract", "the envelope is v1/v2 of this contract")
    declared = _envelope_form(envelope)
    _, accepted, required = parse_policy(policy, "invalid_signature_policy")
    components = _signature_set(envelope["signatures"])
    names = {name for name, _ in components}
    if not names <= accepted:
        fail("algorithm_not_accepted", "a component is outside the installer's policy")
    if not required <= names:
        fail("missing_required_component", "a required component is missing")
    status, keys = key_sets.get(envelope["key_id"], ("", {}))
    if not status or not names <= set(keys):
        fail("untrusted_release_key", "no key in the named key set for a component")
    openssl = _openssl_version()
    if any(
        openssl < OPENSSL_MINIMUM.get(name, (99, 0))
        or not _openssl_loads(name, keys[name], workspace)
        for name in names
    ):
        fail("crypto_unavailable", "OpenSSL cannot verify an identifier in the set")
    unsigned = {k: v for k, v in envelope.items() if k != "signatures"}
    message = MESSAGE_DOMAIN + json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    suite = ",".join(name for name, _ in components).encode("ascii")
    data = SUITE_DOMAIN + b"\0" + suite + b"\0" + message
    failed = [
        name
        for name, signature in components
        if not _openssl_verifies(name, keys[name], signature, data, workspace)
    ]
    if failed:
        fail("signature_verification_failed", f"{', '.join(failed)} did not verify")
    if status == "revoked":
        fail("untrusted_release_key", "the named key set is revoked")
    if any(activation_refusal(record, declared) for record in kept()):
        fail("release_policy_rollback", "the release is below a kept policy")
    return envelope


def activation_refusal(kept: dict[str, Any], declared: dict[str, Any]) -> bool:
    """The suite's activation rule: a kept purpose omitted, lower, or different."""
    for purpose, (generation, accepted, required) in kept.items():
        release = declared.get(purpose)
        if (
            release is None
            or release[0] < generation
            or (
                release[0] == generation and release != (generation, accepted, required)
            )
        ):
            return True
    return False


def _read_kept(root: Path) -> dict[str, Any]:
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(root / KEPT_POLICIES, flags)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise BootstrapError(
            "release_policy_rollback", "the kept release policies cannot be read"
        ) from exc
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        fail("release_policy_rollback", "the kept release policies are not a file")
    with os.fdopen(descriptor, "rb") as handle:
        raw = handle.read(MAX_JSON_BYTES)
    return parse_policies(
        strict_json(raw, "release_policy_rollback"), "release_policy_rollback"
    )


def kept_policies(forwarded: list[str]) -> Callable[[], list[dict[str, Any]]]:
    """Read, when called, the kept policies of the root --root or --scope
    names. Without either the target is unknown before verification, so the
    install is refused before anything is downloaded."""
    values: dict[str, str] = {}
    for index, argument in enumerate(forwarded):
        option, equals, inline = argument.partition("=")
        if option in {"--root", "--scope"}:
            following = forwarded[index + 1] if index + 1 < len(forwarded) else ""
            values[option] = inline if equals else following
    if values.get("--root"):
        root = Path(values["--root"]).expanduser()
    elif values.get("--scope") == "user":
        root = Path.home() / ".local" / "ori"
    elif values.get("--scope") == "system":
        root = Path("/opt/ori")
    else:
        fail(
            "config_validation_failed",
            "installation scope is required before verification; pass "
            "-- --scope user or -- --scope system after --version",
        )
    return lambda: [_read_kept(root)]


def load_envelope(
    path: Path,
    version: str,
    target: str,
    kept: Callable[[], list[dict[str, Any]]],
    workspace: Path,
) -> dict[str, Any]:
    """Steps 1 to 5 under the pinned key sets and this installer's own policy,
    then step 6's identity agreement; the artifact bytes are checked later."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_ENVELOPE_BYTES + 1)
    except OSError as exc:
        raise BootstrapError(
            "invalid_signature_envelope", "signature envelope could not be read"
        ) from exc
    if hashlib.sha256(KEY_SETS[KEY_ID][1]["ed25519"]).hexdigest() != PUBLIC_KEY_SHA256:
        fail("untrusted_release_key", "embedded release key fingerprint is invalid")
    envelope = decide_envelope(
        raw, key_sets=KEY_SETS, policy=POLICY, kept=kept, workspace=workspace
    )
    if envelope["runtime_version"] != version:
        fail(
            "artifact_integrity_mismatch",
            "signed release identity does not match request",
        )
    if envelope["target"] != target:
        fail("unsupported_target", "bundle target does not match detected target")
    if envelope["artifact"] != f"ori-runtime-{version}-{target}.tar.gz":
        fail("artifact_integrity_mismatch", "artifact filename is not bound to request")
    if not 0 < envelope["artifact_size"] <= MAX_ARTIFACT_BYTES:
        fail("artifact_integrity_mismatch", "artifact size is outside bounds")
    return envelope


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        parsed = urllib.parse.urlsplit(newurl)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not (
            host == "github.com" or host.endswith(".githubusercontent.com")
        ):
            fail(
                "artifact_integrity_mismatch",
                "release download redirected to an untrusted origin",
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(
    url: str,
    destination: Path,
    limit: int,
    oversize: str = "artifact_integrity_mismatch",
) -> None:
    """Fetch *url* from the approved origin; a body over *limit* is *oversize*."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != "github.com":
        fail(
            "artifact_integrity_mismatch",
            "release URL must use the approved HTTPS origin",
        )
    request = urllib.request.Request(
        url, headers={"User-Agent": "ori-linux-bootstrap/1"}
    )
    opener = urllib.request.build_opener(_HttpsOnlyRedirect())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        with opener.open(request, timeout=30) as response:
            declared = response.headers.get("Content-Length")
            if declared is not None and int(declared) > limit:
                fail(oversize, "release download is outside bounds")
            fd = os.open(destination, flags, 0o600)
            try:
                total = 0
                with os.fdopen(fd, "wb") as output:
                    fd = -1
                    while chunk := response.read(1024 * 1024):
                        total += len(chunk)
                        if total > limit:
                            fail(oversize, "release download is outside bounds")
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                if fd != -1:
                    os.close(fd)
    except BootstrapError:
        destination.unlink(missing_ok=True)
        raise
    except (OSError, ValueError, urllib.error.URLError) as exc:
        destination.unlink(missing_ok=True)
        raise BootstrapError(
            "artifact_integrity_mismatch", "release download failed"
        ) from exc


def check_artifact(envelope: dict[str, Any], artifact: Path) -> None:
    """Step 6: the artifact's size and SHA-256, streamed in constant memory."""
    digest = hashlib.sha256()
    size = 0
    try:
        with artifact.open("rb") as source:
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                digest.update(chunk)
    except OSError as exc:
        raise BootstrapError(
            "artifact_integrity_mismatch", "release artifact could not be read"
        ) from exc
    if (
        size != envelope["artifact_size"]
        or f"sha256:{digest.hexdigest()}" != envelope["artifact_sha256"]
    ):
        fail("artifact_integrity_mismatch", "artifact size or SHA-256 mismatch")


def extract_verified_bundle(
    artifact: Path, destination: Path, expected_root: str
) -> Path:
    try:
        destination.mkdir(mode=0o700)
        with tarfile.open(artifact, mode="r:gz") as archive:
            members = archive.getmembers()
            if not members or len(members) > MAX_ARCHIVE_MEMBERS:
                fail("unsafe_bundle_archive", "archive member count is outside bounds")
            names: set[str] = set()
            folded: set[str] = set()
            total = 0
            for member in members:
                path = PurePosixPath(member.name)
                if (
                    not member.name
                    or len(member.name.encode("utf-8")) > MAX_MEMBER_PATH_BYTES
                    or path.is_absolute()
                    or ".." in path.parts
                    or path.parts[0] != expected_root
                    or member.name in names
                    or member.name.casefold() in folded
                    or not (member.isdir() or member.isreg())
                    or member.mode & 0o6000
                ):
                    fail("unsafe_bundle_archive", "archive contains an unsafe member")
                names.add(member.name)
                folded.add(member.name.casefold())
                if member.isreg():
                    total += member.size
                    if member.size < 0 or total > MAX_EXTRACTED_BYTES:
                        fail(
                            "unsafe_bundle_archive", "archive content is outside bounds"
                        )
            for member in members:
                _extract_member(archive, member, destination)
    except BootstrapError:
        raise
    except (OSError, EOFError, tarfile.TarError, ValueError, TypeError) as exc:
        raise BootstrapError(
            "unsafe_bundle_archive", "verified bundle could not be extracted"
        ) from exc
    return destination / expected_root


def _extract_member(
    archive: tarfile.TarFile, member: tarfile.TarInfo, destination: Path
) -> None:
    """Write one validated member explicitly.

    Every member has already been checked for traversal, absolute paths,
    duplicates, special files, and setuid bits, so extracting them one at a
    time is equivalent to `filter="data"` and works on every supported
    interpreter.
    """
    target = destination.joinpath(*PurePosixPath(member.name).parts)
    if member.isdir():
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        return
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    source = archive.extractfile(member)
    if source is None:
        fail("unsafe_bundle_archive", f"cannot read archive member {member.name!r}")
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags, 0o600)
    with source, os.fdopen(descriptor, "wb") as output:
        while chunk := source.read(1024 * 1024):
            written += len(chunk)
            if written > member.size:
                fail(
                    "unsafe_bundle_archive", "archive member exceeded its declared size"
                )
            output.write(chunk)
    if written != member.size:
        fail("unsafe_bundle_archive", "archive member size did not match its header")


def verify_manifest(root: Path, version: str, target: str) -> None:
    manifest_path = root / "BUNDLE-MANIFEST.json"
    try:
        if manifest_path.stat().st_size > MAX_JSON_BYTES:
            fail("bundle_manifest_mismatch", "bundle manifest is outside bounds")
        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=lambda _value: fail(
                "bundle_manifest_mismatch", "bundle manifest has non-finite data"
            ),
        )
    except BootstrapError as exc:
        if exc.code == "invalid_signature_envelope":
            fail("bundle_manifest_mismatch", "bundle manifest has duplicate fields")
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BootstrapError(
            "bundle_manifest_mismatch", "bundle manifest could not be read"
        ) from exc
    expected_python = target.rsplit("python", 1)[1]
    if (
        not isinstance(manifest, dict)
        or set(manifest) != MANIFEST_FIELDS
        or manifest.get("schema") != MANIFEST_SCHEMA
        or manifest.get("runtime_version") != version
        or manifest.get("target") != target
        or manifest.get("python") != expected_python
        or not isinstance(manifest.get("files"), dict)
    ):
        fail(
            "bundle_manifest_mismatch",
            "bundle manifest identity or fields are invalid",
        )
    declared = manifest["files"]
    try:
        actual_paths = {
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file() and path != manifest_path
        }
    except OSError as exc:
        raise BootstrapError(
            "bundle_manifest_mismatch", "bundle file set could not be inspected"
        ) from exc
    if set(declared) != actual_paths:
        fail("bundle_manifest_mismatch", "bundle manifest file set mismatch")
    for relative, expected_digest in declared.items():
        if not isinstance(relative, str) or not isinstance(expected_digest, str):
            fail("bundle_manifest_mismatch", "bundle manifest entry is malformed")
        if not SHA256_RE.fullmatch(expected_digest):
            fail("bundle_manifest_mismatch", "bundle manifest digest is malformed")
        digest = hashlib.sha256()
        try:
            with (root / relative).open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    digest.update(chunk)
        except OSError as exc:
            raise BootstrapError(
                "bundle_manifest_mismatch", "bundle manifest file could not be read"
            ) from exc
        if f"sha256:{digest.hexdigest()}" != expected_digest:
            fail("bundle_manifest_mismatch", "bundle manifest digest mismatch")


def bootstrap_install(
    root: Path,
    artifact: Path,
    signature: Path,
    version: str,
    forwarded: list[str],
) -> int:
    wheelhouse = root / "wheelhouse"
    requirements = wheelhouse / "requirements.txt"
    runtime_wheels = sorted(wheelhouse.glob("ori_runtime-*.whl"))
    if not requirements.is_file() or len(runtime_wheels) != 1:
        fail("unsafe_bundle_archive", "verified wheelhouse is incomplete")
    environment = root.parent / "bootstrap-venv"
    commands = [
        [sys.executable, "-m", "venv", str(environment)],
        [
            str(environment / "bin" / "python"),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-index",
            "--find-links",
            str(wheelhouse),
            "--require-hashes",
            "-r",
            str(requirements),
        ],
        [
            str(environment / "bin" / "python"),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-index",
            "--no-deps",
            str(runtime_wheels[0]),
        ],
    ]
    try:
        # Environment preparation is progress, not output: with --json the
        # installer's document must be the only thing on stdout.
        for command in commands:
            subprocess.run(
                command, check=True, stdin=subprocess.DEVNULL, stdout=sys.stderr
            )
        command = [
            str(environment / "bin" / "ori-install-linux"),
            "install",
            "--bundle",
            str(artifact),
            "--signature",
            str(signature),
            "--expected-version",
            version,
            *forwarded,
        ]
        if "--unattended" in forwarded:
            completed = subprocess.run(command, check=False)
        else:
            try:
                with open("/dev/tty", "rb", buffering=0) as terminal:
                    completed = subprocess.run(command, check=False, stdin=terminal)
            except OSError as exc:
                raise BootstrapError(
                    "config_validation_failed",
                    "interactive install requires a terminal; pass "
                    "-- --unattended --scope system (or --scope user), "
                    "or download the script and run it from a terminal",
                ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise BootstrapError(
            "offline_install_failed", "offline installer bootstrap failed"
        ) from exc
    return completed.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Authenticate and install an Ori Runtime Linux release.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version", required=True, help="immutable Runtime release version"
    )
    parser.add_argument(
        "installer_arguments",
        nargs=argparse.REMAINDER,
        help="arguments forwarded to ori-install-linux after --",
    )
    return parser


def validate_forwarded(arguments: list[str]) -> None:
    bootstrap_owned = {"--bundle", "--signature", "--expected-version"}
    for argument in arguments:
        option = argument.split("=", 1)[0]
        if len(option) > 2 and any(
            owned.startswith(option) for owned in bootstrap_owned
        ):
            fail(
                "artifact_integrity_mismatch",
                f"{option} is controlled by the authenticated bootstrap",
            )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        version = args.version
        if not VERSION_RE.fullmatch(version):
            fail("invalid_release_version", "requested runtime version is malformed")
        forwarded = list(args.installer_arguments)
        if forwarded[:1] == ["--"]:
            forwarded.pop(0)
        validate_forwarded(forwarded)
        target = detected_target()
        artifact_name = f"ori-runtime-{version}-{target}.tar.gz"
        signature_name = f"{artifact_name}.signature.json"
        base = f"{RELEASE_ORIGIN}/v{version}"
        with tempfile.TemporaryDirectory(prefix="ori-bootstrap-") as temporary_name:
            workspace = Path(temporary_name)
            os.chmod(workspace, 0o700)
            artifact = workspace / artifact_name
            signature = workspace / signature_name
            kept = kept_policies(forwarded)
            download(
                f"{base}/{signature_name}",
                signature,
                MAX_ENVELOPE_BYTES,
                oversize="invalid_signature_envelope",
            )
            envelope = load_envelope(signature, version, target, kept, workspace)
            download(f"{base}/{artifact_name}", artifact, envelope["artifact_size"])
            check_artifact(envelope, artifact)
            root = extract_verified_bundle(
                artifact, workspace / "verified", artifact_name.removesuffix(".tar.gz")
            )
            verify_manifest(root, version, target)
            return bootstrap_install(root, artifact, signature, version, forwarded)
    except BootstrapError as exc:
        print(f"{exc.code}: {exc.detail}", file=sys.stderr)
        return 2
    except OSError:
        print(
            "unsafe_install_root: secure bootstrap workspace is unavailable",
            file=sys.stderr,
        )
        return 2
    except Exception as exc:  # noqa: BLE001 - operators must never see a traceback
        # Truthfully generic: an unexpected fault may come from download,
        # argument handling, or environment preparation, so it must not be
        # attributed to the archive. Suppress the traceback, keep exit 2.
        print(
            f"bootstrap_failed: installer failed unexpectedly ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
