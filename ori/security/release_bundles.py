# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Fail-closed verification and extraction for signed Runtime release bundles.

The detached envelope is decided under runtime-release-bundle/v3 by
`release_signature`, steps 1 to 5; this module adds step 6, the artifact
checks, then the archive and manifest checks before any file is used.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import unicodedata
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, Any, Generator, NoReturn

from ori.security.release_signature import (
    ENVELOPE_SCHEMA,
    MAX_ENVELOPE_BYTES,
    OPERATING_POLICIES,
    KeptReader,
    KeySet,
    Policy,
    ReleaseBundleError,
    canonical_json,
    decide_envelope,
    installer_policy,
    load_key_registry,
    read_envelope,
    sign_envelope,
)
from ori.utils.strict_json import unique_members

MANIFEST_SCHEMA = "ori.runtime_release_bundle_manifest.v1"
#: The verified bundle manifest, at a bundle's root and an installed release's.
RELEASE_MANIFEST = "BUNDLE-MANIFEST.json"
#: The `signature_policies` a release's envelope declared, kept beside its
#: manifest so a later rollback can be decided against them.
RELEASE_POLICIES = "RELEASE-POLICIES.json"
RELEASE_KEY_PURPOSE = "runtime_release_bundle"
_MANIFEST_FIELDS = {"files", "python", "runtime_version", "schema", "target"}
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
# One canonical release identity, and exactly one spelling of it. The release
# pipeline carries two version vocabularies — SemVer for the git tag, the
# signature envelope and the artifact name; PEP 440 for the wheel, its metadata
# and `importlib.metadata` — and they diverge only for pre-releases, which is
# why every final release hid the disagreement. Admitting more than one SemVer
# spelling would put that ambiguity back inside the signed identity itself:
# `2.4.0-rc2` and `2.4.0-rc.2` are one candidate under two artifact names.
_VERSION_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-rc\.[1-9][0-9]*)?\Z"
)
_TARGET_RE = re.compile(r"^linux-(?:x86_64|aarch64)-python3\.(?:11|12|13)\Z")
_MAX_JSON_BYTES = 1024 * 1024
_MAX_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 4096
_MAX_EXTRACTED_BYTES = 4 * 1024 * 1024 * 1024
_MAX_MEMBER_PATH_BYTES = 512
_COPY_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class ReleaseKey:
    """One Ed25519 key of an Android payload registry (android-runtime-payload)."""

    key_id: str
    public_key_b64: str
    purpose: str = RELEASE_KEY_PURPOSE
    status: str = "active"


@dataclass(frozen=True)
class VerifiedReleaseBundle:
    artifact: Path
    artifact_sha256: str
    artifact_size: int
    key_id: str
    runtime_version: str
    target: str
    #: The envelope's `signature_policies`, admitted against the kept ones.
    policies: Mapping[str, Policy]


@dataclass(frozen=True)
class ExtractedReleaseBundle:
    root: Path
    runtime_version: str
    target: str
    python: str
    file_count: int
    policies: Mapping[str, Policy]

    def leave_manifest(self, release: Path) -> None:
        """Copy the verified manifest into the release this bundle installs.

        runtime-posture/v1 reads `release` from the verified bundle an
        installation came from, never from the running code's own report.
        """
        shutil.copyfile(self.root / RELEASE_MANIFEST, release / RELEASE_MANIFEST)


def installed_release_version(release: Path) -> str | None:
    """The `runtime_version` of the verified manifest the installer left in
    *release*, or None when there is none or it does not name *release*.

    Never the running code's own report: a dev, editable or pip install has no
    such manifest and has no version here.
    """
    version = _installed_manifest(release).get("runtime_version")
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        return None
    return version if release.name == version else None


def installed_release_target(release: Path) -> str | None:
    """The `target` of the verified manifest the installer left in *release*,
    or None when there is none, it is malformed, or it does not name *release*."""
    manifest = _installed_manifest(release)
    target = manifest.get("target")
    if manifest.get("runtime_version") != release.name or not isinstance(target, str):
        return None
    return target if _TARGET_RE.fullmatch(target) else None


def _installed_manifest(release: Path) -> dict[str, object]:
    """The manifest left in *release*, or an empty mapping when there is none
    or it is not one of this schema."""
    try:
        manifest = json.loads(
            (release / RELEASE_MANIFEST).read_bytes(),
            object_pairs_hook=unique_members(),
        )
    except (OSError, ValueError):
        return {}
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        return {}
    return manifest


def distribution_version(runtime_version: str) -> str:
    """Return the PEP 440 distribution version for a canonical release identity.

    A candidate tagged ``v2.4.0-rc.3`` is built from a package declaring
    ``2.4.0rc3``, so its wheel, its wheel metadata and the version the installer
    reads back from ``importlib.metadata`` all use the PEP 440 spelling, while
    the tag, the signature envelope, the bundle manifest and the artifact name
    use the SemVer one. Both name the same build.

    Every comparison that crosses between the two vocabularies resolves here.
    Normalising separately at each site is how a candidate ends up validated
    under one spelling and installed under another — the build rejecting a
    wheel it built, or an installer rejecting the bundle it just verified.
    """
    if not _VERSION_RE.fullmatch(runtime_version):
        _fail("invalid_signature_envelope", "runtime_version is malformed")
    return runtime_version.replace("-rc.", "rc")


def release_artifact_name(runtime_version: str, target: str) -> str:
    """Validate a v1 release identity and return its canonical artifact name."""
    if not _VERSION_RE.fullmatch(runtime_version):
        _fail("invalid_signature_envelope", "runtime_version is malformed")
    if not _TARGET_RE.fullmatch(target):
        _fail("invalid_signature_envelope", "target is unsupported")
    return f"ori-runtime-{runtime_version}-{target}.tar.gz"


def load_release_key_registry(path: str | Path) -> dict[str, KeySet]:
    """The pinned `ori.runtime_release_keys.v2` registry shipped at *path*."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ReleaseBundleError(
            "invalid_release_key_registry", "the release key registry cannot be read"
        ) from exc
    return load_key_registry(raw)


def create_signature_envelope(
    *,
    artifact_path: str | Path,
    runtime_version: str,
    target: str,
    key_id: str,
    signers: Mapping[str, Callable[[bytes], bytes]],
) -> dict[str, Any]:
    """A v3 envelope over the exact artifact, declaring this code's operating
    policies, signed by *signers* (one per identifier; an approved signing
    service owns each private key, never runtime configuration)."""
    artifact = Path(artifact_path)
    if artifact.name != release_artifact_name(runtime_version, target):
        _fail(
            "invalid_signature_envelope",
            "artifact filename is not bound to runtime version and target",
        )
    size, digest = _hash_file(artifact)
    return sign_envelope(
        {
            "artifact": artifact.name,
            "artifact_sha256": digest,
            "artifact_size": size,
            "key_id": key_id,
            "runtime_version": runtime_version,
            "schema": ENVELOPE_SCHEMA,
            "signature_policies": dict(OPERATING_POLICIES),
            "target": target,
        },
        signers,
    )


def write_signature_envelope(path: str | Path, envelope: Mapping[str, Any]) -> None:
    """Atomically write an envelope as canonical JSON, bounded as received."""
    payload = canonical_json(envelope) + b"\n"
    if len(payload) > MAX_ENVELOPE_BYTES:
        _fail("signing_failed", "the envelope exceeds 16,384 bytes")
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("xb") as handle:
            os.chmod(temporary, 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def verify_release_bundle(
    *,
    artifact_path: str | Path,
    envelope_path: str | Path,
    key_registry: Mapping[str, KeySet],
    kept: KeptReader,
    expected_version: str | None = None,
    expected_target: str | None = None,
    policy: Policy | None = None,
) -> VerifiedReleaseBundle:
    """Steps 1 to 6 of the verification order, before archive inspection.

    *policy* is the installer's own for `runtime_release_bundle`, by default
    the one this code ships; *kept* reads the kept policies at step 5.
    """
    admitted = decide_envelope(
        read_envelope(Path(envelope_path)),
        registry=key_registry,
        policy=policy or installer_policy(),
        kept=kept,
    )
    envelope = admitted.envelope
    artifact = Path(artifact_path)
    artifact_name: str = envelope["artifact"]
    runtime_version: str = envelope["runtime_version"]
    target: str = envelope["target"]
    if not _VERSION_RE.fullmatch(runtime_version):
        _fail("artifact_integrity_mismatch", "runtime_version is malformed")
    if not _TARGET_RE.fullmatch(target):
        _fail("unsupported_target", "bundle target is unsupported")
    if artifact.name != artifact_name:
        _fail(
            "artifact_integrity_mismatch", "artifact filename does not match envelope"
        )
    if expected_version is not None and runtime_version != expected_version:
        _fail("artifact_integrity_mismatch", "runtime version does not match request")
    if expected_target is not None and target != expected_target:
        _fail("unsupported_target", "bundle target does not match detected target")
    if artifact_name != f"ori-runtime-{runtime_version}-{target}.tar.gz":
        _fail(
            "artifact_integrity_mismatch",
            "artifact filename is not bound to runtime version and target",
        )
    actual_size, actual_digest = _hash_file(artifact)
    if (
        actual_size != envelope["artifact_size"]
        or actual_digest != envelope["artifact_sha256"]
    ):
        _fail("artifact_integrity_mismatch", "artifact size or SHA-256 mismatch")
    return VerifiedReleaseBundle(
        artifact=artifact,
        artifact_sha256=actual_digest,
        artifact_size=actual_size,
        key_id=envelope["key_id"],
        runtime_version=runtime_version,
        target=target,
        policies=admitted.policies,
    )


def extract_verified_bundle(
    verified: VerifiedReleaseBundle,
    *,
    destination: str | Path,
) -> ExtractedReleaseBundle:
    """Validate, extract, and manifest-check an authenticated bundle."""
    destination_path = Path(destination)
    _create_private_extraction_root(destination_path)

    try:
        with _open_artifact(verified.artifact) as artifact_handle:
            actual_size, actual_digest = _hash_stream(artifact_handle)
            if (
                actual_size != verified.artifact_size
                or actual_digest != verified.artifact_sha256
            ):
                _fail(
                    "artifact_integrity_mismatch",
                    "artifact changed after signature verification",
                )
            artifact_handle.seek(0)
            with tarfile.open(fileobj=artifact_handle, mode="r:gz") as archive:
                members, top_level = _validate_archive_members(archive)
                expected_root = (
                    f"ori-runtime-{verified.runtime_version}-{verified.target}"
                )
                if top_level != expected_root:
                    _fail(
                        "unsafe_bundle_archive",
                        "archive root does not match signed identity",
                    )
                for member in members:
                    _extract_member(archive, member, destination_path)

        root = destination_path / top_level
        return _verify_extracted_manifest(root, verified)
    except ReleaseBundleError:
        shutil.rmtree(destination_path, ignore_errors=True)
        raise
    except (OSError, EOFError, tarfile.TarError) as exc:
        shutil.rmtree(destination_path, ignore_errors=True)
        raise ReleaseBundleError(
            "unsafe_bundle_archive",
            "bundle archive could not be safely inspected or extracted",
        ) from exc
    except Exception:
        shutil.rmtree(destination_path, ignore_errors=True)
        raise


def _validate_archive_members(
    archive: tarfile.TarFile,
) -> tuple[list[tarfile.TarInfo], str]:
    members = archive.getmembers()
    if not members or len(members) > _MAX_ARCHIVE_MEMBERS:
        _fail("unsafe_bundle_archive", "archive member count is outside bounds")

    seen: set[str] = set()
    seen_casefold: set[str] = set()
    top_levels: set[str] = set()
    total_size = 0
    for member in members:
        raw_name = member.name
        if not raw_name or len(raw_name.encode("utf-8")) > _MAX_MEMBER_PATH_BYTES:
            _fail("unsafe_bundle_archive", "archive member path is empty or too long")
        if "\\" in raw_name or unicodedata.normalize("NFC", raw_name) != raw_name:
            _fail("unsafe_bundle_archive", "archive member path is non-canonical")
        path = PurePosixPath(raw_name)
        if path.is_absolute() or ".." in path.parts or "." in path.parts:
            _fail("unsafe_bundle_archive", f"unsafe archive path {raw_name!r}")
        normalized = path.as_posix().rstrip("/")
        if raw_name.rstrip("/") != normalized:
            _fail("unsafe_bundle_archive", "archive member path is non-canonical")
        if (
            not normalized
            or normalized in seen
            or normalized.casefold() in seen_casefold
        ):
            _fail("unsafe_bundle_archive", "duplicate or case-colliding archive path")
        seen.add(normalized)
        seen_casefold.add(normalized.casefold())
        top_levels.add(path.parts[0])

        if not (member.isdir() or member.isreg()):
            _fail("unsafe_bundle_archive", f"unsupported archive member {raw_name!r}")
        if member.mode & (stat.S_ISUID | stat.S_ISGID):
            _fail("unsafe_bundle_archive", f"privileged mode on {raw_name!r}")
        if member.size < 0:
            _fail("unsafe_bundle_archive", f"negative member size on {raw_name!r}")
        total_size += member.size
        if total_size > _MAX_EXTRACTED_BYTES:
            _fail("unsafe_bundle_archive", "archive expands beyond size limit")

    if len(top_levels) != 1:
        _fail("unsafe_bundle_archive", "archive must contain one top-level directory")
    top_level = next(iter(top_levels))
    if not any(item.isdir() and item.name.rstrip("/") == top_level for item in members):
        _fail("unsafe_bundle_archive", "top-level archive directory is missing")
    return members, top_level


def _extract_member(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    destination: Path,
) -> None:
    target = destination.joinpath(*PurePosixPath(member.name).parts)
    if member.isdir():
        # ``destination`` was created as an exact 0700 boundary before archive
        # parsing. Every validated member stays beneath it, so recursive parent
        # creation cannot expose content even when an implicit directory
        # inherits a permissive umask. This temporary tree supplies the verified
        # wheelhouse used to build a separate release staging directory; the
        # extracted directories are not installed directly.
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        return

    # Same private-ancestor invariant as directory members: file parents can be
    # recursive only because the authenticated path is relative and the 0700
    # extraction root already exists. ``_copy_new_file`` still uses exclusive
    # creation, so an archive member never replaces an existing entry.
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    source = archive.extractfile(member)
    if source is None:
        _fail("unsafe_bundle_archive", f"cannot read archive member {member.name!r}")
    with source:
        _copy_new_file(source, target, member.size)


def _copy_new_file(source: IO[bytes], target: Path, expected_size: int) -> None:
    written = 0
    with target.open("xb") as output:
        os.chmod(target, 0o600)
        while True:
            chunk = source.read(_COPY_CHUNK_BYTES)
            if not chunk:
                break
            written += len(chunk)
            if written > expected_size:
                _fail("unsafe_bundle_archive", "archive member exceeded declared size")
            output.write(chunk)
    if written != expected_size:
        _fail("unsafe_bundle_archive", "archive member was truncated")


def _create_private_extraction_root(path: Path) -> None:
    """Create exactly one private workspace component and pin its mode."""
    descriptor = -1
    created = False
    completed = False
    identity: tuple[int, int] | None = None
    try:
        os.mkdir(path, 0o700)
        created = True
        created_info = os.stat(path, follow_symlinks=False)
        identity = (created_info.st_dev, created_info.st_ino)
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        os.fchmod(descriptor, 0o700)
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700:
            _fail("unsafe_bundle_archive", "extraction workspace is not private")
        if (info.st_dev, info.st_ino) != identity:
            _fail("unsafe_bundle_archive", "extraction workspace changed")
        current = os.stat(path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != identity:
            _fail("unsafe_bundle_archive", "extraction workspace changed")
        completed = True
    except FileExistsError:
        _fail("unsafe_bundle_archive", "extraction destination already exists")
    except ReleaseBundleError:
        raise
    except (AttributeError, OSError):
        _fail("unsafe_bundle_archive", "extraction workspace could not be prepared")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if created and not completed and identity is not None:
            try:
                current = os.stat(path, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == identity:
                    path.rmdir()
            except OSError:
                # Cleanup is best effort after preparation has already failed.
                # Disappearance, replacement, content, or permissions must not
                # replace the original release-bundle diagnosis.
                pass


def _verify_extracted_manifest(
    root: Path,
    verified: VerifiedReleaseBundle,
) -> ExtractedReleaseBundle:
    manifest_path = root / RELEASE_MANIFEST
    manifest = _load_strict_json(
        manifest_path,
        label="bundle manifest",
        code="bundle_manifest_mismatch",
    )
    if not isinstance(manifest, dict):
        _fail("bundle_manifest_mismatch", "bundle manifest must be an object")
    _require_exact_fields(
        manifest,
        _MANIFEST_FIELDS,
        code="bundle_manifest_mismatch",
        label="bundle manifest",
    )
    if manifest.get("schema") != MANIFEST_SCHEMA:
        _fail("bundle_manifest_mismatch", "unsupported bundle manifest schema")
    if manifest.get("runtime_version") != verified.runtime_version:
        _fail("bundle_manifest_mismatch", "manifest runtime version mismatch")
    if manifest.get("target") != verified.target:
        _fail("bundle_manifest_mismatch", "manifest target mismatch")
    python_version = manifest.get("python")
    expected_python = verified.target.rsplit("python", 1)[1]
    # The manifest is untrusted input, so the field's type is asserted rather
    # than inferred from the comparison. A bare `!=` against the expected
    # string does reject a non-string, but only as a side effect of the values
    # differing, and it leaves the surviving value untyped for anything that
    # consumes it below.
    if not isinstance(python_version, str) or python_version != expected_python:
        _fail("bundle_manifest_mismatch", "manifest Python version mismatch")

    declared = manifest.get("files")
    if not isinstance(declared, dict) or not declared:
        _fail("bundle_manifest_mismatch", "manifest files must be a non-empty object")
    actual_paths = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path != manifest_path
    }
    if set(declared) != actual_paths:
        _fail("bundle_manifest_mismatch", "manifest and extracted file sets differ")
    for relative_path, expected_digest in declared.items():
        if not isinstance(relative_path, str) or not _is_safe_relative_path(
            relative_path
        ):
            _fail("bundle_manifest_mismatch", "manifest contains unsafe file path")
        if not isinstance(expected_digest, str) or not _SHA256_RE.fullmatch(
            expected_digest
        ):
            _fail("bundle_manifest_mismatch", "manifest contains malformed digest")
        _, digest = _hash_file(root.joinpath(*PurePosixPath(relative_path).parts))
        if digest != expected_digest:
            _fail("bundle_manifest_mismatch", f"digest mismatch for {relative_path!r}")

    return ExtractedReleaseBundle(
        root=root,
        runtime_version=verified.runtime_version,
        target=verified.target,
        python=python_version,
        file_count=len(actual_paths),
        policies=verified.policies,
    )


def _load_strict_json(path: Path, *, label: str, code: str) -> Any:
    try:
        if path.stat().st_size > _MAX_JSON_BYTES:
            _fail(code, f"{label} exceeds size limit")
        raw = path.read_text(encoding="utf-8")
    except ReleaseBundleError:
        raise
    except OSError as exc:
        raise ReleaseBundleError(
            code,
            f"cannot read {label}",
        ) from exc

    try:
        return json.loads(
            raw,
            object_pairs_hook=unique_members(
                lambda name: ReleaseBundleError(code, f"duplicate JSON key {name!r}")
            ),
            parse_constant=lambda value: _fail(
                code, f"non-finite JSON value {value!r}"
            ),
        )
    except ReleaseBundleError:
        raise
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseBundleError(
            code,
            f"{label} is not strict UTF-8 JSON",
        ) from exc


def _require_exact_fields(
    value: dict[str, Any],
    expected: set[str],
    *,
    code: str,
    label: str,
) -> None:
    fields = set(value)
    if fields != expected:
        missing = sorted(expected - fields)
        unknown = sorted(fields - expected)
        _fail(code, f"{label} fields mismatch; missing={missing}, unknown={unknown}")


def _hash_file(path: Path) -> tuple[int, str]:
    with _open_artifact(path) as handle:
        return _hash_stream(handle)


@contextmanager
def _open_artifact(path: Path) -> Generator[IO[bytes], None, None]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            _fail("artifact_integrity_mismatch", "artifact is not a regular file")
        if file_stat.st_size <= 0 or file_stat.st_size > _MAX_ARTIFACT_BYTES:
            _fail("artifact_integrity_mismatch", "artifact size is outside bounds")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            yield handle
    except ReleaseBundleError:
        raise
    except OSError as exc:
        raise ReleaseBundleError(
            "artifact_integrity_mismatch",
            f"cannot safely open artifact {path.name!r}",
        ) from exc
    finally:
        if fd != -1:
            os.close(fd)


def _hash_stream(handle: IO[bytes]) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    while chunk := handle.read(_COPY_CHUNK_BYTES):
        size += len(chunk)
        digest.update(chunk)
    return size, f"sha256:{digest.hexdigest()}"


def _is_safe_relative_path(value: str) -> bool:
    path = PurePosixPath(value)
    return bool(
        value
        and not path.is_absolute()
        and ".." not in path.parts
        and "." not in path.parts
    )


def _fail(code: str, detail: str) -> NoReturn:
    raise ReleaseBundleError(code, detail)
