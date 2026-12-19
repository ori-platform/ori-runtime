# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import tarfile
from pathlib import Path

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.security import release_bundles, release_signature
from ori.security.release_bundles import (
    MANIFEST_SCHEMA,
    RELEASE_KEY_PURPOSE,
    ExtractedReleaseBundle,
    ReleaseBundleError,
    VerifiedReleaseBundle,
    create_signature_envelope,
    extract_verified_bundle,
    load_release_key_registry,
    verify_release_bundle,
    write_signature_envelope,
)
from ori.security.release_signature import (
    ENVELOPE_SCHEMA,
    MAX_ENVELOPE_BYTES,
    OPERATING_POLICIES,
    PREDECESSOR_SCHEMA,
    REGISTRY_SCHEMA,
    KeySet,
    Policy,
    sign_envelope,
)

VERSION = "2.3.0"
TARGET = "linux-x86_64-python3.12"
ARTIFACT_NAME = f"ori-runtime-{VERSION}-{TARGET}.tar.gz"
KEY_ID = "ori-runtime-release-test"


def _private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def _public_key() -> bytes:
    return _private_key().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _release_key(*, status: str = "active") -> KeySet:
    return KeySet(key_id=KEY_ID, keys={"ed25519": _public_key()}, status=status)


def _manifest(files: dict[str, bytes]) -> bytes:
    return json.dumps(
        {
            "files": {
                name: f"sha256:{hashlib.sha256(value).hexdigest()}"
                for name, value in files.items()
            },
            "python": "3.12",
            "runtime_version": VERSION,
            "schema": MANIFEST_SCHEMA,
            "target": TARGET,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _write_archive(
    tmp_path: Path,
    *,
    files: dict[str, bytes] | None = None,
    manifest_files: dict[str, bytes] | None = None,
    extra_members: list[tarfile.TarInfo] | None = None,
    root: str | None = None,
) -> Path:
    files = files or {
        "wheelhouse/requirements.txt": b"PyYAML==6.0.2 --hash=sha256:abc\n",
        "wheelhouse/ori_runtime-2.3.0-py3-none-any.whl": b"wheel",
        "templates/ori.linux.yaml.example": b"device: {}\n",
        "systemd/ori-runtime.service": b"[Service]\n",
    }
    artifact = tmp_path / ARTIFACT_NAME
    root = root or f"ori-runtime-{VERSION}-{TARGET}"
    with tarfile.open(artifact, "w:gz") as archive:
        root_info = tarfile.TarInfo(root)
        root_info.type = tarfile.DIRTYPE
        root_info.mode = 0o755
        archive.addfile(root_info)
        payloads = {
            "BUNDLE-MANIFEST.json": _manifest(
                files if manifest_files is None else manifest_files
            ),
            **files,
        }
        for name, payload in payloads.items():
            info = tarfile.TarInfo(f"{root}/{name}")
            info.size = len(payload)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(payload))
        for info in extra_members or []:
            archive.addfile(info)
    return artifact


def _write_envelope(
    tmp_path: Path,
    artifact: Path,
    *,
    changes: dict[str, object] | None = None,
    resign: bool = True,
) -> Path:
    raw = artifact.read_bytes()
    envelope: dict[str, object] = {
        "artifact": artifact.name,
        "artifact_sha256": f"sha256:{hashlib.sha256(raw).hexdigest()}",
        "artifact_size": len(raw),
        "key_id": KEY_ID,
        "runtime_version": VERSION,
        "schema": ENVELOPE_SCHEMA,
        "signature_policies": dict(OPERATING_POLICIES),
        "signatures": ["ed25519:" + base64.b64encode(bytes(64)).decode("ascii")],
        "target": TARGET,
    }
    envelope.update(changes or {})
    if resign:
        envelope = sign_envelope(envelope, {"ed25519": _private_key().sign})
    path = tmp_path / f"{artifact.name}.signature.json"
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return path


def _verify(tmp_path: Path) -> tuple[Path, VerifiedReleaseBundle]:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
        expected_version=VERSION,
        expected_target=TARGET,
    )
    return artifact, verified


def test_verifies_and_extracts_exact_signed_bundle(tmp_path: Path) -> None:
    artifact, verified = _verify(tmp_path)

    extracted = extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert isinstance(extracted, ExtractedReleaseBundle)
    assert extracted.runtime_version == VERSION
    assert extracted.target == TARGET
    assert extracted.python == "3.12"
    assert extracted.file_count == 4
    assert extracted.root.name == artifact.name.removesuffix(".tar.gz")


def test_extraction_members_remain_below_exact_private_workspace_under_umask_0002(
    tmp_path: Path,
) -> None:
    """Recursive member parents are safe only below the pinned 0700 root."""
    files = {"deep/implicit/payload.txt": b"verified payload"}
    artifact = _write_archive(tmp_path, files=files)
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )
    destination = tmp_path / "extract"
    previous_umask = os.umask(0o002)
    try:
        extracted = extract_verified_bundle(verified, destination=destination)
    finally:
        os.umask(previous_umask)

    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    assert stat.S_IMODE(extracted.root.stat().st_mode) == 0o700
    assert stat.S_IMODE((extracted.root / "deep").stat().st_mode) == 0o775
    assert stat.S_IMODE((extracted.root / "deep" / "implicit").stat().st_mode) == 0o700
    assert (extracted.root / "deep" / "implicit" / "payload.txt").read_bytes() == (
        b"verified payload"
    )


def test_verify_only_key_can_verify_existing_release(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)

    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key(status="verify_only")},
        kept=lambda: [],
    )

    assert verified.key_id == KEY_ID


def test_reports_crypto_backend_unavailable_and_verifies_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    verified: list[str] = []

    def unsupported(_key: bytes) -> object:
        raise UnsupportedAlgorithm("simulated backend without the algorithm")

    monkeypatch.setattr("ori.security.signature_suite.admit_public_key", unsupported)
    monkeypatch.setattr(
        release_signature,
        "component_verifies",
        lambda name, *_args: verified.append(name) or True,
    )
    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "crypto_unavailable"
    assert verified == []


def _registry_document(**entry: object) -> dict[str, object]:
    key_set: dict[str, object] = {
        "key_id": KEY_ID,
        "keys": {"ed25519": base64.b64encode(_public_key()).decode("ascii")},
        "purpose": RELEASE_KEY_PURPOSE,
        "status": "active",
    }
    key_set.update(entry)
    return {"key_sets": [key_set], "schema": REGISTRY_SCHEMA}


def test_loads_strict_purpose_bound_release_key_registry(tmp_path: Path) -> None:
    path = tmp_path / "release-keys.json"
    path.write_text(json.dumps(_registry_document()), encoding="utf-8")

    assert load_release_key_registry(path) == {KEY_ID: _release_key()}


@pytest.mark.parametrize(
    "document",
    [
        {**_registry_document(), "schema": "ori.runtime_release_keys.v1"},
        _registry_document(purpose="community_skill"),
        _registry_document(status="retired"),
        _registry_document(keys={}),
        _registry_document(keys={"ed25519": "AA=="}),
        _registry_document(keys={"ml-dsa-65": "AA=="}),
        {"keys": [], "schema": REGISTRY_SCHEMA},
    ],
)
def test_rejects_malformed_release_key_registry(
    tmp_path: Path,
    document: dict[str, object],
) -> None:
    path = tmp_path / "release-keys.json"
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ReleaseBundleError) as exc:
        load_release_key_registry(path)

    assert exc.value.code == "invalid_release_key_registry"


def test_the_shipped_registry_is_v2_and_pins_the_ceremony_key() -> None:
    registry = load_release_key_registry(
        Path(release_bundles.__file__).parents[1] / "installer" / "release-keys.json"
    )
    assert set(registry) == {"ori-runtime-release-2026-01"}
    key_set = registry["ori-runtime-release-2026-01"]
    assert key_set.status == "active"
    assert set(key_set.keys) == {"ed25519"}
    assert (
        hashlib.sha256(key_set.keys["ed25519"]).hexdigest()
        == "d4f44308d60fb78a33f709eebc85271f2b8c0d4e59e50bb77bf08f5864918c90"
    )


def test_creates_writes_and_verifies_signature_envelope(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    envelope = create_signature_envelope(
        artifact_path=artifact,
        runtime_version=VERSION,
        target=TARGET,
        key_id=KEY_ID,
        signers={"ed25519": _private_key().sign},
    )
    path = tmp_path / f"{artifact.name}.signature.json"

    write_signature_envelope(path, envelope)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=path,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    assert verified.artifact_sha256 == envelope["artifact_sha256"]
    assert path.stat().st_mode & 0o777 == 0o600


def test_rejects_signer_returning_wrong_length(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)

    with pytest.raises(ReleaseBundleError) as exc:
        create_signature_envelope(
            artifact_path=artifact,
            runtime_version=VERSION,
            target=TARGET,
            key_id=KEY_ID,
            signers={"ed25519": lambda _: b"short"},
        )

    assert exc.value.code == "signing_failed"


@pytest.mark.parametrize("key", [None, _release_key(status="revoked")])
def test_rejects_unknown_and_revoked_key_sets(
    tmp_path: Path,
    key: KeySet | None,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    registry = {} if key is None else {KEY_ID: key}

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry=registry,
            kept=lambda: [],
        )

    assert exc.value.code == "untrusted_release_key"


def test_rejects_signature_over_the_message_without_the_suite_input(
    tmp_path: Path,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    parsed = json.loads(envelope.read_text())
    signature = _private_key().sign(release_signature.signing_message(parsed))
    parsed["signatures"] = ["ed25519:" + base64.b64encode(signature).decode("ascii")]
    envelope.write_text(json.dumps(parsed), encoding="utf-8")

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "signature_verification_failed"


def test_rejects_artifact_mutation_after_valid_signature(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    artifact.write_bytes(artifact.read_bytes() + b"mutation")

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "artifact_integrity_mismatch"


def test_rejects_a_same_length_artifact_with_other_bytes(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    raw = bytearray(artifact.read_bytes())
    raw[-1] ^= 0xFF
    artifact.write_bytes(bytes(raw))

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "artifact_integrity_mismatch"


def test_rechecks_artifact_before_archive_inspection(tmp_path: Path) -> None:
    artifact, verified = _verify(tmp_path)
    artifact.write_bytes(artifact.read_bytes() + b"mutation-after-verification")

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "artifact_integrity_mismatch"
    assert not (tmp_path / "extract").exists()


def test_rejects_symlink_artifact_even_when_target_bytes_are_valid(
    tmp_path: Path,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    real_artifact = tmp_path / "real.tar.gz"
    artifact.rename(real_artifact)
    artifact.symlink_to(real_artifact)

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "artifact_integrity_mismatch"


def test_rejects_authenticated_bytes_that_are_not_a_tar_archive(tmp_path: Path) -> None:
    artifact = tmp_path / ARTIFACT_NAME
    artifact.write_bytes(b"not-a-tar-archive")
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"
    assert not (tmp_path / "extract").exists()


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"artifact_size": -1}, "invalid_signature_envelope"),
        ({"artifact_sha256": "sha256:" + "A" * 64}, "invalid_signature_envelope"),
        ({"unexpected": True}, "invalid_signature_envelope"),
        ({"signature_policies": {}}, "invalid_signature_envelope"),
        ({"schema": PREDECESSOR_SCHEMA}, "release_predates_contract"),
        ({"runtime_version": "latest"}, "artifact_integrity_mismatch"),
        ({"target": "linux-any-python3.12"}, "unsupported_target"),
    ],
)
def test_refuses_each_envelope_defect_under_its_identifier(
    tmp_path: Path,
    changes: dict[str, object],
    code: str,
) -> None:
    artifact = _write_archive(tmp_path)
    resign = code not in {"invalid_signature_envelope", "release_predates_contract"}
    envelope = _write_envelope(tmp_path, artifact, changes=changes, resign=resign)

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == code


def test_rejects_duplicate_signature_envelope_key(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    raw = envelope.read_text()
    envelope.write_text(raw.replace('{"artifact":', '{"artifact":"other","artifact":'))

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "invalid_signature_envelope"


def test_an_oversize_envelope_is_refused_before_it_is_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = tmp_path / f"{artifact.name}.signature.json"
    envelope.write_bytes(b"{" + b" " * MAX_ENVELOPE_BYTES + b"}")
    monkeypatch.setattr(
        release_signature,
        "_strict_json",
        lambda *_args: pytest.fail("an oversize envelope was parsed"),
    )

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
        )

    assert exc.value.code == "invalid_signature_envelope"


def test_a_release_below_a_kept_policy_is_refused_before_the_artifact_checks(
    tmp_path: Path,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    artifact.write_bytes(b"mutated")
    raised = Policy(
        2, frozenset({"ed25519", "ml-dsa-87"}), frozenset({"ed25519", "ml-dsa-87"})
    )

    with pytest.raises(ReleaseBundleError) as exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            # The release must meet every root's record, not just the first.
            kept=lambda: [{}, {"runtime_release_bundle": raised}],
        )

    assert exc.value.code == "release_policy_rollback"


def test_the_operating_policies_are_the_ones_the_verifiers_build_in() -> None:
    from ori.policy.device_policy_v4 import DEVICE_POLICY_POLICY
    from ori.security.approvers.lan_reply import LAN_REPLY_POLICY
    from ori.security.commissioning.binding import BINDING_POLICY, PROFILE_POLICY
    from ori.security.config_signature_v2 import RUNTIME_CONFIG_POLICY

    policies = release_signature.operating_policies()
    assert set(policies) == {
        "runtime_release_bundle",
        "commissioned_safety_binding",
        "commissioned_firmware_profile",
        "lan_tier_c_reply",
        "runtime_config",
        "device_policy",
    }
    assert policies["runtime_config"] == RUNTIME_CONFIG_POLICY
    assert policies["device_policy"] == DEVICE_POLICY_POLICY
    assert policies["lan_tier_c_reply"] == LAN_REPLY_POLICY
    assert policies["commissioned_safety_binding"] == BINDING_POLICY
    assert policies["commissioned_firmware_profile"] == PROFILE_POLICY
    assert policies["runtime_release_bundle"] == release_signature.installer_policy()


def test_the_produced_envelope_declares_the_operating_policies(tmp_path: Path) -> None:
    """The producer test the contract owes: no installer can check this."""
    artifact = _write_archive(tmp_path)
    envelope = create_signature_envelope(
        artifact_path=artifact,
        runtime_version=VERSION,
        target=TARGET,
        key_id=KEY_ID,
        signers={"ed25519": _private_key().sign},
    )
    assert envelope["signature_policies"] == OPERATING_POLICIES
    assert release_signature.operating_policies() == release_signature.parse_policies(
        envelope["signature_policies"], code="test"
    )


def test_rejects_target_and_version_mismatch(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)

    with pytest.raises(ReleaseBundleError) as target_exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
            expected_target="linux-aarch64-python3.12",
        )
    with pytest.raises(ReleaseBundleError) as version_exc:
        verify_release_bundle(
            artifact_path=artifact,
            envelope_path=envelope,
            key_registry={KEY_ID: _release_key()},
            kept=lambda: [],
            expected_version="2.2.0",
        )

    assert target_exc.value.code == "unsupported_target"
    assert version_exc.value.code == "artifact_integrity_mismatch"


@pytest.mark.parametrize(
    "kind",
    [
        "traversal",
        "absolute",
        "symlink",
        "double_separator",
        "backslash",
        "non_nfc",
    ],
)
def test_rejects_unsafe_archive_members(tmp_path: Path, kind: str) -> None:
    if kind == "traversal":
        info = tarfile.TarInfo("root/../escape")
    elif kind == "absolute":
        info = tarfile.TarInfo("/escape")
    elif kind == "symlink":
        info = tarfile.TarInfo("root/link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
    elif kind == "double_separator":
        info = tarfile.TarInfo("root//ambiguous")
    elif kind == "backslash":
        info = tarfile.TarInfo("root\\ambiguous")
    else:
        info = tarfile.TarInfo("root/cafe\u0301")
    info.size = 0
    artifact = _write_archive(tmp_path, extra_members=[info])
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"
    assert not (tmp_path / "extract").exists()


def test_rejects_archive_member_count_over_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )
    monkeypatch.setattr(release_bundles, "_MAX_ARCHIVE_MEMBERS", 2)

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"


def test_rejects_archive_expansion_over_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = _write_archive(tmp_path)
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )
    monkeypatch.setattr(release_bundles, "_MAX_EXTRACTED_BYTES", 1)

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"


def test_rejects_authenticated_truncated_tar_archive(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path)
    raw = artifact.read_bytes()
    artifact.write_bytes(raw[: len(raw) // 2])
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"


def test_manifest_rejects_undeclared_file(tmp_path: Path) -> None:
    files = {
        "wheelhouse/requirements.txt": b"locked\n",
        "wheelhouse/undeclared.whl": b"unexpected",
    }
    artifact = _write_archive(
        tmp_path,
        files=files,
        manifest_files={"wheelhouse/requirements.txt": b"locked\n"},
    )
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "bundle_manifest_mismatch"
    assert not (tmp_path / "extract").exists()


def test_manifest_rejects_declared_digest_mismatch(tmp_path: Path) -> None:
    artifact = _write_archive(
        tmp_path,
        files={"wheelhouse/requirements.txt": b"actual\n"},
        manifest_files={"wheelhouse/requirements.txt": b"different\n"},
    )
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "bundle_manifest_mismatch"
    assert "digest mismatch" in exc.value.detail


def test_rejects_archive_root_not_bound_to_signed_identity(tmp_path: Path) -> None:
    artifact = _write_archive(tmp_path, root="ori-runtime-other")
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"


def test_rejects_case_colliding_archive_members(tmp_path: Path) -> None:
    info = tarfile.TarInfo(
        f"ori-runtime-{VERSION}-{TARGET}/Wheelhouse/requirements.txt"
    )
    info.size = 0
    artifact = _write_archive(tmp_path, extra_members=[info])
    envelope = _write_envelope(tmp_path, artifact)
    verified = verify_release_bundle(
        artifact_path=artifact,
        envelope_path=envelope,
        key_registry={KEY_ID: _release_key()},
        kept=lambda: [],
    )

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=tmp_path / "extract")

    assert exc.value.code == "unsafe_bundle_archive"


def test_extraction_destination_must_be_new(tmp_path: Path) -> None:
    _, verified = _verify(tmp_path)
    destination = tmp_path / "extract"
    destination.mkdir()

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=destination)

    assert exc.value.code == "unsafe_bundle_archive"


def test_extraction_destination_parent_must_already_exist(tmp_path: Path) -> None:
    _, verified = _verify(tmp_path)
    destination = tmp_path / "missing" / "extract"

    with pytest.raises(ReleaseBundleError) as exc:
        extract_verified_bundle(verified, destination=destination)

    assert exc.value.code == "unsafe_bundle_archive"
    assert "workspace could not be prepared" in exc.value.detail
    assert not destination.parent.exists()


@pytest.mark.parametrize(
    "raw", [b"[" * 16000, rb'{"runtime_version":"\ud800"}'], ids=["deep", "surrogate"]
)
def test_hostile_json_is_an_envelope_refusal_not_a_crash(raw: bytes) -> None:
    with pytest.raises(ReleaseBundleError) as refused:
        release_signature.decide_envelope(
            raw,
            registry={},
            policy=release_signature.installer_policy(),
            kept=lambda: [],
        )
    assert refused.value.code == "invalid_signature_envelope"


def test_a_lone_surrogate_is_not_strict_json() -> None:
    with pytest.raises(ReleaseBundleError) as refused:
        release_signature._strict_json(rb'{"a":"\ud800"}', "invalid_signature_envelope")
    assert refused.value.code == "invalid_signature_envelope"


def test_an_envelope_the_producer_cannot_form_is_a_signing_failure() -> None:
    private = Ed25519PrivateKey.generate()
    with pytest.raises(ReleaseBundleError) as refused:
        release_signature.sign_envelope(
            {"schema": release_signature.ENVELOPE_SCHEMA}, {"ed25519": private.sign}
        )
    assert refused.value.code == "signing_failed"
