# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import runpy
import shutil
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.installer import cli
from ori.security import release_bundles, release_signature

CORPUS = json.loads(
    Path("tests/vectors/runtime_release_bundle/vectors-v3.json").read_text()
)
VERSION = "2.3.0"
TARGET = "linux-x86_64-python3.12"


@pytest.fixture
def bootstrap() -> dict[str, Any]:
    return runpy.run_path("scripts/install-linux.sh")


def _key_sets(registry: bytes) -> dict[str, tuple[str, dict[str, bytes]]]:
    """A registry as the bootstrap holds its pinned one."""
    return {
        key_id: (key_set.status, dict(key_set.keys))
        for key_id, key_set in release_signature.load_key_registry(registry).items()
    }


def _signed(
    tmp_path: Path, private: Ed25519PrivateKey, content: bytes = b"release"
) -> tuple[Path, Path]:
    artifact = tmp_path / f"ori-runtime-{VERSION}-{TARGET}.tar.gz"
    artifact.write_bytes(content)
    envelope = release_bundles.create_signature_envelope(
        artifact_path=artifact,
        runtime_version=VERSION,
        target=TARGET,
        key_id="ori-runtime-release-2026-01",
        signers={"ed25519": private.sign},
    )
    path = tmp_path / "signature.json"
    release_bundles.write_signature_envelope(path, envelope)
    return artifact, path


def _trust(bootstrap: dict[str, Any], private: Ed25519PrivateKey) -> None:
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    globals_ = bootstrap["load_envelope"].__globals__
    globals_["KEY_SETS"] = {
        "ori-runtime-release-2026-01": ("active", {"ed25519": public})
    }
    globals_["PUBLIC_KEY_SHA256"] = hashlib.sha256(public).hexdigest()


def _openssl_has_ml_dsa(bootstrap: dict[str, Any]) -> bool:
    return bootstrap["_openssl_version"]() >= (3, 5)


def test_bootstrap_pins_normative_release_key(bootstrap: dict[str, Any]) -> None:
    public = base64.b64decode(bootstrap["PUBLIC_KEY_B64"], validate=True)
    assert bootstrap["KEY_ID"] == "ori-runtime-release-2026-01"
    assert hashlib.sha256(public).hexdigest() == bootstrap["PUBLIC_KEY_SHA256"]
    assert bootstrap["PUBLIC_KEY_SHA256"] == (
        "d4f44308d60fb78a33f709eebc85271f2b8c0d4e59e50bb77bf08f5864918c90"
    )


def test_bootstrap_registry_and_policy_are_the_installers(
    bootstrap: dict[str, Any],
) -> None:
    shipped = Path(cli.__file__).with_name("release-keys.json").read_bytes()
    assert bootstrap["KEY_SETS"] == _key_sets(shipped)
    assert (
        bootstrap["POLICY"]
        == release_signature.OPERATING_POLICIES["runtime_release_bundle"]
    )


@pytest.mark.parametrize(
    "case",
    [c for c in CORPUS["cases"] if c["kind"] == "install"],
    ids=lambda c: c["id"],
)
def test_the_bootstrap_decides_every_install_case(
    bootstrap: dict[str, Any], tmp_path: Path, case: dict[str, Any]
) -> None:
    given = case["input"]
    raw = base64.b64decode(given["envelope_b64"])
    if bootstrap["_openssl_version"]() < (3, 0):
        pytest.skip("the bootstrap needs OpenSSL 3; older is crypto_unavailable")
    if b"ml-dsa-87:" in raw and not _openssl_has_ml_dsa(bootstrap):
        pytest.skip("this OpenSSL cannot verify ML-DSA-87")
    kept = bootstrap["parse_policies"](given["kept"], "test") if given["kept"] else {}
    try:
        bootstrap["decide_envelope"](
            raw,
            key_sets=_key_sets(
                base64.b64decode(CORPUS["registries"][given["registry"]])
            ),
            policy=given["policy"],
            kept=lambda: [kept],
            workspace=tmp_path,
        )
    except bootstrap["BootstrapError"] as exc:
        outcome = {"result": "refuse", "reason": exc.code}
    else:
        outcome = {"result": "accept"}
    expected = {k: v for k, v in case["expected"].items() if k != "kept_after"}
    assert outcome == expected


def test_shell_polyglot_help_runs_without_importing_runtime() -> None:
    completed = subprocess.run(
        ["bash", "scripts/install-linux.sh", "--help"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "--version" in completed.stdout
    assert "Traceback" not in completed.stderr
    piped = subprocess.run(
        ["bash", "-s", "--", "--help"],
        input=Path("scripts/install-linux.sh").read_text(encoding="utf-8"),
        text=True,
        capture_output=True,
        check=False,
    )
    assert piped.returncode == 0
    assert "--version" in piped.stdout
    if Path("/bin/dash").is_file():
        dash = subprocess.run(
            ["/bin/dash", "-s", "--", "--help"],
            input=Path("scripts/install-linux.sh").read_text(encoding="utf-8"),
            text=True,
            capture_output=True,
            check=False,
        )
        assert dash.returncode == 2
        assert "must be run with bash" in dash.stderr
        assert "Traceback" not in dash.stderr


def test_load_envelope_rejects_duplicate_fields(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    path = tmp_path / "signature.json"
    path.write_text('{"schema":"one","schema":"two"}', encoding="utf-8")
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["load_envelope"](path, VERSION, TARGET, lambda: [], tmp_path)
    assert refused.value.code == "invalid_signature_envelope"


def test_a_signed_release_verifies_and_its_artifact_is_checked(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    private = Ed25519PrivateKey.generate()
    artifact, signature = _signed(tmp_path, private)
    _trust(bootstrap, private)

    envelope = bootstrap["load_envelope"](
        signature, VERSION, TARGET, lambda: [], tmp_path
    )
    bootstrap["check_artifact"](envelope, artifact)

    artifact.write_bytes(b"tampered")
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["check_artifact"](envelope, artifact)
    assert refused.value.code == "artifact_integrity_mismatch"


def test_a_signature_by_another_key_fails_closed(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    _, signature = _signed(tmp_path, Ed25519PrivateKey.generate())
    _trust(bootstrap, Ed25519PrivateKey.generate())
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["load_envelope"](signature, VERSION, TARGET, lambda: [], tmp_path)
    assert refused.value.code == "signature_verification_failed"


@pytest.mark.parametrize(
    ("version", "with_ml_dsa"),
    [
        ("OpenSSL 1.1.1w  11 Sep 2023", False),
        ("OpenSSL 3.0.13 30 Jan 2024", True),
        # New enough, but built without the algorithm: its key does not load.
        ("OpenSSL 3.5.6 7 Apr 2026", True),
    ],
)
def test_an_openssl_that_cannot_verify_the_set_is_crypto_unavailable(
    bootstrap: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version: str,
    with_ml_dsa: bool,
) -> None:
    """Refused before any component is verified."""
    private = Ed25519PrivateKey.generate()
    _, signature = _signed(tmp_path, private)
    _trust(bootstrap, private)
    if with_ml_dsa:
        envelope = json.loads(signature.read_text())
        envelope["signatures"].append(
            "ml-dsa-87:" + base64.b64encode(bytes(4627)).decode()
        )
        signature.write_text(json.dumps(envelope))
        globals_ = bootstrap["load_envelope"].__globals__
        status, keys = globals_["KEY_SETS"]["ori-runtime-release-2026-01"]
        globals_["KEY_SETS"] = {
            "ori-runtime-release-2026-01": (status, {**keys, "ml-dsa-87": bytes(2592)})
        }
    globals_ = bootstrap["load_envelope"].__globals__
    commands: list[list[str]] = []

    def run(command: list[str], **_kwargs: object) -> SimpleNamespace:
        commands.append(command)
        loads = command[1] != "pkey" or "ml-dsa-87" not in command[-2]
        return SimpleNamespace(returncode=0 if loads else 1, stdout=version)

    monkeypatch.setattr(globals_["subprocess"], "run", run)
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["load_envelope"](signature, VERSION, TARGET, lambda: [], tmp_path)
    assert refused.value.code == "crypto_unavailable"
    assert commands[0] == ["openssl", "version"]
    assert not any(command[1] == "pkeyutl" for command in commands)


def test_an_oversize_envelope_is_refused_before_it_is_parsed(
    bootstrap: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "signature.json"
    path.write_bytes(b"{" + b" " * bootstrap["MAX_ENVELOPE_BYTES"] + b"}")
    monkeypatch.setitem(
        bootstrap["decide_envelope"].__globals__,
        "strict_json",
        lambda *_args: pytest.fail("an oversize envelope was parsed"),
    )
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["load_envelope"](path, VERSION, TARGET, lambda: [], tmp_path)
    assert refused.value.code == "invalid_signature_envelope"


def test_a_kept_policy_above_the_release_refuses_it(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    private = Ed25519PrivateKey.generate()
    _, signature = _signed(tmp_path, private)
    _trust(bootstrap, private)
    root = tmp_path / "root"
    root.mkdir()
    (root / "release-policies.json").write_text(
        json.dumps(
            {
                "runtime_release_bundle": {
                    "generation": 2,
                    "accepted": ["ed25519", "ml-dsa-87"],
                    "required": ["ed25519", "ml-dsa-87"],
                }
            }
        )
    )
    kept = bootstrap["kept_policies"](["--unattended", "--root", str(root)])
    assert bootstrap["kept_policies"]([f"--root={root}"])() == kept()
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["load_envelope"](signature, VERSION, TARGET, kept, tmp_path)
    assert refused.value.code == "release_policy_rollback"
    # Every root's record counts, not just the first.
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["load_envelope"](
            signature, VERSION, TARGET, lambda: [{}, *kept()], tmp_path
        )
    assert refused.value.code == "release_policy_rollback"


def test_kept_policies_are_read_at_step_5_from_the_named_root_only(
    bootstrap: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    user_root = tmp_path / "home" / ".local" / "ori"
    user_root.mkdir(parents=True)
    assert bootstrap["kept_policies"](["--root", str(tmp_path)])() == [{}]
    # Read when called, never when the flags are parsed.
    reader = bootstrap["kept_policies"](["--scope", "user"])
    (user_root / "release-policies.json").write_text("not json")
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        reader()
    assert refused.value.code == "release_policy_rollback"


@pytest.mark.parametrize("forwarded", [[], ["--unattended"], ["--scope", "both"]])
def test_an_install_naming_no_target_is_refused_before_verification(
    bootstrap: dict[str, Any], forwarded: list[str]
) -> None:
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["kept_policies"](forwarded)
    assert refused.value.code == "config_validation_failed"


def test_main_stops_before_downloading_without_a_scope(
    bootstrap: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    downloads: list[object] = []
    monkeypatch.setitem(
        bootstrap["main"].__globals__, "detected_target", lambda: TARGET
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "download",
        lambda *args, **_kwargs: downloads.append(args),
    )
    assert bootstrap["main"](["--version", VERSION]) == 2
    assert capsys.readouterr().err.startswith("config_validation_failed:")
    assert downloads == []


@pytest.mark.parametrize("kind", ["fifo", "directory"])
def test_a_kept_record_that_is_not_a_file_refuses_without_blocking(
    bootstrap: dict[str, Any], tmp_path: Path, kind: str
) -> None:
    record = tmp_path / "release-policies.json"
    os.mkfifo(record) if kind == "fifo" else record.mkdir()
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["kept_policies"](["--root", str(tmp_path)])()
    assert refused.value.code == "release_policy_rollback"


def test_an_oversize_envelope_download_is_an_envelope_refusal(
    bootstrap: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Response(io.BytesIO):
        headers: dict[str, str] = {}

    class Opener:
        def open(self, *_args: object, **_kwargs: object) -> Response:
            return Response(b"{" * (bootstrap["MAX_ENVELOPE_BYTES"] + 1))

    monkeypatch.setattr(
        bootstrap["urllib"].request, "build_opener", lambda *_a: Opener()
    )
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["download"](
            "https://github.com/x",
            tmp_path / "envelope",
            bootstrap["MAX_ENVELOPE_BYTES"],
            oversize="invalid_signature_envelope",
        )
    assert refused.value.code == "invalid_signature_envelope"


@pytest.mark.parametrize("raw", [b"[" * 16000, rb'{"runtime_version":"\ud800"}'])
def test_hostile_json_is_a_refusal_not_a_crash(
    bootstrap: dict[str, Any], raw: bytes
) -> None:
    with pytest.raises(bootstrap["BootstrapError"]) as refused:
        bootstrap["strict_json"](raw, "invalid_signature_envelope")
    assert refused.value.code == "invalid_signature_envelope"


def test_download_rejects_non_approved_origin(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    with pytest.raises(bootstrap["BootstrapError"], match="approved HTTPS origin"):
        bootstrap["download"]("http://example.com/release", tmp_path / "release", 100)


@pytest.mark.parametrize(
    "argument",
    [
        "--bundle",
        "--bund",
        "--signature=other.json",
        "--signat",
        "--expected-version",
        "--expected-vers",
    ],
)
def test_bootstrap_owned_identity_arguments_cannot_be_overridden(
    bootstrap: dict[str, Any], argument: str
) -> None:
    with pytest.raises(bootstrap["BootstrapError"], match="controlled"):
        bootstrap["validate_forwarded"]([argument])


def test_archive_rejects_traversal_after_authentication(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    artifact = tmp_path / "release.tar.gz"
    source = tmp_path / "payload"
    source.write_text("bad", encoding="utf-8")
    with tarfile.open(artifact, "w:gz") as archive:
        archive.add(source, arcname="ori-runtime-2.3.0-linux-x86_64-python3.12/../bad")
    with pytest.raises(bootstrap["BootstrapError"], match="unsafe member"):
        bootstrap["extract_verified_bundle"](
            artifact,
            tmp_path / "extract",
            "ori-runtime-2.3.0-linux-x86_64-python3.12",
        )


def test_main_verifies_before_extracting_or_executing(
    bootstrap: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "detected_target",
        lambda: "linux-x86_64-python3.12",
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "download",
        lambda *_args, **_kwargs: calls.append("download"),
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "load_envelope",
        lambda *_args: {"artifact_size": 1},
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__, "kept_policies", lambda *_args: lambda: []
    )

    def reject(*_args: object) -> None:
        calls.append("verify")
        raise bootstrap["BootstrapError"]("signature_verification_failed", "bad")

    monkeypatch.setitem(bootstrap["main"].__globals__, "check_artifact", reject)
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "extract_verified_bundle",
        lambda *_args: calls.append("extract"),
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "verify_manifest",
        lambda *_args: calls.append("manifest"),
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__,
        "bootstrap_install",
        lambda *_args: calls.append("execute"),
    )
    assert bootstrap["main"](["--version", "2.3.0", "--", "--scope", "user"]) == 2
    assert calls == ["download", "download", "verify"]


def _serve(
    bootstrap: dict[str, Any], monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    """Stub only the network: every download receives *body*."""

    class Response(io.BytesIO):
        headers: dict[str, str] = {}

    class Opener:
        def open(self, *_args: object, **_kwargs: object) -> Response:
            return Response(body)

    monkeypatch.setattr(
        bootstrap["urllib"].request, "build_opener", lambda *_a: Opener()
    )
    monkeypatch.setitem(
        bootstrap["main"].__globals__, "detected_target", lambda: TARGET
    )


def test_main_refuses_a_release_below_the_named_roots_kept_policy(
    bootstrap: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private = Ed25519PrivateKey.generate()
    _, signature = _signed(tmp_path, private)
    _trust(bootstrap, private)
    root = tmp_path / "root"
    root.mkdir()
    (root / "release-policies.json").write_text(
        json.dumps(
            {
                "runtime_release_bundle": {
                    "generation": 2,
                    "accepted": ["ed25519", "ml-dsa-87"],
                    "required": ["ed25519", "ml-dsa-87"],
                }
            }
        )
    )
    _serve(bootstrap, monkeypatch, signature.read_bytes())
    assert bootstrap["main"](["--version", VERSION, "--", "--root", str(root)]) == 2
    assert capsys.readouterr().err.startswith("release_policy_rollback:")


def test_main_refuses_an_oversize_envelope_download_as_an_envelope(
    bootstrap: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _serve(bootstrap, monkeypatch, b" " * (bootstrap["MAX_ENVELOPE_BYTES"] + 1))
    assert bootstrap["main"](["--version", VERSION, "--", "--root", str(tmp_path)]) == 2
    assert capsys.readouterr().err.startswith("invalid_signature_envelope:")


def test_bootstrap_install_uses_only_verified_wheelhouse(
    bootstrap: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "verified"
    wheelhouse = root / "wheelhouse"
    wheelhouse.mkdir(parents=True)
    (wheelhouse / "requirements.txt").write_text("locked", encoding="utf-8")
    (wheelhouse / "ori_runtime-2.3.0-py3-none-any.whl").write_bytes(b"wheel")
    calls: list[list[str]] = []

    def run(command: list[str], **_kwargs: object) -> SimpleNamespace:
        calls.append(command)
        return SimpleNamespace(returncode=0)

    monkeypatch.setitem(
        bootstrap["bootstrap_install"].__globals__,
        "subprocess",
        SimpleNamespace(
            run=run,
            DEVNULL=subprocess.DEVNULL,
            SubprocessError=subprocess.SubprocessError,
        ),
    )
    result = bootstrap["bootstrap_install"](
        root,
        tmp_path / "bundle",
        tmp_path / "signature",
        "2.3.0",
        ["--unattended", "--scope", "user"],
    )
    assert result == 0
    assert "--no-index" in calls[1]
    assert "--require-hashes" in calls[1]
    assert "--no-deps" in calls[2]
    assert calls[3][-5:] == [
        "--expected-version",
        "2.3.0",
        "--unattended",
        "--scope",
        "user",
    ]


def test_manifest_requires_exact_file_set_and_digest(
    bootstrap: dict[str, Any], tmp_path: Path
) -> None:
    root = tmp_path / "bundle"
    root.mkdir()
    payload = root / "wheelhouse" / "dependency.whl"
    payload.parent.mkdir()
    payload.write_bytes(b"wheel")
    manifest = {
        "files": {
            "wheelhouse/dependency.whl": "sha256:"
            + hashlib.sha256(b"wheel").hexdigest()
        },
        "python": "3.12",
        "runtime_version": "2.3.0",
        "schema": bootstrap["MANIFEST_SCHEMA"],
        "target": "linux-x86_64-python3.12",
    }
    (root / "BUNDLE-MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    bootstrap["verify_manifest"](root, "2.3.0", "linux-x86_64-python3.12")
    payload.write_bytes(b"tampered")
    with pytest.raises(bootstrap["BootstrapError"], match="digest mismatch"):
        bootstrap["verify_manifest"](root, "2.3.0", "linux-x86_64-python3.12")


@pytest.mark.parametrize(
    "name",
    ["install-linux.sh", "renamed.sh", "ori-installer"],
    ids=["original", "renamed", "unrelated-name"],
)
def test_a_readable_script_runs_itself_whatever_it_is_called(
    tmp_path: Path, name: str
) -> None:
    """Basename dispatch made a renamed copy exit 0 without installing.

    That is the worst failure mode for an installer: it looks like success.
    """
    script = tmp_path / name
    script.write_text(
        Path("scripts/install-linux.sh").read_text(encoding="utf-8"), encoding="utf-8"
    )
    completed = subprocess.run(
        ["bash", str(script), "--version", "2.3.1"],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )

    assert completed.returncode != 0, "a no-op exit 0 would look like success"
    assert "Traceback" not in completed.stderr


@pytest.mark.parametrize("form", ["absolute", "relative"])
def test_both_path_forms_execute(tmp_path: Path, form: str) -> None:
    script = tmp_path / "install-linux.sh"
    script.write_text(
        Path("scripts/install-linux.sh").read_text(encoding="utf-8"), encoding="utf-8"
    )
    target = str(script) if form == "absolute" else "./install-linux.sh"
    completed = subprocess.run(
        ["bash", target, "--help"],
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )

    assert completed.returncode == 0
    assert "--version" in completed.stdout


def test_piped_invocation_still_reads_stdin(tmp_path: Path) -> None:
    completed = subprocess.run(
        ["bash", "-s", "--", "--help"],
        input=Path("scripts/install-linux.sh").read_text(encoding="utf-8"),
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0
    assert "--version" in completed.stdout


def test_non_bash_shell_refuses_clearly(tmp_path: Path) -> None:
    script = tmp_path / "install-linux.sh"
    script.write_text(
        Path("scripts/install-linux.sh").read_text(encoding="utf-8"), encoding="utf-8"
    )
    completed = subprocess.run(
        ["sh", str(script), "--version", "2.3.1"],
        capture_output=True,
        text=True,
        check=False,
    )

    # On macOS /bin/sh is bash in sh mode, so BASH_VERSION is set and the guard
    # correctly does not fire; on Debian-family hosts it is dash and it does.
    sh_is_bash = subprocess.run(
        ["sh", "-c", "echo ${BASH_VERSION:-}"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()

    assert completed.returncode == 2
    assert "Traceback" not in completed.stderr
    if not sh_is_bash:
        assert "must be run with bash" in completed.stderr
    else:
        assert ": " in completed.stderr, "expected a stable code: detail line"


def test_no_source_and_no_stdin_never_exits_zero() -> None:
    """With no file to run and a terminal on stdin there is nothing to read."""
    preamble = Path("scripts/install-linux.sh").read_text(encoding="utf-8")

    # BASH_SOURCE distinguishes a real file from `bash -s`; $0 does not.
    assert 'ori_source="${BASH_SOURCE[0]-}"' in preamble
    assert '[ -n "${ori_source}" ]' in preamble
    assert "if [ -t 0 ]; then" in preamble
    assert "exit 2" in preamble


def test_piped_run_ignores_a_readable_file_named_bash(tmp_path: Path) -> None:
    """`$0` is "bash" for piped runs, so a cwd file of that name is a trap.

    Dispatching on `$0` would execute that file instead of the authenticated
    program arriving on stdin.
    """
    decoy = tmp_path / "bash"
    decoy.write_text("echo DECOY-EXECUTED\nexit 0\n", encoding="utf-8")
    decoy.chmod(0o755)

    completed = subprocess.run(
        ["bash", "-s", "--", "--help"],
        input=Path("scripts/install-linux.sh").read_text(encoding="utf-8"),
        capture_output=True,
        text=True,
        check=False,
        cwd=tmp_path,
    )

    assert "DECOY-EXECUTED" not in completed.stdout
    assert completed.returncode == 0
    assert "--version" in completed.stdout


def test_unexpected_faults_are_not_blamed_on_the_archive() -> None:
    """A generic fault must not claim the verified archive was unsafe."""
    source = Path("scripts/install-linux.sh").read_text(encoding="utf-8")

    assert "bootstrap_failed: installer failed unexpectedly" in source
    assert "unsafe_bundle_archive: installer failed unexpectedly" not in source


# --- interpreter discovery -------------------------------------------------


def _supported_versions() -> frozenset[str]:
    """The versions the real preamble accepts, read out of the preamble itself.

    A fake interpreter has to decide whether to report success, and the obvious
    way to write that is a literal list in this file. That is a second
    implementation of the predicate the script owns: add a release target and
    the two disagree silently, with the weaker copy deciding what the tests
    believe. Reading the probe's own tuple keeps one source of truth, and a
    version added to the script is a version these tests immediately exercise.
    """
    probe = re.search(
        r"sys\.version_info\[:2\] in \((.*?)\) else 1", _preamble(), re.DOTALL
    )
    assert probe is not None, "the interpreter probe is no longer recognisable"
    versions = frozenset(
        f"{major}.{minor}" for major, minor in re.findall(r"\((\d+), (\d+)\)", probe[1])
    )
    assert versions, "no supported versions parsed from the interpreter probe"
    return versions


def _selected_interpreter(
    tmp_path: Path,
    entries: dict[str, str | None],
    *,
    apt_candidates: dict[str, str] | None = None,
) -> str:
    """Run the real preamble and report which interpreter it chose.

    *apt_candidates* installs a fake `apt-cache` on PATH mapping a package name
    to the `Candidate:` value it reports. Omitting it leaves `apt-cache` absent,
    which is the non-Debian host.
    """
    supported = _supported_versions()
    binaries = tmp_path / "bin"
    binaries.mkdir(exist_ok=True)
    for name, version in entries.items():
        script = binaries / name
        if version is None:
            script.write_text("#!/bin/sh\nexit 127\n", encoding="utf-8")
        else:
            # Reports the requested version to the probe, and its own name when
            # finally exec'd with the installer program.
            script.write_text(
                "#!/bin/sh\n"
                'case "$*" in\n'
                f"  *version_info*) exit {0 if version in supported else 1} ;;\n"
                f'  *) echo "{name}" ;;\n'
                "esac\n",
                encoding="utf-8",
            )
        script.chmod(0o755)

    if apt_candidates is not None:
        cases = "".join(
            f'  {package}) echo "  Candidate: {candidate}" ;;\n'
            for package, candidate in apt_candidates.items()
        )
        (binaries / "apt-cache").write_text(
            "#!/bin/sh\n"
            "# policy <package>\n"
            'case "$2" in\n'
            f"{cases}"
            '  *) echo "N: Unable to locate package $2" >&2; exit 100 ;;\n'
            "esac\n",
            encoding="utf-8",
        )
        (binaries / "apt-cache").chmod(0o755)

    # bash by absolute path: PATH is reserved for the interpreters under test,
    # so a real python3 on the system PATH cannot be the one selected.
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required to execute the bootstrap preamble")
    result = subprocess.run(
        [bash, "-c", _preamble(), "installer"],
        capture_output=True,
        text=True,
        env={"PATH": str(binaries)},
        cwd=tmp_path,
    )
    return result.stdout.strip() or f"ERROR:{result.stderr.strip()}"


def _preamble() -> str:
    """The bash half of the polyglot, up to where it hands off to Python."""
    source = Path("scripts/install-linux.sh").read_text(encoding="utf-8")
    # The bash section ends at the closing polyglot marker; everything after it
    # is the Python program, which bash never parses.
    return source.split('":"""', 1)[0].replace('""":"', "", 1)


def test_a_supported_interpreter_is_preferred_over_the_default_python3(
    tmp_path: Path,
) -> None:
    """`python3` being 3.10 must not condemn a host that also has 3.12.

    This is what Pop!_OS looks like: python3 is 3.10, python3.12 is installed
    alongside it, and every published bundle targets 3.11 or 3.12.
    """
    chosen = _selected_interpreter(tmp_path, {"python3": "3.10", "python3.12": "3.12"})

    assert chosen == "python3.12"


def test_the_stock_interpreter_is_used_when_it_is_supported(tmp_path: Path) -> None:
    """Raspberry Pi OS Bookworm ships 3.11 as python3 and has no python3.12."""
    chosen = _selected_interpreter(tmp_path, {"python3": "3.11"})

    assert chosen == "python3"


def test_a_named_interpreter_that_cannot_run_is_skipped(tmp_path: Path) -> None:
    """Existing on PATH is not evidence: a shim or dangling symlink proves nothing."""
    chosen = _selected_interpreter(
        tmp_path, {"python3.12": None, "python3.11": "3.11", "python3": "3.10"}
    )

    assert chosen == "python3.11"


def test_the_stock_trixie_interpreter_is_used(tmp_path: Path) -> None:
    """Raspberry Pi OS Trixie ships 3.13 as python3 and only 3.13.

    This is the shape that reported a supported host as unsupported before
    3.13 became a release target, and it is the demo platform.
    """
    chosen = _selected_interpreter(tmp_path, {"python3": "3.13"})

    assert chosen == "python3"


def test_a_host_with_no_supported_interpreter_is_told_what_to_install(
    tmp_path: Path,
) -> None:
    """A Debian host is named a package its own sources can supply."""
    chosen = _selected_interpreter(
        tmp_path,
        {"python3": "3.10"},
        apt_candidates={"python3.12": "3.12.3-0ubuntu1"},
    )

    assert chosen.startswith("ERROR:")
    assert "unsupported_target" in chosen
    assert "sudo apt install python3.12" in chosen


def test_a_package_the_host_cannot_supply_is_never_named(tmp_path: Path) -> None:
    """`apt-cache policy` reports `(none)` for a package no source provides.

    Trixie is exactly this case for `python3.12`: the name is known to apt
    through some dependency but nothing can install it. Naming it would send
    an operator to a command that fails, which is what this message did before.
    """
    chosen = _selected_interpreter(
        tmp_path,
        {"python3": "3.10"},
        apt_candidates={"python3.12": "(none)", "python3.11": "(none)"},
    )

    assert chosen.startswith("ERROR:")
    assert "apt install" not in chosen
    assert "docs/linux-install.md" in chosen


def test_a_host_without_apt_is_pointed_at_the_documented_route(
    tmp_path: Path,
) -> None:
    """No `apt-cache` at all — a non-Debian host — still gets somewhere to go."""
    chosen = _selected_interpreter(tmp_path, {"python3": "3.10"})

    assert chosen.startswith("ERROR:")
    assert "apt install" not in chosen
    assert "docs/linux-install.md" in chosen


def test_every_declaration_of_the_supported_set_agrees() -> None:
    """The supported interpreter versions are declared five times. Pin them together.

    They cannot be reduced to one declaration, and that is not an oversight.
    `scripts/install-linux.sh` runs before anything is installed and
    `scripts/evidence_host.py` runs on an operator's machine before the package
    exists, so neither may import `ori`; the bash probe and the Python half of
    the polyglot are read by different interpreters and cannot share a literal.

    What can be removed is the silence when they drift. A partial update leaves
    a host that the bash preamble accepts and `detected_release_target` then
    refuses, or a bundle the release verifier admits and the installer will not
    run — each of which reads as an unrelated fault at a different layer.
    """
    preamble = _preamble()
    script = Path("scripts/install-linux.sh").read_text(encoding="utf-8")
    harness = Path("scripts/evidence_host.py").read_text(encoding="utf-8")

    # The Python half of the polyglot: everything the bash preamble never parses.
    python_half = script[len(preamble) :]
    polyglot_versions = re.search(r"python_version not in \{([^}]*)\}", python_half)
    assert polyglot_versions is not None, "detected_target's version set moved"

    harness_versions = re.search(r"SUPPORTED_PYTHON = \(([^)]*)\)", harness)
    assert harness_versions is not None, "evidence_host's version set moved"

    declarations = {
        "install-linux.sh bash probe": _supported_versions(),
        "install-linux.sh detected_target": frozenset(
            re.findall(r"3\.\d+", polyglot_versions[1])
        ),
        "evidence_host.SUPPORTED_PYTHON": frozenset(
            re.findall(r"3\.\d+", harness_versions[1])
        ),
        "cli.SUPPORTED_PYTHON_VERSIONS": frozenset(cli.SUPPORTED_PYTHON_VERSIONS),
    }
    expected = declarations["cli.SUPPORTED_PYTHON_VERSIONS"]
    assert expected, "the installer declares no supported versions"
    for name, versions in declarations.items():
        assert versions == expected, f"{name} declares {sorted(versions)}"

    # The signed-bundle target grammar is the fifth, and it is what decides
    # whether an authentic bundle is admitted at all.
    for version in expected:
        assert release_bundles._TARGET_RE.fullmatch(f"linux-aarch64-python{version}")
    outside = f"3.{max(int(v.split('.')[1]) for v in expected) + 1}"
    assert not release_bundles._TARGET_RE.fullmatch(f"linux-aarch64-python{outside}")


def test_the_preamble_always_hands_off_before_python_begins() -> None:
    """Bash must never fall through into the Python half.

    This file is a polyglot: bash parses incrementally and `exec`s an
    interpreter before reaching Python-only syntax, which is why `bash -n` —
    a whole-file parse — reports an error on it and cannot be used to validate
    it. The property that actually matters is that the shell preamble has no
    exit that reaches the Python: if it fell through, bash would try to run
    a set literal and a class body as commands.
    """
    source = Path("scripts/install-linux.sh").read_text(encoding="utf-8")
    terminator = '":"""'

    assert source.count(terminator) == 1, "the polyglot terminator is not unique"
    preamble = source[: source.index(terminator)]
    handoff = [
        line.strip()
        for line in preamble.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert handoff[-1].startswith("exec "), (
        f"the preamble ends with {handoff[-1]!r}; without a final exec, bash "
        "continues into the Python and parses it as shell"
    )
    # Every other way out is an explicit failure, so no path reaches Python.
    for statement in ("exit 2", "exec "):
        assert statement in preamble, f"the preamble never uses {statement!r}"


def test_bootstrap_keeps_stdout_for_the_installer_document(
    bootstrap: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--json` promises one document on stdout. pip's progress from the
    bootstrap's own environment preparation must go to stderr, and the
    installer's stdout must be left alone so the document reaches the caller."""
    root = tmp_path / "verified"
    wheelhouse = root / "wheelhouse"
    wheelhouse.mkdir(parents=True)
    (wheelhouse / "requirements.txt").write_text("locked", encoding="utf-8")
    (wheelhouse / "ori_runtime-2.3.0-py3-none-any.whl").write_bytes(b"wheel")
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(command: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0)

    module_globals = bootstrap["bootstrap_install"].__globals__
    monkeypatch.setitem(
        module_globals,
        "subprocess",
        SimpleNamespace(
            run=run,
            DEVNULL=subprocess.DEVNULL,
            SubprocessError=subprocess.SubprocessError,
        ),
    )
    assert (
        bootstrap["bootstrap_install"](
            root,
            tmp_path / "bundle",
            tmp_path / "signature",
            "2.3.0",
            ["--unattended", "--scope", "system", "--json"],
        )
        == 0
    )
    preparation, installer = calls[:3], calls[3]
    for command, kwargs in preparation:
        assert kwargs.get("stdout") is module_globals["sys"].stderr, command
    assert "stdout" not in installer[1]
    assert installer[0][1] == "install"
