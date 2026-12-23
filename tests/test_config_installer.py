# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import base64
import json
import os
import textwrap
import threading
from pathlib import Path

import pytest
import yaml

from ori.config._document import _MAX_CONFIG_BYTES
from ori.config.installer import (
    _MAX_SOURCE_CONFIG_BYTES,
    ConfigInstallError,
    install_signed_config,
    main,
)
from ori.security.config_signatures import (
    CONFIG_SIGNATURE_SCHEMA,
    canonical_config_signature_payload,
)


def _ed25519_keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return private_key, public_key_b64


def _sign_config_yaml(content: str, private_key) -> str:
    raw = yaml.safe_load(textwrap.dedent(content))
    raw["config_signature"] = {
        "schema": CONFIG_SIGNATURE_SCHEMA,
        "signer_id": "product-provisioning-test",
        "signed_at_ms": 1_800_000_000_000,
        "signature": "ed25519:",
    }
    signature = private_key.sign(canonical_config_signature_payload(raw))
    raw["config_signature"]["signature"] = "ed25519:" + base64.b64encode(
        signature
    ).decode("ascii")
    return yaml.safe_dump(raw, sort_keys=False)


def _minimal_config(device_id: str = "phone-01") -> str:
    return f"""
    device:
      id: {device_id}
      name: Phone Starter
      location: Lagos
      deployment_type: phone
    sensors: []
    skills: []
    reasoning: {{}}
    gateway:
      enabled: false
    actions:
      primary_alert_channel: sms
      operator_contact: "+2348012345678"
      sms:
        enabled: false
      relay:
        enabled: false
    security:
      config_signature:
        require_signed: true
      skills:
        require_signed: false
    """


def _write_signed_config(tmp_path: Path, monkeypatch, *, device_id: str = "phone-01"):
    private_key, public_key_b64 = _ed25519_keypair()
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
    source = tmp_path / "generated.yaml"
    source.write_text(
        _sign_config_yaml(_minimal_config(device_id), private_key),
        encoding="utf-8",
    )
    return source


def test_the_human_output_escapes_the_destination_and_json_keeps_it(
    tmp_path, monkeypatch, capsys
):
    """The two forms want different things from the same path.

    An operator reads one in a terminal, where an escape sequence erases the
    line it is printed on. A consumer reads the other and needs the name it
    can open.
    """
    from ori.config import installer as config_installer

    hostile = tmp_path / "dest\x1b[2K\nFORGED" / "ori.yaml"
    result = config_installer.ConfigInstallResult(
        destination=hostile,
        device_id="pi-01",
        signer_id="product-provisioning",
        signed_at_ms=1_800_000_000_000,
    )
    monkeypatch.setattr(
        config_installer, "install_signed_config", lambda **_kwargs: result
    )

    assert config_installer.main(["--source", "http://x/c"]) == 0
    human = capsys.readouterr().out
    assert "\x1b[2K" not in human
    assert "\nFORGED" not in human
    assert "\\x1b[2K" in human

    assert config_installer.main(["--source", "http://x/c", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    # The machine field is the name a consumer can open.
    assert payload["destination"] == str(hostile)

    # The dry-run branch prints a line of its own, so it is escaped separately.
    dry = config_installer.ConfigInstallResult(
        destination=hostile,
        device_id="pi-01",
        signer_id="product-provisioning",
        signed_at_ms=1_800_000_000_000,
        dry_run=True,
    )
    monkeypatch.setattr(
        config_installer, "install_signed_config", lambda **_kwargs: dry
    )

    assert config_installer.main(["--source", "http://x/c", "--dry-run"]) == 0
    dry_human = capsys.readouterr().out
    assert "\x1b[2K" not in dry_human
    assert "\\x1b[2K" in dry_human


def test_install_signed_config_writes_verified_config_atomically(tmp_path, monkeypatch):
    source = _write_signed_config(tmp_path, monkeypatch, device_id="phone-live-01")
    destination = tmp_path / "ori.yaml"

    result = install_signed_config(source=str(source), destination=destination)

    assert result.device_id == "phone-live-01"
    assert result.signer_id == "product-provisioning-test"
    assert result.signed_at_ms == 1_800_000_000_000
    assert result.dry_run is False
    assert destination.read_text(encoding="utf-8") == source.read_text(encoding="utf-8")
    assert destination.stat().st_mode & 0o777 == 0o600


def test_install_signed_config_dry_run_verifies_without_writing(tmp_path, monkeypatch):
    source = _write_signed_config(tmp_path, monkeypatch)
    destination = tmp_path / "ori.yaml"

    result = install_signed_config(
        source=str(source),
        destination=destination,
        dry_run=True,
    )

    assert result.dry_run is True
    assert result.device_id == "phone-01"
    assert not destination.exists()


def test_install_signed_config_rejects_unsigned_generated_config(tmp_path):
    source = tmp_path / "generated.yaml"
    source.write_text(textwrap.dedent(_minimal_config()), encoding="utf-8")
    destination = tmp_path / "ori.yaml"
    destination.write_text("existing: true\n", encoding="utf-8")

    with pytest.raises(ConfigInstallError, match="missing config_signature"):
        install_signed_config(source=str(source), destination=destination)

    assert destination.read_text(encoding="utf-8") == "existing: true\n"


def test_install_signed_config_rejects_tampered_generated_config(tmp_path, monkeypatch):
    source = _write_signed_config(tmp_path, monkeypatch)
    source.write_text(
        source.read_text(encoding="utf-8").replace("location: Lagos", "location: X"),
        encoding="utf-8",
    )
    destination = tmp_path / "ori.yaml"

    with pytest.raises(ConfigInstallError, match="signature verification failed"):
        install_signed_config(source=str(source), destination=destination)

    assert not destination.exists()


def test_install_signed_config_requires_verified_signature_even_when_not_required(
    tmp_path, monkeypatch
):
    private_key, public_key_b64 = _ed25519_keypair()
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64", public_key_b64)
    source = tmp_path / "generated.yaml"
    source.write_text(
        _sign_config_yaml(
            _minimal_config().replace("require_signed: true", "require_signed: false"),
            private_key,
        ),
        encoding="utf-8",
    )

    result = install_signed_config(
        source=str(source), destination=tmp_path / "ori.yaml"
    )

    assert result.signer_id == "product-provisioning-test"


def test_install_signed_config_rejects_non_https_remote_source(tmp_path):
    with pytest.raises(ConfigInstallError, match="remote generated configs"):
        install_signed_config(
            source="http://example.com/ori.yaml",
            destination=tmp_path / "ori.yaml",
        )


def test_install_signed_config_rejects_bearer_env_for_local_source(tmp_path):
    source = tmp_path / "generated.yaml"
    source.write_text("device: {}\n", encoding="utf-8")

    with pytest.raises(ConfigInstallError, match="only valid for URL"):
        install_signed_config(
            source=str(source),
            destination=tmp_path / "ori.yaml",
            bearer_token_env="ORI_PROVISIONING_TOKEN",
        )


def test_config_installer_cli_json_reports_verified_dry_run(
    tmp_path, monkeypatch, capsys
):
    source = _write_signed_config(tmp_path, monkeypatch, device_id="phone-cli-01")

    rc = main(
        [
            "--source",
            str(source),
            "--destination",
            str(tmp_path / "ori.yaml"),
            "--dry-run",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    assert '"ok": true' in captured.out
    assert '"device_id": "phone-cli-01"' in captured.out
    assert not (tmp_path / "ori.yaml").exists()


def test_config_installer_cli_error_returns_nonzero(tmp_path, capsys):
    source = tmp_path / "generated.yaml"
    source.write_text(textwrap.dedent(_minimal_config()), encoding="utf-8")

    rc = main(
        [
            "--source",
            str(source),
            "--destination",
            str(tmp_path / "ori.yaml"),
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 2
    assert '"ok": false' in captured.out
    assert "missing config_signature" in captured.out
    assert not (tmp_path / "ori.yaml").exists()


def test_install_signed_config_replaces_existing_symlink_not_target(
    tmp_path, monkeypatch
):
    if not hasattr(os, "symlink"):
        pytest.skip("symlink not supported on this platform")
    source = _write_signed_config(tmp_path, monkeypatch)
    target = tmp_path / "target.yaml"
    target.write_text("target: true\n", encoding="utf-8")
    destination = tmp_path / "ori.yaml"
    destination.symlink_to(target)

    install_signed_config(source=str(source), destination=destination)

    assert destination.is_file()
    assert not destination.is_symlink()
    assert target.read_text(encoding="utf-8") == "target: true\n"


class TestTheGeneratedSourceIsAdmittedBeforeItIsRead:
    """The install path reads a document it did not write, like the loader does.

    It read the whole file and measured it afterwards, which bounds nothing,
    and it followed a symlink and would have blocked on a FIFO. The runtime
    loader bounds its file admission; the same hole in the entry point that *installs* `ori.yaml` is fixed with the same
    admission, under this module's own deliberately tighter cap.
    """

    def test_a_fifo_source_is_refused_instead_of_blocking(self, tmp_path):
        source = tmp_path / "generated.yaml"
        os.mkfifo(source)

        outcome: list[Exception | None] = []

        def install() -> None:
            try:
                install_signed_config(
                    source=str(source), destination=tmp_path / "ori.yaml"
                )
                outcome.append(None)
            except Exception as exc:  # noqa: BLE001 - recorded, then asserted
                outcome.append(exc)

        worker = threading.Thread(target=install, daemon=True)
        worker.start()
        worker.join(timeout=10)

        assert not worker.is_alive(), "install blocked on a FIFO source"
        assert isinstance(outcome[0], ConfigInstallError)
        assert "not a regular file" in str(outcome[0])

    def test_a_symlinked_source_is_refused(self, tmp_path):
        target = tmp_path / "real.yaml"
        target.write_text("device:\n  id: x\n")
        link = tmp_path / "generated.yaml"
        os.symlink(target, link)

        with pytest.raises(ConfigInstallError, match="symbolic link"):
            install_signed_config(source=str(link), destination=tmp_path / "ori.yaml")

    def test_an_oversized_source_is_not_read_past_the_cap(self, tmp_path, monkeypatch):
        """Refusing after reading it all is what this change exists to stop."""
        assert _MAX_SOURCE_CONFIG_BYTES <= 4 * 1024 * 1024, "cap too large for a test"
        source = tmp_path / "generated.yaml"
        filler = "# " + "c" * 200 + "\n"
        source.write_text(filler * ((_MAX_SOURCE_CONFIG_BYTES * 3) // len(filler)))
        assert source.stat().st_size > _MAX_SOURCE_CONFIG_BYTES * 2

        read_sizes: list[int] = []
        real_read = os.read

        def counting_read(descriptor: int, length: int) -> bytes:
            chunk = real_read(descriptor, length)
            read_sizes.append(len(chunk))
            return chunk

        monkeypatch.setattr(os, "read", counting_read)

        with pytest.raises(ConfigInstallError, match="larger than"):
            install_signed_config(source=str(source), destination=tmp_path / "ori.yaml")

        assert sum(read_sizes) == _MAX_SOURCE_CONFIG_BYTES + 1

    def test_the_two_caps_are_distinct_and_the_source_cap_is_tighter(self):
        """Two documents, two limits, and no name collision between them."""
        assert _MAX_SOURCE_CONFIG_BYTES < _MAX_CONFIG_BYTES


class _FetchedError(Exception):
    """Raised by the stub download, so reaching it means the URL was admitted."""


@pytest.mark.parametrize(
    ("url", "admitted"),
    [
        ("http://127.0.0.1/c.yaml", True),
        ("http://127.0.0.2/c.yaml", True),
        ("http://[::1]/c.yaml", True),
        ("http://localhost/c.yaml", True),
        ("http://localhost.example/c.yaml", False),
        ("http://127.0.0.1.nip.io/c.yaml", False),
        ("http://192.168.1.10/c.yaml", False),
    ],
)
def test_insecure_loopback_admits_loopback_and_nothing_resembling_it(
    monkeypatch: pytest.MonkeyPatch, url: str, admitted: bool
) -> None:
    """The installer judges loopback with the one helper the config and runtime use."""
    from ori.config import installer

    def refuse_download(*args: object, **kwargs: object) -> None:
        raise _FetchedError

    monkeypatch.setattr(installer, "_open", refuse_download)
    with pytest.raises(installer.ConfigInstallError) as refused:
        installer._fetch_https_source(
            source=url,
            bearer_token_env=None,
            allow_insecure_loopback=True,
            timeout_s=1.0,
        )
    # An admitted URL reaches the download, whose failure the installer wraps.
    assert isinstance(refused.value.__cause__, _FetchedError) is admitted
    if not admitted:
        assert "must be fetched over https" in str(refused.value)


def _record_dir():
    from ori.config_set.location import record_directory

    directory = record_directory()
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    return directory


@pytest.mark.parametrize("dry_run", [False, True])
def test_install_reads_the_record_and_never_writes_it(tmp_path, monkeypatch, dry_run):
    from ori.config_set.record import RECORD_NAME

    source = _write_signed_config(tmp_path, monkeypatch)
    destination = tmp_path / "ori.yaml"

    install_signed_config(source=str(source), destination=destination, dry_run=dry_run)

    assert not (_record_dir() / RECORD_NAME).exists()
    assert destination.exists() is not dry_run


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("corrupt", "the configuration record is refused"),
        ("missing on an occupied installation", "missing on an occupied"),
        ("another device's", "phone-02"),
    ],
)
def test_install_refuses_what_a_start_would_refuse_over_the_record(
    tmp_path, monkeypatch, record, expected
):
    from ori.config_set.record import RECORD_NAME
    from tests.config_record import record_a_previous_start

    source = _write_signed_config(tmp_path, monkeypatch)
    destination = tmp_path / "ori.yaml"
    destination.write_bytes(b"previous")
    if record == "corrupt":
        (_record_dir() / RECORD_NAME).write_bytes(b"{}")
    elif record == "another device's":
        record_a_previous_start("phone-02")
    else:
        (tmp_path / "ori_state.db").write_bytes(b"")

    with pytest.raises(ConfigInstallError, match=expected):
        install_signed_config(source=str(source), destination=destination)

    assert destination.read_bytes() == b"previous"


def test_install_refuses_a_document_the_record_has_passed(tmp_path, monkeypatch):
    """A legacy document after the latch is refused before the destination is replaced."""
    from ori.config_set.record import RECORD_NAME, AcceptedProvisioning, Latched, encode

    (_record_dir() / RECORD_NAME).write_bytes(
        encode(Latched("phone-01", AcceptedProvisioning(1, "a" * 64)))
    )
    source = _write_signed_config(tmp_path, monkeypatch)
    destination = tmp_path / "ori.yaml"

    with pytest.raises(ConfigInstallError, match="legacy_refused"):
        install_signed_config(source=str(source), destination=destination)

    assert not destination.exists()


def test_install_refuses_while_the_record_is_held(tmp_path, monkeypatch):
    import fcntl
    import functools

    from ori.config import installer as config_installer
    from ori.config_set.start import holding_set

    monkeypatch.setattr(
        config_installer, "holding_set", functools.partial(holding_set, wait_s=0.05)
    )
    source = _write_signed_config(tmp_path, monkeypatch)
    holder = os.open(_record_dir(), os.O_RDONLY)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        with pytest.raises(ConfigInstallError, match="stayed locked"):
            install_signed_config(source=str(source), destination=tmp_path / "ori.yaml")
    finally:
        os.close(holder)
    assert not (tmp_path / "ori.yaml").exists()


def test_install_replaces_the_destination_with_the_record_lock_held(
    tmp_path, monkeypatch
):
    import fcntl

    from ori.config import installer as config_installer

    source = _write_signed_config(tmp_path, monkeypatch)
    real_write = config_installer._atomic_write
    held: list[bool] = []

    def _write(destination, data):
        probe = os.open(_record_dir(), os.O_RDONLY)
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held.append(False)
        except BlockingIOError:
            held.append(True)
        finally:
            os.close(probe)
        real_write(destination, data)

    monkeypatch.setattr(config_installer, "_atomic_write", _write)
    install_signed_config(source=str(source), destination=tmp_path / "ori.yaml")

    assert held == [True]


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes through directory modes")
def test_a_record_directory_that_cannot_be_created_is_a_json_refusal(
    tmp_path, monkeypatch, capsys
):
    """A PermissionError creating the record directory is `ok: false`, exit 2."""
    from ori.config import installer as config_installer

    source = _write_signed_config(tmp_path, monkeypatch)
    state_home = tmp_path / "state"
    state_home.mkdir(mode=0o500)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    destination = tmp_path / "ori.yaml"
    try:
        rc = config_installer.main(
            ["--source", str(source), "--destination", str(destination), "--json"]
        )
    finally:
        state_home.chmod(0o700)

    payload = json.loads(capsys.readouterr().out)
    assert rc == 2 and payload["ok"] is False, payload
    assert "Permission denied" in payload["error"]
    assert not destination.exists()
