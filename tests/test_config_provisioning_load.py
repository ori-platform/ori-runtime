# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The provisioning document through `Config.load`, in runtime-config/v2's order.

Every case drives the real entry point with a document on disk and anchors in
the environment, as a device has them: the anchor set first, then the marker,
the envelope, the content, and only then expansion. Keys are generated per
run, so none is published test material. The vendored corpora run through the
same entry point at the end.
"""

from __future__ import annotations

import base64
import copy
import datetime
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.config import (
    Config,
    ConfigValidationError,
    _provisioning,
    read_config_document,
)
from ori.config import _config as _config_module
from ori.config import _database as _database_module
from ori.config._runtime_config_v2 import SCHEMA_MARKER, SHIPPED_SCHEMA_PATH
from ori.config.installer import ConfigInstallError, install_signed_config
from ori.security import config_signature_v2
from ori.security.config_signature_v2 import Anchor, message
from ori.security.config_signatures import (
    CONFIG_SIGNATURE_SCHEMA,
    canonical_config_signature_payload,
)
from ori.security.published_test_keys import PUBLISHED_TEST_KEYS_B64
from ori.security.signature_suite import Policy, signing_input

VECTORS = Path(__file__).parent / "vectors"

CURRENT = "ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64"
CURRENT_ML_DSA = "ORI_CONFIG_TRUST_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64"
PREVIOUS = "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_PUBLIC_KEY_B64"
COMMISSIONING = "ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64"
COMMERCIAL = "ORI_DEVICE_POLICY_PUBLIC_KEY_B64"
OFFLINE = "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64"
_ANCHOR_VARIABLES = (
    CURRENT,
    CURRENT_ML_DSA,
    PREVIOUS,
    "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64",
    COMMISSIONING,
    "ORI_COMMISSIONING_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64",
    "ORI_COMMISSIONING_ANCHOR_PREVIOUS_PUBLIC_KEY_B64",
    "ORI_COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64",
    COMMERCIAL,
    OFFLINE,
    "ORI_CONFIG_TRUST_ANCHOR_ENV",
    "ORI_CONFIG_REQUIRE_SIGNED",
)


class _Signer:
    """One key set: an Ed25519 key and, optionally, an ML-DSA-65 key."""

    def __init__(self, ml_dsa: bool = False) -> None:
        self.ed25519 = Ed25519PrivateKey.generate()
        self.ml_dsa = MLDSA65PrivateKey.generate() if ml_dsa else None

    @property
    def ed25519_b64(self) -> str:
        raw = self.ed25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return base64.b64encode(raw).decode("ascii")

    @property
    def ml_dsa_b64(self) -> str:
        assert self.ml_dsa is not None
        return base64.b64encode(self.ml_dsa.public_key().public_bytes_raw()).decode()

    def keys(self) -> dict[str, str]:
        named = {"ed25519": self.ed25519_b64}
        if self.ml_dsa is not None:
            named["ml-dsa-65"] = self.ml_dsa_b64
        return named


def _minimal(**device: Any) -> dict[str, Any]:
    return {
        "schema": SCHEMA_MARKER,
        "device": {
            "id": "edge-1",
            "name": "Bench",
            "location": "Lagos",
            "inventory_generation": 2,
            **device,
        },
    }


def _sign_v2(
    document: dict[str, Any],
    signer: _Signer,
    *,
    names: _Signer | None = None,
    components: tuple[str, ...] = ("ed25519",),
) -> dict[str, Any]:
    """Sign under runtime-config-signing/v2; *names* is the key set the envelope names."""
    envelope: dict[str, Any] = {
        "schema": config_signature_v2.SCHEMA,
        "signer_id": "product-provisioning-test",
        "signed_at_ms": 1_800_000_000_000,
        "signing_keys": (names or signer).keys(),
    }
    config = {k: v for k, v in document.items() if k != "config_signature"}
    sized = tuple((name, b"") for name in components)
    data = signing_input(sized, message(config, envelope))
    signatures = []
    for name in components:
        key = signer.ed25519 if name == "ed25519" else signer.ml_dsa
        assert key is not None
        signatures.append(f"{name}:{base64.b64encode(key.sign(data)).decode()}")
    return {**config, "config_signature": {**envelope, "signatures": signatures}}


def _sign_legacy(document: dict[str, Any], signer: _Signer) -> dict[str, Any]:
    signed = dict(document)
    signed["config_signature"] = {
        "schema": CONFIG_SIGNATURE_SCHEMA,
        "signer_id": "product-provisioning-test",
        "signed_at_ms": 1_800_000_000_000,
        "signature": "ed25519:",
    }
    payload = canonical_config_signature_payload(signed)
    signed["config_signature"]["signature"] = "ed25519:" + base64.b64encode(
        signer.ed25519.sign(payload)
    ).decode("ascii")
    return signed


def _write(tmp_path: Path, document: Any, name: str = "ori.yaml") -> str:
    path = tmp_path / name
    text = document if isinstance(document, str) else yaml.safe_dump(document)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _refusal(tmp_path: Path, document: Any) -> str:
    with pytest.raises(ConfigValidationError) as refused:
        Config.load(_write(tmp_path, document))
    return str(refused.value)


@pytest.fixture(autouse=True)
def _no_ambient_anchors(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _ANCHOR_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def current(monkeypatch: pytest.MonkeyPatch) -> _Signer:
    signer = _Signer(ml_dsa=True)
    monkeypatch.setenv(CURRENT, signer.ed25519_b64)
    monkeypatch.setenv(CURRENT_ML_DSA, signer.ml_dsa_b64)
    return signer


# ── Accepted documents ───────────────────────────────────────────────────────


def test_an_unsigned_v2_document_loads_in_development(tmp_path: Path) -> None:
    config = Config.load(_write(tmp_path, _minimal()))
    assert config.device.id == "edge-1"
    assert config.security["config_signature"]["verified"] is False
    assert "inventory_generation" not in config.raw["device"]
    assert "schema" not in config.raw


def test_a_document_signed_by_the_current_slot_is_verified(
    tmp_path: Path, current: _Signer
) -> None:
    config = Config.load(_write(tmp_path, _sign_v2(_minimal(), current)))
    signature = config.security["config_signature"]
    assert signature["verified"] is True
    assert signature["signer_id"] == "product-provisioning-test"
    assert "config_signature" not in config.raw


def test_an_s2_document_carries_an_ml_dsa_component_past_v1_s_scalar_bound(
    tmp_path: Path, current: _Signer
) -> None:
    """A 3,309-byte ML-DSA-65 signature is 4,422 characters in base64."""
    signed = _sign_v2(_minimal(), current, components=("ed25519", "ml-dsa-65"))
    assert max(len(s) for s in signed["config_signature"]["signatures"]) > 4_096
    path = _write(tmp_path, signed)
    assert Config.load(path).security["config_signature"]["verified"] is True
    assert read_config_document(path)["device"]["id"] == "edge-1"


def test_an_expanded_placeholder_stays_the_string_it_was_validated_as(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_TEST_NAME", "+2348000000000")
    config = Config.load(_write(tmp_path, _minimal(name="${ORI_TEST_NAME}")))
    assert config.device.name == "+2348000000000"


# ── Envelope: authority before content, each verdict by name ────────────────


def test_a_document_signed_by_the_commissioning_key_is_wrong_authority(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    commissioning = _Signer()
    monkeypatch.setenv(COMMISSIONING, commissioning.ed25519_b64)
    refused = _refusal(tmp_path, _sign_v2(_minimal(), commissioning))
    assert "refused at authority: wrong_authority" in refused


def test_a_document_signed_by_the_offline_token_key_is_wrong_authority(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    offline = _Signer()
    monkeypatch.setenv(OFFLINE, offline.ed25519_b64)
    refused = _refusal(tmp_path, _sign_v2(_minimal(), offline))
    assert "refused at authority: wrong_authority" in refused


def test_a_document_signed_by_the_previous_slot_is_superseded(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = _Signer()
    monkeypatch.setenv(PREVIOUS, previous.ed25519_b64)
    refused = _refusal(tmp_path, _sign_v2(_minimal(), previous))
    assert "refused at authority: superseded_signer" in refused


def test_a_signer_no_anchor_holds_is_unknown(tmp_path: Path, current: _Signer) -> None:
    refused = _refusal(tmp_path, _sign_v2(_minimal(), _Signer()))
    assert "refused at key_selection: unknown_signer" in refused


def test_a_mixed_key_set_is_refused(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = _Signer(ml_dsa=True)
    monkeypatch.setenv(PREVIOUS, previous.ed25519_b64)
    monkeypatch.setenv(
        "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64", previous.ml_dsa_b64
    )
    mixed = _Signer(ml_dsa=True)
    mixed.ed25519 = current.ed25519
    mixed.ml_dsa = previous.ml_dsa
    refused = _refusal(tmp_path, _sign_v2(_minimal(), mixed))
    assert "refused at key_selection: mixed_key_set" in refused


def test_a_changed_document_is_a_bad_signature(
    tmp_path: Path, current: _Signer
) -> None:
    signed = _sign_v2(_minimal(), current)
    signed["device"]["location"] = "Abuja"
    assert "refused at signature: bad_signature" in _refusal(tmp_path, signed)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda e: e.update(extra="x"), id="unknown-member"),
        pytest.param(lambda e: e.update(signature="ed25519:AAAA"), id="v1-signature"),
        pytest.param(
            lambda e: e.update(schema=CONFIG_SIGNATURE_SCHEMA), id="v1-schema"
        ),
        pytest.param(lambda e: e.pop("signing_keys"), id="no-signing-keys"),
        pytest.param(lambda e: e.update(signed_at_ms="1"), id="string-timestamp"),
    ],
)
def test_a_malformed_envelope_is_refused_at_form(
    tmp_path: Path, current: _Signer, mutate: Callable[[dict[str, Any]], Any]
) -> None:
    signed = _sign_v2(_minimal(), current)
    mutate(signed["config_signature"])
    assert "refused at form: malformed" in _refusal(tmp_path, signed)


def test_an_oversize_signature_component_is_refused(
    tmp_path: Path, current: _Signer
) -> None:
    signed = _sign_v2(_minimal(), current)
    oversize = base64.b64encode(b"\0" * 65).decode()
    signed["config_signature"]["signatures"] = [f"ed25519:{oversize}"]
    refused = _refusal(tmp_path, signed)
    assert "refused at signature_set: malformed_signature_set" in refused


def test_a_scalar_past_the_v2_bound_is_refused_before_anything_is_judged(
    tmp_path: Path, current: _Signer
) -> None:
    signed = _sign_v2(_minimal(), current)
    signed["config_signature"]["signatures"] = ["ml-dsa-65:" + "A" * 8_200]
    assert "longer than 8192 characters" in _refusal(tmp_path, signed)


@pytest.mark.parametrize("source", ["document", "environment"])
def test_require_signed_refuses_a_document_with_no_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    document = _minimal()
    if source == "document":
        document["security"] = {"config_signature": {"require_signed": True}}
    else:
        monkeypatch.setenv("ORI_CONFIG_REQUIRE_SIGNED", "true")
    refused = _refusal(tmp_path, document)
    assert "refused at form: malformed" in refused
    assert "no config_signature" in refused


# ── Content: the closed schema, by verdict and full path ────────────────────


@pytest.mark.parametrize(
    ("path", "value", "verdict"),
    [
        ("device.rated_capacity_amps", 400.0, "foreign_field"),
        ("actions.relay.active_high", False, "foreign_field"),
        ("device_policy.public_key_b64", "QUFBQQ==", "forbidden_content"),
        ("device_policy.public_key_env", "EVIL_KEY", "forbidden_content"),
        ("actions.offline_tokens.public_key_b64", "QUFBQQ==", "forbidden_content"),
        ("security.config_signature.trust_anchor_env", "EVIL_KEY", "forbidden_content"),
        ("evidence.authority_keys_path", "/tmp/keys.json", "forbidden_content"),
        ("gateway.tls.insecure_skip_verify", True, "malformed"),
        ("skills[0].config", {}, "malformed"),
        ("tier", "D", "malformed"),
        ("tier_d", {"condition": "x > 1"}, "malformed"),
        ("skills[0].action_tier", "D", "malformed"),
        ("gateway.tls.mystery", 1, "malformed"),
        ("gateway.enabled", "true", "malformed"),
        ("telemetry_export.batch_size", "${ORI_TEST_BATCH}", "malformed"),
        ("Device", {"id": "other"}, "malformed"),
    ],
)
def test_a_signed_document_is_refused_by_content_never_as_a_bad_signature(
    tmp_path: Path, current: _Signer, path: str, value: Any, verdict: str
) -> None:
    document = _minimal()
    document["skills"] = [{"name": "energy-anomaly-detector"}]
    node: Any = document
    *parents, leaf = path.replace("[0]", ".0").split(".")
    for part in parents:
        node = node[int(part)] if part.isdigit() else node.setdefault(part, {})
    node[leaf] = value
    refused = _refusal(tmp_path, _sign_v2(document, current))
    assert f"{path}: {verdict}" in refused
    assert "bad_signature" not in refused


def test_another_marker_is_malformed(tmp_path: Path) -> None:
    document = _minimal()
    document["schema"] = "ori.runtime-config.v3"
    assert "schema: malformed" in _refusal(tmp_path, document)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "schema: ori.runtime-config.v2\ndevice: {id: a, name: b, location: c, "
            "inventory_generation: 1}\ndevice: {id: z}\n",
            id="duplicate",
        ),
        pytest.param(
            "schema: ori.runtime-config.v2\nbase: &b {id: a}\n"
            "device: {<<: *b, name: b, location: c, inventory_generation: 1}\n",
            id="alias-merge",
        ),
        pytest.param(
            "schema: ori.runtime-config.v2\n"
            "device: {<<: {id: a}, id: b, name: b, location: c, inventory_generation: 1}\n",
            id="merge-repeat",
        ),
    ],
)
def test_a_repeated_or_merged_key_is_refused(tmp_path: Path, text: str) -> None:
    refused = _refusal(tmp_path, text)
    assert "ori.yaml" in refused


# ── Anchors: fixed locations only, the whole set judged first ───────────────


def test_a_key_the_document_names_never_verifies_it(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A legacy document naming its own anchor variable is verified against the
    fixed one, so its own key signs nothing the device accepts."""
    attacker = _Signer()
    monkeypatch.setenv("EVIL_KEY", attacker.ed25519_b64)
    legacy = {
        "device": {"id": "edge-1", "name": "Bench", "location": "Lagos"},
        "security": {
            "config_signature": {"require_signed": True, "trust_anchor_env": "EVIL_KEY"}
        },
    }
    refused = _refusal(tmp_path, _sign_legacy(legacy, attacker))
    assert "refused at signature: bad_signature" in refused


def test_an_attacker_key_in_a_document_is_never_the_entitlement_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commercial = _Signer()
    monkeypatch.setenv(COMMERCIAL, commercial.ed25519_b64)
    legacy = {
        "device": {"id": "edge-1", "name": "Bench", "location": "Lagos"},
        "device_policy": {
            "enabled": True,
            "url": "https://policy.example",
            "auth_token": "token",
            "public_key_b64": _Signer().ed25519_b64,
        },
    }
    config = Config.load(_write(tmp_path, legacy))
    assert config.device_policy["public_key_b64"] == commercial.ed25519_b64


def test_an_anchor_collision_refuses_every_document(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(COMMISSIONING, current.ed25519_b64)
    refused = _refusal(tmp_path, {"device": {"id": "a", "name": "b", "location": "c"}})
    assert "anchor_collision" in refused


def test_an_offline_token_key_another_anchor_holds_refuses_every_document(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(OFFLINE, current.ed25519_b64)
    refused = _refusal(tmp_path, _sign_v2(_minimal(), current))
    assert "anchor_collision" in refused


def test_a_malformed_override_refuses_the_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_ENV", "not a name")
    assert "must name an environment variable" in _refusal(tmp_path, _minimal())


# ── Legacy documents: v1's rules against the current anchor, then derived ───


_LEGACY = {
    "device": {
        "id": "edge-legacy-1",
        "name": "Bench",
        "location": "Lagos",
        "rated_capacity_amps": 30.0,
    },
    "skills": [{"name": "energy-anomaly-detector", "config": {"owner_name": "x"}}],
    "device_policy": {"public_key_b64": "QUFBQQ=="},
    "actions": {"relay": {"enabled": False, "active_high": False}},
    "security": {"config_signature": {"require_signed": True}},
}


def test_a_legacy_document_is_derived_with_its_identity_and_drops_reported(
    tmp_path: Path, current: _Signer, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="ori.config"):
        config = Config.load(_write(tmp_path, _sign_legacy(_LEGACY, current)))
    assert config.device.id == "edge-legacy-1"
    assert config.security["config_signature"]["verified"] is True
    assert "legacy_accepted" in caplog.text
    for dropped in (
        "device.rated_capacity_amps dropped (foreign_field)",
        "device_policy.public_key_b64 dropped (forbidden_content)",
        "actions.relay.active_high dropped (foreign_field)",
        "skills[0].config dropped with skills[0].config.owner_name",
    ):
        assert dropped in caplog.text
    assert "rated_capacity_amps" not in config.raw["device"]
    assert "inventory_generation" not in config.raw["device"]
    assert config.skills[0].config == {}


def test_a_legacy_document_signed_by_the_previous_slot_is_a_bad_signature(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = _Signer()
    monkeypatch.setenv(PREVIOUS, previous.ed25519_b64)
    refused = _refusal(tmp_path, _sign_legacy(_LEGACY, previous))
    assert "refused at signature: bad_signature" in refused


def test_a_legacy_document_keeps_v1_s_scalar_bound(tmp_path: Path) -> None:
    legacy = {"device": {"id": "a", "name": "b" * 5_000, "location": "c"}}
    assert "longer than 4096 characters" in _refusal(tmp_path, legacy)


def test_a_legacy_envelope_under_a_policy_requiring_ml_dsa_is_refused_first(
    tmp_path: Path, current: _Signer, monkeypatch: pytest.MonkeyPatch
) -> None:
    s3 = Policy(
        2, frozenset({"ed25519", "ml-dsa-65"}), frozenset({"ed25519", "ml-dsa-65"})
    )
    monkeypatch.setattr(_provisioning, "RUNTIME_CONFIG_POLICY", s3)
    refused = _refusal(tmp_path, _sign_legacy(_LEGACY, current))
    assert "refused at signature_set: missing_required_component" in refused


# ── The installer path ───────────────────────────────────────────────────────


def test_the_installer_installs_a_v2_document_and_refuses_a_hostile_one(
    tmp_path: Path, current: _Signer
) -> None:
    good = _write(tmp_path, _sign_v2(_minimal(), current), "good.yaml")
    result = install_signed_config(source=good, destination=tmp_path / "ori.yaml")
    assert result.device_id == "edge-1"
    assert result.signer_id == "product-provisioning-test"

    hostile = _minimal(rated_capacity_amps=400.0)
    source = _write(tmp_path, _sign_v2(hostile, current), "hostile.yaml")
    with pytest.raises(ConfigInstallError, match="device.rated_capacity_amps"):
        install_signed_config(source=source, destination=tmp_path / "other.yaml")
    assert not (tmp_path / "other.yaml").exists()


def test_the_installed_identity_is_read_from_an_s2_document(
    tmp_path: Path, current: _Signer
) -> None:
    from ori.installer import identity
    from ori.installer.linux import InstallLayout

    layout = InstallLayout.resolve(tmp_path / "root")
    layout.data.mkdir(parents=True)
    signed = _sign_v2(_minimal(), current, components=("ed25519", "ml-dsa-65"))
    _write(layout.data, signed)
    installed = identity.read_installed(layout)
    assert installed is not None and installed.device_id == "edge-1"


# ── The vendored corpora through the entry point ────────────────────────────


def test_the_shipped_schema_is_the_vendored_declaration() -> None:
    vendored = VECTORS / "runtime_config" / "schema.json"
    assert SHIPPED_SCHEMA_PATH.read_bytes() == vendored.read_bytes()


_DOCUMENTS = json.loads((VECTORS / "runtime_config" / "documents.json").read_text())


_CORPUS_ENVIRONMENT = {
    "TWILIO_ACCOUNT_SID": "sid",
    "TWILIO_AUTH_TOKEN": "token",
    "TWILIO_WHATSAPP_FROM": "whatsapp:+14155238886",
    "OWNER_WHATSAPP_NUMBER": "whatsapp:+2340000000000",
    "OWNER_PHONE_NUMBER": "+2340000000000",
    "AT_API_KEY": "key",
    "AT_USERNAME": "user",
    "AT_SENDER_ID": "ORI",
    "ORI_DEVICE_POLICY_TOKEN": "token",
    "ORI_SMS_WEBHOOK_TOKEN": "token",
    "ORI_SMS_WEBHOOK_HMAC_SECRET": "secret",
}


@pytest.mark.parametrize("case", _DOCUMENTS["cases"], ids=lambda c: c["name"])
def test_each_document_case_through_config_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    current: _Signer,
    case: dict[str, Any],
) -> None:
    """Each case signed for real, except one whose defect is its envelope."""
    for name, value in _CORPUS_ENVIRONMENT.items():
        monkeypatch.setenv(name, value)
    document = case.get("document", case.get("document_text"))
    if "non_finite" in json.dumps(document):
        pytest.skip("a non-finite number has no YAML spelling the corpus fixes")
    must_name = case.get("must_name", [])
    envelope_case = any(str(n).startswith("config_signature") for n in must_name)
    if isinstance(document, dict) and "schema" in document and not envelope_case:
        document = _sign_v2(document, current)
    expect = case["expect"]
    if expect in ("accepted", "legacy_document"):
        Config.load(_write(tmp_path, document))
        return
    refused = _refusal(tmp_path, document)
    assert "bad_signature" not in refused
    if envelope_case:
        assert "refused at form: malformed" in refused
        return
    assert f": {expect.split(':', 1)[1]}:" in refused
    for named in must_name:
        assert str(named) in refused


_SIGNING = json.loads(
    (
        VECTORS / "runtime_config_signing_v2" / "signature-set-vectors-v2.json"
    ).read_text()
)
_SLOTS = {
    "provisioning_current": ("provisioning", False),
    "provisioning_previous": ("provisioning", True),
    "commissioning_current": ("commissioning", False),
    "commissioning_previous": ("commissioning", True),
    "commercial": ("entitlement", False),
}


@pytest.mark.parametrize(
    "case",
    [c for c in _SIGNING["cases"] if not c["retained"]],
    ids=lambda c: c["name"],
)
def test_each_arriving_signing_case_through_config_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]
) -> None:
    """The corpus's keys are published, so its anchor set is built in-process."""
    anchors = {
        slot: Anchor(
            anchor_class=_SLOTS[slot][0],  # type: ignore[arg-type]
            previous=_SLOTS[slot][1],
            keys={k: base64.b64decode(v) for k, v in configured["keys"].items()},
        )
        for slot, configured in _SIGNING["anchor_configurations"][
            case["anchors"]
        ].items()
    }
    policy = case["policy"]
    monkeypatch.setattr(_provisioning, "load_config_anchors", lambda: anchors)
    monkeypatch.setattr(
        _provisioning,
        "RUNTIME_CONFIG_POLICY",
        Policy(
            policy["generation"],
            frozenset(policy["accepted"]),
            frozenset(policy["required"]),
        ),
    )
    document = {**case["config"], "config_signature": case["config_signature"]}
    path = _write(tmp_path, document)
    expected = case["expected"]
    if expected["result"] == "accepted":
        assert Config.load(path).security["config_signature"]["verified"] is True
        return
    refused = _refusal(tmp_path, document)
    assert f"refused at {expected['stage']}: {expected['reason']}" in refused


def test_the_kept_policy_is_step_s1_and_declared_to_the_installer() -> None:
    from ori.security.release_signature import operating_policies

    policy = config_signature_v2.RUNTIME_CONFIG_POLICY
    assert policy == Policy(
        1, frozenset({"ed25519", "ml-dsa-65"}), frozenset({"ed25519"})
    )
    assert operating_policies()[config_signature_v2.PURPOSE] == policy


def test_the_posture_reader_reads_an_s2_document(
    tmp_path: Path, current: _Signer
) -> None:
    """Every reader of the file picks its limits by marker, as the loader does."""
    from ori.config._posture import hardened_posture_declared

    signed = _sign_v2(_minimal(), current, components=("ed25519", "ml-dsa-65"))
    assert hardened_posture_declared(_write(tmp_path, signed)) is False


def test_nothing_of_the_document_is_judged_before_its_envelope_passes(
    tmp_path: Path, current: _Signer
) -> None:
    """A stranger's document is refused as a stranger's, whatever it carries."""
    document = _minimal(rated_capacity_amps=400.0)
    refused = _refusal(tmp_path, _sign_v2(document, _Signer()))
    assert "refused at key_selection: unknown_signer" in refused
    assert "foreign_field" not in refused


def test_each_section_parser_reads_its_key_from_the_environment_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Behind migration's drop and v2's refusal, each parser is a boundary too."""
    from ori.config._actions import parse_actions
    from ori.config._device_policy import parse_device_policy

    document_key = _Signer().ed25519_b64
    policy = {"enabled": False, "public_key_b64": document_key}
    offline = {"offline_tokens": {"enabled": True, "public_key_b64": document_key}}
    assert parse_device_policy(policy)["public_key_b64"] == ""
    with pytest.raises(ConfigValidationError, match=OFFLINE):
        parse_actions(offline)
    commercial, offline_key = _Signer().ed25519_b64, _Signer().ed25519_b64
    monkeypatch.setenv(COMMERCIAL, commercial)
    monkeypatch.setenv(OFFLINE, offline_key)
    assert parse_device_policy(policy)["public_key_b64"] == commercial
    assert parse_actions(offline).offline_tokens["public_key_b64"] == offline_key


@pytest.mark.parametrize(
    ("key", "refusal"),
    [
        (PUBLISHED_TEST_KEYS_B64[0], "published test material"),
        ("b2ZmbGluZQ==", "does not hold a 32-byte Ed25519 public key"),
        ("not base64!", "is not base64"),
        (base64.b64encode(bytes(32)).decode("ascii"), "is refused (small_order)"),
    ],
)
@pytest.mark.parametrize("enabled", [True, False])
def test_a_refused_offline_token_key_refuses_the_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    key: str,
    refusal: str,
    enabled: bool,
) -> None:
    """A published seed would let anyone with a clone approve a Tier C action."""
    monkeypatch.setenv(OFFLINE, key)
    document = _minimal()
    document["actions"] = {"offline_tokens": {"enabled": enabled}}
    refused = _refusal(tmp_path, document)
    assert "the anchor set is refused" in refused
    assert OFFLINE in refused and refusal in refused


def test_a_placeholder_is_validated_before_it_is_expanded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The environment never supplies a value the schema would have refused."""
    monkeypatch.setenv("ORI_PROF", "development")
    refused = _refusal(tmp_path, _minimal(deployment_profile="${ORI_PROF}"))
    assert "device.deployment_profile" in refused


def test_a_legacy_document_canonical_json_cannot_hold_is_a_bad_signature(
    tmp_path: Path, current: _Signer
) -> None:
    """A YAML date has no canonical JSON form; v1 judges that as the signature's."""
    signed = _sign_legacy(_LEGACY, current)
    signed["note"] = datetime.date(2026, 1, 1)
    refused = _refusal(tmp_path, signed)
    assert "refused at signature: bad_signature" in refused


@pytest.mark.parametrize(
    "value", ["2026-01-01", "!!binary aGVsbG8=", "!!set {a: null}"]
)
def test_a_v2_document_canonical_json_cannot_hold_is_a_bad_signature(
    tmp_path: Path, current: _Signer, value: str
) -> None:
    """Its `config` digest has no spelling either; the envelope names the verdict."""
    text = yaml.safe_dump(_sign_v2(_minimal(), current)) + f"note: {value}\n"
    refused = _refusal(tmp_path, text)
    assert "refused at signature: bad_signature" in refused


def test_the_recorded_anchor_location_is_never_the_document_s(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ori.config._security import parse_security

    named = {"config_signature": {"trust_anchor_env": "EVIL_KEY"}}
    assert parse_security(named)["config_signature"]["trust_anchor_env"] == CURRENT
    monkeypatch.setenv("ORI_CONFIG_TRUST_ANCHOR_ENV", "HOST_KEY")
    assert parse_security(named)["config_signature"]["trust_anchor_env"] == "HOST_KEY"


_ORI_CLOUD = Path(__file__).parent / "fixtures" / "ori_cloud_runtime_config_v2"


@pytest.mark.parametrize("name", ["s1-ed25519", "s2-ed25519-ml-dsa-65"])
def test_a_document_ori_cloud_issues_loads_only_from_the_installed_location(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """The issuer's own output, signed with published keys admitted in-process.

    A production document names `/opt/ori/data` as its encrypted prefix, and the
    state store sits beside the configuration. Loaded from anywhere else, the
    signature verifies and posture refuses the store's location; with the store
    where a system install puts it, the same bytes load. A changed byte is
    refused at the signature, before any content is read.
    """
    keys = json.loads((_ORI_CLOUD / f"{name}.public-keys.json").read_text())
    anchors = {
        "provisioning_current": Anchor(
            anchor_class="provisioning",
            previous=False,
            keys={k: base64.b64decode(v) for k, v in keys.items()},
        )
    }
    monkeypatch.setattr(_provisioning, "load_config_anchors", lambda: anchors)
    for variable in (
        "ORI_MQTT_USERNAME",
        "ORI_MQTT_PASSWORD",
        "ORI_ENERGY_DEVICE_API_KEY",
    ):
        monkeypatch.setenv(variable, "interop")
    text = (_ORI_CLOUD / f"{name}.ori.yaml").read_text(encoding="utf-8")
    refused = _refusal(tmp_path, text)
    assert "production posture requires the state store to live under one of" in (
        refused
    )
    assert text.count("name: Shop\n") == 1
    refused = _refusal(tmp_path, text.replace("name: Shop\n", "name: Shoq\n"))
    assert "refused at signature: bad_signature" in refused

    installed = "/opt/ori/data/ori_state.db"
    for module in (_config_module, _database_module):
        monkeypatch.setattr(module, "resolve_database_path", lambda *_: installed)
    config = Config.load(_write(tmp_path, text))
    assert config.database_path == installed
    assert config.device.deployment_profile == "production"


def _gsm_receive_document() -> dict[str, Any]:
    cases = _DOCUMENTS["cases"] if isinstance(_DOCUMENTS, dict) else _DOCUMENTS
    case = next(c for c in cases if c["name"] == "gsm_receive_representable")
    return copy.deepcopy(case["document"])


@pytest.mark.parametrize(
    ("change", "value"),
    [("enabled", False), ("port", ""), ("port", None)],
    ids=["modem_disabled", "port_empty", "port_absent"],
)
def test_gsm_receive_without_an_enabled_modem_and_port_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    current: _Signer,
    change: str,
    value: Any,
) -> None:
    """runtime-config/v2 states the conditions in prose; the loader enforces them."""
    for name, env_value in _CORPUS_ENVIRONMENT.items():
        monkeypatch.setenv(name, env_value)
    document = _gsm_receive_document()
    gsm = document["actions"]["sms"]["gsm"]
    if value is None:
        del gsm[change]
    else:
        gsm[change] = value
    refused = _refusal(tmp_path, _sign_v2(document, current))
    assert "actions.sms.gsm.receive=true requires" in refused


def test_gsm_receive_false_needs_no_modem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, current: _Signer
) -> None:
    for name, env_value in _CORPUS_ENVIRONMENT.items():
        monkeypatch.setenv(name, env_value)
    document = _gsm_receive_document()
    gsm = document["actions"]["sms"]["gsm"]
    gsm["receive"] = False
    gsm["enabled"] = False
    Config.load(_write(tmp_path, _sign_v2(document, current)))
