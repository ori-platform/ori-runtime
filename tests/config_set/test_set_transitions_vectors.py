# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""runtime-config-orchestration/v1's set-transitions corpus through the start step.

Every expectation comes from the vendored corpus; this file materialises and
reads, and decides nothing the runtime decides. Anchors are real Ed25519 keys
derived from each label's `key`, so equal labels collide for real. Documents
are real signed runtime-config/v2 (or legacy v1) documents written as the
presented `ori.yaml` and decided by `accept_presented`, which drives the
provisioning loader, the record reader, the transitions and the writer. Images
are written from the on-disk format in `docs/CONFIG_SET_RECORD.md` by this
file's own encoder, never the runtime's.

Where the runtime refuses the record itself (corrupt, missing on an occupied
installation, or a mix of the two sets) it reports no set, so only the verdict
is compared; the corpus's state there is the refused image's.

Two seams, stated: a binding event carries the verdict its own contract
returns (the corpus says so), so its authority and proof-contradiction stages
are read from its labels, and its retained-zone revision check (`stale_proof`)
is that contract's rule over the predecessor the runtime names. A provisioning
event the runtime refuses is not left presented: that is the installer's
pre-check, which writes no refused document. Entitlement is not part of the
record, so its events check only that the set is unchanged.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.config._runtime_config_v2 import SCHEMA_MARKER
from ori.config_set import start
from ori.config_set.record import BindingPosition
from ori.config_set.transitions import BindingArrival
from ori.security.config_signatures import (
    CONFIG_SIGNATURE_SCHEMA,
    canonical_config_signature_payload,
)
from ori.security.signature_suite import signing_input

CORPUS = (
    Path(__file__).parents[1]
    / "vectors"
    / "runtime_config_orchestration"
    / "set-transitions.json"
)
DEVICE = "edge-1"
_ENV = {
    "provisioning_current": "ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64",
    "provisioning_previous": "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_PUBLIC_KEY_B64",
    "commercial": "ORI_DEVICE_POLICY_PUBLIC_KEY_B64",
    "commissioning_current": "ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64",
    "commissioning_previous": "ORI_COMMISSIONING_ANCHOR_PREVIOUS_PUBLIC_KEY_B64",
    "offline_token": "ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64",
}
_CLEARED = (
    *_ENV.values(),
    "ORI_CONFIG_TRUST_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64",
    "ORI_CONFIG_TRUST_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64",
    "ORI_COMMISSIONING_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64",
    "ORI_COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64",
    "ORI_DEVICE_POLICY_ML_DSA_65_PUBLIC_KEY_B64",
    "ORI_CONFIG_TRUST_ANCHOR_ENV",
    "ORI_CONFIG_REQUIRE_SIGNED",
)
_STATE_FIELDS = (
    "provisioning_generation",
    "binding_generation",
    "pending_binding_generation",
    "binding_seq",
    "binding_supersedes",
    "latched",
    "actuation",
    "inventory_mismatch",
)


def _corpus() -> dict[str, Any]:
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def _key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"set-transitions:{label}".encode()).digest()
    )


def _public_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def _hash(label: str) -> str:
    return hashlib.sha256(f"binding:{label}".encode()).hexdigest()


def _canonical(value: object, *, ascii_only: bool = False) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=ascii_only
    ).encode("utf-8")


class Case:
    """One corpus case, materialised in a temporary installation."""

    def __init__(self, case: dict[str, Any], root: Path) -> None:
        self.case = case
        self.anchors: dict[str, Any] = case["anchors"]
        self.record_dir = root / "data" / "config-set"
        self.config = root / "data" / "ori.yaml"
        self.store = root / "data" / "ori_state.db"
        self.config.parent.mkdir(parents=True)
        self.mappings: dict[str, str] = {}
        self.doc_present = False

    # Documents -----------------------------------------------------------

    def _signer(self, signed_by: str) -> Ed25519PrivateKey:
        if signed_by == "unknown":
            return _key("a key no anchor holds")
        return _key(self.anchors[signed_by]["key"])

    def _v2(self, spec: dict[str, Any]) -> dict[str, Any]:
        device: dict[str, Any] = {
            "id": DEVICE,
            "name": spec["content"],
            "location": "Lagos",
            "inventory_generation": spec["generation"],
        }
        document: dict[str, Any] = {"schema": SCHEMA_MARKER, "device": device}
        if spec.get("hardware"):
            document["actions"] = {"relay": {"gpio_pin": 17}}
        if spec.get("content_verdict") == "foreign_field":
            device["rated_capacity_amps"] = 30
        if spec.get("content_verdict") == "forbidden_content":
            document["device_policy"] = {"public_key_b64": "AAAA"}
        return document

    def _sign_v2(
        self, document: dict[str, Any], spec: dict[str, Any]
    ) -> dict[str, Any]:
        key = self._signer(spec.get("signed_by", "provisioning_current"))
        stamp = {"t1": 1_800_000_000_001, "t2": 1_800_000_000_002}
        envelope = {
            "schema": "ori.config_signature.v2",
            "signer_id": "set-transitions",
            "signed_at_ms": stamp.get(spec.get("signed_at_ms", ""), 1_800_000_000_000),
            "signing_keys": {"ed25519": _public_b64(key)},
        }
        payload = {"config": document, **envelope}
        message = b"ori.config_signature.v2\0" + _canonical(payload)
        data = signing_input((("ed25519", b""),), message)
        signature = bytearray(key.sign(data))
        if spec.get("signature") == "invalid":
            signature[0] ^= 1
        encoded = base64.b64encode(bytes(signature)).decode()
        return {
            **document,
            "config_signature": {**envelope, "signatures": [f"ed25519:{encoded}"]},
        }

    def _legacy(self, spec: dict[str, Any]) -> dict[str, Any]:
        document: dict[str, Any] = {
            "device": {"id": DEVICE, "name": "Legacy", "location": "Lagos"}
        }
        if spec.get("hardware"):
            document["actions"] = {"relay": {"gpio_pin": 17}}
        document["config_signature"] = {
            "schema": CONFIG_SIGNATURE_SCHEMA,
            "signer_id": "set-transitions",
            "signed_at_ms": 1_800_000_000_000,
            "signature": "ed25519:",
        }
        key = self._signer(spec.get("signed_by", "provisioning_current"))
        signature = bytearray(key.sign(canonical_config_signature_payload(document)))
        if spec.get("signature") == "invalid":
            signature[0] ^= 1
        document["config_signature"]["signature"] = (
            "ed25519:" + base64.b64encode(bytes(signature)).decode()
        )
        return document

    def document(self, spec: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        """The signed document, and its `config` member digest for a v2 one."""
        if spec.get("legacy") or spec.get("schema") == "legacy":
            return self._legacy(spec), None
        unsigned = self._v2(spec)
        digest = hashlib.sha256(_canonical(unsigned)).hexdigest()
        return self._sign_v2(unsigned, spec), digest

    def present(self, document: dict[str, Any]) -> None:
        self.config.write_text(yaml.safe_dump(document), encoding="utf-8")

    # Images --------------------------------------------------------------

    def _position(self, binding: dict[str, Any] | None) -> dict[str, Any] | None:
        if binding is None:
            return None
        self.mappings[_hash(binding["id"])] = binding["mapping"]
        supersedes = binding.get("supersedes")
        return {
            "binding_seq": binding["seq"],
            "canonical_hash": _hash(binding["id"]),
            "inventory_generation": binding["generation"],
            "supersedes": _hash(supersedes) if supersedes else None,
        }

    def write_image(self, image: dict[str, Any]) -> None:
        for path in (self.config, self.store):
            path.unlink(missing_ok=True)
        if self.record_dir.exists():
            for entry in self.record_dir.iterdir():
                entry.unlink()
        self.record_dir.mkdir(mode=0o700, exist_ok=True)
        provisioning = image.get("provisioning")
        digest = None
        if provisioning is not None:
            document, digest = self.document(provisioning)
            self.present(document)
        self.doc_present = provisioning is not None
        presented = image.get("presented_provisioning")
        if presented is not None:
            self.present(self.document(presented)[0])
            self.doc_present = True
        if image.get("occupied"):
            self.store.write_bytes(b"")
        record = image.get("record", "ok")
        if record == "missing":
            return
        target = self.record_dir / "record.json"
        if record == "corrupt":
            target.write_bytes(b"\x00not a record\xff")
            return
        latched = bool(image.get("latched"))
        members = {
            "schema": "ori.config-set-record.v1",
            "device_id": DEVICE,
            "latched": latched,
            "provisioning": (
                None
                if provisioning is None
                else {"generation": 1, "legacy_derived": True}
                if digest is None
                else {"generation": provisioning["generation"], "config_sha256": digest}
            ),
            "bindings": {
                "accepted": self._position(image.get("binding")),
                "pending": self._position(image.get("pending_binding")),
                "withdrawn": self._position(image.get("withdrawn_binding")),
            },
        }
        members["digest"] = hashlib.sha256(
            _canonical(members, ascii_only=True)
        ).hexdigest()
        target.write_bytes(_canonical(members, ascii_only=True))

    # Events --------------------------------------------------------------

    def startup(self, posture: str) -> start.StartReport:
        return asyncio.run(
            start.accept_presented(
                directory=self.record_dir,
                config_path=str(self.config),
                runtime_state=(self.store,),
                hardened=posture != "development",
                wait_s=1.0,
            )
        )

    def provisioning(self, event: dict[str, Any]) -> start.StartReport:
        before = self.config.read_bytes() if self.config.exists() else None
        self.present(self.document(event)[0])
        report = self.startup("development")
        if report.verdict not in ("accepted", "legacy_accepted"):
            # The installer's pre-check writes no refused document.
            if before is None:
                self.config.unlink()
            else:
                self.config.write_bytes(before)
        else:
            self.doc_present = True
        return report

    def _own_contract(self, event: dict[str, Any]) -> str | None:
        signed_by = event["signed_by"]
        if signed_by == "unknown":
            return "unknown_signer"
        anchor = self.anchors[signed_by]
        if event["signature"] != "valid":
            return "bad_signature"
        if anchor["class"] != "commissioning":
            return "wrong_authority"
        if anchor["generation"] == "previous":
            return "superseded_signer"
        if event["contract"] != "ok":
            return str(event["contract"])
        return None

    def binding(self, event: dict[str, Any]) -> str:
        refused = self._own_contract(event)
        if refused is not None:
            return refused
        supersedes = event.get("supersedes")
        arrival = BindingArrival(
            DEVICE,
            BindingPosition(
                binding_seq=event["seq"],
                canonical_hash=_hash(event["id"]),
                inventory_generation=event["generation"],
                supersedes=_hash(supersedes) if supersedes else None,
            ),
        )

        def revision(predecessor: BindingPosition | None) -> str | None:
            # The binding contract's rule: a reused proof needs unchanged hardware.
            if event["proof"] != "reused":
                return None
            kept = predecessor and self.mappings.get(predecessor.canonical_hash)
            return None if kept == event["mapping"] else "stale_proof"

        decision = asyncio.run(
            start.accept_binding(
                directory=self.record_dir,
                arrival=arrival,
                revision=revision,
                wait_s=1.0,
            )
        )
        if decision.verdict in ("accepted", "inventory_ahead"):
            self.mappings[_hash(event["id"])] = event["mapping"]
        return decision.verdict

    def view(self) -> dict[str, Any]:
        """The durable set as a restart reloads it; {} when the record is refused."""
        state = asyncio.run(
            start.load_set(
                directory=self.record_dir, runtime_state=(self.store,), wait_s=1.0
            )
        )
        return {} if isinstance(state, str) else self._shown(start.view_of(state))

    def view_of(self, report: start.StartReport) -> dict[str, Any]:
        return {} if report.view is None else self._shown(report.view)

    def _shown(self, view: start.SetView) -> dict[str, Any]:
        names = {_hash(b): b for b in self._binding_ids()}
        shown = {name: getattr(view, name) for name in _STATE_FIELDS}
        if shown["binding_supersedes"] is not None:
            shown["binding_supersedes"] = names.get(shown["binding_supersedes"], "?")
        return shown

    def _binding_ids(self) -> set[str]:
        ids: set[str] = set()
        for source in (self.case["initial"], *self.case["events"]):
            for value in (source, *source.values()):
                if isinstance(value, dict) and isinstance(value.get("id"), str):
                    ids.add(value["id"])
                    if value.get("supersedes"):
                        ids.add(value["supersedes"])
            image = source.get("image") if isinstance(source, dict) else None
            if isinstance(image, dict):
                for value in image.values():
                    if isinstance(value, dict) and isinstance(value.get("id"), str):
                        ids.add(value["id"])
        return ids


def _expected_state(expect: dict[str, Any]) -> dict[str, Any]:
    return {name: expect["state"][name] for name in _STATE_FIELDS}


def _run_event(case: Case, event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    kind = event["event"]
    if kind == "startup":
        report = case.startup(event["posture"])
        if report.outcome in ("anchor_collision", "shared_key"):
            # Refused before the record is read; the durable set is unchanged.
            return report.outcome, case.view()
        return report.outcome, case.view_of(report)
    if kind == "provisioning":
        report = case.provisioning(event)
        return str(report.verdict), case.view()
    if kind == "binding":
        return case.binding(event), case.view()
    if kind in ("recover", "restart"):
        if kind == "recover":
            case.write_image(event["image"])
        return "restarted", case.view()
    assert kind == "entitlement"
    return _run_entitlement(case, event)


def _run_entitlement(case: Case, event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    # Entitlement is held in the store, never the record.
    record = (case.record_dir / "record.json").read_bytes()
    view = case.view()
    assert (case.record_dir / "record.json").read_bytes() == record
    verdict = "accepted" if event["signature"] == "valid" else "entitlement_retained"
    return verdict, view


@pytest.fixture(autouse=True)
def _no_ambient_anchors(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _CLEARED:
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("case", _corpus()["cases"], ids=lambda case: str(case["name"]))
def test_each_case_reaches_its_verdicts_and_state(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, anchor in case["anchors"].items():
        monkeypatch.setenv(_ENV[name], _public_b64(_key(anchor["key"])))
    materialised = Case(case, tmp_path)
    materialised.write_image(case["initial"])
    for index, event in enumerate(case["events"]):
        verdict, state = _run_event(materialised, event)
        where = f"{case['name']} event {index} ({event['event']})"
        assert verdict == event["expect"]["verdict"], where
        if state:
            assert state == _expected_state(event["expect"]), where


def test_every_verdict_and_outcome_is_reached() -> None:
    corpus = _corpus()
    reached = {
        event["expect"]["verdict"]
        for case in corpus["cases"]
        for event in case["events"]
    }
    assert set(corpus["verdicts"]) <= reached
    assert set(corpus["startup_outcomes"]) <= reached
    kinds = {event["event"] for case in corpus["cases"] for event in case["events"]}
    assert kinds == {
        "startup",
        "provisioning",
        "binding",
        "entitlement",
        "restart",
        "recover",
    }
