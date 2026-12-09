# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""firmware-commands/v3 at step S1: the runtime's signature sets.

The corpus is ori-specs' own, vendored under tests/vectors/firmware_commands.
The runtime is a signer here, never the verifier: its S1 messages reproduce the
corpus byte for byte through the real signers, it never produces an S2 or S3
message or a refused one, and it signs in v3's form only for a device whose
accepted manifest declares ``firmware-commands/v3``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.gateway.firmware_commands import FirmwareCommandService
from ori.security.firmware import signature_sets
from ori.security.firmware.commands import (
    FirmwareCommandError,
    FirmwareCommandSigner,
    build_command_bytes,
    build_provisioning_approval_v2_bytes,
)
from ori.security.firmware.ingest import FirmwareTelemetryGate
from ori.security.firmware.liveness import (
    FirmwareLivenessError,
    FirmwareLivenessSigner,
    FirmwareLivenessSupervisor,
)
from ori.security.firmware.signing_domains import (
    RUNTIME_KEY_DOMAINS_V3,
    RUNTIME_KEY_DOMAINS_VALUE,
)
from ori.state.store import StateStore
from tests.firmware.declaring import declaring_message
from tests.firmware.test_command_egress import PROVISIONER_SEED
from tests.firmware.test_commands import (
    MANIFEST_CASES,
    RUNTIME_SEED,
    TELEMETRY_VECTORS,
    _confirm_active,
)
from tests.firmware.test_signing_domains import _bare_message

_PATH = (
    Path(__file__).parent.parent
    / "vectors"
    / "firmware_commands"
    / "signature-set-vectors-v3.json"
)
CORPUS = json.loads(_PATH.read_text())
# firmware-commands/v3, Golden Vectors.
CORPUS_SHA256 = "9164c5345750204ee692525e0604dddfd07bf08f3747fe1d3b87271f9ade27e9"
ACCEPTED = {case["name"]: case for case in CORPUS["cases"]}
REFUSED = {case["name"]: case for case in CORPUS["reject_cases"]}
S1_CASES = sorted(
    n for n, c in ACCEPTED.items() if n.startswith("s1_") and "dual" not in n
)
LATER_CASES = sorted(n for n in ACCEPTED if n not in S1_CASES)

# Transcribed from the contract, not imported from the runtime.
DOMAINS = {
    "firmware_command": b"ori.firmware_command.v3",
    "firmware_liveness": b"ori.firmware_liveness.v3",
    "firmware_provisioning_approval": b"ori.firmware_provisioning_approval.v3",
}
MEMBER = {
    "firmware_command": "command",
    "firmware_liveness": "liveness",
    "firmware_provisioning_approval": "approval",
}
LIMIT = 12_288

SEALED = MANIFEST_CASES["manifest_full_sealed"]["input"]
DEVICE = SEALED["device_id"]


def _seed(label: str) -> bytes:
    return hashlib.sha256(
        b"ori.firmware_commands.v3.vectors\x00" + label.encode()
    ).digest()


RUNTIME_V3_SEED = _seed("runtime/ed25519")
AUTHORITY_V3_SEED = _seed("authority/ed25519")


def _public_b64(seed: bytes) -> str:
    raw = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return base64.b64encode(raw).decode("ascii")


def _object(message: bytes, member: str) -> bytes:
    """The object bytes as transmitted, cut from the fixed grammar."""
    head = b'{"' + member.encode() + b'":'
    assert message.startswith(head)
    return message[len(head) : message.rindex(b',"signatures":')]


def _check_s1_message(message: bytes, purpose: str, public_b64: str) -> bytes:
    """An independent reading of one S1 message: grammar, size, and signature."""
    member = MEMBER[purpose]
    assert len(message) <= LIMIT
    match = re.fullmatch(
        rb'\{"'
        + member.encode()
        + rb'":(\{.*\}),"signatures":\["ed25519:([A-Za-z0-9+/]{86}==)"\]\}',
        message,
    )
    assert match is not None, message
    obj, sig_b64 = match.group(1), match.group(2)
    signing_input = (
        b"ori.signature_suite.v1\x00ed25519\x00" + DOMAINS[purpose] + b"\x00" + obj
    )
    Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64)).verify(
        base64.b64decode(sig_b64), signing_input
    )
    return obj


def _sign_as_runtime(purpose: str, obj: bytes) -> bytes:
    """What this release's signers produce for ``obj``, through their own entry points."""
    if purpose == "firmware_command":
        return FirmwareCommandSigner(None, RUNTIME_V3_SEED).sign_command_set_bytes(obj)
    if purpose == "firmware_liveness":
        signer = FirmwareLivenessSigner(
            None, RUNTIME_V3_SEED, supervisor=FirmwareLivenessSupervisor()
        )
        return signer.sign_liveness_set_bytes(obj)
    approval = json.loads(obj)
    return build_provisioning_approval_v2_bytes(
        capability_hash=approval["capability_hash"],
        device_id=approval["device_id"],
        posture=approval["posture"],
        public_key_b64=approval["public_key_b64"],
        runtime_public_key_b64=approval["runtime_public_keys"]["ed25519"],
        provisioner_private_key_bytes=AUTHORITY_V3_SEED,
    )


def test_the_corpus_is_the_one_the_contract_pins() -> None:
    assert hashlib.sha256(_PATH.read_bytes()).hexdigest() == CORPUS_SHA256
    assert CORPUS["size_limit"] == LIMIT == signature_sets.MESSAGE_SIZE_LIMIT
    assert {k.encode(): v for k, v in CORPUS["domains"].items()} == {
        k.encode(): v.decode() for k, v in DOMAINS.items()
    }
    assert CORPUS["key_sets"]["runtime"]["ed25519"] == _public_b64(RUNTIME_V3_SEED)
    assert CORPUS["key_sets"]["authority"]["ed25519"] == _public_b64(AUTHORITY_V3_SEED)
    assert CORPUS["steps"]["S1"]["required"] == ["ed25519"]
    assert S1_CASES == ["s1_approval", "s1_command", "s1_liveness"]


@pytest.mark.parametrize("name", S1_CASES)
def test_the_runtime_reproduces_every_s1_message(name: str) -> None:
    case = ACCEPTED[name]
    message = case["message"].encode()
    obj = _object(message, MEMBER[case["purpose"]])
    produced = _sign_as_runtime(case["purpose"], obj)
    # Ed25519 is deterministic: the whole wire message is pinned.
    assert produced == message
    assert len(produced) == case["size"]


def test_the_runtime_builds_the_s1_command_and_liveness_objects_itself() -> None:
    command = json.loads(ACCEPTED["s1_command"]["message"])["command"]
    built = build_command_bytes(
        action=command["action"],
        capability_hash=command["capability_hash"],
        channel=command["channel"],
        cmd_seq=command["cmd_seq"],
        device_id=command["device_id"],
    )
    signer = FirmwareCommandSigner(None, RUNTIME_V3_SEED)
    assert (
        signer.sign_command_set_bytes(built)
        == ACCEPTED["s1_command"]["message"].encode()
    )

    liveness = json.loads(ACCEPTED["s1_liveness"]["message"])["liveness"]
    live = FirmwareLivenessSigner(
        None,
        RUNTIME_V3_SEED,
        supervisor=FirmwareLivenessSupervisor(),
        nonce_source=lambda: bytes.fromhex(liveness["nonce"]),
    )
    produced = live.sign_liveness_v2_bytes(
        device_id=liveness["device_id"],
        boot_id=liveness["boot_id"],
        capability_hash=liveness["capability_hash"],
        runtime_seq=liveness["runtime_seq"],
        signature_sets=True,
    )
    assert produced == ACCEPTED["s1_liveness"]["message"].encode()


@pytest.mark.parametrize("name", LATER_CASES)
def test_the_runtime_never_signs_a_later_step(name: str) -> None:
    """At S1 the runtime signs one ed25519 component, never an S2 or S3 set."""
    case = ACCEPTED[name]
    message = case["message"].encode()
    obj = _object(message, MEMBER[case["purpose"]])
    produced = _sign_as_runtime(case["purpose"], obj)
    assert produced != message
    assert json.loads(produced)["signatures"][0].startswith("ed25519:")
    assert len(json.loads(produced)["signatures"]) == 1


# Refused for the device's state, not the message: an S3 policy, which a device
# adopts only once its signers sign at S2, or no runtime anchor, which only a
# provisioning approval installs. They are exactly the S1 runtime's own bytes.
REFUSED_FOR_THE_DEVICE = {
    "liveness_missing_required": ("S3", "missing_required_component"),
    "set_missing_required": ("S3", "missing_required_component"),
    "signer_no_anchor": ("S1", "unknown_signer"),
}


@pytest.mark.parametrize("name", sorted(REFUSED_FOR_THE_DEVICE))
def test_a_refusal_for_the_device_state_is_the_s1_runtimes_own_message(
    name: str,
) -> None:
    case = REFUSED[name]
    step, verdict = REFUSED_FOR_THE_DEVICE[name]
    assert (case["context"]["step"], case["verdict"]) == (step, verdict)
    if verdict == "unknown_signer":
        assert case["context"]["runtime_anchor"] is None
    message = case["message"].encode()
    obj = _object(message, MEMBER[case["purpose"]])
    assert _sign_as_runtime(case["purpose"], obj) == message


# Not JSON at all: there is no object to sign, and no signer output is ever
# over the limit (see the size tests below).
UNPARSED = {"over_size_limit_unparsed"}


def test_the_unparsed_refusal_has_no_object() -> None:
    for name in UNPARSED:
        message = REFUSED[name]["message"].encode()
        assert len(message) == LIMIT + 1
        with pytest.raises(ValueError):
            json.loads(message)


@pytest.mark.parametrize(
    "name",
    sorted(n for n in REFUSED if n not in REFUSED_FOR_THE_DEVICE and n not in UNPARSED),
)
def test_the_runtime_never_produces_a_refused_message(name: str) -> None:
    """Over each refused message's own object, the runtime signs a message a
    device at S1 accepts, which is never the refused bytes."""
    case = REFUSED[name]
    purpose = case["purpose"]
    message = case["message"].encode()
    member = MEMBER[purpose]
    if b',"signatures":' not in message:
        # v2's single signature: the runtime's form for a v3 device is the set.
        obj = message[
            len(b'{"' + member.encode() + b'":') : message.rindex(b',"signature":')
        ]
    else:
        obj = _object(message, member)
    if purpose == "firmware_provisioning_approval" and b'"v":1' in obj:
        assert case["verdict"] == "malformed"
        approval = json.loads(obj)
        produced = build_provisioning_approval_v2_bytes(
            capability_hash=approval["capability_hash"],
            device_id=approval["device_id"],
            posture=approval["posture"],
            public_key_b64=approval["public_key_b64"],
            runtime_public_key_b64=approval["runtime_public_key_b64"],
            provisioner_private_key_bytes=AUTHORITY_V3_SEED,
        )
        assert b'"v":2' in produced
    else:
        produced = _sign_as_runtime(purpose, obj)
    assert produced != message
    signer = "authority" if purpose == "firmware_provisioning_approval" else "runtime"
    _check_s1_message(produced, purpose, CORPUS["key_sets"][signer]["ed25519"])


@pytest.mark.parametrize("member", [b"command", b"liveness", b"approval"])
def test_a_message_over_the_limit_is_refused_before_the_key_signs(
    member: bytes,
) -> None:
    class _Key:
        calls = 0

        def sign(self, data: bytes) -> bytes:
            _Key.calls += 1
            return bytes(64)

    overhead = len(b'{"' + member + b'":' + b',"signatures":["') + 96 + len(b'"]}')
    largest = b"{" + b"x" * (LIMIT - overhead - 2) + b"}"
    assert (
        len(
            signature_sets.sign_set_message(
                member=member, obj=largest, domain=b"d", key=_Key()
            )
        )
        == LIMIT
    )
    assert _Key.calls == 1
    with pytest.raises(signature_sets.SignatureSetSizeError):
        signature_sets.sign_set_message(
            member=member,
            obj=b"{" + b"x" * (LIMIT - overhead - 1) + b"}",
            domain=b"d",
            key=_Key(),
        )
    assert _Key.calls == 1


def test_the_signers_refuse_an_oversized_object_under_their_own_errors() -> None:
    oversized = b"{" + b"x" * LIMIT + b"}"
    with pytest.raises(FirmwareCommandError, match="12288-byte limit"):
        FirmwareCommandSigner(None, RUNTIME_V3_SEED).sign_command_set_bytes(oversized)
    signer = FirmwareLivenessSigner(
        None, RUNTIME_V3_SEED, supervisor=FirmwareLivenessSupervisor()
    )
    with pytest.raises(FirmwareLivenessError, match="12288-byte limit"):
        signer.sign_liveness_set_bytes(oversized)


def test_the_approval_refuses_the_runtime_key_as_its_signer() -> None:
    approval = json.loads(ACCEPTED["s1_approval"]["message"])["approval"]
    with pytest.raises(FirmwareCommandError, match="must differ"):
        build_provisioning_approval_v2_bytes(
            capability_hash=approval["capability_hash"],
            device_id=approval["device_id"],
            posture=approval["posture"],
            public_key_b64=approval["public_key_b64"],
            runtime_public_key_b64=_public_b64(RUNTIME_V3_SEED),
            provisioner_private_key_bytes=RUNTIME_V3_SEED,
        )


# ── the declaration decides the form, through the real service and store ──


@pytest.fixture
async def store(tmp_path: Path):
    s = StateStore(db_path=str(tmp_path / "state.db"))
    await s.open()
    try:
        yield s
    finally:
        await s.close()


class _Publisher:
    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes]] = []

    async def publish_provisioning_approval(
        self, device_id: str, message: bytes
    ) -> None:
        self.sent.append(("provision", message))

    async def publish_command(self, device_id: str, message: bytes) -> None:
        self.sent.append(("cmd", message))

    async def publish_runtime_liveness(self, device_id: str, message: bytes) -> None:
        self.sent.append(("runtime", message))


async def _service(
    store: StateStore, manifest_message: dict[str, Any]
) -> tuple[FirmwareCommandService, _Publisher, str]:
    gate = FirmwareTelemetryGate(store)
    await gate.register_device(
        device_id=DEVICE,
        public_key_b64=TELEMETRY_VECTORS["public_key_b64"],
        posture=SEALED["posture"],
        manifest_message=manifest_message,
    )
    assert await gate.approve_device(DEVICE, actor="op", reason="test")
    await _confirm_active(store, DEVICE)
    row = await store.get_firmware_device(DEVICE)
    assert row is not None
    supervisor = FirmwareLivenessSupervisor()
    supervisor.note_telemetry(
        device_id=DEVICE, boot_id=41, capability_hash=row["capability_hash"]
    )
    publisher = _Publisher()
    service = FirmwareCommandService(
        store=store,
        publisher=publisher,  # type: ignore[arg-type]
        runtime_command_key_bytes=RUNTIME_SEED,
        provisioner_key_bytes=PROVISIONER_SEED,
        liveness_supervisor=supervisor,
        liveness_table=None,
    )
    return service, publisher, row["capability_hash"]


async def _all_three(
    service: FirmwareCommandService, capability_hash: str
) -> list[bytes]:
    return [
        await service.publish_provisioning_approval(DEVICE),
        await service.publish_command(
            device_id=DEVICE, action="relay_open", channel="relay0"
        ),
        await service.publish_runtime_liveness(
            device_id=DEVICE, boot_id=41, capability_hash=capability_hash
        ),
    ]


async def test_a_v3_device_is_signed_v3_sets_and_a_v2_approval(
    store: StateStore,
) -> None:
    service, publisher, capability_hash = await _service(
        store, declaring_message(SEALED, RUNTIME_KEY_DOMAINS_V3)
    )
    approval, command, liveness = await _all_three(service, capability_hash)
    provisioner = _public_b64(PROVISIONER_SEED)
    runtime = _public_b64(RUNTIME_SEED)
    obj = json.loads(
        _check_s1_message(approval, "firmware_provisioning_approval", provisioner)
    )
    assert obj["v"] == 2
    assert obj["runtime_public_keys"] == {"ed25519": runtime}
    assert obj["capability_hash"] == capability_hash
    assert (
        json.loads(_check_s1_message(command, "firmware_command", runtime))[
            "capability_hash"
        ]
        == capability_hash
    )
    assert (
        json.loads(_check_s1_message(liveness, "firmware_liveness", runtime))["v"] == 2
    )
    assert [topic for topic, _ in publisher.sent] == ["provision", "cmd", "runtime"]


async def test_a_v2_device_is_never_signed_a_set(store: StateStore) -> None:
    service, _, capability_hash = await _service(
        store, declaring_message(SEALED, RUNTIME_KEY_DOMAINS_VALUE)
    )
    for message in await _all_three(service, capability_hash):
        parsed = json.loads(message)
        assert "signatures" not in parsed and "signature" in parsed
        for member in ("approval", "command", "liveness"):
            if member in parsed:
                assert "runtime_public_keys" not in parsed[member]


async def test_an_undeclared_device_is_signed_no_set(store: StateStore) -> None:
    service, _, capability_hash = await _service(store, _bare_message())
    approval = await service.publish_provisioning_approval(DEVICE)
    assert json.loads(approval)["approval"]["v"] == 1
    with pytest.raises(FirmwareCommandError, match="runtime_key_domains"):
        await service.publish_command(
            device_id=DEVICE, action="relay_open", channel="relay0"
        )
    with pytest.raises(FirmwareLivenessError, match="runtime_key_domains"):
        await service.publish_runtime_liveness(
            device_id=DEVICE, boot_id=41, capability_hash=capability_hash
        )


async def test_liveness_takes_its_form_only_from_the_manifest_it_is_signed_for() -> (
    None
):
    """A row read under another capability hash decides nothing, even when the
    allocation would have gone through."""
    signed_for = "sha256:" + "1" * 64
    allocations: list[str] = []

    class _Store:
        async def get_firmware_device(self, device_id: str) -> dict[str, Any]:
            return {
                "device_id": device_id,
                "capability_hash": "sha256:" + "2" * 64,
                "manifest": {"runtime_key_domains": RUNTIME_KEY_DOMAINS_V3},
            }

        async def allocate_firmware_runtime_seq(
            self, device_id: str, *, capability_hash: str
        ) -> int:
            allocations.append(capability_hash)
            return 1

    signer = FirmwareLivenessSigner(
        _Store(), RUNTIME_SEED, supervisor=FirmwareLivenessSupervisor()
    )
    signer.supervisor.note_telemetry(
        device_id=DEVICE, boot_id=41, capability_hash=signed_for
    )
    with pytest.raises(FirmwareLivenessError, match="re-manifested"):
        await signer.sign_liveness(
            device_id=DEVICE, boot_id=41, capability_hash=signed_for
        )
    assert allocations == []


@pytest.mark.parametrize("key_set", ["runtime", "authority", "rogue", "device"])
def test_every_disclosed_corpus_seed_is_refused_as_a_signing_key(key_set: str) -> None:
    """The corpus derives its Ed25519 keys from disclosed labels, so each is
    published test material that no runtime may sign with."""
    from ori.security.published_test_keys import is_published_seed

    seed = _seed(f"{key_set}/ed25519")
    assert _public_b64(seed) == CORPUS["key_sets"][key_set]["ed25519"]
    assert is_published_seed(seed)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("device_id", "ori fw"),
        ("device_id", ".."),
        ("capability_hash", "sha256:" + "A" * 64),
        ("posture", "sealed"),
        ("public_key_b64", "AAAA"),
        ("runtime_public_key_b64", base64.b64encode(bytes(32)).decode("ascii")),
        ("runtime_public_key_b64", '","ml-dsa-65":"x'),
    ],
)
def test_the_v2_approval_refuses_what_v1_refuses(field: str, value: str) -> None:
    approval = json.loads(ACCEPTED["s1_approval"]["message"])["approval"]
    fields = {
        "capability_hash": approval["capability_hash"],
        "device_id": approval["device_id"],
        "posture": approval["posture"],
        "public_key_b64": approval["public_key_b64"],
        "runtime_public_key_b64": approval["runtime_public_keys"]["ed25519"],
    }
    fields[field] = value
    with pytest.raises(FirmwareCommandError):
        build_provisioning_approval_v2_bytes(
            **fields, provisioner_private_key_bytes=AUTHORITY_V3_SEED
        )
