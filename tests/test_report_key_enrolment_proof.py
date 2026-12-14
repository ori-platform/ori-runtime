# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""operator-socket/v3 `report_key_enrolment_proof`, against alert-delivery/v1.

Every proof the corpus's receiver enrols under a seeded key is produced byte for
byte by the runtime's socket answer, through the real evidence attestor. The
caller supplies the nonce and nothing else, and every refusal comes in the
contract's order, before anything is signed. While the store holds
alert-delivery/v1's reset mark, or cannot say whether it does, the proof is
`key_unavailable` and nothing is signed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.config._fields import DEVICE_ID_RE
from ori.operator_socket import (
    DEVICE_KEY_ERRORS,
    OperatorSocketServer,
    PeerCredentials,
)
from ori.runtime._posture import report_key_enrolment_proof
from ori.security.alert_delivery_record import (
    ENROLMENT_DOMAIN,
    AlertDeliveryRecordError,
    build_enrolment_proof,
)
from ori.security.alert_delivery_record import (
    NONCE as NONCE_FORM,
)
from ori.security.approvers.requests import MAX_REQUEST_BYTES, SOCKET_OPERATIONS
from ori.security.evidence.device_key import EvidenceDeviceKey
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor
from ori.state.store import StateStore

CORPUS = json.loads(
    (
        Path(__file__).parent / "vectors" / "alert_delivery" / "alert-delivery-v1.json"
    ).read_text()
)
OPERATOR_UID = 1000
NONCE = "0599ebb294caa8e69ad37b9a49ddecb3"


def _seeded() -> dict[str, Ed25519PrivateKey]:
    keys = {}
    for entry in CORPUS["test_keys"].values():
        label = entry.get("seed_label")
        if label is not None:
            seed = hashlib.sha256(label.encode("ascii")).digest()
            keys[entry["public_key"]] = Ed25519PrivateKey.from_private_bytes(seed)
    return keys


KEYS = _seeded()


def _producible(case: dict[str, Any]) -> bool:
    """A proof the runtime itself could answer: a seeded key, a nonce in form,
    the challenge its builder makes for that device, and a valid signature."""
    key = KEYS.get(case["enrolling_public_key"])
    nonce = case["issued_nonce"]
    if key is None or not (isinstance(nonce, str) and NONCE_FORM.fullmatch(nonce)):
        return False
    challenge = base64.b64decode(case["challenge_b64"])
    try:
        device_id = json.loads(challenge)["device_id"]
    except (ValueError, KeyError, TypeError):
        return False
    if not (isinstance(device_id, str) and DEVICE_ID_RE.fullmatch(device_id)):
        return False
    expected = json.dumps(
        {
            "device_id": device_id,
            "key_identity": case["enrolling_key_identity"],
            "nonce": nonce,
            "purpose": "alert_delivery_report",
            "v": 1,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    if challenge != expected:
        return False
    try:
        key.public_key().verify(
            base64.b64decode(case["signature"]), ENROLMENT_DOMAIN + challenge
        )
    except InvalidSignature:
        return False
    return True


_ALL = list(CORPUS["enrolment"]) + [
    step | {"name": f"{sequence['name']}-step-{n}"}
    for sequence in CORPUS["enrolment_sequences"]
    for n, step in enumerate(sequence["steps"])
]
PROOFS = [case for case in _ALL if _producible(case)]


class _Attestor:
    """The real attestor's signing method over a loaded or absent key."""

    def __init__(self, key: Ed25519PrivateKey | None) -> None:
        self._device_key = None if key is None else EvidenceDeviceKey(key)
        self.signed: list[str] = []

    def sign_report_key_enrolment(
        self, device_id: str, nonce: str
    ) -> tuple[bytes, bytes, bytes] | None:
        self.signed.append(nonce)
        return FirstPartyEvidenceAttestor.sign_report_key_enrolment(
            self,  # type: ignore[arg-type]
            device_id,
            nonce,
        )


class _Store:
    """The reset mark's read, answered or failing."""

    def __init__(self, reset: bool | Exception | None = False) -> None:
        self._reset = reset

    async def alert_report_reset(self) -> Any:
        if isinstance(self._reset, Exception):
            raise self._reset
        return self._reset


_UNMARKED = _Store()


def _server(
    tmp_path: Path,
    attestor: _Attestor,
    device_id: str = "site-a-edge-01",
    store: Any = _UNMARKED,
) -> OperatorSocketServer:
    runtime = SimpleNamespace(
        _config=SimpleNamespace(device=SimpleNamespace(id=device_id)),
        _evidence_attestor=attestor,
        _state_store=store,
    )

    async def unused(*_args: Any) -> Any:
        raise AssertionError("no other operation is reached")

    return OperatorSocketServer(
        directory=tmp_path,
        reconcile=unused,
        commission=unused,
        operator_uid=lambda: OPERATOR_UID,
        enrolment_proof=lambda nonce: report_key_enrolment_proof(runtime, nonce),
    )


def _caller(uid: int | None) -> Any:
    async def caller() -> PeerCredentials | None:
        return None if uid is None else PeerCredentials(uid=uid, pid=1, login_uid=None)

    return caller


def _request(**members: Any) -> bytes:
    return json.dumps(members).encode("utf-8") + b"\n"


@pytest.mark.parametrize("case", PROOFS, ids=[c["name"] for c in PROOFS])
async def test_every_enrolled_proof_is_the_runtimes_answer(
    case: dict[str, Any], tmp_path: Path
) -> None:
    attestor = _Attestor(KEYS[case["enrolling_public_key"]])
    server = _server(
        tmp_path,
        attestor,
        json.loads(base64.b64decode(case["challenge_b64"]))["device_id"],
    )
    answer = await server.answer(
        _request(operation="report_key_enrolment_proof", nonce=case["issued_nonce"]),
        _caller(OPERATOR_UID),
    )
    assert answer == {
        "schema_version": 1,
        "ok": True,
        "result": {
            "challenge_b64": case["challenge_b64"],
            "public_key": case["enrolling_public_key"],
            "signature": case["signature"],
        },
    }
    signed = bytes.fromhex(case["signing_input_hex"])
    assert signed == ENROLMENT_DOMAIN + base64.b64decode(case["challenge_b64"])


def test_the_corpus_proves_both_nonce_lengths() -> None:
    lengths = {len(case["issued_nonce"]) for case in PROOFS}
    assert {32, 64} <= lengths


def test_every_corpus_pass_is_a_proof_the_runtime_reproduces() -> None:
    passing = {c["name"] for c in CORPUS["enrolment"] if c["expected"] == "pass"}
    assert passing <= {c["name"] for c in PROOFS}
    assert len(PROOFS) > len(passing)


@pytest.mark.parametrize("uid", [0, OPERATOR_UID])
async def test_root_and_the_operator_are_answered(uid: int, tmp_path: Path) -> None:
    answer = await _server(
        tmp_path, _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    ).answer(
        _request(operation="report_key_enrolment_proof", nonce=NONCE), _caller(uid)
    )
    assert answer["ok"] is True


BAD_REQUESTS = {
    "nonce_31_hex": {"operation": "report_key_enrolment_proof", "nonce": "a" * 31},
    "nonce_30_hex": {"operation": "report_key_enrolment_proof", "nonce": "a" * 30},
    "nonce_66_hex": {"operation": "report_key_enrolment_proof", "nonce": "a" * 66},
    "nonce_odd": {"operation": "report_key_enrolment_proof", "nonce": "a" * 33},
    "nonce_upper": {"operation": "report_key_enrolment_proof", "nonce": "A" * 32},
    "nonce_not_hex": {"operation": "report_key_enrolment_proof", "nonce": "g" * 32},
    "nonce_newline": {
        "operation": "report_key_enrolment_proof",
        "nonce": "a" * 32 + "\n",
    },
    "nonce_fullwidth": {"operation": "report_key_enrolment_proof", "nonce": "ａ" * 32},
    "nonce_number": {"operation": "report_key_enrolment_proof", "nonce": 12345},
    "nonce_null": {"operation": "report_key_enrolment_proof", "nonce": None},
    "nonce_missing": {"operation": "report_key_enrolment_proof"},
    "extra_member": {
        "operation": "report_key_enrolment_proof",
        "nonce": NONCE,
        "device_id": "site-b-edge-09",
    },
    "chosen_bytes": {
        "operation": "report_key_enrolment_proof",
        "nonce": NONCE,
        "challenge": "attacker bytes",
    },
}


@pytest.mark.parametrize("name", sorted(BAD_REQUESTS))
async def test_a_request_outside_its_form_is_refused_before_the_caller(
    name: str, tmp_path: Path
) -> None:
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    answer = await _server(tmp_path, attestor).answer(
        _request(**BAD_REQUESTS[name]), _caller(None)
    )
    assert answer["ok"] is False
    assert answer["error"]["code"] == "invalid_arguments"
    assert attestor.signed == []


async def test_a_nonce_named_twice_is_refused(tmp_path: Path) -> None:
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    raw = (
        b'{"operation":"report_key_enrolment_proof","nonce":"'
        + NONCE.encode()
        + b'","nonce":"'
        + b"b" * 32
        + b'"}\n'
    )
    answer = await _server(tmp_path, attestor).answer(raw, _caller(OPERATOR_UID))
    assert answer["error"]["code"] == "invalid_arguments"
    assert attestor.signed == []


@pytest.mark.parametrize("uid", [None, 2000])
async def test_a_caller_outside_the_sockets_authority_gets_no_proof(
    uid: int | None, tmp_path: Path
) -> None:
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    answer = await _server(tmp_path, attestor).answer(
        _request(operation="report_key_enrolment_proof", nonce=NONCE), _caller(uid)
    )
    assert answer["error"]["code"] == "unauthenticated"
    assert attestor.signed == []


async def test_an_unloaded_report_key_is_unavailable(tmp_path: Path) -> None:
    answer = await _server(tmp_path, _Attestor(None)).answer(
        _request(operation="report_key_enrolment_proof", nonce=NONCE),
        _caller(OPERATOR_UID),
    )
    assert answer["error"]["code"] == "key_unavailable"
    assert answer["error"]["code"] in DEVICE_KEY_ERRORS


async def test_no_evidence_attestor_is_unavailable(tmp_path: Path) -> None:
    runtime = SimpleNamespace(
        _config=SimpleNamespace(device=SimpleNamespace(id="site-a-edge-01")),
        _evidence_attestor=None,
        _state_store=_Store(),
    )
    assert await report_key_enrolment_proof(runtime, NONCE) is None


async def _marked_store(tmp_path: Path, *, reset: bool) -> StateStore:
    store = StateStore(str(tmp_path / "ori.db"))
    await store.open()
    if reset:

        def mark() -> None:
            assert store._conn is not None
            store._conn.execute("INSERT INTO alert_report_reset (id) VALUES (1)")
            store._conn.commit()

        await store._run_write(mark)
    return store


@pytest.mark.parametrize("reset", [False, True])
async def test_the_proof_is_refused_while_the_reset_mark_stands(
    reset: bool, tmp_path: Path
) -> None:
    """alert-delivery/v1 *Destructive reset*: the old key signs nothing, so
    the proof is step 4's `key_unavailable`, read from the real store."""
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    store = await _marked_store(tmp_path, reset=reset)
    try:
        answer = await _server(tmp_path, attestor, store=store).answer(
            _request(operation="report_key_enrolment_proof", nonce=NONCE),
            _caller(OPERATOR_UID),
        )
    finally:
        await store.close()
    if reset:
        assert answer["error"]["code"] == "key_unavailable"
        assert "result" not in answer
        assert attestor.signed == []
    else:
        assert answer["ok"] is True
        assert attestor.signed == [NONCE]


async def test_a_closed_store_refuses_the_proof(tmp_path: Path) -> None:
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    store = await _marked_store(tmp_path, reset=False)
    await store.close()
    answer = await _server(tmp_path, attestor, store=store).answer(
        _request(operation="report_key_enrolment_proof", nonce=NONCE),
        _caller(OPERATOR_UID),
    )
    assert answer["error"]["code"] == "key_unavailable"
    assert attestor.signed == []


@pytest.mark.parametrize(
    ("request_bytes", "uid", "code"),
    [
        (b"x" * (MAX_REQUEST_BYTES + 1), OPERATOR_UID, "payload_too_large"),
        (_request(**BAD_REQUESTS["nonce_upper"]), OPERATOR_UID, "invalid_arguments"),
        (_request(operation="report_key_enrolment_proof", nonce=NONCE), 2000, None),
    ],
    ids=["size", "form", "caller"],
)
async def test_under_a_reset_the_earlier_refusals_keep_their_order(
    request_bytes: bytes, uid: int, code: str | None, tmp_path: Path
) -> None:
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    answer = await _server(tmp_path, attestor, store=_Store(True)).answer(
        request_bytes, _caller(uid)
    )
    assert answer["error"]["code"] == (code or "unauthenticated")
    assert attestor.signed == []


@pytest.mark.parametrize(
    "store",
    [
        _Store(sqlite3.ProgrammingError("the state store is not open")),
        _Store(sqlite3.OperationalError("disk I/O error")),
        None,
        _Store(None),
    ],
    ids=["closed", "error", "absent", "no-answer"],
)
async def test_an_unreadable_reset_mark_refuses_the_proof(
    store: Any, tmp_path: Path
) -> None:
    attestor = _Attestor(KEYS[PROOFS[0]["enrolling_public_key"]])
    answer = await _server(tmp_path, attestor, store=store).answer(
        _request(operation="report_key_enrolment_proof", nonce=NONCE),
        _caller(OPERATOR_UID),
    )
    assert answer["error"]["code"] == "key_unavailable"
    assert attestor.signed == []


async def test_the_default_server_proves_nothing(tmp_path: Path) -> None:
    async def unused(*_args: Any) -> Any:
        raise AssertionError("no other operation is reached")

    server = OperatorSocketServer(
        directory=tmp_path,
        reconcile=unused,
        commission=unused,
        operator_uid=lambda: OPERATOR_UID,
    )
    answer = await server.answer(
        _request(operation="report_key_enrolment_proof", nonce=NONCE),
        _caller(OPERATOR_UID),
    )
    assert answer["error"]["code"] == "key_unavailable"


def test_the_builder_signs_nothing_for_a_nonce_outside_its_form() -> None:
    signed: list[bytes] = []
    key = KEYS[PROOFS[0]["enrolling_public_key"]]

    def sign(message: bytes) -> bytes:
        signed.append(message)
        return key.sign(message)

    for nonce in ("a" * 31, "A" * 32, "a" * 66, "a" * 32 + "\n", 7):
        with pytest.raises(AlertDeliveryRecordError):
            build_enrolment_proof(
                device_id="site-a-edge-01",
                nonce=nonce,  # type: ignore[arg-type]
                public_key=key.public_key().public_bytes_raw(),
                sign=sign,
            )
    assert signed == []


def test_the_operation_is_one_the_socket_names() -> None:
    assert "report_key_enrolment_proof" in SOCKET_OPERATIONS
