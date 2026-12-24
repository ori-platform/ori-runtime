# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Drive the runtime's binding verifier over the three golden corpora, standalone.

The verifier lives in ``ori.security.commissioning.binding``: it is the
runtime's consumer of the contract, written from the contract text and sharing
no code with either generator.

- v2's corpus (``binding-vectors-v2.json``) proves the stages v3 carries
  unchanged. Its documents are v2's form, which v3's front end refuses, so it is
  driven through the stages after ``authority``, from the parsed document, and
  only its cases decided there count. Three of its cases are not carried: v3's
  circuit-leg response rule decides them differently, and the proof corpus
  restates them.
- v3's corpus (``signature-set-vectors-v3.json``) proves the stages v3 changes,
  through the real entry points: the decoded binding envelope, and the profile
  envelope as bytes so its size bound applies.
- v3's proof corpus (``proof-vectors-v3.json``) proves the circuit-leg response
  rule, driven like v2's corpus: its documents are v2's form.

    python tests/golden/verify_commissioned_binding_vectors.py \
        V2_CORPUS V3_CORPUS V3_PROOF_CORPUS
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
from typing import Any

from ori.security.commissioning.binding import (
    ORDER,
    PROFILE_ORDER,
    AcceptedBinding,
    BindingRefusedError,
    ProfileContext,
    VerifierContext,
    canonical_bytes,
    parse_document,
    profile_stages_after_authority,
    retained_binding,
    source_digest,
    stages_after_authority,
    verify_binding_envelope,
    verify_firmware_profile_bytes,
    verify_firmware_profile_envelope,
)

RefusedError = BindingRefusedError
cbytes = canonical_bytes

#: The stages v2's corpus is driven through.
AFTER_AUTHORITY = frozenset(ORDER[ORDER.index("authority") + 1 :])
PROFILE_AFTER_AUTHORITY = frozenset(
    PROFILE_ORDER[PROFILE_ORDER.index("authority") + 1 :]
)

#: v2's cases v3 does not carry, as its *Golden Vectors* names them: each has a
#: circuit leg under `pre_energisation` without readings.
V2_NOT_CARRIED = frozenset(
    {
        "pre_energisation_proof_accepted",
        "control_leg_carried_behind_a_fresh_pre_energisation_leg",
        "pre_energisation_leg_carried_without_fresh_proof",
    }
)

#: v2's case v3 carries with another verdict: its legs are fresh against the
#: zone whose name it takes and predate its own hardware's retained proof.
V2_REFUSED_HERE = {
    "name_taken_by_unchanged_hardware_fresh_against_that_zone": (
        "proof_consistency",
        "stale_proof",
    ),
}

__all__ = [
    "AFTER_AUTHORITY",
    "V2_NOT_CARRIED",
    "V2_REFUSED_HERE",
    "PROFILE_AFTER_AUTHORITY",
    "PROFILE_ORDER",
    "RefusedError",
    "cbytes",
    "run",
    "run_profile",
    "run_v3",
]


def run(b: dict[str, Any], ctx: dict[str, Any], *_: Any) -> AcceptedBinding:
    """A v2 corpus binding through the stages after `authority`."""
    b, ctx = without_source_comparison(b, ctx)
    stages_after_authority(b, VerifierContext.from_corpus(ctx))
    return retained_binding(b, [])


def without_source_comparison(
    b: dict[str, Any], ctx: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """v2's corpus and the proof corpus predate `source_sha256`, and v3 runs
    their inventory stage without the source comparison. Each sensor, declared
    or retained, is given the source its id names, so only the id decides."""
    b, ctx = copy.deepcopy(b), copy.deepcopy(ctx)

    def named(sensor: object) -> None:
        if isinstance(sensor, dict) and isinstance(sensor.get("sensor_id"), str):
            sensor["source_sha256"] = source_digest({"sensor_id": sensor["sensor_id"]})

    inventory = ctx.get("declared_inventory")
    if isinstance(inventory, dict):
        inventory["sensor_sources"] = {
            sid: {"sensor_id": sid} for sid in inventory.get("sensor_ids", [])
        }
    for zone in b.get("zones", []) if isinstance(b, dict) else []:
        if isinstance(zone, dict):
            named(zone.get("sensor"))
    for was in (ctx.get("accepted_zone_state") or {}).values():
        if isinstance(was, dict):
            named(was.get("sensor"))
    return b, ctx


def run_profile(pr: dict[str, Any], ctx: dict[str, Any], *_: Any) -> None:
    """A v2 corpus profile through the stages after `authority`."""
    profile_stages_after_authority(pr, ProfileContext.from_corpus(ctx))


def run_v3(case: dict[str, Any], *, size_check: bool = True) -> Any:
    """A v3 corpus case through its purpose's real entry point."""
    if case["purpose"] == "commissioned_safety_binding":
        return verify_binding_envelope(
            parse_document(case["message"]),
            VerifierContext.from_corpus(case["context"]),
        )
    ctx = ProfileContext.from_corpus(case["context"])
    if size_check:
        verify_firmware_profile_bytes(case["message"].encode("utf-8"), ctx)
    else:
        verify_firmware_profile_envelope(parse_document(case["message"]), ctx)
    return None


def _verdict(call: Any) -> tuple[str, str] | None:
    try:
        call()
    except RefusedError as refusal:
        return (refusal.stage, refusal.reason)
    return None


def main(v2_path: str, v3_path: str, proof_path: str) -> int:
    v2 = json.loads(pathlib.Path(v2_path).read_text(encoding="utf-8"))
    v3 = json.loads(pathlib.Path(v3_path).read_text(encoding="utf-8"))
    proofs = json.loads(pathlib.Path(proof_path).read_text(encoding="utf-8"))
    failures: list[str] = []
    for key in ("cases", "reject_cases"):
        v2[key] = [c for c in v2[key] if c["name"] not in V2_NOT_CARRIED]

    for c in v2["cases"] + proofs["cases"]:
        if (
            got := _verdict(lambda: run(c["binding"], c["verifier_context"]))
        ) is not None:
            failures.append(f"v2 {c['name']}: accept case refused {got}")
    for c in v2["reject_cases"] + proofs["reject_cases"]:
        if c["stage"] in AFTER_AUTHORITY:
            got = _verdict(lambda: run(c["binding"], c["verifier_context"]))
            if got != (c["stage"], c["reason"]):
                failures.append(f"v2 {c['name']}: {got}, declared {c['stage']}")
    for c in v2["firmware_profile_cases"]:
        got = _verdict(
            lambda: run_profile(c["firmware_profile"], c["verifier_context"])
        )
        if got is not None:
            failures.append(f"v2 {c['name']}: accept profile refused {got}")
    for c in v2["firmware_profile_reject_cases"]:
        if c["stage"] in PROFILE_AFTER_AUTHORITY:
            got = _verdict(
                lambda: run_profile(c["firmware_profile"], c["verifier_context"])
            )
            if got != (c["stage"], c["reason"]):
                failures.append(f"v2 {c['name']}: {got}, declared {c['stage']}")

    for c in v3["cases"]:
        if (got := _verdict(lambda: run_v3(c))) is not None:
            failures.append(f"v3 {c['name']}: accept case refused {got}")
    for c in v3["reject_cases"]:
        got = _verdict(lambda: run_v3(c))
        if got != (c["stage"], c["reason"]):
            failures.append(f"v3 {c['name']}: {got}, declared {c['stage']}")

    for failure in failures:
        print("FAIL", failure)
    print(f"{len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3]))
