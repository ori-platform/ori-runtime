# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The vendored exchange vectors must reconstruct, in CI, not merely locally.

`ori-specs` is documentation-only, so its CI proves markdown links and file
hygiene. It cannot execute a reconstruction of the graph its vectors describe.
This is where that runs: the vectors are normative upstream, vendored here under
a digest manifest, and rebuilt from the contracts on every run.

The reconstruction imports nothing from the generator that produced the vectors.
Agreement therefore means two implementations agree, rather than one
implementation agreeing with itself -- which is the failure mode that let two
rejection vectors sit flattened into copies of their valid case while the corpus
kept passing.
"""

from __future__ import annotations

import ast
import hashlib
import json
import pathlib

import pytest

from tests.evidence.graph_reconstruction import reconstruct

VECTORS = pathlib.Path(__file__).resolve().parent.parent / "vectors"

#: Raising this is intentional friction. The count only moves when a rule is
#: added or removed, and a silent drop means the corpus stopped proving
#: something it used to.
MINIMUM_CHECKS = 65


def test_the_exchange_graph_reconstructs_from_the_contracts() -> None:
    checks, failures = reconstruct()
    assert not failures, "the vector graph does not reconstruct:\n  " + "\n  ".join(
        failures
    )
    assert checks >= MINIMUM_CHECKS, (
        f"only {checks} reconstruction checks ran, expected at least "
        f"{MINIMUM_CHECKS}. A drop means rules stopped being exercised."
    )


def test_no_placeholder_identifier_survives_in_any_vendored_vector() -> None:
    """Placeholders are how an unverifiable claim hides in a passing corpus.

    Every epoch and key_id in the exchange graph is derived. A literal like
    `epoch-0002` cannot be recomputed, so a vector carrying one asserts an
    identity no authority can check.
    """
    offenders = []
    for path in sorted(VECTORS.rglob("*.json")):
        text = path.read_text(encoding="utf-8")
        for placeholder in ("epoch-0002", "dev-key-2", "anchor-key-2"):
            if placeholder in text:
                offenders.append(f"{path.relative_to(VECTORS)}: {placeholder}")
    assert not offenders, "placeholder identifiers found:\n  " + "\n  ".join(offenders)


def test_every_vendored_vector_set_records_its_provenance() -> None:
    """A vendored copy without a pinned source commit has no provenance trail."""
    for manifest_path in sorted(VECTORS.rglob("MANIFEST.json")):
        manifest = json.loads(manifest_path.read_text())
        assert manifest.get("source_repository"), (
            f"{manifest_path}: no source repository"
        )
        assert manifest.get("source_commit"), f"{manifest_path}: no source commit"
        assert manifest.get("files"), f"{manifest_path}: lists no files"
        for name, want in manifest["files"].items():
            body = (manifest_path.parent / name).read_bytes()
            got = hashlib.sha256(body).hexdigest()
            assert got == want, (
                f"{manifest_path.parent.name}/{name} has been edited locally; "
                f"re-vendor from {manifest['source_repository']}@"
                f"{manifest['source_commit']} instead"
            )


#: Vendored sets that together reconstruct the evidence graph. Transport
#: fixtures are deliberately absent: `gateway-api` versions independently of
#: the evidence contracts and its fixtures take no part in reconstructing a
#: chain, so requiring one pin across both would couple two contracts that have
#: no reason to move together.
GRAPH_VECTOR_SETS = frozenset(
    {
        "evidence_exchange",
        "evidence_exchange_receiver_state",
        "evidence",
        "runtime_evidence_anchor",
    }
)


def test_all_graph_vector_sets_pin_the_same_specs_commit() -> None:
    """A split pin means the graph was assembled from two different contracts.

    The exchange vectors reference the anchor derivations, so a manifest that
    lagged would reconstruct against rules the other half no longer follows.
    """
    pins = {
        m.parent.name: json.loads(m.read_text())["source_commit"]
        for m in sorted(VECTORS.rglob("MANIFEST.json"))
        if m.parent.name in GRAPH_VECTOR_SETS
    }
    assert set(pins) == set(GRAPH_VECTOR_SETS), (
        f"a graph vector set is missing or renamed: {sorted(pins)}"
    )
    assert len(set(pins.values())) == 1, f"vendored sets pin different commits: {pins}"


def test_every_vendored_set_is_either_a_graph_set_or_declares_why_not() -> None:
    """A new vendored set must be classified, not silently exempted.

    Narrowing the pin check to the graph sets creates a way to escape it by
    accident: a set added under a new name is simply not compared. Anything
    outside the graph belongs to another contract and must say so in its own
    manifest.
    """
    for manifest_path in sorted(VECTORS.rglob("MANIFEST.json")):
        if manifest_path.parent.name in GRAPH_VECTOR_SETS:
            continue
        manifest = json.loads(manifest_path.read_text())
        source = str(manifest.get("source_path", ""))
        assert not source.startswith("evidence"), (
            f"{manifest_path.parent.name} vendors from {source!r}, which is part "
            "of the evidence graph; add it to GRAPH_VECTOR_SETS so its pin is "
            "compared rather than exempted"
        )


#: Fields each vector family must publish. Written out rather than derived from
#: the files, so a regeneration that drops one fails here instead of in whichever
#: consumer happened to read it.
#:
#: This exists because a regeneration rebuilt each family's schema from what its
#: author had noticed while reading it, and three keys vanished -- including the
#: note warning against exactly that class of mistake. Semantic reconstruction
#: stayed green throughout, because nothing asked whether the schema survived.
REQUIRED_SCHEMA: dict[str, dict[str, set[str]]] = {
    "anchor-registration-v2": {
        "top": {
            "artifact",
            "domain_ascii",
            "key_purpose",
            "signing_key_seed_hex",
            "signing_key_public_hex",
            "cases",
        },
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "artifact",
        },
    },
    "commissioning-authorization": {
        "top": {
            "artifact",
            "domain_ascii",
            "key_purpose",
            "signing_key_seed_hex",
            "signing_key_public_hex",
            "cases",
        },
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "artifact",
        },
    },
    "epoch-confirmation-v2": {
        "top": {
            "artifact",
            "domain_ascii",
            "key_purpose",
            "signing_key_seed_hex",
            "signing_key_public_hex",
            "key_id",
            "key_id_note",
            "authority_key_registry",
            "cases",
        },
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "artifact",
        },
    },
    "checkpoint": {
        "top": {
            "artifact",
            "domain_ascii",
            "key_purpose",
            "signing_key_seed_hex",
            "signing_key_public_hex",
            "cases",
        },
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "artifact",
        },
    },
    "delivery-envelope": {
        "top": {
            "artifact",
            "domain_ascii",
            "key_purpose",
            "signing_key_seed_hex",
            "signing_key_public_hex",
            "chain_row_note",
            "wire_note",
            "cases",
        },
        # wire_hex is required here and nowhere else: a custody acknowledgement
        # digests an envelope's complete bytes, so a consumer without them cannot
        # check the digest.
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "wire_hex",
            "artifact",
        },
    },
    "delivery-receipt-v2": {
        "top": {
            "artifact",
            "domain_ascii",
            "key_purpose",
            "signing_key_seed_hex",
            "signing_key_public_hex",
            "authority_receipt_seed_hex",
            "epoch_authority_seed_hex",
            "rejection_integrity_note",
            "key_id",
            "key_id_note",
            "authority_key_registry",
            "cases",
        },
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "artifact",
        },
    },
    "custody-acknowledgement": {
        # Both secrets are published because they are different secrets. Shipping
        # one invites authenticating custody with the envelope secret and
        # concluding the two agree.
        "top": {
            "artifact",
            "domain_ascii",
            "shared_secret_hex",
            "gateway_secret_hex",
            "envelope_digest_note",
            "cases",
        },
        "case": {
            "name",
            "authenticator",
            "expected",
            "note",
            "canonical_hex",
            "artifact",
        },
    },
}


@pytest.mark.parametrize("family", sorted(REQUIRED_SCHEMA))
def test_each_vector_family_publishes_its_required_schema(family) -> None:
    doc = json.loads((VECTORS / "evidence_exchange" / f"{family}.json").read_text())
    required = REQUIRED_SCHEMA[family]

    missing_top = required["top"] - set(doc)
    assert not missing_top, (
        f"{family}.json is missing top-level fields: {sorted(missing_top)}"
    )

    for case in doc["cases"]:
        missing = required["case"] - set(case)
        assert not missing, (
            f"{family}.json case {case['name']!r} is missing: {sorted(missing)}"
        )


@pytest.mark.parametrize("family", sorted(REQUIRED_SCHEMA))
def test_every_case_in_a_family_carries_the_same_shape(family) -> None:
    """One family must not end up with two schemas.

    A hand-built case that bypasses the shared helper is how `checkpoint` ended
    up publishing `wire_hex` on four of five cases: the field looked present, and
    the one case missing it was the one testing an invalid authenticator.
    """
    doc = json.loads((VECTORS / "evidence_exchange" / f"{family}.json").read_text())
    shapes = {c["name"]: frozenset(c) for c in doc["cases"]}
    distinct = set(shapes.values())
    assert len(distinct) == 1, f"{family}.json cases do not share one shape: " + str(
        {n: sorted(s) for n, s in shapes.items()}
    )


def test_the_rejection_integrity_note_survives() -> None:
    """The note is load-bearing history, not decoration.

    It records that `authenticator: valid` marks a case which must verify so the
    semantic rule is reached -- not a case that is correct. A regeneration that
    re-signs every such case erases the defects those cases exist to carry, which
    has happened once already.
    """
    doc = json.loads(
        (VECTORS / "evidence_exchange" / "delivery-receipt-v2.json").read_text()
    )
    note = doc.get("rejection_integrity_note", "")
    assert "re-signs every case" in note, (
        "the rejection integrity note has been removed or reworded past recognition"
    )


# --------------------------------------------------------------------------
# Behavioural accounting for every vendored vector
# --------------------------------------------------------------------------

#: Statuses an unexercised vector may carry. Ownership and proof are separate
#: facts, and collapsing them is how "someone else owns this" becomes "someone
#: else has done this". Only `proven_elsewhere` asserts that a proof exists.
EXEMPTION_STATUSES = {
    "proof_pending": "owned by a repository or milestone; not proven anywhere yet",
    "proven_elsewhere": "a conforming implementation exercises it in the owning repository",
}

EXEMPTION_FIELDS = frozenset({"owner", "status", "tracking", "reason"})

#: Roles an exemption may name. A closed set, because an accounting note is a
#: public file: naming the implementation behind a role would disclose through
#: the diagnostic channel exactly what the role exists to keep out of it.
EXEMPTION_OWNERS = frozenset(
    {
        "the runtime",
        "the evidence authority",
        "the site gateway",
    }
)

#: Vendored vector -> one or more behavioural tests demonstrating that this
#: runtime reads and exercises the vector's normative bytes.
#:
#: **Not an exhaustive conformance-test catalogue.** A vector is a corpus, and
#: several tests usually consume one: `canonical-form` has rejection cases
#: beyond the entry named here, and `custody-acknowledgement` has parameterised
#: cases beyond its two. Entries record that the bytes are consumed and where to
#: start reading, not that every published case is covered. Whether the corpus
#: is fully exercised is a review question this registry cannot answer.
#:
#: Named tests, never a search of the tree. Textual mention establishes nothing:
#: a comment, a dead helper, or a `json.load` with no assertions all read as
#: consumption, which is the false green this accounting exists to refuse.
VECTOR_CONSUMERS = {
    ("reasoning_authority", "decisions-v1"): (
        "test_reasoning_authority_vectors.py::test_selection",
        "test_reasoning_authority_vectors.py::test_fallback",
        "test_reasoning_authority_vectors.py::test_reasoning_source",
        "test_reasoning_authority_vectors.py::test_matched_action",
        "test_reasoning_authority_vectors.py::test_normalisation",
        "test_reasoning_authority_vectors.py::test_unmatched_advisory",
        "test_reasoning_authority_vectors.py::test_timeout_clamp",
        "test_reasoning_authority_vectors.py::test_approval_plan",
        "test_reasoning_authority_vectors.py::test_gateway_egress",
    ),
    ("alert_delivery", "alert-delivery-v1"): (
        "test_alert_delivery_vectors.py"
        "::test_the_producer_rebuilds_every_stored_record_byte_for_byte",
        "test_alert_delivery_vectors.py"
        "::test_the_producer_refuses_to_sign_every_record_refused_for_its_members",
        "test_alert_delivery_vectors.py"
        "::test_the_producer_never_emits_a_non_canonical_record",
    ),
    ("alert_delivery", "app-channel-v3"): (
        "test_alert_delivery_vectors.py"
        "::test_the_producer_signs_v3_records_as_the_corpus_judges_them",
        "test_alert_delivery_vectors.py::test_the_v3_corpus_reaches_app_on_both_kinds",
    ),
    ("app_notice", "app-notice-v1"): (
        "test_app_notice_vectors.py"
        "::test_the_builder_rebuilds_every_passing_record_byte_for_byte",
        "test_app_notice_vectors.py"
        "::test_the_builder_refuses_every_member_the_gateway_would",
        "test_app_notice_vectors.py::test_every_notice_case_is_accounted_for",
        "test_app_notice_vectors.py"
        "::test_the_publisher_writes_the_example_notice_around_its_record",
        "test_app_notice_vectors.py"
        "::test_every_outcome_case_records_what_the_contract_records",
        "test_app_notice_vectors.py::test_the_defined_members_are_the_runtimes",
        "test_app_notice_vectors.py::test_the_largest_notice_is_the_corpuss_and_fits",
        "test_app_notice_vectors.py"
        "::test_the_gateway_and_application_cases_are_named_not_run",
    ),
    ("tier_c_approval", "admission"): (
        "test_tier_c_approval_vectors.py::test_authority_snapshots",
        "test_tier_c_approval_vectors.py::test_safe_default_cases",
        "test_tier_c_approval_vectors.py::test_proposal_scope_cases",
        "test_tier_c_approval_vectors.py::test_approval_timeout_bound",
        "test_tier_c_approval_sequences.py::test_admission_sequence",
    ),
    ("offline_tokens", "signing-domain-v2"): (
        "test_offline_tokens_v2_vectors.py::test_signing_domain",
    ),
    ("offline_tokens", "tier-c-binding-v2"): (
        "test_tier_c_approval_sequences.py::test_token_binding_sequence",
        "test_tier_c_approval_sequences.py::test_host_state_token_cases",
    ),
    ("telemetry_delivery", "delivery_cases"): (
        "test_telemetry_delivery_contract.py"
        "::test_every_delivery_vector_reaches_its_recorded_outcome",
        "test_telemetry_delivery_contract.py"
        "::test_the_vector_set_covers_all_three_outcomes",
    ),
    ("runtime_mobile_payload", "payload-vectors-v2"): (
        "test_android_payload_publication.py"
        "::test_every_corpus_case_reaches_its_recorded_outcome",
        "test_android_payload_publication.py"
        "::test_every_stage_is_exercised_by_the_corpus",
    ),
    ("telemetry_refusals", "telemetry_refusals"): (
        "test_telemetry_refusal_contract.py"
        "::test_recorded_refusal_is_dispositioned_as_declared",
        "test_telemetry_refusal_contract.py"
        "::test_terminal_statuses_are_exactly_the_cases_declared_terminal",
    ),
    # Runtime-owned rather than vendored: the classification of the contract
    # above. The Android payload replays the same two files in
    # `delivery.rs::every_recorded_receiver_answer_reaches_its_declared_disposition`
    # and `::every_recorded_snapshot_answer_reaches_its_declared_disposition`,
    # which this registry cannot name because it records pytest node ids.
    ("telemetry_refusals", "dispositions"): (
        "test_telemetry_refusal_contract.py"
        "::test_the_disposition_table_classifies_the_version_it_was_written_for",
        "test_telemetry_refusal_contract.py"
        "::test_every_recorded_case_is_classified_under_the_route_that_records_it",
    ),
    # Driven through the stages after `authority`: its envelopes are v2's form.
    ("commissioned_safety_binding", "binding-vectors-v2"): (
        "test_commissioned_binding_vectors.py"
        "::test_accept_cases_reach_their_declared_state",
        "test_commissioned_binding_vectors.py"
        "::test_reject_cases_refuse_at_their_declared_stage",
    ),
    ("commissioned_safety_binding", "signature-set-vectors-v3"): (
        "test_commissioned_binding_vectors.py"
        "::test_v3_accepted_cases_reproduce_and_pass",
        "test_commissioned_binding_vectors.py"
        "::test_v3_reject_cases_refuse_at_their_declared_stage",
    ),
    ("commissioned_safety_binding", "sensor-source-vectors-v3"): (
        "test_sensor_source_vectors.py::test_inventory_case",
        "test_sensor_source_vectors.py::test_grammar_case",
        "test_sensor_source_vectors.py::test_revision_case",
    ),
    ("runtime_release_bundle", "vectors-v3"): (
        "test_release_signature_vectors.py::test_load_cases",
        "test_release_signature_vectors.py::test_install_cases",
        "test_release_signature_vectors.py::test_rollback_cases",
    ),
    # Driven like v2's corpus, and through the file loader re-signed in v3's form.
    ("commissioned_safety_binding", "proof-vectors-v3"): (
        "test_commissioned_binding_vectors.py"
        "::test_proof_accept_cases_reach_their_declared_state",
        "test_commissioned_binding_vectors.py"
        "::test_proof_reject_cases_refuse_at_their_declared_stage",
        "commissioning/test_circuit_leg_response.py"
        "::test_the_proof_corpus_through_the_loader",
    ),
    ("commissioned_safety_binding", "added-zone-vectors-v3"): (
        "test_commissioned_binding_vectors.py"
        "::test_added_zone_accept_cases_reach_their_declared_state",
        "test_commissioned_binding_vectors.py"
        "::test_added_zone_reject_cases_refuse_at_their_declared_stage",
    ),
    ("commissioned_safety_binding", "revision-misreadings-v2"): (
        "test_revision_rule_mutation_adequacy.py"
        "::test_the_corpus_refuses_every_misreading_of_the_rule",
    ),
    ("runtime_config_signing", "float-spelling-v1"): (
        "test_config_signature_float_spelling.py"
        "::test_the_signed_payload_spells_each_float_as_the_contract_does",
    ),
    # Only the installer cases are the runtime's; the backend cases are the
    # provisioning backend's, and the installer's `Accept` is held to the corpus.
    ("runtime_config_signing", "install-negotiation-v2"): (
        "test_config_install_negotiation.py"
        "::test_the_corpus_names_this_installer_s_accept_and_v2_type",
        "test_config_install_negotiation.py"
        "::test_each_installer_case_through_the_url_path",
        "test_config_install_negotiation.py"
        "::test_each_installer_case_through_the_content_type_check",
    ),
    ("safety_profile", "profiles"): (
        "commissioning/test_profiles.py::test_the_shipped_profile_set_is_the_vendored_one",
    ),
    ("safety_profile", "profile-load"): (
        "commissioning/test_profiles.py::test_profile_load_cases_agree_with_the_contract",
    ),
    ("safety_profile", "orphan-adoption-v2"): (
        "safety/test_orphan_adoption.py::test_case_through_the_machine",
        "safety/test_orphan_adoption.py::test_case_through_the_registry",
    ),
    ("evidence_exchange", "anchor-registration-v2"): (
        "evidence/test_registration.py"
        "::test_the_registration_reproduces_the_contract_vector_byte_for_byte",
        "evidence/test_registration.py"
        "::test_the_registration_carries_exactly_the_contract_field_set",
    ),
    ("evidence_exchange", "authority-key-registry-v2"): (
        "evidence/test_authority_key_registry_vectors.py"
        "::test_every_corpus_registry_is_decided_for_its_own_rule",
        "evidence/test_authority_key_registry_vectors.py"
        "::test_every_corpus_public_key_is_decided_for_its_own_clause",
        "evidence/test_authority_key_registry_vectors.py"
        "::test_every_corpus_selection_is_decided_by_purpose_and_key_id",
    ),
    ("evidence_exchange", "checkpoint"): (
        "evidence/test_delivery_ledger.py"
        "::test_the_checkpoint_reproduces_the_contract_vector_byte_for_byte",
    ),
    ("evidence_exchange", "commissioning-authorization"): (
        "evidence/test_registration.py"
        "::test_the_vector_reference_is_the_digest_of_the_complete_authorisation",
    ),
    ("evidence_exchange", "custody-acknowledgement"): (
        "evidence/test_ingest.py::test_the_registry_the_vectors_describe_reproduces_from_the_secrets",
        "evidence/test_ingest.py"
        "::test_a_key_id_naming_another_generation_is_refused_without_trial_verification",
    ),
    ("evidence_exchange", "delivery-envelope"): (
        "evidence/test_delivery_ledger.py"
        "::test_the_envelope_reproduces_the_contract_vector_byte_for_byte",
    ),
    ("evidence_exchange", "delivery-receipt-v2"): (
        "evidence/test_ingest.py::test_the_valid_receipt_verifies",
        "evidence/test_ingest.py::test_a_receipt_signed_with_the_epoch_key_is_refused",
        "evidence/test_ingest.py::test_a_non_contiguous_receipt_is_refused",
        "evidence/test_ingest.py::test_every_authority_artifact_case_replays_end_to_end",
        "evidence/test_ingest.py"
        "::test_the_embedded_registry_holds_the_keys_the_corpora_sign_under",
    ),
    ("evidence_exchange", "epoch-confirmation-v2"): (
        "evidence/test_ingest.py::test_the_valid_epoch_confirmation_verifies",
        "evidence/test_ingest.py::test_a_confirmation_signed_with_the_receipt_key_is_refused",
        "evidence/test_ingest.py::test_every_authority_artifact_case_replays_end_to_end",
    ),
    ("evidence_exchange", "evidence-disposition-v2"): (
        "evidence/test_disposition_vectors.py::test_anchor_cases",
        "evidence/test_disposition_vectors.py::test_overdue_cases",
        "evidence/test_disposition_vectors.py"
        "::test_the_runtime_canonical_form_reproduces_each_dispositions_bytes",
    ),
    ("evidence_exchange", "reoffer-restart-v3"): (
        "evidence/test_disposition_vectors.py::test_restart_cases",
    ),
    ("evidence_exchange_receiver_state", "custody-key-purpose"): (
        "evidence/test_ingest.py::test_a_key_id_held_for_another_purpose_is_refused_as_such",
        "evidence/test_ingest.py::test_the_same_artifact_is_unknown_key_when_no_purpose_holds_it",
    ),
    ("evidence", "canonical-form"): (
        "evidence/test_chain_producer.py::test_canonical_form_matches_the_contract_vector",
    ),
    ("evidence", "chain-row-v3"): (
        "evidence/test_v2_vectors.py::test_rows_chain_hash_and_verify",
        "evidence/test_v2_vectors.py::test_each_rejection_case_violates_exactly_the_rule_it_names",
    ),
    ("evidence", "event-id"): (
        "evidence/test_chain_producer.py::test_event_ids_match_the_contract_vector",
    ),
    ("evidence", "genesis"): (
        "evidence/test_chain_producer.py::test_genesis_matches_the_contract_vector",
    ),
    ("evidence", "key-rotation"): (
        "evidence/test_v2_vectors.py::test_rotation_proof_uses_the_neutral_context",
        "evidence/test_v2_vectors.py::test_rotation_is_dual_signed",
    ),
    ("gateway_api", "outbound-evidence"): (
        "evidence/test_outbound_route.py::test_the_carriage_reproduces_the_published_fixture",
        "evidence/test_outbound_route.py"
        "::test_the_published_acknowledgement_retires_the_published_checkpoint",
    ),
    # Its paging and token cases describe position-token paging, which the
    # runtime does not implement yet; the readings, action-log and bucket cases
    # are driven through the runtime.
    ("gateway_api", "export-rows-v2"): (
        "test_producer_time.py::test_the_reading_checks_reach_every_corpus_verdict",
        "test_producer_time.py::test_the_action_checks_reach_every_corpus_verdict",
        "test_producer_time.py::test_the_bucketed_export_reaches_every_corpus_bucket",
    ),
    ("gateway_api", "inbound-evidence"): (
        "evidence/test_inbound_route.py::test_the_runtime_verifies_the_published_inbound_fixture",
        "evidence/test_inbound_route.py"
        "::test_the_runtime_reproduces_the_published_acknowledgement_fixture",
    ),
    ("runtime_evidence_anchor", "runtime-anchor-v2"): (
        "evidence/test_anchor.py::test_derivations_match_the_contract_vectors",
    ),
    ("operator_socket", "approver-registry-v3"): (
        "test_approver_registry_socket_vectors.py::test_every_case",
    ),
    ("tier_c_approvers", "transitions"): (
        "test_approver_registry_transitions.py::test_every_scenario",
    ),
    ("tier_c_approvers", "phone-ingress-v2"): (
        "test_approver_phone_ingress_vectors.py"
        "::test_every_scenario_that_needs_no_enrolment_ask",
        "test_approver_phone_ingress_vectors.py"
        "::test_every_scenario_is_driven_or_named",
    ),
    ("lan_app_api", "reply-vectors-v2"): (
        "test_lan_reply_vectors.py::test_every_corpus_case_is_decided_at_its_step",
    ),
    # The runtime answers the disclosure check; the corpus's pairing, session,
    # reply-relay and response-matching cases are the gateway's.
    ("lan_app_api_admission", "admission"): (
        "test_lan_disclosure.py::test_every_runtime_request_case",
        "test_lan_disclosure.py::test_every_disclosure_case_the_runtime_decides",
    ),
    # The runtime authors the record and serves the readback; the record,
    # sequence and config cases are the gateway's receiving side.
    ("runtime_posture", "posture-v1"): (
        "test_posture_record.py"
        "::test_the_runtime_reproduces_every_accepted_record_byte_for_byte",
        "test_posture_record.py::test_the_readback_answers_every_corpus_case",
    ),
    ("operator_socket", "tier-c-reconcile-v2"): (
        "test_operator_socket_reconcile_vectors.py::test_operator_socket_sequence",
        "test_operator_socket_reconcile_vectors.py::test_operator_uid_cases",
    ),
    ("device_policy", "signature-set-vectors-v4"): (
        "test_device_policy_v4_vectors.py::test_the_verifier_decides_each_case_at_its_step",
        "test_device_policy_v4_vectors.py::test_the_direct_fetch_decides_each_case",
        "test_device_policy_v4_vectors.py::test_apply_policy_by_reference_decides_each_case",
        "test_device_policy_v4_vectors.py::test_the_load_at_start_decides_each_stored_case",
    ),
    ("runtime_config", "schema"): ("test_runtime_config_v2.py::test_document_case",),
    ("runtime_config", "schema-load"): (
        "test_runtime_config_v2.py::test_schema_load_case",
    ),
    ("runtime_config", "documents"): (
        "test_runtime_config_v2.py::test_document_case",
        "test_runtime_config_v2.py::test_document_case_through_the_file",
        "test_runtime_config_v2.py::test_migration_case",
    ),
    ("runtime_config_orchestration", "set-transitions"): (
        "config_set/test_set_transitions_vectors.py::test_each_case_reaches_its_verdicts_and_state",
        "config_set/test_set_transitions_vectors.py::test_every_verdict_and_outcome_is_reached",
    ),
    ("runtime_config_signing_v2", "signature-set-vectors-v2"): (
        "test_config_signature_v2.py::test_each_case_reaches_its_verdict",
        "test_config_signature_v2.py::test_the_signed_bytes_are_the_corpus_s",
    ),
    ("sensor_configuration", "schema-load"): (
        "test_sensor_config_schema.py"
        "::test_schema_load_conforms_to_the_vendored_contract_vectors",
    ),
    ("sensor_configuration", "protocol-config"): (
        "test_sensor_config_schema.py"
        "::test_protocol_config_conforms_to_the_vendored_contract_vectors",
    ),
    ("sensor_configuration", "sensor-entry"): (
        "test_sensor_config_schema.py"
        "::test_sensor_entry_conforms_to_the_vendored_contract_vectors",
    ),
    ("sensor_configuration", "sensor-id-v2"): (
        "test_sensor_configuration_v2_refusals.py::test_sensor_id_case",
    ),
    ("sensor_configuration", "refusals-v2"): (
        "test_sensor_configuration_v2_refusals.py::test_refusal_case",
    ),
    ("sensor_configuration", "calibration"): (
        "test_sensor_config_schema.py"
        "::test_calibration_conforms_to_the_vendored_contract_vectors",
    ),
    ("skills_package", "field-types"): (
        "test_skills_package_field_type_vectors.py::test_field_type_case",
    ),
    ("skills_package", "tier-b-policy"): (
        "test_skills_package_tier_b_vectors.py::test_tier_b_policy_case",
        "test_skills_package_tier_b_vectors.py"
        "::test_every_case_is_driven_and_every_rule_is_exercised",
    ),
    ("sensor_configuration", "protocol-definition"): (
        "test_sensor_config_schema.py"
        "::test_protocol_definition_conforms_to_the_vendored_contract_vectors",
    ),
    # The Android runtime's Rust admission reads the same file in its own test
    # (mobile/ori-runtime-mobile, admission_matches_the_contract_corpus).
    ("ed25519_key_admission", "vectors-v1"): (
        "test_ed25519_key_admission.py::test_admission_matches_the_contract_corpus",
        "test_ed25519_key_admission.py::test_every_keyless_signature_is_refused_for_its_key",
    ),
    # The Android runtime's verifier reads the same file in its own test
    # (mobile/ori-runtime-mobile, verification_matches_the_contract_corpus).
    ("ed25519_verification", "vectors-v1"): (
        "test_ed25519_verification_vectors.py::test_the_runtime_reaches_the_contract_verdict",
        "test_ed25519_verification_vectors.py::test_admission_is_what_refuses_the_refused_keys",
    ),
    ("firmware_telemetry", "fault-vectors-v3"): (
        "firmware/test_fault_v2.py::test_every_case_is_accepted_and_recorded",
        "firmware/test_fault_v2.py"
        "::test_every_refusal_is_refused_for_its_reason_and_consumes_nothing",
    ),
    ("firmware_telemetry", "fault-count-vectors-v3"): (
        "firmware/test_fault_count_v3.py"
        "::test_every_count_is_accepted_and_recorded_with_its_count",
        "firmware/test_fault_count_v3.py"
        "::test_every_refused_count_is_refused_for_its_reason_and_consumes_nothing",
    ),
    ("firmware_telemetry", "controller-profile-vectors-v2"): (
        "firmware/test_controller_profiles.py"
        "::test_every_document_is_held_with_its_canonical_bytes_and_digest",
        "firmware/test_controller_profiles.py"
        "::test_every_refused_document_is_refused_by_the_grammar",
        "firmware/test_controller_profiles.py"
        "::test_every_non_canonical_byte_string_is_refused_on_its_bytes",
        "firmware/test_controller_profiles.py"
        "::test_every_interpretation_through_the_gate",
        "firmware/test_controller_profiles.py::test_every_range_case_through_the_gate",
        "firmware/test_controller_profiles.py"
        "::test_every_agreement_case_through_the_gate",
        "firmware/test_controller_profiles.py::test_every_state_case_through_the_gate",
    ),
    ("firmware_telemetry", "manifest-vectors-v3"): (
        "firmware/test_manifest_vectors_v2.py::test_every_accepted_case_registers",
        "firmware/test_manifest_vectors_v2.py"
        "::test_every_refusal_is_refused_for_its_reason_and_stores_nothing",
    ),
    ("firmware_telemetry", "envelope-vectors-v2"): (
        "firmware/test_envelope_vectors_v2.py::test_every_accepted_case_is_accepted",
        "firmware/test_envelope_vectors_v2.py"
        "::test_every_refusal_is_refused_for_its_reason_and_becomes_nothing",
    ),
    ("firmware_telemetry", "reading-age-vectors-v2"): (
        "firmware/test_reading_age_vectors_v2.py::test_every_query_is_reproduced",
    ),
    ("evidence_exchange_receiver_state", "restated-records-v3"): (
        "evidence/test_restated_records_vectors.py::test_every_restated_record_case",
        "evidence/test_restated_records_vectors.py"
        "::test_the_corpus_material_is_what_the_runtime_derives",
    ),
    ("evidence_exchange_receiver_state", "epoch-return-v3"): (
        "evidence/test_epoch_return_vectors.py::test_every_epoch_return_case",
        "evidence/test_epoch_return_vectors.py"
        "::test_the_corpus_shares_restated_records_material",
    ),
    ("gateway_evidence_carriage", "inbound-retirement-v1"): (
        "evidence/test_inbound_restatements.py"
        "::test_the_runtime_refuses_with_exactly_the_carriage_vocabulary",
        "evidence/test_inbound_restatements.py"
        "::test_each_answer_the_runtime_gives_is_the_one_the_courier_reads",
    ),
    # Only `conditions["evidence_application_storage_fault"]` is consumed: the
    # snapshot is runtime-health/v3 in shape and carries that one v4 signal.
    # The rest of the corpus is v4's, unexercised until the runtime adopts it.
    ("runtime_health", "health-vectors-v4"): (
        "test_health_status_fold.py"
        "::test_the_storage_fault_folds_at_runtime_health_v4s_severity",
    ),
    # `event_intake_cases` only: the other v5 members are not served yet.
    ("runtime_health", "delta-vectors-v5"): (
        "test_event_intake_health.py::test_the_checker_draws_each_corpus_verdict",
    ),
    ("firmware_commands", "command-vectors-v2"): (
        "firmware/test_commands.py::test_signer_reproduces_vector_bytes",
        "firmware/test_commands.py::test_signer_never_produces_a_refused_signature",
        "firmware/test_commands.py::test_each_signer_reproduces_only_its_own_purpose",
    ),
    # S1 only: the S2 and S3 cases are asserted never produced, not signed.
    ("firmware_commands", "signature-set-vectors-v3"): (
        "firmware/test_commands_v3.py::test_the_runtime_reproduces_every_s1_message",
        "firmware/test_commands_v3.py::test_the_runtime_never_produces_a_refused_message",
        "firmware/test_commands_v3.py::test_the_runtime_never_signs_a_later_step",
    ),
    ("firmware_commands", "liveness-at-v-1-vectors-v2"): (
        "firmware/test_liveness_vectors.py"
        "::test_production_signer_reproduces_the_whole_wire_message",
        "firmware/test_liveness_vectors.py"
        "::test_the_builder_refuses_what_the_device_must_refuse",
    ),
    ("firmware_commands", "liveness-vectors-v2"): (
        "firmware/test_liveness_v2.py::test_the_signer_reproduces_every_accepted_case",
        "firmware/test_liveness_v2.py"
        "::test_the_builder_refuses_every_nonce_the_grammar_refuses",
    ),
    # The `replies` cases the runtime produces (the encrypted export error and
    # the node heartbeat), and the inbound acknowledgement of `envelopes`, are
    # met by its own encoders at the bounds named, not reproduced byte for
    # byte. The reasoning, enrichment and gateway heartbeat replies are the
    # gateway's to build; the enrichment response size cases are skipped, as
    # no runtime subscriber reads that topic.
    # Every case goes through the scanner, and each topic the runtime reads
    # through its own entry point; the decrypted plaintext through decrypt.
    ("gateway_api", "payload-members-v3"): (
        "test_gateway_payload_members.py::test_every_case_reaches_its_verdict",
        "test_gateway_payload_members.py::test_the_runtimes_member_sets_are_the_contracts",
        "test_gateway_payload_members.py"
        "::test_the_inbound_route_refuses_each_case_for_its_reason",
        "test_gateway_payload_members.py"
        "::test_the_ack_route_refuses_each_case_for_its_reason",
        "test_gateway_payload_members.py"
        "::test_the_export_responder_reads_no_refused_request",
        "test_gateway_payload_members.py"
        "::test_the_heartbeat_subscriber_reads_no_refused_heartbeat",
    ),
    # The runtime seals and never opens; the reader verdicts are the gateway's.
    ("gateway_api", "export-encryption-v2"): (
        "test_gateway_export_encryption.py"
        "::test_each_key_id_is_derived_as_the_contract_states",
        "test_gateway_export_encryption.py"
        "::test_derivation_trims_exactly_the_contracts_white_space",
        "test_gateway_export_encryption.py"
        "::test_the_secret_floor_starts_or_refuses_as_the_contract_states",
        "test_gateway_export_encryption.py::test_the_known_answer_is_reproduced",
        "test_gateway_export_encryption.py"
        "::test_an_accepted_response_is_what_the_runtime_seals",
    ),
    ("gateway_api", "health-transition-baselines-v2"): (
        "test_health_transition_baselines.py"
        "::test_every_snapshot_writes_critical_and_leaves_the_v2_5_0_set",
        "test_health_transition_baselines.py"
        "::test_the_export_keeps_every_baseline_member_at_its_type",
    ),
    ("gateway_api", "replay-v2"): (
        "test_gateway_replay_vectors.py::test_every_replay_case",
    ),
    ("gateway_api", "payload-size-v3"): (
        "test_gateway_payload_bounds.py::test_a_size_case_reaches_its_verdict",
        "test_gateway_payload_bounds.py::test_the_table_is_the_contract_table",
        "test_gateway_payload_bounds.py"
        "::test_export_pages_fill_as_the_contract_pages_them",
        "test_gateway_payload_bounds.py::test_the_responder_pages_the_corpus_cases",
        "test_gateway_payload_bounds.py"
        "::test_an_evidence_envelope_at_its_bounds_is_judged_as_the_contract_judges_it",
        "test_gateway_payload_bounds.py"
        "::test_an_encrypted_export_error_fits_the_floor_at_its_bounds",
        "test_gateway_payload_bounds.py"
        "::test_a_runtime_heartbeat_with_no_triggers_fits_the_floor_at_its_bounds",
    ),
    # The runtime builds the node heartbeat's evidence block, so the corpus is
    # held from the producer side: every case through the real publisher.
    ("gateway_api", "heartbeat-evidence-v2"): (
        "test_heartbeat_evidence_vectors.py"
        "::test_every_admitted_block_is_published_unchanged",
        "test_heartbeat_evidence_vectors.py::test_no_refused_block_reaches_the_wire",
    ),
}

#: Vendored vectors this runtime cannot exercise yet.
#:
#: Vendoring proves nothing on its own. The set is drift-checked, which is worth
#: having, but a file nothing reads is a file whose invariant is unproven -- and
#: one that reads as covered because it sits beside files that are. Each entry
#: records who is responsible, whether a proof exists yet, and where that is
#: tracked, because naming a repository says who is answerable rather than that
#: the work is done.
VECTOR_EXEMPTIONS = {
    ("firmware_telemetry", "signing-domain-vectors-v3"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#1427",
        "reason": (
            "firmware-telemetry/v3 device-key domains: the domains a declaring "
            "device signs its manifest, envelope, fault and maintenance event "
            "under. The runtime implements none and refuses a manifest carrying "
            "device_key_domains as an unknown member; vendored so the drift "
            "check holds the bytes that implementation must match."
        ),
    },
    ("evidence", "gap-record-v3"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#1404",
        "reason": (
            "evidence/v3 row retention's gap record: what a compacted ledger "
            "signs for the rows it removed. The runtime does not compact its "
            "ledger yet, so nothing here produces or verifies one; vendored so "
            "the drift check holds the bytes that implementation must match."
        ),
    },
    ("commissioned_safety_binding", "operating-condition-vectors-v3"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#773",
        "reason": (
            "safety-profile/v2's operating condition for the lower-bound kind: "
            "when a pair's operating state is running, stopped or unknown. The "
            "runtime implements no lower-bound profile yet, so nothing here "
            "judges an operating state; vendored so the drift check holds the "
            "bytes that implementation must match."
        ),
    },
    ("gateway_api", "health-transition-v2"): {
        "owner": "the site gateway",
        "status": "proof_pending",
        "tracking": "ori-gateway#127",
        "reason": (
            "How a gateway reads a runtime's health export while runtimes move "
            "from runtime-health/v3 to v4. The runtime is the producer; its side "
            "is the baselines corpus, which test_health_transition_baselines.py "
            "consumes."
        ),
    },
    ("evidence_exchange", "routing-projection-v2"): {
        "owner": "the site gateway",
        "status": "proof_pending",
        "tracking": "ori-gateway#94",
        "reason": (
            "Courier-side. Each case is an artifact as a courier sees it and "
            "whether its routing projection is present; the runtime produces "
            "artifacts and routes none. Vendored so the drift check covers "
            "the bytes the courier must match."
        ),
    },
    ("evidence_exchange_receiver_state", "anchor-quarantine"): {
        "owner": "the evidence authority",
        "status": "proof_pending",
        "tracking": "ori-runtime#372",
        "reason": (
            "Authority-side. Its receiver_state is `held_anchors`, the registry "
            "an evidence authority keeps of other devices' anchors, and the "
            "outcome is that authority refusing to rebind one. This runtime "
            "produces its own registration and never holds another device's "
            "anchor, so there is no code path here to drive."
        ),
    },
    ("evidence_exchange_receiver_state", "commissioning-resolution-v2"): {
        "owner": "the evidence authority",
        "status": "proof_pending",
        "tracking": "ori-specs#130",
        "reason": (
            "Authority-side. Its receiver_state is the set of commissioning "
            "authorisations the evidence authority holds, delivered to it "
            "through the commissioning path the device never sees, and the "
            "outcome is that authority resolving a registration's "
            "commissioning_digest against them. This runtime holds no "
            "authorisation -- it holds only the digest as a reference -- so "
            "there is no resolution here to drive. Vendored so the drift check "
            "covers the bytes the authority must match."
        ),
    },
    ("gateway_evidence_carriage", "return-path"): {
        "owner": "the site gateway",
        "status": "proof_pending",
        "tracking": "ori-gateway#132",
        "reason": (
            "Courier-side. Each sequence replays a site gateway's per-device "
            "return queue and its declared carriage; the runtime receives "
            "what a lane delivers and keeps no queue of its own."
        ),
    },
    ("gateway_evidence_carriage", "site-health-evidence-delivery"): {
        "owner": "the site gateway",
        "status": "proof_pending",
        "tracking": "ori-gateway#103",
        "reason": (
            "Courier-side. The `evidence_delivery` projection is the site "
            "gateway's health view of each device's delivery; the runtime "
            "reports its own health and projects no site."
        ),
    },
    ("safety_profile", "activation"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#324",
        "reason": (
            "Profile activation on accepted zones is the safety registry, not "
            "yet built. The binding verifier consumes the profile set for its "
            "trip-point bound; activation, evaluation and trip state do not "
            "exist in the runtime, so nothing here can drive these cases."
        ),
    },
    ("safety_profile", "evaluation"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#324",
        "reason": "Profile evaluation is the safety registry, not yet built.",
    },
    ("safety_profile", "lifecycle"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#324",
        "reason": "Trip state and its transitions are the safety registry, not yet built.",
    },
    ("safety_profile", "legacy-actions"): {
        "owner": "the runtime",
        "status": "proof_pending",
        "tracking": "ori-runtime#324",
        "reason": (
            "The migration of the three actuator-specific names to outcomes "
            "lands with the safety registry; the actuation seam resolves "
            "outcomes but the legacy names are not yet retired."
        ),
    },
}


def _vendored_vectors() -> set[tuple[str, str]]:
    return {
        (path.parent.name, path.stem)
        for path in VECTORS.rglob("*.json")
        if path.stem != "MANIFEST"
    }


def _module_source(module: str) -> str:
    path = pathlib.Path(__file__).resolve().parent.parent / module
    return path.read_text() if path.is_file() else ""


def test_every_vendored_vector_is_classified_exactly_once() -> None:
    """A vendored vector is either consumed here or accounted for precisely.

    This is the failure mode the vendoring work was filed against: files
    arriving in the tree, passing the drift check, and quietly implying a
    coverage that does not exist. Adding a vector forces a decision rather than
    allowing silent accumulation.
    """
    vendored = _vendored_vectors()
    assert vendored, "no vectors are vendored"

    consumed = set(VECTOR_CONSUMERS)
    exempt = set(VECTOR_EXEMPTIONS)

    assert not (consumed & exempt), (
        f"a vector is recorded as both consumed and exempt: {sorted(consumed & exempt)}"
    )
    assert vendored <= consumed | exempt, (
        "vendored vectors that nothing consumes and nothing explains: "
        f"{sorted(vendored - (consumed | exempt))}"
    )
    assert (consumed | exempt) <= vendored, (
        "the registry names vectors that are not vendored: "
        f"{sorted((consumed | exempt) - vendored)}"
    )


def test_every_named_consumer_resolves_to_a_test_that_reads_its_vector() -> None:
    """Each consumer entry must resolve, and its module must load that vector.

    Two checks, and neither is the whole claim. Resolving the function refuses a
    plausible name that no longer exists; requiring the module to load the
    vector refuses an entry pointed at a test that could never have read it,
    which is how the checkpoint entry was wrong on its first writing.

    What this cannot establish is that the named test asserts anything about
    what it read -- replacing its body with `pass` leaves the mapping resolvable
    and the load in place -- nor that the vector's other cases are covered. Both
    are review obligations, and the registry is the artefact a reviewer checks
    rather than a substitute for checking.
    """
    for vector, references in sorted(VECTOR_CONSUMERS.items()):
        assert references, f"{vector}: no consumer named"
        stem = vector[1]
        for reference in references:
            module, _, name = reference.partition("::")
            assert name, f"{vector}: consumer reference {reference!r} has no test name"
            source = _module_source(module)
            assert source, f"{vector}: consumer names a missing module {module}"
            defined = {
                node.name
                for node in ast.walk(ast.parse(source))
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            assert name in defined, f"{vector}: {module} defines no {name}"
            assert stem in source, (
                f"{vector}: {module} never loads {stem}, so {name} cannot read it"
            )


def test_every_exemption_records_owner_status_tracking_and_reason() -> None:
    """`proof_pending` must never read as conformance.

    The four fields are separate on purpose. An entry naming a role says who is
    answerable; only `proven_elsewhere` says a proof exists. An earlier revision
    conflated the two by asserting only that a repository was named.
    """
    for vector, entry in sorted(VECTOR_EXEMPTIONS.items()):
        assert set(entry) == EXEMPTION_FIELDS, (
            f"{vector}: exemption fields are {sorted(entry)}, "
            f"expected {sorted(EXEMPTION_FIELDS)}"
        )
        for field in EXEMPTION_FIELDS:
            assert str(entry[field]).strip(), f"{vector}: {field} is empty"
        assert entry["owner"] in EXEMPTION_OWNERS, (
            f"{vector}: owner {entry['owner']!r} is not one of the declared "
            f"roles {sorted(EXEMPTION_OWNERS)}; an accounting note must not "
            "name an implementation"
        )
        assert entry["status"] in EXEMPTION_STATUSES, (
            f"{vector}: unrecognised status {entry['status']!r}"
        )
        assert "#" in entry["tracking"], (
            f"{vector}: tracking must name an issue, got {entry['tracking']!r}"
        )


def test_no_pending_proof_claims_a_proof_exists_elsewhere() -> None:
    """Applies to every `proof_pending` entry, not to a list of today's two.

    A rule written against named entries stops covering the next one, which is
    the moment it is most needed: a new exemption is exactly when someone is
    deciding how much the accounting has to say.
    """
    pending = {
        vector: entry
        for vector, entry in VECTOR_EXEMPTIONS.items()
        if entry["status"] == "proof_pending"
    }
    assert pending, "no pending exemptions; drop this test rather than weaken it"
    for vector, entry in sorted(pending.items()):
        assert "proven" not in entry["reason"].lower(), (
            f"{vector}: the reason must explain why it cannot be exercised "
            "here, not assert a proof elsewhere"
        )
