# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Operator-facing output must not give the operator a role in the evidence path.

The evidence a device produces constrains the conduct of the site running it.
That only means something while the site cannot reach, influence, or be asked
to carry the record.

What is protectable is narrow, and stating it precisely matters more than
stating it broadly:

  MUST NOT appear — an implementation identity, an endpoint, a deployment
  location, a credential, a key-custody detail, an administrative surface, or
  any instruction implying the operator transfers, registers or forwards
  something.

  MAY appear, and should — generic delivery health, so an operator can see that
  evidence is degraded without learning who it is degraded toward.

Abstract existence is not on that list and cannot be: this runtime is open
source and ships a public contract, so a reader can infer an independent
authority exists. Promising otherwise would be an assertion the repository
itself disproves.

The private component's name is deliberately absent from this file. Writing it
here to assert its absence elsewhere would publish it in a public repository.
Real names arrive through ORI_DISCLOSURE_DENYLIST so a private CI can assert
against them without this repo carrying them.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import logging
import os
import pathlib
import re
import shutil
import subprocess
import tomllib
import zipfile
from collections.abc import Iterable, Iterator, Sequence

import pytest

from ori.security.evidence import policy as evidence_module
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor

PACKAGE_ROOT = pathlib.Path(evidence_module.__file__).resolve().parent.parent.parent
REPO_ROOT = PACKAGE_ROOT.parent
EVIDENCE_CHANNELS = re.compile(r"\[(?:evidence|confirmation)\]")


# --------------------------------------------------------------------------
# 1. AST enumeration — not a regex over source
# --------------------------------------------------------------------------
#
# Matching `logger.<level>("...")` textually would not do. A single-quoted
# string, an f-string, a module-level alias, a LoggerAdapter, or a message built
# from a variable each bypass such a pattern, and a scan that misses them proves
# nothing about what it did not find. Walking the AST removes the bypasses and,
# more importantly, makes an unresolvable message a *reported finding* rather
# than a silent miss.


LOG_LEVELS = {"debug", "info", "warning", "error", "critical", "exception", "log"}


def _static_text(node: ast.AST) -> str | None:
    """Best-effort literal text of a log message argument.

    Returns None when the message cannot be resolved statically, which is
    itself something the caller must surface rather than skip.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):  # f-string
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            else:
                parts.append("{...}")
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _static_text(node.left), _static_text(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _log_calls(path: pathlib.Path) -> list[tuple[str, int, str | None]]:
    """Every logging call in *path*, whatever the call is spelled as."""
    tree = ast.parse(path.read_text(errors="ignore"))
    found: list[tuple[str, int, str | None]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr not in LOG_LEVELS:
            continue
        # Any receiver: `logger`, `log`, `self._log`, an adapter, an alias.
        args = node.args
        if func.attr == "log" and args:
            args = args[1:]  # logger.log(level, msg, ...)
        message = _static_text(args[0]) if args else None
        found.append((func.attr, node.lineno, message))
    return found


def _evidence_modules() -> list[pathlib.Path]:
    modules = [
        path
        for path in PACKAGE_ROOT.rglob("*.py")
        if EVIDENCE_CHANNELS.search(path.read_text(errors="ignore"))
    ]
    assert modules, "no module logs on the evidence path; the scanner is broken"
    return modules


def _operator_messages() -> list[tuple[str, int, str]]:
    """Every resolved message an operator can see, at any level.

    No level is excluded. `logging.level: INFO` is the default and DEBUG is a
    documented operator choice, so an audit that skips a level is an audit with
    a hole the configuration file tells you how to open. Excluding DEBUG on the
    grounds that it is only for developers contradicts itself: a level an
    operator is documented as being able to turn on is operator-visible.
    """
    out = []
    for path in _evidence_modules():
        name = str(path.relative_to(PACKAGE_ROOT))
        for level, lineno, message in _log_calls(path):
            if message and EVIDENCE_CHANNELS.match(message):
                out.append((name, lineno, message))
    return out


EVIDENCE_DEDICATED_MODULES = (
    "security/evidence/first_party.py",
    "security/evidence/policy.py",
    "security/firmware/confirmation.py",
    "security/firmware/reconciliation.py",
)


def test_evidence_dedicated_modules_do_not_log_at_debug_at_all():
    """Whole-module rule, so a dynamically built message cannot hide behind it.

    Matching the `[evidence]` prefix only works on messages that resolve
    statically. In a module whose entire purpose is the evidence path, the
    prefix is not needed to know the message belongs to it — so the rule is
    the module, not the string.
    """
    offenders = []
    for name in EVIDENCE_DEDICATED_MODULES:
        path = PACKAGE_ROOT / name
        assert path.exists(), f"{name} moved; update EVIDENCE_DEDICATED_MODULES"
        offenders += [
            f"{name}:{lineno}"
            for level, lineno, _ in _log_calls(path)
            if level == "debug"
        ]
    assert not offenders, (
        "DEBUG logging in a module dedicated to the evidence path. DEBUG is "
        f"operator-selectable; say it at INFO and register it: {offenders}"
    )


def test_no_evidence_channel_logs_at_debug():
    """Nothing on this path logs at DEBUG, so the registry cannot be bypassed.

    Registering DEBUG messages would work too, but forbidding them is the
    stronger rule: DEBUG existed on this path only to hold tracebacks, and
    those are gone. A future `logger.debug("[evidence] connected to ...")`
    fails here rather than slipping past the reviewed set.
    """
    offenders = [
        f"{path.relative_to(PACKAGE_ROOT)}:{lineno} {message!r}"
        for path in _evidence_modules()
        for level, lineno, message in _log_calls(path)
        if level == "debug" and message and EVIDENCE_CHANNELS.match(message)
    ]
    assert not offenders, (
        "evidence-path DEBUG logging; DEBUG is operator-selectable, so say it "
        f"at INFO and register the message instead: {offenders}"
    )


def test_every_evidence_message_resolves_statically():
    """An unresolvable message is a hole, not something to skip over."""
    # DEBUG is not exempt. `logging.level: DEBUG` is a documented operator
    # choice, so an unresolved DEBUG message is an unaudited operator-visible
    # message — `logger.debug(f"[evidence] connected to {endpoint}")` would
    # otherwise pass both this check and the channel-prefix one.
    unresolved = [
        f"{path.relative_to(PACKAGE_ROOT)}:{lineno} ({level})"
        for path in _evidence_modules()
        for level, lineno, message in _log_calls(path)
        if message is None
    ]
    assert not unresolved, (
        "these log calls build their message dynamically, so this file cannot "
        f"audit them; review and add them to the registry: {unresolved}"
    )


# --------------------------------------------------------------------------
# 2. Positive allowlist — a closed set, not another denylist
# --------------------------------------------------------------------------
#
# The previous revision called a list of prohibited regexes a "positive
# allowlist", which it plainly was not. This is the real thing: every message
# an operator can see on the evidence path, reviewed. A new or reworded message
# fails here until someone looks at it.

REVIEWED_OPERATOR_MESSAGES = frozenset(
    {
        # Reviewed: an unusable custody secret; the variable is a fixed
        # reason naming a setting or environment variable, never a value.
        "[evidence] %s; no custody acknowledgement will verify (custody_unconfigured)",
        # Reviewed: names the configured environment variable, not its value.
        "[evidence] evidence signing is enabled but the device-secret environment variable %s is empty or unset; nothing is signed until a random install secret (not just the device serial) is provisioned (signing_unavailable)",
        "[evidence] %d contributor record(s) name a holder whose action-log row was never written",
        "[evidence] action_log id=%s is a %r record marked for attestation; refused",
        "[evidence] could not refuse action_log row (%s)",
        # Reviewed: the ledger's boot counter could not be read or claimed; the
        # only variable is safe_failure_reason's sanitised exception type.
        "[evidence] boot generation unavailable (%s); no posture record is signed",
        "[evidence] %d delivery ledger row(s) hold a courier answer this release does not recognise; their acknowledgements are refused until the rows are repaired",
        # Reviewed: an action_log id, a tier letter, and a reason drawn from
        # this module's own closed set describing why a licence could not be
        # replayed. No private component, endpoint, key or holder appears, and
        # the reason text is written here rather than taken from an exception.
        "[evidence] refusing to attest action id=%s tier=%s: %s",
        # INFO and above. Reviewed: counts, a sanitised exception type, and
        # this device's own local path and own anchor — nothing about who else
        # holds a copy.
        "[evidence] evidence signing is unavailable (%s); Tier C/D "
        "actions continue and are recorded as attestation gaps until "
        "signing is restored.",
        # Reviewed: this device's own registration state, with a sanitised
        # reason or an exception type name. No reference, epoch, endpoint or
        # party, and nothing about who confirms a registration.
        "[evidence] anchor registration could not be reconciled (%s); "
        "the next interval retries",
        "[evidence] anchor registration sealed for the current epoch; "
        "awaiting its confirmation",
        "[evidence] registration status read failed (%s)",
        "[evidence] the commissioning reference could not be read (%s); "
        "the next interval retries",
        # Reviewed: a sanitised failure reason for a local handle. No path,
        # no identity, no exception detail.
        "[evidence] an evidence handle did not close cleanly (%s)",
        # Reviewed: both report that a local read of this device's own state
        # failed, with a sanitised reason. Neither names a path, an identity,
        # or anything about who receives evidence.
        "[evidence] chain head read failed (%s)",
        "[evidence] pending count read failed (%s)",
        "[evidence] awaiting-receipt read failed (%s)",
        "[evidence] refusal summary read failed (%s)",
        # Reviewed: a closed posture token and a statement about this device's
        # own behaviour. Names no authority, registry location, or party.
        "[evidence] hardened posture cannot establish evidence "
        "trust (%s); evidence is recorded locally and reported "
        "degraded, and Tier C/D actions are unaffected",
        "[evidence] evidence trust is not established (%s); "
        "receipts and custody will be refused until it is",
        # Reviewed: a refusal rule from the loader's closed vocabulary, never
        # the exception text, and a statement about this device's behaviour.
        # Names no key, holder, path or party.
        "[evidence] the release's authority keys are refused (%s); "
        "no authority artifact will verify",
        # Reviewed: says only that this device's own high-water mark was not
        # advanced, and that it will retry. Nothing about who receives a
        # checkpoint, or that anyone does.
        "[evidence] could not issue a checkpoint (%s); the high-water "
        "mark is unchanged and the next interval will retry",
        # Reviewed: says only that a local callback raised. Names no route,
        # no topic, no party, and carries no exception detail.
        "[evidence] sealed listener failed",
        "[confirmation] startup drain: %d of %d devices confirmed",
        "[confirmation] reconciled %d of %d outstanding obligations",
        "[evidence] failed to sign action_log id=%s tier=%s",
        # Reviewed: a proposal identifier, a count, a sanitised failure
        # category, and refusal reasons written in declined.py as fixed text
        # beside the proposal's identifier and decision state.
        "[evidence] failed to sign declined proposal %s",
        "[evidence] declined proposal %s was not attested (%s); a later process attests it",
        "[evidence] declined proposal not attested: %s",
        "[evidence] %d declined proposal(s) cannot be attested: %s",
        "[evidence] the declined-proposal scan failed (%s); the next start retries",
        "[evidence] the declined-proposal read did not finish within %.0fs; the next start retries",
        "[evidence] failed to record reconciliation for action id=%s",
        "[evidence] startup reconciliation: %d repaired, %d still unsigned",
        "[evidence] reconciliation scan failed",
        "[evidence] attestation summary read failed",
        "[confirmation] confirmation authority unreachable for %s epoch %s; "
        "remaining confirmation_pending",
        "[confirmation] reconciling %s failed",
        "[confirmation] no confirmed epoch for %s; epoch %s stays "
        "confirmation_pending: no path yet registers a firmware anchor "
        "with the evidence authority, so no confirmation can arrive",
        "[confirmation] epoch disagreement for %s: runtime %s, evidence "
        "store %s; quarantining for operator review",
        "[confirmation] no coordinator available; leaving firmware "
        "evidence for %s pending",
        "[confirmation] reconciling %s failed; leaving evidence pending",
        "[confirmation] failed to list pending confirmations",
        "[confirmation] reconciliation cycle failed",
        "[confirmation] pending obligations fill the %d-row window; "
        "devices beyond it wait for earlier ones to resolve",
        # Reviewed: an artifact type from the closed inbound set, a fixed
        # stage phrase, and a sanitised failure category. No path, identity,
        # key, digest or exception text.
        "[evidence] the store failed while %s a %s (%s); nothing was decided from it",
        "[evidence] the receiver failed while %s a %s (%s); nothing was decided from it",
        "[evidence] rollback failed (%s)",
        # Reviewed: a sanitised category and this device's own behaviour.
        "[evidence] a failed connection did not close (%s)",
        "[evidence] the store could not be reopened (%s); the next use retries",
        "[evidence] a transaction was left open; reopening",
        # Reviewed: a row id or a count, a sanitised category, and the fixed
        # text of ForeignIdentityError, which quotes no device id.
        "[evidence] action id=%s is not attested: %s",
        "[evidence] other identities' records could not be counted (%s)",
        "[evidence] %d action(s) of another device identity, or of none "
        "recorded, stay unattested: this identity signs only its own",
        "[evidence] %d declined proposal(s) of another device identity are "
        "not attested by this one",
    }
)


def test_operator_messages_are_all_reviewed():
    """The allowlist is closed: an unreviewed message fails."""
    seen = {message for _, _, message in _operator_messages()}
    unreviewed = seen - REVIEWED_OPERATOR_MESSAGES
    assert not unreviewed, (
        "new or reworded operator-facing evidence messages. Review each against "
        "the disclosure rules, then add it to REVIEWED_OPERATOR_MESSAGES: "
        f"{sorted(unreviewed)}"
    )


def test_the_allowlist_has_no_dead_entries():
    """A registry that drifts from the code stops being a review record."""
    seen = {message for _, _, message in _operator_messages()}
    stale = REVIEWED_OPERATOR_MESSAGES - seen
    assert not stale, f"registry entries no longer emitted anywhere: {sorted(stale)}"


# --------------------------------------------------------------------------
# 3. Behavioural capture — what actually reaches the journal
# --------------------------------------------------------------------------
#
# Static text was never the whole surface. `exc_info=True` attaches an exception
# whose text the format string does not contain: an ImportError for the
# configured artifact carries the private module name, and an error from the
# loaded object can carry its distribution path or shared-library filename.


POISON = "zzz_private_evidence_impl_probe"


def _capture(level: int):
    """Attach one handler and return a restore that removes only it.

    Clearing `logger.handlers` would remove handlers belonging to the test
    runner and to other fixtures, so a later test could lose logging it
    depends on and pass for the wrong reason.
    """
    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setLevel(level)
    touched = []
    for name in (
        "ori.security.evidence",
        "ori.security.firmware.confirmation",
        "ori.security.firmware.reconciliation",
        "ori.runtime",
    ):
        logger = logging.getLogger(name)
        touched.append((logger, logger.level))
        logger.addHandler(handler)
        logger.setLevel(level)

    def restore() -> None:
        for logger, previous in touched:
            logger.removeHandler(handler)
            logger.setLevel(previous)

    return buffer, restore


@pytest.mark.asyncio
async def test_a_failing_evidence_open_discloses_nothing_to_the_operator(
    monkeypatch, tmp_path
):
    """The traceback, not the message, was the leak.

    Reproduced before it was fixed: a configured path reached the operator's
    journal through `exc_info=True`, where auditing every format string would
    never have found it. The loader that leaked it is gone, but the surface is
    not -- a first-party open still fails against real paths, and must still say
    nothing about them.
    """
    poisoned_dir = tmp_path / POISON
    poisoned_dir.mkdir()
    key_path = poisoned_dir / "e.key"
    key_path.write_bytes(b"not a sealed key")
    buffer, restore = _capture(logging.WARNING)
    attestor: FirstPartyEvidenceAttestor | None = None
    try:
        attestor = FirstPartyEvidenceAttestor(
            db_path=str(poisoned_dir / "e.db"),
            key_path=str(key_path),
            device_secret="secret",
            device_id="dev-1",
        )
        assert await attestor.start() is False
        assert POISON not in buffer.getvalue(), (
            "a configured path reached the operator's journal"
        )
    finally:
        restore()
        # Guarded: a constructor failure must report itself, not be replaced by
        # an UnboundLocalError raised while tearing down what was never built.
        if attestor is not None:
            attestor.close()


@pytest.mark.asyncio
async def test_nothing_discloses_even_at_debug(monkeypatch, tmp_path):
    """DEBUG is an operator-selectable level, so it is not a private channel.

    Relocating detail there does not protect it; only not producing it does.
    """
    poisoned_dir = tmp_path / POISON
    poisoned_dir.mkdir()
    key_path = poisoned_dir / "e.key"
    key_path.write_bytes(b"not a sealed key")
    buffer, restore = _capture(logging.DEBUG)
    attestor: FirstPartyEvidenceAttestor | None = None
    try:
        attestor = FirstPartyEvidenceAttestor(
            db_path=str(poisoned_dir / "e.db"),
            key_path=str(key_path),
            device_secret="secret",
            device_id="dev-1",
        )
        assert await attestor.start() is False
        assert POISON not in buffer.getvalue(), (
            "a configured path reached the operator's journal at DEBUG"
        )
    finally:
        restore()
        # Guarded: a constructor failure must report itself, not be replaced by
        # an UnboundLocalError raised while tearing down what was never built.
        if attestor is not None:
            attestor.close()


def test_no_evidence_path_logging_attaches_an_exception():
    """`exc_info` at any level, including DEBUG.

    `logging.level: DEBUG` is a documented operator choice, so DEBUG is not a
    private channel and relocating a traceback there enforces nothing. Auditing
    the resulting text would be endless; forbidding the attachment is one rule
    that holds for exceptions nobody has thought of yet.
    """
    offenders = []
    for path in _evidence_modules():
        tree = ast.parse(path.read_text(errors="ignore"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not isinstance(func, ast.Attribute) or func.attr not in LOG_LEVELS:
                continue
            message = _static_text(node.args[0]) if node.args else None
            if not (message and EVIDENCE_CHANNELS.match(message)):
                continue
            for keyword in node.keywords:
                if keyword.arg == "exc_info":
                    offenders.append(f"{path.relative_to(PACKAGE_ROOT)}:{node.lineno}")
            if func.attr == "exception":
                offenders.append(
                    f"{path.relative_to(PACKAGE_ROOT)}:{node.lineno} (logger.exception)"
                )
    assert not offenders, (
        "evidence-path logging attaches an exception. DEBUG is operator-"
        "selectable, so reduce the detail with safe_failure_reason() instead "
        f"of relocating it: {offenders}"
    )


# --------------------------------------------------------------------------
# 4. Structured schemas — health, heartbeat, doctor
# --------------------------------------------------------------------------


EVIDENCE_HEALTH_KEYS = {
    "enabled",
    "available",
    "public_key_hex",
    "protocol_version",
    "action_event_type",
    "chain_head_hash",
    "pending_export_count",
    "awaiting_receipt_count",
    "oldest_awaiting_receipt_age_ms",
    "inbound_route_connected",
    "last_attested_action_id",
    "attestation_gap_count",
    "status_counts",
    "ingest_refusal_count",
    "last_ingest_refusal",
    # runtime-health/v4's application-storage and -defect fault signals, carried in v3.
    "application_storage_fault",
    "application_defect_fault",
    "posture_problems",
    # runtime-health/v3: the Tier C action-outcome records, None until the
    # dispatcher exists.
    "action_records",
    "anchor_epoch_id",
    "registration_status",
    "registration_pending_since_ms",
    "registration_confirmation_overdue",
    "registration_offer",
    "last_disposition",
    "delivery_stop_status",
    "foreign_identity_pending_count",
    "stopped_local_artifact_count",
    "stopped_local_bytes",
    "oldest_stopped_local_since_ms",
}

EVIDENCE_HEARTBEAT_KEYS = {
    "chain_head_hash",
    "attestation_gap_count",
    "available",
    "action_event_type",
}


#: Fields an unavailable evidence stack omits because it cannot read them: a
#: consumer treats their absence as unknown, per `runtime-health/v2`.
_UNKNOWN_WHEN_UNREAD = {
    "registration_status",
    "registration_pending_since_ms",
    "registration_confirmation_overdue",
    "registration_offer",
    "last_disposition",
}
#: Only a readable, available stack reports delivery; absence is unknown.
_AVAILABLE_ONLY = {"delivery_stop_status"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path", ["no-attestor", "disabled", "enabled-unavailable", "available"]
)
async def test_health_evidence_block_matches_ori_specs_runtime_health_v2(
    path, tmp_path
):
    """The field set is a published contract, not a local choice.

    Every path the health builder takes is checked, and the available path
    must carry exactly the reviewed set, so a stray key there fails. The
    other paths may omit what they cannot read and add nothing.

    `artifact_version` is absent because `ori-specs/runtime-health/v2` removes
    it.
    """
    import types

    from ori.runtime import OriRuntime
    from ori.security.evidence.first_party import FirstPartyEvidenceAttestor

    runtime = object.__new__(OriRuntime)
    runtime._evidence_attestor = None
    runtime._config = None
    runtime._state_store = None
    runtime._evidence_inbound_subscriber = None
    attestor = None
    if path != "no-attestor":
        # Only `evidence.enabled` is read on this path.
        setattr(
            runtime,
            "_config",
            types.SimpleNamespace(
                evidence=types.SimpleNamespace(enabled=path != "disabled")
            ),
        )
    if path == "available":
        attestor = FirstPartyEvidenceAttestor(
            db_path=str(tmp_path / "evidence.db"),
            key_path=str(tmp_path / "evidence.key"),
            device_secret="install-secret-for-disclosure-tests",
            device_id="dev-01",
        )
        assert await attestor.start()
        runtime._evidence_attestor = attestor
    try:
        health = await runtime._evidence_health()
    finally:
        if attestor is not None:
            attestor.close()

    if path == "available":
        assert set(health) == EVIDENCE_HEALTH_KEYS
        assert isinstance(health["foreign_identity_pending_count"], int)
    else:
        assert set(health) <= EVIDENCE_HEALTH_KEYS
        assert EVIDENCE_HEALTH_KEYS - _UNKNOWN_WHEN_UNREAD - _AVAILABLE_ONLY <= set(
            health
        )
        assert health["foreign_identity_pending_count"] is None
    if path in ("no-attestor", "disabled"):
        assert health["registration_status"] == "disabled"


def test_heartbeat_evidence_block_matches_its_reviewed_schema():
    """The heartbeat leaves the device, so its field list is a closed set."""
    source = (PACKAGE_ROOT / "gateway" / "node_heartbeat.py").read_text()
    marker = 'payload["evidence"] = {'
    assert marker in source, (
        "the heartbeat evidence block moved or was reformatted; update the "
        "marker rather than deleting this check"
    )
    keys = set(re.findall(r'"([a-z_]+)":', source.split(marker)[1].split("}")[0]))
    assert keys, "parsed no keys from the heartbeat evidence block"
    assert keys == EVIDENCE_HEARTBEAT_KEYS


def test_doctor_exposes_no_evidence_surface():
    """A guard, because today there is nothing to schema.

    `ori doctor` reports no evidence state at all. That is fine — health and
    the heartbeat carry it. This fails the moment an evidence check is added,
    so the disclosure question is asked then rather than discovered later.
    """
    doctor_source = (PACKAGE_ROOT / "doctor.py").read_text()
    assert "evidence" not in doctor_source.lower(), (
        "doctor now reports evidence state; review it against the disclosure "
        "rules and schema it here"
    )


@pytest.mark.asyncio
async def test_degraded_evidence_stays_visible_to_the_operator():
    """Silence is not the goal: degradation must remain noticeable."""
    from ori.runtime import OriRuntime

    runtime = object.__new__(OriRuntime)
    runtime._evidence_attestor = None
    runtime._config = None
    runtime._state_store = None
    runtime._evidence_inbound_subscriber = None

    health = await runtime._evidence_health()
    for field in ("enabled", "available", "attestation_gap_count", "status_counts"):
        assert field in health


# --------------------------------------------------------------------------
# 5. Shapes that are never acceptable
# --------------------------------------------------------------------------


SHAPE_PATTERNS = {
    "url or endpoint": r"https?://|mqtts?://",
    "bare hostname": r"\b[a-z0-9-]+\.(?:com|net|io|dev|internal|local)\b",
    "ip address": r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
    "credential value": r"(?:password|secret|token|api[_-]?key)\s*[:=]\s*\S",
    "custody or administration": r"\b(?:kms|hsm|vault|admin panel|console)\b",
}

INSTRUCTION_PATTERNS = (
    r"\bregister\b(?!ed\b|s\b|y\b)",
    r"\bupload\b",
    r"\bforward\b(?!ed\b)",
    r"\btransfer\b",
    r"\bcontact\b",
    r"\boff-device\b",
)


@pytest.mark.parametrize("label,pattern", sorted(SHAPE_PATTERNS.items()))
def test_operator_messages_disclose_no_endpoint_or_custody(label, pattern):
    offenders = [
        f"{where}:{line} {msg}"
        for where, line, msg in _operator_messages()
        if re.search(pattern, msg, re.IGNORECASE)
    ]
    assert not offenders, f"operator message exposes {label}: {offenders}"


@pytest.mark.parametrize("pattern", INSTRUCTION_PATTERNS)
def test_no_operator_message_instructs_the_operator(pattern):
    offenders = [
        f"{where}:{line} {msg}"
        for where, line, msg in _operator_messages()
        if re.search(pattern, msg, re.IGNORECASE)
    ]
    assert not offenders, (
        f"operator message directs the operator ({pattern}): {offenders}"
    )


# --------------------------------------------------------------------------
# 6. What actually ships
# --------------------------------------------------------------------------


PRIVATE_IDENTIFIER = "prohibited private identifier"


def _opaque(location: str, category: str = PRIVATE_IDENTIFIER) -> str:
    """A finding that says where and what kind, never what.

    Every denylist-backed assertion runs in a public release workflow, so a
    failure that quotes the term, the matching passage, a distribution name or
    a binary string publishes exactly what the check exists to keep private —
    into a log that outlives the run.

    What counts as a safe *location* differs by what is being audited, and the
    distinction is whether the location is already public:

    * A wheel, an installed distribution, or an archive member is identified by
      index. Those names are not otherwise published, and a distribution named
      after the private component would be the disclosure itself.
    * A tracked document is identified by its path. This repository is public,
      so the path is readable by anyone already, and withholding it buys
      nothing while making the failure harder to act on. That includes a
      committed filename carrying a private identifier: it is public the moment
      it is committed, and the audit's job is to fail loudly so it is renamed.

    Either way the matched value never appears.

    A maintainer holding the denylist reproduces the detail locally in one
    command. Nobody reading the public log learns anything they could not.
    """
    return f"{location}: {category}"


def _supplied_denylist() -> list[str]:
    raw = os.environ.get("ORI_DISCLOSURE_DENYLIST", "")
    return [term.strip().lower() for term in raw.split(",") if term.strip()]


def _mentions(haystack: str, terms: Sequence[str]) -> bool:
    """Whether *haystack* names any denylisted term, on word boundaries.

    A term inside an unrelated word is not a disclosure: `severity` contains
    the authority's name and says nothing about it. Separators count as
    boundaries, so a repository path still matches the identifier inside it.
    """
    lowered = haystack.lower()
    for term in terms:
        pattern = rf"(?<![0-9a-z]){re.escape(term)}(?![0-9a-z])"
        if re.search(pattern, lowered):
            return True
    return False


# The runtime's own evidence modules, by exact path.
#
# `VENDORED_IMPLEMENTATION` matches names shaped like an evidence
# implementation, and until the runtime produced chain rows itself, every such
# name in the wheel was necessarily somebody else's implementation being
# vendored in. That assumption no longer holds: the runtime is a producer,
# and a module describing what it holds is exactly what should be there.
#
# The check therefore becomes a closed registry rather than a blanket refusal.
# A new evidence-implementation-shaped entry still fails — which is the part
# worth keeping — until someone adds it here deliberately, and a vendored
# third-party implementation never appears on this list because nobody would
# add it.
# Only names the vendored-implementation pattern would otherwise flag. Listing
# a name it does not match exempts nothing and reads as a judgement nobody made,
# which the guard below refuses.
#: The wheel this repository builds, as a wheel filename normalises it.
#: Read from the packaging metadata so a rename cannot silently turn the
#: first-party checks off.
DISTRIBUTION_NAME = tomllib.loads(
    (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
)["project"]["name"].replace("-", "_")

FIRST_PARTY_EVIDENCE_MODULES: frozenset[str] = frozenset()


VENDORED_IMPLEMENTATION = re.compile(
    r"(?:evidence|attest|ledger|chain)[-_]?(?:chain|store|db|impl|core)", re.IGNORECASE
)


# setuptools' default license-files patterns.
_LICENSE_PATTERNS = ("LICEN[CS]E*", "COPYING*", "NOTICE*", "AUTHORS*")


def _copy_package_inputs(source: pathlib.Path) -> None:
    """Copy what pyproject.toml lets setuptools put in the wheel, and no more.

    The inputs are read from the packaging configuration, so a package, data
    file or license file it adds is copied too. A path it names that the copy
    lacks fails the build loudly rather than passing a narrower wheel.
    """
    config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
    setuptools_config = config["tool"]["setuptools"]
    source.mkdir()
    for name in ("pyproject.toml", config["project"]["readme"]):
        shutil.copy2(REPO_ROOT / name, source / name)
    assert "license-files" not in config["project"] and (
        "license-files" not in setuptools_config
    ), "license-files is set: copy what it names, not setuptools' defaults"
    for pattern in _LICENSE_PATTERNS:
        for path in REPO_ROOT.glob(pattern):
            shutil.copy2(path, source / path.name)
    find = setuptools_config["packages"]["find"]
    assert find.get("where", ["."]) == ["."], "packages are found under the root"
    for pattern in find["include"]:
        for path in REPO_ROOT.glob(pattern):
            # Namespace packages count: setuptools' pyproject find ships them.
            if path.is_dir():
                shutil.copytree(
                    path,
                    source / path.name,
                    ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"),
                )
    for files in setuptools_config.get("data-files", {}).values():
        for name in files:
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / name, target)


@pytest.fixture(scope="session")
def built_wheel(tmp_path_factory) -> pathlib.Path:
    """Build the deliverable and inspect that, not the source tree.

    Falling back to whichever wheel happens to sit in `dist/`, to installed
    metadata, or to the source tree would leave this passing without ever
    inspecting a wheel — and the wheel is the artifact the acceptance criterion
    is about. It is built here so that what is audited is what would ship.
    """
    import subprocess
    import sys

    out = tmp_path_factory.mktemp("wheel")
    # Each xdist worker needs its own setuptools build/ and egg-info state.
    source = out / "source"
    _copy_package_inputs(source)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--outdir",
            str(out),
            str(source),
        ],
        capture_output=True,
        text=True,
    )
    # `build` is pinned in requirements/dev.txt, so a failed build is a failure:
    # skipping would let a release pass without its wheel ever being inspected.
    assert result.returncode == 0, (
        f"the wheel did not build: {result.stderr.strip()[-2000:]}"
    )
    wheels = sorted(out.glob("*.whl"))
    assert wheels, "build produced no wheel"
    return wheels[-1]


def _wheel_names(wheel: pathlib.Path) -> list[str]:
    with zipfile.ZipFile(wheel) as archive:
        return archive.namelist()


def _wheel_member(wheel: pathlib.Path, suffix: str) -> str:
    with zipfile.ZipFile(wheel) as archive:
        members = [n for n in archive.namelist() if n.endswith(suffix)]
        return archive.read(members[0]).decode(errors="ignore") if members else ""


def _wheel_record(wheel: pathlib.Path) -> str:
    return _wheel_member(wheel, "RECORD")


def _wheel_metadata(wheel: pathlib.Path) -> str:
    return _wheel_member(wheel, "METADATA")


@pytest.mark.xdist_group("repo_build")
def test_the_built_wheel_carries_no_compiled_artifact(built_wheel):
    """A compiled extension carries symbols and a filename no text audit finds."""
    compiled = [
        name
        for name in _wheel_names(built_wheel)
        if name.endswith((".so", ".dylib", ".pyd", ".dll"))
    ]
    assert not compiled, f"compiled artifacts ship in the wheel: {compiled}"


@pytest.mark.xdist_group("repo_build")
def test_the_built_wheel_names_no_foreign_evidence_implementation(built_wheel):
    """First-party evidence modules are expected; anything else is vendored."""
    offenders = [
        name
        for name in _wheel_names(built_wheel)
        if VENDORED_IMPLEMENTATION.search(name)
        and name not in FIRST_PARTY_EVIDENCE_MODULES
    ]
    assert not offenders, (
        "wheel entries name an evidence implementation that is not a "
        f"registered first-party module: {offenders}"
    )


def test_every_registry_entry_suppresses_a_real_check():
    """An entry that exempts nothing is decoration that reads as a decision.

    The registry allowlists module names that would otherwise be flagged as a
    vendored evidence implementation. A name that does not match that pattern is
    not being exempted from anything, so listing it implies a judgement nobody
    made -- and hides how few names are genuinely load-bearing here.
    """
    decorative = sorted(
        name
        for name in FIRST_PARTY_EVIDENCE_MODULES
        if not VENDORED_IMPLEMENTATION.search(name)
    )
    assert not decorative, (
        "these entries exempt nothing, because their names do not match the "
        f"vendored-implementation pattern: {decorative}"
    )


@pytest.mark.xdist_group("repo_build")
def test_the_first_party_registry_is_not_stale(built_wheel):
    """A registry naming files that no longer ship would silently widen itself.

    Each entry suppresses a real check, so an entry that stopped corresponding
    to anything is an exemption nobody is watching.
    """
    shipped = set(_wheel_names(built_wheel))
    missing = sorted(FIRST_PARTY_EVIDENCE_MODULES - shipped)
    assert not missing, f"registered first-party modules no longer ship: {missing}"


@pytest.mark.xdist_group("repo_build")
def test_wheel_metadata_and_record_disclose_nothing_structural(built_wheel):
    """Structural fields only: RECORD paths, and METADATA's declared fields.

    METADATA embeds the README as the long description, and the README states
    the boundary in prose — that private artifacts exist and integrate through
    public contracts, with their source coordinates deliberately absent. That
    sentence is the honest position, not a leak, so a filename matcher must not
    be run over free text and called a finding.
    """
    record = _wheel_record(built_wheel)
    assert record, "wheel has no RECORD to inspect"
    offenders = [
        path
        for line in record.splitlines()
        if line
        and VENDORED_IMPLEMENTATION.search(path := line.split(",")[0])
        and path not in FIRST_PARTY_EVIDENCE_MODULES
    ]
    assert not offenders, (
        f"wheel RECORD ships a foreign evidence implementation: {offenders}"
    )

    metadata = _wheel_metadata(built_wheel)
    assert metadata, "wheel has no METADATA to inspect"
    declared = [
        line.strip()
        for line in metadata.splitlines()
        if line.startswith(("Requires-Dist:", "Name:", "Provides-Extra:"))
    ]
    assert declared, "wheel METADATA declares no fields to inspect"
    offenders = [line for line in declared if VENDORED_IMPLEMENTATION.search(line)]
    assert not offenders, f"wheel METADATA declares: {offenders}"


def test_no_evidence_implementation_is_declared_as_a_dependency():
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    offenders = [
        line.strip()
        for line in pyproject.splitlines()
        if VENDORED_IMPLEMENTATION.search(line)
    ]
    assert not offenders, f"pyproject declares an evidence implementation: {offenders}"


def _wheelhouse_dir() -> pathlib.Path:
    """Where the wheelhouse actually is.

    The release workflow builds into `ORI_WHEELHOUSE_OUT`, not into the
    checkout. Looking only at `REPO_ROOT/wheelhouse` would make this audit
    silently inapplicable to the release job it exists to gate: the job builds
    elsewhere, so the directory would simply be absent and nothing inspected.
    """
    configured = os.environ.get("ORI_WHEELHOUSE_OUT", "").strip()
    return pathlib.Path(configured) if configured else REPO_ROOT / "wheelhouse"


def _printable_strings(blob: bytes, minimum: int = 4) -> str:
    """Printable runs from a binary, as `strings(1)` would extract them.

    A neutral filename can still carry an identity-bearing symbol, an embedded
    build path, or a hostname inside the compiled object. Listing member names
    never sees any of it.
    """
    out, run = [], bytearray()
    for byte in blob:
        if 32 <= byte < 127:
            run.append(byte)
        else:
            if len(run) >= minimum:
                out.append(run.decode("ascii", "ignore"))
            run = bytearray()
    if len(run) >= minimum:
        out.append(run.decode("ascii", "ignore"))
    return "\n".join(out)


#: Paths where a denylisted term legitimately appears, each with its reason.
#:
#: An exemption is a path and a justification. It never carries the term, so
#: this list can live in the public repository alongside the check.
TEXT_SCAN_EXEMPT = {
    "tests/evidence/test_v2_vectors.py": (
        "asserts that produced vector bytes carry no foreign vocabulary; the "
        "literal is the assertion, and sourcing it from the denylist would turn "
        "an always-on guard into a release-only one"
    ),
    "tests/evidence/test_chain_producer.py": (
        "the same guard, over names the producer emits"
    ),
}

#: Trees excluded from the text scan, each because the bytes are not ours.
TEXT_SCAN_EXCLUDED_TREES = {
    # Vendored from ori-specs and drift-checked. Their content is the
    # contract's to decide, and a schema value naming a superseded vocabulary
    # is a negative test case there rather than a disclosure here.
    "tests/vectors",
}

_TEXT_SCAN_SUFFIXES = {
    ".py",
    ".md",
    ".sh",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".cfg",
    ".txt",
}


def _text_scan_paths() -> Iterator[pathlib.Path]:
    for root in ("ori", "tests", "docs", "scripts"):
        base = REPO_ROOT / root
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in _TEXT_SCAN_SUFFIXES:
                continue
            relative = path.relative_to(REPO_ROOT).as_posix()
            if any(
                relative.startswith(f"{tree}/") for tree in TEXT_SCAN_EXCLUDED_TREES
            ):
                continue
            if relative in TEXT_SCAN_EXEMPT:
                continue
            yield path


@pytest.mark.disclosure_release
def test_no_denylisted_term_appears_anywhere_in_the_repository():
    """The private identifier must not be written here, in any file.

    The module audit reads log messages out of `ori/` and the document audits
    read an enumerated set under `docs/`. Neither reaches a test, and tests are
    where this is most likely to happen: a test has to say who owns a
    behaviour, and that is the sentence in which an implementation gets named.
    A name in a test file is as public as a name in a module.

    Findings report a path and a category, never the matched text, for the same
    reason the wheelhouse audit does: this runs in a public log.
    """
    required = os.environ.get("ORI_REQUIRE_WHEELHOUSE_AUDIT") == "1"

    def _skip_or_fail(reason: str) -> None:
        if required:
            pytest.fail(f"ORI_REQUIRE_WHEELHOUSE_AUDIT=1 but {reason}")
        pytest.skip(reason)

    terms = _supplied_denylist()
    if not terms:
        _skip_or_fail("ORI_DISCLOSURE_DENYLIST is not set")

    findings = []
    for path in _text_scan_paths():
        try:
            body = path.read_text(errors="ignore").lower()
        except OSError:
            continue
        if _mentions(body, terms):
            findings.append(
                _opaque(path.relative_to(REPO_ROOT).as_posix(), PRIVATE_IDENTIFIER)
            )

    assert not findings, "private identifiers present in tracked files: " + "; ".join(
        sorted(findings)
    )


def test_every_text_scan_exemption_still_exists_and_is_justified():
    """An exemption that outlives its file silently widens the scan's blind spot."""
    for relative, reason in TEXT_SCAN_EXEMPT.items():
        assert (REPO_ROOT / relative).is_file(), (
            f"{relative} is exempted from the disclosure text scan but does not exist"
        )
        assert len(reason) > 40, f"{relative} is exempted without a real reason"
    for tree in TEXT_SCAN_EXCLUDED_TREES:
        assert (REPO_ROOT / tree).is_dir(), f"{tree} is excluded but does not exist"


# --------------------------------------------------------------------------
# 6b. Identifiers that are encoded rather than written
# --------------------------------------------------------------------------
#
# Every text check above compares a term against text as written, so a term
# held as a hex UUID, a base64 blob, an escape run or a list of character codes
# passes all of them. This pass decodes the candidates, keeps only what decodes
# to printable ASCII, and applies the same denylist to the result. A hash, a
# key or a test vector decodes to noise and is ignored; the finding is a hidden
# word, never an encoded value.
#
# The decoded text is never returned from `_encoded_hits`, so no report built
# from it can print it.

ENCODED_IDENTIFIER = "prohibited private identifier, encoded"

_HEX_RUN = re.compile(
    r"(?<![0-9A-Za-z_-])[0-9a-fA-F]{2}(?:-?[0-9a-fA-F]{2}){7,}(?![0-9A-Za-z_-])"
)
_BASE64_RUN = re.compile(
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_BASE32_RUN = re.compile(r"(?<![A-Za-z0-9_=])[A-Za-z2-7]{16,}={0,6}(?![A-Za-z0-9_=])")
_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_UNICODE_ESCAPES = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")
_MIN_CODE_LIST = 4


def _printable(raw: bytes) -> str | None:
    if raw and all(0x20 <= byte <= 0x7E for byte in raw):
        return raw.decode("ascii")
    return None


def _decode_base64(token: str) -> bytes | None:
    body = token.rstrip("=").replace("-", "+").replace("_", "/")
    if len(body) % 4 == 1:
        return None
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except ValueError:
        return None


def _decode_base32(token: str) -> bytes | None:
    body = token.rstrip("=").upper()
    try:
        return base64.b32decode(body + "=" * (-len(body) % 8))
    except ValueError:
        return None


def _decode_hex(token: str) -> bytes | None:
    try:
        return bytes.fromhex(token.replace("-", ""))
    except ValueError:
        return None


def _decode_escapes(token: str) -> bytes | None:
    separator = token[:2]
    codes = [int(part, 16) for part in token.split(separator)[1:]]
    return bytes(codes) if all(code < 0x100 for code in codes) else None


_TEXT_DECODERS = (
    ("hex", _HEX_RUN, _decode_hex),
    ("base64", _BASE64_RUN, _decode_base64),
    ("base32", _BASE32_RUN, _decode_base32),
    ("escape run", _HEX_ESCAPES, _decode_escapes),
    ("escape run", _UNICODE_ESCAPES, _decode_escapes),
)


def _code_lists(source: str) -> Iterator[tuple[int, bytes]]:
    """Integer lists and tuples of printable character codes, with their line."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return
    for node in ast.walk(tree):
        if not isinstance(node, (ast.List, ast.Tuple)):
            continue
        if len(node.elts) < _MIN_CODE_LIST:
            continue
        values = [
            element.value
            for element in node.elts
            if isinstance(element, ast.Constant)
            and type(element.value) is int
            and 0x20 <= element.value <= 0x7E
        ]
        if len(values) == len(node.elts):
            yield node.lineno, bytes(values)


def _encoded_hits(text: str, terms: Sequence[str]) -> list[tuple[int, str]]:
    """Where *text* holds a denylisted term in encoded form: line and category.

    Never returns the decoded text.
    """
    hits: list[tuple[int, str]] = []
    for category, pattern, decode in _TEXT_DECODERS:
        for match in pattern.finditer(text):
            raw = decode(match.group(0))
            decoded = _printable(raw) if raw is not None else None
            if decoded is not None and _mentions(decoded, terms):
                hits.append((text.count("\n", 0, match.start()) + 1, category))
    for line, raw in _code_lists(text):
        decoded = _printable(raw)
        if decoded is not None and _mentions(decoded, terms):
            hits.append((line, "integer list"))
    return hits


def _encoded_findings(
    paths: Iterable[pathlib.Path], root: pathlib.Path, terms: Sequence[str]
) -> list[tuple[str, str]]:
    """Location and category of every encoded hit; never the decoded text."""
    findings = []
    for path in paths:
        try:
            body = path.read_text(errors="ignore")
        except OSError:
            continue
        for line, category in _encoded_hits(body, terms):
            location = f"{path.relative_to(root).as_posix()}:{line}"
            findings.append((location, f"{ENCODED_IDENTIFIER} ({category})"))
    return sorted(findings)


@pytest.mark.disclosure_release
def test_no_denylisted_term_is_hidden_in_an_encoded_constant():
    """The decode pass over the repository's own tree, with the release denylist."""
    terms = _supplied_denylist()
    if not terms:
        if os.environ.get("ORI_REQUIRE_WHEELHOUSE_AUDIT") == "1":
            pytest.fail("ORI_REQUIRE_WHEELHOUSE_AUDIT=1 but no denylist is set")
        pytest.skip("ORI_DISCLOSURE_DENYLIST is not set")

    findings = [
        _opaque(location, category)
        for location, category in _encoded_findings(
            _text_scan_paths(), REPO_ROOT, terms
        )
    ]
    assert not findings, "encoded private identifiers in tracked files: " + "; ".join(
        findings
    )


# The historical namespace constant, held as parts so that this file's own
# source holds no decodable run. Its decoded bytes name the private component,
# so the term to find is cut out of those bytes at run time and never written.
_FIXTURE_UUID = "-".join(["6f726920", "7665", "5269", "7479", "2065766e7431"])
_FIXTURE_BYTES = bytes.fromhex(_FIXTURE_UUID.replace("-", ""))
_FIXTURE_TERM = _FIXTURE_BYTES[4:10].decode("ascii")


def _encodings_of(term: str) -> dict[str, str]:
    raw = f"namespace {term} marker".encode("ascii")
    hex_text = raw.hex()
    return {
        "hex": f'KEY = "{hex_text}"\n',
        "base64": f'KEY = "{base64.b64encode(raw).decode()}"\n',
        "base32": f'KEY = "{base64.b32encode(raw).decode()}"\n',
        "escape run": 'KEY = "' + "".join(f"\\x{b:02x}" for b in raw) + '"\n',
        "integer list": f"KEY = {list(raw)!r}\n",
    }


@pytest.fixture
def _encoded_tree(tmp_path: pathlib.Path):
    def build(files: dict[str, str]) -> list[pathlib.Path]:
        paths = []
        for name, body in files.items():
            path = tmp_path / name
            path.write_text(body)
            paths.append(path)
        return paths

    return build


@pytest.mark.disclosure_release
def test_the_historical_namespace_constant_is_caught(tmp_path, _encoded_tree):
    paths = _encoded_tree(
        {"namespace.py": f'NAMESPACE = uuid.UUID("{_FIXTURE_UUID}")\n'}
    )
    findings = _encoded_findings(paths, tmp_path, [_FIXTURE_TERM.lower()])
    assert findings == [("namespace.py:1", f"{ENCODED_IDENTIFIER} (hex)")]


@pytest.mark.disclosure_release
@pytest.mark.parametrize(
    "category", ["hex", "base64", "base32", "escape run", "integer list"]
)
def test_every_encoding_class_is_caught(category, tmp_path, _encoded_tree):
    body = _encodings_of(_FIXTURE_TERM)[category]
    paths = _encoded_tree({"constant.py": body})
    findings = _encoded_findings(paths, tmp_path, [_FIXTURE_TERM.lower()])
    assert findings == [("constant.py:1", f"{ENCODED_IDENTIFIER} ({category})")]


@pytest.mark.disclosure_release
def test_unicode_escape_runs_and_tuples_are_caught(tmp_path, _encoded_tree):
    raw = f"namespace {_FIXTURE_TERM} marker".encode("ascii")
    escaped = "".join(f"\\u{b:04x}" for b in raw)
    paths = _encoded_tree(
        {
            "escapes.py": f'KEY = "{escaped}"\n',
            "codes.py": f"KEY = {tuple(raw)!r}\n",
        }
    )
    findings = _encoded_findings(paths, tmp_path, [_FIXTURE_TERM.lower()])
    assert len(findings) == 2


@pytest.mark.disclosure_release
def test_legitimate_encoded_values_are_not_findings(tmp_path, _encoded_tree):
    digest = hashlib.sha256(b"fixture").digest()
    public_key = hashlib.sha256(b"ed25519 public key").digest()
    paths = _encoded_tree(
        {
            "values.py": (
                f'DIGEST = "{digest.hex()}"\n'
                f'FINGERPRINT = "sha256:{digest.hex()}"\n'
                f'PUBLIC_KEY = "{base64.b64encode(public_key).decode()}"\n'
                f'VECTOR = "{bytes(range(32)).hex()}"\n'
                f'UUID = "{"-".join(["12345678", "1234", "5678", "9abc", "def012345678"])}"\n'
                f"BYTES = {list(range(200, 216))!r}\n"
                'NAME = "a perfectly ordinary sentence of text"\n'
                # Printable once decoded, and still no term in them.
                f'HEX_TEXT = "{b"namespace marker text".hex()}"\n'
                f'B64_TEXT = "{base64.b64encode(b"ordinary printable words").decode()}"\n'
                f"CODES = {list(b'harmless words')!r}\n"
                # Below the issue's eight-byte floor for a hex run.
                f'SHORT_HEX = "{(_FIXTURE_TERM + "!").encode().hex()}"\n'
            ),
        }
    )
    assert _encoded_findings(paths, tmp_path, [_FIXTURE_TERM.lower()]) == []


@pytest.mark.disclosure_release
def test_an_encoded_finding_never_prints_what_it_decoded(tmp_path, _encoded_tree):
    files = {
        f"{category.replace(' ', '_')}.py": body
        for category, body in _encodings_of(_FIXTURE_TERM).items()
    }
    files["namespace.py"] = f'NAMESPACE = "{_FIXTURE_UUID}"\n'
    findings = _encoded_findings(
        _encoded_tree(files), tmp_path, [_FIXTURE_TERM.lower()]
    )
    assert len(findings) == len(files)
    report = "; ".join(_opaque(*finding) for finding in findings).lower()
    # Booleans only: a failing `assert term not in report` would print the
    # term into a public log through assertion rewriting.
    leaked = (
        _FIXTURE_TERM.lower() in report
        or _FIXTURE_BYTES.decode("ascii").lower() in report
    )
    assert not leaked, "a finding carried the text it decoded"
    assert all(ENCODED_IDENTIFIER in category for _, category in findings)


@pytest.mark.disclosure_release
def test_wheelhouse_distributions_disclose_nothing():
    """The wheelhouse is what actually reaches the device.

    The private compiled component ships here, not inside the pure-Python
    runtime wheel, so this is the check that covers the compiled-artifact and
    binary-inspection criteria. It cannot run in a plain checkout, because
    building a wheelhouse requires the private artifact.

    That makes it a release-job obligation. `ORI_REQUIRE_WHEELHOUSE_AUDIT=1`
    turns every skip below into a failure, including the absence of a denylist
    — a job that audits binaries without knowing what to look for has audited
    nothing.
    """
    required = os.environ.get("ORI_REQUIRE_WHEELHOUSE_AUDIT") == "1"

    def _skip_or_fail(reason: str) -> None:
        if required:
            pytest.fail(f"ORI_REQUIRE_WHEELHOUSE_AUDIT=1 but {reason}")
        pytest.skip(f"{reason}; the release job must run this")

    wheelhouse = _wheelhouse_dir()
    if not wheelhouse.exists():
        _skip_or_fail(f"no wheelhouse at {wheelhouse}")

    terms = _supplied_denylist()
    if not terms:
        _skip_or_fail("ORI_DISCLOSURE_DENYLIST is not set")

    distributions = sorted(wheelhouse.rglob("*.whl"))
    if not distributions:
        _skip_or_fail(f"wheelhouse at {wheelhouse} contains no distributions")

    # Report *that* something matched and *where*, never *what*.
    #
    # This audit runs in a public release workflow. Putting the matching term
    # into the failure message would make the check that exists to stop the
    # identity being published the thing that publishes it — into a log that
    # outlives the run. Secret masking cannot be relied on here either: it
    # knows the whole comma-separated secret, not every individual term, and
    # certainly not the surrounding binary string.
    def _denied(text: str) -> str | None:
        """A supplied private term. A leak wherever it appears, prose included."""
        lowered = text.lower()
        return PRIVATE_IDENTIFIER if _mentions(lowered, terms) else None

    def _implementation_named(text: str) -> str | None:
        """An identifier shaped like an evidence implementation.

        Scope matters here as much as the pattern. This matcher is for names —
        a distribution, an archive member, a RECORD path, a declared metadata
        field. Run over free text it fires on the README, which METADATA
        embeds as the long description, and which states the boundary in
        deliberate prose: that private artifacts exist and integrate through
        public contracts, with their coordinates absent. That sentence is the
        honest public position rather than a disclosure, so treating it as a
        finding would fail every release over the project describing itself
        accurately. The sibling wheel test already draws this line; this audit
        did not, and a wheelhouse built from a real tag is what showed it.
        """
        if text.strip() in FIRST_PARTY_EVIDENCE_MODULES:
            # This runtime produces chain rows itself, so a module named for
            # that work is what should ship. Without the registry the audit
            # flags the package for containing the thing it exists to contain,
            # as both a member name and a RECORD path.
            return None
        if VENDORED_IMPLEMENTATION.search(text):
            return "evidence-implementation naming"
        return None

    def _category(text: str) -> str | None:
        """Both checks, for an input that is an identifier rather than prose."""
        return _denied(text) or _implementation_named(text)

    def _declared_fields(member_name: str, text: str) -> list[str]:
        """The structural lines of a metadata member, excluding prose."""
        if member_name.endswith("RECORD"):
            return [line.split(",")[0] for line in text.splitlines() if line]
        if member_name.endswith("METADATA"):
            return [
                line.strip()
                for line in text.splitlines()
                if line.startswith(("Name:", "Requires-Dist:", "Provides-Extra:"))
            ]
        # WHEEL carries no long description; every line of it is structural.
        return [line.strip() for line in text.splitlines() if line.strip()]

    def _is_first_party(wheel_name: str) -> bool:
        """Whether this wheel is the one this repository builds.

        Wheel names normalise the project name with underscores.
        """
        return wheel_name.startswith(f"{DISTRIBUTION_NAME}-")

    failures: list[str] = []
    inspected_binaries = 0
    for path in distributions:
        first_party = _is_first_party(path.name)
        # Distribution names are printed only when they do not themselves
        # match; the location of an offending wheel is its index, not its name.
        location = f"distribution #{distributions.index(path) + 1}"
        # A package name is its author's choice as much as a module name is, so
        # shape judges ours and the denylist judges everyone. A vendored
        # implementation is caught by the identifiers it carries rather than by
        # a name we would have to guess at.
        found = _category(path.name) if first_party else _denied(path.name)
        if found:
            failures.append(_opaque(f"{location} (distribution name)", found))
        with zipfile.ZipFile(path) as archive:
            for index, name in enumerate(archive.namelist()):
                member = f"{location} member #{index + 1}"
                # The shape pattern asks whether *this project* is shipping an
                # evidence implementation, so it reads our own members only. A
                # third-party module that happens to be called something like
                # `chain_store` is not our artifact, and flagging it would make
                # any dependency bump able to fail a release. A private
                # identifier is a leak wherever it appears, so that half reads
                # every distribution.
                found = _category(name) if first_party else _denied(name)
                if found:
                    failures.append(_opaque(f"{member} (member name)", found))
                if name.endswith((".so", ".dylib", ".pyd", ".dll")):
                    inspected_binaries += 1
                    found = _category(_printable_strings(archive.read(name)))
                    if found:
                        failures.append(_opaque(f"{member} (compiled strings)", found))
                elif name.endswith((".py", ".pyi")):
                    # A vendored implementation can be imported by name from
                    # source without any filename revealing it. Names and
                    # metadata alone missed that, in any distribution.
                    found = _denied(archive.read(name).decode("utf-8", "ignore"))
                    if found:
                        failures.append(_opaque(f"{member} (source)", found))
                if name.endswith(("METADATA", "RECORD", "WHEEL")):
                    text = archive.read(name).decode("utf-8", "ignore")
                    # A supplied private identifier is a leak anywhere in the
                    # file, so this half reads the whole text.
                    found = _denied(text)
                    if found:
                        failures.append(_opaque(f"{member} (wheel metadata)", found))
                    # The naming pattern reads declared fields only.
                    for field in _declared_fields(name, text):
                        if not first_party:
                            break
                        found = _implementation_named(field)
                        if found:
                            failures.append(
                                _opaque(f"{member} (declared field)", found)
                            )
                            break

    assert not failures, (
        "the wheelhouse reaching the device carries a prohibited identifier. "
        "Locations are given without the matching text, deliberately — this "
        f"audit runs in a public workflow: {failures}"
    )
    print(
        f"audited {len(distributions)} distributions, "
        f"{inspected_binaries} compiled members"
    )


@pytest.mark.disclosure_release
@pytest.mark.xdist_group("repo_build")
def test_built_wheel_discloses_nothing_supplied(built_wheel):
    terms = _supplied_denylist()
    if not terms:
        pytest.skip("ORI_DISCLOSURE_DENYLIST not set; a private CI supplies it")
    surfaces = {
        "namelist": "\n".join(_wheel_names(built_wheel)),
        "METADATA": _wheel_metadata(built_wheel),
        "RECORD": _wheel_record(built_wheel),
    }
    offenders = [
        _opaque(f"built wheel {label}")
        for label, text in surfaces.items()
        if _mentions(text, terms)
    ]
    assert not offenders, f"the built wheel carries a prohibited term: {offenders}"


@pytest.mark.disclosure_release
def test_package_contents_disclose_nothing_supplied():
    terms = _supplied_denylist()
    if not terms:
        pytest.skip("ORI_DISCLOSURE_DENYLIST not set; a private CI supplies it")
    # Indices, not paths: a filename can carry the term as readily as a body.
    sources = sorted(PACKAGE_ROOT.rglob("*.py"))
    offenders = [
        _opaque(f"package source #{index + 1}")
        for index, path in enumerate(sources)
        if any(
            _mentions(path.read_text(errors="ignore"), terms)
            or _mentions(path.name, terms)
            for _ in (0,)
        )
    ]
    assert not offenders, (
        f"package sources carry a prohibited term ({len(sources)} scanned): {offenders}"
    )


@pytest.mark.disclosure_release
def test_installed_distributions_disclose_nothing_supplied():
    terms = _supplied_denylist()
    if not terms:
        pytest.skip("ORI_DISCLOSURE_DENYLIST not set; a private CI supplies it")
    from importlib import metadata

    installed = sorted(
        name for dist in metadata.distributions() if (name := dist.metadata["Name"])
    )
    offenders = [
        _opaque(f"installed distribution #{index + 1}")
        for index, name in enumerate(installed)
        if _mentions(name, terms)
    ]
    assert not offenders, (
        f"an installed distribution name carries a prohibited term "
        f"({len(installed)} scanned): {offenders}"
    )


# --------------------------------------------------------------------------
# 7. Operator-facing documents
# --------------------------------------------------------------------------


# Classification is explicit and total. Every markdown file in the repository
# lands in exactly one bucket below, and an unclassified file fails
# `test_every_markdown_file_is_classified` — so a new operator document cannot
# arrive unaudited, which is how this class of disclosure returns.
#
# Two audits run over documents, and they have different reach:
#
#   * The *name* audit applies the supplied denylist to every markdown file in
#     the repository without exception. A real private name is a disclosure
#     wherever it appears, and nothing is exempt from that.
#   * The *pattern* audit applies the instruction and shape patterns. These
#     match English, so they need a scope. A document that uses "register",
#     "anchor" or "evidence" in an unrelated technical sense produces noise
#     rather than findings, and is exempted with its reason recorded.

# Documents whose entire subject sits inside the evidence and anchor boundary.
# Every paragraph is audited, not only the ones a keyword selects — the point
# of the whole-document mode is that no selector stands between the document
# and the invariant.
WHOLE_DOCUMENT_AUDITS = (
    "docs/FIRMWARE_MQTT_OPERATOR_SERVICE.md",
    "docs/evidence/2026-12-05-pi4-tier-c-evidence-round-trip.md",
)

# Documents where the evidence boundary is one topic among many, so passages
# are selected. The value is the minimum number of passages the selector must
# find: a document expected to discuss the boundary that suddenly yields none
# has a broken selector, and an aggregate count across all documents cannot
# show that — one document going silent hides behind the others.
PASSAGE_AUDITS = {
    "ori.yaml.example": 1,
    "ori.linux.yaml.example": 0,
    "docs/CONFIG_SET_RECORD.md": 0,
    "ori.yaml.phone.example": 0,
    "README.md": 1,
    "docs/linux-install.md": 0,
    "docs/linux-setup.md": 0,
    "docs/android-phone-install.md": 1,
    "docs/releases/evidence/systemd-host-runbook.md": 1,
    "docs/COMMISSIONING.md": 0,
    "docs/RELEASE_SIGNING.md": 1,
    "docs/releases/v2.4.0.md": 1,
    "docs/releases/v2.5.0.md": 1,
    "docs/releases/v2.5.2.md": 1,
    # No evidence passages today. Listed rather than exempted so that the day
    # one of them gains a passage, it is audited without anyone remembering.
    "docs/MQTT_SECURITY.md": 0,
    "docs/SMS_WEBHOOK_SECURITY.md": 0,
    "docs/RASPBERRY_PI_SUPPORT.md": 0,
    # Names the evidence chain as a destination measurement loss does not yet
    # reach, so it is passage-audited rather than exempted: the day it gains a
    # record, the passage describing it is audited without anyone remembering.
    "docs/MEASUREMENT_SUPERVISION.md": 0,
    # Settles what the evidence chain records about a dispatched action, so its
    # evidence passages are audited rather than exempted.
    "docs/DISPATCH_PLAN.md": 1,
    # Names the orderings that keep the dispatcher's records and attestations
    # in step, so its evidence passages are audited rather than exempted.
    "docs/DISPATCHER_SEAMS.md": 1,
    "docs/STARTUP_STAGES.md": 0,
    "docs/ALERT_DELIVERY_SETUP.md": 0,
    "docs/android-runtime-mobile.md": 0,
    "docs/alpha-release-notes.md": 0,
    "docs/beta-release-notes.md": 0,
    # Describes the telemetry delivery decision table. No evidence passages
    # today; listed so that one added later is audited.
    "tests/vectors/telemetry_delivery/README.md": 0,
}

# Exempt from the *pattern* audit only, each with the reason. Still fully
# covered by the name audit below.
#
# Every path is written out. Exempting whole directories by prefix —
# `docs/releases/`, `docs/review/`, `packaging/`, `mobile/` — would quietly
# contradict the guarantee this classification exists to give: a new operator
# runbook dropped into `docs/releases/` would be exempted the moment it was
# created, by a rule written before anyone had seen it. An enumerated list
# cannot do that. Adding a document is a decision someone has to make here.
HISTORICAL_RELEASE_NOTE = (
    "Historical release note. It records what shipped and is not edited "
    "afterwards; the current release is passage-audited above."
)
CONTRIBUTOR_DOC = "Contributor documentation; not read to operate a device."

PATTERN_AUDIT_EXEMPT = {
    "docs/phone-termux-path.md": (
        "Modbus vocabulary: 'register map', 'raw register sample', and field "
        "'evidence' meaning inverter profile data. The instruction patterns "
        "have no purchase on that sense of the words."
    ),
    "docs/releases/evidence/v2.3.1-pre-publication.md": (
        "Release-signing evidence, not evidence-chain evidence. Its KMS "
        "custody and artifact URLs are the deliberately public provenance of "
        "a signed release."
    ),
    "docs/releases/evidence/v2.5.0-rc.7-published-systemd-host-linux-aarch64-python3.13.md": (
        "Installer runbook evidence for the published candidate, not "
        "evidence-chain evidence; its digests and tag commit are public "
        "release provenance."
    ),
    "docs/releases/evidence/v2.5.0-rc.7-published-systemd-host-linux-x86_64-python3.12.md": (
        "Installer runbook evidence for the published candidate, not "
        "evidence-chain evidence; its digests, tag commit and ephemeral key "
        "fingerprint are public release provenance."
    ),
    "docs/releases/evidence/v2.5.0-rc.7-rollback-published-linux-aarch64-python3.13.md": (
        "Installer rollback evidence against the published candidate, not "
        "evidence-chain evidence; its digests and tag commit are public "
        "release provenance."
    ),
    "docs/releases/evidence/v2.5.0-rc.7-systemd-host-linux-aarch64-python3.13.md": (
        "Installer rollback evidence, not evidence-chain evidence. Its commits, "
        "digests and ephemeral key fingerprints are the deliberately public "
        "provenance of a development-signed run."
    ),
    "docs/CAPABILITY_MATRIX.md": (
        "Capability reference for contributors. It describes the evidence "
        "capability in implementation terms on purpose."
    ),
    "docs/CAPABILITY_DETAILS.md": (
        "The capability matrix's full notes, for contributors. It describes the "
        "evidence capability in implementation terms on purpose."
    ),
    "docs/releases/capability-history.md": HISTORICAL_RELEASE_NOTE,
    "docs/evidence/2026-09-01-pi4-gpio-controller-loss.md": (
        "Bench measurement record for GPIO controller-loss behaviour, not "
        "evidence-chain evidence; its wiring, kernel, library versions and "
        "raw pin readings are the deliberately public provenance of a "
        "hardware observation."
    ),
    "docs/evidence/2026-09-03-pi4-ads1115-characterisation.md": (
        "Bench measurement record for the ADS1115 measurement path, not "
        "evidence-chain evidence; its sample rates, register values and raw "
        "readings are the deliberately public provenance of a hardware "
        "observation."
    ),
    "docs/evidence/2026-09-03-pi4-staged-blinka-platform-library.md": (
        "Bench measurement record for installer staging on a Pi, not "
        "evidence-chain evidence; its module paths, library versions and the "
        "resolved GPIO backend are the deliberately public provenance of a "
        "hardware observation."
    ),
    "docs/evidence/2026-09-01-pi4-circuit-leg-observations.md": (
        "Bench measurement record for protected-circuit behaviour at a wired "
        "load, not evidence-chain evidence; its wiring, scripts and raw pin "
        "readings are the deliberately public provenance of a hardware "
        "observation."
    ),
    "docs/evidence/2026-09-22-pi4-circuit-leg-proof.md": (
        "Bench measurement record for a protected-circuit proof at a wired "
        "lamp, not evidence-chain evidence; its wiring, command timings and "
        "raw current readings are the deliberately public provenance of a "
        "hardware observation."
    ),
    "docs/evidence/2026-09-23-pi4-revision-ceremony.md": (
        "Bench record of the commissioning ceremony run through the operator "
        "CLI, not evidence-chain evidence; its commands, canonical hashes and "
        "outcomes are the deliberately public provenance of a hardware "
        "observation."
    ),
    "docs/evidence/2026-09-22-pi4-sct013-linearity.md": (
        "Bench measurement record for the calibrated current path against a "
        "filament lamp, not evidence-chain evidence; its wiring, bias "
        "voltages and raw current readings are the deliberately public "
        "provenance of a hardware observation."
    ),
    "docs/evidence/2026-09-22-pi4-midpoint-refusal.md": (
        "Bench measurement record for the bias-midpoint refusal on a floating "
        "input, not evidence-chain evidence; its wiring, window means and refusal "
        "text are the deliberately public provenance of a hardware observation."
    ),
    "docs/INVERTER_CONTROL_LADDER.md": (
        "Inverter control reference written in Modbus register vocabulary."
    ),
    "docs/RELEASE_BUNDLE_SIGNING.md": (
        "Release bundle signing custody, which is deliberately public and "
        "unrelated to the evidence chain."
    ),
    "SECURITY.md": (
        "Vulnerability reporting policy; the reporting contact is the point "
        "of the document."
    ),
    ".github/PULL_REQUEST_TEMPLATE.md": "Pull-request template for contributors.",
    "tests/fixtures/ori_cloud_runtime_config_v2/README.md": (
        "Provenance of an interop test fixture: which issuance path produced "
        "the documents, signed with the contract's published test keys."
    ),
    "tests/golden/README.md": (
        "How to regenerate and check the commissioned-binding golden corpus. "
        "Its 'evidence' is a commissioning proof of what a contactor does to a "
        "load, and its keys are the contract's published TEST-ONLY vectors."
    ),
    "AGENTS.md": CONTRIBUTOR_DOC,
    "CLAUDE.md": CONTRIBUTOR_DOC,
    "CONTRIBUTING.md": CONTRIBUTOR_DOC,
    "DECISIONS.md": CONTRIBUTOR_DOC,
    "PRINCIPLES.md": CONTRIBUTOR_DOC,
    "docs/review/local-pr-review.md": CONTRIBUTOR_DOC,
    "requirements/README.md": CONTRIBUTOR_DOC,
    "docs/releases/alpha-release-notes.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/beta-release-notes.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/stable-release-notes.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/unreleased.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v0.1.0-alpha.2.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v0.1.0-alpha.3.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v0.1.0-alpha.4.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v0.9.0-beta.1.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v0.9.0-beta.2.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v1.0.0.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v2.0.0.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v2.1.0.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v2.2.0.md": HISTORICAL_RELEASE_NOTE,
    "docs/releases/v2.3.0.md": HISTORICAL_RELEASE_NOTE,
}


def _is_pattern_exempt(rel_path: str) -> str | None:
    """The recorded reason this path is exempt, or None. Exact paths only."""
    return PATTERN_AUDIT_EXEMPT.get(rel_path)


def _all_markdown() -> list[str]:
    """Every markdown file the repository tracks, repo-relative.

    Tracked files rather than a filesystem walk: `rglob` also finds the
    vendored licence files under `.venv`, which are not this repository's
    documentation and would drown the classification in noise.
    """
    result = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "*.md"],
        capture_output=True,
        text=True,
        check=True,
    )
    return sorted(line for line in result.stdout.splitlines() if line.strip())


@pytest.mark.disclosure_release
# What is worth hiding from a public CI log, and what is not.
#
# The matched *value* is worth hiding: a hostname, an IP, a credential, or a
# supplied private term is not otherwise public, and a failure that quotes it
# publishes exactly what the check exists to protect, into a log that outlives
# the run.
#
# A tracked document *path* is not worth hiding. This repository is public, so
# `docs/linux-install.md` is already readable by anyone, and withholding it
# from a CI log buys nothing while making a failure materially harder to act
# on. Reporting paths as indices instead would be theatre, and theatre in a
# security check is worse than nothing: it reads as protection to the next
# person and discourages them from asking what is actually protected.
#
# The one case that looks like a counter-example is a filename that itself
# carries a private identifier. Such a file is committed to a public
# repository, so the name is public the moment it exists; the audit's job is to
# fail loudly so it gets renamed, not to avoid saying it. `_all_markdown` names
# are therefore checked against the denylist directly, and reported as a
# location like any other.


@pytest.mark.disclosure_release
def test_every_audited_document_exists():
    """A listed document that has been renamed away must fail, not skip.

    An audit entry pointing at a missing path is worse than no entry: the
    parametrised case skips, the aggregate stays green, and the document is
    silently unaudited.
    """
    listed = list(WHOLE_DOCUMENT_AUDITS) + list(PASSAGE_AUDITS)
    missing = [name for name in listed if not (REPO_ROOT / name).exists()]
    assert not missing, f"audited documents are missing from the checkout: {missing}"


@pytest.mark.disclosure_release
def test_every_markdown_file_is_classified():
    """No markdown file may be neither audited nor explicitly exempted."""
    audited = set(WHOLE_DOCUMENT_AUDITS) | set(PASSAGE_AUDITS)
    unclassified = [
        name
        for name in _all_markdown()
        if name not in audited and _is_pattern_exempt(name) is None
    ]
    assert not unclassified, (
        "markdown files are neither audited nor exempted; classify them in "
        f"PASSAGE_AUDITS, WHOLE_DOCUMENT_AUDITS or PATTERN_AUDIT_EXEMPT: "
        f"{unclassified}"
    )


@pytest.mark.disclosure_release
def test_every_exemption_records_a_reason():
    """An exemption without a reason is an unreviewed hole."""
    thin = [key for key, reason in PATTERN_AUDIT_EXEMPT.items() if len(reason) < 20]
    assert not thin, f"exemptions need a recorded reason: {thin}"


EVIDENCE_TOPIC = re.compile(
    # Bare `anchor` is included deliberately. Restricting it to "verification
    # anchor" left a paragraph that says only "anchor" unselected, so a
    # disclosure written there was never handed to the patterns at all — the
    # patterns catch it, the selector never showed it to them. Config-signing
    # trust anchors match too and pass, which is the correct outcome: a
    # legitimate passage being audited costs nothing.
    r"evidence|attestation|anchor|chain head",
    re.IGNORECASE,
)


def _evidence_passages(path: pathlib.Path) -> list[str]:
    """Passages about evidence, selected by document kind.

    A configuration example is not prose: its `evidence:` block is the passage,
    and treating the whole file as paragraphs matched a Modbus register table
    and a gateway broker URL — both legitimate, neither about evidence.
    """
    text = path.read_text(errors="ignore")
    if path.suffix in {".example", ".yaml", ".yml"} or path.name.endswith(".example"):
        block = re.search(r"\nevidence:\n(?:[ \t]+.*\n|\n)*", text)
        return [block.group(0)] if block else []
    return [para for para in re.split(r"\n\s*\n", text) if EVIDENCE_TOPIC.search(para)]


def _audit_passage(passage: str, passage_index: int) -> list[str]:
    """Apply the full invariant to one passage, reporting where and what kind.

    Including the matched text — `flat[:120]`, say — so a maintainer can see
    what tripped the check is the same mistake the denylist half avoids, one
    category across: the shape patterns match hostnames, URLs, IP addresses and
    credential assignments, so a document carrying a private endpoint would have
    the audit print that endpoint into a public Actions log, publishing the
    thing it exists to keep private.

    The regex is withheld for the same reason. `credential value` names the
    category without reproducing the pattern that would let a reader
    reconstruct the shape of what was found.

    A maintainer reproduces the detail locally in one command; the public log
    learns only that passage N of document M matched a category.
    """
    flat = " ".join(passage.split())
    location = f"passage #{passage_index + 1}"
    failures = []
    for pattern in INSTRUCTION_PATTERNS:
        if re.search(pattern, flat, re.IGNORECASE):
            failures.append(_opaque(location, "operator instruction"))
            break
    for label, pattern in SHAPE_PATTERNS.items():
        if re.search(pattern, flat, re.IGNORECASE):
            failures.append(_opaque(location, label))
    if _mentions(flat, _supplied_denylist()):
        # On word boundaries, as the wheelhouse half matches: a term inside an
        # unrelated English word is not a disclosure, and a substring test makes
        # the audit unpassable by any document that happens to contain one.
        failures.append(_opaque(location))
    return failures


@pytest.mark.parametrize(
    ("passage", "discloses"),
    [
        ("The knowledge a verifier acknowledged on the evidence path.", False),
        ("An unabridged, unhedged paragraph.", False),
        ("The evidence artifact is produced by ledge.", True),
        ("Sealed by ori-ledge before the chain row is written.", True),
        ("Raised against ori_ledge/artifacts on the evidence path.", True),
        ("A LEDGE artifact, upper-cased.", True),
    ],
    ids=[
        "inside_an_english_word",
        "inside_two_more",
        "named_alone",
        "inside_a_repository_name",
        "inside_a_module_path",
        "upper_cased",
    ],
)
def test_a_denylisted_term_is_matched_on_word_boundaries(
    monkeypatch, passage: str, discloses: bool
):
    """A private identifier inside an unrelated word is not a disclosure.

    The wheelhouse half of this audit settled that with `_mentions`; the
    document half matched by substring, so any document using an English word
    that happens to contain the term failed an audit only a tag can run. The
    term here is invented for the test; the configured ones are never committed.
    """
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", "ledge")
    findings = _audit_passage(passage, 0)
    assert bool(findings) is discloses, findings
    assert all("ledge" not in finding.lower() for finding in findings), (
        "a finding must never quote the matched term"
    )


@pytest.mark.disclosure_release
@pytest.mark.parametrize("name", WHOLE_DOCUMENT_AUDITS)
def test_whole_documents_hold_the_invariant(name):
    """Every paragraph, with no selector in between."""
    path = REPO_ROOT / name
    paragraphs = re.split(r"\n\s*\n", path.read_text(errors="ignore"))
    assert len(paragraphs) >= 5, f"{name} has too little content to be this document"

    failures = []
    for index, paragraph in enumerate(paragraphs):
        failures.extend(_audit_passage(paragraph, index))
    assert not failures, (
        f"{name} discloses on the evidence path. Passages are identified by "
        "position and category, never by the matching text — this audit runs "
        f"in a public workflow: {failures}"
    )


@pytest.mark.disclosure_release
@pytest.mark.parametrize("name", sorted(PASSAGE_AUDITS))
def test_operator_documents_hold_the_whole_invariant(name):
    """Passages, not lines, and the full invariant rather than verbs alone.

    Matching single lines that contain an evidence keyword, and applying only
    the instruction patterns to them, would let a multi-line instruction pass,
    along with any endpoint or custody detail sitting a sentence away from the
    keyword.
    """
    path = REPO_ROOT / name
    passages = _evidence_passages(path)

    minimum = PASSAGE_AUDITS[name]
    assert len(passages) >= minimum, (
        f"{name} is expected to yield at least {minimum} evidence "
        f"passage(s) and yielded {len(passages)}; the selector is broken or "
        "the document changed"
    )

    failures = []
    for index, passage in enumerate(passages):
        failures.extend(_audit_passage(passage, index))
    assert not failures, (
        f"{name} discloses on the evidence path. Passages are identified by "
        "position and category, never by the matching text — this audit runs "
        f"in a public workflow: {failures}"
    )


@pytest.mark.disclosure_release
def test_every_markdown_file_is_name_audited():
    """The denylist reaches every document, exempt from the patterns or not.

    A real private name is a disclosure wherever it is written. Pattern
    exemptions exist because English is ambiguous; a private identifier is not.
    """
    terms = _supplied_denylist()
    if not terms:
        pytest.skip("ORI_DISCLOSURE_DENYLIST not set; a private CI supplies it")
    documents = _all_markdown()
    assert documents, "no markdown found to audit"
    offenders = []
    for name in documents:
        if _mentions(name, terms):
            # The filename is the disclosure. Reported like any other location:
            # the file is committed to a public repository, so the name is
            # already public and the fix is to rename it.
            offenders.append(_opaque(f"{name} (document name)"))
            continue
        body = (REPO_ROOT / name).read_text(errors="ignore").lower()
        if _mentions(body, terms):
            offenders.append(_opaque(f"{name} (document body)"))
    assert not offenders, (
        f"a document carries a prohibited term ({len(documents)} scanned): {offenders}"
    )


def test_document_audit_actually_reads_evidence_passages():
    """A selector that matches nothing audits nothing."""
    total = sum(
        len(_evidence_passages(REPO_ROOT / name))
        for name in PASSAGE_AUDITS
        if (REPO_ROOT / name).exists()
    )
    assert total >= 3, (
        f"only {total} evidence passages found across operator documents; "
        "the selector or the document list is wrong"
    )


ANCHOR_ONLY_DISCLOSURES = (
    "The anchor is held at vault.internal and the operator registers it there.",
    "Anchor custody lives in the KMS console; contact the administrator.",
    "Upload the anchor to https://evidence.example.com after provisioning.",
)


@pytest.mark.parametrize("passage", ANCHOR_ONLY_DISCLOSURES)
def test_a_disclosure_in_an_anchor_only_paragraph_is_caught(passage, tmp_path):
    """The escape the selector used to leave open.

    Each of these says "anchor" without saying "evidence", "attestation" or
    "verification anchor". Under the narrower selector none was selected, so
    the patterns — which do catch all three — were never given them. Selection
    is the half that failed, so the regression drives selection, not matching.
    """
    document = tmp_path / "runbook.md"
    document.write_text(f"# Runbook\n\nSetup notes.\n\n{passage}\n")

    selected = _evidence_passages(document)
    assert any(passage in candidate for candidate in selected), (
        "the selector did not hand this paragraph to the patterns"
    )
    failures = [f for i, p in enumerate(selected) for f in _audit_passage(p, i)]
    assert failures, f"an anchor-only disclosure passed the audit: {passage}"


# --------------------------------------------------------------------------
# 8. The failure category is a closed set
# --------------------------------------------------------------------------


class _IdentityBearingError(RuntimeError):
    """Stands in for a private component raising its own exception type.

    The class name is the leak: `type(exc).__name__` would print it, and a
    private component is free to name its exceptions after itself or after a
    deployment.
    """


@pytest.mark.parametrize(
    "exc,expected",
    [
        (
            ModuleNotFoundError("no module named acme_private_chain"),
            "module_unavailable",
        ),
        (
            ImportError("cannot import name from acme_private_chain"),
            "module_unavailable",
        ),
        (PermissionError("/opt/acme/private.key"), "permission_denied"),
        (TimeoutError(), "timeout"),
        (AttributeError("object has no attribute append_event"), "interface_mismatch"),
        (_IdentityBearingError("host acme.internal unreachable"), "internal_error"),
        (Exception("acme_private_chain exploded"), "internal_error"),
    ],
)
def test_failure_reason_is_a_category_never_derived_text(exc, expected):
    # Equality against a literal is the whole check: a reason built from the
    # exception could not equal one of these. Anything further added here —
    # that the class name is absent, that "acme" is absent — is implied by it,
    # and reads as a check while testing nothing. The invariants that are not
    # implied are below: the set of categories is closed, and it is mapped
    # from builtins only.
    assert evidence_module.safe_failure_reason(exc) == expected


# The categories a reviewer has cleared for an operator to see. The test owns
# this set rather than importing it — a new category is new text on an
# operator's screen, so it fails here until someone has read it.
REVIEWED_FAILURE_CATEGORIES = frozenset(
    {
        "module_unavailable",
        "permission_denied",
        "not_found",
        "timeout",
        "resource_exhausted",
        "io_error",
        "invalid_value",
        "invalid_type",
        "interface_mismatch",
        "internal_error",
    }
)


def test_declared_failure_categories_are_all_reviewed():
    declared = {
        category for _, category in evidence_module._PUBLIC_FAILURE_CATEGORIES
    } | {evidence_module._UNCATEGORISED_FAILURE}
    assert declared == REVIEWED_FAILURE_CATEGORIES, (
        "the categories an operator can be shown changed; review the wording "
        "against the disclosure boundary before listing it here"
    )


def test_failure_categories_are_mapped_from_builtin_types_only():
    """Why a private class name cannot reach the mapping in the first place.

    Every entry keys on a builtin, so the table cannot come to depend on a
    private component's exception hierarchy — which is how the class name
    would get back into an operator's view after being removed from the text.
    """
    for exception_type, _ in evidence_module._PUBLIC_FAILURE_CATEGORIES:
        assert exception_type.__module__ == "builtins", (
            f"{exception_type.__name__} is not a builtin exception; the "
            "category table must not reference a private component's types"
        )


def test_failure_reason_never_returns_the_exception_class_name():
    """The subtler version of the traceback leak."""
    reason = evidence_module.safe_failure_reason(_IdentityBearingError("x"))
    assert "_IdentityBearingError" not in reason
    assert reason == "internal_error"


# --------------------------------------------------------------------------
# 9. The wheelhouse audit, exercised against a wheel built to defeat it
# --------------------------------------------------------------------------


def _adversarial_wheelhouse(root: pathlib.Path) -> pathlib.Path:
    """A wheel whose names are neutral and whose bytes are not.

    This is the case member-name listing cannot catch: the distribution and
    every path inside it look ordinary, while the compiled object carries a
    symbol and a build path naming the private component.
    """
    wheelhouse = root / "wheelhouse"
    wheelhouse.mkdir(parents=True, exist_ok=True)
    wheel = wheelhouse / "neutral_pkg-1.0-cp312-cp312-linux_x86_64.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "neutral_pkg/_native.so",
            b"\x7fELF\x00\x00pad\x00_acmechain_connect\x00/build/acmechain/src\x00",
        )
        archive.writestr("neutral_pkg-1.0.dist-info/METADATA", "Name: neutral-pkg\n")
        archive.writestr(
            "neutral_pkg-1.0.dist-info/RECORD", "neutral_pkg/_native.so,,\n"
        )
    return wheelhouse


@pytest.mark.disclosure_release
def test_wheelhouse_audit_catches_a_neutral_wheel_with_a_bearing_binary(
    tmp_path, monkeypatch
):
    """Regression: filename listing passes this; byte inspection must not."""
    wheelhouse = _adversarial_wheelhouse(tmp_path)
    monkeypatch.setenv("ORI_WHEELHOUSE_OUT", str(wheelhouse))
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", "acmechain")
    monkeypatch.setenv("ORI_REQUIRE_WHEELHOUSE_AUDIT", "1")

    with pytest.raises(AssertionError) as excinfo:
        test_wheelhouse_distributions_disclose_nothing()

    report = str(excinfo.value)
    assert "compiled strings" in report, "byte inspection did not fire"
    # The audit must not publish what it caught. It runs in a public workflow,
    # so a failure that quotes the term defeats the purpose of the check.
    assert "acmechain" not in report.lower()
    assert "/build/" not in report
    assert "_native.so" not in report


@pytest.mark.disclosure_release
def test_a_clean_wheelhouse_passes_the_audit(tmp_path, monkeypatch):
    """The audit must not fail on everything, or failing proves nothing."""
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    wheel = wheelhouse / "ordinary_pkg-2.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("ordinary_pkg/__init__.py", "VERSION = '2.0'\n")
        archive.writestr("ordinary_pkg-2.0.dist-info/METADATA", "Name: ordinary-pkg\n")
        archive.writestr(
            "ordinary_pkg-2.0.dist-info/RECORD", "ordinary_pkg/__init__.py,,\n"
        )
    monkeypatch.setenv("ORI_WHEELHOUSE_OUT", str(wheelhouse))
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", "acmechain")
    monkeypatch.setenv("ORI_REQUIRE_WHEELHOUSE_AUDIT", "1")

    test_wheelhouse_distributions_disclose_nothing()


# The README sentence, verbatim in shape: METADATA embeds the long description,
# and the project states its boundary there on purpose.
_BOUNDARY_PROSE = (
    "Private evidence-chain and edge-firmware artifacts integrate through the "
    "public contracts in this repository. Their source coordinates are "
    "deliberately absent."
)


def _wheel_with_metadata(wheelhouse: pathlib.Path, name: str, metadata: str) -> None:
    wheelhouse.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheelhouse / f"{name}-1.0-py3-none-any.whl", "w") as archive:
        archive.writestr(f"{name}/__init__.py", "VERSION = '1.0'\n")
        archive.writestr(f"{name}-1.0.dist-info/METADATA", metadata)
        archive.writestr(f"{name}-1.0.dist-info/RECORD", f"{name}/__init__.py,,\n")


@pytest.mark.disclosure_release
def test_the_boundary_stated_in_prose_is_not_a_finding(tmp_path, monkeypatch):
    """Our own wheel must survive its own README.

    The naming pattern matches identifiers, and METADATA carries the README as
    its long description. Run over that free text it matches the sentence the
    project publishes on purpose — that private artifacts exist and integrate
    through public contracts, with their coordinates absent — and the release
    would fail on every tag over an accurate self-description with nothing
    disclosed in it. A real wheelhouse built from a tag is what surfaced this;
    no synthesised fixture had a long description in it to fire on.
    """
    wheelhouse = tmp_path / "wheelhouse"
    _wheel_with_metadata(
        wheelhouse,
        "ori_runtime",
        f"Metadata-Version: 2.1\nName: ori-runtime\nVersion: 1.0\n\n{_BOUNDARY_PROSE}\n",
    )
    monkeypatch.setenv("ORI_WHEELHOUSE_OUT", str(wheelhouse))
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", "acmechain")
    monkeypatch.setenv("ORI_REQUIRE_WHEELHOUSE_AUDIT", "1")

    test_wheelhouse_distributions_disclose_nothing()


@pytest.mark.disclosure_release
def test_the_same_naming_in_a_declared_field_is_a_finding(tmp_path, monkeypatch):
    """The other half: narrowing the scope must not disarm the check.

    The identical string, moved from the long description into a declared
    dependency, is an implementation actually being shipped.
    """
    wheelhouse = tmp_path / "wheelhouse"
    _wheel_with_metadata(
        wheelhouse,
        "ori_runtime",
        "Metadata-Version: 2.1\nName: ori-runtime\nVersion: 1.0\n"
        "Requires-Dist: evidence-chain-core>=1.0\n",
    )
    monkeypatch.setenv("ORI_WHEELHOUSE_OUT", str(wheelhouse))
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", "acmechain")
    monkeypatch.setenv("ORI_REQUIRE_WHEELHOUSE_AUDIT", "1")

    with pytest.raises(AssertionError, match="prohibited identifier"):
        test_wheelhouse_distributions_disclose_nothing()


@pytest.mark.disclosure_release
def test_a_private_term_in_prose_is_still_a_finding(tmp_path, monkeypatch):
    """Scope narrowed for the pattern only, never for a supplied real name."""
    wheelhouse = tmp_path / "wheelhouse"
    _wheel_with_metadata(
        wheelhouse,
        "ori_runtime",
        "Metadata-Version: 2.1\nName: ori-runtime\nVersion: 1.0\n\n"
        "Talks to the acmechain host during provisioning.\n",
    )
    monkeypatch.setenv("ORI_WHEELHOUSE_OUT", str(wheelhouse))
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", "acmechain")
    monkeypatch.setenv("ORI_REQUIRE_WHEELHOUSE_AUDIT", "1")

    with pytest.raises(AssertionError, match="prohibited identifier"):
        test_wheelhouse_distributions_disclose_nothing()


# --------------------------------------------------------------------------
# 10. The audit must never publish what it catches
# --------------------------------------------------------------------------
#
# Every denylist-backed check runs in a public release workflow, which invokes
# them by keyword rather than one at a time. Sanitising a single assertion was
# not enough: the others still quoted the term, the matching passage, or a
# distribution name.


# A term present in this repository so the checks below actually fire, and
# deliberately *not* part of this file's own vocabulary. An earlier attempt
# used "evidence", which appears in the audit's own prose — "discloses on the
# evidence path" — so the regression flagged the describing text rather than a
# matched value. It stands in for the real private name, never written here.
POISON_TERM = "sealed"


DENYLIST_BACKED_CHECKS = (
    "test_package_contents_disclose_nothing_supplied",
    "test_installed_distributions_disclose_nothing_supplied",
    "test_wheelhouse_distributions_disclose_nothing",
    "test_operator_documents_hold_the_whole_invariant",
    "test_every_markdown_file_is_name_audited",
)


def test_no_denylist_backed_check_prints_what_it_matched(tmp_path, monkeypatch):
    """Run each one against a poisoned denylist and read its failure report.

    Asserts the mechanism, not one message: a future check that forgets to go
    through `_opaque` fails here the moment it is added to the tuple, and the
    membership assertion below makes leaving it out visible too.
    """
    monkeypatch.setenv("ORI_DISCLOSURE_DENYLIST", POISON_TERM)
    monkeypatch.setenv("ORI_WHEELHOUSE_OUT", str(_adversarial_wheelhouse(tmp_path)))
    monkeypatch.setenv("ORI_REQUIRE_WHEELHOUSE_AUDIT", "1")

    import sys

    module = sys.modules[__name__]
    fired = 0
    for name in DENYLIST_BACKED_CHECKS:
        check = getattr(module, name)
        try:
            if name == "test_operator_documents_hold_the_whole_invariant":
                check("ori.yaml.example")
            else:
                check()
        except AssertionError as failure:
            fired += 1
            report = str(failure).lower()
            assert POISON_TERM not in report, (
                f"{name} printed the matched term into its failure report"
            )
            assert PRIVATE_IDENTIFIER in report, (
                f"{name} failed without going through _opaque()"
            )
        except Exception:
            # Skips and environment problems are not what this test is about.
            continue
    assert fired >= 2, (
        f"only {fired} denylist-backed checks fired; the poison term is not "
        "reaching them and this test would pass vacuously"
    )


# Meta-tests reason *about* the denylist rather than matching against it, so
# they name the helper without being subject to the rule.
_SANITISATION_META_TESTS = frozenset(
    {
        "test_no_denylist_backed_check_prints_what_it_matched",
        "test_every_denylist_backed_check_is_sanitised",
    }
)


def _denylist_backed_test_bodies() -> dict[str, str]:
    source = pathlib.Path(__file__).read_text()
    bodies = {}
    for name in re.findall(r"def (test_\w+)\(", source):
        body = source.split(f"def {name}(", 1)[1].split("\ndef ", 1)[0]
        if "_supplied_denylist()" in body and name not in _SANITISATION_META_TESTS:
            bodies[name] = body
    return bodies


def test_every_denylist_backed_check_carries_the_release_marker():
    """The release job selects by marker; an unmarked check never runs there.

    Selecting by name substring omitted the document audit, which reads the
    denylist but carries neither "wheelhouse" nor "supplied" in its name. A
    marker cannot be missed by accident in the same way, and this asserts the
    two stay in step.
    """
    source = pathlib.Path(__file__).read_text()
    unmarked = []
    for name, body in _denylist_backed_test_bodies().items():
        definition = source.split(f"def {name}(", 1)[0]
        preceding = definition[definition.rindex("\n\n") :]
        if "disclosure_release" not in preceding:
            unmarked.append(name)
    assert not unmarked, (
        "these checks read the private denylist but are not marked "
        f"disclosure_release, so the release job will not run them: {unmarked}"
    )


def test_every_denylist_backed_check_is_sanitised():
    """Structural, so it also covers checks the behavioural test cannot call.

    `test_built_wheel_discloses_nothing_supplied` takes a session fixture and
    cannot simply be invoked, but its failure path is subject to the same rule.
    Requiring every denylist-backed body to route its finding through
    `_opaque()` covers both kinds.
    """
    bodies = _denylist_backed_test_bodies()
    assert bodies, "found no denylist-backed checks; the scanner is broken"
    unsanitised = [name for name, body in bodies.items() if "_opaque(" not in body]
    assert not unsanitised, (
        "these checks read the private denylist but do not route findings "
        f"through _opaque(): {sorted(unsanitised)}"
    )


# --------------------------------------------------------------------------
# 9. The authority key registry a release ships
# --------------------------------------------------------------------------
#
# The registry travels in the wheel to every device, so it is published the
# moment a release is. It may carry public keys and the contract's own tokens,
# and nothing else: no deployment identity, no site, no endpoint, no holder.
# The vocabulary is written out here rather than imported from the loader, so
# a loader that widened what it accepts fails this review instead of widening
# it silently.

SHIPPED_REGISTRY = "ori/security/evidence-authority-keys.json"

# The authority's export from its release ingest-v0.1.0, copied byte for byte.
# A new authority generation replaces the file and these values together, from
# a new export; the file is never edited here.
SHIPPED_REGISTRY_SHA256 = (
    "538de83632e334dcf9f728032a555edde04eac79908b6bc3304daa7c95e9a4db"
)
SHIPPED_AUTHORITY_KEYS = {
    (
        "evidence_authority_epoch",
        "sha256:ae5746cbdf167d6542ff0f24d8533bc263f25d6b901625364f61de4274a7a06e",
    ),
    (
        "evidence_authority_receipt",
        "sha256:70cf7cb1f682a42b69d499ae780d7a639baf02ab8e9de0433e8048dbef180fce",
    ),
}
REVIEWED_REGISTRY_SCHEMA = "ori.evidence_authority_keys.v1"
REVIEWED_REGISTRY_PURPOSES = frozenset(
    {
        "evidence_authority_receipt",
        "evidence_authority_epoch",
        "evidence_authority_disposition",
    }
)
REVIEWED_REGISTRY_STATUSES = frozenset({"active", "verify_only", "revoked"})
_REVIEWED_KEY_MEMBERS = {"key_id", "public_key_hex", "purpose", "status"}
_REVIEWED_KEY_ID = re.compile(r"sha256:[0-9a-f]{64}")
_REVIEWED_PUBLIC_KEY = re.compile(r"[0-9a-f]{64}")


def _registry_review_findings(text: str) -> list[str]:
    """What stops a registry document shipping; empty when it may ship.

    The original text always goes through the release loader's own strict
    parse. A plain decode collapses a repeated member name to its last value,
    so a review of the decoded document alone would pass text the runtime
    refuses.
    """
    from ori.security.evidence.authority_keys import (
        AuthorityKeyError,
        parse_authority_key_registry_text,
        refuse_published_test_keys,
    )

    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return ["not JSON"]
    if not isinstance(document, dict) or set(document) != {"schema", "keys"}:
        return ["document members are not exactly schema and keys"]
    findings: list[str] = []
    if document["schema"] != REVIEWED_REGISTRY_SCHEMA:
        findings.append("unreviewed schema")
    keys = document["keys"] if isinstance(document["keys"], list) else []
    if not keys:
        findings.append("no keys")
    for index, key in enumerate(keys):
        label = f"key #{index + 1}"
        if not isinstance(key, dict) or set(key) != _REVIEWED_KEY_MEMBERS:
            findings.append(f"{label}: members are not the four reviewed ones")
            continue
        key_id, public_key = key["key_id"], key["public_key_hex"]
        if not isinstance(key_id, str) or not _REVIEWED_KEY_ID.fullmatch(key_id):
            findings.append(f"{label}: key_id is not a derived key identifier")
        if not isinstance(public_key, str) or not _REVIEWED_PUBLIC_KEY.fullmatch(
            public_key
        ):
            findings.append(f"{label}: public_key_hex is not a public key")
        if key["purpose"] not in REVIEWED_REGISTRY_PURPOSES:
            findings.append(f"{label}: unreviewed purpose")
        if key["status"] not in REVIEWED_REGISTRY_STATUSES:
            findings.append(f"{label}: unreviewed status")
    try:
        refuse_published_test_keys(parse_authority_key_registry_text(text))
    except AuthorityKeyError as exc:
        findings.append(f"the release loader refuses it ({exc.rule})")
    return findings


def _reviewable_registry() -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ori.security.evidence.authority_keys import derive_key_id

    keys = []
    for purpose in sorted(REVIEWED_REGISTRY_PURPOSES):
        raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        keys.append(
            {
                "key_id": derive_key_id(raw),
                "public_key_hex": raw.hex(),
                "purpose": purpose,
                "status": "active",
            }
        )
    return {"schema": REVIEWED_REGISTRY_SCHEMA, "keys": keys}


def test_a_registry_of_public_keys_and_contract_tokens_passes_review():
    assert _registry_review_findings(json.dumps(_reviewable_registry())) == []


@pytest.mark.parametrize(
    "member,value",
    [
        ("purpose", "evidence_device"),
        ("purpose", "commissioning_authority"),
        ("purpose", "gateway_custody"),
        ("purpose", "site_operator"),
        ("status", "retired"),
        ("status", "probationary"),
        ("status", "ACTIVE"),
    ],
)
def test_an_unknown_purpose_or_status_does_not_ship(member, value):
    document = _reviewable_registry()
    document["keys"][0][member] = value
    findings = _registry_review_findings(json.dumps(document))
    assert f"key #1: unreviewed {member}" in findings


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["keys"][0].__setitem__("site", "ikeja-office"),
        lambda d: d.__setitem__("issuer", "ops@example.invalid"),
        lambda d: d["keys"][0].__setitem__("key_id", "ikeja-receipt-key"),
        lambda d: d["keys"][0].__setitem__("public_key_hex", "energy-monitor-01"),
    ],
    ids=["key_member", "document_member", "key_id", "public_key"],
)
def test_a_registry_carrying_deployment_identity_does_not_ship(mutate):
    document = _reviewable_registry()
    mutate(document)
    assert _registry_review_findings(json.dumps(document))


@pytest.mark.parametrize(
    "old,new",
    [
        ('"status": "active"', '"status": "revoked", "status": "active"'),
        ('"purpose": "', '"purpose": "evidence_device", "purpose": "'),
        ('"keys": [', '"keys": [], "keys": ['),
        ('"schema": ', '"schema": "ori.other.v1", "schema": '),
    ],
    ids=["key_status", "key_purpose", "document_keys", "document_schema"],
)
def test_a_registry_repeating_a_member_does_not_ship(old, new):
    """The audit reads the text the runtime reads, repeated members included."""
    text = json.dumps(_reviewable_registry()).replace(old, new, 1)
    assert text.count(new) == 1
    assert _registry_review_findings(text)


def test_a_registry_holding_a_published_test_key_does_not_ship():
    from ori.security.evidence.authority_keys import derive_key_id
    from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

    document = _reviewable_registry()
    published = sorted(PUBLISHED_TEST_KEYS)[0]
    document["keys"][0]["public_key_hex"] = published.hex()
    document["keys"][0]["key_id"] = derive_key_id(published)
    assert _registry_review_findings(json.dumps(document))


def test_the_audit_never_passes_what_the_runtime_refuses(tmp_path, monkeypatch):
    """Differential over the contract corpus and the hostile cases: passing review implies loading."""
    from importlib import resources

    from ori.runtime._evidence_wiring import _load_authority_keys

    corpus = json.loads(
        (
            REPO_ROOT
            / "tests"
            / "vectors"
            / "evidence_exchange"
            / "authority-key-registry-v2.json"
        ).read_text(encoding="utf-8")
    )
    texts = [json.dumps(case["document"]) for case in corpus["registries"]]
    reviewable = json.dumps(_reviewable_registry())
    texts += [
        reviewable,
        reviewable.replace(
            '"status": "active"', '"status": "revoked", "status": "active"', 1
        ),
    ]
    original = resources.files
    monkeypatch.setattr(
        resources,
        "files",
        lambda package: tmp_path if package == "ori.security" else original(package),
    )
    passed = 0
    for text in texts:
        (tmp_path / "evidence-authority-keys.json").write_text(text, encoding="utf-8")
        loaded = _load_authority_keys()
        if not _registry_review_findings(text):
            passed += 1
            assert loaded.keys and not loaded.refused, text
    assert passed, "no case passed review, so the differential checked nothing"


@pytest.mark.xdist_group("repo_build")
def test_the_wheel_carries_the_shipped_registry_byte_for_byte(built_wheel):
    """The deliverable carries the authority's export, unaltered, and it passes review."""
    with zipfile.ZipFile(built_wheel) as archive:
        assert SHIPPED_REGISTRY in archive.namelist(), (
            "the wheel does not carry the authority key registry; check "
            "[tool.setuptools.package-data]"
        )
        carried = archive.read(SHIPPED_REGISTRY)
    assert hashlib.sha256(carried).hexdigest() == SHIPPED_REGISTRY_SHA256
    assert _registry_review_findings(carried.decode("utf-8")) == []


def _shipped_registry_bytes() -> bytes:
    return (REPO_ROOT / SHIPPED_REGISTRY).read_bytes()


def test_the_shipped_registry_is_the_pinned_export():
    assert hashlib.sha256(_shipped_registry_bytes()).hexdigest() == (
        SHIPPED_REGISTRY_SHA256
    ), (
        "the shipped authority key registry differs from the pinned export; it "
        "is replaced only by a new export from the evidence authority, with "
        "this pin, the capability matrix and the release notes in one change"
    )


def test_the_shipped_registry_passes_review():
    assert _registry_review_findings(_shipped_registry_bytes().decode("utf-8")) == []


def test_each_shipped_key_id_is_the_digest_of_its_raw_key():
    """Recomputed with hashlib, independently of the loader's derivation."""
    document = json.loads(_shipped_registry_bytes())
    for key in document["keys"]:
        raw = bytes.fromhex(key["public_key_hex"])
        assert len(raw) == 32
        assert key["key_id"] == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert {(k["purpose"], k["key_id"]) for k in document["keys"]} == (
        SHIPPED_AUTHORITY_KEYS
    )


_INSTALLED_PROBE = """
import json, sys
sys.path.extend(json.loads(sys.argv[1]))
import ori
from ori.runtime._evidence_wiring import _load_authority_keys
loaded = _load_authority_keys()
print(json.dumps({
    "ori": ori.__file__,
    "refused": loaded.refused,
    "keys": sorted([list(selector) for selector in loaded.keys]),
}))
"""


@pytest.mark.xdist_group("repo_build")
def test_the_installed_wheel_loads_the_shipped_registry(built_wheel, tmp_path):
    """The wheel, installed alone into a fresh venv, resolves the registry from itself.

    The checkout is kept off the probe's path: it runs isolated (`-I`, so no
    PYTHONPATH, user site or working directory) from outside the tree. The
    runtime's third-party dependencies are borrowed from this interpreter's
    site-packages, appended after the venv's own, because `--no-deps` installs
    none and fetching them would need the network; a `.pth` there is not
    processed, so an editable checkout cannot resolve through them, and the
    probe asserts where `ori` came from.
    """
    import site
    import sysconfig
    import venv

    env_dir = tmp_path / "venv"
    venv.EnvBuilder(with_pip=True).create(env_dir)
    python = env_dir / "bin" / "python"
    subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--quiet",
            "--no-deps",
            "--no-index",
            str(built_wheel),
        ],
        check=True,
        capture_output=True,
    )
    purelib = subprocess.run(
        [str(python), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    borrowed = [*site.getsitepackages(), sysconfig.get_path("purelib")]
    assert not any(pathlib.Path(p).resolve() == REPO_ROOT.resolve() for p in borrowed)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    probe = subprocess.run(
        [str(python), "-I", "-c", _INSTALLED_PROBE, json.dumps(sorted(set(borrowed)))],
        cwd=outside,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
    )
    assert probe.returncode == 0, probe.stderr[-2000:]
    report = json.loads(probe.stdout.strip().splitlines()[-1])
    origin = pathlib.Path(report["ori"]).resolve()
    assert origin.is_relative_to(pathlib.Path(purelib).resolve()), (
        f"ori was imported from {origin}, not from the installed wheel"
    )
    assert not origin.is_relative_to(REPO_ROOT.resolve())
    assert report["refused"] is False
    assert {tuple(selector) for selector in report["keys"]} == SHIPPED_AUTHORITY_KEYS


@pytest.mark.parametrize(
    "member,value",
    [
        ("purpose", "evidence_device"),
        ("purpose", "evidence_authority_custody"),
        ("status", "retired"),
        ("status", "ACTIVE"),
    ],
)
def test_the_shipped_registry_with_an_unknown_token_is_refused(
    tmp_path, monkeypatch, member, value
):
    """The shipped text, one token changed, through the release loader and the audit."""
    from importlib import resources

    from ori.runtime._evidence_wiring import _load_authority_keys

    document = json.loads(_shipped_registry_bytes())
    document["keys"][0][member] = value
    text = json.dumps(document)
    assert _registry_review_findings(text)
    original = resources.files
    monkeypatch.setattr(
        resources,
        "files",
        lambda package: tmp_path if package == "ori.security" else original(package),
    )
    (tmp_path / "evidence-authority-keys.json").write_text(text, encoding="utf-8")
    loaded = _load_authority_keys()
    assert loaded.refused and loaded.keys == {}
