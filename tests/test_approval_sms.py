# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The Tier C approval request over SMS: the ask first, the reasoning whole."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.network.events import ReasoningResult
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.approval_sms import (
    compose_approval_sms,
    expiry_window,
    expiry_words,
    sms_text,
    visible_identifier,
)
from ori.utils.time_utils import now_ms

# The GSM 03.38 alphabet, written out here independently of the module's.
GSM7 = set(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
    "^{}\\[~]|€\f"
)
RATIONALE = (
    "Load current is 38.4A, 3.8 times the rated 10A, sustained for 45 seconds "
    "and still climbing. The pattern is consistent with a short circuit, not a "
    "temporary surge. Check that no critical equipment shares this circuit "
    "before approving the power cut."
)


def _result(text: str = "", reasoning: str = "", source: str = "rule") -> Any:
    return ReasoningResult(
        text=text,
        tier="local_slm",
        reasoning_source=source,
        model="m",
        tokens_used=0,
        latency_ms=0,
        reasoning=reasoning,
    )


def _compose(**overrides: Any) -> str:
    fields: dict[str, Any] = {
        "action": "trip_relay",
        "site": "ikeja-office",
        "device_id": "ori-ikeja-01",
        "zone": "main",
        "result": _result(text=RATIONALE),
        "measured": "Wednesday 14:32",
        "detected": "Wednesday 14:32",
        "timeout_seconds": 300,
        "expires_at": "14:37",
        "reply_code": "AB12CD34",
    }
    fields.update(overrides)
    return compose_approval_sms(**fields)


def test_the_ask_comes_first_and_the_reasoning_follows_whole() -> None:
    body = _compose()
    assert body.splitlines() == [
        "Ori asks to trip_relay on zone main at ikeja-office (device ori-ikeja-01).",
        "Reply YES-AB12CD34 to approve or NO-AB12CD34 to cancel.",
        "Expires in 5 min, at 14:37.",
        "",
        f"Why: {RATIONALE}",
        "Measured: Wednesday 14:32",
        "Detected: Wednesday 14:32",
    ]
    assert set(body) <= GSM7


@pytest.mark.parametrize(
    ("source", "label"),
    [
        ("local_model", " (local model output)"),
        ("gateway_model", " (gateway model output)"),
        ("rule", ""),
        ("unavailable", ""),
    ],
)
def test_model_text_is_labelled_as_model_output(source: str, label: str) -> None:
    body = _compose(
        result=_result(text="Load 38.4A.", reasoning=RATIONALE, source=source)
    )
    assert f"\nWhy{label}: {RATIONALE}\nObserved{label}: Load 38.4A.\n" in body
    assert "onfidence" not in body


def test_reasoning_of_any_length_is_never_cut() -> None:
    reasoning = " ".join(f"step{n}." for n in range(400))
    body = _compose(result=_result(text="summary", reasoning=reasoning))
    assert f"\nWhy: {reasoning}\n" in body


def test_an_observation_is_shown_apart_only_when_it_adds_something() -> None:
    distinct = _compose(result=_result(text="Load 38.4A.", reasoning=RATIONALE))
    assert f"\nWhy: {RATIONALE}\nObserved: Load 38.4A.\n" in distinct
    same = _compose(result=_result(text=RATIONALE, reasoning=RATIONALE))
    assert "Observed:" not in same
    assert same.count(RATIONALE) == 1


def test_with_no_reason_at_all_there_is_no_why_line() -> None:
    body = _compose(result=_result())
    assert "Why:" not in body
    assert "Observed:" not in body


def test_distinct_targets_stay_distinct() -> None:
    first = _compose(zone="north-water-pump-1").splitlines()[0]
    second = _compose(zone="north-water-pump-2").splitlines()[0]
    assert "on zone north-water-pump-1 at" in first
    assert "on zone north-water-pump-2 at" in second


def test_long_identifiers_are_never_shortened() -> None:
    site, zone, device = "s" * 80, "z" * 64, "d" * 64
    head = _compose(site=site, zone=zone, device_id=device).splitlines()[0]
    assert head == f"Ori asks to trip_relay on zone {zone} at {site} (device {device})."


def test_a_site_that_is_the_device_is_named_once() -> None:
    body = _compose(site="ori-ikeja-01")
    assert body.startswith("Ori asks to trip_relay on zone main at ori-ikeja-01.\n")


def test_without_a_zone() -> None:
    body = _compose(zone=None)
    assert body.splitlines()[:2] == [
        "Ori asks to trip_relay at ikeja-office (device ori-ikeja-01).",
        "Reply YES-AB12CD34 to approve or NO-AB12CD34 to cancel.",
    ]


def test_an_ask_with_no_reply_code_is_refused() -> None:
    """No reply could answer it: a phone reply decides only with its code."""
    with pytest.raises(ValueError):
        _compose(reply_code="")


@pytest.mark.parametrize(
    ("seconds", "words"),
    [
        (0, "under 1 min"),
        (59, "under 1 min"),
        (60, "1 min"),
        (299, "4 min"),
        (300, "5 min"),
    ],
)
def test_the_window_is_whole_minutes_rounded_down(seconds: int, words: str) -> None:
    assert expiry_words(seconds) == words


# 2026-08-29 17:00:00 WAT (16:00:00 UTC).
FIVE_PM_WAT_MS = 1_788_019_200_000


def test_the_whatsapp_window_is_worded_as_the_sms_words_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whole minutes rounded down, then the local time the window ends."""
    monkeypatch.setattr("ori.reasoning.approval_sms.now_ms", lambda: FIVE_PM_WAT_MS)
    assert expiry_window(300, None, "Africa/Lagos") == "5 min, at 17:05"
    assert expiry_window(299, None, "Africa/Lagos") == "4 min, at 17:04"
    assert expiry_window(30, None, "Africa/Lagos") == "under 1 min, at 17:00"
    assert expiry_window(300, None, "UTC") == "5 min, at 16:05"
    assert expiry_window(300, None, None) == "5 min, at 17:05"


# 2026-08-29 07:00:00 WAT (06:00:00 UTC).
SEVEN_AM_WAT_MS = FIVE_PM_WAT_MS - 10 * 3600 * 1000


def test_a_governed_proposal_s_expiry_is_its_row_s(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The row fixes when it ends, in the device zone, wherever the clock is;
    the minutes are the time left given."""
    monkeypatch.setattr("ori.reasoning.approval_sms.now_ms", lambda: SEVEN_AM_WAT_MS)
    row = {"expires_at_ms": SEVEN_AM_WAT_MS + 30 * 60 * 1000}
    # Ending now + 300 s would read 07:05; the row ends at 07:30.
    assert expiry_window(300, row, "Africa/Lagos") == "5 min, at 07:30"
    assert expiry_window(300, row, "UTC") == "5 min, at 06:30"
    assert expiry_window(300, None, "Africa/Lagos") == "5 min, at 07:05"


def test_the_longest_whatsapp_window_fits_its_template_bound() -> None:
    from ori.actions.alert_delivery import AlertIntent, build_outbound_alert

    window = expiry_window(86_400 * 365, None, "Africa/Lagos")
    alert = build_outbound_alert(
        intent=AlertIntent.TIER_C_APPROVAL,
        sms_body="body",
        template_variables=("open_safety_circuit", "site", "time", "AB12", window),
    )
    assert alert.template_variables[4] == window


def test_comparisons_keep_their_meaning_in_gsm7() -> None:
    reasoning = (
        "The interlock is enabled only when pressure ≤ 5 bar; "
        "do not open it when pressure ≥ 8 bar."
    )
    body = _compose(result=_result(reasoning=reasoning))
    assert (
        "Why: The interlock is enabled only when pressure <= 5 bar; "
        "do not open it when pressure >= 8 bar.\n" in body
    )
    assert set(body) <= GSM7


def test_punctuation_has_exact_equivalents() -> None:
    assert sms_text("a — b – c ‘d’ “e” f… 2×3") == "a - b - c 'd' \"e\" f... 2x3"


def test_extension_characters_are_gsm7_and_kept() -> None:
    # The comparison still converts: the extension characters keep it GSM-7.
    text = "limit [10A] {x} ~ | \\ ^ € \u2264 5"
    assert sms_text(text) == "limit [10A] {x} ~ | \\ ^ € <= 5"


@pytest.mark.parametrize(
    "unconvertible",
    ["25°C", "Ọ̀yọ", "\U0001f525", "μA"],
    ids=["degree", "yoruba", "emoji", "micro"],
)
def test_a_character_with_no_equivalent_sends_the_text_unchanged(
    unconvertible: str,
) -> None:
    reasoning = f"pressure ≤ 5 bar at {unconvertible}"
    body = _compose(result=_result(reasoning=reasoning))
    # Nothing converted, nothing replaced: the whole text goes as written.
    assert f"Why: {reasoning}\n" in body
    assert "<=" not in body


def test_no_character_is_ever_replaced_by_a_guess() -> None:
    rng = random.Random(1191)
    alphabet = [chr(c) for c in range(0x21, 0x2500)] + ["\U0001f600"]
    for _ in range(2000):
        reasoning = "".join(rng.choice(alphabet) for _ in range(1 + rng.randrange(400)))
        body = _compose(result=_result(reasoning=reasoning))
        # The fixed fields hold no "?"; conversion never adds one.
        assert body.count("?") == reasoning.count("?")
        if set(body) <= GSM7:
            assert body.count("\nWhy: ") == 1
        else:
            assert f"\nWhy: {reasoning.strip()}\n" in body


def test_the_dispatcher_states_the_proposals_own_zone_and_expiry() -> None:
    dispatcher = ActionDispatcher(
        state_store=None,
        alert_sender=AsyncMock(),
        config={"device_location": "lagos-bench"},
    )
    created = now_ms()
    body = dispatcher._format_approval_message(
        device_id="dev",
        timestamp_ms=created,
        result=_result(text="obs", reasoning="why it acts", source="local_model"),
        action="trip_relay",
        timeout_seconds=300,
        device_timezone="UTC",
        reply_code="AB12CD34",
        received_at_ms=created,
        reading=None,
        zone="bench",
        expires_at_ms=created + 299_000,
    )
    assert body.startswith(
        "Ori asks to trip_relay on zone bench at lagos-bench (device dev).\n"
    )
    assert (
        "\nWhy (local model output): why it acts\n"
        "Observed (local model output): obs\nMeasured" in body
    )
    # Counted from when the request is written, rounded down: never overstated.
    clock = ActionDispatcher._format_local_time(created + 299_000, "UTC")[-5:]
    assert f"\nExpires in 4 min, at {clock}.\n" in body


def test_a_blank_device_location_falls_back_to_the_device_id() -> None:
    dispatcher = ActionDispatcher(
        state_store=None, alert_sender=AsyncMock(), config={"device_location": "  "}
    )
    body = dispatcher._format_approval_message(
        device_id="dev-01",
        timestamp_ms=now_ms(),
        result=_result(text="why"),
        action="trip_relay",
        timeout_seconds=300,
        reply_code="AB12CD34",
    )
    assert body.startswith("Ori asks to trip_relay at dev-01.\n")


def test_identifiers_are_never_converted() -> None:
    hyphen = _compose(zone="north-water-pump-1").splitlines()[0]
    en_dash = _compose(zone="north\u2013water-pump-1").splitlines()[0]
    assert hyphen != en_dash
    assert "north\u2013water-pump-1" in en_dash


def test_an_identifier_outside_gsm7_keeps_the_whole_text_unchanged() -> None:
    reasoning = "pressure \u2264 5 bar"
    body = _compose(zone="north\u2013water", result=_result(reasoning=reasoning))
    assert "on zone north\u2013water at" in body
    assert f"\nWhy: {reasoning}\n" in body


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("Ikeja\nOffice", "Ikeja\\nOffice"),
        ("Ikeja\r\nOffice", "Ikeja\\r\\nOffice"),
        ("pump\u20281", "pump\\u20281"),
        ("x\x85y", "x\\u0085y"),
        ("pump-\u202e1-a", "pump-\\u202e1-a"),
        ("bay\u00a01", "bay\\u00a01"),
        ("bay\x1f1", "bay\\u001f1"),
        ("a\\nb", "a\\\\nb"),
        ("ok-1", "ok-1"),
    ],
)
def test_invisible_characters_in_a_name_are_spelled_out(name: str, shown: str) -> None:
    assert visible_identifier(name) == shown


def test_spelled_out_names_never_collide() -> None:
    names = ["a\nb", "a\\nb", "a\\\nb", "a b", "a\u00a0b", "a\\u00a0b"]
    assert len({visible_identifier(name) for name in names}) == len(names)


@pytest.mark.parametrize("field", ["site", "zone", "device_id", "action"])
def test_a_line_break_in_any_name_leaves_the_reply_on_line_two(field: str) -> None:
    body = _compose(**{field: "Ikeja\nOffice"})
    lines = body.splitlines()
    assert lines[1] == "Reply YES-AB12CD34 to approve or NO-AB12CD34 to cancel."
    assert "Ikeja\\nOffice" in lines[0]


def test_a_multiline_location_keeps_the_ask_on_its_lines_through_the_dispatcher() -> (
    None
):
    dispatcher = ActionDispatcher(
        state_store=None,
        alert_sender=AsyncMock(),
        config={"device_location": "Ikeja\nOffice"},
    )
    body = dispatcher._format_approval_message(
        device_id="dev-01",
        timestamp_ms=now_ms(),
        result=_result(text="why"),
        action="trip_relay",
        timeout_seconds=300,
        reply_code="AB12CD34",
    )
    assert body.splitlines()[:2] == [
        "Ori asks to trip_relay at Ikeja\\nOffice (device dev-01).",
        "Reply YES-AB12CD34 to approve or NO-AB12CD34 to cancel.",
    ]


def _ucd_default_ignorables() -> set[int]:
    path = (
        Path(__file__).parent / "vectors" / "unicode" / "default-ignorable-15.0.0.txt"
    )
    codes: set[int] = set()
    total = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# Total code points:"):
            total = int(line.split(":")[1])
        if not line or line.startswith("#"):
            continue
        field = line.split(";")[0].strip()
        low, _, high = field.partition("..")
        codes.update(range(int(low, 16), int(high or low, 16) + 1))
    assert total == len(codes) == 4174
    return codes


def test_every_default_ignorable_code_point_is_spelled_out() -> None:
    for code in sorted(_ucd_default_ignorables()):
        shown = visible_identifier(f"pump{chr(code)}-1")
        assert chr(code) not in shown, f"U+{code:04X}"
        assert (
            shown == f"pump\\u{code:04x}-1"
            if code <= 0xFFFF
            else shown == (f"pump\\U{code:08x}-1")
        ), f"U+{code:04X}"


def test_a_location_is_shown_as_configured() -> None:
    padded = _compose(site="\nIkeja\n").splitlines()[0]
    plain = _compose(site="Ikeja").splitlines()[0]
    assert padded != plain
    assert "at \\nIkeja\\n (device ori-ikeja-01)." in padded


def test_the_dispatcher_passes_the_location_as_configured() -> None:
    dispatcher = ActionDispatcher(
        state_store=None,
        alert_sender=AsyncMock(),
        config={"device_location": "\nIkeja\n"},
    )
    body = dispatcher._format_approval_message(
        device_id="dev-01",
        timestamp_ms=now_ms(),
        result=_result(text="why"),
        action="trip_relay",
        timeout_seconds=300,
        reply_code="AB12CD34",
    )
    assert body.startswith("Ori asks to trip_relay at \\nIkeja\\n (device dev-01).\n")
