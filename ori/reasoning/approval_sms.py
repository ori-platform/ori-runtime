# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The Tier C approval request as SMS: the ask first, then the whole reasoning.

Nothing is cut: the target, the reasoning and the identifiers arrive as Ori
composed them. A character is converted only where its meaning survives, and
only when that brings the whole text into GSM-7; otherwise the text is sent
unchanged, in UCS-2, rather than with characters replaced by guesses.
"""

from __future__ import annotations

import datetime
import unicodedata
from collections.abc import Mapping
from typing import Any
from zoneinfo import ZoneInfo

from ori.network.events import ReasoningResult
from ori.utils.time_utils import now_ms

# GSM 03.38: the basic set, and the extension table (two septets each).
_GSM7_BASIC = frozenset(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
)
_GSM7_EXTENSION = frozenset("^{}\\[~]|€\f")
GSM7 = _GSM7_BASIC | _GSM7_EXTENSION

# Each replacement says what the original says.
_EQUIVALENTS = {
    "≤": "<=",
    "≥": ">=",
    "‐": "-",
    "‑": "-",
    "‒": "-",
    "–": "-",
    "—": "-",
    "−": "-",
    "‘": "'",
    "’": "'",
    "“": '"',
    "”": '"',
    "…": "...",
    "×": "x",
    " ": " ",
    " ": " ",
}


def sms_text(text: str) -> str:
    """*text* in GSM-7 where meaning-preserving equivalents get it there, else unchanged."""
    converted = _equivalents(text)
    return converted if set(converted) <= GSM7 else text


def _equivalents(text: str) -> str:
    return "".join(_EQUIVALENTS.get(char, char) for char in text)


def visible_identifier(value: object) -> str:
    """*value* exactly, with every invisible character spelled out as an escape.

    A line break, a control or format character (bidirectional overrides among
    them), a default-ignorable code point, or a space other than U+0020, becomes ``\\n`` or ``\\uXXXX``, and a backslash ``\\\\``, so the
    name stays on its line and two different names never print alike.
    """
    out: list[str] = []
    for char in str(value):
        if char == "\\":
            out.append("\\\\")
        elif char in _NAMED_ESCAPES:
            out.append(_NAMED_ESCAPES[char])
        elif (
            unicodedata.category(char) in _INVISIBLE
            or (char != " " and unicodedata.category(char) == "Zs")
            or _default_ignorable(char)
        ):
            out.append(
                f"\\u{ord(char):04x}" if ord(char) <= 0xFFFF else f"\\U{ord(char):08x}"
            )
        else:
            out.append(char)
    return "".join(out)


# Unicode's Default_Ignorable_Code_Point (DerivedCoreProperties 15.0.0): drawn
# as nothing, whatever their general category.
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def _default_ignorable(char: str) -> bool:
    code = ord(char)
    return any(low <= code <= high for low, high in _DEFAULT_IGNORABLE)


_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
_INVISIBLE = frozenset({"Cc", "Cf", "Zl", "Zp"})


#: How model text is labelled where an operator reads it (reasoning-authority/v1).
_MODEL_OUTPUT = {
    "local_model": "local model output",
    "gateway_model": "gateway model output",
}


def model_output_label(result: ReasoningResult) -> str:
    """The label a result's text carries before an operator, or "" for none."""
    return _MODEL_OUTPUT.get(result.reasoning_source, "")


def expiry_words(timeout_seconds: int) -> str:
    """The window in whole minutes, rounded down so it never overstates."""
    minutes = max(0, int(timeout_seconds)) // 60
    return "under 1 min" if minutes < 1 else f"{minutes} min"


def expiry_window(
    timeout_seconds: int,
    proposal: Mapping[str, Any] | None,
    device_timezone: str | None,
) -> str:
    """The window as the SMS words it, for the WhatsApp approval template.

    *timeout_seconds* left, in whole minutes rounded down, then the local
    clock time (HH:MM) it ends: ``5 min, at 19:05``. A governed proposal's row
    fixes when it ends; without one it ends *timeout_seconds* from now.
    """
    expires_ms = (
        int(proposal["expires_at_ms"])
        if proposal is not None
        else now_ms() + max(0, int(timeout_seconds)) * 1000
    )
    zone = ZoneInfo(device_timezone or "Africa/Lagos")
    ends = datetime.datetime.fromtimestamp(expires_ms / 1000, tz=zone)
    return f"{expiry_words(timeout_seconds)}, at {ends:%H:%M}"


def compose_approval_sms(
    *,
    action: str,
    site: str,
    device_id: str,
    zone: str | None,
    result: ReasoningResult,
    measured: str,
    detected: str,
    timeout_seconds: int,
    expires_at: str,
    reply_code: str,
) -> str:
    """The approval request: what is asked, how to answer, by when, then why.

    The answer names the ask's *reply_code*, never the proposal ID, which
    the LAN sees (tier-c-approval/v2); an ask with no code is refused, since
    no other reply could answer it.

    The result's reasoning is the reason, or its text when it has none; the
    text is shown apart only when it says something the reasoning does not.
    A model's text is labelled as model output, and no confidence is shown.
    *expires_at* is the local clock time (HH:MM) the proposal expires,
    rounded down.
    """
    # A blank location names nothing; any other is shown as configured.
    site = site if site.strip() else device_id
    action, site, device_id = (visible_identifier(v) for v in (action, site, device_id))
    if not reply_code:
        raise ValueError("an approval ask carries its reply code")
    code = visible_identifier(reply_code)
    target = f" on zone {visible_identifier(zone)}" if zone else ""
    place = site if site == device_id else f"{site} (device {device_id})"
    reply = f"Reply YES-{code} to approve or NO-{code} to cancel."
    ask = [
        f"Ori asks to {action}{target} at {place}.",
        reply,
        f"Expires in {expiry_words(timeout_seconds)}, at {expires_at}.",
        "",
    ]
    observation, reasoning = result.text.strip(), (result.reasoning or "").strip()
    label = model_output_label(result)
    labelled = f" ({label})" if label else ""
    prose: list[str] = []
    if reasoning or observation:
        prose.append(f"Why{labelled}: {reasoning or observation}")
    if reasoning and observation not in ("", reasoning):
        prose.append(f"Observed{labelled}: {observation}")
    tail = [
        f"Measured: {measured}",
        f"Detected: {detected}",
    ]
    # Only prose takes equivalents; identifiers reach the operator exactly.
    converted = "\n".join([*ask, *map(_equivalents, prose), *tail])
    if set(converted) <= GSM7:
        return converted
    return "\n".join([*ask, *prose, *tail])
