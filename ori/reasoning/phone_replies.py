# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The phone reply code every approval ask carries (tier-c-approval/v2).

Every ask sent on a phone channel, a Tier C proposal's, a host-state Tier C
ask's and a Tier B ``requires_approval`` ask's alike, has one reply code: eight
characters from A-Z and 0-9, drawn from a CSPRNG independently of the
proposal ID. A phone reply is decided only when it names that code; a bare
reply and one naming the proposal ID are refused, whatever
``approval_require_scoped_replies`` says.

The code travels only as private carriage: here, in the ask, and in the
reply as received, which the inbound store holds. It never reaches a LAN
projection, an export, an evidence or decision record, a log or an error, so a
party who sees the public proposal ID cannot answer with it. A resend carries the same code; closing the
ask ends it, and a restart ends every one, since nothing here is stored.
"""

from __future__ import annotations

import secrets
import string
from collections.abc import Iterable
from typing import Any, Final

from ori.security.approvers.forms import PHONE_CHANNELS

REPLY_CODE_ALPHABET: Final = string.ascii_uppercase + string.digits
REPLY_CODE_LENGTH: Final = 8
#: Draws before giving up: a CSPRNG repeats a live identifier this often only
#: if it is broken, and then no ask goes out rather than a shared code.
_MAX_DRAWS: Final = 64


def draw_reply_code() -> str:
    """One candidate code from the CSPRNG."""
    return "".join(
        secrets.choice(REPLY_CODE_ALPHABET) for _ in range(REPLY_CODE_LENGTH)
    )


class ReplyCodes:
    """The live asks' reply codes, by the proposal ID each ask is for."""

    def __init__(self) -> None:
        self._codes: dict[str, str] = {}

    def issue(self, proposal_id: str, live_ids: Iterable[str] = ()) -> str:
        """The code for *proposal_id*'s ask, drawn on its first ask.

        Drawn again while it equals a live proposal ID (*live_ids*, every ask
        held here, and this one) or another live code. Raises RuntimeError
        when no distinct code could be drawn.
        """
        held = self._codes.get(proposal_id)
        if held is not None:
            return held
        taken = {proposal_id, *live_ids, *self._codes, *self._codes.values()}
        for _ in range(_MAX_DRAWS):
            code = draw_reply_code()
            if code not in taken:
                self._codes[proposal_id] = code
                return code
        raise RuntimeError("no reply code distinct from every live one was drawn")

    def held(self, proposal_id: str) -> str:
        """The live code of *proposal_id*'s ask; KeyError once it has closed,
        so a closed ask is never answered under a fresh code."""
        return self._codes[proposal_id]

    def release(self, proposal_id: str) -> None:
        """The ask closed: its code authorizes nothing from here on."""
        self._codes.pop(proposal_id, None)


def is_phone_reply(inbound: Any, console_channel: str | None) -> bool:
    """Whether a reply takes the phone rules: it was read from an `sms` or
    `whatsapp` inbound store, whichever listener read it.

    *console_channel* is the store the local console reads, when the console
    is the listener. Otherwise only a relayed LAN reply is not a phone reply:
    a reply with no attributed channel is judged as one, and so is refused
    unless it names the code.
    """
    if console_channel is not None:
        return console_channel in PHONE_CHANNELS
    channel = getattr(inbound, "channel", None)
    return channel is None or channel in PHONE_CHANNELS
