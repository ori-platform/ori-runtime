# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Raise each operator notice on the `app` channel, beside every other channel.

app-notice/v1's side of the notice path. A notice raised while the policy
switch is on becomes one `app` attempt: its record is sealed and stored in a
task of its own, and the publisher takes it from there. The caller waits for
nothing and is told nothing, so no other channel can depend on it.
"""

from __future__ import annotations

import logging
import re
import secrets
from collections import OrderedDict
from collections.abc import Callable, Iterable

from ori.runtime._alert_reporting import AlertReporter
from ori.security.app_notice_record import TEXT_MAX_BYTES
from ori.state._app_notices import SealRecord
from ori.state.store import StateStore
from ori.utils.coalesced_log import CoalescedWarning
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

#: Notices remembered so that one sent on two channels is raised once here.
REMEMBERED_NOTICES = 1024
_PHONE_NUMBER = re.compile(r"\+\d{7,15}(?!\d)")
#: What a notice says in place of a text that holds a held value.
WITHHELD_TEXT = {
    "tier_d": "Ori raised a safety notice.",
    "protection_degraded": "Ori raised a notice that a protection is degraded.",
}
_WITHHELD_ALERT = "Ori raised an alert."
_WITHHELD_WHY = " Its text is not shown here because it holds a private value."


def _written_as(contact: str) -> re.Pattern[str]:
    """*contact* with separators, `+` or `00`, or, from ten digits, a `0` for its
    one to three digit country code. Not a number: as it stands."""
    digits = re.sub(r"\D", "", contact)
    if len(digits) < 7 or not re.fullmatch(r"(?:whatsapp:)?[\d\s+().-]+", contact):
        return re.compile(re.escape(contact))

    def spaced(number: str) -> str:
        return r"[\s().-]*".join(number)

    # A shorter contact without its country code could match a measurement.
    codes = (1, 2, 3) if len(digits) >= 10 else ()
    national = "".join("|" + spaced("0" + digits[code:]) for code in codes)
    return re.compile(rf"(?<!\d)(?:(?:\+|00)?{spaced(digits)}{national})(?!\d)")


def _holds(text: str, contacts: Iterable[str], secrets_held: Iterable[str]) -> bool:
    return (
        any(secret in text for secret in secrets_held if secret)
        or _PHONE_NUMBER.search(text) is not None
        or any(
            contact in text or _written_as(contact).search(text)
            for contact in contacts
            if contact
        )
    )


def display_text(
    message: str,
    contacts: Iterable[str] = (),
    secrets_held: Iterable[str] = (),
    notice: str = "optional",
) -> str | None:
    """*message* as the record's `text`, at most 512 bytes.

    A message that holds any of *secrets_held*, any of *contacts* as it stands
    or as `_written_as` finds it, or an international number is replaced whole:
    taking out the characters alone could change a reading. None when the text
    in its place holds one too. The end is cut last, on a character boundary.
    """
    contacts, secrets_held = tuple(contacts), tuple(secrets_held)
    text = str(message)
    if _holds(text, contacts, secrets_held):
        text = WITHHELD_TEXT.get(notice, _WITHHELD_ALERT) + _WITHHELD_WHY
        if _holds(text, contacts, secrets_held):
            return None
    # An unpaired surrogate has no UTF-8 form, so it is shown as `?`.
    return (
        text.encode("utf-8", "replace")[:TEXT_MAX_BYTES]
        .decode("utf-8", "ignore")
        .strip()
    )


class AppNotices:
    """Opens `app` attempts for one runtime's notices."""

    def __init__(
        self,
        store: StateStore,
        *,
        device_id: str,
        reporter: AlertReporter,
        seal: SealRecord,
        switch_on: Callable[[], bool],
        contacts: Callable[[], Iterable[str]] = tuple,
        secrets_held: Iterable[str] = (),
    ) -> None:
        self._store = store
        self._device_id = device_id
        self._reporter = reporter
        self._seal = seal
        self._switch_on = switch_on
        self._contacts = contacts
        self._secrets_held = tuple(secrets_held)
        self._log = CoalescedWarning(logger)
        self._raised: OrderedDict[str, None] = OrderedDict()

    def raise_notice(
        self,
        *,
        notice: str,
        alert_class: str | None,
        text: str,
        alert_id: str | None = None,
        notice_key: str = "",
    ) -> None:
        """Make the notice's one `app` attempt, if the switch is on.

        *alert_id* is the notice's reported id, or None for one no other
        channel recorded. *notice_key* names the notice across channels. A
        record that cannot be sealed now makes no attempt, whenever the key
        loads. Never waits and never raises.
        """
        try:
            if not self._switch_on() or not self._first(notice_key):
                return
            key_identity = self._reporter.key_identity()
            if key_identity is None:
                self._not_sealed()
                return
            self._reporter.spawn(
                self._open(
                    alert_id=alert_id or secrets.token_hex(16),
                    notice=notice,
                    alert_class=alert_class if notice == "optional" else None,
                    text=text,
                    created_at_ms=now_ms(),
                    attempted_at_ms=self._reporter.app_attempt_time(),
                    key_identity=key_identity,
                )
            )
        except Exception:
            logger.exception("[app-notice] a notice was not raised on app")

    def withheld(self, *, alert_class: str | None, notice_key: str = "") -> None:
        """Count one notice its class withholds from `app`, once, while the
        switch is on and reports name `app`. Never waits and never raises."""
        try:
            if (
                self._reporter.reports_app
                and self._switch_on()
                and self._first(notice_key)
            ):
                self._reporter.withheld(
                    channel="app", alert_class=alert_class, reason="disabled"
                )
        except Exception:
            logger.exception("[app-notice] a withheld notice was not counted on app")

    def _first(self, notice_key: str) -> bool:
        if not notice_key:
            return True
        if notice_key in self._raised:
            return False
        self._raised[notice_key] = None
        if len(self._raised) > REMEMBERED_NOTICES:
            self._raised.popitem(last=False)
        return True

    async def _open(
        self,
        *,
        alert_id: str,
        notice: str,
        alert_class: str | None,
        text: str,
        created_at_ms: int,
        attempted_at_ms: int | None,
        key_identity: str,
    ) -> None:
        try:
            contacts = (
                *self._contacts(),
                *await self._store.enrolled_phone_numbers(),
            )
            shown = display_text(text, contacts, self._secrets_held, notice)
            if shown is None:
                self._log.warn(
                    "text",
                    "[app-notice] a notice is not raised on app: a held value is "
                    "too short to keep out of any text",
                )
                return
            if await self._store.open_app_notice(
                delivery_attempt_id=secrets.token_hex(16),
                device_id=self._device_id,
                alert_id=alert_id,
                notice=notice,
                alert_class=alert_class,
                text=shown,
                created_at_ms=created_at_ms,
                seal=self._seal,
                attempted_at_ms=attempted_at_ms,
                key_identity=key_identity,
            ):
                return
        except Exception:
            logger.exception("[app-notice] a notice's record was not sealed")
            return
        self._not_sealed()

    def _not_sealed(self) -> None:
        self._log.warn(
            "seal",
            "[app-notice] a notice is not raised on app: its record cannot be "
            "sealed (the report key is not loaded, or the store was reset)",
        )
