# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""SMS read from the GSM modem as an authenticated `sms` ingress.

runtime-config/v2 `actions.sms.gsm.receive` and tier-c-approvers/v2 "SMS
received through the modem". No corpus covers the path, so it is proved at the
real loader, the real serial session (a scripted port), the real PDU decoder,
and the runtime's own routing into the real store, registry and dispatcher.
PDUs are built here from 3GPP TS 23.040, not by the decoder's code.
"""

from __future__ import annotations

import asyncio
import dataclasses
import threading
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from ori.actions import sms as sms_module
from ori.actions.alert_delivery import AlertIntent, OutboundAlert, build_outbound_alert
from ori.actions.sms import SMSAction
from ori.actions.sms_modem_inbox import (
    MAX_PARTS,
    MAX_PENDING_MESSAGES,
    MAX_PENDING_PER_SENDER,
    PENDING_MAX_AGE_S,
    POLL_INTERVAL_S,
    ModemInbox,
    Reassembler,
)
from ori.actions.sms_pdu import (
    _GSM7,
    MAX_PDU_OCTETS,
    Concatenation,
    DeliverPart,
    ListedPdu,
    PduRefusedError,
    decode_deliver,
    parse_listing,
)
from ori.hal.base import AdapterConnectionError, AdapterTimeoutError
from tests.approvers_seed import APPROVER_PHONE
from tests.waiting import DEADLINE_S

STRANGER = "+2348111111111"
CONTACT = "+2348000000000"
DIGITS = APPROVER_PHONE[1:]
SCTS = bytes.fromhex("99309251619580")

# ── A PDU encoder written from the specification ─────────────────────────────

# GSM 03.38 codes for the characters these tests send. ASCII letters, digits
# and this punctuation sit at their ASCII code; the rest are named.
_NAMED = {"@": 0x00, "£": 0x01, "$": 0x02, "é": 0x05, "Δ": 0x10, "_": 0x11}
_EXTENDED = {"€": 0x65, "[": 0x3C, "^": 0x14}


def _codes(text: str) -> list[int]:
    out: list[int] = []
    for ch in text:
        if ch in _EXTENDED:
            out += [0x1B, _EXTENDED[ch]]
        elif ch in _NAMED:
            out.append(_NAMED[ch])
        else:
            assert ch.isascii() and (ch.isalnum() or ch in " -+.,:'?!()/="), ch
            out.append(ord(ch))
    return out


def _udh(*elements: tuple[int, bytes]) -> bytes:
    body = b"".join(bytes([iei, len(data)]) + data for iei, data in elements)
    return bytes([len(body)]) + body


def _concat(ref: int, total: int, seq: int, *, wide: bool = False) -> bytes:
    if wide:
        return _udh((0x08, ref.to_bytes(2, "big") + bytes([total, seq])))
    return _udh((0x00, bytes([ref, total, seq])))


def _gsm7_ud(codes: list[int], header: bytes = b"") -> tuple[int, bytes]:
    skip = -(-len(header) * 8 // 7)
    septets = skip + len(codes)
    value = int.from_bytes(header, "little")
    for position, code in enumerate(codes):
        value |= code << ((skip + position) * 7)
    return septets, value.to_bytes(-(-septets * 7 // 8), "little")


def _address(digits: str, toa: int = 0x91) -> bytes:
    padded = digits + ("F" if len(digits) % 2 else "")
    swapped = "".join(padded[i + 1] + padded[i] for i in range(0, len(padded), 2))
    return bytes([len(digits), toa]) + bytes.fromhex(swapped)


def pdu(
    text: str = "YES-AB12CD34",
    *,
    digits: str = DIGITS,
    toa: int = 0x91,
    ucs2: bool = False,
    header: bytes = b"",
    dcs: int | None = None,
    first: int = 0x04,
    sca: bytes = b"\x00",
    udl: int | None = None,
    ud: bytes | None = None,
    address: bytes | None = None,
) -> ListedPdu:
    if ucs2:
        data = header + text.encode("utf-16-be")
        length, body = len(data), data
    else:
        length, body = _gsm7_ud(_codes(text), header)
    tpdu = (
        bytes([first | (0x40 if header else 0)])
        + (address if address is not None else _address(digits, toa))
        + b"\x00"
        + bytes([dcs if dcs is not None else (0x08 if ucs2 else 0x00)])
        + SCTS
        + bytes([udl if udl is not None else length])
        + (ud if ud is not None else body)
    )
    return ListedPdu(1, len(tpdu), (sca + tpdu).hex().upper())


def decoded(listed: ListedPdu) -> DeliverPart:
    return decode_deliver(listed.pdu_hex, listed.tpdu_length)


def refused(listed: ListedPdu) -> str:
    with pytest.raises(PduRefusedError) as caught:
        decoded(listed)
    return caught.value.reason


# ── The decoder ──────────────────────────────────────────────────────────────


def test_the_published_hellohello_user_data_decodes() -> None:
    """E8329BFD4697D9EC37 is the widely published packing of "hellohello"."""
    tpdu = (
        bytes([0x04])
        + _address("234810123456")
        + b"\x00\x00"
        + SCTS
        + bytes([10])
        + bytes.fromhex("E8329BFD4697D9EC37")
    )
    part = decode_deliver(("07913348080002F0" + tpdu.hex()).upper(), len(tpdu))
    assert part == DeliverPart("+234810123456", "hellohello", None)


def test_the_default_alphabet_table_is_complete_and_in_code_order() -> None:
    assert len(_GSM7) == 128
    for ch in "0123456789ABCXYZabcxyz -+?":
        assert _GSM7[ord(ch)] == ch
    for ch, code in _NAMED.items():
        assert _GSM7[code] == ch


@pytest.mark.parametrize(
    "text", ["YES-AB12CD34", "NO-ab12cd34", "yes", "Price £5 @ $3 é Δ_", "€[^"]
)
def test_a_gsm7_reply_decodes_as_sent(text: str) -> None:
    assert decoded(pdu(text)) == DeliverPart(APPROVER_PHONE, text, None)


@pytest.mark.parametrize("text", ["YES-AB12CD34", "Ναι ✓", "ORI-POSSESS-V1 a b"])
def test_a_ucs2_reply_decodes_as_sent(text: str) -> None:
    assert decoded(pdu(text, ucs2=True)).text == text


@pytest.mark.parametrize("dcs", [0x00, 0x40, 0xF0, 0xF1, 0xC0, 0xD0])
def test_every_scheme_declaring_the_default_alphabet_decodes(dcs: int) -> None:
    assert decoded(pdu("YES", dcs=dcs)).text == "YES"


@pytest.mark.parametrize("dcs", [0x08, 0x48, 0xE0])
def test_every_scheme_declaring_ucs2_decodes(dcs: int) -> None:
    assert decoded(pdu("YES", ucs2=True, dcs=dcs)).text == "YES"


@pytest.mark.parametrize(
    ("dcs", "reason"),
    [
        (0x04, "body_not_text"),  # 8-bit data
        (0x0C, "body_not_text"),  # reserved alphabet
        (0x20, "body_compressed"),
        (0xF4, "body_not_text"),  # class group, 8-bit
        (0x80, "body_not_text"),  # reserved group
        (0xB0, "body_not_text"),
    ],
)
def test_a_body_declared_other_than_gsm7_or_ucs2_is_refused(
    dcs: int, reason: str
) -> None:
    assert refused(pdu("YES", dcs=dcs)) == reason


@pytest.mark.parametrize(
    ("digits", "toa"),
    [
        ("08012345678", 0x81),  # unknown type: no country code is guessed
        ("08012345678", 0xA1),  # national
        ("2348012345678", 0x81),  # looks international, but is not declared so
        ("2348012345678", 0x11),  # extension bit clear
        ("0348012345678", 0x91),  # +0... is not E.164
        ("1234567890123456", 0x91),  # sixteen digits
        ("2", 0x91),
    ],
)
def test_a_sender_that_is_not_international_e164_is_refused(
    digits: str, toa: int
) -> None:
    assert refused(pdu(digits=digits, toa=toa)) == "sender_not_international"


def test_an_alphanumeric_sender_is_refused() -> None:
    _, packed = _gsm7_ud(_codes("MTN"))
    address = bytes([len(packed) * 2, 0xD0]) + packed
    assert refused(pdu(address=address)) == "sender_not_international"


@pytest.mark.parametrize("packed", ["32A2F4", "323284", "3232A4"])
def test_a_sender_digit_outside_0_to_9_or_a_bad_filler_is_refused(
    packed: str,
) -> None:
    # Five digits declared: the last octet's high nibble must be the F filler.
    assert decoded(pdu(address=bytes([5, 0x91]) + bytes.fromhex("3232F4"))).sender == (
        "+23234"
    )
    address = bytes([5, 0x91]) + bytes.fromhex(packed)
    assert refused(pdu(address=address)) == "sender_not_international"


@pytest.mark.parametrize("first", [0x01, 0x02, 0x03])
def test_anything_but_an_sms_deliver_is_refused(first: int) -> None:
    assert refused(pdu(first=first)) == "not_deliver"


def test_an_oversize_pdu_is_refused_before_it_is_parsed() -> None:
    # Valid hex, and a length that would otherwise be refused as pdu_length.
    listed = ListedPdu(1, 3, "00" * (MAX_PDU_OCTETS + 1))
    assert refused(listed) == "pdu_size"
    assert refused(ListedPdu(1, 3, "0" * (2 * MAX_PDU_OCTETS + 1))) == "pdu_size"
    assert refused(ListedPdu(1, 3, "0G0000")) == "pdu_not_hex"
    assert refused(ListedPdu(1, 3, "0x0000")) == "pdu_not_hex"


def test_the_longest_deliver_is_within_the_bound() -> None:
    sca = bytes([11, 0x91]) + bytes(10)
    longest = pdu("Y" * 160, digits="234801234567890", sca=sca)
    assert len(longest.pdu_hex) <= 2 * MAX_PDU_OCTETS
    assert decoded(longest).text == "Y" * 160


def test_a_tpdu_length_other_than_listed_is_refused() -> None:
    listed = pdu()
    assert refused(dataclasses.replace(listed, tpdu_length=listed.tpdu_length + 1))
    assert refused(dataclasses.replace(listed, tpdu_length=listed.tpdu_length - 1))


@pytest.mark.parametrize(
    "change",
    [
        {"udl": 13},  # declares more septets than are carried
        {"udl": 11},
        {"ud": bytes(20)},  # carries more than declared
        {"udl": 161, "ud": bytes(141)},
    ],
)
def test_a_gsm7_body_whose_length_is_not_its_declared_length_is_refused(
    change: dict[str, Any],
) -> None:
    assert refused(pdu("YES-AB12CD34", **change)) == "body_length"


def test_a_ucs2_body_over_140_octets_or_of_odd_length_is_refused() -> None:
    assert refused(pdu("Y" * 71, ucs2=True)) == "body_length"
    odd = "YES".encode("utf-16-be") + b"\x00"
    assert refused(pdu(ucs2=True, udl=len(odd), ud=odd)) == "body_undecodable"


def test_a_ucs2_surrogate_is_refused() -> None:
    assert refused(pdu("YES \U0001f44d", ucs2=True)) == "body_undecodable"


def test_a_gsm7_escape_to_nothing_is_refused_never_repaired() -> None:
    septets, data = _gsm7_ud([0x59, 0x1B, 0x41])  # ESC A: no extension
    assert refused(pdu(udl=septets, ud=data)) == "body_undecodable"
    septets, data = _gsm7_ud([0x59, 0x1B])  # ESC at the end
    assert refused(pdu(udl=septets, ud=data)) == "body_undecodable"


def test_a_language_shift_table_is_refused() -> None:
    header = _udh((0x25, b"\x01"))
    assert refused(pdu(header=header)) == "body_not_default_alphabet"


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("ucs2", [False, True])
def test_a_concatenated_part_carries_its_place(wide: bool, ucs2: bool) -> None:
    part = decoded(
        pdu("YES-AB", header=_concat(300 if wide else 7, 3, 2, wide=wide), ucs2=ucs2)
    )
    assert part.text == "YES-AB"
    assert part.concatenation == Concatenation(300 if wide else 7, wide, 3, 2)


@pytest.mark.parametrize(
    ("header", "reason"),
    [
        (_udh((0x00, bytes([1, 2, 0]))), "concatenation_malformed"),
        (_udh((0x00, bytes([1, 2, 3]))), "concatenation_malformed"),
        (_udh((0x00, bytes([1, 0, 0]))), "concatenation_malformed"),
        (_udh((0x00, bytes([1, 2]))), "concatenation_malformed"),
        (
            _udh((0x00, bytes([1, 2, 1])), (0x08, bytes([0, 1, 2, 1]))),
            "concatenation_repeated",
        ),
        (bytes([40, 0x00, 0x03, 1, 2, 1]), "header_truncated"),
        (bytes([4, 0x00, 0x03, 1, 2, 1]), "header_truncated"),
        (bytes([3, 0x00, 0x03, 1]), "header_truncated"),
    ],
)
def test_a_malformed_user_data_header_is_refused(header: bytes, reason: str) -> None:
    assert refused(pdu("YES", header=header, ucs2=True)) == reason


def test_an_unrelated_header_element_is_skipped() -> None:
    header = _udh((0x0A, bytes([0, 3, 0, 0])))
    assert decoded(pdu("YES", header=header)).text == "YES"


def test_the_listing_is_read_by_line_with_its_alpha_field_ignored() -> None:
    listing = (
        "\r\n+CMGL: 3,1,,24\r\nABCD\r\n"
        '+CMGL: 4,0,"BROOKE, OK",25\r\n0011\r\n'
        "+CMGL: x,0,,25\r\nFFFF\r\n"
        "+CMGL: 5,0,,25\r\n"
        "\r\nOK\r\n"
    )
    assert parse_listing(listing) == [
        ListedPdu(3, 24, "ABCD"),
        ListedPdu(4, 25, "0011"),
        ListedPdu(5, 25, ""),
    ]


# ── Concatenated messages ────────────────────────────────────────────────────


def _part(
    seq: int,
    text: str,
    *,
    total: int = 3,
    ref: int = 9,
    sender: str = APPROVER_PHONE,
    wide: bool = False,
) -> DeliverPart:
    return DeliverPart(sender, text, Concatenation(ref, wide, total, seq))


@pytest.mark.parametrize("order", [(1, 2, 3), (3, 1, 2), (2, 3, 1)])
def test_a_message_is_judged_only_once_every_part_is_read(
    order: tuple[int, ...],
) -> None:
    parts = Reassembler()
    texts = {1: "YES-", 2: "AB12", 3: "CD34"}
    results = [parts.add(_part(seq, texts[seq])) for seq in order]
    assert results[:-1] == [None, None]
    assert results[-1] == "YES-AB12CD34"
    assert parts.pending == 0


def test_a_message_with_a_part_missing_is_never_judged() -> None:
    parts = Reassembler()
    assert parts.add(_part(1, "YES-")) is None
    assert parts.add(_part(3, "CD34")) is None
    assert parts.pending == 1


def test_parts_join_only_by_sender_and_reference() -> None:
    parts = Reassembler()
    assert parts.add(_part(1, "YES-", total=2)) is None
    assert parts.add(_part(2, "X", total=2, sender=STRANGER)) is None
    assert parts.add(_part(2, "X", total=2, ref=10)) is None
    assert parts.add(_part(2, "X", total=2, wide=True)) is None
    assert parts.add(_part(2, "AB12CD34", total=2)) == "YES-AB12CD34"


@pytest.mark.parametrize(
    "second", [_part(1, "NO--"), _part(2, "AB12", total=4)], ids=["repeat", "total"]
)
def test_a_part_that_contradicts_its_message_drops_it(second: DeliverPart) -> None:
    parts = Reassembler()
    assert parts.add(_part(1, "YES-")) is None
    with pytest.raises(PduRefusedError, match="parts_inconsistent"):
        parts.add(second)
    assert parts.pending == 0
    assert parts.add(_part(2, "AB12")) is None  # starts a message of its own


def test_more_parts_than_a_reply_can_need_are_refused_before_they_are_held() -> None:
    parts = Reassembler()
    with pytest.raises(PduRefusedError, match="too_many_parts"):
        parts.add(_part(1, "Y", total=MAX_PARTS + 1))
    assert parts.pending == 0
    assert parts.add(_part(1, "Y", total=MAX_PARTS)) is None


def _stranger(n: int) -> str:
    return f"+23490000{n:05d}"


def test_held_messages_are_bounded_and_the_oldest_goes_first() -> None:
    now = [0.0]
    parts = Reassembler(clock=lambda: now[0])
    for ref in range(MAX_PENDING_MESSAGES + 1):
        now[0] += 1
        parts.add(_part(1, "Y", ref=ref, total=2, sender=_stranger(ref)))
    assert parts.pending == MAX_PENDING_MESSAGES
    newest = MAX_PENDING_MESSAGES
    assert parts.add(_part(2, "Z", ref=newest, total=2, sender=_stranger(newest))) == (
        "YZ"
    )
    # ref 0 was dropped
    assert parts.add(_part(2, "Z", ref=0, total=2, sender=_stranger(0))) is None


def test_one_sender_drops_only_its_own_held_messages() -> None:
    """A sender past its share of the pool drops its own oldest, never the
    approver's half-received reply."""
    now = [0.0]
    parts = Reassembler(clock=lambda: now[0])
    parts.add(_part(1, "YES-", ref=1, total=2))
    for ref in range(MAX_PENDING_MESSAGES * 2):
        now[0] += 1
        parts.add(_part(1, "x", ref=ref, total=2, sender=_stranger(1)))
    assert parts.pending == 1 + MAX_PENDING_PER_SENDER
    assert parts.add(_part(2, "AB12CD34", ref=1, total=2)) == "YES-AB12CD34"


def test_an_incomplete_message_expires() -> None:
    now = [0.0]
    parts = Reassembler(clock=lambda: now[0])
    parts.add(_part(1, "YES-", total=2))
    now[0] = PENDING_MAX_AGE_S + 1
    assert parts.add(_part(2, "AB12CD34", total=2)) is None


def test_a_single_part_message_and_a_one_part_concatenation_pass_at_once() -> None:
    parts = Reassembler()
    assert parts.add(DeliverPart(APPROVER_PHONE, "YES", None)) == "YES"
    assert parts.add(_part(1, "YES", total=1)) == "YES"


# ── The inbox ────────────────────────────────────────────────────────────────


def _inbox(
    listed: list[ListedPdu], *, interval_s: float = POLL_INTERVAL_S
) -> tuple[ModemInbox, list[tuple[str, str]]]:
    seen: list[tuple[str, str]] = []

    async def deliver(sender: str, text: str) -> None:
        seen.append((sender, text))

    async def read() -> list[ListedPdu]:
        return list(listed)

    return ModemInbox(read, deliver, interval_s=interval_s), seen


async def test_the_inbox_delivers_each_whole_message_and_refuses_the_rest() -> None:
    long_reply = "YES-AB12CD34 " + "x" * 150
    listed = [
        pdu("YES-AB12CD34"),
        pdu(digits="08012345678", toa=0x81),
        pdu(long_reply[:153], header=_concat(5, 2, 1)),
        pdu("NO", dcs=0x04),
        pdu(long_reply[153:], header=_concat(5, 2, 2)),
        ListedPdu(9, 5, "ZZ"),
    ]
    inbox, seen = _inbox(listed)
    assert await inbox.poll() == 2
    assert seen == [(APPROVER_PHONE, "YES-AB12CD34"), (APPROVER_PHONE, long_reply)]
    assert inbox.refusals == {
        "sender_not_international": 1,
        "body_not_text": 1,
        "pdu_not_hex": 1,
    }


async def test_a_refused_sender_holds_no_part() -> None:
    inbox, seen = _inbox(
        [pdu("YES-", digits="08012345678", toa=0x81, header=_concat(5, 2, 1))]
    )
    await inbox.poll()
    assert seen == [] and inbox._parts.pending == 0


async def test_a_sender_the_decoder_passed_is_still_checked_at_the_ingress(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ori.actions import sms_modem_inbox

    monkeypatch.setattr(
        sms_modem_inbox,
        "decode_deliver",
        lambda *_: DeliverPart("+234 801", "YES", None),
    )
    inbox, seen = _inbox([pdu()])
    await inbox.poll()
    assert seen == [] and inbox.refusals == {"sender_not_international": 1}


async def test_a_modem_that_cannot_be_read_delivers_nothing_and_does_not_raise() -> (
    None
):
    async def read() -> list[ListedPdu]:
        raise AdapterTimeoutError("no answer")

    inbox = ModemInbox(read, AsyncMock())
    assert await inbox.poll() == 0


async def test_an_open_breaker_reads_nothing() -> None:
    reads = 0

    async def read() -> list[ListedPdu]:
        nonlocal reads
        reads += 1
        raise AdapterConnectionError("gone")

    inbox = ModemInbox(read, AsyncMock())
    for _ in range(10):
        await inbox.poll()
    assert reads == 5  # the breaker's default threshold, then no read


async def test_a_message_that_fails_to_apply_does_not_stop_the_rest() -> None:
    seen: list[str] = []

    async def deliver(sender: str, text: str) -> None:
        if text == "boom":
            raise RuntimeError("store down")
        seen.append(text)

    async def read() -> list[ListedPdu]:
        return [pdu("boom"), pdu("YES")]

    assert await ModemInbox(read, deliver).poll() == 1
    assert seen == ["YES"]


async def test_the_inbox_stops_with_the_runtime() -> None:
    inbox, _seen = _inbox([], interval_s=3600)
    shutdown = asyncio.Event()
    task = asyncio.create_task(inbox.serve_until(shutdown))
    await asyncio.sleep(0)
    shutdown.set()
    await asyncio.wait_for(task, DEADLINE_S)


# ── The serial session ───────────────────────────────────────────────────────


class FakeModem:
    """A scripted port: one answer per command, and a log of what was sent."""

    open_sessions = 0
    most_sessions = 0
    lock = threading.Lock()

    def __init__(self, listing: bytes, *, pause_s: float = 0.0, **_: object) -> None:
        self.listing = listing
        self.pause_s = pause_s
        self.out = b""
        self.pending = b""
        self.sent: list[str] = []
        with FakeModem.lock:
            FakeModem.open_sessions += 1
            FakeModem.most_sessions = max(
                FakeModem.most_sessions, FakeModem.open_sessions
            )

    @property
    def in_waiting(self) -> int:
        return len(self.out)

    def reset_input_buffer(self) -> None:
        self.out = b""

    def flush(self) -> None:
        pass

    def close(self) -> None:
        with FakeModem.lock:
            FakeModem.open_sessions -= 1

    def read(self, size: int) -> bytes:
        if not self.out:
            time.sleep(0.001)
            return b""
        chunk, self.out = self.out[:size], self.out[size:]
        return chunk

    def write(self, data: bytes) -> int:
        time.sleep(self.pause_s)
        if data.endswith(b"\x1a"):
            self.sent.append("<body>")
            self.out += b"\r\n+CMGS: 7\r\n\r\nOK\r\n"
            return len(data)
        command = data.decode().rstrip("\r")
        self.sent.append(command)
        if command == "AT+CMGL=4":
            self.out += self.listing
        elif command.startswith("AT+CMGS="):
            self.out += b"\r\n> "
        elif command == "AT+CPIN?":
            self.out += b"\r\n+CPIN: READY\r\n\r\nOK\r\n"
        else:
            self.out += b"\r\nOK\r\n"
        return len(data)


def _listing(*entries: tuple[int, ListedPdu]) -> bytes:
    lines = "".join(
        f"+CMGL: {index},0,,{e.tpdu_length}\r\n{e.pdu_hex}\r\n" for index, e in entries
    )
    return f"\r\n{lines}\r\nOK\r\n".encode()


def _receiving(
    monkeypatch: pytest.MonkeyPatch, listing: bytes, **kw: float
) -> tuple[SMSAction, list[FakeModem]]:
    opened: list[FakeModem] = []

    def serial(**args: object) -> FakeModem:
        opened.append(FakeModem(listing, **kw))
        return opened[-1]

    monkeypatch.setattr(sms_module, "_serial_module", SimpleNamespace(Serial=serial))
    monkeypatch.setattr(sms_module, "_PYSERIAL_AVAILABLE", True)
    monkeypatch.delenv("AT_API_KEY", raising=False)
    action = SMSAction(
        config={
            "transport": "gsm",
            "gsm": {"enabled": True, "port": "/dev/ttyUSB0", "receive": True},
        }
    )
    return action, opened


async def test_a_read_lists_in_pdu_mode_then_deletes_every_listed_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    good, bad = pdu("YES-AB12CD34"), ListedPdu(0, 3, "NOTHEX")
    action, opened = _receiving(monkeypatch, _listing((2, good), (5, bad)))
    listed = await action.read_modem_inbox()
    assert listed == [
        ListedPdu(2, good.tpdu_length, good.pdu_hex),
        ListedPdu(5, 3, "NOTHEX"),
    ]
    (modem,) = opened
    assert modem.sent[:3] == ["AT", "ATE0", "AT+CMGF=0"]
    assert modem.sent[-3:] == ["AT+CMGL=4", "AT+CMGD=2", "AT+CMGD=5"]
    assert FakeModem.open_sessions == 0


@pytest.mark.parametrize(
    "listing",
    [
        b"\r\n+CMGL: 1,0,,5\r\n" + b"A" * (128 * 1024) + b"\r\nOK\r\n",
        b"\r\n+CMS ERROR: 321\r\n",
        b"\r\nERROR\r\n",
    ],
    ids=["over-bound", "cms-error", "error"],
)
async def test_a_listing_that_fails_or_overruns_deletes_nothing(
    monkeypatch: pytest.MonkeyPatch, listing: bytes
) -> None:
    action, opened = _receiving(monkeypatch, listing)
    with pytest.raises(AdapterConnectionError):
        await action.read_modem_inbox()
    assert not any(c.startswith("AT+CMGD") for c in opened[0].sent)


async def test_a_listing_that_never_ends_times_out_and_deletes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, opened = _receiving(monkeypatch, b"\r\n+CMGL: 1,0,,5\r\nAB")
    monkeypatch.setattr(sms_module, "LISTING_TIMEOUT_S", 0.2)
    with pytest.raises(AdapterTimeoutError):
        await action.read_modem_inbox()
    assert not any(c.startswith("AT+CMGD") for c in opened[0].sent)


async def test_a_modem_that_is_not_ready_is_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, opened = _receiving(monkeypatch, b"")
    action._gsm_ready = False
    with pytest.raises(AdapterConnectionError):
        await action.read_modem_inbox()
    assert opened == []


async def test_a_send_and_a_read_never_share_the_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    FakeModem.most_sessions = 0
    action, opened = _receiving(monkeypatch, _listing((1, pdu())), pause_s=0.01)
    sent, listed = await asyncio.gather(
        action._send_gsm("hello", APPROVER_PHONE), action.read_modem_inbox()
    )
    assert sent and len(listed) == 1 and len(opened) == 2
    assert FakeModem.most_sessions == 1


# ── Which transport carries a text whose reply is read ───────────────────────


def _routing(
    monkeypatch: pytest.MonkeyPatch, receive: bool
) -> tuple[SMSAction, list[str]]:
    monkeypatch.delenv("AT_API_KEY", raising=False)
    action = SMSAction(
        config={
            "transport": "hybrid",
            "hybrid_order": "ip_first",
            "gsm": {"enabled": True, "port": "/dev/ttyUSB0", "receive": receive},
        }
    )
    action._ip_ready = True
    used: list[str] = []

    async def ip(message: str, to_number: str) -> SimpleNamespace:
        used.append("ip")
        return SimpleNamespace(accepted=False)

    async def gsm(message: str, to_number: str) -> bool:
        used.append("gsm")
        return False

    monkeypatch.setattr(action, "_submit_ip", ip)
    monkeypatch.setattr(
        action,
        "_send_ip",
        AsyncMock(side_effect=lambda **_: used.append("ip") or False),
    )
    monkeypatch.setattr(action, "_send_gsm", gsm)
    return action, used


def _ask(tier_c: bool) -> OutboundAlert:
    return build_outbound_alert(
        intent=AlertIntent.TIER_C_APPROVAL,
        sms_body="Reply YES-AB12CD34",
        template_variables=("trip_relay", "site", "10:00", "AB12CD34", "5 min"),
        tier_c_ask=tier_c,
    )


async def test_while_receiving_a_tier_c_ask_goes_from_the_modem_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, used = _routing(monkeypatch, receive=True)
    receipt = await action.submit(_ask(True), APPROVER_PHONE)
    assert not receipt.accepted
    assert used == ["gsm"]  # refused by the modem, sent no other way


async def test_while_receiving_a_possession_text_goes_from_the_modem_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, used = _routing(monkeypatch, receive=True)
    assert not await action.send_awaiting_reply("ORI-POSSESS-V1 a b", APPROVER_PHONE)
    assert used == ["gsm"]


async def test_while_receiving_every_other_sms_keeps_its_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, used = _routing(monkeypatch, receive=True)
    await action.submit(_ask(False), CONTACT)
    await action.send("alert", CONTACT)
    assert used == ["ip", "gsm", "ip", "gsm"]


async def test_without_receive_nothing_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    action, used = _routing(monkeypatch, receive=False)
    await action.submit(_ask(True), APPROVER_PHONE)
    await action.send_awaiting_reply("ORI-POSSESS-V1 a b", APPROVER_PHONE)
    assert used == ["ip", "gsm", "ip", "gsm"]


async def test_while_receiving_an_unready_modem_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    action, used = _routing(monkeypatch, receive=True)
    action._gsm_ready = False
    assert not (await action.submit(_ask(True), APPROVER_PHONE)).accepted
    assert used == []


@pytest.mark.parametrize("receive", ["true", 1, None])
def test_only_a_true_boolean_turns_receive_on(receive: object) -> None:
    action = SMSAction(
        config={"gsm": {"enabled": True, "port": "/x", "receive": receive}}
    )
    assert action.modem_receive is False


def test_only_an_approval_request_can_be_a_tier_c_ask() -> None:
    with pytest.raises(ValueError, match="Tier C ask"):
        build_outbound_alert(
            intent=AlertIntent.TIER_A_ALERT,
            sms_body="x",
            template_variables=("a", "b", "c"),
            tier_c_ask=True,
        )
