# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""SMS-DELIVER PDUs read from the modem, decoded or refused (3GPP TS 23.040).

tier-c-approvers/v2, "SMS received through the modem": the sender is the
originating address and must be an international number in E.164 form, never
normalised; the body is GSM 7-bit default alphabet or UCS-2 as the message
declares, and one that cannot be decoded is refused, never repaired. Every
length is checked before the bytes it bounds are read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from ori.security.approvers.forms import is_e164

#: The longest SMS-DELIVER with its service-centre address: 12 octets of SMSC
#: address, first octet, 12 of originating address, PID, DCS, 7 of timestamp,
#: UDL and 140 of user data.
MAX_PDU_OCTETS: Final = 12 + 1 + 12 + 1 + 1 + 7 + 1 + 140
_GSM7_MAX_SEPTETS: Final = 160
_UCS2_MAX_OCTETS: Final = 140
_HEX = re.compile(r"[0-9A-Fa-f]+\Z")
_CMGL = re.compile(
    r'\+CMGL: ([0-9]{1,5}),[0-9],(?:"[^"\r\n]*"|[^,\r\n]*),([0-9]{1,3})\Z'
)
#: National language shift tables: the text is then not the default alphabet.
_LANGUAGE_SHIFT_IES: Final = frozenset({0x24, 0x25})

# GSM 03.38 default alphabet by code; 0x1B escapes to the extension table.
_GSM7: Final = (
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
)
_GSM7_EXTENSION: Final = {
    0x0A: "\f",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}


class PduRefusedError(ValueError):
    """A PDU that is not a decodable SMS-DELIVER from an international sender."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Concatenation:
    """One part's place in a concatenated message."""

    reference: int
    wide_reference: bool
    total: int
    sequence: int


@dataclass(frozen=True)
class DeliverPart:
    """One decoded SMS-DELIVER: its sender, its text, and its part, if any."""

    sender: str
    text: str
    concatenation: Concatenation | None


@dataclass(frozen=True)
class ListedPdu:
    """One message the modem listed: its storage index, TPDU length and PDU."""

    index: int
    tpdu_length: int
    pdu_hex: str


def parse_listing(text: str) -> list[ListedPdu]:
    """Every ``+CMGL`` entry of a PDU-mode listing, in the order listed.

    A header not of its form is skipped. An entry whose PDU line is malformed
    is still listed, so it is deleted, and refused when decoded.
    """
    lines = text.split("\r\n")
    listed: list[ListedPdu] = []
    for position, line in enumerate(lines):
        header = _CMGL.fullmatch(line)
        if header is None:
            continue
        pdu = lines[position + 1] if position + 1 < len(lines) else ""
        listed.append(ListedPdu(int(header[1]), int(header[2]), pdu))
    return listed


def decode_deliver(pdu_hex: str, tpdu_length: int) -> DeliverPart:
    """The SMS-DELIVER in *pdu_hex*, whose TPDU is *tpdu_length* octets."""
    if len(pdu_hex) > 2 * MAX_PDU_OCTETS or len(pdu_hex) % 2:
        raise PduRefusedError("pdu_size")
    if not _HEX.match(pdu_hex):
        raise PduRefusedError("pdu_not_hex")
    pdu = bytes.fromhex(pdu_hex)
    reader = _Reader(pdu)
    smsc_length = reader.octet()
    reader.skip(smsc_length)
    if len(pdu) - reader.position != tpdu_length:
        raise PduRefusedError("pdu_length")
    first = reader.octet()
    if first & 0x03 != 0:
        raise PduRefusedError("not_deliver")
    sender = _originating_address(reader)
    reader.skip(1)  # TP-PID
    ucs2 = _ucs2(reader.octet())
    reader.skip(7)  # TP-SCTS: expiry is judged when read, never from this
    user_data_length = reader.octet()
    data = reader.rest()
    if ucs2:
        return _ucs2_part(sender, data, user_data_length, bool(first & 0x40))
    return _gsm7_part(sender, data, user_data_length, bool(first & 0x40))


class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self.position = 0

    def octet(self) -> int:
        if self.position >= len(self._data):
            raise PduRefusedError("pdu_truncated")
        self.position += 1
        return self._data[self.position - 1]

    def take(self, count: int) -> bytes:
        if self.position + count > len(self._data):
            raise PduRefusedError("pdu_truncated")
        self.position += count
        return self._data[self.position - count : self.position]

    def skip(self, count: int) -> None:
        self.take(count)

    def rest(self) -> bytes:
        return self.take(len(self._data) - self.position)


def _originating_address(reader: _Reader) -> str:
    """``+`` and the digits of an international originating address, else refused."""
    digits = reader.octet()
    kind = reader.octet()
    if digits > 20:
        raise PduRefusedError("sender_size")
    packed = reader.take((digits + 1) // 2)
    if kind & 0x80 == 0 or (kind >> 4) & 0x07 != 0x01:
        # National, unknown, alphanumeric or any other type: no country code
        # is added or guessed.
        raise PduRefusedError("sender_not_international")
    nibbles = [n for octet in packed for n in (octet & 0x0F, octet >> 4)]
    if digits % 2 and nibbles[-1] != 0x0F:
        raise PduRefusedError("sender_not_international")
    number = nibbles[:digits]
    if any(n > 9 for n in number):
        raise PduRefusedError("sender_not_international")
    sender = "+" + "".join(str(n) for n in number)
    if not is_e164(sender):
        raise PduRefusedError("sender_not_international")
    return sender


def _ucs2(scheme: int) -> bool:
    """Whether TP-DCS declares UCS-2; False for the GSM 7-bit default alphabet."""
    group = scheme >> 4
    if group <= 0x07:  # general data coding, with or without automatic deletion
        if scheme & 0x20:
            raise PduRefusedError("body_compressed")
        alphabet = (scheme >> 2) & 0x03
        if alphabet == 0x00:
            return False
        if alphabet == 0x02:
            return True
        raise PduRefusedError("body_not_text")
    if group in (0x0C, 0x0D):
        return False
    if group == 0x0E:
        return True
    if group == 0x0F and not scheme & 0x04:
        return False
    raise PduRefusedError("body_not_text")


def _header(data: bytes) -> tuple[int, Concatenation | None]:
    """The user data header's length in octets with its length octet, and its
    concatenation, if any."""
    if not data:
        raise PduRefusedError("header_truncated")
    end = 1 + data[0]
    if end > len(data):
        raise PduRefusedError("header_truncated")
    position, found = 1, None
    while position < end:
        if position + 2 > end:
            raise PduRefusedError("header_truncated")
        element, size = data[position], data[position + 1]
        body = data[position + 2 : position + 2 + size]
        if len(body) != size or position + 2 + size > end:
            raise PduRefusedError("header_truncated")
        if element in _LANGUAGE_SHIFT_IES:
            raise PduRefusedError("body_not_default_alphabet")
        if element in (0x00, 0x08):
            if found is not None:
                raise PduRefusedError("concatenation_repeated")
            found = _concatenation(element, body)
        position += 2 + size
    return end, found


def _concatenation(element: int, body: bytes) -> Concatenation:
    wide = element == 0x08
    if len(body) != (4 if wide else 3):
        raise PduRefusedError("concatenation_malformed")
    reference = int.from_bytes(body[:-2], "big")
    total, sequence = body[-2], body[-1]
    if total < 1 or not 1 <= sequence <= total:
        raise PduRefusedError("concatenation_malformed")
    return Concatenation(reference, wide, total, sequence)


def _gsm7_part(sender: str, data: bytes, septets: int, has_header: bool) -> DeliverPart:
    if septets > _GSM7_MAX_SEPTETS or len(data) != (septets * 7 + 7) // 8:
        raise PduRefusedError("body_length")
    skipped, concatenation = 0, None
    if has_header:
        header_octets, concatenation = _header(data)
        skipped = (header_octets * 8 + 6) // 7
        if skipped > septets:
            raise PduRefusedError("header_truncated")
    bits = int.from_bytes(data, "little")
    codes = [(bits >> (7 * i)) & 0x7F for i in range(skipped, septets)]
    return DeliverPart(sender, _gsm7_text(codes), concatenation)


def _gsm7_text(codes: list[int]) -> str:
    out: list[str] = []
    escaped = False
    for code in codes:
        if escaped:
            if code not in _GSM7_EXTENSION:
                raise PduRefusedError("body_undecodable")
            out.append(_GSM7_EXTENSION[code])
            escaped = False
        elif code == 0x1B:
            escaped = True
        else:
            out.append(_GSM7[code])
    if escaped:
        raise PduRefusedError("body_undecodable")
    return "".join(out)


def _ucs2_part(sender: str, data: bytes, octets: int, has_header: bool) -> DeliverPart:
    if octets > _UCS2_MAX_OCTETS or len(data) != octets:
        raise PduRefusedError("body_length")
    start, concatenation = _header(data) if has_header else (0, None)
    body = data[start:]
    if len(body) % 2:
        raise PduRefusedError("body_undecodable")
    units = [int.from_bytes(body[i : i + 2], "big") for i in range(0, len(body), 2)]
    if any(0xD800 <= unit <= 0xDFFF for unit in units):
        # UCS-2 has no surrogates; a pair split across parts could not be
        # judged whole, so none is accepted.
        raise PduRefusedError("body_undecodable")
    return DeliverPart(sender, "".join(map(chr, units)), concatenation)
