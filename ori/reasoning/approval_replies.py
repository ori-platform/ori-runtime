# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""An operator's reply to a Tier C approval request, as text and as a decision."""

from ori.security.offline_tokens import decode_token_text, token_version
from ori.utils.ascii_text import ASCII_WHITESPACE

_DECISIONS = {"YES": "approve", "NO": "reject"}
_TRAILING = ASCII_WHITESPACE + "."


#: What an unencodable reply is classified as: text that is no decision.
_UNENCODABLE_REPLY = "\ufffd"


def storable_reply(reply: object) -> str | None:
    """A heard reply as text the store can hold, or None when it is not text.

    A lone surrogate, which a provider's JSON can carry and UTF-8 cannot, is
    escaped for storage and reporting only; it is never classified.
    """
    if not isinstance(reply, str):
        return None
    return reply.encode("utf-8", "backslashreplace").decode("utf-8")


def classifiable_reply(reply: object) -> str | None:
    """A heard reply as the classifier sees it: None when it is not text, and
    no decision at all when UTF-8 cannot carry it."""
    if not isinstance(reply, str):
        return None
    try:
        reply.encode("utf-8")
    except UnicodeEncodeError:
        return _UNENCODABLE_REPLY
    return reply


def classify_approval_response(
    response: str | None,
    *,
    proposal_id: str | None = None,
    allow_offline_token: bool = False,
    require_scoped: bool = False,
    reply_code: str | None = None,
) -> str:
    """Classify a Tier C reply as `approve`, `reject`, `token` or `invalid`.

    The decision is `YES` or `NO`, scoped as `YES-<proposal_id>` / `NO-<proposal_id>`
    and bare only when scoped replies are not required. A phone reply, given
    its ask's *reply_code*, is scoped as `YES-<reply_code>` / `NO-<reply_code>`
    and nothing else: bare or naming the proposal ID it is `invalid`, whatever
    *require_scoped* says (tier-c-approval/v2), and an offline token is never
    one. Only ASCII case, surrounding ASCII whitespace and trailing periods,
    which phone keyboards add, are tolerated; every other reply is `invalid`.
    Trimming a period is safe only because no proposal id or code contains one.
    """
    if response is None:
        return "invalid"
    if reply_code is not None:
        proposal_id, require_scoped = reply_code, True

    raw = response.strip(ASCII_WHITESPACE)
    token = raw[:6].isascii() and raw[:6].upper() == "TOKEN:"
    if token and allow_offline_token and reply_code is None:
        return "token"
    parsed = _decision(raw)
    if parsed is None:
        return "invalid"
    decision, given_id = parsed
    if given_id is None:
        return "invalid" if require_scoped else decision

    expected = proposal_id if isinstance(proposal_id, str) else ""
    if not expected or not expected.isascii() or given_id != expected.upper():
        return "invalid"
    return decision


def names_another_proposal(reply: object, proposal_id: str | None) -> bool:
    """Whether *reply* is a scoped decision, or an offline token, naming a
    proposal other than *proposal_id*. Such a reply is that proposal's, and no
    other proposal's listener may take it; with no *proposal_id* nothing is
    known to be another's.
    """
    if not isinstance(reply, str) or not isinstance(proposal_id, str):
        return False
    if not proposal_id:
        return False
    raw = reply.strip(ASCII_WHITESPACE)
    if raw[:6].isascii() and raw[:6].upper() == "TOKEN:":
        return _token_names_another(raw[6:], proposal_id)
    parsed = _decision(raw)
    if parsed is None or parsed[1] is None:
        return False
    return parsed[1] != proposal_id.upper()


def _token_names_another(text: str, proposal_id: str) -> bool:
    """Whether a v2 offline token names a proposal other than *proposal_id*;
    a v1 token, or one that cannot be read, names none and is heard as before.
    The verifier, not this routing, judges the token."""
    try:
        payload = decode_token_text(text.strip())
    except Exception:
        return False
    if payload is None or token_version(payload) != 2:
        return False
    claimed = payload.get("proposal_id")
    return isinstance(claimed, str) and claimed != proposal_id


def _decision(raw: str) -> tuple[str, str | None] | None:
    """A stripped reply as (decision, upper-cased proposal id or None when
    bare), or None when it is no decision."""
    raw = raw.rstrip(_TRAILING)
    # Upper-casing only ASCII text keeps a look-alike (`ſ`, `ﬀ`) from folding in.
    if not raw.isascii():
        return None
    word, scoped, given_id = raw.upper().partition("-")
    decision = _DECISIONS.get(word)
    if decision is None:
        return None
    return decision, given_id if scoped else None
