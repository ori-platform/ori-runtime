# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""firmware-commands/v3 signature sets, as this release signs them.

This release signs at the contract's migration step S1: one ``ed25519``
component, so the suite is ``ed25519``. Each component signs signature-suite/v1's
signing input, ``ori.signature_suite.v1``, NUL, the suite, NUL, then the
purpose's message: its v3 domain, NUL, and the object bytes as transmitted.
A message whose wire bytes would exceed the contract's 12,288-byte limit is
refused before anything is signed.
"""

from __future__ import annotations

import base64
from typing import Any

SUITE_DOMAIN = b"ori.signature_suite.v1"
#: The suite this release signs: firmware-commands/v3, Migration, step S1.
RELEASE_SIGNING_SUITE = "ed25519"
#: firmware-commands/v3, Size: every message on the command, liveness and
#: provisioning topics, as received.
MESSAGE_SIZE_LIMIT = 12_288
# "ed25519:" and the padded base64 of a 64-byte signature.
_ED25519_SIGNATURE_TEXT_LENGTH = 96
_MEMBERS = frozenset({b"command", b"liveness", b"approval"})


class SignatureSetSizeError(ValueError):
    """The message would exceed the size limit; nothing was signed."""


def suite_signing_input(domain: bytes, obj: bytes) -> bytes:
    """What the release's one component signs for ``obj`` in ``domain``."""
    message = domain + b"\x00" + obj
    return (
        SUITE_DOMAIN
        + b"\x00"
        + RELEASE_SIGNING_SUITE.encode("ascii")
        + b"\x00"
        + message
    )


def sign_set_message(*, member: bytes, obj: bytes, domain: bytes, key: Any) -> bytes:
    """``{"<member>":<obj>,"signatures":["ed25519:<b64>"]}``, signed by ``key``.

    The size is fixed before signing, because the component's length is, so a
    message over the limit is refused with the key never used.
    """
    if member not in _MEMBERS:
        raise ValueError(f"no firmware-commands/v3 message has the member {member!r}")
    head = b'{"' + member + b'":' + obj + b',"signatures":["'
    tail = b'"]}'
    size = len(head) + _ED25519_SIGNATURE_TEXT_LENGTH + len(tail)
    if size > MESSAGE_SIZE_LIMIT:
        raise SignatureSetSizeError(
            f"the {member.decode('ascii')} message would be {size} bytes, over "
            f"the {MESSAGE_SIZE_LIMIT}-byte limit; nothing was signed"
        )
    signature = key.sign(suite_signing_input(domain, obj))
    component = b"ed25519:" + base64.b64encode(signature)
    if len(component) != _ED25519_SIGNATURE_TEXT_LENGTH:
        raise ValueError("an Ed25519 signature must be 64 bytes")
    return head + component + tail
