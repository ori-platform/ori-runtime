# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Network-address classification shared by config validation and the runtime.

There were two implementations of "is this host loopback" and they disagreed.
Configuration validation tested `value.startswith("127.")`, which is true of
`127.attacker.example` — a perfectly registrable DNS name that resolves
wherever its owner points it. Under production posture that string took the
loopback branch and skipped every non-loopback requirement at once: TLS, the
broker deployment check, `anonymous_access: disabled`, per-device ACLs,
`require_credentials`, and the username/password check. The runtime's own
diagnostics used `ip_address()` and classified the same host as public, so the
two halves of the system disagreed about whether a deployment was hardened.

One helper, used by both. A host is loopback only when it is the literal name
`localhost` or an address the standard library resolves as loopback. No
prefix matching: a name is not an address, and treating it as one is how the
bypass above existed.
"""

from __future__ import annotations

import ssl
from ipaddress import IPv6Address, ip_address
from urllib.parse import urlsplit, urlunsplit

# The one hostname treated as loopback without being an address. Matched
# exactly, so `localhost.attacker.example` is not loopback.
_LOOPBACK_HOSTNAMES = frozenset({"localhost"})

# Unicode White_Space, the trim ori-specs#553 names. `str.strip()` also removes
# U+001C to U+001F, which are not White_Space.
WHITE_SPACE = (
    "\t\n\v\f\r \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)


def strip_white_space(value: str) -> str:
    """*value* with surrounding Unicode White_Space removed, and nothing else."""
    return value.strip(WHITE_SPACE)


def split_userinfo(url: str) -> tuple[str, str | None]:
    """*url* without its userinfo, and the userinfo, split as `urllib.parse` splits it.

    The userinfo is ``None`` when the authority has none. Raises ``ValueError``
    for a URL `urllib.parse` refuses.
    """
    parts = urlsplit(url)
    userinfo, at, host = parts.netloc.rpartition("@")
    if not at:
        return url, None
    return urlunsplit(parts._replace(netloc=host)), userinfo


def without_userinfo(text: str) -> str:
    """*text* for a message: a URL loses its userinfo, and one urllib refuses
    is not shown at all if it may carry some."""
    try:
        return split_userinfo(text)[0]
    except ValueError:
        return "<an invalid URL>" if "@" in text else text


def is_loopback_host(host: str | None) -> bool:
    """True when *host* is unambiguously loopback.

    Accepts the host component of a parsed URL, not a whole URL: callers must
    parse first, because userinfo (`user:pass@127.0.0.1`) precedes the host and
    defeats any comparison against the raw string.
    """
    value = strip_white_space(str(host or "")).lower()
    if not value:
        return False
    if value in _LOOPBACK_HOSTNAMES:
        return True
    # Brackets survive some hand-built URLs even though urlparse strips them;
    # they belong to IPv6 literals only.
    if value.startswith("[") and value.endswith("]") and ":" in value:
        value = value[1:-1]
    # A zone id is not part of an address's value (ori-specs#539).
    if "%" in value:
        return False
    try:
        address = ip_address(value)
    except ValueError:
        # Not an address. A hostname is never loopback on the strength of how
        # it is spelled, however much it resembles one.
        return False
    # ori-specs#539: an IPv4-mapped address is not loopback. The stdlib's
    # answer for one differs between patch releases of supported interpreters.
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return False
    return address.is_loopback


def tls_client_context(cafile: str | None = None) -> ssl.SSLContext:
    """A verifying client context whose floor is TLS 1.2 on every interpreter.

    `ssl.create_default_context` leaves the floor to the interpreter and the
    system OpenSSL configuration, which differ between supported hosts.
    """
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context
