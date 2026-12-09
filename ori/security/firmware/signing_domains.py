# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The signing domains of the runtime command key, firmware-commands/v2 and v3.

Every signature the runtime command key makes covers a domain, a NUL, and the
object bytes; nothing is signed over the object bytes alone. The runtime signs
for a device only while its accepted manifest declares, by
``runtime_key_domains``, the version it verifies (firmware-telemetry/v2,
Runtime Key Domains), and only in that version's form.
"""

from __future__ import annotations

from typing import Any

COMMAND_DOMAIN = b"ori.firmware_command.v2"
LIVENESS_DOMAIN = b"ori.firmware_liveness.v2"
COMMAND_DOMAIN_V3 = b"ori.firmware_command.v3"
LIVENESS_DOMAIN_V3 = b"ori.firmware_liveness.v3"
APPROVAL_DOMAIN_V3 = b"ori.firmware_provisioning_approval.v3"
RUNTIME_KEY_DOMAINS_FIELD = "runtime_key_domains"
RUNTIME_KEY_DOMAINS_VALUE = "firmware-commands/v2"
RUNTIME_KEY_DOMAINS_V3 = "firmware-commands/v3"
RUNTIME_KEY_DOMAINS_VALUES = (RUNTIME_KEY_DOMAINS_VALUE, RUNTIME_KEY_DOMAINS_V3)


def command_preimage(command: bytes) -> bytes:
    """The bytes a v2 command signature covers."""
    return COMMAND_DOMAIN + b"\x00" + command


def liveness_preimage(liveness: bytes) -> bytes:
    """The bytes a v2 liveness signature covers, at ``v`` 1 and ``v`` 2 alike."""
    return LIVENESS_DOMAIN + b"\x00" + liveness


def declared_signing_form(manifest: Any) -> str | None:
    """The version the manifest declares, compared whole, or None."""
    if not isinstance(manifest, dict):
        return None
    value = manifest.get(RUNTIME_KEY_DOMAINS_FIELD)
    if type(value) is not str:
        return None
    for declared in RUNTIME_KEY_DOMAINS_VALUES:
        if value == declared:
            return declared
    return None


def declares_signing_domains(manifest: Any) -> bool:
    """The manifest declares the domains of either version."""
    return declared_signing_form(manifest) is not None


def declares_signature_sets(manifest: Any) -> bool:
    """The manifest declares firmware-commands/v3, and with it signature sets."""
    return declared_signing_form(manifest) == RUNTIME_KEY_DOMAINS_V3
