# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""CoAP action executor for constrained-device actuation commands."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ori.reasoning.tier_c_admission import DISPATCH_OUTCOME_UNKNOWN
from ori.utils.coap_codes import is_client_error, response_code_error
from ori.utils.path_utils import shown

logger = logging.getLogger(__name__)

try:
    import aiocoap as _aiocoap  # pyright: ignore[reportMissingImports]

    _AIOCOAP_AVAILABLE = True
except ImportError:
    _aiocoap = None
    _AIOCOAP_AVAILABLE = False

_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "DELETE"})
# RFC 7252 section 5.8: only these may be sent again after a lost answer.
_IDEMPOTENT_METHODS = frozenset({"GET", "PUT", "DELETE"})

_FIRST_RETRY_DELAY_S = 0.2
_MAX_RETRY_DELAY_S = 1.0

# A longer payload is sent in blocks (RFC 7959), as one exchange of several
# requests.
_SINGLE_REQUEST_BYTES = 1024

# aiocoap's errors that arise only while it looks for the remote, before a send.
_BEFORE_SENDING_ERRORS = ("ResolutionError", "NoRequestInterface")


def coap_backend_available() -> bool:
    """Return whether the configured CoAP implementation can execute requests."""
    return bool(_AIOCOAP_AVAILABLE and _aiocoap is not None)


def _failed_before_sending(exc: Exception) -> bool:
    errors = getattr(_aiocoap, "error", None)
    known = (getattr(errors, name, None) for name in _BEFORE_SENDING_ERRORS)
    return isinstance(exc, tuple(t for t in known if isinstance(t, type)))


def _as_bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    token = str(value).strip().lower()
    if token in {"1", "true", "yes", "on"}:
        return True
    if token in {"0", "false", "no", "off"}:
        return False
    return default


# What an ask shows of a payload: characters that close no bracket and end no
# line, with single spaces between them.
_SHOWN_PAYLOAD = re.compile(r"(?! )(?:[A-Za-z0-9_.,:{}\[\]\"+=/%-]| (?! |$)){1,64}")
# A credential by name.
_NEVER_SHOWN = re.compile(
    r"(?<!by)pass|pwd|secret|token|auth|cred|bearer|apikey|pincode|psk"
    r"|(?<![a-z])(?:key|pin|code|otp)s?(?![a-z])",
    re.IGNORECASE,
)
_CAMEL_WORD = re.compile(r"(?<=[a-z])(?=[A-Z])")
# Six digits and three decimals at most, and only the last of numbers joined by
# a space, `+` or `-`: a longer run can be a phone number.
_NUMBER = re.compile(r"-?(?<![\d.])\d{1,6}(?:\.\d{1,3})?(?![\d.]|[ +-]+\d)")


def _shown_payload(payload: bytes, configured: bytes) -> str:
    """*payload* as an ask shows it, whole, or "" when it may not be shown.

    An event can choose the payload, and any word it chose could shape the ask,
    so one is shown only as the operator *configured* it, but for its numbers.
    """
    text = payload.decode("ascii", errors="replace")
    own = configured.decode("ascii", errors="replace")
    if text != own and _NUMBER.sub("0", text) != _NUMBER.sub("0", own):
        return ""
    if not payload:
        return "no payload"
    if _SHOWN_PAYLOAD.fullmatch(text) is None:
        return ""
    if _NEVER_SHOWN.search(text) or _NEVER_SHOWN.search(_CAMEL_WORD.sub("_", text)):
        return ""
    return f"payload {text}"


@dataclass(frozen=True)
class CoAPCommandTarget:
    """One configured command with the exact request it sends."""

    name: str
    uri: str
    method: str
    payload: bytes
    configured_payload: bytes

    @property
    def shown(self) -> str:
        """The name, method, host and port, and payload; "" when the payload
        cannot be shown whole and safely. The path and query can carry a
        secret, so they are never shown; the name stands for them."""
        payload = _shown_payload(self.payload, self.configured_payload)
        if not payload:
            return ""
        parsed = urlparse(self.uri)
        host = parsed.hostname or ""
        host = f"[{host}]" if ":" in host else host
        port = "" if parsed.port is None else f":{parsed.port}"
        endpoint = f"{parsed.scheme}://{host}{port}"
        return f"{self.name} ({self.method} {endpoint}, {payload})"

    @property
    def resource(self) -> dict[str, object]:
        return {
            "coap_uri": self.uri,
            "coap_parameters": (
                ("method", self.method),
                ("payload", self.payload.hex()),
            ),
        }


class CoAPAction:
    """Dispatch command payloads to CoAP endpoints with strict allowlisting."""

    def __init__(self, config: dict | None = None) -> None:
        cfg = config if isinstance(config, dict) else {}
        self._enabled = _as_bool(cfg.get("enabled", False))
        self._timeout_s = max(0.2, float(cfg.get("timeout_s", 2.0)))
        self._retries = max(0, int(cfg.get("retries", 1)))
        self._commands = cfg.get("commands", {}) or {}

        allowed_hosts = cfg.get("allowed_hosts", []) or []
        self._allowed_hosts = {
            str(host).strip().lower() for host in allowed_hosts if str(host).strip()
        }

        if self._enabled and not coap_backend_available():
            logger.warning(
                "CoAPAction: aiocoap is not installed — CoAP command delivery disabled."
            )

    def resolve(
        self,
        command_name: str,
        payload_override: str | None = None,
    ) -> CoAPCommandTarget | None:
        """The request a command in ``actions.coap.commands`` sends, or None
        when it may not be sent."""
        if not self._enabled:
            logger.debug("CoAPAction: disabled, skipping command=%r", command_name)
            return None

        if not coap_backend_available():
            logger.warning(
                "CoAPAction: aiocoap missing — cannot execute command=%r",
                command_name,
            )
            return None

        if not isinstance(self._commands, dict):
            logger.error("CoAPAction: actions.coap.commands must be a mapping")
            return None

        spec = self._commands.get(command_name)
        if not isinstance(spec, dict):
            logger.error(
                "CoAPAction: unknown command=%r. Define it under actions.coap.commands.",
                command_name,
            )
            return None

        uri = str(spec.get("uri", "")).strip()
        method = str(spec.get("method", "POST")).strip().upper()
        configured = self._encode_payload(spec.get("payload", ""))

        if not self._validate_target(uri=uri, method=method):
            return None
        return CoAPCommandTarget(
            name=command_name,
            uri=uri,
            method=method,
            payload=(
                configured
                if payload_override is None
                else self._encode_payload(payload_override)
            ),
            configured_payload=configured,
        )

    async def execute_command(self, command: CoAPCommandTarget) -> bool | str:
        """Send *command* exactly as it was resolved.

        True when the device reported success, and False only when it is known
        not to have acted. Otherwise ``dispatch_outcome_unknown``, which a later
        refusal does not settle. A POST is sent again only when it was never sent.
        A cancellation while sending is answered as unknown, and one between
        attempts with the result so far, for the dispatcher to record before it
        re-raises.
        """
        uri, method, payload_bytes = command.uri, command.method, command.payload
        if not self._validate_target(uri=uri, method=method):
            return False

        result: bool | str = False
        delay_s = _FIRST_RETRY_DELAY_S
        for attempt in range(self._retries + 1):
            if_cancelled = result
            try:
                if attempt:
                    await asyncio.sleep(delay_s)
                    delay_s = min(_MAX_RETRY_DELAY_S, delay_s * 2)
                if_cancelled = DISPATCH_OUTCOME_UNKNOWN
                sent = await self._send_once(
                    uri=uri, method=method, payload=payload_bytes
                )
            except asyncio.CancelledError:
                return if_cancelled
            if sent is None:  # never sent
                continue
            if sent is True:
                return True
            result = sent
            if method not in _IDEMPOTENT_METHODS:
                break

        return result

    def _validate_target(self, *, uri: str, method: str) -> bool:
        if method not in _ALLOWED_METHODS:
            logger.error(
                "CoAPAction: invalid method=%r (allowed=%s)",
                method,
                sorted(_ALLOWED_METHODS),
            )
            return False

        try:
            parsed = urlparse(uri)
        except ValueError:  # a malformed bracketed host
            logger.error("CoAPAction: uri is not a valid URL.")
            return False
        if "@" in parsed.netloc:
            logger.error("CoAPAction: uri must not carry a username or password.")
            return False
        if parsed.scheme not in {"coap", "coaps"}:
            logger.error(
                "CoAPAction: uri must use coap/coaps scheme, got %r", parsed.scheme
            )
            return False
        host = (parsed.hostname or "").strip().lower()
        if not host:
            logger.error("CoAPAction: uri host is required")
            return False

        # SSRF/actuation-boundary hardening: explicit host allowlist is required.
        if not self._allowed_hosts:
            logger.error(
                "CoAPAction: actions.coap.allowed_hosts is empty while CoAP is enabled"
            )
            return False
        if host not in self._allowed_hosts:
            logger.error(
                "CoAPAction: host %r is not in actions.coap.allowed_hosts",
                host,
            )
            return False

        return True

    async def _send_once(
        self, *, uri: str, method: str, payload: bytes
    ) -> bool | str | None:
        """Send one request: True on a 2.xx, None when it was never sent, False
        when a POST was refused, otherwise ``dispatch_outcome_unknown``."""
        assert _aiocoap is not None
        context = None
        in_blocks = len(payload) > _SINGLE_REQUEST_BYTES
        try:
            try:
                context = await _aiocoap.Context.create_client_context()
                request = _aiocoap.Message(
                    code=getattr(_aiocoap, method), uri=uri, payload=payload
                )
            except Exception:
                logger.exception(
                    "CoAPAction: CoAP command to %s failed before sending", shown(uri)
                )
                return None

            response = await asyncio.wait_for(
                context.request(request, handle_blockwise=in_blocks).response,
                timeout=self._timeout_s,
            )
            # Decided as the sensor adapter decides it: only a 2.xx succeeds.
            code = getattr(response, "code", None)
            error = response_code_error(code)
            if error is None:
                return True
            logger.warning(
                "CoAPAction: non-success response for uri=%s: %s",
                shown(uri),
                error,
            )
            # A 4.xx to a POST refuses it. In a block-wise exchange it may refuse
            # only a later block, after the command ran; and a device may process
            # a retransmitted idempotent request again (RFC 7252 section 4.5), so
            # its refusal can follow an act whose answer was lost.
            if (
                is_client_error(code)
                and not in_blocks
                and method not in _IDEMPOTENT_METHODS
            ):
                return False
        except asyncio.TimeoutError:
            logger.warning(
                "CoAPAction: no answer to the CoAP command to %s in time; "
                "whether it ran is unknown",
                shown(uri),
            )
        except Exception as exc:
            logger.exception("CoAPAction: CoAP command to %s failed", shown(uri))
            if _failed_before_sending(exc):
                return None
        finally:
            if context is not None:
                try:
                    await context.shutdown()
                except Exception:
                    logger.debug("CoAPAction: context shutdown failed", exc_info=True)
        return DISPATCH_OUTCOME_UNKNOWN

    @staticmethod
    def _encode_payload(payload: object) -> bytes:
        if payload is None:
            return b""
        if isinstance(payload, (bytes, bytearray)):
            return bytes(payload)
        if isinstance(payload, (dict, list)):
            return json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode(
                "utf-8"
            )
        return str(payload).encode("utf-8")
