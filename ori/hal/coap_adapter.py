# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""CoAP telemetry adapter with cached polling semantics."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import urlparse

from ori.hal.base import (
    MIN_TIMEOUT_S,
    AdapterConnectionError,
    AdapterReadError,
    AdapterTimeoutError,
    BaseAdapter,
    HardwareCircuitBreaker,
    cache_arrival,
    refuse_stale_cache,
    timeout_seconds,
)
from ori.hal.producer_paths import READ_CLOCK, producer_time_for
from ori.network.events import SensorReading
from ori.utils.coap_codes import response_code_error
from ori.utils.path_utils import shown
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

CONFIG_SCHEMA = {
    "uri": {"type": "string", "required": True},
    "method": {
        "type": "string",
        "default": "GET",
        "enum": ["GET", "POST", "PUT", "DELETE"],
    },
    "json_path": {"type": "string", "required": True},
    "unit": {"type": "string", "default": ""},
    "timeout_s": {
        "type": "number",
        "fallback_from": "actions.coap.timeout_s",
        "minimum": MIN_TIMEOUT_S,
    },
    "payload": {"type": "string", "default": ""},
    "allowed_hosts": {
        "type": "array",
        "items": {"type": "string"},
        "fallback_from": "actions.coap.allowed_hosts",
        "must_be_subset_of": "actions.coap.allowed_hosts",
    },
}
CALIBRATION_SCHEMAS: dict[str, dict] = {}

try:
    import aiocoap as _aiocoap  # type: ignore[import-untyped]

    _AIOCOAP_AVAILABLE = True
except ImportError:
    _aiocoap = None
    _AIOCOAP_AVAILABLE = False

_DEFAULT_POLL_INTERVAL_MS = 10_000
_DEFAULT_TIMEOUT_S = 2.0
_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "DELETE"})


def _allowed_hosts(config: dict) -> set[str]:
    hosts = config.get("allowed_hosts", []) or []
    return {str(host).strip().lower() for host in hosts if str(host).strip()}


def missing_library(config: dict) -> str | None:
    """The library this install lacks for *config*, or ``None``; a hardened start
    refuses a sensor that names one."""
    return None if _AIOCOAP_AVAILABLE else "'aiocoap' is not installed"


def refuse_unusable_config(config: dict) -> None:
    """Refuse what connect would from the configuration alone; config load runs it.

    The URI's scheme and host, and the host's place in ``allowed_hosts``, are
    security constraints: a value accepted here is the one the adapter polls.
    """
    for key in ("sensor_type", "uri", "json_path"):
        if not str(config.get(key, "")).strip():
            raise AdapterConnectionError(f"CoapAdapter: '{key}' is required")
    if str(config.get("method", "GET")).strip().upper() not in _ALLOWED_METHODS:
        raise AdapterConnectionError(
            f"CoapAdapter: method must be one of {sorted(_ALLOWED_METHODS)}"
        )
    if int(config.get("poll_interval_ms", _DEFAULT_POLL_INTERVAL_MS)) < 100:
        raise AdapterConnectionError("CoapAdapter: poll_interval_ms must be >= 100")

    try:
        parsed = urlparse(str(config.get("uri", "")).strip())
    except ValueError:  # a malformed bracketed host
        raise AdapterConnectionError("CoapAdapter: uri is not a valid URL.") from None
    if "@" in parsed.netloc:
        raise AdapterConnectionError(
            "CoapAdapter: uri must not carry a username or password; "
            "a CoAP URI has no userinfo."
        )
    if parsed.scheme not in {"coap", "coaps"}:
        raise AdapterConnectionError("CoapAdapter: uri must use coap/coaps scheme")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise AdapterConnectionError("CoapAdapter: uri host is required")
    allowed = _allowed_hosts(config)
    if not allowed:
        raise AdapterConnectionError(
            "CoapAdapter: allowed_hosts is required and must be non-empty"
        )
    if host not in allowed:
        raise AdapterConnectionError(
            f"CoapAdapter: host {host!r} is not in allowed_hosts"
        )


class CoapAdapter(BaseAdapter):
    """Virtual sensor adapter that polls CoAP endpoints and caches latest value."""

    def __init__(self) -> None:
        self._connected = False
        self._sensor_id: str = ""
        self._sensor_type: str = ""
        self._unit: str = ""
        self._uri: str = ""
        self._method: str = "GET"
        self._payload: bytes = b""
        self._json_path: str = ""
        self._poll_interval_ms: int = _DEFAULT_POLL_INTERVAL_MS
        self._timeout_s: float = _DEFAULT_TIMEOUT_S
        self._allowed_hosts: set[str] = set()
        self._cached_reading: SensorReading | None = None
        self._cached_arrival: float | None = None
        # why the last answered response was refused; cleared by an accepted one
        self._refused: str | None = None
        self._poll_task: asyncio.Task[None] | None = None
        self._breaker: HardwareCircuitBreaker | None = None
        self._context: Any = None

    @property
    def is_connected(self) -> bool:
        return self._connected and _AIOCOAP_AVAILABLE

    async def connect(self, config: dict) -> None:
        if not _AIOCOAP_AVAILABLE or _aiocoap is None:
            raise AdapterConnectionError(
                "CoapAdapter: 'aiocoap' is not installed. Run: pip install aiocoap"
            )

        # Validated into locals and applied inside the guard. This adapter has
        # the most to lose from getting it wrong: it awaits a client context
        # and then starts a background poll task, so a close that overlapped a
        # connect used to return while both were still live and unreachable.
        sensor_id = str(config.get("sensor_id", "")).strip()
        sensor_type = str(config.get("sensor_type", "")).strip()
        uri = str(config.get("uri", "")).strip()
        method = str(config.get("method", "GET")).strip().upper()
        json_path = str(config.get("json_path", "")).strip()
        unit = str(config.get("unit", "")).strip()
        poll_interval_ms = int(
            config.get("poll_interval_ms", _DEFAULT_POLL_INTERVAL_MS)
        )
        timeout_s = timeout_seconds(
            config.get("timeout_s", _DEFAULT_TIMEOUT_S), "CoapAdapter"
        )
        payload = self._encode_payload(config.get("payload", ""))
        allowed = _allowed_hosts(config)
        refuse_unusable_config(config)

        async with self._connecting(f"'{uri}'", release=self._teardown):
            self._sensor_id = sensor_id
            self._sensor_type = sensor_type
            self._uri = uri
            self._method = method
            self._json_path = json_path
            self._unit = unit
            self._poll_interval_ms = poll_interval_ms
            self._timeout_s = timeout_s
            self._payload = payload
            self._allowed_hosts = allowed
            self._breaker = HardwareCircuitBreaker(self.adapter_name, config)
            self._breaker.probe_every(poll_interval_ms / 1000.0)

            try:
                self._context = await _aiocoap.Context.create_client_context()
            except Exception as exc:
                raise AdapterConnectionError(
                    f"CoapAdapter: failed to create aiocoap client context: {exc}"
                ) from exc

            self._poll_task = asyncio.create_task(
                self._poll_loop(),
                name=f"coap-poll:{sensor_id or sensor_type}",
            )

    async def read(self, sensor_id: str) -> SensorReading:
        if not self._connected:
            raise AdapterReadError("CoapAdapter: not connected — call connect() first")
        if self._cached_reading is None:
            if self._refused is not None:
                raise AdapterReadError(
                    f"CoapAdapter: the last response was refused ({self._refused}); "
                    "no current value"
                )
            raise AdapterReadError(
                "CoapAdapter: no data available yet (polling in progress)"
            )
        # A failed poll keeps the last value; its age decides whether it is served.
        refuse_stale_cache(
            self._cached_arrival, self._poll_interval_ms, self.adapter_name
        )
        reading = self._cached_reading
        if reading.sensor_id == sensor_id:
            return reading
        return SensorReading(
            sensor_id=sensor_id,
            sensor_type=reading.sensor_type,
            value=reading.value,
            unit=reading.unit,
            timestamp=reading.timestamp,
            quality=reading.quality,
            metadata=dict(reading.metadata),
            raw=reading.raw,
            producer_time=reading.producer_time,
        )

    async def close(self) -> None:
        async with self._closing():
            await self._teardown()

    def _withdraw(self, reason: str) -> None:
        """A refused response withdraws the value it would have replaced."""
        self._cached_reading = None
        self._cached_arrival = None
        self._refused = reason

    async def _teardown(self) -> None:
        """Stop the poll loop and drop the context, finished or not.

        Both are started inside the connect body, so a connect abandoned
        part-way through has to give back whichever of them it reached.
        """
        task = self._poll_task
        self._poll_task = None
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        await self._shutdown_context()

    async def _poll_loop(self) -> None:
        while self._connected:
            try:
                await self._poll_once()
            except asyncio.CancelledError:
                break
            except (AdapterReadError, AdapterTimeoutError) as exc:
                logger.warning(
                    "CoapAdapter: poll failed for uri=%s json_path=%s: %s",
                    shown(self._uri),
                    shown(self._json_path),
                    exc,
                )
            except Exception:
                logger.exception(
                    "CoapAdapter: unexpected poll-loop error for uri=%s",
                    shown(self._uri),
                )
            try:
                await asyncio.sleep(self._poll_interval_ms / 1000.0)
            except asyncio.CancelledError:
                break

    async def _poll_once(self) -> None:
        if self._breaker is None:
            raise AdapterReadError("CoapAdapter: circuit breaker is not initialized")
        if not _AIOCOAP_AVAILABLE or _aiocoap is None:
            raise AdapterReadError(
                "CoapAdapter: 'aiocoap' is not installed. Run: pip install aiocoap"
            )
        if self._context is None:
            raise AdapterReadError("CoapAdapter: aiocoap context is not initialized")

        async with self._breaker:
            code = getattr(_aiocoap, self._method, None)
            if code is None:
                raise AdapterReadError(
                    f"CoapAdapter: method constant missing for {self._method!r}"
                )
            request = _aiocoap.Message(code=code, uri=self._uri, payload=self._payload)

            try:
                response = await asyncio.wait_for(
                    self._context.request(request).response,
                    timeout=self._timeout_s,
                )
            except asyncio.TimeoutError as exc:
                raise AdapterTimeoutError(
                    f"CoapAdapter: timeout polling uri={self._uri}"
                ) from exc
            except Exception as exc:
                raise AdapterReadError(
                    f"CoapAdapter: request failed for uri={self._uri}: {exc}"
                ) from exc

            # An error response is a failed poll whatever its payload, as an
            # HTTP 4xx or 5xx is: the last value is kept within the silence
            # bound, and the breaker counts it.
            error = response_code_error(getattr(response, "code", None))
            if error is not None:
                raise AdapterReadError(
                    f"CoapAdapter: uri={self._uri} answered with {error}"
                )

            # The endpoint answered with a success: a payload that cannot be
            # read is refused, and withdraws the value it would have replaced.
            try:
                value = self._extract(
                    self._decode_payload(response.payload), self._json_path
                )
            except Exception as exc:
                self._withdraw(str(exc) or type(exc).__name__)
                if isinstance(exc, AdapterReadError):
                    raise
                raise AdapterReadError(
                    f"CoapAdapter: response from uri={self._uri} refused: {exc}"
                ) from exc
            self._cached_arrival = cache_arrival()
            self._cached_reading = SensorReading(
                producer_time=producer_time_for("coap", READ_CLOCK),
                sensor_id=self._sensor_id or self._sensor_type,
                sensor_type=self._sensor_type,
                value=value,
                unit=self._unit,
                timestamp=now_ms(),
                quality=1.0,
                metadata={
                    "source": "coap",
                    "uri": self._uri,
                    "json_path": self._json_path,
                    "method": self._method,
                },
                raw=bytes(response.payload),
            )
            self._refused = None
            self._breaker.record_fresh_value()

    async def _shutdown_context(self) -> None:
        context = self._context
        self._context = None
        if context is None:
            return
        try:
            await context.shutdown()
        except Exception:
            logger.debug("CoapAdapter: context shutdown failed", exc_info=True)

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

    @staticmethod
    def _decode_payload(payload: bytes) -> dict[str, Any]:
        try:
            raw = payload.decode("utf-8")
        except Exception as exc:
            raise AdapterReadError("CoapAdapter: payload is not valid UTF-8") from exc

        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise AdapterReadError("CoapAdapter: payload is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise AdapterReadError("CoapAdapter: payload JSON must be an object")
        return parsed

    @staticmethod
    def _extract(data: dict[str, Any], json_path: str) -> float:
        current: Any = data
        for part in json_path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                raise AdapterReadError(
                    f"CoapAdapter: json_path '{json_path}' not found in response"
                )
        try:
            return float(current)
        except (TypeError, ValueError) as exc:
            raise AdapterReadError(
                f"CoapAdapter: extracted value at '{json_path}' is not numeric"
            ) from exc
