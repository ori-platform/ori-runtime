# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""OPC UA sensor values, read from the server on every poll.

Only a value whose status code is Good and whose source timestamp, when the
server sends one, is within the sensor's silence bound at the time of the read
is accepted. A source timestamp only ever makes a value older; a value with
none, or with one in the future, is timed by the read itself, so a server that
sends none is judged on status alone. The age is this host's wall clock less
the server's timestamp: a server clock behind by more than the bound refuses
every value, and one ahead accepts a value older than the bound by the skew.
"""

import logging
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from numbers import Real
from typing import Any, cast

from ori.hal.base import (
    DEFAULT_POLL_INTERVAL_MS,
    AdapterConnectionError,
    AdapterReadError,
    BaseAdapter,
    HardwareCircuitBreaker,
    connection_error,
    poll_interval_from,
    silence_bound_ms,
)
from ori.hal.producer_paths import READ_CLOCK, producer_time_for
from ori.network.events import SensorReading
from ori.utils.net_utils import split_userinfo
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

CONFIG_SCHEMA = {
    "url": {"type": "string", "required": True},
    "node_id": {"type": "string", "required": True},
}
CALIBRATION_SCHEMAS: dict[str, dict] = {}

# OPC UA Part 4 (StatusCode): the top two bits of a status code are its severity, and
# 00 is Good; Uncertain (01) and Bad (10, 11) are refused.
_SEVERITY_MASK = 0xC000_0000
_STATUS_CODE_MAX = 0xFFFF_FFFF

try:
    from asyncua import Client as _AsyncUaClient  # type: ignore[import-untyped]

    _ASYNCUA_AVAILABLE = True
except ImportError:
    _AsyncUaClient = None
    _ASYNCUA_AVAILABLE = False


def missing_library(config: dict) -> str | None:
    """The library this install lacks for *config*, or ``None``; a hardened start
    refuses a sensor that names one."""
    return None if _ASYNCUA_AVAILABLE else "'asyncua' is not installed"


def refuse_unusable_config(config: dict) -> None:
    """Refuse a blank required field; config load runs this as connect does."""
    for key in ("sensor_type", "url", "node_id"):
        if not str(config.get(key, "")).strip():
            raise AdapterConnectionError(f"OpcUaAdapter: '{key}' is required")
    # asyncua logs a session's credentials in its protocol diagnostics, so
    # none is handed to it: an endpoint needing user authentication is refused.
    try:
        userinfo = split_userinfo(str(config.get("url", "")).strip())[1]
    except ValueError:
        raise AdapterConnectionError("OpcUaAdapter: url is not a valid URL.") from None
    if userinfo is not None:
        raise AdapterConnectionError(
            "OpcUaAdapter: url must not carry a username or password."
        )


class OpcUaAdapter(BaseAdapter):
    """OPC-UA adapter for PLC/SCADA sensor values."""

    def __init__(self) -> None:
        self._connected = False
        self._sensor_type: str = ""
        self._url: str = ""
        self._node_id: str = ""
        self._client: Any = None
        self._node: Any = None
        self._poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS
        self._breaker: HardwareCircuitBreaker | None = None

    @property
    def is_connected(self) -> bool:
        return self._connected and _ASYNCUA_AVAILABLE

    async def connect(self, config: dict) -> None:
        if not _ASYNCUA_AVAILABLE or _AsyncUaClient is None:
            raise AdapterConnectionError(
                "OpcUaAdapter: 'asyncua' is not installed. Run: pip install asyncua"
            )

        refuse_unusable_config(config)
        sensor_type = str(config.get("sensor_type", "")).strip()
        url = str(config.get("url", "")).strip()
        node_id = str(config.get("node_id", "")).strip()
        poll_interval_ms = poll_interval_from(
            config, DEFAULT_POLL_INTERVAL_MS, self.adapter_name
        )

        async with self._connecting(
            f"'{url}' node '{node_id}'", release=self._teardown
        ):
            self._sensor_type = sensor_type
            self._url = url
            self._node_id = node_id
            self._poll_interval_ms = poll_interval_ms
            self._breaker = HardwareCircuitBreaker(self.adapter_name, config)
            try:
                try:
                    client = _AsyncUaClient(url=url)
                except TypeError:
                    client = _AsyncUaClient(url)
                await client.connect()
                self._client = client
                self._node = client.get_node(node_id)
            except Exception as exc:
                # `_teardown`, not `close()`: the guard already holds the
                # lifecycle lock, so calling `close()` here would deadlock on
                # it, and would also record a close this connect did not
                # receive.
                raise connection_error(
                    f"OpcUaAdapter: failed to connect to '{url}' "
                    f"node '{node_id}': {exc}",
                    exc,
                ) from exc

    async def read(self, sensor_id: str) -> SensorReading:
        if not _ASYNCUA_AVAILABLE:
            raise AdapterConnectionError(
                "OpcUaAdapter: 'asyncua' is not installed. Run: pip install asyncua"
            )
        if not self._connected or self._node is None:
            raise AdapterReadError("OpcUaAdapter: not connected — call connect() first")
        if self._breaker is None:
            raise AdapterReadError("OpcUaAdapter: circuit breaker is not initialized")

        async with self._breaker:
            try:
                raw_value = await self._read_node_value()
                read_ms = now_ms()
                self._refuse_not_good(raw_value)
                self._refuse_older_than_bound(raw_value, read_ms)
                value = self._coerce_to_float(raw_value)
            except AdapterReadError:
                raise
            except Exception as exc:
                raise AdapterReadError(
                    f"OpcUaAdapter: failed to read node '{self._node_id}': {exc}"
                ) from exc

            return SensorReading(
                producer_time=producer_time_for("opcua", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type=self._sensor_type,
                value=value,
                unit="",
                timestamp=read_ms,
                quality=1.0,
                metadata={
                    "source": "opcua",
                    "url": self._url,
                    "node_id": self._node_id,
                    "raw_type": type(raw_value).__name__,
                },
            )

    async def close(self) -> None:
        async with self._closing():
            await self._teardown()

    async def _teardown(self) -> None:
        """Drop the client, whether the connect finished or not."""
        client = self._client
        self._client = None
        self._node = None

        if client is None:
            return

        try:
            await client.disconnect()
        except Exception:
            logger.warning("OpcUaAdapter: exception during disconnect")

    async def _read_node_value(self) -> Any:
        if self._node is None:
            raise AdapterReadError("OpcUaAdapter: node is not initialized")

        # Only a DataValue carries the status code and source timestamp the
        # read is judged by, so a bare value read is never a fallback.
        read_data_value = cast(
            Callable[[], Awaitable[Any]] | None,
            getattr(self._node, "read_data_value", None),
        )
        if callable(read_data_value):
            return await read_data_value()

        raise AdapterReadError("OpcUaAdapter: node has no read_data_value method")

    def _refuse_not_good(self, data_value: object) -> None:
        """Refuse a value whose status code is not Good, or cannot be read."""
        status = getattr(data_value, "StatusCode", None)
        code = getattr(status, "value", status)
        if (
            isinstance(code, bool)
            or not isinstance(code, int)
            or not 0 <= code <= _STATUS_CODE_MAX
        ):
            raise AdapterReadError(
                f"OpcUaAdapter: node '{self._node_id}' returned no readable status code"
            )
        if code & _SEVERITY_MASK:
            raise AdapterReadError(
                f"OpcUaAdapter: node '{self._node_id}' status 0x{code:08X} is not Good"
            )

    def _refuse_older_than_bound(self, data_value: object, read_ms: int) -> None:
        """Refuse a value whose source timestamp is past the silence bound at *read_ms*.

        A missing source timestamp, or one after *read_ms*, gives no evidence
        that the value is older than the read, so the read's own time stands.
        """
        source = getattr(data_value, "SourceTimestamp", None)
        if source is None:
            return
        if not isinstance(source, datetime):
            raise AdapterReadError(
                f"OpcUaAdapter: node '{self._node_id}' source timestamp "
                f"{source!r} is not a time"
            )
        # asyncua returns a naive datetime in UTC.
        if source.tzinfo is None:
            source = source.replace(tzinfo=timezone.utc)
        age_ms = read_ms - source.timestamp() * 1000.0
        bound_ms = silence_bound_ms(self._poll_interval_ms)
        if age_ms > bound_ms:
            raise AdapterReadError(
                f"OpcUaAdapter: node '{self._node_id}' value is {age_ms:.0f} ms old "
                f"at the read (bound {bound_ms} ms); the server served a stale value"
            )

    @classmethod
    def _coerce_to_float(cls, value: Any) -> float:
        unwrapped = cls._unwrap_opcua_value(value)

        if isinstance(unwrapped, bool):
            return 1.0 if unwrapped else 0.0
        if isinstance(unwrapped, Real):
            return float(unwrapped)
        if isinstance(unwrapped, str):
            try:
                return float(unwrapped)
            except ValueError as exc:
                raise AdapterReadError(
                    f"OpcUaAdapter: cannot convert string value to float: {unwrapped!r}"
                ) from exc

        raise AdapterReadError(
            f"OpcUaAdapter: unsupported OPC-UA value type {type(unwrapped).__name__}"
        )

    @classmethod
    def _unwrap_opcua_value(cls, value: Any) -> Any:
        current = value

        # asyncua DataValue -> Variant -> primitive usually lives in `.Value`.
        for _ in range(3):
            inner = getattr(current, "Value", None)
            if inner is None or inner is current:
                break
            current = inner

        # Some wrappers may use lowercase `.value`.
        inner_lower = getattr(current, "value", None)
        if (
            inner_lower is not None
            and inner_lower is not current
            and not isinstance(current, (str, bytes, bytearray))
        ):
            current = inner_lower

        return current
