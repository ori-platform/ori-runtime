# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Growatt inverter registers over SolarmanV5, read on every poll.

A Modbus register carries no status or timestamp, so a value is only as fresh
as the datalogger and inverter serve it: one the datalogger keeps serving from
its own cache after the inverter stops updating reads as current.
"""

import asyncio
import logging
from typing import Any, cast

from ori.hal.base import (
    AdapterConnectionError,
    AdapterReadError,
    BaseAdapter,
    HardwareCircuitBreaker,
)
from ori.hal.producer_paths import READ_CLOCK, producer_time_for
from ori.network.events import SensorReading
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

CONFIG_SCHEMA = {
    "host": {"type": "string", "required": True},
    "serial": {"type": "string", "required": True},
    "port": {"type": "integer", "default": 8899, "minimum": 1, "maximum": 65535},
}
CALIBRATION_SCHEMAS: dict[str, dict] = {}

try:
    from pysolarmanv5 import (
        PySolarmanV5 as _PySolarmanV5,  # type: ignore[import-untyped]
    )

    _PYSOLARMAN_AVAILABLE = True
except ImportError:
    _PySolarmanV5 = None
    _PYSOLARMAN_AVAILABLE = False


_DEFAULT_PORT = 8899

# Mapping: sensor_type -> (register, register_count, scale, unit, signed)
_SENSOR_MAP: dict[str, tuple[int, int, float, str, bool]] = {
    "growatt_battery_soc": (1014, 1, 0.1, "percent", False),
    "growatt_pv_power": (1060, 2, 1.0, "watt", False),
    "growatt_grid_power": (1062, 2, 1.0, "watt", True),
    "growatt_load_power": (1064, 2, 1.0, "watt", False),
    "growatt_battery_voltage": (1016, 1, 0.1, "volt", False),
}

_SUPPORTED = frozenset(_SENSOR_MAP)


def missing_library(config: dict) -> str | None:
    """The library this install lacks for *config*, or ``None``; a hardened start
    refuses a sensor that names one."""
    return None if _PYSOLARMAN_AVAILABLE else "'pysolarmanv5' is not installed"


def refuse_unusable_config(config: dict) -> None:
    """Refuse what connect would from the configuration alone; config load runs it."""
    sensor_type = str(config.get("sensor_type", ""))
    if sensor_type not in _SUPPORTED:
        raise AdapterConnectionError(
            f"GrowattAdapter: unsupported sensor_type '{sensor_type}'. "
            f"Supported: {sorted(_SUPPORTED)}"
        )
    for key in ("host", "serial"):
        if not str(config.get(key, "")).strip():
            raise AdapterConnectionError(
                f"GrowattAdapter: '{key}' is required in sensor config."
            )
    if int(config.get("port", _DEFAULT_PORT)) <= 0:
        raise AdapterConnectionError("GrowattAdapter: 'port' must be > 0.")


class GrowattAdapter(BaseAdapter):
    """Growatt SolarmanV5 adapter.

    This adapter keeps connect() lightweight and lazily initializes the
    synchronous Solarman client at first read. All sync I/O is dispatched
    through asyncio.to_thread to avoid blocking the event loop.

    SolarmanV5 is the transport. The register map below is Growatt-shaped and
    must not be treated as validated Deye/Sunsynk/Felicity support without a
    model-specific register qualification.
    """

    def __init__(self) -> None:
        self._connected: bool = False
        self._sensor_type: str = ""
        self._host: str = ""
        self._serial: str = ""
        self._port: int = _DEFAULT_PORT
        self._client: Any = None

    async def connect(self, config: dict) -> None:
        refuse_unusable_config(config)
        sensor_type = str(config.get("sensor_type", ""))
        host = str(config.get("host", "")).strip()
        serial = str(config.get("serial", "")).strip()
        port = int(config.get("port", _DEFAULT_PORT))

        if not _PYSOLARMAN_AVAILABLE:
            raise AdapterConnectionError(
                "GrowattAdapter: 'pysolarmanv5' is not installed. "
                "Run: pip install pysolarmanv5"
            )

        # Lazy connect on first read. Nothing is awaited above, so no close
        # can interleave with it, but the guarantee is taken from
        # `BaseAdapter` rather than rested on that: a later await added here
        # would silently reopen the race.
        async with self._connecting(f"'{host}:{port}'"):
            self._sensor_type = sensor_type
            self._host = host
            self._serial = serial
            self._port = port
            self._breaker = HardwareCircuitBreaker(
                getattr(self, "adapter_name", type(self).__name__), config
            )

    async def close(self) -> None:
        async with self._closing():
            await self._teardown()

    async def _teardown(self) -> None:
        client = self._client
        self._client = None
        if client is None:
            return

        closer = getattr(client, "disconnect", None)
        if closer is None:
            closer = getattr(client, "close", None)
        if callable(closer):
            try:
                await asyncio.to_thread(closer)
            except Exception:
                logger.warning("GrowattAdapter: exception during client close")

    @property
    def is_connected(self) -> bool:
        return self._connected and _PYSOLARMAN_AVAILABLE

    async def read(self, sensor_id: str) -> SensorReading:
        if not _PYSOLARMAN_AVAILABLE:
            raise AdapterConnectionError(
                "GrowattAdapter: 'pysolarmanv5' is not installed. "
                "Run: pip install pysolarmanv5"
            )
        if not self._connected:
            raise AdapterReadError(
                "GrowattAdapter: not connected — call connect() first"
            )

        async with self._breaker:
            try:
                return await asyncio.to_thread(self._read_sensor_value_sync, sensor_id)
            except ConnectionRefusedError as exc:
                raise AdapterReadError(
                    f"GrowattAdapter: connection refused for host={self._host}:{self._port}"
                ) from exc
            except (AdapterReadError, AdapterConnectionError):
                raise
            except Exception as exc:
                raise AdapterReadError(
                    f"GrowattAdapter: unexpected error reading '{self._sensor_type}': {exc}"
                ) from exc

    def _read_sensor_value_sync(self, sensor_id: str) -> SensorReading:
        client = self._ensure_client_sync()
        register, count, scale, unit, signed = _SENSOR_MAP[self._sensor_type]
        raw_regs = self._read_registers_sync(client, register, count)
        raw_value = self._decode_registers(raw_regs, signed=signed)
        value = float(raw_value) * scale
        return SensorReading(
            producer_time=producer_time_for("growatt", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type=self._sensor_type,
            value=round(value, 4),
            unit=unit,
            timestamp=now_ms(),
            quality=1.0,
            metadata={
                "source": "growatt",
                "host": self._host,
                "port": self._port,
                "register": register,
                "register_count": count,
                "raw_registers": raw_regs,
            },
        )

    def _ensure_client_sync(self) -> Any:
        if self._client is not None:
            return self._client
        self._client = self._create_client_sync()
        return self._client

    def _create_client_sync(self) -> Any:
        if _PySolarmanV5 is None:
            raise AdapterConnectionError(
                "GrowattAdapter: 'pysolarmanv5' is not installed. "
                "Run: pip install pysolarmanv5"
            )
        try:
            try:
                return _PySolarmanV5(self._host, self._serial, port=self._port)
            except TypeError:
                # Older releases take the port positionally.
                return cast(Any, _PySolarmanV5)(self._host, self._serial, self._port)
        except Exception as exc:
            raise AdapterConnectionError(
                f"GrowattAdapter: failed to create Solarman client for "
                f"{self._host}:{self._port}: {exc}"
            ) from exc

    def _read_registers_sync(self, client: Any, register: int, count: int) -> list[int]:
        read_fn = getattr(client, "read_holding_registers", None)
        if read_fn is None:
            read_fn = getattr(client, "read_input_registers", None)
        if read_fn is None:
            raise AdapterConnectionError(
                "GrowattAdapter: Solarman client has no supported read method."
            )

        raw = read_fn(register, count)
        if isinstance(raw, int):
            return [raw]
        if isinstance(raw, tuple):
            raw = list(raw)
        if not isinstance(raw, list) or len(raw) < count:
            raise AdapterReadError(
                f"GrowattAdapter: invalid register response for register={register}: {raw!r}"
            )
        try:
            return [int(v) for v in raw[:count]]
        except Exception as exc:
            raise AdapterReadError(
                f"GrowattAdapter: non-numeric register values for register={register}"
            ) from exc

    @staticmethod
    def _decode_registers(registers: list[int], signed: bool) -> int:
        if not registers:
            raise AdapterReadError("GrowattAdapter: empty register payload")

        if len(registers) == 1:
            value = int(registers[0]) & 0xFFFF
            if signed and value >= 0x8000:
                value -= 0x10000
            return value

        value = 0
        for reg in registers:
            value = (value << 16) | (int(reg) & 0xFFFF)

        if signed and value >= (1 << (16 * len(registers) - 1)):
            value -= 1 << (16 * len(registers))
        return value
