# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import json
import logging
import os
import platform
import re
import shutil

import psutil

from ori.hal.base import (
    AdapterConnectionError,
    AdapterReadError,
    BaseAdapter,
    HardwareCircuitBreaker,
)
from ori.hal.producer_paths import READ_CLOCK, producer_time_for
from ori.network.events import SensorReading
from ori.utils.strict_json import unique_members
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

CONFIG_SCHEMA = {
    "battery_source_sensor_id": {"type": "string", "default": "battery_percent"},
}
CALIBRATION_SCHEMAS: dict[str, dict] = {}

# Sensor types handled by this adapter
_SUPPORTED = frozenset(
    {
        "cpu_percent",
        "memory_percent",
        "memory_used_mb",
        "battery_percent",
        "battery_time_remaining",
        "cpu_temp",
        "disk_percent",
        "disk_write_mb",
        "disk_read_mb",
        "disk_write_count",
        "disk_read_count",
        "net_bytes_sent_mb",
        "net_bytes_recv_mb",
        "net_listening_sockets",
        "net_established_connections",
        "active_terminal_users",
        "battery_drain_rate",
        "sleep_blocking_process",
    }
)


# What each platform reads a sleep assertion with; elsewhere there is nothing.
_SLEEP_ASSERTION_TOOLS = {"Linux": "busctl", "Darwin": "pmset"}

# logind's list of inhibitors as typed fields. `systemd-inhibit --list` prints
# the same list as a table whose free-text columns no split can tell apart.
_LIST_INHIBITORS = (
    "busctl",
    "--system",
    "--json=short",
    "call",
    "org.freedesktop.login1",
    "/org/freedesktop/login1",
    "org.freedesktop.login1.Manager",
    "ListInhibitors",
)


def _process_name(pid: int) -> str:
    """The name of the process at *pid*, or "" when it cannot be read."""
    try:
        return str(psutil.Process(pid).name())
    except (psutil.Error, ValueError, OverflowError):
        return ""


def _may_end(pid: int, *recorded: int) -> bool:
    """Whether Ori can signal the process at *pid*: it is root, or every uid the
    process has, and each one *recorded* for it, is Ori's own.

    A process whose owner cannot be read is not Ori's to end.
    """
    own = os.geteuid()
    try:
        owners = {*psutil.Process(pid).uids(), *recorded}
    except (psutil.Error, OSError, ValueError, OverflowError):
        return False
    return own == 0 or owners == {own}


def _blocker(pid: int, name: str, assertion: str, *recorded: int) -> dict:
    """A blocking process, with its pid only when Ori may end it: whatever
    carries a pid can be proposed for termination."""
    entry: dict = {"name": name, "assertion": assertion}
    return {"pid": pid, **entry} if _may_end(pid, *recorded) else entry


def _sleep_blockers(reply: str) -> list[dict]:
    """The processes in a ``ListInhibitors`` *reply* that hold sleep off.

    A ``delay`` lock only postpones sleep by seconds, and most hosts hold
    several at all times, so only a ``block`` on ``sleep`` or ``idle`` counts.

    Raises:
        ValueError: the reply is not logind's ``a(ssssuu)``.
    """
    try:
        document = json.loads(reply, object_pairs_hook=unique_members())
        if document["type"] != "a(ssssuu)":
            raise ValueError("not a list of inhibitors")
        (inhibitors,) = document["data"]
        held = {
            int(pid): int(uid)
            for what, _who, _why, mode, uid, pid in inhibitors
            if mode.startswith("block") and {"sleep", "idle"} & set(what.split(":"))
        }
    except (AttributeError, KeyError, RecursionError, TypeError) as exc:
        raise ValueError("not a list of inhibitors") from exc
    return [
        _blocker(pid, _process_name(pid), "sleep_inhibit", uid)
        for pid, uid in held.items()
    ]


def missing_library(config: dict) -> str | None:
    """What this host lacks to measure *config*'s sensor type, or ``None``.

    ``psutil`` is imported at load. A sleep assertion needs its platform's tool,
    and CPU temperature psutil's sensor API or, on macOS, ``osx-cpu-temp``;
    without them every reading has quality 0.
    """
    sensor_type = str(config.get("sensor_type", ""))
    system = platform.system()
    if sensor_type == "sleep_blocking_process":
        tool = _SLEEP_ASSERTION_TOOLS.get(system)
        if tool is None:
            return f"no sleep-assertion tool is known on {system}"
        return None if shutil.which(tool) else f"'{tool}' is not installed"
    if sensor_type == "cpu_temp":
        if getattr(psutil, "sensors_temperatures", None) is not None:
            return None
        if system == "Darwin":
            if shutil.which("osx-cpu-temp"):
                return None
            return "'osx-cpu-temp' is not installed"
        return f"no CPU temperature backend is known on {system}"
    return None


def refuse_unusable_config(config: dict) -> None:
    """Refuse a sensor type this adapter does not read; config load runs it too."""
    sensor_type = config.get("sensor_type", "")
    if sensor_type not in _SUPPORTED:
        raise AdapterConnectionError(
            f"PsutilAdapter: unsupported sensor_type '{sensor_type}'. "
            f"Supported: {sorted(_SUPPORTED)}"
        )


_DISK_IO_META = {"note": "cumulative since boot - use delta between readings for rate"}


class PsutilAdapter(BaseAdapter):
    """Hardware-free adapter that exposes host system metrics via psutil.

    Works on macOS, Linux, and Windows/WSL — no physical hardware required. This is the PC-Ori adapter used for development and host-machine monitoring.
    """

    def __init__(self, state_store=None) -> None:
        """
        Args:
            state_store: Optional :class:`~ori.state.store.StateStore` instance.
                Required for the ``battery_drain_rate`` calculated sensor.
                If ``None``, ``battery_drain_rate`` returns ``value=0.0, quality=0.0``.
        """
        self._state_store = state_store
        self._sensor_id: str = ""
        self._sensor_type: str = ""
        self._connected: bool = False
        self._config: dict = {}

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    async def connect(self, config: dict) -> None:
        """Validate sensor type and mark adapter as connected.

        Args:
            config: Must contain ``sensor_id`` (str) and ``sensor_type`` (str).

        Raises:
            :exc:`AdapterConnectionError`: If ``sensor_type`` is not supported.
        """
        refuse_unusable_config(config)
        sensor_type = config.get("sensor_type", "")
        sensor_id = config.get("sensor_id", "")
        # Nothing is awaited and `close()` releases nothing, so this adapter
        # has no race to lose; it takes the guarantee from `BaseAdapter` so
        # that the contract is one rule rather than one per adapter, and
        # applies its configuration inside the guard so a refused connect
        # leaves the live one alone.
        async with self._connecting(f"'{sensor_type}'"):
            self._sensor_id = sensor_id
            self._sensor_type = sensor_type
            self._config = dict(config)
            self._breaker = HardwareCircuitBreaker(
                getattr(self, "adapter_name", type(self).__name__), config
            )

    async def close(self) -> None:
        """Release resources (no-op for psutil — marks as disconnected)."""
        async with self._closing():
            pass

    async def health_check(self) -> bool:
        """Return ``True`` if psutil is importable and adapter is connected."""
        return self._connected

    # ── Read dispatcher ───────────────────────────────────────────────────────

    async def read(self, sensor_id: str) -> SensorReading:
        """Sample the configured sensor and return a normalised reading."""
        async with self._breaker:
            t = self._sensor_type
            if t == "battery_drain_rate":
                result = await self._battery_drain_rate_async(sensor_id)
            elif t == "cpu_temp":
                result = await self._cpu_temp_async(sensor_id)
            elif t == "sleep_blocking_process":
                result = await self._sleep_blocking_async(sensor_id)
            else:
                try:
                    result = await asyncio.to_thread(self._read_sync, sensor_id)
                except (AdapterReadError, AdapterConnectionError):
                    raise
                except Exception as exc:
                    raise AdapterReadError(
                        f"PsutilAdapter: unexpected error reading '{self._sensor_type}': {exc}"
                    ) from exc
            if not isinstance(result.metadata, dict):
                result.metadata = {}
            result.metadata.setdefault("source", "psutil")
            return result

    def _read_sync(self, sensor_id: str) -> SensorReading:
        t = self._sensor_type
        if t == "cpu_percent":
            return self._cpu_percent(sensor_id)
        if t == "memory_percent":
            return self._memory_percent(sensor_id)
        if t == "memory_used_mb":
            return self._memory_used_mb(sensor_id)
        if t == "battery_percent":
            return self._battery_percent(sensor_id)
        if t == "battery_time_remaining":
            return self._battery_time_remaining(sensor_id)
        if t == "disk_percent":
            return self._disk_percent(sensor_id)
        if t == "disk_write_mb":
            return self._disk_io(sensor_id, "write_mb")
        if t == "disk_read_mb":
            return self._disk_io(sensor_id, "read_mb")
        if t == "disk_write_count":
            return self._disk_io(sensor_id, "write_count")
        if t == "disk_read_count":
            return self._disk_io(sensor_id, "read_count")
        if t == "net_bytes_sent_mb":
            return self._net(sensor_id, "sent")
        if t == "net_bytes_recv_mb":
            return self._net(sensor_id, "recv")
        if t == "net_listening_sockets":
            return self._net_connections_reading(sensor_id, "LISTEN")
        if t == "net_established_connections":
            return self._net_connections_reading(sensor_id, "ESTABLISHED")
        if t == "active_terminal_users":
            return self._active_terminal_users(sensor_id)
        raise AdapterReadError(f"Unknown sensor type: {t}")

    # ── System resources ──────────────────────────────────────────────────────

    def _cpu_percent(self, sensor_id: str) -> SensorReading:
        value = psutil.cpu_percent(interval=0.1)
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="cpu_percent",
            value=float(value),
            unit="percent",
            timestamp=now_ms(),
            quality=1.0,
        )

    def _memory_percent(self, sensor_id: str) -> SensorReading:
        value = psutil.virtual_memory().percent
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="memory_percent",
            value=float(value),
            unit="percent",
            timestamp=now_ms(),
            quality=1.0,
        )

    def _memory_used_mb(self, sensor_id: str) -> SensorReading:
        value = psutil.virtual_memory().used / 1_048_576
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="memory_used_mb",
            value=round(value, 2),
            unit="megabytes",
            timestamp=now_ms(),
            quality=1.0,
        )

    def _battery_percent(self, sensor_id: str) -> SensorReading:
        battery = psutil.sensors_battery()
        if battery is None:
            return SensorReading(
                producer_time=producer_time_for("psutil", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type="battery_percent",
                value=0.0,
                unit="percent",
                timestamp=now_ms(),
                quality=0.0,
                metadata={"unavailable": True, "reason": "no battery detected"},
            )
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="battery_percent",
            value=float(battery.percent),
            unit="percent",
            timestamp=now_ms(),
            quality=1.0,
        )

    def _battery_time_remaining(self, sensor_id: str) -> SensorReading:
        battery = psutil.sensors_battery()
        if battery is None:
            return SensorReading(
                producer_time=producer_time_for("psutil", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type="battery_time_remaining",
                value=0.0,
                unit="minutes",
                timestamp=now_ms(),
                quality=0.0,
                metadata={"unavailable": True, "reason": "no battery detected"},
            )
        secsleft = battery.secsleft
        # POWER_TIME_UNLIMITED (-2) or POWER_TIME_UNKNOWN (-1) or charging
        if battery.power_plugged or secsleft < 0:
            return SensorReading(
                producer_time=producer_time_for("psutil", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type="battery_time_remaining",
                value=-1.0,
                unit="minutes",
                timestamp=now_ms(),
                quality=1.0,
                metadata={"power_plugged": battery.power_plugged},
            )
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="battery_time_remaining",
            value=round(secsleft / 60.0, 2),
            unit="minutes",
            timestamp=now_ms(),
            quality=1.0,
        )

    # ── CPU Temperature ───────────────────────────────────────────────────────

    async def _cpu_temp_async(self, sensor_id: str) -> SensorReading:
        system = platform.system()

        # (i) psutil.sensors_temperatures — Linux / WSL
        sensors_temperatures = getattr(psutil, "sensors_temperatures", None)
        if sensors_temperatures is not None:
            temps = await asyncio.to_thread(sensors_temperatures)
            for key in ("coretemp", "k10temp", "cpu_thermal", "acpitz"):
                if key in temps and temps[key]:
                    readings = temps[key]
                    avg = sum(r.current for r in readings) / len(readings)
                    return SensorReading(
                        producer_time=producer_time_for("psutil", READ_CLOCK),
                        sensor_id=sensor_id,
                        sensor_type="cpu_temp",
                        value=round(avg, 2),
                        unit="celsius",
                        timestamp=now_ms(),
                        quality=1.0,
                        metadata={"source": key, "core_count": len(readings)},
                    )

        # (ii) osx-cpu-temp subprocess — macOS only
        if system == "Darwin" and shutil.which("osx-cpu-temp"):
            temp = await self._read_osx_cpu_temp()
            if temp is not None:
                return SensorReading(
                    producer_time=producer_time_for("psutil", READ_CLOCK),
                    sensor_id=sensor_id,
                    sensor_type="cpu_temp",
                    value=temp,
                    unit="celsius",
                    timestamp=now_ms(),
                    quality=0.8,
                    metadata={
                        "source": "osx-cpu-temp",
                        "install": "brew install osx-cpu-temp",
                    },
                )

        # (iii) Not available
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="cpu_temp",
            value=0.0,
            unit="celsius",
            timestamp=now_ms(),
            quality=0.0,
            metadata={
                "unavailable": True,
                "reason": "no thermal sensors accessible",
            },
        )

    async def _read_osx_cpu_temp(self) -> float | None:
        try:
            proc = await asyncio.create_subprocess_exec(
                "osx-cpu-temp",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=3.0)
            stdout = stdout_bytes.decode()
            match = re.search(r"([\d.]+)\s*°?C", stdout)
            if match:
                return float(match.group(1))
        except (FileNotFoundError, asyncio.TimeoutError, OSError, ValueError):
            pass
        return None

    # ── Storage ───────────────────────────────────────────────────────────────

    def _disk_percent(self, sensor_id: str) -> SensorReading:
        value = psutil.disk_usage("/").percent
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="disk_percent",
            value=float(value),
            unit="percent",
            timestamp=now_ms(),
            quality=1.0,
        )

    def _disk_io(self, sensor_id: str, metric: str) -> SensorReading:
        counters = psutil.disk_io_counters()
        if counters is None:
            return SensorReading(
                producer_time=producer_time_for("psutil", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type=f"disk_{metric}",
                value=0.0,
                unit="megabytes" if metric.endswith("_mb") else "count",
                timestamp=now_ms(),
                quality=0.0,
                metadata={**_DISK_IO_META, "unavailable": True},
            )
        if metric == "write_mb":
            value = counters.write_bytes / 1_048_576
            unit = "megabytes"
            sensor_type = "disk_write_mb"
        elif metric == "read_mb":
            value = counters.read_bytes / 1_048_576
            unit = "megabytes"
            sensor_type = "disk_read_mb"
        elif metric == "write_count":
            value = float(counters.write_count)
            unit = "count"
            sensor_type = "disk_write_count"
        else:  # read_count
            value = float(counters.read_count)
            unit = "count"
            sensor_type = "disk_read_count"
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type=sensor_type,
            value=round(value, 2),
            unit=unit,
            timestamp=now_ms(),
            quality=1.0,
            metadata=dict(_DISK_IO_META),
        )

    # ── Network ───────────────────────────────────────────────────────────────

    def _net(self, sensor_id: str, direction: str) -> SensorReading:
        counters = psutil.net_io_counters()
        if direction == "sent":
            value = counters.bytes_sent / 1_048_576
            sensor_type = "net_bytes_sent_mb"
        else:
            value = counters.bytes_recv / 1_048_576
            sensor_type = "net_bytes_recv_mb"
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type=sensor_type,
            value=round(value, 2),
            unit="megabytes",
            timestamp=now_ms(),
            quality=1.0,
        )

    def _permission_degraded_reading(
        self, sensor_id: str, sensor_type: str, exc: Exception
    ) -> SensorReading:
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type=sensor_type,
            value=0.0,
            unit="count",
            timestamp=now_ms(),
            quality=0.3,
            metadata={
                "source": "psutil",
                "coverage": "partial",
                "permission_denied": True,
                "note": "Run with elevated permissions for full socket visibility",
                "error": str(exc),
            },
        )

    @staticmethod
    def _extract_port(addr: object) -> int | None:
        if hasattr(addr, "port"):
            try:
                return int(getattr(addr, "port"))
            except (TypeError, ValueError):
                return None
        if isinstance(addr, tuple) and len(addr) >= 2:
            try:
                return int(addr[1])
            except (TypeError, ValueError):
                return None
        return None

    def _net_connections_reading(self, sensor_id: str, status: str) -> SensorReading:
        sensor_type = (
            "net_listening_sockets"
            if status == "LISTEN"
            else "net_established_connections"
        )
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError) as exc:
            return self._permission_degraded_reading(sensor_id, sensor_type, exc)

        filtered = [c for c in connections if getattr(c, "status", "") == status]
        ports: list[int] = []
        pids: list[int] = []
        for conn in filtered:
            port = self._extract_port(getattr(conn, "laddr", None))
            if port is not None:
                ports.append(port)
            pid = getattr(conn, "pid", None)
            if isinstance(pid, int):
                pids.append(pid)

        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type=sensor_type,
            value=float(len(filtered)),
            unit="count",
            timestamp=now_ms(),
            quality=1.0,
            metadata={
                "source": "psutil",
                "coverage": "full",
                "status_filter": status,
                "total_inet_connections": len(connections),
                "listener_ports" if status == "LISTEN" else "local_ports": sorted(
                    set(ports)
                ),
                "sample_pids": sorted(set(pids))[:10],
            },
        )

    def _active_terminal_users(self, sensor_id: str) -> SensorReading:
        sensor_type = "active_terminal_users"
        try:
            users = psutil.users()
        except (psutil.AccessDenied, PermissionError, OSError) as exc:
            return self._permission_degraded_reading(sensor_id, sensor_type, exc)

        sessions: list[dict] = []
        for user in users:
            sessions.append(
                {
                    "name": str(getattr(user, "name", "")),
                    "terminal": str(getattr(user, "terminal", "")),
                    "host": str(getattr(user, "host", "")),
                }
            )

        usernames = [s["name"] for s in sessions if s["name"]]
        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type=sensor_type,
            value=float(len(sessions)),
            unit="count",
            timestamp=now_ms(),
            quality=1.0,
            metadata={
                "source": "psutil",
                "coverage": "full",
                "sessions": sessions,
                "usernames": usernames,
            },
        )

    # ── Battery drain rate (calculated, async) ────────────────────────────────

    async def _battery_drain_rate_async(self, sensor_id: str) -> SensorReading:
        """Compute % drain per hour using StateStore history."""
        _zero = SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="battery_drain_rate",
            value=0.0,
            unit="percent_per_hour",
            timestamp=now_ms(),
            quality=0.0,
        )

        if self._state_store is None:
            return _zero

        # Current battery reading (non-blocking via executor)
        battery = await asyncio.to_thread(psutil.sensors_battery)
        if battery is None:
            return _zero

        now = now_ms()
        current_pct = float(battery.percent)

        # Fetch previous battery_percent readings from configured source sensor.
        source_sensor_id = str(
            self._config.get("battery_source_sensor_id", "battery_percent")
        ).strip()
        if not source_sensor_id:
            source_sensor_id = "battery_percent"
        history = await self._state_store.get_history(source_sensor_id, limit=2)
        battery_history = [r for r in history if r.sensor_type == "battery_percent"]

        if not battery_history:
            return _zero

        last = battery_history[0]
        elapsed_hours = (now - last.timestamp) / 3_600_000

        if elapsed_hours < 0.5:
            return SensorReading(
                producer_time=producer_time_for("psutil", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type="battery_drain_rate",
                value=0.0,
                unit="percent_per_hour",
                timestamp=now,
                quality=0.0,
                metadata={"reason": "elapsed_time_too_short"},
            )

        drain_rate = (last.value - current_pct) / elapsed_hours

        if drain_rate <= 0:
            return SensorReading(
                producer_time=producer_time_for("psutil", READ_CLOCK),
                sensor_id=sensor_id,
                sensor_type="battery_drain_rate",
                value=0.0,
                unit="percent_per_hour",
                timestamp=now,
                quality=0.0,
                metadata={"reason": "charging_or_no_change"},
            )

        sleep_suspected = elapsed_hours > 0.33 and len(history) < 2

        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="battery_drain_rate",
            value=round(drain_rate, 3),
            unit="percent_per_hour",
            timestamp=now,
            quality=1.0,
            metadata={"sleep_suspected": sleep_suspected},
        )

    # ── Sleep process detection ───────────────────────────────────────────────

    async def _sleep_blocking_async(self, sensor_id: str) -> SensorReading:
        system = platform.system()
        processes: list[dict] = []
        quality = 0.0

        if system == "Darwin":
            processes, quality = await self._pmset_assertions_async()
        elif system == "Linux":
            processes, quality = await self._logind_inhibitors_async()

        return SensorReading(
            producer_time=producer_time_for("psutil", READ_CLOCK),
            sensor_id=sensor_id,
            sensor_type="sleep_blocking_process",
            value=float(len(processes)),
            unit="count",
            timestamp=now_ms(),
            quality=quality,
            metadata={
                "processes": processes,
                "recommended_process": next((p for p in processes if "pid" in p), None),
            },
        )

    async def _pmset_assertions_async(self) -> tuple[list[dict], float]:
        """Parse ``pmset -g assertions`` on macOS."""
        if not shutil.which("pmset"):
            return [], 0.0

        try:
            proc = await asyncio.create_subprocess_exec(
                "pmset",
                "-g",
                "assertions",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=3.0)
            stdout = stdout_bytes.decode()
        except (FileNotFoundError, asyncio.TimeoutError, OSError):
            return [], 0.0

        processes: list[dict] = []
        assertion_types = ("PreventUserIdleSystemSleep", "PreventSystemSleep")

        for line in stdout.splitlines():
            for assertion in assertion_types:
                if assertion not in line:
                    continue
                # Lines look like:
                #   pid 1234(Zoom): [assertion type] named "..." 00:00:00
                pid_match = re.search(r"pid\s+(\d+)\(([^)]+)\)", line)
                if pid_match:
                    pid, name = int(pid_match.group(1)), pid_match.group(2)
                    processes.append(
                        await asyncio.to_thread(_blocker, pid, name, assertion)
                    )

        return processes, 1.0

    async def _logind_inhibitors_async(self) -> tuple[list[dict], float]:
        """Ask logind which processes block sleep, on Linux."""
        if not shutil.which(_LIST_INHIBITORS[0]):
            return [], 0.0

        try:
            proc = await asyncio.create_subprocess_exec(
                *_LIST_INHIBITORS,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=3.0)
            processes = await asyncio.to_thread(_sleep_blockers, stdout_bytes.decode())
        except (asyncio.TimeoutError, OSError, ValueError):
            return [], 0.0

        return processes, 1.0
