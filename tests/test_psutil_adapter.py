# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import json
import shutil
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import psutil
import pytest

from ori.hal.base import AdapterConnectionError, AdapterReadError, CircuitState
from ori.hal.psutil_adapter import PsutilAdapter, _may_end, _process_name
from ori.network.events import SensorReading

# ─── Skip markers ─────────────────────────────────────────────────────────────

skip_if_no_battery = pytest.mark.skipif(
    psutil.sensors_battery() is None,
    reason="No battery detected",
)

skip_if_no_thermal = pytest.mark.skipif(
    not (
        (
            hasattr(psutil, "sensors_temperatures")
            and any(
                k in psutil.sensors_temperatures()
                for k in ("coretemp", "k10temp", "cpu_thermal", "acpitz")
            )
        )
        or shutil.which("osx-cpu-temp") is not None
    ),
    reason="No thermal sensors available",
)


# ─── Helpers ──────────────────────────────────────────────────────────────────


def _ms() -> int:
    return int(time.time() * 1000)


async def _make_adapter(
    sensor_type: str,
    state_store=None,
    *,
    extra_config: dict | None = None,
) -> PsutilAdapter:
    adapter = PsutilAdapter(state_store=state_store)
    cfg = {"sensor_id": sensor_type, "sensor_type": sensor_type}
    if isinstance(extra_config, dict):
        cfg.update(extra_config)
    await adapter.connect(cfg)
    return adapter


def _assert_reading(
    reading: SensorReading,
    sensor_id: str,
    sensor_type: str,
    unit: str,
    *,
    value_min: float | None = None,
    value_max: float | None = None,
    quality_min: float = 0.0,
) -> None:
    assert isinstance(reading, SensorReading)
    assert reading.sensor_id == sensor_id
    assert reading.sensor_type == sensor_type
    assert reading.unit == unit
    assert reading.timestamp > 0
    assert 0.0 <= reading.quality <= 1.0
    assert reading.quality >= quality_min
    if value_min is not None:
        assert reading.value >= value_min
    if value_max is not None:
        assert reading.value <= value_max


# ─── connect() validation ─────────────────────────────────────────────────────


class TestConnect:
    async def test_unsupported_sensor_type_raises(self):
        adapter = PsutilAdapter()
        with pytest.raises(AdapterConnectionError, match="unsupported sensor_type"):
            await adapter.connect({"sensor_id": "x", "sensor_type": "flux_capacitor"})

    async def test_connect_marks_connected(self):
        adapter = PsutilAdapter()
        assert adapter.is_connected is False
        await adapter.connect({"sensor_id": "cpu", "sensor_type": "cpu_percent"})
        assert adapter.is_connected is True

    async def test_close_marks_disconnected(self):
        adapter = await _make_adapter("cpu_percent")
        await adapter.close()
        assert adapter.is_connected is False

    async def test_adapter_name(self):
        assert PsutilAdapter().adapter_name == "PsutilAdapter"

    async def test_health_check_after_connect(self):
        adapter = await _make_adapter("cpu_percent")
        assert await adapter.health_check() is True

    async def test_health_check_after_close(self):
        adapter = await _make_adapter("cpu_percent")
        await adapter.close()
        assert await adapter.health_check() is False


# ─── System resources ─────────────────────────────────────────────────────────


class TestSystemResources:
    async def test_cpu_percent_sets_non_empty_source_metadata(self):
        adapter = await _make_adapter("cpu_percent")
        r = await adapter.read("cpu_percent")
        assert isinstance(r.metadata.get("source"), str)
        assert r.metadata["source"].strip() != ""

    async def test_cpu_percent(self):
        adapter = await _make_adapter("cpu_percent")
        r = await adapter.read("cpu_percent")
        _assert_reading(
            r,
            "cpu_percent",
            "cpu_percent",
            "percent",
            value_min=0.0,
            value_max=100.0,
            quality_min=1.0,
        )

    async def test_memory_percent(self):
        adapter = await _make_adapter("memory_percent")
        r = await adapter.read("memory_percent")
        _assert_reading(
            r,
            "memory_percent",
            "memory_percent",
            "percent",
            value_min=0.0,
            value_max=100.0,
            quality_min=1.0,
        )

    async def test_memory_used_mb(self):
        adapter = await _make_adapter("memory_used_mb")
        r = await adapter.read("memory_used_mb")
        _assert_reading(
            r,
            "memory_used_mb",
            "memory_used_mb",
            "megabytes",
            value_min=0.0,
            quality_min=1.0,
        )

    @skip_if_no_battery
    async def test_battery_percent_with_battery(self):
        adapter = await _make_adapter("battery_percent")
        r = await adapter.read("battery_percent")
        _assert_reading(
            r,
            "battery_percent",
            "battery_percent",
            "percent",
            value_min=0.0,
            value_max=100.0,
            quality_min=1.0,
        )

    async def test_battery_percent_no_battery(self):
        adapter = await _make_adapter("battery_percent")
        with patch("psutil.sensors_battery", return_value=None):
            r = await adapter.read("battery_percent")
        assert r.quality == 0.0
        assert r.metadata.get("unavailable") is True

    @skip_if_no_battery
    async def test_battery_time_remaining_plugged(self):
        adapter = await _make_adapter("battery_time_remaining")
        r = await adapter.read("battery_time_remaining")
        # On this machine it's plugged in — expect -1.0
        battery = psutil.sensors_battery()
        if battery and battery.power_plugged:
            assert r.value == -1.0

    async def test_battery_time_remaining_no_battery(self):
        adapter = await _make_adapter("battery_time_remaining")
        with patch("psutil.sensors_battery", return_value=None):
            r = await adapter.read("battery_time_remaining")
        assert r.quality == 0.0
        assert r.metadata.get("unavailable") is True

    async def test_battery_time_remaining_discharging(self):
        fake_battery = MagicMock()
        fake_battery.percent = 80.0
        fake_battery.power_plugged = False
        fake_battery.secsleft = 3600  # 60 minutes
        adapter = await _make_adapter("battery_time_remaining")
        with patch("psutil.sensors_battery", return_value=fake_battery):
            r = await adapter.read("battery_time_remaining")
        assert r.value == pytest.approx(60.0)
        assert r.unit == "minutes"
        assert r.quality == 1.0


# ─── CPU Temperature ──────────────────────────────────────────────────────────


class TestCpuTemp:
    @skip_if_no_thermal
    async def test_cpu_temp_returns_celsius(self):
        adapter = await _make_adapter("cpu_temp")
        r = await adapter.read("cpu_temp")
        _assert_reading(
            r, "cpu_temp", "cpu_temp", "celsius", value_min=0.0, quality_min=0.8
        )

    async def test_cpu_temp_unavailable_returns_zero_quality(self):
        adapter = await _make_adapter("cpu_temp")
        with (
            patch("psutil.sensors_temperatures", return_value={}, create=True),
            patch("shutil.which", return_value=None),
        ):
            r = await adapter.read("cpu_temp")
        assert r.quality == 0.0
        assert r.value == 0.0
        assert r.metadata.get("unavailable") is True

    async def test_cpu_temp_osx_cpu_temp_parsed(self):
        adapter = await _make_adapter("cpu_temp")
        fake_proc = MagicMock()
        fake_proc.communicate = AsyncMock(return_value=(b"58.2\xc2\xb0C\n", b""))
        with (
            patch("platform.system", return_value="Darwin"),
            patch("psutil.sensors_temperatures", return_value={}, create=True),
            patch("shutil.which", return_value="/usr/local/bin/osx-cpu-temp"),
            patch("asyncio.create_subprocess_exec", return_value=fake_proc),
        ):
            r = await adapter.read("cpu_temp")
        assert r.value == pytest.approx(58.2)
        assert r.quality == pytest.approx(0.8)
        assert r.metadata["source"] == "osx-cpu-temp"

    async def test_cpu_temp_linux_coretemp(self):
        fake_entry = MagicMock()
        fake_entry.current = 55.0
        fake_temps = {"coretemp": [fake_entry, fake_entry]}
        adapter = await _make_adapter("cpu_temp")
        with (
            patch("platform.system", return_value="Linux"),
            # create=True: psutil.sensors_temperatures doesn't exist on macOS
            patch("psutil.sensors_temperatures", return_value=fake_temps, create=True),
            patch(
                "ori.hal.psutil_adapter.psutil.sensors_temperatures",
                return_value=fake_temps,
                create=True,
            ),
        ):
            r = await adapter.read("cpu_temp")
        assert r.value == pytest.approx(55.0)
        assert r.quality == 1.0
        assert r.metadata["source"] == "coretemp"


# ─── Storage ──────────────────────────────────────────────────────────────────


class TestStorage:
    async def test_disk_percent(self):
        adapter = await _make_adapter("disk_percent")
        r = await adapter.read("disk_percent")
        _assert_reading(
            r,
            "disk_percent",
            "disk_percent",
            "percent",
            value_min=0.0,
            value_max=100.0,
            quality_min=1.0,
        )

    async def test_disk_write_mb(self):
        adapter = await _make_adapter("disk_write_mb")
        r = await adapter.read("disk_write_mb")
        _assert_reading(
            r,
            "disk_write_mb",
            "disk_write_mb",
            "megabytes",
            value_min=0.0,
            quality_min=1.0,
        )
        assert "cumulative since boot" in r.metadata.get("note", "")

    async def test_disk_read_mb(self):
        adapter = await _make_adapter("disk_read_mb")
        r = await adapter.read("disk_read_mb")
        _assert_reading(
            r,
            "disk_read_mb",
            "disk_read_mb",
            "megabytes",
            value_min=0.0,
            quality_min=1.0,
        )

    async def test_disk_write_count(self):
        adapter = await _make_adapter("disk_write_count")
        r = await adapter.read("disk_write_count")
        _assert_reading(
            r,
            "disk_write_count",
            "disk_write_count",
            "count",
            value_min=0.0,
            quality_min=1.0,
        )

    async def test_disk_read_count(self):
        adapter = await _make_adapter("disk_read_count")
        r = await adapter.read("disk_read_count")
        _assert_reading(
            r,
            "disk_read_count",
            "disk_read_count",
            "count",
            value_min=0.0,
            quality_min=1.0,
        )

    async def test_disk_io_none_returns_zero_quality(self):
        adapter = await _make_adapter("disk_write_mb")
        with patch("psutil.disk_io_counters", return_value=None):
            r = await adapter.read("disk_write_mb")
        assert r.quality == 0.0
        assert r.value == 0.0
        assert r.metadata.get("unavailable") is True


# ─── Network ──────────────────────────────────────────────────────────────────


class TestNetwork:
    async def test_net_bytes_sent(self):
        adapter = await _make_adapter("net_bytes_sent_mb")
        r = await adapter.read("net_bytes_sent_mb")
        _assert_reading(
            r,
            "net_bytes_sent_mb",
            "net_bytes_sent_mb",
            "megabytes",
            value_min=0.0,
            quality_min=1.0,
        )

    async def test_net_bytes_recv(self):
        adapter = await _make_adapter("net_bytes_recv_mb")
        r = await adapter.read("net_bytes_recv_mb")
        _assert_reading(
            r,
            "net_bytes_recv_mb",
            "net_bytes_recv_mb",
            "megabytes",
            value_min=0.0,
            quality_min=1.0,
        )

    async def test_net_listening_sockets_counts_listen_only(self):
        connections = [
            SimpleNamespace(status="LISTEN", laddr=("127.0.0.1", 5432), pid=111),
            SimpleNamespace(status="ESTABLISHED", laddr=("10.0.0.2", 443), pid=222),
            SimpleNamespace(status="LISTEN", laddr=("127.0.0.1", 8080), pid=333),
        ]
        adapter = await _make_adapter("net_listening_sockets")
        with patch("psutil.net_connections", return_value=connections):
            r = await adapter.read("net_listening_sockets")
        _assert_reading(
            r,
            "net_listening_sockets",
            "net_listening_sockets",
            "count",
            value_min=0.0,
            quality_min=1.0,
        )
        assert r.value == 2.0
        assert r.metadata["listener_ports"] == [5432, 8080]
        assert r.metadata["sample_pids"] == [111, 333]
        assert r.metadata["coverage"] == "full"

    async def test_net_established_connections_counts_established_only(self):
        connections = [
            SimpleNamespace(status="LISTEN", laddr=("127.0.0.1", 5432), pid=111),
            SimpleNamespace(status="ESTABLISHED", laddr=("10.0.0.2", 443), pid=222),
            SimpleNamespace(status="ESTABLISHED", laddr=("10.0.0.2", 8443), pid=444),
        ]
        adapter = await _make_adapter("net_established_connections")
        with patch("psutil.net_connections", return_value=connections):
            r = await adapter.read("net_established_connections")
        _assert_reading(
            r,
            "net_established_connections",
            "net_established_connections",
            "count",
            value_min=0.0,
            quality_min=1.0,
        )
        assert r.value == 2.0
        assert r.metadata["local_ports"] == [443, 8443]
        assert r.metadata["sample_pids"] == [222, 444]
        assert r.metadata["coverage"] == "full"

    async def test_active_terminal_users_counts_sessions(self):
        sessions = [
            SimpleNamespace(name="admin", terminal="ttys000", host="localhost"),
            SimpleNamespace(name="deploy", terminal="ttys001", host="localhost"),
        ]
        adapter = await _make_adapter("active_terminal_users")
        with patch("psutil.users", return_value=sessions):
            r = await adapter.read("active_terminal_users")
        _assert_reading(
            r,
            "active_terminal_users",
            "active_terminal_users",
            "count",
            value_min=0.0,
            quality_min=1.0,
        )
        assert r.value == 2.0
        assert r.metadata["usernames"] == ["admin", "deploy"]
        assert len(r.metadata["sessions"]) == 2

    async def test_net_connections_access_denied_returns_low_quality_reading(self):
        adapter = await _make_adapter("net_listening_sockets")
        with patch(
            "psutil.net_connections",
            side_effect=psutil.AccessDenied(pid=100, name="netstat"),
        ):
            r = await adapter.read("net_listening_sockets")
        assert r.sensor_type == "net_listening_sockets"
        assert r.value == 0.0
        assert r.quality == pytest.approx(0.3)
        assert r.metadata["coverage"] == "partial"
        assert r.metadata["permission_denied"] is True
        assert "elevated permissions" in r.metadata["note"]

    async def test_cyber_sensor_failures_trip_circuit_breaker(self):
        adapter = await _make_adapter("net_established_connections")
        with patch(
            "psutil.net_connections",
            side_effect=RuntimeError("boom"),
        ):
            with pytest.raises(AdapterReadError):
                await adapter.read("net_established_connections")
            with pytest.raises(AdapterReadError):
                await adapter.read("net_established_connections")
            with pytest.raises(AdapterReadError):
                await adapter.read("net_established_connections")
            with pytest.raises(AdapterReadError):
                await adapter.read("net_established_connections")
            with pytest.raises(AdapterReadError):
                await adapter.read("net_established_connections")
        assert adapter._breaker.state == CircuitState.OPEN
        assert adapter._breaker.failure_count >= adapter._breaker.failure_threshold


# ─── Battery drain rate ───────────────────────────────────────────────────────


class TestBatteryDrainRate:
    async def test_no_state_store_returns_zero_quality(self):
        adapter = await _make_adapter("battery_drain_rate", state_store=None)
        r = await adapter.read("battery_drain_rate")
        assert r.quality == 0.0
        assert r.value == 0.0

    async def test_no_battery_returns_zero_quality(self):
        adapter = await _make_adapter("battery_drain_rate", state_store=MagicMock())
        with patch("psutil.sensors_battery", return_value=None):
            r = await adapter.read("battery_drain_rate")
        assert r.quality == 0.0

    async def test_no_history_returns_zero_quality(self):
        store = MagicMock()
        store.get_history = AsyncMock(return_value=[])
        adapter = await _make_adapter("battery_drain_rate", state_store=store)
        r = await adapter.read("battery_drain_rate")
        assert r.quality == 0.0

    async def test_uses_configured_battery_source_sensor_id(self):
        store = MagicMock()
        store.get_history = AsyncMock(return_value=[])
        adapter = await _make_adapter(
            "battery_drain_rate",
            state_store=store,
            extra_config={"battery_source_sensor_id": "battery-main"},
        )
        with patch(
            "psutil.sensors_battery",
            return_value=SimpleNamespace(percent=80.0, power_plugged=False),
        ):
            _ = await adapter.read("battery_drain_rate")
        store.get_history.assert_awaited_once_with("battery-main", limit=2)

    async def test_elapsed_too_short_returns_zero_quality(self):
        now = _ms()
        store = MagicMock()
        store.get_history = AsyncMock(
            return_value=[
                SensorReading(
                    sensor_id="battery_drain_rate",
                    sensor_type="battery_percent",
                    value=90.0,
                    unit="percent",
                    timestamp=now - 10 * 60 * 1000,  # 10 minutes ago
                    quality=1.0,
                )
            ]
        )
        fake_battery = MagicMock()
        fake_battery.percent = 88.0
        adapter = await _make_adapter("battery_drain_rate", state_store=store)
        with patch("psutil.sensors_battery", return_value=fake_battery):
            r = await adapter.read("battery_drain_rate")
        assert r.quality == 0.0
        assert r.metadata.get("reason") == "elapsed_time_too_short"

    async def test_charging_returns_zero_quality(self):
        now = _ms()
        store = MagicMock()
        store.get_history = AsyncMock(
            return_value=[
                SensorReading(
                    sensor_id="battery_drain_rate",
                    sensor_type="battery_percent",
                    value=80.0,
                    unit="percent",
                    timestamp=now - 3_600_000,  # 1 hour ago
                    quality=1.0,
                )
            ]
        )
        fake_battery = MagicMock()
        fake_battery.percent = 90.0  # went UP — charging
        adapter = await _make_adapter("battery_drain_rate", state_store=store)
        with patch("psutil.sensors_battery", return_value=fake_battery):
            r = await adapter.read("battery_drain_rate")
        assert r.quality == 0.0
        assert r.metadata.get("reason") == "charging_or_no_change"

    async def test_drain_rate_computed_correctly(self):
        now = _ms()
        one_hour_ago = now - 3_600_000
        store = MagicMock()
        store.get_history = AsyncMock(
            return_value=[
                SensorReading(
                    sensor_id="battery_drain_rate",
                    sensor_type="battery_percent",
                    value=80.0,
                    unit="percent",
                    timestamp=one_hour_ago,
                    quality=1.0,
                )
            ]
        )
        fake_battery = MagicMock()
        fake_battery.percent = 70.0  # dropped 10% in ~1 hour
        adapter = await _make_adapter("battery_drain_rate", state_store=store)
        with patch("psutil.sensors_battery", return_value=fake_battery):
            r = await adapter.read("battery_drain_rate")
        assert r.quality == 1.0
        assert r.unit == "percent_per_hour"
        # 10% drop in 1 hour → ~10%/hr (allow small float drift)
        assert r.value == pytest.approx(10.0, abs=0.1)

    async def test_sleep_suspected_flag(self):
        now = _ms()
        # 30 minutes ago with only 1 history entry → sleep suspected
        store = MagicMock()
        store.get_history = AsyncMock(
            return_value=[
                SensorReading(
                    sensor_id="battery_drain_rate",
                    sensor_type="battery_percent",
                    value=80.0,
                    unit="percent",
                    timestamp=now - 35 * 60 * 1000,  # 35 minutes ago
                    quality=1.0,
                )
            ]
        )
        fake_battery = MagicMock()
        fake_battery.percent = 74.0
        adapter = await _make_adapter("battery_drain_rate", state_store=store)
        with patch("psutil.sensors_battery", return_value=fake_battery):
            r = await adapter.read("battery_drain_rate")
        assert r.quality == 1.0
        assert r.metadata.get("sleep_suspected") is True


# ─── Sleep process detection ──────────────────────────────────────────────────


def _owned_by(uids: dict[int, object]):  # type: ignore[no-untyped-def]
    """`psutil.Process` on a host whose processes have *uids*, one for each pid:
    a uid, a (real, effective, saved) triple, or the error reading them raises."""

    def process(pid: int) -> SimpleNamespace:
        owner = uids.get(pid, psutil.NoSuchProcess(pid))

        def read() -> tuple[int, ...]:
            if isinstance(owner, Exception):
                raise owner
            return owner if isinstance(owner, tuple) else (owner,) * 3  # type: ignore[return-value]

        return SimpleNamespace(uids=read, name=lambda: f"p{pid}")

    return patch("psutil.Process", process)


class TestSleepBlockingProcess:
    async def test_returns_sensor_reading(self):
        adapter = await _make_adapter("sleep_blocking_process")
        r = await adapter.read("sleep_blocking_process")
        assert isinstance(r, SensorReading)
        assert r.unit == "count"
        assert r.value >= 0.0
        assert isinstance(r.metadata.get("processes"), list)

    async def test_macos_pmset_parsed(self):
        pmset_output = (
            "Assertion status system-wide:\n"
            "   PreventUserIdleSystemSleep  1\n"
            "Listed by owning process:\n"
            "   pid 1234(Zoom): [PreventUserIdleSystemSleep] named "
            '"Zoom video call" 00:01:23\n'
            "   pid 5678(Slack): [PreventSystemSleep] named "
            '"Slack notification" 00:00:05\n'
        )
        fake_proc = MagicMock()
        fake_proc.communicate = AsyncMock(return_value=(pmset_output.encode(), b""))

        adapter = await _make_adapter("sleep_blocking_process")
        with (
            patch("platform.system", return_value="Darwin"),
            patch("shutil.which", return_value="/usr/bin/pmset"),
            patch("asyncio.create_subprocess_exec", return_value=fake_proc),
            patch("os.geteuid", return_value=501),
            _owned_by({1234: 0, 5678: 501}),
        ):
            r = await adapter.read("sleep_blocking_process")

        assert r.value == 2.0
        slack = {"pid": 5678, "name": "Slack", "assertion": "PreventSystemSleep"}
        assert r.metadata["processes"] == [
            {"name": "Zoom", "assertion": "PreventUserIdleSystemSleep"},
            slack,
        ]
        assert r.metadata["recommended_process"] == slack
        assert r.quality == 1.0

    async def _linux_read(
        self, reply: bytes, *, own: int = 1000, uids: dict[int, object] | None = None
    ) -> SensorReading:
        fake_proc = MagicMock()
        fake_proc.communicate = AsyncMock(return_value=(reply, b""))
        adapter = await _make_adapter("sleep_blocking_process")
        names = {4321: "firefox", 8765: "spotify"}

        with (
            patch("platform.system", return_value="Linux"),
            patch("shutil.which", return_value="/usr/bin/busctl"),
            patch("asyncio.create_subprocess_exec", return_value=fake_proc),
            patch(
                "ori.hal.psutil_adapter._process_name", lambda pid: names.get(pid, "")
            ),
            patch("os.geteuid", return_value=own),
            _owned_by({4321: 1000, 8765: 1000} if uids is None else uids),
        ):
            return await adapter.read("sleep_blocking_process")

    @staticmethod
    def _logind(*inhibitors: list[object]) -> bytes:
        return json.dumps({"type": "a(ssssuu)", "data": [list(inhibitors)]}).encode()

    async def test_linux_counts_only_locks_that_hold_sleep_off(self):
        r = await self._linux_read(
            self._logind(
                ["sleep:idle", "Firefox", "video", "block", 1000, 4321],
                ["idle", "Spotify", "audio", "block-weak", 1000, 8765],
                ["idle", "Spotify", "a second lock", "block", 1000, 8765],
                # Held on most hosts at all times; neither keeps one awake.
                ["sleep", "NetworkManager", "turn off networks", "delay", 0, 690],
                ["handle-lid-switch", "gsd-power", "monitor", "block", 1000, 2100],
                ["shutdown", "Upgrades", "Stop upgrades", "block", 0, 848],
            )
        )
        assert (r.value, r.quality) == (2.0, 1.0)
        assert [(p["pid"], p["name"]) for p in r.metadata["processes"]] == [
            (4321, "firefox"),
            (8765, "spotify"),
        ]

    async def test_linux_a_lock_cannot_forge_another_process(self):
        r = await self._linux_read(
            self._logind(
                ["idle", "x 0 root 1 init sleep", "y block", "block", 1000, 4321]
            )
        )
        assert [p["pid"] for p in r.metadata["processes"]] == [4321]

    @pytest.mark.parametrize(
        ("own", "recorded", "live", "targets"),
        [
            pytest.param(1000, 1000, 1000, [4321], id="its-own"),
            pytest.param(999, 1000, 1000, [], id="another-users"),
            pytest.param(1000, 0, 0, [], id="roots"),
            pytest.param(0, 1000, 1000, [4321], id="ori-is-root"),
            pytest.param(1000, 1000, 33, [], id="pid-reused-by-another-user"),
            pytest.param(1000, 33, 1000, [], id="pid-reused-by-its-own"),
            pytest.param(1000, 1000, (1000, 1000, 0), [], id="setuid"),
            pytest.param(1000, 1000, psutil.AccessDenied(4321), [], id="denied"),
            pytest.param(1000, 1000, psutil.NoSuchProcess(4321), [], id="gone"),
            pytest.param(1000, 1000, OSError(5, "I/O"), [], id="unreadable"),
            pytest.param(0, 0, psutil.AccessDenied(4321), [], id="root-denied"),
        ],
    )
    async def test_linux_only_a_process_ori_may_end_is_a_target(
        self, own: int, recorded: int, live: object, targets: list[int]
    ):
        r = await self._linux_read(
            self._logind(["sleep", "Firefox", "video", "block", recorded, 4321]),
            own=own,
            uids={4321: live},
        )
        # Counted and named whoever owns it.
        assert (r.value, r.quality) == (1.0, 1.0)
        assert [p["name"] for p in r.metadata["processes"]] == ["firefox"]
        assert [p["pid"] for p in r.metadata["processes"] if "pid" in p] == targets
        recommended = r.metadata["recommended_process"]
        assert (recommended and [recommended["pid"]] or []) == targets

    async def test_linux_another_users_process_never_hides_oris_own(self):
        r = await self._linux_read(
            self._logind(
                ["sleep", "Root", "x", "block", 0, 8765],
                ["sleep", "Firefox", "video", "block", 1000, 4321],
            ),
            uids={8765: 0, 4321: 1000},
        )
        assert r.value == 2.0
        assert r.metadata["recommended_process"]["pid"] == 4321

    @pytest.mark.parametrize("pid", [-1, 2**80])
    def test_a_pid_no_process_can_have_is_not_a_target(self, pid: int):
        with patch("os.geteuid", return_value=0):
            assert not _may_end(pid)

    async def test_linux_with_no_lock_is_a_measured_zero(self):
        r = await self._linux_read(self._logind())
        assert (r.value, r.quality) == (0.0, 1.0)

    @pytest.mark.parametrize(
        "reply",
        [
            b"",
            b"No inhibitors.",
            b"\xff",
            b"null",
            b"[]",
            b"{}",
            b'{"type": "s", "data": [[]]}',
            b'{"type": "a(ssssuu)", "data": []}',
            b'{"type": "a(ssssuu)", "data": [[["idle"]]]}',
            b'{"type": "a(ssssuu)", "data": [[[1, "", "", 2, 0, 5]]]}',
            b'{"type": "a(ssssuu)", "data": [[["idle", "", "", "block", 0, "x"]]]}',
            b"[" * 100_000,
        ],
    )
    async def test_linux_an_unreadable_reply_is_no_measurement(self, reply: bytes):
        r = await self._linux_read(reply)
        assert (r.value, r.quality) == (0.0, 0.0)
        assert r.metadata["processes"] == []

    def test_a_process_that_is_gone_has_no_name(self):
        with patch("psutil.Process", side_effect=psutil.NoSuchProcess(4321)):
            assert _process_name(4321) == ""

    async def test_linux_no_busctl_zero_quality(self):
        adapter = await _make_adapter("sleep_blocking_process")
        with (
            patch("platform.system", return_value="Linux"),
            patch("shutil.which", return_value=None),
        ):
            r = await adapter.read("sleep_blocking_process")
        assert r.quality == 0.0
        assert r.value == 0.0

    async def test_subprocess_failure_graceful(self):
        adapter = await _make_adapter("sleep_blocking_process")
        with (
            patch("platform.system", return_value="Darwin"),
            patch("shutil.which", return_value="/usr/bin/pmset"),
            patch("asyncio.create_subprocess_exec", side_effect=OSError("boom")),
        ):
            r = await adapter.read("sleep_blocking_process")
        assert r.quality == 0.0
        assert r.value == 0.0
