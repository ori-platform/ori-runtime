# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""When a CoAP command is sent again, and what its action row then says.

A scripted device stands in for the network at aiocoap's own surface, so every
case runs the real executor behind the real dispatcher and store.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ori.actions.coap import CoAPAction
from ori.actions.process_manager import ProcessManagerAction
from ori.actions.system_control import SystemControlAction
from ori.network.events import OriEvent
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_targets import on_target
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_admission import DISPATCH_OUTCOME_UNKNOWN
from ori.reasoning.tier_d_failure_notice import failure_notice_text
from ori.runtime import OriRuntime
from ori.runtime._targeted_actions import register_targeted_actions
from ori.state.store import StateStore
from tests.commissioning.test_runtime_startup import _write_config
from tests.targets import FixedTarget, TargetedDispatcher
from tests.waiting import DEADLINE_S, HOLD_S, drained, wait_until

URI = "coap://192.168.1.70/actuators/bypass"
CHANGED, FORBIDDEN, NOT_FOUND, INCOMPLETE = 0x44, 0x83, 0x84, 0x88
SERVER_ERROR, UNAVAILABLE = 0xA0, 0xA3
LOST = "lost"
NO_CONTEXT = "no-context"
CONTEXT_HANGS = "context-hangs"


class ResolutionError(Exception):
    """aiocoap's `ResolutionError`."""


class NoRequestInterface(Exception):  # noqa: N818 - aiocoap's name
    """aiocoap's `NoRequestInterface`."""


class MessageError(Exception):
    """aiocoap's `MessageError`."""


class Device:
    """aiocoap's client surface; each request consumes the next step, and one
    past the last is still counted, and never answered."""

    GET, POST, PUT, DELETE = "GET", "POST", "PUT", "DELETE"
    error = SimpleNamespace(
        ResolutionError=ResolutionError, NoRequestInterface=NoRequestInterface
    )

    def __init__(self, *steps: object) -> None:
        self.steps = list(steps)
        self.requests: list[SimpleNamespace] = []
        self.in_blocks: list[bool] = []
        self.answered = self.closed = 0
        self.Context = SimpleNamespace(create_client_context=self._context)

    @staticmethod
    def Message(**fields: object) -> SimpleNamespace:  # noqa: N802
        return SimpleNamespace(**fields)

    async def _context(self) -> Device:
        if self.steps[:1] == [NO_CONTEXT]:
            self.steps.pop(0)
            raise OSError("no socket")
        if self.steps[:1] == [CONTEXT_HANGS]:
            self.steps.pop(0)
            await asyncio.sleep(HOLD_S)
        return self

    def idle(self) -> bool:
        """Every step was reached, and each answered request was closed."""
        return not self.steps and self.closed == self.answered

    def request(
        self, message: SimpleNamespace, handle_blockwise: bool = True
    ) -> SimpleNamespace:
        self.requests.append(message)
        self.in_blocks.append(handle_blockwise)
        step = self.steps.pop(0) if self.steps else LOST
        self.answered += step != LOST
        response: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        if isinstance(step, Exception):
            response.set_exception(step)
        elif step != LOST:
            response.set_result(SimpleNamespace(code=step))
        return SimpleNamespace(response=response)

    async def shutdown(self) -> None:
        self.closed += 1


def _install(monkeypatch: pytest.MonkeyPatch, device: Device) -> None:
    monkeypatch.setattr("ori.actions.coap._AIOCOAP_AVAILABLE", True)
    monkeypatch.setattr("ori.actions.coap._aiocoap", device)


def _config(
    method: str = "POST", retries: int = 2, payload: str = "x"
) -> dict[str, Any]:
    return {
        "enabled": True,
        "timeout_s": 0.2,
        "retries": retries,
        "allowed_hosts": ["192.168.1.70"],
        "commands": {"bypass": {"uri": URI, "method": method, "payload": payload}},
    }


def _context(store: StateStore | None) -> SkillContext:
    event = OriEvent(
        event_id="e-1",
        event_type="sensor.reading",
        device_id="dev-1",
        sensor_id="s-1",
        reading=None,
        timestamp=1,
        context={"coap_command": "bypass"},
    )
    skill: Any = SimpleNamespace(
        name="valve", config={}, actions={}, triggers=[], first_party=False
    )
    return SkillContext(skill=skill, event=event, state_store=store, trigger_name="t")


def _dispatcher(store: StateStore, coap: CoAPAction) -> ActionDispatcher:
    """A dispatcher with the executors and resolvers the runtime registers."""
    dispatcher = ActionDispatcher(state_store=store)
    register_targeted_actions(
        dispatcher,
        processes=ProcessManagerAction(),
        system=SystemControlAction(),
        coap=coap,
    )
    return dispatcher


async def _dispatch(tmp_path: Path, config: dict[str, Any]) -> dict[str, Any]:
    """The action row one Tier B dispatch of the command leaves."""
    action = CoAPAction(config)

    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    try:
        dispatcher = _dispatcher(store, action)
        result: Any = SimpleNamespace(correlation_id="c", text="t")
        await dispatcher.dispatch("coap_command", "B", _context(store), result)
        await drained(dispatcher)
        (row,) = await store.get_action_log()
        return row
    finally:
        await store.close()


_DONE = (True, "coap_command")
_NOT_DONE = (False, "")
_UNKNOWN = (False, DISPATCH_OUTCOME_UNKNOWN)


@pytest.mark.parametrize(
    ("method", "steps", "requests", "recorded"),
    [
        pytest.param("POST", [CHANGED], 1, _DONE, id="answered"),
        pytest.param("POST", [LOST], 1, _UNKNOWN, id="post-lost"),
        pytest.param("POST", [MessageError()], 1, _UNKNOWN, id="post-reset"),
        pytest.param("POST", [OSError()], 1, _UNKNOWN, id="post-network-error"),
        pytest.param("POST", [SERVER_ERROR], 1, _UNKNOWN, id="post-5.00"),
        pytest.param("POST", [UNAVAILABLE], 1, _UNKNOWN, id="post-5.03"),
        pytest.param("POST", [0x00], 1, _UNKNOWN, id="post-empty-code"),
        pytest.param("POST", [None], 1, _UNKNOWN, id="post-unreadable-code"),
        pytest.param("POST", [FORBIDDEN], 1, _NOT_DONE, id="post-refused"),
        pytest.param(
            "POST", [NO_CONTEXT, FORBIDDEN], 1, _NOT_DONE, id="unsent-then-refused"
        ),
        pytest.param("POST", [NO_CONTEXT] * 3, 0, _NOT_DONE, id="no-context"),
        pytest.param("POST", [NO_CONTEXT, CHANGED], 1, _DONE, id="unsent-then-done"),
        pytest.param("POST", [NO_CONTEXT, LOST], 1, _UNKNOWN, id="unsent-then-lost"),
        pytest.param(
            "POST", [ResolutionError()] * 3, 3, _NOT_DONE, id="host-not-resolved"
        ),
        pytest.param(
            "POST", [NoRequestInterface()] * 3, 3, _NOT_DONE, id="no-transport"
        ),
        # A retransmission may be processed again, so a lone refusal of an
        # idempotent request can follow an act whose answer was lost.
        pytest.param("PUT", [FORBIDDEN] * 3, 3, _UNKNOWN, id="put-refused"),
        pytest.param("DELETE", [NOT_FOUND] * 3, 3, _UNKNOWN, id="delete-404"),
        pytest.param("GET", [NOT_FOUND] * 3, 3, _UNKNOWN, id="get-404"),
        pytest.param("PUT", [FORBIDDEN, CHANGED], 2, _DONE, id="put-refused-then-done"),
        pytest.param("PUT", [NO_CONTEXT] * 3, 0, _NOT_DONE, id="put-unsent"),
        pytest.param("PUT", [LOST] * 3, 3, _UNKNOWN, id="put-lost"),
        pytest.param("PUT", [LOST, CHANGED], 2, _DONE, id="put-lost-then-done"),
        pytest.param("GET", [LOST, LOST, CHANGED], 3, _DONE, id="get-lost-twice"),
        pytest.param(
            "DELETE", [LOST, NOT_FOUND, NOT_FOUND], 3, _UNKNOWN, id="delete-lost-404"
        ),
        pytest.param(
            "DELETE", [LOST, NO_CONTEXT, NO_CONTEXT], 1, _UNKNOWN, id="lost-then-unsent"
        ),
    ],
)
async def test_what_is_sent_and_recorded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    steps: list[Any],
    requests: int,
    recorded: tuple[bool, str],
) -> None:
    device = Device(*steps)
    _install(monkeypatch, device)
    row = await _dispatch(tmp_path, _config(method))
    assert len(device.requests) == requests
    assert (row["executed"], row["action_taken"]) == recorded
    assert device.steps == []


@pytest.mark.parametrize(
    ("size", "in_blocks", "requests", "recorded"),
    [(1024, False, 1, _NOT_DONE), (1025, True, 1, _UNKNOWN)],
)
async def test_a_refusal_in_a_block_wise_exchange_proves_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    size: int,
    in_blocks: bool,
    requests: int,
    recorded: tuple[bool, str],
) -> None:
    """A 4.xx may answer a block sent after the command ran."""
    device = Device(*[INCOMPLETE] * requests)
    _install(monkeypatch, device)
    row = await _dispatch(tmp_path, _config(payload="x" * size))
    assert device.in_blocks == [in_blocks] * requests
    assert (row["executed"], row["action_taken"]) == recorded


async def test_the_delay_stops_doubling_at_its_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    device = Device(*[NO_CONTEXT] * 10_001)
    _install(monkeypatch, device)
    delays: list[float] = []

    async def record(delay: float) -> None:
        delays.append(delay)

    monkeypatch.setattr("ori.actions.coap.asyncio.sleep", record)
    action = CoAPAction(_config(retries=10_000))
    command = action.resolve("bypass")
    assert command is not None
    assert await action.execute_command(command) is False
    assert device.steps == [] and device.requests == []
    assert delays[:4] == [0.2, 0.4, 0.8, 1.0]
    assert set(delays[3:]) == {1.0}


async def test_the_started_runtime_records_a_lost_answer_as_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    device = Device(LOST)
    _install(monkeypatch, device)
    path = _write_config(tmp_path)
    path.write_text(
        path.read_text().replace(
            "  relay:\n",
            "  coap:\n"
            "    enabled: true\n"
            "    timeout_s: 0.2\n"
            "    allowed_hosts: ['192.168.1.70']\n"
            f"    commands: {{bypass: {{uri: '{URI}', method: POST}}}}\n"
            "  relay:\n",
        )
    )
    runtime = OriRuntime(config_path=str(path))
    rows: list[dict[str, Any]] = []

    async def act() -> None:
        try:
            async with asyncio.timeout(DEADLINE_S):
                while "coap_command" not in getattr(
                    runtime._dispatcher, "_executors", {}
                ):
                    await asyncio.sleep(0.02)
            dispatcher, store = runtime._dispatcher, runtime._state_store
            assert dispatcher is not None and store is not None
            result: Any = SimpleNamespace(correlation_id="c", text="t")
            await dispatcher.dispatch("coap_command", "B", _context(store), result)
            await drained(dispatcher)
            rows.extend(await store.get_action_log())
        finally:
            await runtime.stop()

    await asyncio.gather(runtime.start(), act())
    (row,) = [r for r in rows if r["action_name"] == "coap_command"]
    assert len(device.requests) == 1
    assert (row["executed"], row["action_taken"]) == _UNKNOWN


@pytest.mark.parametrize(
    ("method", "steps", "retries", "requests", "recorded"),
    [
        pytest.param("POST", [LOST], 2, 1, _UNKNOWN, id="post-in-flight"),
        pytest.param("PUT", [LOST], 2, 1, _UNKNOWN, id="put-in-flight"),
        # Nothing was sent, which the executor cannot tell from a cancellation.
        pytest.param("POST", [CONTEXT_HANGS], 2, 0, _UNKNOWN, id="before-sending"),
        pytest.param("POST", [NO_CONTEXT], 2, 0, _NOT_DONE, id="waiting-after-unsent"),
        pytest.param("PUT", [MessageError()], 2, 1, _UNKNOWN, id="waiting-after-lost"),
    ],
)
async def test_a_cancelled_command_is_recorded_and_the_cancellation_propagates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
    steps: list[object],
    retries: int,
    requests: int,
    recorded: tuple[bool, str],
) -> None:
    device = Device(*steps)
    _install(monkeypatch, device)
    monkeypatch.setattr("ori.actions.coap._FIRST_RETRY_DELAY_S", HOLD_S)
    config = {**_config(method, retries), "timeout_s": HOLD_S}
    action = CoAPAction(config)
    executing = asyncio.Event()

    store = StateStore(str(tmp_path / "state.db"))
    await store.open()
    try:
        dispatcher = _dispatcher(store, action)
        registered = dispatcher._executors["coap_command"]

        async def execute(name: str, ctx: SkillContext) -> object:
            executing.set()
            return await registered(name, ctx)

        dispatcher.register_executor("coap_command", execute)
        result: Any = SimpleNamespace(correlation_id="c", text="t")
        task = asyncio.create_task(
            dispatcher.dispatch("coap_command", "B", _context(store), result)
        )
        await wait_until(
            lambda: executing.is_set() and device.idle(),
            what="the command to be waiting",
        )
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await drained(dispatcher)
        (row,) = await store.get_action_log()
    finally:
        await store.close()
    assert len(device.requests) == requests
    assert (row["executed"], row["action_taken"]) == recorded


async def test_an_unknown_outcome_at_tier_d_still_escalates(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    dispatcher = TargetedDispatcher()
    told: list[str] = []

    async def unknown(*_args: object) -> str:
        return DISPATCH_OUTCOME_UNKNOWN

    async def emergency(action: str, _device_id: str) -> None:
        told.append(action)

    dispatcher.register_executor("coap_command", unknown)
    monkeypatch.setattr(dispatcher, "_emergency_sms", emergency)
    context = _context(None)
    context.skill.first_party = True
    outcome = await dispatcher._execute_immediately(
        "coap_command", "D", on_target(context, FixedTarget())
    )
    await drained(dispatcher)
    assert (outcome.executed, outcome.action_taken) == _UNKNOWN
    assert told == ["coap_command"]
    critical = [r.getMessage() for r in caplog.records if r.levelname == "CRITICAL"]
    for text in (*critical, failure_notice_text("coap_command", "dev-1")):
        assert "is not confirmed to have executed" in text
        assert "Manual intervention required immediately" in text
        assert "FAILED" not in text and "not taken" not in text
    assert len(critical) == 1
