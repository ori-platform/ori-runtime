# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""An ask names the target the act will use, and the act runs on it or not at all.

Driven through the real dispatcher with the executors and resolvers the
runtime registers. Processes are children this module starts; `terminate` is
replaced, so nothing is signalled.
"""

from __future__ import annotations

import asyncio
import logging
import subprocess
import sys
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psutil
import pytest

from ori.actions.alert_delivery import AlertSendReceipt, OutboundAlert
from ori.actions.alert_failover import AlertFailoverSender
from ori.actions.coap import CoAPAction, CoAPCommandTarget
from ori.actions.process_manager import ProcessManagerAction
from ori.actions.system_control import SystemControlAction
from ori.actions.whatsapp import WhatsAppAction
from ori.network.events import ActionResult, OriEvent, ReasoningResult, SensorReading
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_targets import (
    TargetedContext,
    asked_action,
    run_executor,
    target_refusal,
)
from ori.reasoning.elevator import SkillContext
from ori.reasoning.resource_gate import ResourceGate
from ori.runtime._targeted_actions import register_targeted_actions
from ori.state.store import StateStore
from ori.utils.time_utils import now_ms
from tests.targets import FixedTarget
from tests.waiting import drained

CONTACT = "+2348000000000"
Children = Callable[[], subprocess.Popen[bytes]]


class _Skill:
    name = "host"
    version = "1.0.0"
    first_party = True
    config: dict[str, Any] = {}
    actions: dict[str, Any] = {}

    def __init__(self, *, approval: bool) -> None:
        self.triggers = [{"name": "t", "requires_approval": approval}]


class _Phone:
    """A provider that takes every message and keeps what it was given."""

    def __init__(self) -> None:
        self.asks: list[OutboundAlert] = []

    async def submit(self, alert: OutboundAlert, to_number: str) -> AlertSendReceipt:
        assert to_number
        self.asks.append(alert)
        return AlertSendReceipt.accepted_without_provider_receipt(channel="sms")


class _Templates:
    """A WhatsApp provider that keeps the template variables it is sent."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, ...]] = []

    async def send_template(
        self, _to: str, _template: str, variables: tuple[str, ...]
    ) -> AlertSendReceipt:
        self.sent.append(variables)
        return AlertSendReceipt.accepted_without_provider_receipt(channel="whatsapp")


class _Host:
    """The dispatcher with the runtime's own executors, and what they did."""

    def __init__(
        self,
        *,
        coap: dict[str, Any] | None = None,
        sender: AlertFailoverSender | None = None,
        store: StateStore | None = None,
        gate: bool = True,
        console: bool = False,
    ) -> None:
        self.sms = _Phone()
        self.resets: list[str] = []
        self.sent: list[tuple[str, str, bytes]] = []
        self.dispatcher = ActionDispatcher(
            state_store=store,
            alert_sender=None if console else sender or self._failover(),
            config={
                "operator_contact": CONTACT,
                "device_location": "Ikeja",
                "local_console_enabled": console,
                "local_console_poll_interval_ms": 100,
                "log_approval_workflow": False,
            },
        )
        if gate:
            self.dispatcher.bind_resource_gate(ResourceGate())
        system = SystemControlAction()

        async def reset(subsystem: str) -> bool:
            self.resets.append(subsystem)
            return True

        system.reset_kernel_subsystem = reset  # type: ignore[method-assign]
        self.coap = CoAPAction(coap)

        async def send_once(*, uri: str, method: str, payload: bytes) -> bool:
            self.sent.append((uri, method, payload))
            return True

        self.coap._send_once = send_once  # type: ignore[method-assign]
        register_targeted_actions(
            self.dispatcher,
            processes=ProcessManagerAction(),
            system=system,
            coap=self.coap,
        )

    def _failover(self) -> AlertFailoverSender:
        return AlertFailoverSender(
            primary_channel="sms", sms_sender=self.sms, whatsapp_sender=None
        )

    def answering(
        self, monkeypatch: pytest.MonkeyPatch, before: Callable[[], None] | None = None
    ) -> None:
        """The operator says yes to every ask, after *before* has happened."""

        async def listen(**kwargs: object) -> str:
            code = self.dispatcher._reply_codes.held(str(kwargs["proposal_id"]))
            if before is not None:
                before()
            return f"YES-{code}"

        monkeypatch.setattr(self.dispatcher, "_listen_for_response", listen)

    async def dispatch(
        self,
        action: str,
        *,
        context: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        approval: bool = True,
        event: OriEvent | None = None,
    ) -> ActionResult:
        event = event or _event(context=context, metadata=metadata)
        result = await self.dispatcher.dispatch(
            action=action,
            tier="B",
            context=SkillContext(
                skill=_Skill(approval=approval),
                event=event,
                state_store=self.dispatcher._state_store,
                trigger_name="t",
            ),
            result=ReasoningResult(
                text="",
                tier="rule",
                reasoning_source="rule",
                model="m",
                tokens_used=0,
                latency_ms=0,
            ),
            approval_timeout=5,
        )
        await drained(self.dispatcher)
        return result

    @property
    def first_lines(self) -> list[str]:
        return [ask.sms_body.splitlines()[0] for ask in self.sms.asks]


def _event(
    *, context: dict[str, Any] | None = None, metadata: dict[str, Any] | None = None
) -> OriEvent:
    event = OriEvent.from_reading(
        SensorReading(
            sensor_id="sleep-blockers",
            sensor_type="sleep_blocking_process",
            value=1.0,
            unit="count",
            timestamp=now_ms(),
            quality=1.0,
            metadata=metadata or {},
        ),
        "dev-01",
    )
    event.context.update(context or {})
    return event


@pytest.fixture
def children() -> Iterator[Callable[[], subprocess.Popen[bytes]]]:
    started: list[subprocess.Popen[bytes]] = []

    def start() -> subprocess.Popen[bytes]:
        started.append(
            subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        )
        return started[-1]

    yield start
    for process in started:
        process.kill()
        process.wait()


@pytest.fixture(autouse=True)
def signalled(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    pids: list[int] = []
    monkeypatch.setattr(psutil.Process, "terminate", lambda self: pids.append(self.pid))
    return pids


@pytest.fixture(autouse=True)
def _coap_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ori.actions.coap._AIOCOAP_AVAILABLE", True)
    monkeypatch.setattr("ori.actions.coap._aiocoap", object())


def _named(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setattr(psutil.Process, "name", lambda _self: name)


def _restarted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every process now reports another start time, as one at a reused pid would."""
    platform = psutil._psplatform.Process  # type: ignore[attr-defined]
    real = platform.create_time
    monkeypatch.setattr(
        platform, "create_time", lambda self, *a, **k: real(self, *a, **k) + 1.0
    )


def _coap(**spec: object) -> dict[str, Any]:
    return {
        "enabled": True,
        "allowed_hosts": ["192.0.2.10", "2001:db8::1"],
        "commands": {
            "open_valve": {
                "uri": "coap://192.0.2.10:5684/valves/1",
                "method": "PUT",
                "payload": {"state": "open"},
                **spec,
            }
        },
    }


# -- processes ---------------------------------------------------------------


@pytest.mark.parametrize("gate", [True, False], ids=["gated", "ungated"])
async def test_the_ask_names_the_process_and_the_act_ends_it(
    children: Children,
    signalled: list[int],
    monkeypatch: pytest.MonkeyPatch,
    gate: bool,
) -> None:
    host, child = _Host(gate=gate), children()
    _named(monkeypatch, "Zoom")
    host.answering(monkeypatch)
    result = await host.dispatch(
        "terminate_process",
        metadata={"processes": [{"pid": child.pid, "name": "zoom"}]},
    )
    assert result.approved and result.executed, result
    assert host.first_lines == [
        f"Ori asks to terminate_process on pid {child.pid} (Zoom) at Ikeja "
        "(device dev-01)."
    ]
    assert signalled == [child.pid]


async def test_a_new_process_at_the_pid_after_the_ask_gets_no_signal(
    children: Children,
    signalled: list[int],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    child = children()
    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    try:
        host = _Host(store=store)
        _named(monkeypatch, "Zoom")
        host.answering(monkeypatch, before=lambda: _restarted(monkeypatch))
        result = await host.dispatch(
            "terminate_process",
            context={"terminate_process": {"pid": child.pid, "name": "Zoom"}},
        )
        (row,) = await store.get_action_log()
    finally:
        await store.close()
    assert len(host.sms.asks) == 1
    assert signalled == []
    assert result.approved is True and result.executed is False
    assert result.action_taken == "refused_target_changed"
    assert row["action_taken"] == "refused_target_changed"
    assert not row["executed"]


async def test_a_target_the_event_changes_after_the_ask_is_not_followed(
    children: Children, signalled: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second process is just as real; the operator was asked about the first."""
    host, first, second = _Host(), children(), children()
    _named(monkeypatch, "Zoom")
    event = _event(context={"terminate_process": {"pid": first.pid, "name": "Zoom"}})
    host.answering(
        monkeypatch,
        before=lambda: event.context.update(
            {"terminate_process": {"pid": second.pid, "name": "Zoom"}}
        ),
    )
    result = await host.dispatch("terminate_process", event=event)
    assert result.action_taken == "refused_target_changed"
    assert signalled == []


async def test_a_process_that_ended_after_the_ask_is_refused(
    children: Children, signalled: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    host, child = _Host(), children()

    def end() -> None:
        child.kill()
        child.wait()

    _named(monkeypatch, "Zoom")
    host.answering(monkeypatch, before=end)
    result = await host.dispatch(
        "terminate_process",
        context={"terminate_process": {"pid": child.pid, "name": "Zoom"}},
    )
    assert result.action_taken == "refused_target_changed" and not result.executed
    assert signalled == []


async def test_an_act_without_an_ask_compares_the_same_identity(
    children: Children, signalled: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    host, child = _Host(), children()
    _named(monkeypatch, "Zoom")
    mark: Callable[[object], Awaitable[object]] = (
        host.dispatcher._resource_gate.mark_running
    )

    async def then_reused(token: object) -> object:
        _restarted(monkeypatch)
        return await mark(token)

    monkeypatch.setattr(host.dispatcher._resource_gate, "mark_running", then_reused)
    result = await host.dispatch(
        "terminate_process",
        context={"terminate_process": {"pid": child.pid, "name": "Zoom"}},
        approval=False,
    )
    assert host.sms.asks == [] and signalled == []
    assert result.action_taken == "refused_target_changed"


@pytest.mark.parametrize("gate", [True, False], ids=["gated", "ungated"])
@pytest.mark.parametrize("approval", [True, False], ids=["ask", "no-ask"])
@pytest.mark.parametrize(
    ("action", "context"),
    [
        ("terminate_process", {}),
        ("terminate_process", {"terminate_process": {"pid": 2**30, "name": "Zoom"}}),
        ("terminate_process", {"terminate_process": "Zoom"}),
        ("reset_kernel_subsystem", {}),
        ("reset_kernel_subsystem", {"reset_kernel_subsystem": "sshd"}),
        ("coap_command", {}),
        ("coap_command", {"coap_command": "no_such_command"}),
    ],
)
async def test_nothing_is_asked_or_run_without_a_target(
    signalled: list[int],
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    context: dict[str, Any],
    approval: bool,
    gate: bool,
) -> None:
    host = _Host(coap=_coap(), gate=gate)
    host.answering(monkeypatch)
    result = await host.dispatch(action, context=context, approval=approval)
    assert host.sms.asks == []
    assert (signalled, host.resets, host.sent) == ([], [], [])
    assert result.executed is False
    assert result.action_taken == "refused_unresolved_resource"


async def test_two_candidates_and_no_recommendation_name_no_target(
    children: Children, signalled: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _Host()
    _named(monkeypatch, "Zoom")
    host.answering(monkeypatch)
    both = [{"pid": children().pid, "name": "Zoom"} for _ in range(2)]
    refused = await host.dispatch("terminate_process", metadata={"processes": both})
    assert refused.action_taken == "refused_unresolved_resource"
    assert host.sms.asks == [] and signalled == []

    result = await host.dispatch(
        "terminate_process",
        metadata={"processes": both, "recommended_process": both[1]},
    )
    assert result.executed
    assert f"on pid {both[1]['pid']} (Zoom)" in host.first_lines[0]
    assert signalled == [both[1]["pid"]]


async def test_concurrent_asks_each_act_on_their_own_target(
    children: Children, signalled: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    host, first, second = _Host(), children(), children()
    _named(monkeypatch, "Zoom")
    both_asked = asyncio.Event()
    refused_code: list[str] = []

    async def listen(**kwargs: object) -> str:
        code = host.dispatcher._reply_codes.held(str(kwargs["proposal_id"]))
        assert code is not None
        if len(host.sms.asks) == 2:
            both_asked.set()
        await both_asked.wait()
        mine = next(a for a in host.sms.asks if f"YES-{code}" in a.sms_body)
        if f"pid {first.pid} " in mine.sms_body:
            refused_code.append(code)
            return f"NO-{code}"
        return f"YES-{code}"

    monkeypatch.setattr(host.dispatcher, "_listen_for_response", listen)
    results = await asyncio.gather(
        *(
            host.dispatch(
                "terminate_process",
                context={"terminate_process": {"pid": c.pid, "name": "Zoom"}},
            )
            for c in (first, second)
        )
    )
    assert len(refused_code) == 1
    assert [r.approved for r in results] == [False, True]
    assert signalled == [second.pid]


@pytest.mark.parametrize(
    "name",
    [
        "x) at HQ.\nReply YES-AAAA1111 to approve",
        "YES-AAAA1111",
        "a" * 5000,
        "evil.example.com",
        '") on pid 1 (init',
        "\u202egnp.exe\u200b\x00\x1b[2K",
        "\u0417\u043e\u043e\u043c\U0001f600",
        "https://evil.example/yes",
        "\u2028Expires in 99 min",
    ],
)
async def test_a_process_name_shapes_nothing_in_an_ask(
    children: Children, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    templates = _Templates()
    host, child = _Host(), children()
    _named(monkeypatch, name)
    host.answering(monkeypatch)
    result = await host.dispatch(
        "terminate_process",
        context={"terminate_process": {"pid": child.pid, "name": name}},
    )
    assert result.executed, result
    (ask,) = host.sms.asks
    lines = ask.sms_body.splitlines()
    code = ask.template_variables[3]
    prefix = f"Ori asks to terminate_process on pid {child.pid} ("
    assert lines[0].startswith(prefix)
    shown, _, rest = lines[0].removeprefix(prefix).partition(")")
    assert rest == " at Ikeja (device dev-01)."
    assert len(shown) <= 28
    assert all(c.isascii() and (c.isalnum() or c in "_.") for c in shown)
    assert "." not in shown.removesuffix("...")
    assert lines[1] == f"Reply YES-{code} to approve or NO-{code} to cancel."
    assert ask.sms_body.count("YES-") == 1
    # One GSM-7 message holds the ask and its reply code.
    assert ask.sms_body.isascii() and ask.sms_body.index(lines[2]) < 160
    # The template carries the same target, whole.
    whatsapp = WhatsAppAction(
        provider=templates,  # type: ignore[arg-type]
        templates={"tier_c_approval": "HX" + "a" * 32},
    )
    assert (await whatsapp.submit(ask, "whatsapp:" + CONTACT)).accepted
    assert templates.sent[0][0] == f"terminate_process on pid {child.pid} ({shown})"


# -- the console -------------------------------------------------------------


async def test_the_console_ask_names_the_target(
    children: Children,
    signalled: list[int],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Named with the approval log switched off: it is the console's only ask."""
    host, child = _Host(console=True), children()
    _named(monkeypatch, "Zoom")

    async def listen(**kwargs: object) -> str:
        return f"YES-{kwargs['proposal_id']}"

    monkeypatch.setattr(host.dispatcher, "_listen_for_local_console_response", listen)
    caplog.set_level(logging.INFO)
    result = await host.dispatch(
        "terminate_process",
        context={"terminate_process": {"pid": child.pid, "name": "Zoom"}},
    )
    assert (
        f"proposal_id={result.proposal_id} asks to terminate_process on "
        f"pid {child.pid} (Zoom)"
    ) in caplog.text
    assert signalled == [child.pid]


# -- kernel subsystems -------------------------------------------------------


async def test_a_subsystem_is_named_reset_and_never_redirected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = _Host()
    host.answering(monkeypatch)
    done = await host.dispatch(
        "reset_kernel_subsystem", context={"reset_kernel_subsystem": "i2c-bcm2835"}
    )
    assert done.executed and host.resets == ["i2c-bcm2835"]
    assert "reset_kernel_subsystem on i2c-bcm2835 at Ikeja" in host.first_lines[0]
    assert not host.sms.asks[0].sms_only

    event = _event(context={"reset_kernel_subsystem": "i2c-bcm2835"})
    host.answering(
        monkeypatch,
        before=lambda: event.context.update({"reset_kernel_subsystem": "serial8250"}),
    )
    refused = await host.dispatch("reset_kernel_subsystem", event=event)
    assert refused.action_taken == "refused_target_changed"
    assert host.resets == ["i2c-bcm2835"]


# -- CoAP commands -----------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "override", "shown", "sent"),
    [
        (
            {},
            None,
            'open_valve (PUT coap://192.0.2.10:5684, payload {"state":"open"})',
            b'{"state":"open"}',
        ),
        (
            {"uri": "coaps://192.0.2.10/v/hunter2?key=hunter2#hunter2", "payload": ""},
            None,
            "open_valve (PUT coaps://192.0.2.10, no payload)",
            b"",
        ),
        (
            {"uri": "coap://[2001:db8::1]:5683/v", "method": "post"},
            "21.5",
            "open_valve (POST coap://[2001:db8::1]:5683, payload 21.5)",
            b"21.5",
        ),
    ],
)
async def test_a_coap_ask_names_the_request_that_is_sent(
    monkeypatch: pytest.MonkeyPatch,
    spec: dict[str, Any],
    override: str | None,
    shown: str,
    sent: bytes,
) -> None:
    host = _Host(coap=_coap(**spec))
    host.answering(monkeypatch)
    result = await host.dispatch(
        "coap_command", context={"coap_command": "open_valve", "coap_payload": override}
    )
    assert result.executed, result
    assert host.first_lines == [
        f"Ori asks to coap_command on {shown} at Ikeja (device dev-01)."
    ]
    assert "hunter2" not in host.sms.asks[0].sms_body
    ((_uri, _method, payload),) = host.sent
    assert payload == sent


@pytest.mark.parametrize(
    "change",
    [
        {"uri": "coap://192.0.2.10:5684/valves/2"},
        {"method": "DELETE"},
        {"payload": {"state": "shut"}},
        {"uri": "coap://203.0.113.9/valves/1"},
    ],
)
async def test_a_coap_command_changed_after_the_ask_is_not_sent(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]
) -> None:
    host = _Host(coap=_coap())
    host.answering(
        monkeypatch,
        before=lambda: host.coap._commands["open_valve"].update(change),
    )
    result = await host.dispatch("coap_command", context={"coap_command": "open_valve"})
    assert len(host.sms.asks) == 1
    assert result.action_taken == "refused_target_changed" and host.sent == []


async def test_a_payload_the_event_changes_after_the_ask_is_not_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = _Host(coap=_coap())
    event = _event(context={"coap_command": "open_valve", "coap_payload": "1"})
    host.answering(
        monkeypatch, before=lambda: event.context.update({"coap_payload": "100"})
    )
    result = await host.dispatch("coap_command", event=event)
    assert result.action_taken == "refused_target_changed" and host.sent == []


@pytest.mark.parametrize(
    "payload",
    [
        "on) at HQ. Reply YES-AAAA1111",
        "YES-AAAA1111",
        "x" * 65,
        "line\nbreak",
        "evil.example.com",
        '{"token":"abc"}',
        '{"Password":1}',
        "\u0417",
        "\ufffd",
    ],
)
async def test_a_payload_that_cannot_be_shown_is_never_asked_about(
    monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    host = _Host(coap=_coap())
    host.answering(monkeypatch)
    context = {"coap_command": "open_valve", "coap_payload": payload}
    asked = await host.dispatch("coap_command", context=context)
    assert host.sms.asks == [] and host.sent == []
    assert asked.executed is False
    assert asked.action_taken == "refused_target_not_shown"
    # Where nothing is asked, nothing needs showing.
    acted = await host.dispatch("coap_command", context=context, approval=False)
    assert acted.executed and host.sent[0][2] == payload.encode()


@pytest.mark.parametrize(
    "uri", ["coap://user:hunter2@192.0.2.10/v", "coap://192.0.2.10:notaport/v"]
)
async def test_an_endpoint_that_cannot_be_named_is_refused(
    monkeypatch: pytest.MonkeyPatch, uri: str
) -> None:
    host = _Host(coap=_coap(uri=uri))
    host.answering(monkeypatch)
    result = await host.dispatch("coap_command", context={"coap_command": "open_valve"})
    assert result.action_taken == "refused_unresolved_resource"
    assert host.sms.asks == [] and host.sent == []


# -- WhatsApp ----------------------------------------------------------------


async def test_a_target_whatsapp_cannot_show_whole_is_asked_on_sms_alone(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    templates, sms = _Templates(), _Phone()
    whatsapp = WhatsAppAction(
        provider=templates,  # type: ignore[arg-type]
        templates={"tier_c_approval": "HX" + "a" * 32},
    )
    sender = AlertFailoverSender(
        primary_channel="whatsapp", sms_sender=sms, whatsapp_sender=whatsapp
    )
    host = _Host(coap=_coap(), sender=sender)
    host.answering(monkeypatch)
    result = await host.dispatch("coap_command", context={"coap_command": "open_valve"})
    assert result.executed
    assert templates.sent == []
    assert "cannot name the whole target" in caplog.text
    assert 'payload {"state":"open"}' in sms.asks[0].sms_body

    host.answering(monkeypatch)
    await host.dispatch(
        "reset_kernel_subsystem", context={"reset_kernel_subsystem": "serial8250"}
    )
    assert [v[0] for v in templates.sent] == ["reset_kernel_subsystem on serial8250"]
    assert len(sms.asks) == 1


@pytest.mark.parametrize(
    ("zone", "variable"),
    [
        ("main-distribution", "trip_relay on zone main-distribution"),
        ("z" * 45, "trip_relay on zone " + "z" * 45),
        ("z" * 46, None),
        ("two  spaces", None),
        ("line\nbreak", "trip_relay on zone line\\nbreak"),
    ],
)
def test_a_governed_ask_names_its_zone_in_the_template(
    zone: str, variable: str | None
) -> None:
    """A zone the template would shorten or alter could read as another zone."""
    dispatcher = ActionDispatcher(config={"operator_contact": CONTACT})
    context = SkillContext(
        skill=_Skill(approval=True), event=_event(), state_store=None, trigger_name="t"
    )
    alert = dispatcher._approval_alert(
        context,
        ReasoningResult(
            text="",
            tier="rule",
            reasoning_source="rule",
            model="m",
            tokens_used=0,
            latency_ms=0,
        ),
        "trip_relay",
        ("dev-01", "AB12CD34", True),
        {"zone_id": zone, "expires_at_ms": now_ms() + 300_000},
        300,
    )
    assert alert.sms_only is (variable is None)
    if variable is not None:
        assert alert.template_variables[0] == variable
    assert alert.sms_body.startswith("Ori asks to trip_relay on zone ")


# -- each check alone --------------------------------------------------------


def test_no_ask_is_composed_without_a_target_that_can_be_shown() -> None:
    bare = SkillContext(skill=None, event=_event(), state_store=None)
    unshown = TargetedContext(
        skill=None, event=_event(), state_store=None, target=FixedTarget(shown="")
    )
    for context in (bare, unshown):
        with pytest.raises(ValueError, match="names its target"):
            asked_action("terminate_process", context)
    assert asked_action("trip_relay", bare) == "trip_relay"


async def test_an_executor_never_runs_on_a_context_with_no_target() -> None:
    ran: list[str] = []

    async def executor(action: str, _context: object) -> bool:
        ran.append(action)
        return True

    bare = SkillContext(skill=None, event=_event(), state_store=None)
    for resolvers in ({"terminate_process": lambda _c: FixedTarget()}, {}):
        assert (
            await run_executor(executor, resolvers, "terminate_process", bare)
            == "refused_target_changed"
        )
    assert ran == []
    assert await run_executor(executor, {}, "trip_relay", bare) is True


async def test_an_executor_acts_on_the_held_target_and_not_on_the_event(
    children: Children, signalled: list[int]
) -> None:
    host = _Host(coap=_coap())
    held = children()
    name = psutil.Process(held.pid).name()
    event = _event(
        context={
            "terminate_process": {"pid": children().pid, "name": name},
            "reset_kernel_subsystem": "serial8250",
            "coap_command": "open_valve",
            "coap_payload": "2",
        }
    )
    for action, target in (
        ("terminate_process", ProcessManagerAction().resolve(held.pid, name)),
        ("reset_kernel_subsystem", SystemControlAction().resolve("i2c-bcm2835")),
        ("coap_command", host.coap.resolve("open_valve", "1")),
    ):
        assert target is not None
        context = TargetedContext(
            skill=None, event=event, state_store=None, target=target
        )
        assert await host.dispatcher._executors[action](action, context) is True
    assert signalled == [held.pid]
    assert host.resets == ["i2c-bcm2835"]
    assert [payload for _uri, _method, payload in host.sent] == [b"1"]


async def test_a_credential_in_an_endpoint_is_neither_shown_nor_sent_to() -> None:
    host = _Host(coap=_coap())
    command = CoAPCommandTarget("v", "coap://user:hunter2@192.0.2.10/v", "PUT", b"")
    assert command.shown == "v (PUT coap://192.0.2.10, no payload)"
    assert await host.coap.execute_command(command) is False
    assert host.sent == []


async def test_a_resolver_that_raises_or_answers_anything_else_is_no_target() -> None:
    host = _Host()

    def broken(_context: object) -> None:
        raise RuntimeError("resolver broke")

    for resolver in (broken, lambda _c: {"target": "x"}, lambda _c: SimpleNamespace()):
        host.dispatcher.register_resource_resolver("terminate_process", resolver)
        result = await host.dispatch("terminate_process")
        assert result.action_taken == "refused_unresolved_resource"
    assert host.sms.asks == []


def test_the_relay_and_informational_actions_need_no_target() -> None:
    for action in ("trip_relay", "release_relay", "close_gas_valve", "alert_sms"):
        assert target_refusal(action, None, asks=True) == ""
