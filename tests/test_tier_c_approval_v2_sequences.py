# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The tier-c-approval/v2 admission corpus, replayed through the real dispatcher.

`tests/vectors/tier_c_approval_v2/admission-v2.json` uses the step grammar of the
v1 corpus (`tests/test_tier_c_approval_sequences.py`) and adds two events, each
mapped onto the runtime's own path:

- `cannot_serve` with cause `graceful_stop` is the shutdown's closing of open
  proposals (`ActionDispatcher.close_open_proposals`) after its dispatch tasks
  are cancelled; with cause `workflow_failure` it is a failure of a proposal's
  governed workflow after its row commits, which ends in `kept_after`.
- `settle` is the live settlement of an approval whose workflow failed before
  its executor was invoked (`settle_undispatched`).

A reply with a `receive_path` is sent to the SMS webhook server or the modem's
reader, and the registry's authenticated ingresses are the ones the runtime
prepares from them. The WhatsApp-poll sequences skip: no Tier C ask hears it.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import types
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

import pytest

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.actions.sms import SMSAction
from ori.network.events import ActionResult, ActionTier
from ori.network.sms_webhook import SMSWebhookServer, _HttpRequest
from ori.reasoning import tier_c_admission as adm
from ori.reasoning import tier_c_settlement
from ori.reasoning.action_dispatcher import _dispatcher as dispatcher_module
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_approvers import (
    approval_contacts,
    from_authenticated_ingress,
    next_approver_reply,
)
from ori.runtime import OriRuntime
from ori.security.approvers.forms import PhoneIngress
from ori.security.webhook_signatures import sign_webhook_body
from tests.approvers_seed import APPROVER_PHONE
from tests.test_approver_phone_ingress import _request, _verifier
from tests.test_sms_webhook import _fakewriter
from tests.test_tier_c_approval_sequences import (
    STEP_HANDLERS,
    VECTORS,
    Replay,
    _bounded_run,
    _check,
    _event,
    _sequences,
    _Skill,
)
from tests.waiting import wait_until

ADMISSION_V2 = json.loads(
    (VECTORS / "tier_c_approval_v2" / "admission-v2.json").read_text()
)

#: Sequences whose replies carry a `receive_path`.
RECEIVE_PATH_SEQUENCES: frozenset[str] = frozenset(
    seq["name"]
    for seq in ADMISSION_V2["sequences"]
    if any("receive_path" in step for step in seq["steps"])
)

#: Those with a reply through the WhatsApp provider poll, which no Tier C ask
#: listens to. They are skipped only while `_assert_no_whatsapp_route` holds.
WHATSAPP_POLL_SEQUENCES: frozenset[str] = frozenset(
    seq["name"]
    for seq in ADMISSION_V2["sequences"]
    if any(step.get("receive_path") == "whatsapp_poll" for step in seq["steps"])
)


class _WorkflowFailureError(RuntimeError):
    """The failure the corpus's `workflow_failure` injects."""


P = ParamSpec("P")
R = TypeVar("R")


def _wrapped(
    real: Callable[P, Awaitable[R]],
    around: Callable[[Callable[[], Awaitable[R]], tuple[object, ...]], Awaitable[R]],
) -> Callable[P, Awaitable[R]]:
    """*real* under its own signature, its call made by *around*."""

    async def call(*args: P.args, **kwargs: P.kwargs) -> R:
        return await around(lambda: real(*args, **kwargs), args)

    return call


class V2Replay(Replay):
    """The v1 world, with a workflow failure the corpus can inject while a
    proposal is open and a settlement failure at the executor's gate."""

    def __init__(
        self,
        tmp_path: Path,
        proposal: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        *,
        receive_paths: frozenset[str] = frozenset(),
    ) -> None:
        super().__init__(tmp_path, proposal, monkeypatch)
        self.receive_paths = receive_paths
        self.empty_polls = 0
        self.requests = 0
        self.sms: SMSAction | None = None
        self.webhook: SMSWebhookServer | None = None
        if receive_paths:
            self.phone_ingest = self._ingest
            monkeypatch.setattr(
                dispatcher_module,
                "next_approver_reply",
                _wrapped(next_approver_reply, self._noted_listening),
            )
        self.workflow_failure = asyncio.Event()
        self.settlement_failure = False
        monkeypatch.setattr(
            tier_c_settlement,
            "refuse_before_act",
            _wrapped(tier_c_settlement.refuse_before_act, self._gate),
        )

    async def _gate(
        self, call: Callable[[], Awaitable[R]], _args: tuple[object, ...]
    ) -> R:
        if self.settlement_failure:
            self.settlement_failure = False
            raise _WorkflowFailureError("the workflow failed before its executor")
        return await call()

    async def _noted_listening(
        self, call: Callable[[], Awaitable[R]], args: tuple[object, ...]
    ) -> R:
        """The production reader of the `sms` store, noted as listening."""
        proposal_id = str(args[4])
        self.replies.setdefault(proposal_id, asyncio.Queue())
        self.listening[proposal_id] = self.listening.get(proposal_id, 0) + 1
        try:
            return await call()
        finally:
            self.listening[proposal_id] -= 1

    async def _ingest(
        self, step: dict[str, Any], main: str, caplog: pytest.LogCaptureFixture
    ) -> list[str]:
        """A reply, sent to the ingress it names."""
        assert self.sms is not None and self.dispatcher is not None
        decision = "YES" if step["decision"] == "yes" else "NO"
        code = self.dispatcher._reply_codes._codes[main]
        text = {
            "reply_code": f"{decision}-{code}",
            "proposal_id": f"{decision}-{main}",
            "bare": decision,
        }[step["names"]]
        path = step["receive_path"]
        polls, held = self.empty_polls, self._stored_replies()
        if path == "modem":
            await self.sms.ingest_modem_message(APPROVER_PHONE, text)
        else:
            status = await self._post(step, text)
            expected = (200, 400) if step["authenticated"] else (401,)
            assert status in expected, (status, step)
        stored = self._stored_replies() - held
        if path == "webhook_token_only" or not step["authenticated"]:
            assert not stored, ("an unauthenticated reply was stored", step)
        if stored:

            async def read() -> bool:
                task = self.tasks.get(main)
                return (
                    self.empty_polls >= polls + 2
                    or task is None
                    or task.done()
                    or await self.state_of(main) != adm.PROPOSED
                )

            await wait_until(read, what="the stored reply to be read or left")
        await self.at_rest("phone ingress reply")
        return await _check(self, step, main, caplog)

    def _stored_replies(self) -> int:
        with sqlite3.connect(self.path) as reader:
            row = reader.execute("SELECT count(*) FROM inbound_messages").fetchone()
        return int(row[0])

    async def _post(self, step: dict[str, Any], text: str) -> int:
        """*text* as an HTTP request to the webhook, with what it claims of
        itself; the answer's status."""
        assert self.webhook is not None
        signed = step["receive_path"] == "webhook_signed"
        claims = set(step.get("claims", ()))
        members: dict[str, str] = {}
        if "provider_verified_body" in claims:
            members["provider_verified"] = "true"
        if "bridge_authenticated" in claims:
            members["bridge_authenticated"] = "true"
        headers: dict[str, str] = {}
        if "provider_verified_header" in claims:
            headers["x-ori-provider-verified"] = "true"
        self.requests += 1
        nonce = f"reply-{self.requests}"
        request = _request(
            text,
            nonce=nonce,
            sign=signed,
            sender=APPROVER_PHONE,
            members=members,
            headers=headers,
        )
        if not step["authenticated"]:
            assert signed, "only a signed webhook's verification is failed here"
            request.headers["x-ori-webhook-signature"] = sign_webhook_body(
                request.body,
                shared_secret="not-the-shared-secret",
                signed_at_ms=int(request.headers["x-ori-webhook-timestamp"]),
                nonce=nonce,
            )
        writer = _fakewriter()
        await self.webhook._handle_client(_wire(request), writer)
        return int(writer.buffer.split()[1])

    async def _configure_ingresses(self) -> None:
        """The webhook the sequence names, and the registry the runtime prepares
        from the ingresses that started."""
        assert self.store is not None and self.sms is not None
        webhooks = self.receive_paths - {"modem"}
        assert len(webhooks) == 1, webhooks
        mode = "hmac_required" if webhooks == {"webhook_signed"} else "token_only"
        self.webhook = SMSWebhookServer(
            sms_action=self.sms,
            token="t",
            signature_verifier=_verifier(mode),
            state_store=self.store,
        )
        runtime = OriRuntime(config_path="ori.yaml")
        runtime._state_store = self.store
        runtime._config = types.SimpleNamespace(  # type: ignore[assignment]
            device=types.SimpleNamespace(
                id="edge-1", site_id="site-1", deployment_profile="development"
            ),
            security={},
        )
        runtime._sms_webhook_server = self.webhook
        if "modem" in self.receive_paths:
            runtime._sms_modem_inbox = object()  # type: ignore[assignment]
        self.seeded = await runtime._prepare_approver_registry()

    async def start(self, *, recover: bool) -> None:
        await super().start(recover=recover)
        assert self.dispatcher is not None and self.store is not None
        self.sms = SMSAction(
            state_store=self.store,
            allowed_senders={APPROVER_PHONE},
            approvers=lambda: self.seeded,
        )
        self.store.consume_incoming_reply = _wrapped(  # type: ignore[method-assign]
            self.store.consume_incoming_reply, self._counted
        )
        self.dispatcher._governed_listen = _wrapped(  # type: ignore[method-assign]
            self.dispatcher._governed_listen, self._unless_failed
        )
        self.workflow_failure.clear()
        if self.receive_paths:
            await self._configure_ingresses()

    async def _counted(
        self, call: Callable[[], Awaitable[R]], _args: tuple[object, ...]
    ) -> R:
        found = await call()
        if found is None:
            self.empty_polls += 1
        return found

    async def _unless_failed(
        self, call: Callable[[], Awaitable[R]], _args: tuple[object, ...]
    ) -> R:
        """The governed wait for a reply, cut short by an injected failure."""
        waiting = asyncio.ensure_future(call())
        failing = asyncio.ensure_future(self.workflow_failure.wait())
        try:
            await asyncio.wait({waiting, failing}, return_when=asyncio.FIRST_COMPLETED)
            if not waiting.done():
                raise _WorkflowFailureError("the governed workflow failed")
            return waiting.result()
        finally:
            for pending in (waiting, failing):
                pending.cancel()
            await asyncio.gather(waiting, failing, return_exceptions=True)

    async def row(self, proposal_id: str) -> dict[str, Any]:
        assert self.store is not None
        row = await self.store.get_tier_c_proposal(proposal_id)
        assert row is not None, proposal_id
        return dict(row)


def _wire(request: _HttpRequest) -> asyncio.StreamReader:
    """*request* as the bytes a client sends."""
    headers = {**request.headers, "content-length": str(len(request.body))}
    head = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
    reader = asyncio.StreamReader()
    reader.feed_data(
        f"{request.method} {request.path} HTTP/1.1\r\n{head}\r\n".encode()
        + request.body
    )
    reader.feed_eof()
    return reader


def _context(replay: Replay) -> SkillContext:
    assert replay.store is not None
    return SkillContext(
        skill=_Skill(),
        event=_event(str(replay.proposal["device_id"])),
        state_store=replay.store,
        trigger_name="t",
    )


async def _cannot_serve(
    replay: V2Replay, step: dict[str, Any], main: str, caplog: pytest.LogCaptureFixture
) -> list[str]:
    assert replay.dispatcher is not None and replay.store is not None
    if step["cause"] == "graceful_stop":
        # The stop cancels the dispatch tasks, then closes what is still open.
        live = [t for t in replay.tasks.values() if not t.done()]
        for task in live:
            task.cancel()
        await asyncio.gather(*live, return_exceptions=True)
        await replay.dispatcher.close_open_proposals(
            replay.store, reason="graceful_shutdown"
        )
    else:
        task = replay.tasks.get(main)
        if (
            task is not None
            and not task.done()
            and await replay.state_of(main) == adm.PROPOSED
        ):
            replay.workflow_failure.set()
            await wait_until(
                lambda: asyncio.sleep(0, result=task.done()),
                what="the failed workflow to end",
            )
            replay.workflow_failure.clear()
        else:
            # No workflow is waiting on a reply: the failure reaches the
            # handler a failed workflow ends in, which closes only an open row.
            with pytest.raises(_WorkflowFailureError):
                await tier_c_settlement.kept_after(
                    replay.dispatcher,
                    replay.store,
                    await replay.row(main),
                    _WorkflowFailureError("the governed workflow failed"),
                    None,
                )
    return await _check(replay, step, main, caplog)


async def _settle(
    replay: V2Replay, step: dict[str, Any], main: str, caplog: pytest.LogCaptureFixture
) -> list[str]:
    assert replay.dispatcher is not None and replay.store is not None
    task = replay.tasks.get(main)
    state = await replay.state_of(main)
    if task is not None and not task.done() and state == adm.APPROVED_PENDING_DISPATCH:
        # The approval waits at the entry to dispatch; its workflow fails
        # before the executor is invoked.
        replay.settlement_failure = True
        replay.dispatch_released.set()

        async def settled() -> bool:
            return task.done() or await replay.state_of(main) != state

        await wait_until(settled, what="the live settlement")
        await replay.at_rest("settle")
        replay.dispatch_released.clear()
    else:
        # No live workflow holds the approval: the settlement is asked of the
        # row as it stands, and moves only an approval still pending dispatch.
        def resolved(*args: object) -> ActionResult:
            return ActionResult(
                action_name="trip_relay",
                tier="C",
                executed=False,
                approved=False,
                action_taken=str(args[1]) if len(args) > 1 else "",
                timestamp=0,
            )

        await tier_c_settlement.settle_undispatched(
            replay.dispatcher,
            "trip_relay",
            _context(replay),
            replay.store,
            await replay.row(main),
            resolved,
        )
        await replay.at_rest("settle")
        if state != adm.APPROVED_PENDING_DISPATCH:
            # The runtime settles only before its executor is invoked, so on a
            # settled row this call's own report is no event of the runtime's.
            caplog.clear()
    return await _check(replay, step, main, caplog)


STEP_HANDLERS["cannot_serve"] = _cannot_serve
STEP_HANDLERS["settle"] = _settle


async def _assert_no_whatsapp_route() -> None:
    """Fails once any join of a WhatsApp Tier C route exists, so the skipped
    sequences are then driven instead."""
    drive = "the runtime has a WhatsApp Tier C route: drive the whatsapp_poll sequences"
    # A stored reply is authenticated by the ingress that wrote it.
    assert {ingress.channel for ingress in PhoneIngress} == {"sms"}, drive
    # A reply carrying no ingress, as a listener's own would, is refused.
    heard = InboundApprovalResponse(
        body="YES",
        channel="whatsapp",
        from_number=APPROVER_PHONE,
        received_at_ms=0,
    )
    assert not from_authenticated_ingress(heard, None), drive
    # A Tier C ask goes to, and hears, only the approvers of the channels read.
    read: set[str] = set()

    async def active_approver_values(channel: str, _registry: object) -> set[str]:
        read.add(channel)
        return set()

    store = types.SimpleNamespace(active_approver_values=active_approver_values)
    await approval_contacts(ActionTier.HARD_PHYSICAL, {}, store, None)
    assert read == {"sms"}, drive


@pytest.mark.parametrize("sequence", _sequences(ADMISSION_V2))
async def test_admission_v2_sequence(
    sequence: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    if sequence["name"] in WHATSAPP_POLL_SEQUENCES:
        await _assert_no_whatsapp_route()
        pytest.skip(
            "the runtime has no WhatsApp Tier C route: no Tier C ask listens to "
            "the WhatsApp provider poll"
        )
    replay = V2Replay(
        tmp_path,
        {**ADMISSION_V2["proposal"], **sequence.get("proposal", {})},
        monkeypatch,
        receive_paths=frozenset(
            step["receive_path"] for step in sequence["steps"] if "receive_path" in step
        ),
    )
    try:
        unrepresented = await _bounded_run(replay, sequence, caplog)
    finally:
        if replay.store is not None and replay.store._conn is not None:
            await replay.crash()
    assert not unrepresented, (sequence["name"], sorted(set(unrepresented)))


def test_the_receive_path_sequences_are_the_six_the_corpus_names() -> None:
    assert len(RECEIVE_PATH_SEQUENCES) == 6 and len(WHATSAPP_POLL_SEQUENCES) == 2
    events = {
        step["event"] for seq in ADMISSION_V2["sequences"] for step in seq["steps"]
    }
    assert {"cannot_serve", "settle"} <= events
    assert {"cannot_serve", "settle"} <= set(STEP_HANDLERS)
