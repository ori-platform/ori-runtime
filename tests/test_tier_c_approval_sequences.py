# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The tier-c-approval/v1 sequence corpora, replayed through the real dispatcher.

Every sequence in `tests/vectors/tier_c_approval/admission.json` and every
offline-token sequence in `tests/vectors/offline_tokens/tier-c-binding-v2.json`
runs against the real `ActionDispatcher`, a real SQLite file and the
commissioned facts the corpus's proposal names. The harness owns two clocks
(the process's monotonic clock and the wall clock), the operator's replies,
the store's willingness to commit, the executor's answer, crashes and
restarts. It reads what the corpus reads: the row's decision state, the
records appended, the actuations, the safe-default intents, the health counts.

What this runtime cannot represent is stated per step, never skipped in
silence: it holds no affirmative non-dispatch record (the contract says
`approval_aborted_undispatched` is unreachable for such a runtime), the alert
provider's retry of a safe-default notice belongs to the alert outbox, and
`notice` is matched by the meaning the runtime's operator text carries.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import logging
import sqlite3
import types
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ori.actions.alert_delivery import InboundApprovalResponse
from ori.network.events import OriEvent, ReasoningResult, SensorReading
from ori.reasoning import tier_c_admission as adm
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.reasoning.action_dispatcher import _dispatcher as dispatcher_module
from ori.reasoning.action_taken import NOT_PERFORMED
from ori.reasoning.dispatch_plan import BindingView
from ori.reasoning.elevator import SkillContext
from ori.reasoning.resource_gate import Admission
from ori.reasoning.tier_c_admission import TierCAuthorityFacts
from ori.security import offline_tokens as offline_tokens_module
from ori.security.approvers.forms import PhoneIngress
from ori.security.offline_tokens import V2_SIGNATURE_DOMAIN, OfflineTierCTokenVerifier
from ori.skills.signing import canonical_signed_payload
from ori.state.store import StateStore
from tests.approvers_seed import APPROVER_PHONE, seed_sms_approver
from tests.targets import TargetedDispatcher
from tests.waiting import DEADLINE_S, drained, settle, wait_until

VECTORS = Path(__file__).parent / "vectors"
ADMISSION = json.loads((VECTORS / "tier_c_approval" / "admission.json").read_text())
BINDING = json.loads(
    (VECTORS / "offline_tokens" / "tier-c-binding-v2.json").read_text()
)

#: Sequence steps this runtime cannot represent, with the contract's own words.
NOT_REPRESENTED = {
    "non_dispatch_record": (
        "this runtime forbids any write between the approval commit and the executor, "
        "so it holds no affirmative non-dispatch record and approval_aborted_undispatched "
        "is unreachable for it (tier-c-approval/v1, Restart)"
    ),
    "alert_result": (
        "the alert provider's retry of a safe-default notice is the alert outbox's, "
        "replayed by its own tests; the intent's uniqueness is asserted here"
    ),
}

#: The sequences this runtime cannot represent in full, pinned so the set cannot
#: drift from what the PR body states. An unexpected skip fails.
EXPECTED_NOT_REPRESENTED: frozenset[str] = frozenset(
    {
        # the affirmative non-dispatch record this runtime never writes
        "a crash before the executor call with an affirmative non-dispatch record is aborted and kept",
        # the alert provider's answer and the retry it drives (the outbox's)
        "one safe-default intent per proposal: an ambiguous alert is retried with the proposal id, and a restart creates no second intent",
        # a live state a marker the store never took cannot move
        "a full pending structure without a durable marker is dispatch_not_proven after restart, never a durable unknown",
        # a refusal is the socket's answer, not an operator notice
        "an authenticated local operator command reconciles by appending, and the same outcome is admitted again",
        "unauthenticated operator input and uncommissioned feedback reconcile nothing",
        # no proposal exists, so no notice can name one
        "a proposal row that cannot be committed is never sent, approves nothing and claims nothing durable",
    }
)

#: Events a later corpus adds, each handled by the module that drives it:
#: `(replay, step, main, caplog)` returns what it did not represent.
STEP_HANDLERS: dict[str, Callable[..., Awaitable[list[str]]]] = {}

#: The meaning of each operator notice the runtime sends, by a phrase it carries.
NOTICES = (
    ("reply again to approve", "commit_failed_retry"),
    ("had expired", "proposal_expired"),
    ("binding or authority changed", "approval_binding_changed"),
    ("earlier outcome is unresolved", "proposal_blocked_uncertain_outcome"),
    ("the resource is held", "dispatch_refused_contention"),
    ("closed: runtime restart", "proposal_aborted_restart"),
    ("closed: graceful shutdown", "proposal_aborted_restart"),
    ("closed: workflow failed", "proposal_aborted_restart"),
    ("v1_token_is_not_tier_c_approval", "token_v1_refused"),
    ("token already used", "token_replayed"),
    ("token refused", "token_refused"),
    ("could not be recorded", "no_proposal"),
)


#: CRITICAL lines that are the live runtime's in-memory unknown-outcome
#: diagnostic, not an event: no record and no operator notice goes with them.
LIVE_DIAGNOSTICS = (
    "the outcome of approved proposal %s cannot be held",
    "the outcome of approved proposal %s could not be appended",
)


class _Skill:
    name = "protector"
    version = "1.0.0"
    first_party = True
    config: dict[str, Any] = {}
    triggers: list[Any] = []
    actions: dict[str, Any] = {"available": [], "defaults": {}}
    sensors_required = [{"type": "current_clamp"}]


def _event(device_id: str) -> OriEvent:
    reading = SensorReading(
        sensor_id="load-current",
        sensor_type="current_clamp",
        value=9.0,
        unit="ampere",
        timestamp=1_787_000_000_000,
        quality=1.0,
    )
    return OriEvent.from_reading(reading, device_id)


class _Store(StateStore):
    """The real store, with the harness deciding when a commit is held or fails."""

    def __init__(self, path: str, harness: Replay) -> None:
        super().__init__(path)
        self._h = harness

    async def admit_tier_c_approval(self, *args: Any, **kwargs: Any) -> str:
        mode = self._h.commit_mode
        if mode == "held":
            self._h.commit_mode = "ok"
            raise sqlite3.OperationalError("database is locked")
        return await super().admit_tier_c_approval(*args, **kwargs)

    async def advance_tier_c_proposal(
        self, proposal_id: str, state: str, **kwargs: Any
    ) -> bool:
        if state == adm.DISPATCH_STARTED and not self._h.marker_durable:
            raise sqlite3.OperationalError("disk I/O error")
        if (
            state in (adm.EXECUTED, adm.DISPATCH_FAILED, adm.DISPATCH_OUTCOME_UNKNOWN)
            and not self._h.in_recovery
        ):
            # The live outcome append: held or refused as the corpus says.
            # Recovery's own writes after a restart are the store's to take.
            if self._h.outcome_write == "blocked":
                self._h.outcome_held += 1
                try:
                    await self._h.outcome_released.wait()
                finally:
                    self._h.outcome_held -= 1
            if self._h.outcome_write == "failed":
                self._h.outcome_refusals += 1
                raise sqlite3.DatabaseError("the outcome cannot be appended")
        return await super().advance_tier_c_proposal(proposal_id, state, **kwargs)


class _Operator:
    """Answers each proposal from the queue the harness feeds, by proposal id."""

    def __init__(self, harness: Replay) -> None:
        self._h = harness
        self.notices: list[str] = []

    async def send(self, *, alert: Any, to_number: str) -> bool:
        if alert.intent.value == "tier_c_approval":
            # The ask carries the reply code; the harness tracks proposal ids.
            code = str(alert.template_variables[3])
            held = self._h.dispatcher._reply_codes._codes if self._h.dispatcher else {}
            self._h.proposed.add(next((p for p, c in held.items() if c == code), code))
        else:
            self.notices.append(alert.sms_body)
        return True

    async def listen_for_response(
        self, *, from_number: str, timeout_seconds: int
    ) -> Any:
        # The harness feeds replies; the wait ends only with a reply, or with
        # the crash that cancels the dispatch. The workflow's own deadline is
        # the corpus's monotonic clock, never real time.
        return await self._h.await_reply(self._h.listening_for())


class Replay:
    """One sequence's world: clocks, store, operator, executor, dispatcher."""

    def __init__(
        self, tmp_path: Path, proposal: dict[str, Any], monkeypatch: Any
    ) -> None:
        self.console_mode = False
        self.phase = "init"
        self.in_recovery = False
        self.log_records: list[str] = []
        self.safe_default_attempts = 0
        self.alert_attempts: list[str] = []
        self.alert_retry_unrepresented = False
        self.path = str(tmp_path / "s.db")
        self.proposal = proposal
        self.monkeypatch = monkeypatch
        self.mono_ms = int(proposal["created_mono_ms"])
        self.wall_ms = int(proposal["created_at_ms"])
        self.binding = str(proposal["binding"])
        self.authority_salt = str(proposal["authority"])
        self.commit_mode = "ok"
        self.marker_durable = True
        self.outcome_write = "blocked"
        self.outcome_released = asyncio.Event()
        # Appends parked at the held store, and appends the store refused.
        self.outcome_held = 0
        self.outcome_refusals = 0
        # Dispatch is immediate in the runtime; the corpus observes the admitted
        # approval before it. The harness holds the entry to dispatch, purely
        # as observation, and releases it at the corpus's dispatch step.
        self.dispatch_released = asyncio.Event()
        # Proposals whose admitted approval waits at that gate.
        self.dispatch_held: set[str] = set()
        self.executor_answer: Any = True
        self.contention = False
        self.actuations = 0
        self.proposed: set[str] = set()
        self.replies: dict[str, asyncio.Queue[Any]] = {}
        # Listeners waiting for a reply to each proposal right now.
        self.listening: dict[str, int] = {}
        self.tasks: dict[str, asyncio.Task[Any]] = {}
        self.results: dict[str, Any] = {}
        self.next_ids: list[str] = []
        self.current_listen: list[str] = []
        self.store: _Store | None = None
        self.dispatcher: ActionDispatcher | None = None
        self.operator: _Operator | None = None
        self.key = Ed25519PrivateKey.generate()
        self.public = base64.b64encode(
            self.key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        #: The corpus's `events` as last stated: every one raised so far.
        self.events: list[str] = []
        #: How long a step waits for the world to come to rest; a hang bound.
        self.rest_deadline_s = DEADLINE_S
        # Set by the operator-socket corpus, which submits every local
        # reconcile through the socket and the bridge rather than the dispatcher.
        self.operator_transport: Any = None
        monkeypatch.setattr(dispatcher_module, "now_ms", lambda: self.wall_ms)
        monkeypatch.setattr(offline_tokens_module, "now_ms", lambda: self.wall_ms)
        monkeypatch.setattr(dispatcher_module, "_generate_proposal_id", self._next_id)
        monkeypatch.setattr(dispatcher_module, "next_approver_reply", self._sms_reply)
        self.seeded: Any = None
        # Set by a corpus whose replies arrive through a real phone ingress.
        self.phone_ingest: Callable[..., Awaitable[list[str]]] | None = None

    # ── the world ──────────────────────────────────────────────────────────
    def _next_id(self, *_: Any) -> str:
        return (
            self.next_ids.pop(0) if self.next_ids else str(self.proposal["proposal_id"])
        )

    async def _sms_reply(self, *_args: Any, **_kwargs: Any) -> Any:
        """A reply the harness feeds, as the enrolled approver's text."""
        body = await self.await_reply(self.listening_for())
        return InboundApprovalResponse(
            body=str(body),
            channel="sms",
            from_number=APPROVER_PHONE,
            received_at_ms=self.wall_ms,
            ingress=PhoneIngress.MODEM,
        )

    async def await_reply(self, proposal_id: str) -> Any:
        """The workflow's wait for a reply: it ends only when the harness feeds one."""
        queue = self.replies.setdefault(proposal_id, asyncio.Queue())
        self.listening[proposal_id] = self.listening.get(proposal_id, 0) + 1
        try:
            return await queue.get()
        finally:
            self.listening[proposal_id] -= 1

    async def parked(self, proposal_id: str) -> bool:
        """Whether a dispatch has finished or waits on something only a step moves.

        A dispatch waits on the harness in two places, each legitimate only in
        the lifecycle state that has it: for an operator reply (with none
        queued) while its proposal is still `proposed`, and at the entry to
        dispatch the harness holds while its approval is admitted and not yet
        dispatched. A dispatch whose proposal has moved past either is not
        parked whatever it waits on: it still has to finish.
        """
        task = self.tasks.get(proposal_id)
        if task is None or task.done():
            return True
        state = await self.state_of(proposal_id)
        if (
            state == adm.PROPOSED
            and self.listening.get(proposal_id, 0) > 0
            and not self.replies[proposal_id].qsize()
        ):
            return True
        return (
            state == adm.APPROVED_PENDING_DISPATCH
            and proposal_id in self.dispatch_held
            and not self.dispatch_released.is_set()
        )

    async def _all_parked(self) -> bool:
        for proposal_id in list(self.tasks):
            if not await self.parked(proposal_id):
                return False
        return True

    async def at_rest(self, what: str) -> None:
        """Wait until every dispatch is parked, its notices sent, its records written.

        An outcome append is excluded: a held or refusing store keeps it
        waiting or retrying for as long as the corpus says, and the outcome
        step waits for it by what it observes.
        """
        assert self.dispatcher is not None
        await wait_until(
            self._all_parked,
            what=f"{what}: every dispatch to finish or wait on the harness",
            deadline_s=self.rest_deadline_s,
        )
        await settle(
            {
                t
                for t in self.dispatcher.get_inflight_tier_d_tasks()
                if not t.get_name().startswith("tier-c-outcome:")
            },
            what=f"{what}: the notices and markers sent beside the act",
        )
        await drained(self.dispatcher)
        for proposal_id, task in self.tasks.items():
            if task.done() and not task.cancelled():
                self.results[proposal_id] = task.result()

    def listening_for(self) -> str:
        return (
            self.current_listen[-1]
            if self.current_listen
            else str(self.proposal["proposal_id"])
        )

    def facts(self, zone_id: str | None = None) -> TierCAuthorityFacts:
        return TierCAuthorityFacts(
            zone_id=str(zone_id or self.proposal["zone"]),
            zone_document={
                "zone_id": self.proposal["zone"],
                "authority": self.authority_salt,
            },
            binding_digest=self.binding,
            safety_profile_digest="",
            resource_for={
                "open_protected_circuit": str(self.proposal["target"]),
                "close_protected_circuit": str(self.proposal["target"]),
            },
            deployment_inputs={},
        )

    async def start(self, *, recover: bool) -> None:
        self.phase += " start:open"
        self.store = _Store(self.path, self)
        await self.store.open()
        self.seeded = await seed_sms_approver(self.store)
        self.phase += " start:opened"
        self.operator = _Operator(self)

        harness = self

        class _Gate:
            """Admits every act; contention is the harness's to decide at dispatch."""

            async def mark_proposal(self, _token: Any, _proposal_id: str) -> None:
                return None

            async def request(
                self, identity: Any, tier: str, contributor: Any, **_k: Any
            ) -> Any:
                return types.SimpleNamespace(
                    admission=Admission.ADMITTED,
                    may_execute=True,
                    token=object(),
                    safety_conflict=False,
                    reason="",
                )

            async def mark_running(self, _token: Any) -> None:
                return None

            async def mark_uncertain(self, _token: Any) -> None:
                return None

            async def retire(self, _token: Any, _result: Any = None) -> None:
                return None

            async def reply_admitted(self, _token: Any) -> bool:
                return not harness.contention

        self.dispatcher = TargetedDispatcher(
            state_store=self.store,
            alert_sender=self.operator,
            offline_token_verifier=OfflineTierCTokenVerifier(
                public_key_b64=self.public
            ),
            config={"operator_contact": "+2348000000000", "relay_enabled": True},
            # Resolved per call, so a sequence's later proposal on another
            # zone can swap the facts while it is created.
            authority_facts=lambda zone_id=None: self.facts(zone_id),
            approvers=lambda: self.seeded,
        )
        self.dispatcher.bind_resource_gate(
            _Gate(),
            BindingView(
                zone_identity_key=("local_gpio", "pin:26"),
                binding_revision="1",
                consequence_by_outcome={
                    "open_protected_circuit": "hard",
                    "close_protected_circuit": "hard",
                },
            ),
        )
        self.dispatcher._clock = lambda: self.mono_ms / 1000.0
        if self.console_mode:
            # Replies arrive on the local console: no remote channel, and the
            # console listener reads the same per-proposal queue.
            self.dispatcher._local_console_enabled = True
            self.dispatcher._tier_c_comms_available = lambda: False  # type: ignore[method-assign]

            async def console(**kwargs: Any) -> str | None:
                return await self.await_reply(kwargs["proposal_id"])

            self.dispatcher._listen_for_local_console_response = console  # type: ignore[method-assign]
        real_dispatch = self.dispatcher._dispatch_admitted
        dispatch_signature = inspect.signature(real_dispatch)

        async def held_dispatch(*args: Any, **kwargs: Any) -> Any:
            row = dispatch_signature.bind(*args, **kwargs).arguments["row"]
            held = str(row["proposal_id"])
            self.dispatch_held.add(held)
            try:
                await self.dispatch_released.wait()
            finally:
                self.dispatch_held.discard(held)
            return await real_dispatch(*args, **kwargs)

        self.dispatcher._dispatch_admitted = held_dispatch  # type: ignore[method-assign]

        async def act(*_a: Any, **_k: Any) -> Any:
            # The corpus counts dispatches that reached the actuator, whatever
            # the actuator then reported.
            self.actuations += 1
            answer = self.executor_answer
            if answer in (True, False, NOT_PERFORMED):
                return answer
            raise RuntimeError(str(answer))

        async def log_to_dashboard(_action: str, ctx: Any) -> bool:
            # The durable log of the safe default names its proposal.
            self.safe_default_attempts += 1
            self.log_records.append(str(ctx.event.context.get("proposal_id", "")))
            return True

        async def alert_sms(_action: str, ctx: Any) -> bool:
            # Every alert attempt carries the proposal identifier.
            self.alert_attempts.append(str(ctx.event.context.get("proposal_id", "")))
            return True

        for name in ("trip_relay", "release_relay", "close_gas_valve"):
            self.dispatcher.register_executor(name, act)
        self.dispatcher.register_executor("log_to_dashboard", log_to_dashboard)
        self.dispatcher.register_executor("alert_sms", alert_sms)
        if recover:
            self.phase += " start:recover"
            self.in_recovery = True
            try:
                await self.dispatcher.recover_tier_c_at_start(self.store)
            finally:
                self.in_recovery = False
            self.phase += " start:recovered"

    async def propose(
        self, proposal_id: str, *, action: str = "trip_relay", timeout_s: int
    ) -> None:
        assert self.dispatcher is not None and self.store is not None
        self.next_ids.append(proposal_id)
        self.current_listen.append(proposal_id)
        task = asyncio.create_task(
            self.dispatcher.dispatch(
                action=action,
                tier="C",
                context=SkillContext(
                    skill=_Skill(),
                    event=_event(str(self.proposal["device_id"])),
                    state_store=self.store,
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
                safe_default_action=str(
                    self.proposal.get("safe_default_action", "log_to_dashboard")
                ),
                approval_timeout=timeout_s,
            )
        )
        self.tasks[proposal_id] = task
        # Proposed and waiting for its reply, or already finished (refused).
        await self.at_rest(f"proposal {proposal_id}")

    async def crash(self) -> None:
        assert self.dispatcher is not None and self.store is not None

        async def bounded(what: str, awaitable: Any) -> None:
            try:
                await asyncio.wait_for(awaitable, DEADLINE_S)
            except asyncio.TimeoutError:
                raise AssertionError(f"crash: {what} did not finish") from None

        for task in self.tasks.values():
            if not task.done():
                task.cancel()
        self.phase += " crash:dispatch-tasks"
        await bounded(
            "dispatch tasks",
            asyncio.gather(*self.tasks.values(), return_exceptions=True),
        )
        retries = self.dispatcher.get_inflight_tier_d_tasks()
        for task in retries:
            task.cancel()
        if retries:
            await bounded(
                "tracked tasks", asyncio.gather(*retries, return_exceptions=True)
            )
        self.phase += " crash:abandon"
        await bounded("abandon_records", self.dispatcher.abandon_records())
        self.phase += " crash:close"
        await bounded("store.close", self.store.close())
        self.phase += " crash:done"
        self.tasks.clear()
        self.current_listen.clear()

    # ── what the corpus reads ─────────────────────────────────────────────
    async def state_of(self, proposal_id: str) -> str | None:
        assert self.store is not None
        row = await self.store.get_tier_c_proposal(proposal_id)
        return None if row is None else str(row["decision_state"])

    async def records(self, proposal_id: str) -> list[str]:
        assert self.store is not None
        return await self.store.get_tier_c_proposal_records(proposal_id)

    async def intents(self, proposal_id: str) -> int:
        assert self.store is not None
        return len(await self.store.get_tier_c_safe_default_intents(proposal_id))

    async def token_consumed(self, token_id: str) -> bool:
        with sqlite3.connect(self.path) as reader:
            row = reader.execute(
                "SELECT 1 FROM offline_token_consumption WHERE token_id = ?",
                (token_id,),
            ).fetchone()
        return row is not None

    async def reserved(self) -> int:
        assert self.store is not None
        rows = await self.store.get_tier_c_proposals(
            adm.APPROVED_PENDING_DISPATCH, adm.DISPATCH_STARTED
        )
        return len(rows)

    def last_notice(self) -> str | None:
        assert self.operator is not None
        if not self.operator.notices:
            return None
        text = self.operator.notices[-1]
        for phrase, meaning in NOTICES:
            if phrase in text:
                return meaning
        return text

    def token_text(self, claims: dict[str, Any]) -> str:
        payload = dict(claims)
        if payload.get("token_version") == 2:
            signature = self.key.sign(
                V2_SIGNATURE_DOMAIN + b"\x00" + canonical_signed_payload(payload)
            )
        else:
            signature = self.key.sign(canonical_signed_payload(payload))
        payload["signature"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
        return "TOKEN:" + json.dumps(payload)


def _sequences(corpus: dict[str, Any]) -> list[Any]:
    return [
        pytest.param(seq, id=seq["name"])
        for seq in corpus["sequences"]
        if isinstance(seq, dict)
    ]


async def _check(
    replay: Replay, step: dict[str, Any], main: str, caplog: Any
) -> list[str]:
    """Compare a step's expectations; return what the harness did not represent."""
    expect = step.get("expect", {})
    unrepresented: list[str] = []
    assert replay.dispatcher is not None
    # Whatever the step set going has finished or waits on the harness.
    await replay.at_rest(f"{replay.phase} check")
    if (
        "state" in expect
        and not replay.marker_durable
        and expect["state"] == adm.DISPATCH_STARTED
    ):
        unrepresented.append(
            "state dispatch_started with a marker the store did not take: this runtime's "
            "state is the durable row, which a marker that never landed does not move"
        )
    elif "state" in expect:
        assert await replay.state_of(main) == expect["state"], (
            step,
            await replay.records(main),
            getattr(replay.results.get(main), "action_taken", None),
            sorted(replay.proposed),
        )
    if "actuations" in expect:
        assert replay.actuations == expect["actuations"], (
            "actuations",
            replay.actuations,
            step,
            await replay.records(main),
        )
    if "records" in expect:
        if not replay.marker_durable and adm.DISPATCH_STARTED in expect["records"]:
            unrepresented.append(
                "records with a marker the store did not take: this runtime's records "
                "are the durable rows, and a marker that never landed is not among them"
            )
        else:
            assert await replay.records(main) == expect["records"], (
                "records",
                await replay.records(main),
                step,
            )
    if "safe_default" in expect:
        assert (await replay.intents(main) > 0) is bool(expect["safe_default"]), step
    if "safe_default_intents" in expect:
        assert await replay.intents(main) == expect["safe_default_intents"], step
    if "reserved" in expect:
        assert await replay.reserved() == expect["reserved"], step
    if "action_records" in expect:
        records = replay.dispatcher.action_records()
        for key, value in expect["action_records"].items():
            assert records.get(key) == value, (key, records, step)
    if "evidence_status" in expect:
        degraded = replay.dispatcher.action_records_degrade_health()
        assert degraded is (expect["evidence_status"] == "degraded"), step
    if "token_consumed" in expect:
        token = step.get("token") or {}
        assert await replay.token_consumed(str(token.get("token_id", ""))) is bool(
            expect["token_consumed"]
        ), step
    if "notice" in expect:
        wanted = expect["notice"]
        got = replay.last_notice()
        if wanted is None:
            assert got is None, step
        elif wanted in ("no_proposal",):
            unrepresented.append(
                "notice:no_proposal (no proposal exists, so no notice can name it)"
            )
        else:
            assert got == wanted, (got, step)
    if "dispatch_refused" in expect and expect["dispatch_refused"]:
        # Nothing to dispatch: the actuation count already says so.
        pass
    if "later" in expect:
        for later_id, state in expect["later"].items():
            assert await replay.state_of(later_id) == state, (later_id, step)
    if "later_safe_default_intents" in expect:
        for later_id, count in expect["later_safe_default_intents"].items():
            assert await replay.intents(later_id) == count, (later_id, step)
    if "admitted" in expect:
        pass  # decided by the propose step itself
    if "events" in expect:
        # A CRITICAL event of either kind is a CRITICAL log line here. A longer
        # list than the last one is raised now; the same list raises nothing.
        critical = [
            r.getMessage()
            for r in caplog.records
            if r.levelno >= logging.CRITICAL
            and not any(line in str(r.msg) for line in LIVE_DIAGNOSTICS)
        ]
        raised = len(expect["events"]) > len(replay.events)
        assert bool(critical) is raised, (critical, replay.events, step)
        replay.events = list(expect["events"])
    if "proposal_sent" in expect:
        assert (main in replay.proposed) is bool(expect["proposal_sent"]), step
    if "safe_default_attempted" in expect:
        # Observed at the executor: `safe_default_used` records execution, and
        # a path that may not claim it attempts the safe default all the same.
        assert (replay.safe_default_attempts > 0) is bool(
            expect["safe_default_attempted"]
        ), step
    if "safe_default_recorded" in expect:
        assert (await replay.intents(main) > 0) is bool(
            expect["safe_default_recorded"]
        ), step
    if "token_format" in expect:
        payload = dict(step.get("token") or {})
        version = offline_tokens_module.token_version(payload)
        assert {1: "v1", 2: "v2", None: "malformed"}[version] == expect[
            "token_format"
        ], step
    if "log_records" in expect:
        assert (
            len([r for r in replay.log_records if r == main]) == expect["log_records"]
        ), (
            replay.log_records,
            step,
        )
    if "alert_attempts" in expect:
        if replay.alert_retry_unrepresented:
            unrepresented.append(
                f"alert_attempts after a provider answer: {NOT_REPRESENTED['alert_result']}"
            )
        else:
            assert replay.alert_attempts == expect["alert_attempts"], (
                replay.alert_attempts,
                step,
            )
    return unrepresented


def _executor_answer(result: str) -> Any:
    if result == "executed":
        return True
    if result == "failed":
        return NOT_PERFORMED
    return False


async def _run(replay: Replay, sequence: dict[str, Any], caplog: Any) -> list[str]:
    proposal = replay.proposal
    main = str(proposal["proposal_id"])
    lifetime_s = (
        int(proposal["expires_at_ms"]) - int(proposal["created_at_ms"])
    ) // 1000
    unrepresented: list[str] = []
    steps = list(sequence["steps"])
    # The proposal listens on the channel its first reply arrives on: a remote
    # reply is an enrolled approver's text, and a console reply after it finds
    # the proposal already closed.
    first = next((s for s in steps if s.get("event") == "reply"), {})
    replay.console_mode = first.get("path") in ("console", "offline_token")
    await replay.start(recover=False)
    caplog.set_level(logging.CRITICAL)
    for token_id in sequence.get("consumed_token_ids", []):
        # The corpus's world: this token was claimed by an earlier approval.
        assert replay.store is not None
        assert await replay.store.claim_offline_token(
            token_id=str(token_id),
            device_id=str(proposal["device_id"]),
            action="trip_relay",
        )
    if not steps or steps[0]["event"] != "create":
        # The corpus's proposal exists before its first step.
        await replay.propose(main, timeout_s=lifetime_s)

    for index, step in enumerate(steps):
        event = step["event"]
        expect = step.get("expect", {})
        replay.phase = f"step {index} {event}"
        # The executor answers at the dispatch step, so what that answer raises
        # is the outcome step's.
        if event != "outcome":
            caplog.clear()

        if event == "create":
            assert replay.store is not None
            if step["commit"] == "failed":
                original = replay.store.create_tier_c_proposal

                async def refuse(**_k: Any) -> str:
                    raise sqlite3.OperationalError("disk I/O error")

                replay.store.create_tier_c_proposal = refuse  # type: ignore[method-assign]
                await replay.propose(main, timeout_s=lifetime_s)
                replay.store.create_tier_c_proposal = original  # type: ignore[method-assign]
            else:
                await replay.propose(main, timeout_s=lifetime_s)
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event in ("evidence_stopped", "evidence_disabled", "gateway_unavailable"):
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "reply":
            replay.mono_ms = int(step["mono_ms"])
            replay.wall_ms = int(step["wall_ms"])
            target = str(step.get("proposal", main))
            assert replay.dispatcher is not None and replay.store is not None
            if replay.phone_ingest is not None and "receive_path" in step:
                unrepresented += await replay.phone_ingest(step, main, caplog)
                continue
            if not step.get("authenticated", True):
                # Ingress drops an unauthenticated reply before the dispatcher.
                unrepresented += await _check(replay, step, main, caplog)
                continue
            replay.commit_mode = str(step.get("commit", "ok"))
            replay.dispatcher._pending_ceiling = (
                0 if step.get("reservation") == "unavailable" else 64
            )
            decision = "YES" if step["decision"] == "yes" else "NO"
            if step["path"] == "offline_token":
                reply = replay.token_text(step["token"])
            elif step["path"] == "console":
                # The console is no phone channel: it names the proposal ID.
                reply = f"{decision}-{target}"
            else:
                codes = replay.dispatcher._reply_codes._codes
                reply = f"{decision}-{codes.get(target, target)}"
            state_before = await replay.state_of(target)
            task = replay.tasks.get(target)
            listening = (
                task is not None and not task.done() and state_before == adm.PROPOSED
            )
            if not listening:
                # No open proposal listens: a reply to a closed or absent one is
                # dropped, and admission refuses it with the answer its recorded
                # state implies, leaving that state as it was.
                assert state_before != adm.PROPOSED, (target, state_before)
                answer = await replay.store.admit_tier_c_approval(
                    target,
                    binding_digest=replay.binding,
                    authority_json="",
                    reservation_ceiling=64,
                )
                if state_before is None:
                    expected = "closed:none"
                elif state_before in adm.ADMITTED_STATES:
                    expected = "duplicate"
                else:
                    expected = f"closed:{state_before}"
                assert answer == expected, (target, state_before, answer)
                assert await replay.state_of(target) == state_before, target
                unrepresented += await _check(replay, step, main, caplog)
                continue
            await replay.replies.setdefault(target, asyncio.Queue()).put(reply)
            # The reply is taken; the workflow then closes the proposal,
            # holds an admitted approval at the harness's dispatch gate, or
            # listens again. A proposal that closed wrote its closing state
            # off the act's path, which the rest point also waits for.
            await replay.at_rest(f"step {index} reply to {target}")
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "dispatch":
            replay.mono_ms = int(step["mono_ms"])
            replay.wall_ms = int(step["wall_ms"])
            assert replay.dispatcher is not None
            replay.contention = bool(step.get("contention", False))
            replay.marker_durable = bool(step.get("marker_durable", True))
            if step.get("pending_at_ceiling"):
                replay.dispatcher._pending_ceiling = 0
            outcome_step = next(
                (
                    s
                    for s in steps[index + 1 :]
                    if s["event"] in ("outcome", "reply", "restart", "crash")
                ),
                {},
            )
            if outcome_step.get("event") == "outcome":
                replay.executor_answer = _executor_answer(
                    str(outcome_step.get("result", "executed"))
                )
                replay.outcome_write = "blocked"
            else:
                replay.executor_answer = True
                replay.outcome_write = "blocked"
            state_before = await replay.state_of(main)
            if state_before == adm.APPROVED_PENDING_DISPATCH:
                actuations_before = replay.actuations
                replay.dispatch_released.set()

                async def acted() -> bool:
                    t = replay.tasks.get(main)
                    return (
                        replay.actuations != actuations_before
                        or (t is not None and t.done())
                        or await replay.state_of(main) != adm.APPROVED_PENDING_DISPATCH
                    )

                await wait_until(acted, what=f"step {index}: dispatch to act or close")
                if replay.marker_durable:
                    # The marker is written beside the act, never awaited by
                    # it; a loaded runner lands it after the actuation.
                    async def marked() -> bool:
                        return (
                            await replay.state_of(main) != adm.APPROVED_PENDING_DISPATCH
                        )

                    await wait_until(marked, what=f"step {index}: the dispatch marker")
                await replay.at_rest(f"step {index} dispatch")
                replay.dispatch_released.clear()
            # else: nothing is admitted, so nothing dispatches.
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "outcome":
            write = str(step.get("write", "ok"))
            if write == "blocked":
                replay.outcome_write = "blocked"
                await wait_until(
                    lambda: replay.outcome_held > 0,
                    what=f"step {index}: the outcome append to reach the held store",
                )
            elif write == "failed":
                replay.outcome_write = "failed"
                refusals = replay.outcome_refusals
                replay.outcome_released.set()
                await wait_until(
                    lambda: replay.outcome_refusals > refusals,
                    what=f"step {index}: the store to refuse the outcome append",
                )
            else:
                replay.outcome_write = "ok"
                replay.outcome_released.set()
                # Waited for whatever the row reads: the store commits the
                # append before the task's bookkeeping runs, so a row already
                # settled does not mean the task has finished.
                assert replay.dispatcher is not None
                await settle(
                    {
                        t
                        for t in replay.dispatcher.get_inflight_tier_d_tasks()
                        if t.get_name().startswith("tier-c-outcome:")
                    },
                    what=f"step {index}: the released outcome append",
                )
            await replay.at_rest(f"step {index} outcome")
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "crash":
            if step.get("non_dispatch_record"):
                unrepresented.append(
                    f"crash.non_dispatch_record: {NOT_REPRESENTED['non_dispatch_record']}"
                )
                return unrepresented
            await replay.crash()
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "restart":
            if replay.store is not None and replay.store._conn is not None:
                await replay.crash()
            replay.mono_ms = 1_000
            replay.outcome_write = "blocked"
            replay.outcome_released = asyncio.Event()
            replay.dispatch_released = asyncio.Event()
            await replay.start(recover=True)
            await replay.at_rest(f"step {index} restart")
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "propose":
            assert replay.store is not None
            if step["tier"] != "C":
                # Tier D never consults the approval record, and neither do
                # Tier A and Tier B: the block reaches only a Tier C proposal.
                assert expect.get("admitted", True) is True
                continue
            assert replay.dispatcher is not None
            # Whether a proposal is admitted is decided by proposing one: the
            # runtime's own creation path answers, not a rule the harness
            # re-implements. A proposal the corpus does not name is scratch and
            # ends quietly once its answer is read.
            opens = str(step.get("opens") or f"scratch-{index}")
            action = (
                "release_relay"
                if step["outcome"] == "close_protected_circuit"
                else "trip_relay"
            )
            zone = str(step["zone"])
            base_facts = replay.facts
            # The later proposal is created on its own zone; admission asks
            # for that zone's facts by name.
            replay.facts = lambda zone_id=None, z=zone, f=base_facts: f(zone_id or z)  # type: ignore[method-assign]
            await replay.propose(opens, action=action, timeout_s=lifetime_s)
            replay.facts = base_facts  # type: ignore[method-assign]
            answer = replay.results.get(opens)
            blocked = (
                answer is not None
                and answer.action_taken == "refused_outcome_uncertain"
            )
            assert (not blocked) is bool(expect["admitted"]), (
                getattr(answer, "action_taken", None),
                step,
            )
            if not step.get("opens") and not blocked:
                scratch = replay.tasks.pop(opens, None)
                if scratch is not None and not scratch.done():
                    scratch.cancel()
                    await asyncio.gather(scratch, return_exceptions=True)
                await replay.store.advance_tier_c_proposal(  # type: ignore[union-attr]
                    opens, adm.REJECTED, from_states=(adm.PROPOSED,), reason="scratch"
                )
                replay.proposed.discard(opens)
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "reconcile":
            assert replay.dispatcher is not None and replay.store is not None
            source = step.get("source")
            if source == "operator_local" and replay.operator_transport is not None:
                unrepresented += await replay.operator_transport(
                    replay, step, main, caplog
                )
                continue
            if source == "operator_local":
                caller = step.get("caller", {})
                if (
                    not step.get("authenticated", True)
                    or caller.get("credentials") != "peer"
                ):
                    if expect.get("notice") == "reconcile_refused":
                        unrepresented.append(
                            "notice:reconcile_refused (a refusal is the socket's answer, not an operator notice)"
                        )
                        step = {
                            **step,
                            "expect": {
                                k: v for k, v in expect.items() if k != "notice"
                            },
                        }
                    unrepresented += await _check(replay, step, main, caplog)
                    continue
                await replay.dispatcher.reconcile_tier_c(
                    replay.store,
                    proposal_id=str(step["proposal_id"]),
                    device_id=str(step["device_id"]),
                    runtime_device_id=str(proposal["device_id"]),
                    zone_id=str(step["zone_id"]),
                    outcome=str(step["outcome"]),
                    reason=str(step["reason"]),
                    note=step.get("note"),
                    principal_uid=caller.get("uid"),
                    principal_account=caller.get("account"),
                    principal_login_uid=caller.get("login_uid"),
                )
                if expect.get("notice") == "reconcile_refused":
                    unrepresented.append(
                        "notice:reconcile_refused (a refusal is the socket's answer, not an operator notice)"
                    )
                    step = {
                        **step,
                        "expect": {k: v for k, v in expect.items() if k != "notice"},
                    }
            elif source == "commissioned_feedback":
                reconciled = (
                    await replay.dispatcher.reconcile_from_commissioned_feedback(
                        replay.store,
                        zone_id=str(step["zone"]),
                        outcome_observed=step["outcome"] == "executed",
                        mapping_proves=bool(step.get("mapping_proves", False))
                        and bool(step.get("authenticated", True)),
                    )
                )
                if not reconciled and expect.get("notice") == "reconcile_refused":
                    # Feedback that reconciles nothing raises no operator notice.
                    unrepresented.append(
                        "notice:reconcile_refused (feedback that reconciles nothing "
                        "raises no operator notice)"
                    )
                    step = {
                        **step,
                        "expect": {k: v for k, v in expect.items() if k != "notice"},
                    }
            else:
                # A sensor, a model, a gateway answer or the absence of an alarm:
                # none is commissioned feedback whose mapping proves the
                # outcome, so the only path such an observation could take
                # reconciles nothing. The refusal has no operator notice.
                reconciled = (
                    await replay.dispatcher.reconcile_from_commissioned_feedback(
                        replay.store,
                        zone_id=str(step.get("zone", proposal["zone"])),
                        outcome_observed=step.get("outcome") == "executed",
                        mapping_proves=False,
                    )
                )
                assert reconciled == [], (source, reconciled)
                if expect.get("notice") == "reconcile_refused":
                    unrepresented.append(
                        "notice:reconcile_refused (a refusal is the socket's answer, not an operator notice)"
                    )
                step = {
                    **step,
                    "expect": {k: v for k, v in expect.items() if k != "notice"},
                }
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "binding_change":
            if "binding" in step:
                replay.binding = str(step["binding"])
            if "authority" in step:
                replay.authority_salt = str(step["authority"])
            unrepresented += await _check(replay, step, main, caplog)
            continue

        if event == "alert_result":
            # The provider's answer and the retry it drives are the alert
            # outbox's; from here the attempt count is not this harness's.
            replay.alert_retry_unrepresented = True
            unrepresented.append(f"alert_result: {NOT_REPRESENTED['alert_result']}")
            continue

        if event in STEP_HANDLERS:
            unrepresented += await STEP_HANDLERS[event](replay, step, main, caplog)
            continue

        raise AssertionError(f"unknown step {event}")
    return unrepresented


async def _bounded_run(
    replay: Replay, sequence: dict[str, Any], caplog: Any
) -> list[str]:
    """Run the sequence, and on a stall report every task's frames instead of hanging."""
    import io
    import traceback

    try:
        return await asyncio.wait_for(_run(replay, sequence, caplog), 4 * DEADLINE_S)
    except asyncio.TimeoutError:
        import sys
        import threading

        report = io.StringIO()
        for task in asyncio.all_tasks():
            if task is asyncio.current_task():
                continue
            report.write(f"\n--- task {task.get_name()}\n")
            for frame in task.get_stack(limit=8):
                traceback.print_stack(frame, limit=1, file=report)
        names = {t.ident: t.name for t in threading.enumerate()}
        for ident, frame in sys._current_frames().items():
            if ident == threading.get_ident():
                continue
            report.write(f"\n--- thread {names.get(ident, ident)}\n")
            traceback.print_stack(frame, limit=6, file=report)
        raise AssertionError(
            f"the sequence stalled at {replay.phase}:" + report.getvalue()
        ) from None


@pytest.mark.parametrize("sequence", _sequences(ADMISSION))
async def test_admission_sequence(
    sequence: dict[str, Any], tmp_path: Path, monkeypatch: Any, caplog: Any
) -> None:
    replay = Replay(
        tmp_path, {**ADMISSION["proposal"], **sequence.get("proposal", {})}, monkeypatch
    )
    try:
        unrepresented = await _bounded_run(replay, sequence, caplog)
    finally:
        if replay.store is not None and replay.store._conn is not None:
            await replay.crash()
    if unrepresented:
        assert sequence["name"] in EXPECTED_NOT_REPRESENTED, (
            "an unexpected sequence was not fully represented",
            sequence["name"],
            sorted(set(unrepresented)),
        )
        pytest.skip(
            "not represented by this runtime: " + "; ".join(sorted(set(unrepresented)))
        )
    else:
        assert sequence["name"] not in EXPECTED_NOT_REPRESENTED, (
            "a sequence pinned as not represented now runs in full; unpin it",
            sequence["name"],
        )


@pytest.mark.parametrize("sequence", _sequences(BINDING))
async def test_token_binding_sequence(
    sequence: dict[str, Any], tmp_path: Path, monkeypatch: Any, caplog: Any
) -> None:
    replay = Replay(
        tmp_path, {**BINDING["proposal"], **sequence.get("proposal", {})}, monkeypatch
    )
    try:
        unrepresented = await _bounded_run(replay, sequence, caplog)
    finally:
        if replay.store is not None and replay.store._conn is not None:
            await replay.crash()
    if unrepresented:
        assert sequence["name"] in EXPECTED_NOT_REPRESENTED, (
            "an unexpected sequence was not fully represented",
            sequence["name"],
            sorted(set(unrepresented)),
        )
        pytest.skip(
            "not represented by this runtime: " + "; ".join(sorted(set(unrepresented)))
        )
    else:
        assert sequence["name"] not in EXPECTED_NOT_REPRESENTED, (
            "a sequence pinned as not represented now runs in full; unpin it",
            sequence["name"],
        )


@pytest.mark.parametrize(
    "case", BINDING["host_state_token_cases"], ids=lambda c: c["name"]
)
async def test_host_state_token_cases(case: dict[str, Any], tmp_path: Path) -> None:
    """A token approves nothing on the existing workflow's host-state Tier C."""
    from unittest.mock import AsyncMock, patch

    store = StateStore(str(tmp_path / "s.db"))
    await store.open()
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode("ascii")
    payload = dict(case["token"])
    if payload.get("token_version") == 2:
        signature = key.sign(
            V2_SIGNATURE_DOMAIN + b"\x00" + canonical_signed_payload(payload)
        )
    else:
        signature = key.sign(canonical_signed_payload(payload))
    payload["signature"] = "ed25519:" + base64.b64encode(signature).decode("ascii")
    dispatcher = TargetedDispatcher(
        state_store=store,
        offline_token_verifier=OfflineTierCTokenVerifier(public_key_b64=public),
        config={"local_console_enabled": True, "operator_contact": "+2348000000000"},
    )
    acted = AsyncMock(return_value=True)
    dispatcher.register_executor(case["action"], acted)
    dispatcher.register_executor("log_to_dashboard", AsyncMock(return_value=True))
    try:
        with patch.object(
            dispatcher,
            "_listen_for_local_console_response",
            new=AsyncMock(return_value="TOKEN:" + json.dumps(payload)),
        ):
            result = await dispatcher.dispatch(
                case["action"],
                case["tier"],
                SkillContext(
                    skill=_Skill(),
                    event=_event(case["token"]["device_id"]),
                    state_store=store,
                    trigger_name="t",
                ),
                ReasoningResult(
                    text="",
                    tier="rule",
                    reasoning_source="rule",
                    model="m",
                    tokens_used=0,
                    latency_ms=0,
                ),
                approval_timeout_seconds=5,
            )
        await drained(dispatcher)
        with sqlite3.connect(str(tmp_path / "s.db")) as reader:
            consumed = reader.execute(
                "SELECT count(*) FROM offline_token_consumption"
            ).fetchone()[0]
    finally:
        await store.close()
    assert result.approved is False
    acted.assert_not_awaited()
    assert bool(consumed) is bool(case["token_consumed"])


def test_every_pinned_sequence_exists_in_the_corpora() -> None:
    names = {seq["name"] for seq in ADMISSION["sequences"]} | {
        seq["name"] for seq in BINDING["sequences"]
    }
    assert EXPECTED_NOT_REPRESENTED <= names, EXPECTED_NOT_REPRESENTED - names


async def test_a_dispatch_still_running_after_its_outcome_is_never_at_rest(
    tmp_path: Path, monkeypatch: Any, caplog: Any
) -> None:
    """A rest point that accepted any listener would pass a dispatch that acted,
    recorded `executed`, and then waited for a reply that can never matter."""
    replay = Replay(tmp_path, ADMISSION["proposal"], monkeypatch)
    replay.rest_deadline_s = 0.5
    start = replay.start
    signature = inspect.signature(ActionDispatcher._dispatch_admitted)

    async def start_with_a_lingering_dispatch(*args: Any, **kwargs: Any) -> None:
        await start(*args, **kwargs)
        assert replay.dispatcher is not None
        dispatcher = replay.dispatcher
        admitted = dispatcher._dispatch_admitted

        async def lingering(*a: Any, **kw: Any) -> Any:
            result = await admitted(*a, **kw)
            row = signature.bind(dispatcher, *a, **kw).arguments["row"]
            await replay.await_reply(str(row["proposal_id"]))
            return result

        dispatcher._dispatch_admitted = lingering  # type: ignore[method-assign]

    replay.start = start_with_a_lingering_dispatch  # type: ignore[method-assign]
    sequence = next(
        s
        for s in ADMISSION["sequences"]
        if s["name"] == "a live approval dispatches immediately and records its outcome"
    )
    try:
        with pytest.raises(AssertionError, match="every dispatch to finish"):
            await _run(replay, sequence, caplog)
    finally:
        if replay.store is not None and replay.store._conn is not None:
            await replay.crash()
