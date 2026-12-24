# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""The release-owned safety registry: activation, evaluation, actuation.

Assembled once at startup from the release-shipped profile set and the
accepted binding's zones — skills, configuration and policy are structurally
not inputs — and consulted synchronously for every reading before anything
else sees it. A matched profile's outcome executes through a registry-owned
seam holding an unforgeable authority token; no dispatcher, skill context,
or remote path participates.

The trip sequence is the contract's: a bounded intent append that never
delays the command, the machine's pending posture, one driver attempt under
the in-flight lease, the durable record, then the resolution mark. Retries
for unresolved commands and unpersisted records are reading-independent
obligations with bounded backoff and no terminal limit.
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Iterable, Mapping, Protocol
from uuid import uuid4

from ori.safety.activation import (
    ActivationResult,
    ZoneFacts,
    activate,
)
from ori.safety.adoption import ActuatorRecord, adoption_decline
from ori.safety.evaluation import EvaluationVerdict, evaluate_reading
from ori.safety.trip_state import (
    OPEN_PROTECTED_CIRCUIT,
    TRIPPED,
    CommandSequenceError,
    DeferredStartupGate,
    ZoneTripState,
)
from ori.security.commissioning.profiles import ProfileSet
from ori.security.firmware.reading_age import signing_clock_ns
from ori.state.store import TripJournal
from ori.utils.time_utils import now_ms

logger = logging.getLogger(__name__)

#: The retained, verified record of a zone in a binding by `binding_seq`, or
#: None when the device holds no readable record of it.
RetainedZoneLookup = Callable[[int, str], Awaitable[ActuatorRecord | None]]

# The intent-append deadline: a reviewed, release-owned constant, at the
# contract's 250 ms ceiling. No configuration, policy, or remote input
# selects it — whoever chooses this number controls Tier D response latency.
TRIP_INTENT_APPEND_DEADLINE_MS = 250

# Safety notices repeat no faster than this per pair and kind: the contract
# requires bounded suppression so a persistent fault is not a message flood.
SAFETY_ALERT_SUPPRESSION_S = 300.0

# Measurement loss is declared after this many missed poll intervals with
# no credible reading, and never sooner than the floor: fast pollers get
# the floor's tolerance, and a sensor with no declared interval gets
# exactly the floor. Both are release-owned and documented, not
# configurable.
MEASUREMENT_LOSS_INTERVALS = 5
MEASUREMENT_LOSS_FLOOR_MS = 60_000

RETRY_BACKOFF_BASE_S = 1.0
RETRY_BACKOFF_CAP_S = 60.0

# How long the record write waits behind its own intent before deferring to
# recovery. Release-owned like the deadline; injectable only for tests.
RECORD_ORDER_GRACE_S = 5.0


def elapsed_ms() -> int:
    """Milliseconds on a clock that is never stepped and, where the platform
    has one, keeps counting through a suspend: a corrected wall clock neither
    hides a silent sensor nor invents one."""
    now = signing_clock_ns()
    return (time.monotonic_ns() if now is None else now) // 1_000_000


class SafetyAlertSink(Protocol):
    """Where mandatory Tier A safety notices go. The runtime's sink calls
    its delivery-or-durable-queue path directly — never the dispatcher and
    never anything DevicePolicy can gate — so a safety-path notice cannot
    disappear behind entitlement."""

    async def send(
        self, *, kind: str, zone_id: str, profile_id: str, message: str
    ) -> bool:
        """Deliver or durably queue one notice; True when it is accounted for."""
        raise NotImplementedError


class OutcomeCommander(Protocol):
    """The commissioned actuation seam the registry commands through."""

    async def command_outcome(self, zone_id: str, outcome: str) -> bool:
        """Command a protected-circuit outcome; True when the driver accepts."""
        raise NotImplementedError

    async def command_startup_de_energised(self, zone_id: str) -> bool:
        """The startup coil command, through the zone's commissioned mapping."""
        raise NotImplementedError


class _RegistryAuthority:
    """The unforgeable Tier D authority token. Instantiated only by the
    registry that owns it; the executor compares identity, not shape."""

    __slots__ = ()


@dataclass(frozen=True)
class ActivePair:
    zone_id: str
    profile_id: str
    sensor_id: str
    trip_point: float
    outcome: str
    unit: str
    range_min: float
    range_max: float
    terminal_state: str
    binding_seq: int
    actuator_identity: tuple[str, str]
    profile_status: str


class SafetyOutcomeExecutor:
    """Executes a profile outcome, and only for the registry that made it."""

    def __init__(
        self,
        commander: OutcomeCommander,
        authority: _RegistryAuthority,
        active: Mapping[tuple[str, str], ActivePair],
    ) -> None:
        self._commander = commander
        self._authority = authority
        self._active = active

    async def execute(
        self,
        authority: _RegistryAuthority,
        pair: tuple[str, str],
        outcome: str,
        *,
        binding_seq: int,
        actuator_identity: tuple[str, str],
    ) -> bool:
        """The final independent check before a Tier D outcome executes."""
        if authority is not self._authority:
            raise PermissionError(
                "Tier D outcome refused: not the registry's authority"
            )
        entry = self._active.get(pair)
        if entry is None:
            raise PermissionError(f"Tier D outcome refused: pair {pair} is not active")
        if (
            entry.binding_seq != binding_seq
            or entry.actuator_identity != actuator_identity
        ):
            raise PermissionError(
                "Tier D outcome refused: binding or actuator identity no longer matches"
            )
        if outcome != entry.outcome:
            # A profile authorises its own outcome and nothing else: v1
            # profiles only open, and a close through this seam would be a
            # second path to reconnecting a load that only arm and reset own.
            raise PermissionError(
                f"Tier D outcome refused: {outcome!r} is not the profile's "
                f"outcome {entry.outcome!r}"
            )
        return await self._commander.command_outcome(entry.zone_id, outcome)


@dataclass(frozen=True)
class ReadingDecision:
    """What the registry decided about one reading, for the caller's log."""

    pair: tuple[str, str]
    verdict: str
    reason: str | None = None
    tripped: bool = False
    driver_accepted: bool | None = None


@dataclass(frozen=True)
class SignedOrigin:
    """That a reading came in signed device telemetry, and what bounds its age:
    the signing start of the liveness message it names, on the signing clock, or
    None when the reading has no bound (safety-profile/v2 *Reading age*)."""

    signing_start_ns: int | None


class SafetyRegistry:
    """Owns activation, the per-pair machines, and the actuation seam."""

    def __init__(
        self,
        profile_set: ProfileSet,
        zones: Iterable[Any],
        journal: TripJournal,
        commander: OutcomeCommander,
        *,
        binding_seq: int,
        record_order_grace_s: float = RECORD_ORDER_GRACE_S,
        alert_sink: SafetyAlertSink | None = None,
        poll_intervals_ms: Mapping[str, int] | None = None,
        clock: Callable[[], int] = elapsed_ms,
        signing_clock: Callable[[], int | None] = signing_clock_ns,
        retained_zone: RetainedZoneLookup | None = None,
    ) -> None:
        self._journal = journal
        self._retained_zone = retained_zone
        self._commander = commander
        self._binding_seq = binding_seq
        self._record_order_grace_s = record_order_grace_s
        self._unsettled_intents: dict[tuple[str, str], asyncio.Future[None]] = {}
        self._alert_sink = alert_sink
        self._poll_intervals_ms = dict(poll_intervals_ms or {})
        self._clock = clock
        self._started_ms = clock()
        self._signing_clock = signing_clock
        # When each pair came to be held under its binding, on the signing
        # clock. The binding in force is fixed before the registry exists.
        self._in_force_since_ns = signing_clock()
        self._adopted_since_ns: dict[tuple[str, str], int | None] = {}
        self._last_credible_ms: dict[tuple[str, str], int] = {}
        # The same instants on the wall clock, for health's timestamp only.
        self._last_credible_at_ms: dict[tuple[str, str], int] = {}
        self._measurement_degraded: set[tuple[str, str]] = set()
        self._rejected_active: set[tuple[str, str]] = set()
        self._last_rejected_reason: dict[tuple[str, str], str] = {}
        self._last_alert_ms: dict[tuple[tuple[str, str], str], int] = {}
        self._suppressed_alerts = 0
        self._zones = {z.zone_id: z for z in zones}
        facts = [ZoneFacts.from_accepted_zone(z) for z in self._zones.values()]
        self._terminal_states = {
            z.zone_id: z.mapping.get("de_energised_terminal_state", "open")
            for z in self._zones.values()
        }
        self.activation: ActivationResult = activate(profile_set, facts)
        self._authority = _RegistryAuthority()
        self._active: dict[tuple[str, str], ActivePair] = {}
        for entry in self.activation.activated:
            zone = self._zones[entry.zone_id]
            facts_for = next(f for f in facts if f.zone_id == entry.zone_id)
            self._active[(entry.zone_id, entry.profile_id)] = ActivePair(
                zone_id=entry.zone_id,
                profile_id=entry.profile_id,
                sensor_id=entry.sensor_id,
                trip_point=entry.trip_point,
                outcome=entry.outcome,
                unit=facts_for.unit,
                range_min=facts_for.range_min,
                range_max=facts_for.range_max,
                terminal_state=self._terminal_states[entry.zone_id],
                binding_seq=binding_seq,
                actuator_identity=zone.identity_key,
                profile_status=entry.profile_status,
            )
        self._executor = SafetyOutcomeExecutor(commander, self._authority, self._active)
        self._machines: dict[tuple[str, str], ZoneTripState] = {}
        self._gates: dict[str, DeferredStartupGate] = {}
        self._by_sensor: dict[str, list[tuple[str, str]]] = {}
        for pair, active in self._active.items():
            self._by_sensor.setdefault(active.sensor_id, []).append(pair)

    def startup_verdict(self, *, hardened: bool) -> str:
        return self.activation.startup_verdict(hardened=hardened)

    @property
    def zones_with_active_pairs(self) -> frozenset[str]:
        """Zones whose startup coil command this registry owns: the
        terminal-state conditioning and the latch check only exist where a
        profile is active, and every other zone keeps the plain startup
        de_energised command it has today."""
        return frozenset(entry.zone_id for entry in self._active.values())

    @property
    def zones_held_tripped(self) -> frozenset[str]:
        """Zones with a pair restore() loaded tripped, active or orphaned: no
        plain startup command may reach them, since de_energised is not open
        on every terminal state. Empty before restore()."""
        return frozenset(
            pair[0] for pair, m in self._machines.items() if m.state == "tripped"
        )

    def _binding_mismatch(self, zone_id: str, machine: ZoneTripState) -> bool:
        """The pair is held under a binding other than the one in force, or
        its zone is absent from the binding in force; an orphan of a profile
        no longer active under the same binding is not one."""
        held = machine.held_binding_seq
        return zone_id not in self._zones or (
            held is not None and held != self._binding_seq
        )

    async def start(self) -> None:
        """Restore durable state, then decide adoption for every orphan.
        Must run after activation was judged startable and before any
        reading or retry."""
        await self.restore()
        await self.adopt_orphans()

    async def restore(self) -> None:
        """Load durable state for every pair — active and orphaned alike —
        and issue the terminal-state-conditioned startup commands."""
        await self.load_durable_state()
        await self.issue_startup_commands()

    async def load_durable_state(self) -> None:
        """Load every pair's durable state, commanding nothing, so the start
        knows which zones hold a latched trip before it touches any line."""
        journal_pairs = set(await self._journal.pairs())
        for pair in journal_pairs | set(self._active):
            entry = self._active.get(pair)
            terminal = (
                entry.terminal_state
                if entry is not None
                else self._terminal_states.get(pair[0], "open")
            )
            machine = ZoneTripState(pair[0], pair[1], terminal_state=terminal)
            durable_state, journal = await self._journal.load(*pair)
            transition = machine.startup(
                durable_state, journal, binding_seq_in_force=self._binding_seq
            )
            if entry is None:
                machine.binding_removed()
            self._machines[pair] = machine
            if transition.startup_command == "deferred":
                self._gates.setdefault(pair[0], DeferredStartupGate(deferred=True))

    async def issue_startup_commands(self) -> None:
        """The terminal-state-conditioned startup commands, after
        `load_durable_state`: none to a zone with a tripped pair."""
        for zone_id in {p.zone_id for p in self._active.values()}:
            pairs = [m for k, m in self._machines.items() if k[0] == zone_id]
            if any(m.state == "tripped" for m in pairs):
                self._gates.get(
                    zone_id, DeferredStartupGate(deferred=False)
                ).note_trip()
                continue
            if self._terminal_states[zone_id] == "open":
                accepted = await self._commander.command_startup_de_energised(zone_id)
                if not accepted:
                    logger.error(
                        "[safety] startup de_energised command refused zone=%s", zone_id
                    )

    async def adopt_orphans(self) -> dict[tuple[str, str], str | None]:
        """Adopt the binding in force for each orphan whose actuation path it
        keeps, and report why each other orphan declined.

        Adoption takes effect only once its record commits: a failed or
        interrupted append leaves the pair orphaned, and nothing is commanded
        here either way. The retry loop resumes an adopted pair's opens.
        """
        decisions: dict[tuple[str, str], str | None] = {}
        for pair, machine in sorted(self._machines.items()):
            if not machine.orphaned:
                continue
            decline = await self._adoption_decline(pair, machine)
            if decline is not None:
                decisions[pair] = decline
                logger.warning(
                    "[safety] orphaned trip zone=%s profile=%s held under binding "
                    "%s not adopted under %d: %s",
                    pair[0],
                    pair[1],
                    machine.held_binding_seq,
                    self._binding_seq,
                    decline,
                )
                continue
            # A held binding is only ever learned with the trip's own.
            assert machine.trip_binding_seq is not None
            try:
                await self._journal.append_adoption(
                    *pair,
                    trip_binding_seq=machine.trip_binding_seq,
                    trip_attempt_id=machine.trip_attempt_id,
                    binding_seq=self._binding_seq,
                    created_at_ms=now_ms(),
                )
            except Exception:
                logger.exception(
                    "[safety] adoption record failed zone=%s; the pair stays orphaned",
                    pair[0],
                )
                decisions[pair] = "not_committed"
                continue
            machine.adopt(self._binding_seq)
            self._adopted_since_ns[pair] = self._signing_clock()
            decisions[pair] = None
            logger.warning(
                "[safety] orphaned trip zone=%s profile=%s adopted binding %d",
                pair[0],
                pair[1],
                self._binding_seq,
            )
        return decisions

    async def _adoption_decline(
        self, pair: tuple[str, str], machine: ZoneTripState
    ) -> str | None:
        held: ActuatorRecord | None = None
        if machine.held_binding_seq is not None and self._retained_zone is not None:
            try:
                held = await self._retained_zone(machine.held_binding_seq, pair[0])
            except Exception:
                logger.exception(
                    "[safety] retained binding %d unreadable", machine.held_binding_seq
                )
        return adoption_decline(
            retired=machine.retired,
            in_force_zone=self._zones.get(pair[0]),
            held_zone=held,
            activates=pair in self._active,
        )

    async def observe_reading(
        self,
        sensor_id: str,
        value: Any,
        unit: Any,
        quality: Any,
        *,
        signed: SignedOrigin | None = None,
        commanded: Callable[[], None] | None = None,
    ) -> list[ReadingDecision]:
        """The consumption of one reading, before deduplication, history, the
        EventBus, or any skill sees it. Every pair is judged before anything is
        awaited, so a later reading is judged against this one's state.

        `signed` is given for a reading from signed device telemetry. Its age
        never stops a trip: it only decides whether the reading ends measurement
        loss and whether it may license a close. `commanded` is called once the
        driver has answered every trip this reading caused, ahead of any notice
        and without waiting for a record."""
        verdicts: dict[tuple[str, str], EvaluationVerdict] = {}
        intents: dict[tuple[str, str], asyncio.Future[None]] = {}
        failures: list[BaseException] = []
        for pair in self._by_sensor.get(sensor_id, ()):
            try:
                verdict, tripped = self._judge(pair, value, unit, quality, signed)
                verdicts[pair] = verdict
                if tripped:
                    # Before any await, so the retry loop finds the lease taken.
                    intents[pair] = self._append_intent(pair, self._active[pair])
            except Exception as exc:
                logger.exception(
                    "[safety] judging a reading failed zone=%s profile=%s", *pair
                )
                failures.append(exc)
        accepted = await self._command_trips(intents, commanded, failures)
        for pair, verdict in verdicts.items():
            if verdict.verdict == "rejected_input":
                await self._safety_alert(
                    pair,
                    "rejected_input",
                    f"reading rejected ({verdict.reason}) on zone {pair[0]} "
                    f"profile {pair[1]}; the profile cannot evaluate it",
                )
        if failures:
            raise failures[0]
        decisions = [
            ReadingDecision(
                pair,
                verdict.verdict,
                reason=verdict.reason,
                tripped=pair in intents,
                driver_accepted=accepted.get(pair),
            )
            for pair, verdict in verdicts.items()
        ]
        if decisions:
            await self._settle_deferred_gate(sensor_id, decisions, signed)
        return decisions

    def _judge(
        self,
        pair: tuple[str, str],
        value: object,
        unit: object,
        quality: object,
        signed: SignedOrigin | None,
    ) -> tuple[EvaluationVerdict, bool]:
        """One pair's verdict, applied to its state, and whether it tripped."""
        entry = self._active[pair]
        verdict = evaluate_reading(
            value,
            unit,
            quality,
            expected_unit=entry.unit,
            trip_point=entry.trip_point,
            range_min=entry.range_min,
            range_max=entry.range_max,
        )
        old, closes_until_ns = self._judge_age(pair, signed)
        transition = self._machines[pair].observe(
            verdict, closes_until_ns=closes_until_ns
        )
        if verdict.verdict == "rejected_input":
            # A rejected reading never trips and never silently vanishes: a
            # Tier A notice under bounded suppression, and a health flag until
            # a credible reading clears it.
            self._rejected_active.add(pair)
            # The contract carries this as a string, empty when none.
            self._last_rejected_reason[pair] = verdict.reason or ""
        elif not old:
            self._last_credible_ms[pair] = self._clock()
            self._last_credible_at_ms[pair] = now_ms()
            self._rejected_active.discard(pair)
            self._last_rejected_reason.pop(pair, None)
            if pair in self._measurement_degraded:
                self._measurement_degraded.discard(pair)
                logger.info("[safety] measurement recovered zone=%s profile=%s", *pair)
        return verdict, transition.outcome == OPEN_PROTECTED_CIRCUIT

    async def _command_trips(
        self,
        intents: Mapping[tuple[str, str], asyncio.Future[None]],
        commanded: Callable[[], None] | None,
        failures: list[BaseException],
    ) -> dict[tuple[str, str], bool | None]:
        """Command every pair one reading tripped, together, so none waits on
        another; an attempt that raises joins `failures`."""
        unanswered = len(intents)

        def answered() -> None:
            nonlocal unanswered
            unanswered -= 1
            if unanswered == 0 and commanded is not None:
                commanded()

        if not intents:
            if commanded is not None:
                commanded()
            return {}
        not_begun = set(intents)

        async def attempt(
            pair: tuple[str, str], intent: asyncio.Future[None]
        ) -> bool | None:
            not_begun.discard(pair)
            return await self._attempt_command(
                pair, self._active[pair], self._machines[pair], intent, answered
            )

        try:
            results = await asyncio.gather(
                *(attempt(pair, intent) for pair, intent in intents.items()),
                return_exceptions=True,
            )
        finally:
            # A task cancelled before its first step never ran to release its own.
            for pair in not_begun:
                self._machines[pair].release_driver_attempt()
        accepted: dict[tuple[str, str], bool | None] = {}
        for pair, result in zip(intents, results, strict=True):
            if isinstance(result, BaseException):
                logger.error(
                    "[safety] trip attempt failed zone=%s", pair[0], exc_info=result
                )
                failures.append(result)
            else:
                accepted[pair] = result
        return accepted

    def _loss_bound_ms(self, sensor_id: str) -> int:
        """How long a sensor's pairs may go without a credible reading."""
        interval = self._poll_intervals_ms.get(sensor_id, 0)
        return max(interval * MEASUREMENT_LOSS_INTERVALS, MEASUREMENT_LOSS_FLOOR_MS)

    def _judge_age(
        self, pair: tuple[str, str], signed: SignedOrigin | None
    ) -> tuple[bool, float | None]:
        """Whether a reading is old for the pair now, and the last instant on the
        signing clock at which it may license a close, None when it may not.

        A reading with no bound is not old and licenses nothing; neither does
        one signed before the pair was held under its binding."""
        if signed is None:
            return False, math.inf
        start, now = signed.signing_start_ns, self._signing_clock()
        if start is None or now is None:
            return False, None
        until = start + self._loss_bound_ms(self._active[pair].sensor_id) * 1_000_000
        held_since = self._adopted_since_ns.get(pair, self._in_force_since_ns)
        if now > until:
            return True, None
        if held_since is None or start < held_since:
            return False, None
        return False, until

    async def _settle_deferred_gate(
        self,
        sensor_id: str,
        decisions: list[ReadingDecision],
        signed: SignedOrigin | None,
    ) -> None:
        zone_ids = {pair[0] for pair in self._by_sensor.get(sensor_id, ())}
        for zone_id in zone_ids:
            gate = self._gates.get(zone_id)
            if gate is None or not gate.pending:
                continue
            zone_decisions = [d for d in decisions if d.pair[0] == zone_id]
            zone_tripped_now = any(d.tripped for d in zone_decisions)
            if zone_tripped_now or any(
                d.verdict == "rejected_input" for d in zone_decisions
            ):
                if zone_tripped_now:
                    gate.note_trip()
                continue
            # Judged again: evaluating the pairs may have waited on a trip.
            if any(self._judge_age(d.pair, signed)[1] is None for d in zone_decisions):
                continue
            any_tripped = any(
                m.state == "tripped"
                for k, m in self._machines.items()
                if k[0] == zone_id
            )
            command = gate.note_credible_reading(any_pair_tripped=any_tripped)
            if command == "de_energised":
                accepted = await self._commander.command_startup_de_energised(zone_id)
                if not accepted:
                    logger.error(
                        "[safety] deferred de_energised command refused zone=%s",
                        zone_id,
                    )

    def _append_intent(
        self, pair: tuple[str, str], entry: ActivePair
    ) -> asyncio.Future[None]:
        """Take one attempt's driver lease and start its intent append. The
        lease is `_command`'s to answer or release from here.

        The append is never cancelled: a cancelled coroutine's SQLite work keeps
        running in its thread and could commit after the record, which a restart
        would read as a newer unresolved intent. It runs to completion on its
        own, and the record write queues behind it."""
        machine = self._machines[pair]
        machine.begin_driver_attempt()
        try:
            intent_task = asyncio.ensure_future(
                self._journal.append_intent(
                    *pair,
                    attempt_id=str(uuid4()),
                    binding_seq=entry.binding_seq,
                    outcome=entry.outcome,
                    created_at_ms=now_ms(),
                )
            )
        except BaseException:
            machine.release_driver_attempt()
            raise
        self._unsettled_intents[pair] = intent_task
        return intent_task

    async def _attempt_command(
        self,
        pair: tuple[str, str],
        entry: ActivePair,
        machine: ZoneTripState,
        intent_task: asyncio.Future[None],
        answered: Callable[[], None] | None = None,
    ) -> bool | None:
        """One physical attempt under the contract's sequence — bounded
        intent, one leased command, durable record, resolution mark — used
        by the first trip and by every retry alike, because a retry is a new
        physical attempt and carries its own intent evidence. `answered` is
        called when the command is over, before its record is written."""
        try:
            accepted = await self._command(pair, entry, machine, intent_task)
        finally:
            if answered is not None:
                answered()
        await self._persist_record(pair, machine, after=intent_task)
        return accepted

    async def _command(
        self,
        pair: tuple[str, str],
        entry: ActivePair,
        machine: ZoneTripState,
        intent_task: asyncio.Future[None],
    ) -> bool | None:
        """Command the outcome once the intent settles or its deadline passes;
        None when the driver gave no answer. Every way out but the driver's
        answer releases the lease, or no retry could ever follow. An answer the
        pair can no longer take, as after a reset, raises: it has no record."""
        try:
            await self._await_intent(pair, intent_task)
            accepted = await self._executor.execute(
                self._authority,
                pair,
                entry.outcome,
                binding_seq=entry.binding_seq,
                actuator_identity=entry.actuator_identity,
            )
        except BaseException as exc:
            machine.release_driver_attempt()
            if not isinstance(exc, Exception):
                raise
            logger.exception("[safety] trip command raised zone=%s", pair[0])
            return None
        try:
            machine.record_driver_result(accepted=accepted)
        except CommandSequenceError:
            machine.release_driver_attempt()
            raise
        return accepted

    async def _await_intent(
        self, pair: tuple[str, str], intent_task: asyncio.Future[None]
    ) -> None:
        """Wait for the intent to settle, for its deadline at most."""
        done, _ = await asyncio.wait(
            {intent_task}, timeout=TRIP_INTENT_APPEND_DEADLINE_MS / 1000
        )
        if intent_task in done and (
            intent_task.cancelled() or intent_task.exception() is not None
        ):
            # A cancelled append is a failed one; reading its exception would
            # raise here and end the attempt before the command it never gates.
            logger.error(
                "[safety] trip intent append failed zone=%s: %s",
                pair[0],
                "cancelled" if intent_task.cancelled() else intent_task.exception(),
            )
        elif intent_task not in done:
            logger.error(
                "[safety] trip intent append missed the deadline zone=%s", pair[0]
            )
            intent_task.add_done_callback(lambda t: t.cancelled() or t.exception())

    async def _persist_record(
        self,
        pair: tuple[str, str],
        machine: ZoneTripState,
        *,
        after: "asyncio.Future[None] | None" = None,
    ) -> None:
        if after is not None and not after.done():
            # The intent write is still running; the record must not race
            # it. Wait a bounded grace, then leave the record to recovery —
            # which is itself gated on this pair's unsettled intent, so the
            # ordering dependency survives the grace expiring.
            done, _ = await asyncio.wait({after}, timeout=self._record_order_grace_s)
            if after not in done:
                logger.error(
                    "[safety] record deferred behind a slow intent zone=%s", pair[0]
                )
                machine.record_write_failed()
                return
        # A retry may have begun its own intent since; that marker stays.
        if self._unsettled_intents.get(pair) is after:
            self._unsettled_intents.pop(pair, None)
        try:
            await self._journal.append_record(
                *pair,
                command_status=machine.command_status,
                binding_seq=self._record_binding_seq(machine),
                created_at_ms=now_ms(),
            )
            await self._journal.mark_resolved(*pair)
        except Exception:
            logger.exception("[safety] trip record write failed zone=%s", pair[0])
            machine.record_write_failed()

    async def retry_pending_once(self) -> int:
        """One pass of the reading-independent retry obligation. Returns how
        many commands were attempted; the loop wrapper owns the backoff."""
        attempted = 0
        for pair, machine in self._machines.items():
            if not self._intent_settled(pair):
                continue
            if machine.outcome_retry().retry != "attempted":
                continue
            entry = self._active.get(pair)
            if entry is None:
                continue
            attempted += 1
            try:
                intent = self._append_intent(pair, entry)
                await self._attempt_command(pair, entry, machine, intent)
            except Exception:
                logger.exception("[safety] trip retry failed zone=%s", pair[0])
        return attempted

    def _record_binding_seq(self, machine: ZoneTripState) -> int:
        """The binding a record is written under: the one the pair is held
        under, which every attempt sets before the record follows it."""
        if machine.held_binding_seq is None:
            return self._binding_seq
        return machine.held_binding_seq

    def _intent_settled(self, pair: tuple[str, str]) -> bool:
        """No durable write for this pair may cross an unsettled intent."""
        task = self._unsettled_intents.get(pair)
        if task is None:
            return True
        if not task.done():
            return False
        self._unsettled_intents.pop(pair, None)
        return True

    async def retry_records_once(self) -> int:
        """One pass of the persistence-recovery obligation, independent of
        the command retries and never re-issuing an accepted command."""
        recovered = 0
        for pair, machine in self._machines.items():
            if machine.record_state != "pending":
                continue
            if not self._intent_settled(pair):
                continue
            try:
                await self._journal.append_record(
                    *pair,
                    command_status=machine.command_status,
                    binding_seq=self._record_binding_seq(machine),
                    created_at_ms=now_ms(),
                )
                await self._journal.mark_resolved(*pair)
            except Exception:
                logger.exception("[safety] record recovery failed zone=%s", pair[0])
                continue
            machine.record_retry(committed=True)
            recovered += 1
        return recovered

    async def _safety_alert(
        self, pair: tuple[str, str], kind: str, message: str
    ) -> bool:
        """Whether the notice reached the sink, so a caller can tell whether
        anything was actually said about this pair."""
        key = (pair, kind)
        now = self._clock()
        last = self._last_alert_ms.get(key)
        if last is not None and now - last < SAFETY_ALERT_SUPPRESSION_S * 1000:
            self._suppressed_alerts += 1
            return False
        self._last_alert_ms[key] = now
        if self._alert_sink is None:
            logger.error("[safety] %s (no alert sink wired): %s", kind, message)
            return False
        try:
            delivered = await self._alert_sink.send(
                kind=kind, zone_id=pair[0], profile_id=pair[1], message=message
            )
        except Exception:
            logger.exception("[safety] the alert sink raised zone=%s", pair[0])
            delivered = False
        if not delivered:
            logger.error(
                "[safety] %s notice not delivered or queued: %s", kind, message
            )
        return delivered

    async def note_sensor_unavailable(self, sensor_id: str, reason: str) -> bool:
        """A measurement known to be unavailable, rather than inferred from silence.

        The loss watch infers unavailability from the absence of readings, so
        it cannot conclude anything before its bound has elapsed — at least the
        documented floor. A connect that failed is not silence to be waited
        out: the runtime already knows that no reading will arrive from this
        sensor. Recording it here closes the window in which a pair would
        otherwise still look like one that is watching something.

        Per affected pair, never global, and the trip state is untouched: v1
        never opens a circuit on loss. A credible reading clears it through
        the same path a recovered sensor takes.

        Returns whether an affected pair was actually told. A pair notice
        already names the sensor, its zone and profile, and that the trip
        state is held, so a caller that also sends its own would send two
        messages for one event, once per pair. False where nothing was said —
        no active pair, which is every sensor while profiles are candidates,
        and also a notice the sink refused or suppressed — and the caller
        speaks instead. Erring toward one notice too many rather than none.
        """
        newly = [
            pair
            for pair in self._by_sensor.get(sensor_id, ())
            if pair not in self._measurement_degraded
        ]
        for pair in newly:
            self._measurement_degraded.add(pair)
        told = False
        for pair in newly:
            if await self._safety_alert(
                pair,
                "measurement_loss",
                f"no measurement for zone {pair[0]} profile {pair[1]}: "
                f"sensor {sensor_id} {reason}; trip state held",
            ):
                told = True
        return told

    async def watch_measurement_loss(self) -> None:
        """The per-pair loss watch: no credible reading for longer than the
        documented bound — five intervals, never sooner than the floor —
        degrades the pair, alerts under suppression, and holds the trip
        state, because v1 never opens a circuit on loss. It runs from
        configured intervals, so a sensor whose adapter never connected is
        watched from the start rather than absent. Degradation is recorded
        synchronously; the notice is awaited, not fired and forgotten."""
        now = self._clock()
        newly_lost: list[tuple[tuple[str, str], int, int]] = []
        for pair, entry in self._active.items():
            bound = self._loss_bound_ms(entry.sensor_id)
            last = self._last_credible_ms.get(pair, self._started_ms)
            if now - last <= bound or pair in self._measurement_degraded:
                continue
            self._measurement_degraded.add(pair)
            newly_lost.append((pair, now - last, bound))
        for pair, elapsed, bound in newly_lost:
            await self._safety_alert(
                pair,
                "measurement_loss",
                f"no credible reading for zone {pair[0]} profile {pair[1]} "
                f"in {elapsed} ms (bound {bound} ms); trip state held",
            )

    async def run_retry_loop(self, shutdown: asyncio.Event) -> None:
        """Bounded backoff, no terminal limit, stops only on shutdown; each
        pass also runs the measurement-loss watch, so its cadence is bounded
        by the backoff cap. A step that fails ends neither the pass nor the
        loop: nothing else retries a trip."""
        delay = RETRY_BACKOFF_BASE_S
        while not shutdown.is_set():
            attempted = 0
            for step in (
                self.watch_measurement_loss,
                self.retry_pending_once,
                self.retry_records_once,
            ):
                try:
                    attempted += await step() or 0
                except Exception:
                    logger.exception("[safety] %s failed", step.__name__)
            delay = (
                RETRY_BACKOFF_BASE_S
                if attempted
                else min(delay * 2, RETRY_BACKOFF_CAP_S)
            )
            try:
                await asyncio.wait_for(shutdown.wait(), timeout=delay)
            except asyncio.TimeoutError:
                continue

    def _backend_drivability(self, zone_id: str, undeclared: frozenset[str]) -> str:
        """`runtime-health/v4`'s `backend_drivability` for a zone's actuator.

        `not_drivable` when the zone's firmware device is in the snapshot's
        undeclared set: the runtime refuses its protective command before
        signing. Otherwise `unestablished`: the actuation seam carries commands
        and no status, and nothing may drive an output to describe itself.
        """
        zone = self._zones.get(zone_id)
        if (
            zone is not None
            and zone.kind == "firmware_channel"
            and zone.identity.get("firmware_device_id") in undeclared
        ):
            return "not_drivable"
        return "unestablished"

    def _unmeasured(self, pair: tuple[str, str]) -> bool:
        """Health's `measurement_degraded`: true too until an active pair's first
        credible reading, since a sensor no path delivers never sends one."""
        return pair in self._measurement_degraded or (
            pair in self._active and pair not in self._last_credible_ms
        )

    def _protection_claim(
        self, pair: tuple[str, str], activation: str, drivability: str
    ) -> str:
        """`runtime-health/v4`'s conjunction, decided here rather than by a reader.

        Each conjunct is present because a pair can satisfy the obvious ones
        and protect nothing: one whose sensor stopped reporting has nothing to
        evaluate, one whose readings are rejected is evaluating nothing
        credible, and one that tripped without a verified effect has decided
        to open a circuit that may still be closed.
        """
        # Decided first, in every posture. No fixture is implemented here yet,
        # so this is `none` on every device and the branch never fires; it is
        # written because the ordering is normative, not to be exercised.
        if self._qualification()["state"] != "none":
            return "unavailable"
        if activation != "active":
            return "unprotected"
        # Re-checked here rather than inferred. `activate()` refuses a
        # candidate into `pending_ratification` before it can reach the active
        # set, so this holds today by construction — which is exactly why it
        # is not a boundary until it is checked where the claim is made.
        entry = self._active.get(pair)
        if entry is None or entry.profile_status != "ratified":
            return "unprotected"
        if drivability != "drivable":
            return "unprotected"
        if self._unmeasured(pair) or pair in self._rejected_active:
            return "unprotected"
        machine = self._machines.get(pair)
        if machine is None or machine.orphaned:
            return "unprotected"
        if machine.state == TRIPPED and not (
            machine.command_status == "command_issued" and machine.effect == "matched"
        ):
            return "unprotected"
        return "protected"

    def _qualification(self) -> dict[str, Any]:
        """Qualification posture. No fixture is accepted on this runtime yet."""
        return {
            "state": "none",
            "fixture_hash": "",
            "expires_at_ms": None,
            "sessions_used": 0,
            "sessions_remaining": None,
            "min_acceptable_seq": 0,
        }

    def _zone_entry(
        self,
        zone_id: str,
        profile_id: str,
        binding_seq: int | None,
        undeclared: frozenset[str],
        activation: str | None = None,
    ) -> dict[str, Any]:
        """One pair's posture. `activation` is derived unless a verdict is given.

        A pair in the active set is active because it is in the active set.
        Only the non-active entries carry a verdict the registry cannot
        recompute — the reason a pair was refused, or that it is pending
        ratification — and those pass it in.
        """
        pair = (zone_id, profile_id)
        if activation is None:
            if pair not in self._active:
                # `runtime-health/v4` closes this field to `active`,
                # `pending_ratification`, or a refusal verdict from
                # `safety-profile/v1`. A pair that is neither active nor
                # carrying a verdict has no value in that vocabulary, so this
                # refuses rather than inventing one a consumer cannot parse.
                raise ValueError(
                    f"no activation verdict for pair {zone_id}/{profile_id}"
                )
            activation = "active"
        machine = self._machines.get(pair)
        drivability = self._backend_drivability(zone_id, undeclared)
        return {
            "zone_id": zone_id,
            "profile_id": profile_id,
            "activation": activation,
            "trip_state": machine.state if machine is not None else "inactive",
            "command_status": machine.command_status if machine is not None else "none",
            "effect_verified": machine.effect if machine is not None else "unknown",
            "measurement_degraded": self._unmeasured(pair),
            "rejected_input_active": pair in self._rejected_active,
            "last_rejected_reason": self._last_rejected_reason.get(pair, ""),
            "binding_seq": binding_seq,
            "backend_drivability": drivability,
            "qualification": self._qualification(),
            "protection_claim": self._protection_claim(pair, activation, drivability),
        }

    def safety_zones(
        self, *, undeclared_device_ids: frozenset[str]
    ) -> list[dict[str, Any]]:
        """Per-pair protection posture, in `runtime-health/v4`'s shape less `trip_age_ms`.

        `undeclared_device_ids` is the set the same snapshot emits under
        `firmware_liveness`, so `backend_drivability` never disagrees with it.

        One entry per eligible pair, not per active one: a consumer that does
        not find a pair here knows nothing about it, and absence reads as
        unknown rather than as protected. Pairs held for ratification and
        pairs refused are therefore reported too, with the verdict that put
        them there.
        """
        # "active" is read from the active set itself rather than passed in,
        # so the first conjunct of the claim is only ever as true as the
        # registry's own state.
        zones = [
            self._zone_entry(
                zone_id, profile_id, entry.binding_seq, undeclared_device_ids
            )
            for (zone_id, profile_id), entry in self._active.items()
        ]
        zones += [
            self._zone_entry(
                p.zone_id,
                p.profile_id,
                self._binding_seq,
                undeclared_device_ids,
                activation="pending_ratification",
            )
            for p in self.activation.pending
        ]
        zones += [
            self._zone_entry(
                r.zone_id,
                r.profile_id,
                self._binding_seq,
                undeclared_device_ids,
                activation=r.reason,
            )
            for r in self.activation.refused
        ]
        return sorted(zones, key=lambda z: (z["zone_id"], z["profile_id"]))

    def health_snapshot(self) -> dict[str, Any]:
        return {
            "active": sorted(self._active),
            "pending_ratification": sorted(
                (p.zone_id, p.profile_id) for p in self.activation.pending
            ),
            "refused": sorted(
                (r.zone_id, r.profile_id, r.reason) for r in self.activation.refused
            ),
            "uncovered_zones": sorted(self.activation.uncovered_zones),
            "pairs": {
                f"{zone_id}/{profile_id}": {
                    "state": m.state,
                    "command_status": m.command_status,
                    "record": m.record_state,
                    "effect": m.effect,
                    "orphaned": m.orphaned,
                    "binding_mismatch": self._binding_mismatch(zone_id, m),
                    "accepted_open_under_binding_in_force": (
                        m.accepted_open_under_binding_in_force
                    ),
                    "measurement_degraded": self._unmeasured((zone_id, profile_id)),
                    "rejected_input_active": (zone_id, profile_id)
                    in self._rejected_active,
                    "last_credible_at_ms": self._last_credible_at_ms.get(
                        (zone_id, profile_id)
                    ),
                }
                for (zone_id, profile_id), m in sorted(self._machines.items())
            },
            "suppressed_alerts": self._suppressed_alerts,
        }
