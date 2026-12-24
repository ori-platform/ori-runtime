# The Dispatch Plan

What the runtime decides when a sensor reading matches more than one trigger:
which actions run, at what authority, in what order, against which physical
resource, and what the record of it says afterwards.

This document settles the contract. It changes no control flow on its own, and
it exists because three defects in the current dispatch path have fixes that
contradict each other unless the vocabulary is fixed first. It is a design
contract at **proposed** proof level; every measurement quoted below is
host-measured against the current tree and labelled where it is not.

## Why a contract rather than three fixes

Three defects sit on this path. A Tier D trip is shadowed by an earlier Tier A
trigger, because the rule engine returns the first match in declaration order
and the elevator selects a winner by comparing that one name against the
handler's own trigger. Every action in a plan is dispatched at the *trigger's*
tier, so a Tier C plan cannot notify anyone and a Tier D plan seals
notifications into the evidence chain as safety-critical actions. And shipped
Tier D triggers name protective actions that are not in the action registry at
all.

Taken separately, the obvious repair to the second breaks Tier D. Dispatching
each action at its own tier, floored by the registry entry, is the natural
reading — and the registry deliberately refuses to hold a Tier D floor:

> No entry may set a Tier D floor. The registry exists to add operator
> authority, and Tier D is the one tier that removes it. `trip_relay` is
> registered at C for exactly this reason: a skill may propose it for
> approval, and it reaches D only when a safety condition licenses the outcome
> it resolves to.

So an action's own tier, floored by the registry, cannot reach D. Applying that
rule sends the safety trip into the approval workflow and waits for a human,
which is the precise outcome Tier D exists to avoid. The tier an action is
dispatched at is not a property of the action alone, and saying so is most of
what this contract does.

## Two tiers, not one

The tier letter folds two independent decisions together, and this contract
depends on them being separate. **Consequence class** — informational, soft,
hard — is what an action does to the world, and the runtime registry owns it
because reversibility is a fact about site wiring established at commissioning.
**Authority basis** — autonomous, operator approval, or a release-owned safety
condition — is what licenses one dispatch. A is informational and autonomous; D
is hard under a safety condition. They share an authority basis while sitting at
opposite ends of the letter ordering, which is why every rule below that takes a
maximum over tiers has to exempt informational actions. `skills-package/v3.md`
in `ori-specs` carries the model and its reasoning.

**Incident tier** is the matched trigger's `action_tier`. It describes the
severity of what the device observed. It belongs to the trigger, travels with
the reasoning result, and belongs in the evidence record.

**Action tier** is the authority one action needs before it may take effect. It
belongs to the action, is floored by the runtime's registry, and decides
whether the action fires immediately, enters the approval workflow, or is
refused.

Today these are one value. A WhatsApp message accompanying an overcurrent trip
is dispatched at Tier D because the incident is Tier D, and a WhatsApp message
accompanying a Tier C proposal waits for someone to approve sending it — the
message that would ask for the approval is itself pending approval.

## The plan

One dispatch plan per skill per event, built once from an exhaustive
evaluation. It replaces the current arrangement, in which the loader subscribes
one handler per trigger, every handler fires for every event, and each handler
re-evaluates all rules and returns silently unless the single winning rule is
its own.

A plan holds the event, its correlation id, every trigger that matched with its
incident tier, and for each of those triggers the actions its `actions.defaults`
names. Nothing in the plan is decided by the order triggers appear in
`skill.yaml`.

A plan runs against the skill object it was built from, never one looked up
again by name: a skill reload can replace or remove that name while the event
is still in flight. A reload narrows a plan it overtakes and never widens it.
This holds for an event whose evaluation began before the swap, including a
skill the reload removed: its notices may still go out. The plan's Tier D
attempts still run, since their authority is the release's and their condition
was decided on the reading. Its informational actions still run, so a Tier D
incident's notices go out. Every other action it has not yet handed to
reasoning is refused as `skill_reloaded` and logged. Cooldown is charged per
trigger on the strongest outcome its actions reached, so when the same
trigger's notice was attempted the trigger is charged, and the refused action
re-raises only once that window lapses. It re-raises on the next reading only
when nothing else of its trigger was attempted. A reasoning task already
scheduled continues under the skill it was handed.

## Assigning the action tier

A safety condition licenses **one commissioned outcome on one resource**. It
does not license everything that happens to share a plan with it. So the
incident tier is not an input that other actions inherit:

```text
dispatch_tier(action) =
    A                             if informational(action)
    D                             if action is the outcome the safety
                                  condition licenses, and the Tier D grant
                                  below holds in full
    min(C, max(registry_floor, declared_tier))   otherwise
```

`informational(action)` is true only when the runtime's own registry holds an
entry with `minimum_tier == "A"` and `physical is False`. The skill's
declaration does not decide it, and an action with no registry entry is never
informational — the runtime cannot prove that something it does not govern is
inert.

**Nothing inherits authority from the incident.** An ancillary action in a Tier
D plan runs at its own authority, capped at C, or is refused. A notification in
a Tier C plan is Tier A. This is what "consequence class does not travel between
actions" has to mean to be worth stating, and an earlier form of this rule took
the maximum over the incident tier, which travelled it in both directions: it
raised every non-informational action in a Tier D plan to D, and it promoted a
reversible Tier B action in a Tier C plan into the hard-physical approval
workflow.

The cap at C on the third branch is the same rule the loader already applies to
a package's action list. An action reaches D through the licensed-outcome branch
or not at all.

| Incident | Action | Floor | Licensed outcome | Dispatched | |
|---|---|---|---|---|---|
| D | `close_gas_valve` | C | yes | **D** | the licensed protective act fires autonomously |
| D | `release_relay` | C | no | **C** | closing the circuit is not what the leak condition licenses; it waits for a human |
| D | `terminate_process` | B | no | **B** | ancillary, keeps its own authority |
| D | `alert_whatsapp` | A | — | **A** | a notice is a notice |
| C | `alert_whatsapp` | A | — | **A** | fixes the plan that could not notify anybody |
| C | `trip_relay` | C | — | **C** | approval workflow, always |
| C | `terminate_process` | B | — | **B** | a reversible action is not promoted by a hard incident |
| A | `terminate_process` | B | — | **B** | the registry floor still raises |

### Consequence class is resolved against the binding, not the name alone

The registry classifies an action by name, and reversibility is a property of
the commissioned zone. `release_relay` resolves to `close_protected_circuit`,
and whether that isolates or reconnects the load is established per channel at
commissioning. So the registry gives the class an action *can* have, and the
binding decides what it means on this device.

The two must compose into one floor, or an implementer has to invent whether the
binding may raise, lower, or only refuse:

```text
effective_consequence(action, binding) =
    informational        only if the registry proves it informational
    binding-resolved     otherwise: soft or hard, as the zone establishes

ordinary_dispatch_tier =
    min(C, max(floor_of(effective_consequence), declared_tier))
```

**The binding may raise and may never lower.** A registry floor of B on a zone
whose mapping makes the act irreversible resolves to hard, and the action
dispatches at C. The converse is refused rather than applied: a registry floor
of C is never lowered to B because a binding claims the act is reversible, since
the registry floor is the runtime's own reviewed judgement and a binding is site
data. Disagreement in that direction is a commissioning error and is reported.

Where an action **requires a commissioned physical binding** and none covers its
resource, it is not dispatched at all — the runtime has no basis to say what it
would do. That is scoped deliberately: `terminate_process` and
`reset_kernel_subsystem` change host state and resolve through no commissioned
zone, so they take their registry floor and are unaffected. The rule binds the
actions that drive a commissioned actuator, which are the ones whose meaning a
zone establishes.

### `physical is False` is reviewed, not proven

The informational exemption rests on registry metadata that no mechanism
enforces. Every current A-floor entry — `alert_whatsapp`, `alert_sms`,
`log_to_dashboard` — stays inside the notification and record path, but that is
a fact about today's executors rather than an invariant. Any change to an
informational executor, and any new A-floor entry, carries a test obligation:
show that it mutates no host, actuator or supply state. Without that, the
exemption is a hole that opens quietly.

## Granting Tier D

Tier D removes the operator, so it is granted rather than declared, and it is
granted **to one outcome on one resource** rather than to an action name or a
plan. An action is dispatched at Tier D only when every one of these holds:

1. the incident is Tier D — a matched trigger declaring `action_tier: D`, with
   `bypass_llm` enforced true by the loader;
2. the trigger belongs to a first-party skill, by `Skill.first_party`, which the
   loader sets from the package layout and never reads from YAML;
3. the action resolves to a **commissioned outcome on a resource the condition
   covers**, and that outcome is the protective one for this condition. A gas
   leak licenses `open_protected_circuit` on the zone carrying the valve. It
   does not license `close_protected_circuit` on that zone, and it licenses
   nothing on any other zone. This is the clause that stops a Tier D plan
   conferring its authority on whatever else it happens to name;
4. the action is named in that trigger's own `actions.defaults` list. The list
   **narrows and never grants**: it can only select from what clause 3 already
   licensed;
5. the action is not informational, by the registry test above;
6. the action has a registered executor. Without one there is no protective act
   for the authority to attach to. The dispatcher already reports this case at
   CRITICAL and marks the result failed, which is the one tier that reports an
   absent executor honestly today.

An action that fails clause 3 is not refused outright — it is dispatched at its
own authority under the third branch of the rule above, capped at C. Failing to
be the licensed protective act is not misconduct; it only means the safety
condition is not what authorises it.

**An ungoverned action is refused at admission**, with reason
`ungoverned_action`, rather than assigned a tier and left to fail at a missing
executor. `register_executor()` already refuses a name with no registry entry,
so such an action can never actuate; letting it travel as far as dispatch turns
a declaration error into a runtime one, and at Tier D that is the worst possible
place to discover it.

Nothing else confers Tier D. Not a signature, not an entitlement, not a remote
command, not a model. A signature proves who wrote a skill, not that the
runtime granted it autonomous safety authority, and an issuer that could grant
it would give safety an expiry and a revocation path.

### Clauses 1 and 2 are containment, and are the part that is temporary

They restrict which *author* may declare a Tier D trigger. That is not the same
as the runtime owning the decision, and it leaves the safety envelope a property
of which skills are installed, written as untyped numbers in manifest YAML.
`safety-profile/v1.md` is the end state: release-owned typed conditions bound to
a commissioned zone, with no deployment-supplied parameters at all, activated by
ratification. When the safety registry becomes the sole Tier D path, clauses 1
and 2 are replaced by a ratified profile and clause 3 becomes the whole of the
grant — which is why clause 3 is written in the vocabulary of zones and outcomes
rather than of skills.

Every packaged `action_tier: D` declaration is legacy against that contract, and
the evidence record already says so: `tier_d_legacy_skill` is the licensing
basis such an action is sealed under, and a verifier is required not to present
it as runtime-owned protection.

## Resource identity

A physical action is admitted against the resource it drives, never against its
name. Two names can be one act, and one name can be two acts on different zones.

**The resource and the outcome are separate fields**, and conflating them
defeats the purpose. If the outcome were part of the identity, opening and
closing a circuit would carry different identities and would never be seen to
conflict — which is the one collision the gate exists to catch.

```text
resource_key    = zone.identity_key            # what is being driven
desired_outcome = open_protected_circuit | close_protected_circuit
```

Contention is decided on `resource_key` alone. `desired_outcome` then decides
whether two admitted actions coalesce or conflict.

- Actions resolving through the commissioned actuator take the zone's
  `identity_key` as `resource_key`. `trip_relay` and `close_gas_valve` both
  resolve to `open_protected_circuit` and share a single executor, so on one
  zone they are the same act and coalesce. `release_relay` resolves to
  `close_protected_circuit`, the same `resource_key` with the opposite outcome,
  and conflicts.
- `coap_command` takes its configured URI as `resource_key` and its method and
  payload identity as the outcome.
- `terminate_process` (pid, name and start time) and `reset_kernel_subsystem`
  take the resolved target as `resource_key`; their outcome is the action itself, so two of the same
  coalesce and there is no opposite to conflict with.
- Informational actions hold no resource and are never admitted against one.

A device carries at most one commissioned zone today, so the conflict domain is
currently small. The identity is defined per zone rather than per device so that
it stays correct when it is not.

## Admission

### The barrier comes before the gate

A lock on a resource is not enough to make Tier D preemptive. Plans are built
per skill, and one skill can have its reasoning scheduled before another skill
has even been evaluated — so a Tier A notice from skill X races a Tier D trip in
skill Y that nothing has discovered yet. A resource lock cannot fix that,
because at that moment the Tier D action does not exist to take it.

So admission has two phases, and the first is **event-wide**:

1. **Discovery barrier.** For one event, evaluate every registered skill
   exhaustively and assemble the full set of matched triggers across all of
   them, before any reasoning task is scheduled. A Tier D match anywhere in that set is attempted before any
   reasoning task is scheduled anywhere in it, and forecloses lower-authority
   state changes **on the resources it licenses** — not on unrelated ones. The
   barrier exists so that a Tier D match is *known* before lower-tier work
   starts; the resource gate decides what that knowledge forecloses.
   Tier D conditions read the reading and the skill's configuration only, so
   they are decided, and their acts attempted, before any skill hook runs and
   before the store is asked for any history; the remaining triggers are
   collected after that, inside the same event scope and still before any
   reasoning is scheduled. A hook that is slow or fails, and a store slow to
   answer a history read, therefore delay lower-tier discovery, never a trip.
   The loader refuses a Tier D condition naming anything other than the
   reading's fields and the skill's packaged configuration, and the rule
   engine refuses one it cannot resolve.
2. **Resource admission.** Then admit actions against the gate below.

Without phase 1, "Tier D is attempted first" is true only within a skill, which
is not what it claims and not what the decision tree promises.

### Intake below Tier D is bounded per sensor

Tier D discovery and its attempt run for every reading the coordinator takes
in, and a Tier D incident's own notices are scheduled in that phase, so they
are never replaced. Everything else for the reading (the rest of discovery,
with its hooks and history reads, the in-flight holds, every remainder it
schedules and the cooldown it charges) runs in the reading's sensor lane:

- **One event runs a lane, one waits.** The event running it owns its lower
  work, and the lane passes to the waiting event once each task of that work
  has settled or asked its operator (the ask accepted for delivery, or a
  console listening), whichever is first. A refused ask keeps the lane. The
  trigger's in-flight hold and the resource gate bound a pending ask, and the
  event's scope still closes only once all of its work has settled. A newer
  reading replaces only the waiting event, which has taken no hold below
  Tier D, charged no cooldown and run no hook. A reading older than one its
  lane has already taken in, as when its Tier D act returned late, is
  superseded and counted, never evaluated after the newer one. Any Tier D plan
  either attempted settles as before, and nothing already issued or accepted
  is cancelled. Below Tier D an event evaluates only the skills its Tier D
  discovery saw that are still loaded when each one's turn comes: a skill
  added or reloaded meanwhile is first evaluated on the next reading, and the
  skipped evaluation is not counted as superseded.
- **Replacement is counted,** per sensor, and the waiting event's intake time
  is kept on the monotonic clock, so its age is known. The health socket serves
  both in runtime-health/v5's `event_intake` block; the lane that unconfigured
  sensor ids share has no sensor to name, so it is not listed. Under overload a Tier A
  to C trigger that would match only a replaced reading does not fire, and its
  hooks do not run, so skill state they would update is not updated.
- **One scope, one task.** The event's arbitration scope is opened and closed
  once, in the event's own dispatch task, which runs both its Tier D phase and,
  when it takes the lane, its lower work. No context token crosses tasks.
  Completed-act foreclosure lasts until the event's lower work and its Tier D
  notices have settled, or, for a replaced event, until its notices have.
- **Configured sensors and enrolled channels only.** A configured sensor id
  has a lane of its own, and so does each enrolled firmware channel
  (`device:channel`): the firmware ingest names a channel to the coordinator
  when it verifies a reading against the device registry, before publishing
  it. Every other sensor id shares one lane, so an arbitrary id creates no
  state, and a late reading from one such id is superseded by a newer reading
  from another. A lane exists only while an event runs or waits in it.

What is guaranteed is that no lower-authority work runs ahead of a reading's
Tier D check, and that lower work is bounded per sensor. A Tier D latency is
measured under a declared workload (`tests/test_event_intake_bounded.py`,
sensor count times rate), not promised unconditionally: above the loop's
processing capacity no design can promise it. History admission is unchanged
and admits every reading; the safety registry still observes polled readings
before any of this.

### The gate

One runtime-global gate keyed by `resource_key`, shared across skills and
concurrent events, taken before any executor runs.

The gate holds an **in-flight record** per resource, not merely a lock:
the admitted `desired_outcome`, the dispatch tier, the contributing triggers,
and the state of the attempt. A bare mutex would let a later request wait for
release and then perform the same physical act a second time, which is the
opposite of coalescing.

### The five states a resource can be in

Contention is not one situation. Precedence depends on how far the holder has
got, and the distinction decides whether a physical act occurs, so the states
are enumerated rather than left to an implementer.

| Holder state | Same outcome arrives | Opposing outcome arrives |
|---|---|---|
| **Known at the barrier** — both in one discovery set, nothing admitted | admitted once, contributors merged | higher tier admitted; equal tiers both refused |
| **Reserved, not started** | joins the reservation | higher tier takes it, holder refused; equal tiers both refused |
| **Proposal awaiting approval** | Tier D invalidates and attempts; equal or lower tier joins the proposal | higher tier invalidates; equal or lower is refused |
| **Executor running** | joins the running attempt, takes its result | not interrupted. A Tier D arrival latches as `tripped`/`command_pending` and the registry retries it; any lower authority is **refused**, with a recorded reason |
| **Retired** | a new act | a new act |

Two rules fall out of that table and are easy to get wrong.

**Tier D never joins an unapproved proposal, even for the same outcome.** A
proposal is not an attempt. Joining one would make a safety trip wait for a
human, the exact inversion Tier D exists to prevent. Tier D invalidates the
proposal, refuses any late operator reply to it, and starts its own attempt.
Both the invalidation and the refused reply are recorded.

**"Refused entirely" applies only where refusal is still possible.** Equal-tier
opposing requests are both refused when both are known at the discovery barrier,
or when neither has started. Once one is reserved or running the gate cannot
retroactively un-perform it: the later arrival is refused against a holder that
stands, and the pair is recorded as a conflict resolved by timing rather than by
authority — which is a defect in the skill set and has to be visible as one.

### Foreclosure belongs to the event

A completed act still matters after its executor returns. A Tier D trip that
opened a circuit must keep the same event's lower-authority close out for as
long as that event runs. The resource's record cannot carry that: it describes
one attempt, and it is replaced, retired or resolved as attempts come and go.
An event's foreclosure has to survive all three, so the gate keeps it per
event, apart from the record.

- **Recorded when an attempt ends.** When an admitted act retires, whether it
  ran or failed, or is left uncertain, the gate records an entry under every
  event that claimed it: the event that admitted it, and each event whose
  request joined it while in flight. Each entry holds the resource, the
  outcome and join key, the highest tier that event put behind the act,
  whether the executor was entered, and whether it *ran*. When an uncertain
  command's driver reports, success or failure, the entries are recorded
  again for every claimant still open, so an event whose request joined
  while the command was uncertain claims it too. Until then the uncertain
  command refuses every opposite itself. Ran means the executor reported success; it is neither the start of
  execution nor proof of the physical outcome. A proposal that never reached
  its executor (declined, expired or invalidated) records an entry that
  forecloses nothing. If its operator was asked, meaning the ask was accepted
  for delivery or a local console was listening, the same event does not ask
  again. An operator's NO grants no authority, and no Tier D request joins it.
  An entry is a fact recorded once; a completion or resolution arriving after
  its event closed records nothing.
- **Refusing.** While the entry's event is open, an opposing request on that
  resource at or below the entry's tier is refused with
  `foreclosed_by_completed_act`. This holds from any event, whatever has since
  happened to the resource's record. A strictly higher tier is a new act. An
  opposing Tier D request against a Tier D entry is an unresolved safety
  conflict, the same as against an in-flight holder.
- **Joining.** Only a request from the entry's own event can join it. A Tier D
  request joins it only if the act ran. A request below Tier D joins it if the
  act ran, or if it was a proposal whose operator was asked and whose
  executor was never entered, so the event does not ask its NO again. A
  request that joins an act that ran records its own authority under its
  event. Anything else is a new attempt. An
  execution that failed is never joined, an approved one included, and a later
  event's request is never absorbed by an earlier event's completed act.
- **Clearing.** An entry clears only when its event closes. Nothing else
  removes it: a later record on the resource does not, a retire does not, and
  neither does the resolution of an uncertain command. Closing an event clears
  its own entries and nothing else: an uncertain command stays in flight and
  keeps an opposing outcome out until the driver reports.

The gate decides a request in this order, and the first rule that applies
decides it:

1. An opposing Tier D request against an in-flight Tier D holder or an open
   Tier D entry is an unresolved safety conflict.
2. An opposing request against an uncertain command is refused.
3. An opposing request at or below the tier of any open entry, from any event,
   is refused. This is decided before any join, so a matching entry cannot
   hide a conflicting one.
4. An in-flight holder decides by the table above.
5. A matching entry of the requester's own event is joined under the joining
   rule.
6. Otherwise the request is admitted.

An act admitted outside any event records no entry, so its foreclosure ends
with its attempt. Entries live only as long as open events, and an event is
closed on every exit from its dispatch, a cancellation or an exception
included.

### Joining is keyed on more than the outcome

A join makes one physical act stand for several contributors, so the key must
cover everything that would otherwise make them different acts: `resource_key`,
`desired_outcome`, the binding revision and actuator identity in force, and any
command parameter that materially changes what happens. A `coap_command` to one
URI with a different payload is not the same act.

Joining merges execution, never licensing. The holder's row is the only record
of the physical act and the only one attested, under the holder's own
authority. A joiner is recorded as a contributor: `record_kind = 'contributor'`,
not executed, no approval, no authority snapshot, never attested, and
`contributed_to` naming the `record_key` the holder reserved before acting. It
is written after the holder's row and returns without waiting on the holder's
outcome. One contributor row is written per trigger on a holder, the holder's
own trigger counting as written: repeat readings that join a holder still in
flight write none, so a hung executor holds no growing set of rows. Each
joining event's claim on the act is kept while that event is open, so it still
forecloses as below; a claim whose event has closed is dropped at the next
join, except the first of its trigger. The in-memory claims stay bounded
because every bundled trigger, Tier D included, declares a cooldown
(`tests/test_bundled_trigger_cooldowns.py`) and Tier D is first-party only: a
Tier D trigger with no cooldown, held open by a hung notice, would keep one
claim per reading. A failed or uncertain shared attempt is visible on the holder's row
and through the holder's own handling; nothing yet degrades safety status on a
joiner's behalf when the attempt it joined fails, so that remains a gap, not a
property.

Coalescing spans the in-flight attempt, and within one event it also spans the
acts that event completed, as the previous section limits. A later event's
request for the same outcome is a new act once no attempt is in flight. A
repeat trip after a repeat condition is a real event and must not be silently
absorbed.

**Two Tier D outcomes that oppose on one resource are an unresolved safety
conflict, not an ordinary refusal.** Nothing acts, so nothing is protected, and
that must be reported as its own condition and degrade safety status. Filing it
as a routine refusal would let a device that protects nothing look like a device
that made a decision.

**Preemption of a held resource.** A Tier D action arriving for a resource held
by a Tier C proposal takes it, as the table says. This is the only case in which
a held resource changes hands.

**An in-flight act that cannot be recalled.** If an opposing physical action has
begun and its executor has not returned, the arriving action does not interrupt
it — issuing opposite commands concurrently to one actuator is worse than
waiting.

**Below Tier D the arrival is refused**, not queued. A pended lower-authority
action would need its own persistence, expiry, re-licensing, approval validity
and restart semantics, and every one of those is a way for a stale intention to
actuate later against conditions nobody rechecked. Refusing it is recorded, and
the next event re-raises it against the state that actually obtains.

### A displaced Tier D action is not the gate's to retry

The obligation already has an owner, and it is not this gate. Under
`safety-profile/v1.md` the pair is **`tripped` with a command status of
`command_pending`**, and the safety registry keeps attempting the outcome on a
bounded-backoff schedule **with no terminal attempt limit, from a loop that does
not depend on sensor delivery**. That loop stops only when the driver reports
acceptance, a local reset succeeds, or the consumer shuts down.

So the rule here is a constraint on the gate, not a second retry mechanism:

- **The gate records and yields; the registry retries.** Displacement sets the
  pair `tripped` / `command_pending`. Building a retry loop in the dispatch path
  would duplicate the registry's and could diverge from it — two loops issuing
  the same physical command is the failure the resource gate exists to prevent.
- **The gate must never starve that loop.** No holder, and no admission rule
  here, may prevent the registry from re-attempting a latched trip. A resource
  reservation is not a licence to block a `tripped` pair indefinitely.
- **A deadline marks a breach; it never terminates.** Health may report that a
  pending command has exceeded its expected time, and that is a reportable
  condition. It is not permission to stop: the contract has no terminal attempt
  limit, and a deadline that stopped retrying would contradict it.
- **The obligation survives its own justification going stale.** It is not
  discharged because the originating reading aged, because cooldown was charged,
  or because a later evaluation of the condition returns false. Latched means
  latched.
- **Retry and reset are serialised.** Once a reset has licensed closing the
  circuit, no previously scheduled retry of that trip's open command may
  execute. The gate participates in that serialisation rather than defining its
  own.

**Until the registry is the Tier D path, a legacy Tier D trigger has no retry
of its own.** Its only re-attempt is the next matching reading that
reaches dispatch, which is a fresh evaluation, not a retry. This is an interim
limit, and it is weaker than the registry's loop in kind, not only in timing.
If readings stop, stop matching, or never reach dispatch, nothing is attempted
again. The registry retries a failing command about once a second whatever
readings do. The deduplicator forwards a reading whose fingerprint (rounded to
0.1) repeats within 5 s only once. A steady hazard is therefore re-evaluated
no more often than every 5 s, and later still when polling, delivery or
execution is slower. That window is not an upper bound on retry latency. If
pilots are to ship relying on legacy Tier D, that needs a fresh safety
decision first.

### An executor that never returns

"Re-evaluate when the holder retires" is not a liveness guarantee, because a
holder can hang. The registry's retry loop is unaffected — it does not wait on
this gate — but the gate must not turn a hung executor into a pair of opposing
commands:

- **Every driver call carries its own timeout.** A call that does not return
  within it leaves the command **uncertain**: not `command_issued`, and not
  known to have failed.
- **An uncertain command is never treated as accepted, and never as refused.**
  Acceptance is what the driver reports, and silence is not a report. The status
  stays `command_pending`, which is exactly what keeps the registry retrying.
- **No opposing outcome is admitted on a resource with an uncertain command in
  flight.** This is the rule that stops a timeout becoming two contradictory
  commands to one actuator. The opposing arrival is refused, with the
  uncertainty as its recorded reason, however long the uncertainty lasts.
- **A resource whose command is uncertain is reported as such** — the health
  surface says the command was issued and its physical outcome is unverified,
  never that the outcome executed.

**Preempt** means Tier D is *evaluated and attempted before lower-authority
work*, across the whole discovery set rather than within one skill. It does not
mean it displaces everything: Tier A notices still run, actions on unrelated
resources still proceed, and an opposing act already running is not interrupted.
What it forecloses is a lower-tier state change on the same resource, and any
reasoning task being scheduled ahead of a Tier D attempt.

A Tier A informational action is never suppressed by a Tier D trip. It is the
operator's account of what happened, and it runs after the trip has been
attempted.

Every refusal, preemption, coalescing, invalidation and delay is recorded. A
dropped Tier C proposal that leaves no trace is indistinguishable from one that
was never raised.

The record comes after the act, never ahead of it: no store write, read or
signature sits before a Tier D act, between two Tier D acts of one discovery
set, or between an operator's decision and its act. The Tier D override entry,
every Tier C/D action row with its confirmation read and signature, the governed
path's decision record and a rejection's pattern are written in order by
one bounded writer that retries a locked or busy store, and are drained at
shutdown before the store and the attestor close. That makes the record
eventual rather than immediate, and it has a loss window: a process that dies
after an act and before its row lands leaves the act out of the action log, and
a record the store will not take — past the writer's ceiling, refused outright,
or still unwritten at shutdown — is counted lost, logged at CRITICAL with its
identity, and degrades health. Tier D acts of one discovery set start together,
so an executor that does not return holds no protective act on another
resource; two naming one outcome on one resource still meet at the gate and
join into one act. A record still in flight when the writer closes at shutdown is
reported as outcome unknown, not lost. A lost operator-decision record makes
health critical; any other lost record degrades it.

Before that drain, a graceful stop closes the dispatch coordinator to new events,
then cancels and joins the dispatch and reasoning work it scheduled. An event
waiting for its sensor lane is discarded and counted; a running one settles its
scope and holds as it is cancelled. `drain` waits for both under one deadline. An act that
is interrupted writes its record before the writer closes, and an event that
arrives after the coordinator closes, such as a firmware reading verified late,
is logged and not dispatched. Tier D work already running is shielded and keeps
its own drain.

For a physical Tier C action on a commissioned zone the operator's decision is
not a record written after the fact: the reply becomes an approval only inside
the store transaction that commits it (`tier-c-approval/v1`), so a lost approved
decision is structurally impossible there, and the approval commit reserves the
terminal record its outcome will resolve into. The outcome is appended after
the act and retried while the process lives; an outcome the store will not take
stays pending, never claimed durable, and a restart resolves it from the
durable dispatch marker. `runtime-health/v3`'s `action_records` reports these:
pending, unknown and unproven outcomes, live unknowns and the ceiling. The
mixed record queue behind the other records still has no contract field.

## Cooldown

One owner: the plan builder. But "the plan was admitted" is not a fine enough
event to charge against, because a trigger can be admitted and still reach no
attempt, or reach an attempt someone else is already making. Consumption is
charged against the durable outcome the trigger actually reached:

| Outcome | Consumes | Why |
|---|---|---|
| `attempted` | yes | an executor ran, whatever it returned |
| `joined_attempt` | yes | the act happened and this trigger contributed to it |
| `proposal_opened` | yes | an operator was asked; asking again immediately is the noise cooldown exists to stop. An answered ask whose target had changed is this, not a refusal |
| `fully_refused` | no | nothing was attempted and nobody was asked |
| `preempted` | no | a higher authority took the resource; the trigger did not get its turn |
| `condition_false` | no | it never matched |

A trigger contributing several actions consumes once, on the strongest outcome
any of them reached, ordered `attempted` > `joined_attempt` > `proposal_opened` >
`preempted` > `fully_refused` > `condition_false`. `attempted` outranks
`proposal_opened` because something happened rather than was asked about; the
ordering is written down so two implementations cannot disagree about a trigger
that both acted and proposed. A `fully_refused` trigger spends no cooldown, so one
whose target stays unresolved or cannot be shown is refused and recorded again on
every reading that matches it. A trigger whose only actions were informational consumes on
`attempted` like any other — a notice that fired is a notice the operator
received.

An outcome is recorded from what the dispatcher returned, never assumed. An
action the plan admitted that settles without reaching dispatch was not
attempted: it is logged and adds nothing to its trigger's outcome. When the
rejection cap dispatches its substitute in place of a trigger's actions, that
act is recorded as the trigger's.

Because consumption waits for the outcome, a trigger whose plan is still in
flight — its reasoning running, or its operator not yet answered — has not been
charged, and every reading that arrives meanwhile would match it again. So a
trigger with a cooldown is **held** from the moment it is planned until its own
plan is charged: a repeat match is dropped rather than planned, and the hold is
released in the same step that charges it, so a trigger that took its turn
passes straight from held to cooling down, and one that was refused can
re-raise on the next reading. It is the trigger's own plan that releases it,
not its event: another plan of the same event may be waiting on an operator
for minutes. The cooldown is read again when the hold is taken, because
discovery reads it and then awaits other skills' hooks, and another event can
take and charge the turn meanwhile. A trigger with no cooldown is not
held, since it promises no window.

**No cooldown and no in-flight hold reads or charges against a Tier D
attempt.** A Tier D rule is never suppressed by the rule engine, and a plan
granting Tier D is never dropped: its trip is attempted on every matching
reading, whether the last one ran, failed or was refused, so a trip refused at
the gate re-raises against the state that then obtains. The plan dispatches
the trip each time; whether the resource gate lets that drive the actuator or
joins it to an act its own event already made is the gate's decision. An
earlier event's completed act never absorbs it. Only the plan's other
actions are held, so its notices still come once per window. The outcome a
cooldown is charged on leaves the Tier D act out, so a plan whose only action
is the trip never charges one. A Tier D trigger whose plan grants no Tier D act
— one that only notifies — has nothing of that kind to protect, and is held
like any other trigger. A per-trigger number in `skill.yaml` can therefore
never delay a Tier D attempt. The rule-evaluation API reports a Tier D match on
every evaluation and charges it no cooldown. The loader's handler records no
fire: it hands every event to the coordinator, and a loader without one
registers no handler.

This requires the rule engine to record no fire while evaluating. A fire
accounted anywhere but where the plan settles, or per evaluation in the
rule-evaluation API, is charged on events that are not the trigger firing, so a
trigger that lost, or never matched, would spend its cooldown.

## The evidence record

This half is not the runtime's to choose, and it is constrained further than it
first appears. `runtime_action` is not an opaque payload: `evidence/v3.md` in
`ori-specs` specifies it, and **requires** an `authority` object on every one —
a discriminated union whose `kind` selects the remaining required fields, where
an unrecognised kind, a missing field, or a field belonging to another kind is a
rejection.

| `kind` | Required fields | Licensed by |
|---|---|---|
| `tier_c_approval` | `proposal_id` | an operator's scoped approval |
| `tier_d_profile` | `profile_id`, `zone_id`, `binding_seq` | a ratified safety profile |
| `tier_d_qualification` | `profile_id`, `zone_id`, `binding_seq`, `fixture_hash` | an open qualification session over a candidate |
| `tier_d_legacy_skill` | `skill_name`, `skill_version`, `trigger_name` | a first-party skill's `action_tier: D` declaration |

The last kind is named *legacy* deliberately, and the contract requires a
verifier not to present such a row as runtime-owned protection: it records that
a skill declaration fired, which is the authority model the safety registry
exists to replace. It is truthful about today and is not a protection claim.

Three consequences settle this half.

**`authority` names the licence, and that is not the same as naming the
incident.** `tier_d_legacy_skill` carries the skill, its version and the
trigger; `tier_c_approval` carries the proposal. That is enough to answer "what
authorised this action", which is the question a verifier must be able to
answer, and it is why this contract adds no parallel `incident_tier` field: a
second spelling of the licence would be a field no verifier is required to read
and a producer is free to disagree with.

It is **not** enough to carry incident provenance in full, and the contract
should not pretend otherwise:

- a coalesced action has several contributing triggers, and a single
  `trigger_name` names one of them;
- `tier_c_approval` identifies a proposal, not the condition that raised it;
- an incident that produced no state-changing action has no row at all, so its
  provenance has nowhere to live.

The first two need a normative contributor structure and the third needs an
incident record; both are `ori-specs` changes, and neither is in scope here.
What this contract requires is narrower and unblocked: emit `authority` as
already specified, and stop claiming the incident is fully represented until
those land.

**The runtime emits it.** Every Tier C/D row the runtime seals carries an
`authority` object naming the licence the action was logged with, and the
`evidence` corpus vendored here exercises the requirement: its
`runtime_action` payloads carry one, and the rejection rules refuse a row
without it. A verifier meeting an older row without one treats it as
licensing-unknown, never as evidence of protection.

**`trigger_name` therefore stops being cosmetic.** It is a required field of
`tier_d_legacy_skill`, and the nearest value the runtime holds is wrong: on the
evidence path the dispatcher assigns `context.event.sensor_id` while
`SkillContext` carries the real trigger name a few frames away. A producer
emitting the sensor id there is non-conforming on a required field rather than
merely imprecise.

The remaining runtime-side rule is unchanged by any of this: **seal on the
action's dispatch tier.** Only actions dispatched at C or D become
`SAFETY_ACTION_EXECUTED`, whatever incident accompanied them. Correlated
informational outcomes ride inside the sealed row of the physical action they
accompanied, so that "the operator was notified" survives without a WhatsApp
message being typed as a physical-authority event.

### The item that is not the runtime's alone

A Tier C or Tier D incident that produces **no** state-changing action seals
nothing under this contract. That is not a corner case: it describes every Tier
D trigger the runtime ships today, whose protective actions are either absent
from the registry or deliberately omitted until relay wiring has been verified.
Today such a plan does seal a row, because the notification inherits Tier D —
the record exists only by way of the defect this contract removes.

"Tier D fired and nothing protected" is close to the most important thing a
tamper-evident record can hold. But entering it means widening
`SAFETY_ACTION_EXECUTED` from "a physical action executed" to "a
physical-authority incident occurred", and that type is defined in
`evidence/v3.md`, not here. It would also need an `authority` kind of its own:
the four defined kinds all licence an action, and an incident that produced no
action was licensed by none of them.

So it is a contract change in `ori-specs` and it is out of scope for this
document. Until it is settled the runtime seals on the action, and the gap is
what this paragraph is for.

## What `executed` has to mean

An action row's `executed` must mean that an executor ran and reported success.
Below Tier D it does not.

When this contract was written, a registry entry with no executor — there were
three — dispatched at Tier C with the operator replying YES returned
`executed=True`, `approved=True`, and that row was sealed into the chain as a
signed attestation that a circuit was opened when nothing was driven. Tier D
alone reported it honestly.

Two things closed that. `executed` now means an executor ran and reported
success, at every tier. And the registry no longer holds a physical name with
nothing behind it: the three entries were retired rather than given executors,
because a physical capability is an outcome on a commissioned zone, not a name.
The names that remain are the legacy set `safety-profile/v1` carries as
normative vocabulary, each resolving to one protected-circuit outcome; new
physical capability arrives as an outcome defined in the specs and bound by
commissioning, never as a registry name.

Tracked separately. The contract depends on it, because sealing on the action
tier buys nothing if the field being sealed is not true.

## Dispatch order and the approval workflow in brief

The summary `CLAUDE.md` points to. The sections above hold the reasoning.

### Dispatch order

1. **Discovery barrier.** One event, every skill that declares the reading's
   sensor type, every matching trigger collected before any reasoning is
   scheduled. Declaration order decides nothing. Tier D conditions read only the
   reading and the skill's configuration (the loader refuses anything else), so
   they are decided before any hook runs or history is read. No cooldown or
   in-flight hold reads or charges against a Tier D attempt: a plan granting
   Tier D dispatches it on every matching reading, only the plan's other
   actions wait, and cooldown is charged against their outcome.
2. **The plan.** Each action at its own authority: informational → A; the
   licensed protective outcome with every clause of the grant → D; otherwise
   `min(C, max(registry floor, declared tier))`. An ungoverned action, or one
   needing a commissioned zone that has none, is refused here.
3. **Tier D first,** across the whole discovery set, before any reasoning task.
   Tier A notices still run, and an opposing act already running is not
   interrupted. Foreclosure belongs to the event: its lower-authority opposite is refused for
   that event even after the act completes; a later event's trip is never
   absorbed and a failed act is never joined.
4. **Local SLM** for what remains.
5. **Dispatcher** admits against the resource an action drives, never its name:
   the same outcome coalesces, the opposite conflicts. Then A executes; B
   executes (post_action) or asks; C asks; D executes. A phone ask is answered
   `YES-<reply_code>` / `NO-<reply_code>`, the console `YES-<proposal_id>` /
   `NO-<proposal_id>`.

### The action dispatcher

`ori/reasoning/action_dispatcher/`. Tier B approval is decided by the matched
trigger's `requires_approval` alone; a skill's `config` confers none. The approval message template is built there and in
`ori/actions/whatsapp.py`; its
`Measured:` line is the reading's own time as the device reported it, and
`Detected:` the runtime's clock, both in `device.timezone`.

**Host-state approval workflow** (Tier C host actions, Tier B with approval):
send through `AlertFailoverSender`, wait for the scoped reply within
`approval_timeout_seconds` (default 300). YES executes; NO, an invalid reply or
timeout executes `safe_default_action`. A timeout also notifies
`actions.secondary_contact` once; that notice carries no approval authority and
nothing re-asks.

**An ask names its target, and the act runs on that target or not at all.**
`terminate_process`, `reset_kernel_subsystem` and `coap_command` act on a target
the event chose (`ori/reasoning/action_targets.py`). It is resolved once, before
admission and any ask, and held in memory for that dispatch. One that cannot be
resolved is recorded `refused_unresolved_resource`: nothing is asked and nothing
runs. It is resolved again immediately before the act, with or without an ask,
and a difference is recorded `refused_target_changed`, never followed.

- A process is its pid, name and start time. The start time is compared once
  more beside the signal, so a new process at a reused pid gets none. The ask
  shows the pid and the name, not the start time. The name is any local
  process's choice, so it is shown as one word, each space or punctuation mark
  as `_`, and never cut; that word can still spell a message. One that is over
  128 characters, holds a non-ASCII or control character, or has no letter or
  digit is recorded `refused_target_not_shown` and not asked about.
- A kernel subsystem is its allowlisted driver name.
- A CoAP command is its name, URI, method and payload. An ask shows the name,
  method, scheme, host, port and payload. It never shows the path or query,
  which can carry a secret; the command name stands for them. An event may
  choose the payload, and any word it chose could shape the ask. So a payload is
  shown only as `actions.coap.commands` configures it, but for its numbers (at
  most six digits and three decimals, only the last of numbers joined by a
  space, `+` or `-`, and none in dotted text such as `1.2.3`): configure one
  command per state, not one whose payload an event words. It must also be at
  most 64 letters, digits, single spaces between them or `_ . , : { } [ ] " + =
  - / %`, and hold no word such as `token`, `password`, `key`, `pin`, `code`,
  `otp` or `psk`. Any other is recorded `refused_target_not_shown` and not asked
  about. A bracket `)` would close the ask's own, and an unseen or doubled space
  reads as another payload. A secret that nothing in the payload names cannot be
  recognised, so keep credentials out of command payloads and names. At Tier C a
  CoAP command is refused as uncommissioned before any ask, whatever its
  payload.
- A governed relay ask names its zone. The LAN app's summary does too; a
  proposal whose action and zone do not fit its 256 bytes is not shown there.

The console's ask is the log line `proposal_id=... asks to ...`, written whatever
`logging.log_approval_workflow` says.

**A recipient whose ask no provider accepted is asked again**, whether or not
another recipient's was accepted, on this workflow (Tier C, and Tier B
asks to `operator_contact`) and on the governed one
(`ori/reasoning/approval_ask.py`). A resend carries the same proposal, so the
same `proposal_id` and expiry, and states the time left rather than the
original window. Resends follow after 5, 15, 30, 60, 120 and 240 seconds,
until that recipient's is accepted. One goes only to recipients first asked who
are still enrolled, and never starts at or past the deadline. Resending stops when the
workflow sees the proposal end: before it closes the proposal or dispatches an
admitted approval, and before a graceful stop or recovery at start closes it.
An admission that ends the row is seen once its store write returns, so one
ask may be in flight as the row closes. An approver-registry recovery closes
every open proposal in the store without the workflow seeing it, so a resend
to an approver re-enrolled since may continue to the deadline. A reply to any
of these admits nothing. It is held in memory only, so a restart, which aborts the open
proposal, resends nothing. A resend confers no authority: each reply is
admitted under the checks in force when it arrives, and a duplicate ask (an
`unconfirmed` provider result, then a resend) is safe because a reply binds to
its proposal and admission is idempotent. The decision record keeps the first
ask's receipt unless a resend was accepted. A proposal whose every ask was
refused still ends `undelivered`; one accepted by a resend and unanswered ends
as an unanswered ask. There are no reminders: an ask the runtime saw accepted is
never sent again.

**A Tier C ask goes to each active phone approver on their own credential's
channel**, `sms` or `whatsapp`, and is never failed over to the other. The
WhatsApp ask is the `tier_c_approval` template.

**While `actions.sms.gsm.receive` is true**, a Tier C ask to an `sms` approver
goes from the modem only, so the reply returns to the modem
(runtime-config/v2); an ask the modem cannot send is refused, not sent over
IP, and is resent as above. A Tier B ask keeps `actions.sms.transport`.

**A phone reply counts only from an authenticated ingress, and only with its
code** (tier-c-approvers/v2, tier-c-approval/v2). Each stored reply
records the ingress that received it, fixed when it is written. The
authenticated `sms` ingresses are the modem (`actions.sms.gsm.receive: true`)
and an SMS webhook that signs every request with a mandatory nonce; a
token-only webhook stores no approval reply, so it answers no phone ask, Tier B
included. The authenticated `whatsapp` ingress is the runtime's poll of its own
Twilio account, which judges each record's direction, recipient and sender. A
reply counts only for the channel its ingress receives, and its proposal's live
monotonic deadline is judged after it is read, never by a time the provider
states. Each phone ask, Tier B or C, draws an 8-character reply code, and a
phone reply decides only as `YES-<reply_code>` or `NO-<reply_code>`: a bare
reply, or one naming the proposal ID, is refused before admission, whatever
`actions.approval_require_scoped_replies` says. The code is matched without
regard to ASCII case, with leading ASCII whitespace and any trailing run of
ASCII whitespace and full stops ignored; any other character makes the reply name no code. A phone decision
records `operator_response` as null, and the code reaches no log, export,
evidence or health surface.

The local console answers an ask with the proposal ID instead, scoped as
`actions.approval_require_scoped_replies` requires.

On this workflow, the decision record (and a refusal's override) lands before
the decision is reported. The override is begun as soon as the safe default
returns and the decision record after it, before either is awaited, so a failure
once the act's result is held still leaves both landing or counted lost. They
are never queued behind the action records, so the writer's ceiling never drops
them. Each is retried while the store is locked, six attempts in all; each
attempt waits out the store's busy timeout, so a store held for about half a
minute drops the record, counted lost. Any other store error, or a write that
cancels itself, counts the record lost at once: the store may have committed
before it failed, and a retry could write the record twice. Once begun, a write
is not interrupted by a cancelled caller. The result returns, and the secondary
contact is notified, only after both have landed, been counted lost, or been cut
at a graceful stop with their outcome unknown, and the proposal holds its
resource-gate token until then. A decision whose record every attempt refuses is
a lost decision record, and makes health critical. A refused override is a lost
action record, and degrades it. A recording failure never runs the act again.
The limits:

- A fault between an executor's return and its result being held (only
  memory exhaustion reaches it) is handled as an approval error: the
  non-actuating safe default runs, and the decision is recorded as
  `approval_error`.
- The act runs before its decision record commits. Its authority is the
  operator's reply, which the store committed before the act.
- A process that dies between the act and the write leaves no decision row and
  raises no loss incident: the consumed reply is the only trace. At a graceful
  stop, a write cut mid-attempt is reported as outcome unknown, and one
  waiting to retry after a refused attempt is counted lost.
- A graceful stop cancels a proposal still open, with no decision row and no
  safe default. A stop that cancels the workflow after a timeout's safe default
  and before its records land leaves the escalation unsent, and logs that; so
  does a workflow that fails there. A stop earlier, before the safe default,
  sends nothing and says nothing of the escalation, and a cancellation the safe
  default's executor absorbs lets the workflow finish and escalate, unless the
  stop also cuts one of its records.
- A proposal still open at a restart is gone: it is never replayed, a late
  scoped reply matches nothing, and its non-actuating safe default does not
  run. These actions sit outside `tier-c-approval/v1`, so its restart
  settlement does not apply to them.
- The secondary contact is notified after the decision lands, so the decision
  row does not record whether the escalation was accepted. That outcome is in
  the runtime log only; alert-delivery/v1 does not report escalation traffic.

**Governed approval** (a physical Tier C action on a commissioned zone,
`tier-c-approval/v1`):

- The proposal row (zone, binding digest, authority snapshot, monotonic
  deadline) commits before anyone is asked.
- A reply is an approval only inside one store transaction that matches binding
  and authority bytes, finds no unresolved dispatch of the same outcome on the
  zone, reserves a terminal record, and claims any v2 token.
- A `no` ends the proposal only as a registry credential's reply of record
  (tier-c-approvers/v2): the same mapping and eligibility cutoff as an
  approval, in the transaction that closes it `rejected`, which records the
  credential, identity epoch, registry revision and channel. A `no` that fails
  either, the console's (it presents no registry key) among them, or one heard
  after the deadline, changes nothing; the proposal runs to its expiry.
- Dispatch follows at once with nothing written ahead of the executor; the
  marker lands beside it and the outcome after it.
- Expired, rejected, blocked or changed: one non-actuating safe-default intent,
  the operator told why. A decision that precedes no act is written before it
  is reported, in one transaction with that intent; the intent is an
  obligation retried while pending, never a receipt.
- A physical Tier C action with no commissioned zone, and `coap_command` at
  Tier C, are refused as proposals.

**Restart and reconciliation.** A restart replays nothing. An open proposal
closes `proposal_aborted_restart` with its safe default; marker without outcome
is `dispatch_outcome_unknown`; neither is `dispatch_not_proven`, because an
absent marker proves nothing. Both raise a CRITICAL operator and audit event.
An alert safe default settled at start, or resumed from a pending intent, is
committed to the alert outbox and its first provider attempt left to the
outbox loop, so the start waits on no provider; the obligation is the committed
row, not acceptance or delivery. A graceful stop closes open proposals the same
way, and its alert safe default is attempted inline. Nothing is written between
the approval commit and the executor, so `approval_aborted_undispatched` is
unreachable here. A store unreadable at recovery fails Tier C closed and nothing
else: start completes, Tier D runs, health degrades. An uncertain dispatch
blocks only its outcome on its zone until an authenticated operator observation
(`evidence reconcile-tier-c`) or commissioned feedback reconciles it. Tier D
consults none of this. Health carries `evidence.action_records`. A v1 offline token approves no physical action and no
Tier C action; a v2 token binds one proposal.

**Fire-and-track.** The dispatcher never blocks the loop while waiting, uses
`asyncio.wait_for` for replies, always returns an `ActionResult`, and never lets
a failed action crash the runtime. Every attempt is logged to `action_log`
after the act, never ahead of it, through one ordered, bounded writer; a record
past the ceiling, refused, or unwritten at shutdown is counted lost and
reported.

## Out of scope

- Refusing overlapping trigger conditions at load. It enforces syntax rather
  than safety, and once matching is exhaustive,
  identical conditions at different tiers are the complementary design a shipped
  skill already intends. A load-time diagnostic that states plainly that it
  detects exact duplicates only is still worth having.
- The general capability grant binding skill identity, trigger, action and
  permitted maximum tier. It governs Tier A to C and must never be able to
  confer Tier D — an issuer that could grant Tier D gives autonomous safety
  authority an expiry, a revocation path and a party the runtime never
  reviewed. A grant is not a weaker form of the eventual model; it is
  permanently the wrong instrument for D, and it is specs work for the tiers
  below it.
- Community hook execution, which remains blocked.

## What has to be true before this is implemented

- Shipped triggers must name only actions the registry holds, first or in the
  same branch. An exhaustive matcher that reaches actions which cannot resolve
  is worse than one that never reaches them, because it reaches them at Tier D.
- The `executed` defect, for the reason above.
- The missing `authority` object. Sealing correctly on the action tier produces
  a conforming row only if the row conforms at all, and the incident this
  contract wants named is named there rather than in a field of its own.
- The widening question above, or an explicit decision to seal on the action
  and carry the gap. It does not block the rest.

## Test obligations

- `[A, D]` and `[D, A]` declaration orders produce identical outcomes, and
  tests permute declaration order rather than asserting one arrangement.
- A matching Tier D action is attempted before any Tier A reasoning begins.
- A matching Tier D suppresses matching Tier B and Tier C state changes on the
  same resource, and does not suppress the Tier A notice.
- A Tier C plan's notification is sent with no approval round trip.
- A Tier D plan's notification is not sealed as a Tier D action, and the trip
  in the same plan is.
- The sealed payload carries a conforming `authority` object, and its
  `tier_d_legacy_skill.trigger_name` names the trigger rather than the sensor.
- Two triggers resolving to one resource and outcome produce one executor call
  and a coalescing record.
- Opposing same-resource actions at equal tier are refused, and the refusal is
  recorded.
- While an open event holds an entry for a completed act, an opposing request
  at or below its tier is refused. A seeded model test drives random sequences
  of request, mark_running, retire, mark_uncertain, resolve_uncertain and
  event open and close. A differential against the previous gate classifies
  every divergence as one of the intended changes.
- A later event's trip is attempted after an earlier event's trip ran or
  failed, while that earlier event is still open. A Tier C proposal for the
  outcome of a failed act asks the operator.
- A false condition consumes no cooldown; a preempted trigger consumes none; a
  failed executor below Tier D consumes one, and no Tier D act consumes one.
- Repeated matching readings after a Tier D act that ran, failed or was
  refused each dispatch it again, and the same trigger's notice is sent once
  per window, including while it is still being sent.
- An action with no registered executor never reports `executed=True` at any
  tier.
- The `energy-anomaly-detector` 99 A reproduction reaches the Tier D attempt
  through the public runtime event path, not by driving a handler directly.
