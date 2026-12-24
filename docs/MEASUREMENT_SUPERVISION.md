# Measurement Supervision

What the runtime does when it cannot establish a trustworthy measurement, what
it deliberately does not do, and what would have to be true before it could do
more.

## The statement this document exists to make

**A device reporting a withheld measurement is not protecting that channel.**
That is by design, not a gap. A measurement the runtime cannot stand behind is
withheld rather than published, and a safety condition defined over a channel
with no measurement is not evaluated. The device stays up, reports the loss in
health and to the operator, and keeps reporting it — but the channel is
unprotected for as long as the condition lasts. It does not reach the evidence
chain; that gap is named below rather than glossed.

Nothing in this document restores protection. Escalation tells a person that a
channel is unprotected; it does not protect it. No text in the code, in an
operator message or in this file should ever say otherwise.

## This has no live safety effect yet

Every safety profile the release ships is a `candidate`, so no zone is bound to
an active runtime-owned pair, and a pair-scoped supervision rule binds to
nothing on any real device. It gains effect when profiles are ratified and the
Stage 5 cutover in #324 makes the safety registry the sole Tier D path.

Until then everything below improves operator awareness and nothing else. It is
stated here rather than inside the design, because it governs what any of this
can claim.

## What exists today

| Behaviour | Where |
|---|---|
| A window that cannot be shown to be a measurement is refused, and no reading is published | `ori/hal/ac_measurement.py`, `ori/hal/i2c_adapter.py` |
| Three consecutive refusals mark the sensor degraded; five consecutive good windows clear it | `MEASUREMENT_REFUSALS_BEFORE_DEGRADED`, `MEASUREMENT_WINDOWS_TO_RECOVER` |
| A current window whose mean sits outside the bias midpoint's tolerance is refused: a disconnected input floats far from it while its hum reads as a plausible current | `summarise_window`, `_bias_bounds` |
| A chip found running a configuration this runtime did not set is quarantined for the life of the process | `_refuse_if_configuration_moved` |
| A refused window is not a hardware failure: it neither opens nor closes the adapter's circuit breaker, so a channel is read again on the next poll once its signal returns. A configuration readback that could not be performed is raised as a failed read and counts | `_hardware_failed` in `ori/hal/base.py` |
| The hardware fault indicator is lit while a sensor's measurement is degraded, as well as while its breaker is open, and clears once neither holds for any sensor | `_indicate_hardware_fault` |
| A current window whose signal fewer than two samples per declared cycle carry is published at quality 0.5, with the reason in `metadata.unresolved`; a safety condition still evaluates it | `summarise_window`, `SIGNAL_SAMPLES_PER_CYCLE`, `UNRESOLVED_QUALITY` |
| Health reports the degradation per sensor, with the latest refusal's reason seen by this process, or a stated unknown for one restored from before it started, and in the aggregate `status` | `_build_health_snapshot` |
| Affected safety pairs are told their measurement is unavailable — **dormant**, since `note_sensor_unavailable` returns false while every profile is a candidate | the safety registry |
| A Tier A notice fires on the transition into degraded, then at 6 h, 12 h and daily, escalating to the secondary contact | `MEASUREMENT_REMINDER_AFTER_MS` and the constants beside it |

The midpoint is half the 3.3 V rail, from the supported network of two equal
resistors, and its tolerance is the worst corner of 5% resistors and a 5% rail
allowance, 0.169 V either side. Neither is a calibration key: widening them
would disable the refusal. A window may also sit off the midpoint by what its
own signal can move the mean, so a large current over a window that is not a
whole number of cycles is not refused for it. The allowance is a quarter of
the window's peak-to-peak, which bounds the mean of any load without DC whose
peaks the samples catch over a window spanning at least one true cycle. Two
declared cycles span that at every supply from 45 to 65 Hz under either
declaration; a shorter or sparser window is refused at connect. A pulse too
narrow for 860 samples a second to catch falls outside it and can be refused
near the edge of the tolerance.

A load narrower than the samples resolve, such as a pulse of duty 0.05 or less
or a dimmer firing at 162 degrees, is caught by one sample a cycle or by none,
and its RMS is then wrong in either direction. How many samples carry the
signal is measured as the participation ratio of the window's deviations from
its bias, which is about two thirds of the count for a sine and the number of
samples inside a pulse for a narrow one. Below two per declared cycle the
reading is published at quality 0.5 and not refused: refusing would degrade
the channel and withhold every reading of a load with that shape, an
overcurrent included. The ratio is a heuristic over the observed samples: it
measures how concentrated the energy they caught is, cannot see what happened
between them and does not measure conduction width, so two per cycle is a
tested threshold rather than a qualified resolution bound. In simulation a
conduction of about two sample intervals or wider keeps full quality, and on a
steep load the window's geometry still reads up to about 22% low across 45 to
55 Hz.

**Reduced quality does not close the gap.** A reading at quality 0.5 is still
credible input: a safety condition evaluates it and it keeps the channel's
measurement health fresh, so a value the window under-reports can sit below a
trip threshold the true current exceeds without anything reporting a loss.

What the check admits is a window mean within 0.169 V plus a quarter of the
window's peak-to-peak of 1.65 V. With the largest unclipped peak-to-peak the
input allows, about 3.2 V, that is roughly 0.68 to 2.62 V; with the 1.1 V of
hum the bench's floating input could carry before clipping, 1.21 to 2.09 V. A
floating input near 0.6 V is outside every one of these, and one that floats
nearer the midpoint is not.

**What this does not detect.** A clamp closed on the conductor rather than
around it, with its burden across the leads, holds the input at the midpoint
and reads the noise floor, which is what a working clamp on an idle circuit
reads. Nothing in the signal separates the two, so the channel keeps
publishing a plausible low current at full quality. Commissioning catches it
because a binding's circuit leg must record a change in the bound sensor's
readings above its `noise_floor` as the load changes
(`commissioned-safety-binding/v3`), provided the readings recorded are the
sensor's own, which the runtime cannot check. A clamp that comes uncoupled
after commissioning is not detected. Health reports instead, for each sensor a
zone of the binding in force names, how long its accepted readings have stayed
at or below that zone's `noise_floor` (`sensors[].near_floor` and
`near_floor_ms`, runtime-health/v4): the time it has been unable to tell an
idle circuit from a missing sensor. That asserts no fault, since an idle night
reads the same, and decides no condition. The run is measured on the monotonic
clock and ends at a reading above the floor, a gap past the silence bound, a
restart or a change of the binding in force, so it never overstates.

**Supported-load boundary for `ads1115_current`.** Loads with narrow
energy-bearing current peaks are outside the supported boundary. About two
nominal sample intervals, roughly 2.3 ms at 860 samples a second, is an
exclusion guideline, not sufficient qualification of a waveform; longer overall
conduction does not establish support. In simulation a 4 ms conduction with a
low shoulder and a narrow high peak read about 3% of its true RMS at full
quality. Commissioning qualifies a circuit by load type: only loads that draw
current through the whole cycle (resistive heating, incandescent lamps, motors
started direct on line) are inside the boundary, and a circuit with any
electronic input stage, or of unknown type, is not bound to protection. It is a
limit of the converter's sample rate, so no change in software lifts it, and a
faster converter alone does not qualify a waveform either.

**A pulse no sample catches is outside that boundary.** A conduction narrower than
the gaps between a window's samples, nominally 1.16 ms at 860 samples a
second, with a 1.22 ms worst gap measured on the bench, can fall between every sample of a window:
in simulation, pulses of duty 0.03 and less at 50 Hz, and 0.05 at 45 Hz. The
samples then sit at the bias and the window reads 0 A at full quality, which
is what an idle circuit reads. The same load in another window is caught and
published at reduced quality, so a channel carrying it alternates between the
two.

The breaker and the fault indicator are host-tested only. The participation
ratio is host-tested over simulated waveforms only: no narrow-pulse or
phase-cut load has been measured on the bench.

Recovery is deliberately slower than failure. A measurement path that
alternates is not trustworthy, and flapping between degraded and healthy
produces an alert stream operators learn to ignore.

The escalation has **no give-up**. A still-unprotected channel must not become
permanently silent, so nothing stops it on a message count or a delivery cost.
Two further stop conditions are sanctioned and neither is implemented: removal
of the affected safety pair, which belongs with the supervision design below,
and a locally audited maintenance acknowledgement with a short expiry, which
needs an inbound audited authority surface of its own.

## Two responses that are not adopted, and why

### A timed self-restart

Refused. A restart clears the quarantine and reconfigures the chip while the
competing writer may still be there, which is the configuration contest the
quarantine exists to avoid; losing it intermittently produces a plausible
number rather than a refusal, and an intermittent wrong reading is worse than
an outage because nothing about it looks wrong.

It also makes the process boundary meaningless. The quarantine is
process-scoped because a person is expected to intervene, and an automatic
restart turns that into a retry loop with extra steps.

And it is not scoped to the fault. Sensors are inputs; the protected thing is
the commissioned zone-and-profile pair. A restart taken to recover one sensor
removes protection for every other active pair on the device for its duration,
and a restart loop never restores it.

### Coupling watchdog feeding to measurement health

Refused. Withholding the feed does not report a problem — it resets the
controller. `docs/evidence/2026-09-01-pi4-gpio-controller-loss.md` measured that
a reset clears the driving pad and de-energises the coil, and states explicitly
that a genuine watchdog reset was not among the conditions tested. What
de-energising does to the protected circuit is commissioned per channel, and
for a zone whose mapping makes `de_energised` the closed state, a watchdog
reset that cleared the pad **would reconnect the load** at the exact moment the runtime cannot measure
whether that is safe.

## The connect-time contention case

A configuration mismatch found at `connect()` is refused and the sensor is
skipped; it is **not** quarantined, the way the same mismatch found during a
measurement is. That asymmetry is stated here because any later recovery design
has to say what it does with it rather than assume the quarantine settled it.

Three facts decide it, and two of them cut against the intuitive reading:

- **A connect-time mismatch is the weaker evidence of a competing writer, not
  the stronger one.** The readback after connect is also what identifies the
  part: `_select_ads1115_channel_single_shot` says so directly — a device whose
  word happens to carry the conversion-complete bit gets past the wait, "and the
  configuration readback that follows is what refuses it". So a mismatch there
  is ambiguous between a device at that address that is not an ADS1115, a driver
  that does not honour the pin, a write that silently failed, and a competing
  writer. A *measurement*-time mismatch has the first three excluded already,
  because connect proved this chip ran this adapter's exact configuration word.
  Timing precision is not evidential specificity.
- **A connect-time mismatch latches the chip, not the sensor.** It did not
  until recently, and the difference mattered: the quarantine is keyed
  `(bus, address)` and refuses every later adapter, while the sensor skip
  records an id in `_unconnected_sensors` and protects nothing about the chip.
  The bus claim is released on a failed connect, and `ori.yaml` checks sensor
  ids for uniqueness rather than addresses, so a configuration naming two
  `ads1115_current` sensors at one address had the second adapter configuring a
  chip the first had just refused. The ambiguity above is what makes latching on
  it correct rather than merely convenient: a device that is not an ADS1115
  should not be driven, a write that did not take means the chip is not
  accepting configuration, and a competing writer is the case the quarantine was
  built for — every reading of the fault justifies refusing the chip.
- **A readback that could not be performed still does not latch.** A bus failure
  mid-readback is evidence of nothing: not a competing writer, not a wrong part,
  not a failed write. It refuses that connect and quarantines no chip, which is
  the same line the measurement path draws.
- **Retrying would be the writing contest.** Any design that reconnects on a
  schedule turns a connect-time mismatch into repeated writes to a chip
  something else may also be writing. That is the failure mode the quarantine
  exists to prevent, reintroduced at a different layer.

**What a recovery or reconnect design must therefore state**, explicitly, before
it is built:

1. How it tells a competing writer apart from a wrong or misbehaving part,
   given that the connect-time readback cannot, and that the wrong part is the
   likelier of the two.
2. What clears the latch. It is process-scoped today, so a restart clears it
   whether or not the cause is gone — which is deliberate while a person is
   expected to intervene, and is a decision a reconnect design revisits rather
   than inherits.
3. What it does about every *other* active pair on the device while a reconnect
   is in progress, since a reconnect writes a shared bus.

## The supervision mechanism — what exists, and what is missing

Pair-scoped supervision is **implemented and dormant**, not absent. It is easy
to conclude otherwise, because it cannot fire on any shipped device, so this
section says what is there before saying what is not.

`SafetyRegistry.watch_measurement_loss` runs per pair from the retry loop. A
pair with no credible reading for longer than its bound — five poll intervals,
never sooner than the floor — is degraded, alerted under suppression, and holds
its trip state, because v1 never opens a circuit on loss. The time is counted on
a clock no wall-clock correction moves. The pair-scoped health
view exists too: `measurement_degraded` and `last_credible_at_ms` per pair in
the registry's snapshot, and `measurement_degraded` on each entry of
`safety_zones` in `runtime-health/v3`.

**What is genuinely missing**, and what an implementer at the Stage 5 cutover
would still have to decide:

- *Sensor attribution on the pair entry.* The registry holds `entry.sensor_id`
  and does not emit it, so a reader sees that a pair's measurement is degraded
  and cannot see which input is responsible.
- *Duration.* `last_credible_at_ms` is a timestamp a reader must difference
  against a clock it does not have; how long the pair has been unsupervised is
  the field an operator acts on.
- *Evidence records.* Nothing under `ori/security/evidence/` refers to
  measurement at all. Entry and exit of the unsupervised state, with the sensor,
  the pair, the reason and the notices issued, belongs in the chain: a channel
  that was unprotected for six hours is a fact about a commissioned undertaking,
  not only a log line. This half is undesigned — the record type, its position
  in the chain and its clearing semantics are all open.
- *Whether the loss-watch bound is the supervision trigger or a separate one.*
  Five poll intervals is a bound chosen for the trip state; it is not obviously
  the right threshold for telling an operator a channel is unsupervised.

**Dependence.** None of this binds until the Stage 5 cutover in #324, because
every shipped profile is a `candidate` and the registry holds no active pair.
The gaps are recorded now so the cutover does not arrive with them undiscovered,
and #565 is where the work lands.

**What it must not do.** Invent physical authority. It observes, reports and
notifies. It does not actuate, does not select a safe state, and does not decide
that a pair should be removed — removal is an operator act with its own
authority, which is why the escalation schedule names it as a sanctioned stop
condition rather than performing it.

## When a reset-based response could ever be enabled

Not on the strength of any argument available today. Each of the following is a
separate prerequisite, and all of them are necessary:

1. **Platform qualification of what a reset does to the actuator.**
   `docs/evidence/2026-09-01-pi4-gpio-controller-loss.md` covers removal of the Pi's power, a
   process killed outright, a controlled stop, and a `sysrq-b` reset. A genuine
   watchdog expiry was not induced, and is not implied by the `sysrq-b` result.
   Required evidence: the measured pad and coil state through a real watchdog
   reset to a cleared pad, per platform.
2. **Commissioning evidence of what that actuator state does to the site
   circuit.** De-energised is not a synonym for safe; the protected circuit's
   behaviour is established per channel at commissioning by observing it.
   Required evidence: the zone's recorded terminal state for the coil state a
   reset produces.
3. **A hardware-in-the-loop proof, through the qualification fixture.** Not a
   host test and not a bench improvisation — the fixture exists so that a
   result like this is evidence toward ratification rather than a protection
   claim someone made on a bench.
4. **A measured statement of what happens to every other active pair on the
   device during the reset**, since a reset is device-scoped and protection is
   pair-scoped. Required evidence: the protection state of every other active
   pair through the same reset, observed rather than reasoned about.
5. **An answer to the three objections raised against the timed self-restart
   above**, because a reset is a superset of a restart and every one of them
   carries: it clears the quarantine into a possible writing contest, it turns a
   process boundary a person was expected to cross into an automatic loop, and
   it removes protection for every other pair for its duration. Satisfying the
   first four and ignoring these builds a reset loop that contests the bus.

Absent all four, a reset is a device taking a physical action, at the moment it
has established that it cannot measure, on the basis of an assumption about
what that action does. That is the shape of decision the Action Tier Framework
exists to prevent.

## The shape of the real answer

Protection that survives a controller which cannot establish trustworthy
measurement is not a matter of restarting the controller harder. It is an
independent, qualified interlock that can act when the runtime cannot — which
this estate already has a place for as the firmware orphan-mode backstop,
rather than something to invent here.

Independent means independent of the failed measurement path itself: a
qualified firmware or hardware interlock, not a second retry loop inside the
same runtime that has just failed to establish what it is measuring.

A runtime staying up was never what made a device protected, and no amount of
process churn makes an unmeasurable channel safe.
