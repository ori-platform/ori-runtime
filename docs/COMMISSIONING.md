# Commissioned safety binding

The runtime actuates a physical circuit only through a **commissioned safety
binding**: a signed record, per `commissioned-safety-binding/v3` in
`ori-specs`, of which sensor observes which circuit, which actuator controls
it, what its coil states do to the load, and what the load is rated for —
established at installation by whoever certified the electrical work, and
proven by measurement rather than asserted.

Nothing about a relay's polarity or its coil mapping comes from `ori.yaml`.
`actions.relay.active_high` is refused at startup; `actions.relay.gpio_pin`
declares only that the pin exists.

## What the installation carries

| Item | Where | Who writes it |
| --- | --- | --- |
| Current commissioning slot | `ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64` and, optionally, `ORI_COMMISSIONING_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64` in the service environment (`/etc/ori/runtime.env` or `~/.config/ori/runtime.env`) | The installer, out of band |
| Previous commissioning slot (verify-only, optional) | `ORI_COMMISSIONING_ANCHOR_PREVIOUS_PUBLIC_KEY_B64` and, optionally, `ORI_COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64`, same file | The installer, on rotation |
| The binding | `commissioning/binding.json` beside `ori.yaml` — the envelope form, `{"binding": …, "signatures": ["ed25519:…"]}`, at most 65,536 bytes | The commissioning producer (`ori-cli`) |
| Retained state | The state store, table `commissioned_binding` (in force) or `commissioned_binding_provisional` | The runtime |

Each anchor is one slot holding a key set: the canonical base64 of a raw
32-byte Ed25519 public key, and beside it, optionally, the canonical base64 of
a 1,952-byte ML-DSA-65 public key. A slot's ML-DSA key without its Ed25519 key
configures nothing, and a slot's keys rotate together. No configuration
document names or overrides them. If either key of a commissioning slot is
the provisioning anchor's key of the same algorithm, the runtime refuses to
start in every posture (`anchor_collision`); a key held by both slots is
refused the same way (`shared_key`). The provisioning anchor is compared as
`runtime-config-signing/v2` locates it: its Ed25519 key from
`ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64`, or the variable the host-level
`ORI_CONFIG_TRUST_ANCHOR_ENV` names, and its ML-DSA-65 key from
`ORI_CONFIG_TRUST_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64`.

The binding is a signature set under `signature-suite/v1`. This release
verifies it under the policy it builds in, step S1: `ed25519` is required and
`ml-dsa-65` is accepted, so a set carrying an ML-DSA-65 component beside
Ed25519 has both verified. The policy is not kept across releases yet: see
*What this release does and does not do*. A file in `commissioned-safety-binding/v2`'s form is refused
at `parses`; a binding a v2 runtime accepted stays in force, and is replaced
only by a v3 revision.

A host that fetches a DevicePolicy also needs, in its service environment file,
the policy signer's public key in `ORI_DEVICE_POLICY_PUBLIC_KEY_B64` (and
`ORI_DEVICE_POLICY_ML_DSA_65_PUBLIC_KEY_B64` once the signer adds ML-DSA-65),
and `device.site_id` in its configuration. The key is the device-policy
signer's, delivered out of band beside the config trust anchor, and the
operator copies it verbatim. A configuration document never
supplies the key. Without both, no policy verifies, and the host refuses Tier B
and C actions; Tier A and D do not depend on a policy.

## What the runtime does with it

At startup, after the actuator backend has been proven available:

1. The binding in force is reloaded from the state store.
2. If `commissioning/binding.json` is present and is not the document already
   in force, it is verified through the contract's thirteen stages — `parses`,
   `device_id`, `signature_set`, `key_selection`, `signature`, `authority`, `freshness`,
   `mapping_self_consistency`, `proof_consistency`, `bounds`,
   `disambiguation`, `inventory`, `activation_posture` — against the anchors,
   the accepted binding, the inventory `ori.yaml` declares, the deployment
   posture, and the release-shipped safety profile set (for the trip-point
   bound). A document that passes is retained and supersedes the one in
   force; one that fails leaves the binding in force unchanged, whatever
   stage it failed at.
3. Declared actuating hardware with no binding **in force** refuses a
   hardened start (staging, production, or
   `security.enforce_production_posture`) and starts a development runtime
   **degraded**, with no protection claimed and no actuation licensed through
   the commissioned seam.

The verdict and what the device holds are reported in health under
`commissioning`: `binding_seq` and `binding_hash` of the binding in force,
`anchors_configured`, the retained `zones` — provisional or in force — each
with its actuator identity, commissioned mapping, `circuit_proof`,
`control_path_proof`, `state` and `availability`, the `last_verdict`
(`stage`, `reason`, the presented `binding_seq`), and `actuation_licensed`.

## Verification is not authority

A document that passes all thirteen stages has been shown to be authentic,
self-consistent and about this device. It has not been shown that the pin this
binding names is what moves that coil, which is a separate measurement.

The proof therefore has two legs. `proof` is the **circuit** leg: the protected
circuit, its terminal states, and that this sensor observes that circuit.
`proof.control_path` is the **control** leg: that the control input the binding
names, at its declared `active_high`, is what moves that coil. The control leg
is optional in the grammar and **absent means unproven** — a document written
before the leg existed makes no claim about it.

| State | Reached by | The runtime |
| --- | --- | --- |
| refused | failing any stage | leaves the binding in force unchanged |
| **provisional** | passing every stage with any zone missing either leg | retains it apart, reports it, connects nothing, commands nothing |
| **in force** | passing every stage with both legs proven for every zone | connects and commands the declared actuator |

A zone is in force only when its circuit proof is not `undemonstrated` **and**
its control proof is `commanded_and_observed` on a `local_gpio` actuator. One
zone short of that leaves the whole document provisional. A `firmware_channel`
zone is always provisional: proving a control leg through the authenticated
command path has no design yet.

**A circuit leg records the sensor's response.** Every observation of a
circuit leg proven by `actuate_and_observe` or `pre_energisation` carries
`sensor_before` and `sensor_after`, and their change exceeds the sensor's
`noise_floor`; otherwise the binding is refused at `proof_consistency` as
`proof_contradiction`. A control-path observation need not carry readings,
and where it carries both they are held to the same rule. For a sensor whose
`direction` is `positive_is_load_draw` the change must also move with the
load: down when the load leaves, up when it arrives. For any other
`direction` only its size is judged. The readings never decide whether load
was present; the instrument's `load_present_before` and `load_present_after`
do. The runtime cannot check that the readings are the bound sensor's, or,
under `pre_energisation`, the controlled test load's, nor that `noise_floor`
is right: those are the installer's attestation. A binding a v2 runtime
accepted with a circuit leg that recorded no readings stays in force; a
revision of it must record them.

`active_high` is an assertion until the control leg proves it, and getting it
wrong inverts every later command — an instruction to release the coil
energises it. So the startup coil command is not exempt: a provisional binding
leaves the output untouched.

**An untouched output is not a safe circuit.** The runtime drives nothing, so
the output stays as the platform left it (after a killed process it may still
be driving), and the circuit may be `closed`. Health reports such a zone
`unavailable`, never protected.

**A revision invalidates the proof leg by leg.** A revision changing any field
of a zone's sensor, its actuator identity or its mapping requires every leg it
claims to be performed after the same leg's retained time, whichever field
changed. A leg it does not claim — a circuit leg recorded `undemonstrated`, a
control leg `undemonstrated` or absent — is held to no time and leaves the zone
provisional. A change to `zone_id` or `rated_capacity` alone carries the proof,
unless the new name is another retained zone's. The sensor is part of what a proof establishes:
carried onto another sensor, the proof asserts an association nobody observed. A changed `gpio_pin`
or `active_high` does not inherit the control proof taken against the old one:
that measurement recorded which level drove which coil state on the wiring this
revision replaces. The retained record therefore keeps both timestamps, and a
retained document that carried no control leg has none, so a revision's control
leg is fresh by construction.

**A revision needing fresh legs on an actuator the binding in force still binds
cannot yet be proven.** The binding in force keeps that actuator until the
revision is in force, and the proof operation refuses an actuator it binds, so
such a revision would stay provisional while the old binding goes on driving
the relay under the polarity it recorded. A producer refuses to capture one;
taking a zone out of operation to prove it is not yet specified.

A retained binding whose legs are not both proven is migrated into the
provisional record and the in-force row is retired, so the device keeps a
per-zone unavailable report and the document the proof operation will act on.
The provisional slot holds one record: where one is already held it is kept,
because it was verified under the current rules with both legs assessed, and the
retired in-force row remains available for audit either way. Held means any
readable record, including one for another device — that record is reported and
never adopted, but it is not destroyed at the moment its provenance is in
question.

A provisional binding is retained in its own table and never enters the
freshness chain: `binding_seq` and `supersedes` describe the succession of
documents that were in force. Proving the leg produces a **new signed
document**, and that document, not the provisional record, is what comes into
force.

Commissioning therefore precedes hardening. A hardened start refuses declared
hardware with no binding in force, and a provisional binding is not in force,
so the proof runs during installation in development posture and the
deployment is promoted afterwards.

## Actuation through the binding

A local GPIO relay is connected only under a zone **in force** that names its
pin, with that zone's `active_high`. At startup the coil is commanded
`de_energised` through that polarity — commanded, not assumed, so the level on
the wire is the one the commissioning observed for a released coil. The
runtime's relay actions resolve through the zone's mapping at the moment of
actuation: `trip_relay` and `close_gas_valve` command `open_protected_circuit`,
`release_relay` commands `close_protected_circuit`, and the mapping decides
whether that energises or releases the coil. A declared pin with no zone in force is
never driven and its relay actions are not registered. Every logged
physical action records the `binding_seq` in force (`action_log.binding_seq`),
and health reports the actuator's coil state and last command under
`commissioning.actuator`.

## What this release does and does not do

- Verifies, retains and reports the binding; refuses `active_high` from the
  provisioning document; drives the relay only through the binding.
- Does **not** yet arm a zone, activate a safety profile, latch a trip, or
  migrate the packaged Tier D triggers to profile outcomes. Those land with
  the safety registry. What the circuit does when the coil loses power is what
  commissioning observed; what the output does on process loss, kernel
  failure or a reset is a property of the platform. Neither is a property of this software.
- Offers the commissioning proof operation that closes the control leg. It is
  runtime-owned code that a local tool invokes and does not perform: a tool
  that built the actuator and drove the pin would prove what the tool did
  rather than what `commanded_and_observed` attests.
- Does **not** yet carry the producer half. `ori-cli` assembles the new signed
  document from the exported observations, and until it does, a proven control
  leg has to be signed by hand from `commissioning proof-export`.
- Does **not** yet keep its binding policy across releases, as
  `commissioned-safety-binding/v3` (*Kept Policy*) requires: the policy is
  built in, and nothing yet refuses activating a release whose policy is older
  (`release_policy_rollback`) or that predates the contract
  (`release_predates_contract`). It is delivered by adopting
  runtime-release-bundle/v3 (#1248), and no release ships binding v3 until
  #1248 lands. At S1 an older release accepts the same
  Ed25519-only signatures, so this is unexercised until a release requires
  ML-DSA-65.
- Holds the firmware-profile verifier (`verify_firmware_profile_bytes`, with
  the 12,288-byte bound checked before parsing) to the corpus, but has no
  production caller for it: the runtime verifies no profile.

## The commissioning proof operation

The control leg cannot be proven without moving the coil once through the path
under test, and that command necessarily acts on a polarity that is still an
assertion. The contract calls this a bounded commissioning hazard, and the
runtime constrains it accordingly.

`commissioning prove-command` issues exactly one coil command against one
provisional zone. It refuses first, by name: no provisional binding, a zone
already in force, hardened posture, a zone that is not `local_gpio`, an
outcome outside the vocabulary, or no GPIO backend. There is no degraded path
— a simulated command proves nothing, so the operation drives the declared pin
or it refuses.

Consent is taken interactively from `/dev/tty`, which the operation opens
itself. Before each command it states the binding hash, the zone, the pin and
its asserted polarity, the outcome, the coil state expected, the level to be
driven, the circuit state on loss of coil power, and that a process killed
outright may leave the output commanded. One authorisation
permits one command. It cannot be given by a pipe, a flag, an environment
variable or a cached token, and it is recorded in the same row as the actuation
it permitted.

**A terminal does not prove presence.** Interactive consent establishes that an
operator attested to this command, not that anyone is standing at the panel.
Physical presence is a requirement of the commissioning procedure, and the
runtime does not report it as something it verified.

The pin is held for the command and no longer. Taking a GPIO line as an output
drives it -- there is no high-impedance output, and gpiozero's `initial_value=None`
only declines to choose a state, leaving whatever the register holds, which on an
active-low stage is *energised*. Measured on a Pi 4 with gpiozero 2.0.1 at
`active_high=False`: `None` drives the line low, `False` drives it high. The pin is
therefore taken at the *requested* coil state, which makes the acquisition itself
the single consented command -- taking it at de-energised and then commanding the
outcome would issue two physical acts for one authorisation, briefly commanding
the zone's de-energised terminal state -- whatever commissioning recorded that
to be -- rather than the outcome the operator authorised. Nothing follows the acquisition, and
the consent prompt says so before the operator authorises. Ordinary runtime
startup keeps its explicit de-energised command, which is a different guarantee.
It is released to an undriven input on every exit **where the operation's own
code runs**: success, refusal, driver error, cancellation, and a terminating
signal, which is turned into a cancellation so the release still runs. A process
killed outright runs none of it — see below. A release that fails is told to the
operator as failed, the result carries `line_released: false`, and the audit row
carries `release_failed`: the output may still be commanded. The pin is never parked in a
chosen state on the way out, because choosing one derives it from `active_high`.
### Controller loss is not one condition: what this bench measured

Observed on the bench Pi 4 (2026-09-01), board on its own supply so that
removing the Pi's power left it running. The full record — platform, wiring,
method, raw outputs and the limits of what it establishes — is
[docs/evidence/2026-09-01-pi4-gpio-controller-loss.md](evidence/2026-09-01-pi4-gpio-controller-loss.md):

| Mode | Coil | GPIO pad |
|---|---|---|
| Loss of the Pi's power (relay board powered separately) | **de-energises** | unpowered, cannot drive |
| Process killed outright (`SIGKILL`) | **stays energised** | still an output, still driving |

An orderly exit releases the line; `pinctrl` then reports it an input. After a
`SIGKILL` the same pin reported `op -- pn | hi` at 0.2 s and again at 2 s, with
the process confirmed dead and nothing holding the chip. The kernel did not
reset the pad.

**No release written in software can cover that mode**, because releasing a line
requires code to run and `SIGKILL` is defined by code not running. The same
logic covers an OOM kill and a kernel panic, though only the process-kill case
was induced here: kernel failure was not tested, and the reset row covers one
reset class (`sysrq-b`), not a genuine watchdog expiry.

A zone whose hazardous state is the energised one therefore needs a hardware
fail-safe that removes coil power when the controller stops — **and removing
coil power is only a fail-safe where commissioning has established that the
resulting terminal state is acceptable.** On a zone whose de-energised state is
the hazardous one, the same mechanism creates the hazard it exists to prevent.
The site-specific safety design decides, not the coil terminology; the
remaining option is accepting that a controller that fails may leave the coil
where it was commanded.

This is why a binding's `de_energised_terminal_state` describes what the circuit
does when the **coil loses power**, and not what it does when the controller
dies.

Releasing the pin leaves the line undriven. That stands in for none of the
controller-loss conditions: the operation does not read back the
pull the platform leaves, and neither process death nor loss of power is
reproduced by a released line. Of loss of coil power, process loss, kernel
failure and controller reset, a binding states only the first, as
`de_energised_terminal_state`. What the others leave on the output is a
property of the platform, to be established once per platform and never at a
site. No contract for that qualification exists yet, so they are unqualified
and no outcome may be claimed for them. **Never kill the runtime, crash the kernel or reset the controller
at a site to observe one.** What the release does establish is that the
operation holds the output only for the command and the operator's observation
of it.

The ceremony commands run as their own process, started from a shell. Only
the runtime service loads the environment file, through `EnvironmentFile=`, so
a shell does not inherit the anchor and the commands verify against nothing:
the delivery is refused `unknown_signer` at `key_selection`, which is the
contract's verdict when no key can be selected.

Pass the anchor to the command, and pass nothing else:

```bash
anchor=$(sudo sed -n 's/^ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64=//p' \
  /etc/ori/runtime.env | tr -d "\"'")
ORI_COMMISSIONING_ANCHOR_PUBLIC_KEY_B64="$anchor" \
  ori commissioning deliver --path /etc/ori/ori.yaml --binding ./binding.json
```

**Do not source that file.** It is the delivery channel for
`GATEWAY_SHARED_SECRET`, `ORI_CUSTODY_SECRET`, `ORI_EVIDENCE_DEVICE_SECRET`,
the remote-command secrets and the telemetry API key. `set -a; . file` would
export every one of them into the interactive shell and each child it starts,
to obtain a value that is a public key. It also reads the file as shell rather
than as a systemd environment file, which is a different grammar: systemd
performs no expansion, so a value containing `$` or a backtick means one thing
to the service and another to the shell.

For a user install the file is `~/.config/ori/runtime.env`, read without
`sudo`. A file the installer wrote or added the secret to is readable by its
owner only; one it did not write keeps the mode you gave it.

`commissioning deliver` stages the verified document beside `ori.yaml`; the
provisional record appears when the runtime next starts. A different document
already staged is replaced only with `--force`, except the binding in force
itself, which a verified revision replaces without it. One delivery is
admitted at a time; another arriving meanwhile is refused
`delivery_in_progress`. The lock is taken on the configuration directory, which
must be on a local filesystem; where it cannot be taken, the delivery is
refused `delivery_lock_unavailable`. So a freshly delivered
binding needs one runtime start before `commissioning prove-command` can see it,
and until then the operation answers `no_provisional_binding`.

`commissioning proof-export` returns what was recorded, and is read-only: it
accepts no observation, no consent, no pin value and no claimed outcome.

`commissioning binding-export` returns the signed envelope of the binding in
force, for a revision to start from. It is read-only, rebuilds the envelope
from the canonical bytes and signature the store retained, refuses when those
do not reproduce the recorded hash, never exports a provisional binding, and
answers `no_binding_in_force` on a device that holds none.
Completion is a new signed document carrying both legs; the provisional record
is never promoted in place.

## Producing a binding

`ori-cli` will capture, prove and sign bindings. Until it does, a binding for
a bench can be signed with the test tooling in `tests/commissioning/signing.py`
under a bench-only key whose public half is the configured anchor — never a
provisioning key, and never a key that signs anything else. Its circuit leg must
record the bound sensor's readings on every observation.
