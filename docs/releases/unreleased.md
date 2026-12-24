# Ori Runtime — Unreleased

Changes merged to `main` after `v2.5.2` are collected here until the next
release is cut.

## Added

- **A system install records the operator identity.** `--operator-uid <user id>`
  on `ori install` and `ori-install-linux install` writes `operator-uid` at the
  install root, so the runtime admits that user, besides root, to its operator
  socket, where an uncertain Tier C dispatch is reconciled. It opens no access
  to `/opt/ori`, so a non-root operator still cannot run the bridge installed
  there. The value is only ever the one given: an invalid
  one refuses the install before anything is changed, a run without it leaves
  the file as it is, a rollback restores the earlier file, and uninstall removes
  it. `ori doctor` reports `operator.identity` as `installed`, `missing` or
  `invalid`, never the user ID; only `invalid` is a warning.
- **Declined Tier C proposals are attested.** A proposal that closes as
  `proposal_expired`, `proposal_aborted_restart`, or, on a turned-down `yes`,
  `approval_binding_changed` or `proposal_blocked_uncertain_outcome`, is
  signed into the evidence chain as a `TIER_C_DECLINED` row (evidence/v3,
  *Declined Tier C proposals*) once its safe-default intent is marked executed
  or failed. The row's `event_id` derives from
  `{device_id}:tier_c_declined:{proposal_id}`, its `emitted_at_ms` is when the
  decision was recorded, and it carries exactly the contract's field set. A
  `yes` turned down as `approval_binding_changed` or
  `proposal_blocked_uncertain_outcome` now records the credential, identity
  epoch, registry revision and channel its admission used, or that an offline
  token carried it, which the row's `replied_by` names. A row is written
  `at_emission` by the process that committed the decision and
  `reconciled_late` by a later one: when a start resumes a safe default an
  earlier process left pending, or for a settled proposal with no row, which
  the evidence start stage reads, bounded, and signs in a tracked background
  task, so no signer holds the start. A proposal already attested is never
  signed again, and the safe default is never rerun for its row. A signing or
  store failure is logged and changes neither the decision nor the safe
  default. Approver identity recovery now closes each open, unapproved
  proposal as `proposal_aborted_restart` (reason `identity_recovery`), not
  `approval_binding_changed`: no reply ended it, so its row carries none. A
  proposal that closed before its runtime recorded the reply of record its
  decision requires has no row: so far every `rejected` one, since a `no`
  records no admitted credential until ori-runtime #1193. Refs ori-runtime
  #1205.
- **Tier C replies read from the GSM modem.** While `actions.sms.gsm.receive`
  is true, the runtime reads SMS from its own modem as an authenticated `sms`
  ingress (tier-c-approvers/v2, ori-specs #770): a sender that is not an
  international E.164 address is refused at the ingress and never normalised,
  concatenated parts are judged once every part is read, a body that is not
  GSM 7-bit default alphabet or UCS-2 is refused, and expiry is judged when
  the message is read. `ORI-ENROL-V1` and `ORI-POSSESS-V1` texts go to the
  approver registry; any other text meets the webhook's allowlist, size and
  rate checks. Each stored reply records the ingress that received it, fixed
  when it is written. While it
  is true, Tier C asks and `ORI-POSSESS-V1` texts sent by SMS go from the
  modem only, never over IP, and one the modem cannot send is sent no other
  way. Each ingress has its own per-sender and shared approval rate, so
  webhook traffic never spends the modem's rate. The first poll lists every
  message the SIM holds (`AT+CMGL=4`) and deletes each, including any stored before receive
  was turned on. Limits, each failing closed (it approves and enrols nothing,
  and the approver sends it again): a message is deleted from the modem
  before it is judged, so it is lost when the runtime stops before storing
  it, when its store write raises, when an allowlist, size or rate check
  refuses it, or when it is read at startup before the approver registry is
  prepared; a part held for its other parts is lost when the runtime stops.
  At most 32 incomplete messages are held, at most 4 from one sender, so
  texts from enough other numbers can still push an approver's
  half-received multi-part reply out; a part whose sequence is already held,
  as a carrier re-delivery makes, drops its whole message. Sends and reads
  share one serial session, so a GSM send, a Tier D failure notice on `gsm`
  transport included, can wait for a read in progress: normally under a
  second, at most about 30 s plus the command timeouts; Tier D actuation
  never waits on it. A send the webhook causes, such as a remote command's
  rejection feedback on `gsm` transport, holds the same session, so webhook
  traffic can delay a modem read; the message waits on the SIM and is judged
  when read, so a reply can arrive after its proposal expired. A stop can
  wait for a read in progress, up to the same bound. Host-tested; not yet run on a modem. Closes #1345.

- **The Linux installer generates the evidence device secret.** `evidence.enabled`
  needs the secret named by `evidence.device_secret_env`, and nothing created
  it. `ori-install-linux install` now writes a random one into the service
  environment file, owner-only and atomically, when that file holds no
  non-empty value, no sealed evidence key exists, the unit has no drop-in, and
  the name is not one the runtime reads for anything else. It never replaces a
  secret, never fails an install over one (except when the directory cannot be
  synced after writing it), and never prints the value: the result reports
  `generated` or `not_generated: <reason>`. `scripts/install-pi.sh` and
  `scripts/install-phone.sh` do not generate it. Refs ori-runtime #1359.

- **lan-app-api/v2's reply pre-admission, not yet reachable.** A relayed
  Tier C reply is decided by the contract's twelve steps, in order: its form,
  its signature set under the kept policy, the active credential holding the
  forwarded Ed25519 key, each component under that credential's key set, then
  site and device, identity epoch, proposal, snapshot digest and cutoff. The
  v1 approver registry is read as tier-c-approvers/v2 carries it over, so
  every key set is Ed25519 alone and an ML-DSA-65 component is
  `unknown_signer`. The release declares `lan_tier_c_reply` at S1, so the
  installer keeps it.
  Every case of the vendored reply corpus is decided at its step. Nothing
  delivers a reply to it yet: the MQTT relay and its admission come next.
  Refs ori-runtime #1242.
- **The LAN Tier C reply relay.** A LAN app's signed reply, relayed by the
  gateway on `ori/{device_id}/lan/reply` (gateway-api/v2), is recorded only
  when it passes that pre-admission in the recording transaction, and the
  broker is acknowledged only once it is recorded. The proposal's waiting
  workflow hears it beside `sms` replies; admission decides a `yes` again from
  its recorded bytes inside its own transaction, and a `no` rejects the
  proposal. Each answerable proposal is published as `lan_proposal` and
  withdrawn once decided or expired. The relay runs only with the
  runtime-gateway HMAC secret configured. Refs ori-runtime #1242.
- **The LAN disclosure check.** Before a gateway shows a LAN app any
  proposal, it asks the runtime on `ori/{device_id}/lan/disclosure/request`
  which of its projected proposals that app's key may see (gateway-api/v2).
  The runtime answers only a verified request, allowing an ID only for an
  active LAN credential enrolled within that proposal's cutoff while the
  proposal is open; anything unverified is dropped unanswered, so nothing is
  disclosed. With this a LAN app can see and answer a Tier C proposal.
  lan-app-api's admission corpus is vendored for its runtime-side cases.
  Closes ori-runtime #1242.
- **How long a sensor has read its noise floor.** Each runtime-health/v4
  `sensors[]` row carries `near_floor` (`unbound`, `no_reading`,
  `above_floor`, `at_or_below_floor`) and `near_floor_ms`: how long the
  sensor's accepted readings have stayed at or below the `noise_floor` its
  zone in the binding in force declares, on the monotonic clock. A reading
  above the floor, a gap past the silence bound, a restart or a change of
  binding ends the run, and a refused window ends it only through its gap.
  A clamp off its conductor reads like an idle circuit, so this reports how
  long the two cannot be told apart and asserts no fault; it decides no
  condition and never changes `status`. Refs ori-runtime #633.
- **Telemetry export resumes at a newer device policy.** Under
  runtime-telemetry/v4, a terminal refusal's suspension also ends when the
  runtime accepts and applies a device policy whose `policy_version` is
  strictly higher than the one in force when the refusal was recorded, or
  any policy when none was; a refused fetch or an equal version ends
  nothing. A device ori-cloud resumes without rotating its key therefore
  exports again at its next policy refresh, without a restart. A device
  still suspended upstream costs one refused request per newer policy.
  Telemetry only: no action authority changes.
- **Alert-delivery report losses are in health.** Health carries
  runtime-health/v4's `alert_reports` block: `report_key_loaded` and the
  counts of what could not be reported (unreported attempts, observations and
  withholdings, full-queue drops by notice kind, class-name overflow, terminal
  gateway refusals). No count changes `status`.
- **Alert-delivery reports reach the gateway, and a receiver can enrol the
  report key.** The runtime starts the alert-delivery/v1 publisher whenever
  gateway authentication, evidence and the durable signing clock are on: each
  signed report goes out on `ori/{device_id}/runtime/alert-delivery` until the
  gateway's authenticated `queued` acknowledgement retires it. The operator
  socket serves operator-socket/v3's `report_key_enrolment_proof` to root and
  the installed operator: given only the receiver's nonce, it returns the
  challenge, the report key and the signature a receiver checks before it
  enrols the key. A nonce outside its form is refused before anything is
  signed. There is no CLI command for it yet. Closes ori-runtime #1241,
  #1245.
- **Operator notices reach the site's Ori application through the gateway
  (app-notice/v1).** While the verified DevicePolicy's `app_notices` is
  `true`, each operator notice is also handed to the site gateway on
  `ori/{device_id}/runtime/app-notice`, as one record signed by the report key,
  in a gateway envelope. It is published again, in a new envelope around the
  same record, only after 60 s without an acknowledgement is recorded `unconfirmed`:
  with back-off from 60 s to 15 minutes, across restarts, until the gateway's
  authenticated acknowledgement ends it or 24 hours after the notice was
  raised. Off is the default: no policy, a missing member or any value but
  `true` publishes nothing; a lapsed policy keeps the value it was verified
  with. A notice a monthly cap or a missing recipient withholds elsewhere is
  still raised here; one its alert class withholds is not. SMS, WhatsApp and
  Tier D never wait on this channel or read its outcome. The record's text
  is written by the runtime from the trigger and its reading, never copied from
  a model's, a hook's or a device's message, so it can say less than the SMS. A
  text that holds an international phone number, or a secret, contact,
  network address or approver's number the runtime holds, is replaced by a fixed sentence. The
  state database gains `app_notices` and `record_store_epoch`. Outcomes on
  `app` stay in the store and are never reported, so they take no place in
  the alert-delivery report queue: reports are signed at `v` 3
  (alert-delivery/v3), which names `app`, only once the gateway floor is a
  release that takes it, and `v1.0.0` does not. Refs ori-runtime #1363.
- **firmware-commands/v3 at step S1.** A device whose accepted manifest
  declares `runtime_key_domains: "firmware-commands/v3"` is signed commands
  and liveness as signature sets, and its provisioning approval at `"v":2`
  naming `runtime_public_keys` `{"ed25519":…}`, each with one Ed25519
  component over signature-suite/v1's signing input in the v3 domains. A
  device that declares `firmware-commands/v2` keeps v2's forms, and an
  undeclared device is still signed nothing. No ML-DSA key is held or
  published and no ML-DSA component is signed: that is step S2, a later
  release. A v3 message over 12,288 bytes is refused before signing.
  Host-tested; no device firmware declares v3 yet.
- **firmware-telemetry/v2: the five signature-set verdicts.** A `v` 2
  `command_rejected` fault may carry `malformed_signature_set`,
  `unknown_algorithm`, `algorithm_not_accepted`,
  `missing_required_component` or `unknown_signer`; each is refused at
  `v` 1. A manifest declaring `firmware-commands/v3` is accepted. The
  vendored fault and manifest corpora are re-pinned to ori-specs
  `916550dfc1a7a1c4528a16b469573b70a53a58b0`, and
  `firmware-commands/signature-set-vectors-v3.json` is vendored there.

- **The configuration set's record and its transitions
  (runtime-config-orchestration/v1).** `ori/config_set/` holds the latch, the
  accepted provisioning generation with its `config` member digest, and the
  positions of the accepted, pending and withdrawn bindings. The record lives
  where the running release is installed (`<root>/data/config-set/`), or per
  account under `${XDG_STATE_HOME:-~/.local/state}/ori/config-set/` when the
  runtime is not a managed install, and never where `--config` points. The
  start step decides the presented document over it:
  - as retained when its `config` member is the accepted one's, so a rotated
    signer no longer refuses it;
  - as an arrival otherwise, under freshness (`stale`, `generation_reused`)
    and the latch (`legacy_refused`). The first v2 document withdraws the
    binding held and applies a pending one at its generation.

  A corrupt record, a missing one on an occupied installation, or a record
  bound to another device refuses the start in every posture, and so does a
  refused presented document. The record is committed only for a document
  accepted whole, `Config.load` and its posture rules included, so a
  production document must carry a verified signature; a retained document's
  envelope is not re-verified, so its signer is not reported. The runtime's
  start step is the record's only writer. All 56 set-transitions cases pass through it, the corpus vendored at
  ori-specs f37de4f. The runtime's start calls it first, in every posture, before the state store or the
  evidence key is created, and starts on the configuration it decided. A
  managed installation is occupied by anything in `data/` besides `ori.yaml`,
  a delivered `commissioning/binding.json` and the record directory; an
  unmanaged run by the state store or the evidence key beside its document.
  The start's host checks run before the record is committed. An unmanaged run keeps one record per
  account under `XDG_STATE_HOME`, so two development configurations for
  different devices on one account need an `XDG_STATE_HOME` each.
  The commissioning stage decides a presented binding against the record,
  writing its body to the store and then its position to the record, and the
  binding in force drives the relay only when the record accepts that same
  binding at the accepted generation; otherwise it is withheld with a
  `composition` diagnostic (`not_accepted`, `withdrawn`, `inventory_mismatch`).
  With declared actuating hardware a hardened start then refuses and a
  development start continues degraded; neither establishes physical
  protection. Over an unlatched record, the store's binding in force presented
  again is recorded, so a device commissioned before the record existed is
  recorded at its next start. Under the latch, store presence never
  establishes an accepted position: that binding, unless the record names it,
  is refused as `stale`. Two cases stay unlicensed and require a separately
  defined recovery procedure: a crash between the store write and the record
  commit of any binding accepted under the latch, and a lost store beside an
  intact record whose accepted binding names a predecessor.
  `ori commissioning deliver` decides as the next start does, the presented
  document and then the binding, under its lock (`stale` and
  `inventory_behind` refused, `inventory_ahead` staged `pending`, the binding
  in force reported `in_force` only when the record licenses it; a corrupt
  record or a refused document is `config_record_refused`).
  `ori-config-install` decides the generated document over the record under
  the same lock before replacing the destination, without the start's
  anchor-set and host checks. The Linux installer creates `data/config-set/`
  for the service account and refuses a corrupt record or an occupied
  installation with no record before writing `ori.yaml`; it does not judge the
  document it writes against the record. Running as root, the lock accepts a
  record directory owned by the installation's service account and no other,
  and refuses on a system installation whose `ori-runtime` account does not
  exist. None of them writes the record. Format:
  `docs/CONFIG_SET_RECORD.md`. Refs ori-runtime #332.

- **An orphaned Tier D trip resumes only through adoption
  (safety-profile/v2).** A pair latched under one commissioned binding and
  loaded under another is orphaned: the retry loop makes no attempt for it,
  reset is refused with `orphaned`, a reading, hazardous or not, moves
  nothing, local retirement actuates nothing, and health reports the latched
  trip, `binding_mismatch` and no accepted open under the binding in force.
  At start, before any retry, the registry adopts the binding in force only
  when the zone is in it, the zone's retained record in the binding the pair
  is held under has the same actuator kind, every identity field and the
  whole commissioned mapping, and the profile still activates there. The
  adoption is a journal entry naming the trip's binding, its attempt id where
  it has one, and the binding adopted; until it commits the pair stays
  orphaned, so a crash during adoption actuates nothing. After it, each retry
  is a fresh open under the adopted binding, reset needs a reading taken
  after the adoption, and an open accepted under the earlier binding is never
  re-issued nor reported as accepted under the new one. Trip records now name
  the binding they were written under, which closes the case of a trip whose
  intent append failed being retried under a revised binding. The
  `safety_trip_journal` table gains a nullable `trip_binding_seq` column at
  the first start. All 20 cases of `orphan-adoption-v2.json`, vendored at
  ori-specs a34c613, pass through the trip-state machine and the registry;
  `lower-bound-v2.json` is not vendored until the lower-bound kind is
  implemented. A restart loads durable trip state before it touches any
  line: a closed-terminal zone with a latched trip, active or orphaned, has
  its line left untaken, so software never asserts the close that taking it
  de-energised would, and no zone with a latched trip gets the plain startup
  command. The runtime drives nothing on an untaken line, which keeps whatever
  the platform left there, so on a closed-terminal zone a latched trip is not
  guaranteed to be held open across a restart, and its safety case rests on
  mechanical latching or an interlock, as the commissioned mapping states.
  `binding_mismatch` reports a pair held
  under another binding or whose zone left the binding in force, not an
  orphan whose profile alone stopped activating. This is safety-profile/v1
  and, of v2, orphans and adoption only. Not yet implemented from v2: the
  `no_evaluation_authority` reset refusal (#1415), a durable `retired_orphan`
  record (#1416), the qualification exception (#1417), the battery cutoff
  migration (#1418) and `lower_bound` (#773). No production path calls reset
  or orphan retirement yet, and a retirement is held in memory only, so after
  a restart a retired orphan is an unretired one and can be adopted (#1416).
  Closes ori-runtime #819.

## Reasoning grants no authority (reasoning-authority/v1)

- **A trigger's `escalate_to` is a request.** The runtime selects the highest
  reasoning tier that exists at or below it; it never escalates past it. The
  deterministic escalation signals (missing baseline, history query failure,
  calibrated-range breach, related-sensor conflict) are removed, and
  `reasoning.escalation_threshold` is read by nothing. An omitted request and an
  unmatched call request the local model. A failed gateway falls back to the
  local model when one exists.
- **Model output is text.** `ReasoningResult` (events/v2) drops `confidence`,
  `action_tier` and `proposed_action` and carries `reasoning_source`. Local,
  gateway and `post_reasoning` hook results are normalised at receipt.
- **Unmatched reasoning acts only at Tier A.** An unmatched call may act on an
  action its skill declares at Tier A; any other reported action is not acted on
  and is no longer replaced by `log_to_dashboard`.
- **Approval requests.** Tier C SMS and WhatsApp approval requests label model
  text as local or gateway model output and no longer show a confidence. The
  plan's safe default and timeout are the matched trigger's; the timeout is
  clamped to the release bounds.
- **Gateway export (gateway-api/v2).** `reasoning_log` items lose `confidence`,
  `proposed_action` and `action_tier` and gain `reasoning_source`; the
  `action_tier` export filter is removed. `tier_c_decision_log` items lose
  `confidence`.
- **Store.** `reasoning_log` gains `reasoning_source`, filled for existing rows
  from the tier that wrote them. An existing gateway row becomes
  `gateway_model`; a development deployment that accepted unsigned gateway
  answers before this release may hold such rows that no authenticated
  response backs, since no row recorded whether its answer was authenticated.
  Staging and production never accepted unsigned answers. `tier_c_decision_log` gains
  `requested_approval_timeout_seconds`. Older columns stay for rollback and are
  written neutral.
- **Gateway prompt.** A gateway request carries the runtime's fixed prompt and
  context, never a package's prompt template or anything a hook changed: hooks
  see copies of the event and the skill configuration.
- **Tiers the deployment enables.** `reasoning.default_tier: rule` builds and
  runs no local model, whatever model is configured. Gateway reasoning needs
  `gateway.auth.enabled`: an unauthenticated response is no gateway answer, so
  a development deployment without gateway auth has no gateway tier.

## Changed

- **An unchanged zone's proof legs are held to the retained times.** Under
  commissioned-safety-binding/v3 *Change Lifecycle* (ori-specs #886), a
  revision whose zone changes nothing against a retained zone it matches, or
  only renames itself, is refused as `stale_proof` when it claims a leg dated
  before that zone's retained leg; a leg at the retained time is accepted, and
  a leg with nothing retained, absent or recorded `undemonstrated`, is held to no
  time. A binding v2 accepted can be
  refused here: v2's `name_taken_by_unchanged_hardware_fresh_against_that_zone`
  is. The added-zone corpus (`added-zone-vectors-v3.json`) and safety-profile/v2's
  orphan-adoption corpus, now with a trip held under a binding withheld as
  behind the inventory, are vendored at ori-specs 38a50e3 and run here. A
  firmware manifest declaring `device_key_domains` (firmware-telemetry/v3) is
  still refused as an unknown member (#1427).
- **A Tier C safe default's notice is mandatory unless the proposal was
  rejected.** Under alert-delivery/v3 *Notices* (ori-specs #889), the notice a
  Tier C proposal's safe default sends is stored `protection_degraded`, so no
  preference or cap withholds it and runtime health counts it: on expiry, a
  restart or stop abort, a changed binding, an unresolved outcome, a refusal
  before any proposal row exists (the device policy's suppression of the act
  among them), and in the host-state workflow a timeout or a reply refused
  before admission. Only a proposal whose stored decision state is `rejected`,
  or a host-state ask the operator answered no, keeps an `optional` notice; a
  state that cannot be read is treated as not rejected. A Tier B ask's safe
  default keeps an `optional` notice.
- **Event intake is bounded below Tier D, and Tier D still runs on every
  reading.** Tier D discovery, its attempt and its incident's notices run for
  each reading as before. The rest of a reading's work (hooks, history reads,
  in-flight holds, remainders and cooldown) runs one event at a time per
  configured sensor, until that work has settled or its operator was asked
  (a refused ask keeps the lane), with one event waiting; a newer reading
  replaces the waiting one, which has started nothing below Tier D, a reading
  older than one its lane has taken in is superseded, and both are counted. Each enrolled firmware channel has its own
  lane, named by the firmware ingest when it verifies a reading; other sensor
  ids outside the configuration share one lane. Under overload, a Tier A to C trigger that would match only a
  replaced reading does not fire, and its hooks do not run. A waiting event is
  discarded and counted at shutdown, and `drain` has one deadline. Readings
  that join an unresolved holder write one contributor row per trigger, not
  one per reading, and each joining event still forecloses while open. The
  health socket reports the counts per sensor in runtime-health/v5's
  `event_intake` block: `superseded` since the process started, and
  `waiting_ms` for a reading now waiting. The block is local only, decides no
  condition and never reaches a gateway. Refs ori-runtime #661.
- **Health names three more conditions.** `degradation_reasons` now names
  `firmware_signing_domains_undeclared` for a firmware device whose manifest
  does not declare the signing domains and, for the firmware liveness and
  alert outbox blocks, `subsystem_starting` while one is still starting and
  `subsystem_state_unknown_critical` when one cannot be read. The heartbeat
  carries the first two. It withholds the third, which is critical, because it
  still publishes a local `critical` as `degraded` and a gateway refuses a
  token more severe than the heartbeat's status. Severities are unchanged.
  Refs ori-runtime #955.

- **A phone approval reply needs its ask's reply code** (tier-c-approval/v2,
  tier-c-approvers/v2). Each phone ask, Tier B or Tier C, carries an
  8-character code, the same on every resend, and a phone reply decides only
  as `YES-<code>` or `NO-<code>`. A bare `YES`/`NO`, or one naming the
  proposal ID, is refused before admission, whatever
  `actions.approval_require_scoped_replies` says; the console still answers
  with the proposal ID. A phone decision records `operator_response` as null,
  and the code reaches no log, export, evidence or health surface. A Tier C
  ask goes by SMS only, never failing over to another channel. The
  authenticated SMS ingresses are the modem and a webhook that signs every
  request with a mandatory nonce. **A `token_only` webhook, the default, no
  longer stores any approval reply, Tier B included,** so it answers no phone
  ask. `ORI-ENROL-V1` authorizes nothing on any route. A possession reply
  through a signing, nonce-checked webhook still enrols an `sms` approver.
  A refused phone reply leaves the ask listening from when it began, so a
  coded reply that lands just after it is heard; WhatsApp passes over a reply
  naming no code. `WhatsAppAction.send_approval_request`, which no runtime
  path called and which asked for `YES-<proposal_id>`, is removed.
  tier-c-approvers/v2's webhook corpus is vendored at ori-specs 2b002db and
  driven through both ingresses. Refs ori-specs #758.

- **A Tier C `no` is admitted, and recorded, as an approval is**
  (tier-c-approvers/v2, Proposal cutoff and admission). A governed
  proposal's `no` passes the same registry mapping and eligibility cutoff as
  a `yes`, in the transaction that closes the proposal `rejected`, and the
  row records the refusing credential, identity epoch, registry revision,
  channel and sender, so whose reply ended it survives a restart. A relayed
  LAN `no` is decided again from its recorded bytes. A `no` that fails the
  mapping or cutoff, from a credential revoked after the proposal opened
  among them, changes nothing, and the proposal runs to its expiry and safe
  default; so does the local console's `no`, which presents no registry key,
  and a `no` heard after the proposal's deadline. A `no` the store cannot
  commit ends nothing either. Host-state Tier C approvals keep their
  workflow. Closes #1193.

- **Every bundled trigger has a cooldown.** Nine bundled triggers declared
  `cooldown_seconds: 0`, so while their condition held every reading sent the
  same notices again and wrote another action-log row. They now wait 300 s
  (energy-anomaly-detector's `dangerous_overcurrent`, `voltage_overvoltage`
  and its three grid triggers; hvac-refrigerant-monitor's `gas_leak_detected`;
  battery-lifecycle-observer's `battery_emergency_cutoff`) or 900 s
  (`compressor_overload`, `solar_output_degraded`). A cooldown never holds a
  Tier D act: `gas_leak_detected` still attempts `close_gas_valve` on every
  reading and only its notices wait. The other Tier D triggers and the grid
  and compressor triggers carry notices only today, so their whole plan,
  dashboard row included, waits out the window; a second incident inside it
  is not notified. This supersedes v2.5.2's note that every bundled Tier D
  trigger declares a zero cooldown. Closes ori-runtime #1362.

- **A device policy's clock skew is capped at 300 s.** `device_policy.max_clock_skew_s`
  above 300 is refused at load, on both the provisioning document and the
  legacy `ori.yaml` path, as runtime-config/v2's schema now states
  (ori-specs #817). A wider window let an older signed policy pass the freshness check. The
  policy fetcher refuses a skew outside 1 to 300 on its own as well.
  The runtime-config vectors are re-vendored from ori-specs `2b794ec`.
  Refs ori-runtime #1317.

- **A device policy names its recipient and never goes back (device-policy/v4).**
  Every path that applies a policy decides it under v4: the direct fetch,
  `APPLY_POLICY` by reference and the stored policy at start. In order: its
  form (a v3 payload carrying `signature` is `malformed`), its signature set
  under signature-suite/v1 at step S1 against the commercial key set
  (`ORI_DEVICE_POLICY_PUBLIC_KEY_B64`, and
  `ORI_DEVICE_POLICY_ML_DSA_65_PUBLIC_KEY_B64` when set), its `site_id` and
  `device_id` against the configured `device.site_id` and `device.id`
  (`wrong_recipient`), its skew (not for a stored policy), then its
  `policy_version` against the version floor for that pair (`below_floor`, or
  `floor_unavailable` while the floor cannot be read or is corrupt). The floor
  is the highest version applied for the pair, kept in `device_policy_cache`;
  a policy is committed there before it is put in force, so a failed write
  leaves the policy in force and records `cache_write_failed`. Rows are never
  removed or re-keyed, so a stored policy that no longer verifies keeps its
  floor, across restarts and after moving to another pair and back. Every
  refusal keeps the policy in force and is recorded as a `policy_rejection`
  with its reason. The release carries `device_policy` among its signature
  policies. The device-policy/v4 vectors are vendored at ori-specs `3665c66`.
  Refs ori-runtime #1317.

- **A commissioned binding names each zone's sensor source.** Under
  commissioned-safety-binding/v3 a zone's `sensor` carries `source_sha256`,
  the digest of the declared sensor's protocol and protocol configuration as
  signed, before `${VAR}` expansion, with aliases resolved and defaults
  applied, a fallback taken from `actions.coap` as signed. A binding delivered
  or loaded is refused as `unknown_hardware` when a zone's digest is not its
  declared sensor's, and a revision that changes a source carries no proof leg.
  The binding already in force is not compared again: a sensor moved in
  `ori.yaml` keeps that binding's proof until a binding is next presented. The
  binding vectors are re-vendored at ori-specs e409c24.

- **The WhatsApp Tier C approval request states its expiry as the SMS does.**
  `tier_c_approval` now sends the template `ori_tier_c_approval_v3`, whose
  fifth variable is the window in whole minutes, rounded down, with the local
  time it ends (`Expires in 5 min, at 19:05.`), in place of v2's window in
  seconds. The variable's bound rises from 8 to 24 characters. Closes
  ori-runtime #1204.

- **The provisioning document is decided by authority (runtime-config/v2).**
  `Config.load` reads the anchor set from its fixed environment variables
  first and refuses the load, in every posture, on a refused key,
  `anchor_collision` or `shared_key`. A document carrying
  `schema: ori.runtime-config.v2` is then decided under
  runtime-config-signing/v2: the envelope's form, its signature set under
  this release's `runtime_config` policy (step S1, declared to the installer
  so it is kept), key selection across every anchor, every component, then
  authority, each refusal named (`wrong_authority`, `superseded_signer`,
  `unknown_signer`, `mixed_key_set`, `bad_signature`, ...). Its content is
  validated against the vendored closed schema before expansion, refused by
  verdict and full path (`foreign_field`, `forbidden_content`, `malformed`),
  and an expanded placeholder stays a string. A v2 document may carry
  scalars to 8,192 characters, so an ML-DSA-65 component reads, here and in
  the installer's identity reader. A document with no marker is a legacy
  document: verified under v1's envelope against the current provisioning
  anchor alone, then derived by the migration steps, each retired path and
  `skills[].config` dropped and logged. A legacy document that carried
  `device.rated_capacity_amps`, `actions.relay.active_high`,
  `gateway.tls.insecure*`, `evidence.authority_keys_path`,
  `evidence.checkpoint_interval_s` or `skills[].config` now loads with them
  dropped and reported, where the last four were refused; none was ever
  applied. The runtime's start enforces the one-way latch and
  `device.inventory_generation` freshness through the configuration record,
  and decides its accepted document as retained. Every other load decides the
  document as one that arrives: there a document signed by a key since demoted
  to previous is `superseded_signer`. A `skills[].digest` is checked for its
  form and not yet matched against a package. A refused anchor set is now refused by `Config.load`,
  so the commissioning bridge reports it as `config_validation_error` where it
  reported `anchor_error`. Refs ori-runtime #332.
  **Release hold:** no release ships this without:
  - the installer's migration step-3 obligations (ori-runtime #645):
    provisioning the anchor values into their fixed environment variables,
    and reporting the dropped paths at upgrade. The installer's `Accept`
    negotiation, which runtime-config-signing/v2 requires in the same
    release, is in this release: ori-runtime #1370.

- **The unreachable OS sandbox scaffolding is deleted.** `ori/skills/os_sandbox.py`
  (seccomp and Landlock) had no execution path: a community skill carrying
  `hooks.py` is refused entirely, and still is. The `os_sandbox` configuration
  section is still accepted and has no effect, so no deployed `ori.yaml` is
  refused. Community hook code does not execute. Closes ori-runtime #1312.
- **PRINCIPLES.md no longer describes an import sandbox.** Lens 6 says community
  hook code does not execute, and that first-party skills are trusted because
  they ship in the reviewed release. Closes ori-runtime #1314.
- **firmware-telemetry vectors are re-vendored at v3.** The vendored corpora
  are `firmware-telemetry/v3`'s fault and manifest vectors beside the v2
  controller-profile, envelope and reading-age corpora v3 reuses, pinned at
  ori-specs 282cc82; the runtime implements v3, where v2.5.2 implemented v2.
  Closes ori-runtime #1301.
- **The runtime accepts firmware refusal counts.** A device on
  `firmware-telemetry/v3` reports the command refusals a sender without the
  runtime key can cause as a `command_refusals_counted` fault at `v` 3, one per
  counted verdict per minute, instead of a fault each. The runtime records each
  count as fault evidence with its signed count and acts on none of them. It
  refuses a fault whose members are not its version's, whose version and code
  disagree, whose detail is not one of the ten counted verdicts, or whose count
  is not an integer from 1 to 2147483647. The runtime's evidence/v3 checker
  applies the refusal-count rejection rules 29 to 32. Vectors are re-vendored
  at ori-specs 1054715. Closes ori-runtime #1333.
- **Release bundles are signed and verified under
  `runtime-release-bundle/v3`, at step S1.** The detached envelope is
  `ori.runtime_release_bundle_signature.v2`: a `signature-suite/v1` signature
  set plus the signature policies the release operates under, for
  `runtime_release_bundle`, `commissioned_safety_binding`,
  `commissioned_firmware_profile` and `lan_tier_c_reply`. The pinned registry is
  `ori.runtime_release_keys.v2`, whose key set holds the same Ed25519 release
  key. The installer, the upgrade path and the bootstrap accept `ed25519` and
  `ml-dsa-87` and require `ed25519`. The installer keeps the declared policies
  at the install root before it switches releases and refuses a release, or an
  automatic rollback, below them (`release_policy_rollback`); a refused
  rollback leaves the failed release active and says so in the detail.
  The scope is settled before verification: `install-linux.sh` needs
  `-- --scope system`, `-- --scope user` or `-- --root` and stops before
  downloading without one, and `ori install` asks for the scope first.
  New failure codes: `release_policy_rollback`, `release_predates_contract`,
  `malformed_signature_set`, `unknown_algorithm`, `algorithm_not_accepted`,
  `missing_required_component`, `invalid_release_key_registry`,
  `shared_release_key`, `invalid_signature_policy`.

- **Commissioned safety bindings are verified under
  `commissioned-safety-binding/v3`, at step S1.** A binding is a signature
  set under `signature-suite/v1` in the v3 domain, naming its signer's
  `signing_keys`; every zone's `rated_capacity` carries `limiting_element`.
  `ed25519` is required and `ml-dsa-65` is accepted, and every component
  present is verified. Each anchor is a slot: the existing Ed25519 variable
  and, beside it, `ORI_COMMISSIONING_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64` or
  `ORI_COMMISSIONING_ANCHOR_PREVIOUS_ML_DSA_65_PUBLIC_KEY_B64`. A key held by
  both slots refuses the start (`shared_key`), as does a slot key equal to
  the provisioning anchor's key of its algorithm (`anchor_collision`), the
  ML-DSA-65 one read from `ORI_CONFIG_TRUST_ANCHOR_ML_DSA_65_PUBLIC_KEY_B64`.
  The binding file is read up to 65,536 bytes. The vendored corpora are
  pinned to ori-specs `6301193067d3f08516bd03b460185cc8fb36b2da`, with
  `signature-set-vectors-v3.json` and `proof-vectors-v3.json` added.
- **A circuit leg must record the sensor's response.** Under
  `commissioned-safety-binding/v3`, every observation of a circuit leg proven
  by `actuate_and_observe` or `pre_energisation` carries `sensor_before` and
  `sensor_after`, and their change exceeds the sensor's `noise_floor`, in the
  direction of the load change when the sensor's `direction` is
  `positive_is_load_draw` (by size alone for any other direction). A
  control-path observation that records both readings is held to the same
  rule. Otherwise the binding is refused at `proof_consistency` as
  `proof_contradiction`. Refs ori-runtime #633.

- **Gateway MQTT is built against gateway-api/v3.** The gateway heartbeat
  arrives on this device's own `ori/{device_id}/gateway/health`, verified
  under this device's binding when `gateway.auth` is enabled; a heartbeat on
  the site-wide `ori/gateway/health`, signed for another device or with an
  empty `device_id` is refused. The gateway's reasoning reply is read for its
  text and accounting only: `action_tier`, `confidence` and `proposed_action`
  are no longer read, and a reply that omits `action_tier` is no longer
  refused. The heartbeat's `sim_available` and the Tier C enrichment topics
  are gone. `reasoning.gateway_tier_overrides` in runtime health stays 0
  (runtime-health/v5). The gateway-api payload size and member corpora are
  vendored at ori-specs 5a558d0. Closes #1395.

## Fixed

- **A CoAP command whose answer is lost is not sent twice, nor recorded as not
  executed.** Every failure was sent again, so a device that acted on a `POST`
  and lost its answer acted twice, and the action row then said the action
  failed. A `POST` is now sent again only when it was never sent, so not after a
  4.xx either; an idempotent command (`GET`, `PUT`, `DELETE`; RFC 7252 section
  5.8) is still sent again after any failure. A failure that may have acted
  (no answer, a reset or network error, a 5.xx or unreadable response, any 4.xx to
  a `GET`, `PUT` or `DELETE`, a cancellation as the runtime stops) is recorded
  with `executed` false and `action_taken` `dispatch_outcome_unknown`, and a
  later refusal does not settle it. After such a Tier B `post_action` the
  operator is told the outcome is unknown, not that the action failed. A 4.xx
  to a payload over 1024 bytes, which is sent in blocks, counts as unknown,
  because it may refuse only a later block. Closes ori-runtime #1432.
- **A notice no longer states an outcome the runtime does not know.** The Tier D
  failure notice (SMS and WhatsApp) and log say the action is not confirmed to have executed; they
  said it failed and was not taken, though it may have run. A `post_action`
  that joined an act another request holds is no longer told "Action executed".
- **`actions.coap.retries` is bounded.** The delay between retries stops
  doubling at one second, and a value that is not an integer from 0 to 10 is
  refused at load. Closes ori-runtime #676.

- **A model is asked in the form it was taught, under one length rule.** The
  runtime asked for 2-3 sentences while most bundled prompts asked for one, and
  a local model with a chat template was given its instructions as text to
  continue, so it explained its own answer until the token limit. A model file
  with a chat template is now asked through it, in one user message; one without
  keeps the completion form. The runtime alone sets the length, one or two short
  sentences, to the local model and to the gateway's, and keeps at most two of a
  local answer. Bundled prompts no longer set a length or say that Ori acted:
  the model is not told whether an action ran. A model that writes its reasoning
  into its answer is not supported. With causal memory enabled (it is off by
  default), an answer cached before the upgrade can still be replayed. Closes ori-runtime #1447.

- **An approval ask names its target, and the act runs on that target only.**
  The ask for `terminate_process`, `reset_kernel_subsystem` or a Tier B
  `coap_command` named the action and the site, and the target was chosen again
  after the reply. It is now resolved once, before the ask, which names it on
  SMS, WhatsApp and the console: the pid and process name, the kernel subsystem,
  or the CoAP command with its method, host and payload, and no credential it can
  recognise. One that cannot be resolved is not asked about and runs nothing
  (`refused_unresolved_resource`), and one that changed since is refused
  (`refused_target_changed`); after an answered ask that spends the trigger's
  cooldown, so the next reading does not ask again. A target that cannot be shown
  whole and safely is not asked about (`refused_target_not_shown`): a process name
  over 128 characters, with a non-ASCII or control character, or with no letter or
  digit; a CoAP payload an event or reading chose that differs from the command's
  configured one in more than its numbers, or one over 64 characters, with any but
  letters, digits, single spaces and `_ . , : { } [ ] " + = - / %`, or holding a
  word such as `token`, `password`, `key`, `pin`, `code`, `otp` or `psk`.
  Configure one command per state instead of wording its payload in an event. A
  governed relay ask already named its zone on SMS; the WhatsApp template, the console and the LAN
  app's summary now name it too. An action and target that do not fit the
  WhatsApp template's 64 characters are asked on SMS only, and a proposal that
  does not fit the LAN summary is not shown there. The template body is
  unchanged. Closes ori-runtime #1431.
- **`terminate_process` compares the process start time.** A new process with
  the same name at a reused pid passed the check and was terminated. The pid,
  name and start time are now compared immediately before the signal, with or
  without an ask. A process that has already ended is recorded as not
  terminated, where it was recorded as executed. Closes ori-runtime #1433.
- **A mandatory notice is never held as an optional one's duplicate.** An outbox
  row's identity left out the notice kind, so a Tier C safe default's
  `protection_degraded` notice with the same event and text as its trigger's own
  alert got no row: only the optional row, which can be withheld or abandoned,
  remained. A mandatory kind is now part of the identity. An optional notice's
  identity is unchanged, so one queued before the upgrade is still held once; a
  mandatory one queued before it can be sent once more. Closes ori-runtime #1451.

- **A Tier C safe default's notice is queued once across a restart.** The live
  attempt and one resumed after a restart run under different event times and
  text, so one proposal could queue two `protection_degraded` notices. Such a
  notice is now identified by its proposal, whichever channel it takes. One
  queued before the upgrade can be sent once more if its safe default is still
  unsettled. Closes ori-runtime #1454.
- **A binding revision's changed field is decided by its canonical bytes**
  (commissioned-safety-binding/v3, ori-specs #883). A sensor field, actuator
  identity or mapping revised from `0.0` to `-0.0` is a change, so its proof
  must be newer than the retained one; it was compared by decoded value and
  accepted with the old proof.

- **An OPC UA value that is not Good, or that its own source timestamp shows is
  older than its silence bound, is refused.** The OPC UA adapter ignored a
  node's status code and source timestamp. It now refuses, as a failed poll
  that the circuit breaker counts and the safety registry never observes, a
  value whose status code is not Good (Uncertain and Bad alike, or a code it
  cannot read) and a value whose source timestamp is older than the sensor's
  silence bound (two poll intervals, never under 200 ms) at the time of the
  read. A source timestamp only ever makes a value older: one in the future,
  or none, leaves the value timed by the read, so a server that sends no
  source timestamp is judged on its status alone and a value it caches is
  still accepted. The age is the runtime's wall clock less the server's
  timestamp: a server clock behind the runtime's by more than the bound, or a
  runtime clock stepped forward by more, refuses every value, and a server
  clock ahead, or a runtime clock stepped back, accepts a value older than the
  bound by up to the skew. The bare-value read fallback, which carries
  neither, is removed. Modbus RTU, Solarman and Growatt registers carry
  neither, so those adapters and their capability rows state that a value is
  only as fresh as the device serves it. Closes ori-runtime #706.

- **A named but unset evidence secret no longer stops start.** The runtime
  starts and reports the problem. An empty or unset `evidence.device_secret_env`
  signs nothing, and health reports `signing_unavailable`. A
  `gateway.custody.secret_env` or `previous_secret_env` that names an empty
  variable, or a custody secret the registry refuses (surrounding whitespace,
  or reuse of an envelope secret), verifies no custody acknowledgement, and
  health reports `custody_unconfigured`. Each logs an error naming the
  variable or the defect, never a value. This follows runtime-health/v4:
  evidence is never a startup gate, so Tier D is never held by it.

- **A re-run under another supported interpreter no longer switches target
  silently.** The installer derives the bundle target from the interpreter it
  runs under, and the bootstrap prefers the newest supported one. A host that
  gained `python3.12` or `python3.13` therefore installed a bundle for another
  target over the existing installation, with no notice. `ori install` and
  `ori-install-linux install` now refuse, as `target_changed`, to activate a release built for another target than the
  one in the active release's verified manifest. The refusal names both
  targets and comes before anything is built. `--allow-target-change` permits
  the switch. A same-version re-run keeps the release it has and is not
  refused, and an active release with no manifest is not compared. Closes
  ori-runtime #361.
- **No bundled hook decides or shows a time on a producer's clock.**
  pc-network-threat-monitor correlated a listener spike with a connection
  surge on the hosts' own clocks, so a spike dated ahead stayed recent forever
  and one dated behind never was. pc-system-health divided a write delta by
  the span between two producer times. retail-occupancy-optimizer judged
  business and off hours, which choose between its Tier C and Tier B
  triggers, on the reading's clock. All three now use the runtime's receipt:
  a spike is recent only within the window ending at receipt, the write rate
  spans the previous row's receipt to this one's, and the hour is the receipt
  in the skill's zone. A spike received after now is not recent, and a
  previous row with no receipt, or one after now, gives no rate. Spikes
  persisted under the old state keys, on a host's clock, are not read. The
  operator messages composed by the battery, energy-anomaly, prosumer, retail
  and solar hooks show the receipt, the time the alert template shows, never
  the reading's own. solar-performance-monitor's daytime window, and
  prosumer-energy-advisor's net-billing date and fast-loop ledger interval,
  are on the receipt too; the ledger's stored time is renamed into the
  receipt domain, so a value on a producer's clock is not read.
  energy-anomaly-detector, which declares no zone, shows its time in the
  runtime's device zone, as the other skills do. retail-occupancy-optimizer's
  messages no longer ask for a YES reply, since neither trigger raises a
  proposal, nor claim that Ori shed load, which no action does; they suggest
  the act instead. Every trigger these times gate still resolves to Tier A
  defaults only. Closes ori-runtime #627.
- **`pc-system-health` works on a new installation.**
  - Four of its triggers could never fire: `high_cpu`, `high_memory`,
    `disk_almost_full` and `excessive_sleep_drain` named a value no reading
    supplies, such as `disk_percent`, so a full disk raised nothing on any
    configuration. They now test the reading's type and value.
  - `ori.yaml.example` did not load the skill, and `ori.linux.yaml.example` had
    three of its eight sensors. Both now load it with a sensor for each trigger
    the host supports. The Pi example leaves out battery and sleep.
  - `abnormal_disk_writes` fired only if the sensor's id was `disk_write_mb`. Any
    id now works, and a counter that could not be read gives no rate.
  - Its notices go by SMS first, and by WhatsApp when SMS is off or the provider
    refuses it; they went by WhatsApp first. A spent monthly SMS cap withholds
    them and does not fail over, so a site with an SMS cap and uncapped WhatsApp
    loses, once the cap is spent, notices it had before.
  - `high_memory`, only logged before, is sent too. `high_cpu` and
    `abnormal_disk_writes` are only logged, since ordinary activity crosses
    both. A site whose sensor id was `disk_write_mb` therefore no longer gets a
    WhatsApp notice for abnormal disk writes; it is logged.
  - `cpu_overheating` tested for above 90 °C, which a Raspberry Pi never
    reaches: it slows its cores from 80 °C and its firmware holds them at 85 °C.
    It now fires above 80 °C on every host, and says the processor is hot and
    may slow down.
  - Each notice states the device and the reading ("The disk is 95% full.") in
    place of "Rule matched: disk_almost_full". `high_cpu`, `high_memory`,
    `abnormal_disk_writes` and `cpu_overheating` repeat at most hourly, from 10,
    10, 5 and 10 minutes.
  - On Linux, every logind lock counted as blocking sleep, including the `delay`
    locks most hosts always hold, and no process id was ever read. Only a
    `block` lock on `sleep` or `idle` now counts, read as typed fields through
    `busctl`. Its process is now named, so the Tier C ask to end it can be
    raised on Linux.
  - On Linux and macOS, the ask to end a process is raised only for one Ori may
    signal: one its own user owns, or any when Ori runs as root. The notice
    still counts and names the others.
  - The hook reads history for disk writes only; it did for every reading.
- **`pc-system-health` proposes killing a process only when one is named.**
  Its Tier C `sleep_blocked_terminate_candidate` trigger had the same
  condition as the Tier A `sleep_blocked` notice, so every sleep-blocking
  reading asked the operator to approve `terminate_process` (every 30 minutes,
  the cooldown), even when no process target could be resolved. The trigger now
  also requires `terminate_target_resolved`, which the skill's hook derives from
  the executor's own target resolver, so the proposal and the executor agree.
  The resolver also no longer accepts a pid that names no process: zero, a
  negative pid, a bool, or a non-ASCII digit string. A reading without a target
  raises the Tier A notice alone. Closes ori-runtime #587.
- **`ori-config-install` follows a redirect only on the origin it was given.**
  It followed any https redirect and forwarded its bearer token there. It now
  resolves each `Location` against the URL that answered and refuses the
  download, writing nothing and sending no request, when the scheme, host or
  effective port differs, or when `Location` is absent, empty, unresolvable or
  holds a backslash, a space or a control character (runtime-config-signing/v2).
  A plain-http loopback development download no longer goes through a proxy
  from the environment, which would have received the bearer token in clear.
  A 409 `message` holding a format, line-separator, paragraph-separator or
  surrogate character is no longer printed; the status is reported alone.
- **The two optional WhatsApp enrolment templates are admitted and checked.**
  `actions.whatsapp.templates.enrolment_possession` and `enrolment_ask` are
  accepted, and when present with WhatsApp enabled each must be a Content SID
  (`HX` and 32 hexadecimal characters), as the four required ones are.
- **A rejected SMS remote command from an unlisted sender gets no reply.**
  Rejection feedback was texted to any sender, so texts from many numbers made
  the runtime send SMS at the deployment's cost and, on `gsm` transport, hold
  the modem's serial session that Tier C replies are read through. It now goes
  only to a configured contact. The operator's abuse alert, which was sent once
  per rotated sender number, is now sent once per throttle window across all
  senders; every incident is still recorded and logged.
- **Remote-command lockout windows leave out a row stamped in the future.** A
  rejection or incident written while the clock ran ahead stayed inside every
  window until real time passed it. Windows now end at now plus one minute, as
  sensor-history windows do.
- **An anchor slot refuses a published ML-DSA-65 key, as it refuses a
  published Ed25519 key.** The refusal compared only a slot's Ed25519 key, so
  an ML-DSA-65 key derived from a seed this repository publishes was accepted
  beside any fresh Ed25519 key, in the provisioning, commercial and
  commissioning slots alike. It forged nothing while every policy requires
  Ed25519, and would have once one does not. The completeness scan now also
  reads seeds a corpus derives from a stated recipe, which adds sixteen Ed25519
  keys the refused set had missed, among them every LAN app reply corpus key.
  The scan recognises the forms it is written for: a spelled seed, a field named
  for a seed, a value written beside the key it derives, and the
  `sha256("<domain>\0" + label)` recipe. Seed material published in any other
  form is not detected.

- **`ori-config-install` asks for runtime-config/v2 and checks the type it is
  served.** This release loads runtime-config/v2, yet a download listed only the
  legacy YAML types in `Accept`, so a backend following
  runtime-config-signing/v2 served the legacy document, and any `Content-Type`
  was installed. `Accept` now lists `application/vnd.ori.runtime-config.v2+yaml`
  beside them. A `2xx` response is refused, writing nothing, unless it carries
  exactly one `Content-Type` naming a listed type (compared
  case-insensitively) with no parameter but `charset=utf-8`; the legacy
  document still installs under a listed legacy type. A non-`2xx` answer
  writes nothing and reports its status alone, no longer with the server's
  reason phrase, except that from a `409` body of exactly `reason`
  `runtime_config_v2_required` and a one-line `message` the message is
  printed. A malformed status line is named, not quoted. A redirect off https
  (or off loopback `http` in loopback development) is now refused before it is
  followed: urllib forwards the bearer token to the redirect target, and the
  check ran only after the download. An https redirect to another host is
  still followed, with the token. The install-negotiation corpus is vendored at ori-specs 2b002db.
  Closes ori-runtime #1370.

- **A skill reload mid-event no longer loses a plan's work.** The dispatch
  coordinator looked a plan's skill up by name again after awaiting other
  skills' evaluation and the Tier D attempts. A reload in that window
  dropped the plan's Tier A notices silently, a Tier D incident's included,
  and could skip a Tier D trip while counting it attempted. An action the
  reload removed was counted as attempted, which charged the trigger's
  cooldown. A plan now runs against the skill it was built from. Once a
  reload has overtaken it, its Tier D attempts and informational actions
  still run, and each of its other actions is refused as `skill_reloaded` and
  logged. This holds for an event whose evaluation began before the swap, so a
  removed skill's notices may still go out. Cooldown is charged per trigger:
  when the trigger's notice was attempted, the trigger is charged and the
  refused action re-raises only once the window lapses; it re-raises on the
  next reading only when nothing else of its trigger was attempted. A
  trigger's outcome is read only from what the dispatcher returned; an action
  that never reached dispatch is logged and adds nothing to it.
  Closes ori-runtime #1353.

- **Firmware fault events are bounded.** Every accepted firmware fault added
  a row to `firmware_fault_events` and nothing deleted one, so a node that
  kept faulting grew the store without limit. Each device now keeps its
  newest 1,000 faults: recording a newer one deletes the oldest in the same
  transaction, and each deletion is counted per device in
  `firmware_fault_pruned` (`StateStore.firmware_faults_pruned()`). Nothing
  read a fault back after ingest, so no consumer loses one it needs.
  Closes ori-runtime #1324.

- **A retired binding stays the predecessor binding freshness reads.** The
  freshness and revision checks read only the binding in force. So once that
  binding was retired with no successor (a legacy binding whose proof no longer
  suffices), an older signed binding naming no predecessor came into force
  behind it. The verifier, at startup and in `ori commissioning deliver`, now
  reads the newest binding the device retains, retired or not: a binding no
  fresher than it is `stale`, a successor's `supersedes` names it, and the
  retained-zone revision checks read its zones
  (runtime-config-orchestration/v1, ori-specs #752). Closes #1340.

- **A document no longer chooses where authority-bearing state lives.**
  runtime-config/v2 retires `database`, `evidence.db_path` and
  `evidence.key_path` (ori-specs #788): the state store, the evidence chain and
  its key sit beside the configuration, by the installation layout. A v2
  document carrying any of them is refused naming it; a legacy `ori.yaml` has
  them dropped and reported under Migration. The runtime-config vectors are
  re-vendored at ori-specs a4727c3. Closes #1351.

- **A runtime-config/v2 document carrying `os_sandbox` is refused.** The
  section configured no execution path, and runtime-config/v2 now retires it
  (ori-specs 97ab99b). Its parser and its `ori.yaml.example` section are
  removed; a legacy `ori.yaml` that still carries it loads, with the section
  ignored. `actions.sms.gsm.receive` (ori-specs #770) is accepted only as a
  boolean on an enabled modem with a non-empty port. The runtime-config
  vectors are re-vendored at ori-specs 8444b52. Closes #1343.

- **The offline-token key is an anchor of the configuration set.** A key
  `ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64` shared with the provisioning,
  entitlement or commissioning anchors used to load; configuration load now
  refuses it as `anchor_collision` in every posture, and a provisioning
  document signed by the offline-token key is `wrong_authority`, not
  `unknown_signer` (runtime-config-orchestration/v1, ori-specs #756).
  Closes #1336.
- **An upgrade or re-run keeps the deployed `ori.yaml`.** Every install used to
  write a freshly generated minimal document over it, so an operator's sensors
  and relay configuration vanished and the runtime reported healthy while
  observing nothing. The installer now keeps the deployed file byte for byte,
  re-applies its ownership and mode, and has the new release's validator admit
  it before activation; a file it refuses or cannot read stops the install with
  `config_validation_failed` naming the refusal, leaving the file's content
  and the running release as they were. A document is generated only when
  none exists (ori-runtime #645).
- **The installer's config check and doctor see the service environment
  file.** Both used to run with the installer's own environment, so a deployed
  config whose SMS webhook token or secret is `${VAR}`, resolved by the service
  from its environment file, was refused at upgrade. They now run with a fixed
  minimal environment plus the variables from `/etc/ori/runtime.env` (or
  `~/.config/ori/runtime.env` for a user install), parsed with systemd's
  `EnvironmentFile=` rules and never by a shell. A system install refuses a
  file root does not control. Nothing else about the service is reproduced
  (ori-runtime #645).
- **Configuration errors no longer quote environment values.** A refusal from
  `Config.load`, and so from `ori config validate`, `ori doctor` and
  `ori-config-install`, names the field and the variable. A value a variable
  supplied is shown as `${NAME}`, and an unset variable is named, not echoed,
  even when another variable in the same value was set. The doctor no longer
  repeats validator output that is not JSON (ori-runtime #645).
- **A Tier C approval request no provider accepted is resent while its
  proposal is open.** It used to be sent once: with SMS and WhatsApp both
  refusing, the operator never heard of the proposal, even if a provider
  recovered seconds later. The ask is now resent, bounded and backing off,
  under the same proposal and expiry, stating the time left, to recipients
  first asked who are still enrolled. A Tier B ask awaiting approval is
  resent the same way. Resending stops before an admitted approval is
  dispatched, before the workflow, a graceful stop or recovery at start
  closes the proposal, and at the deadline. Nothing durable is queued, so a restart resends nothing.
  tier-c-approval/v1 permits this without a contract change (ori-specs #403).
  Closes ori-runtime #975.
- **A firmware provisioning grant waiting for confirmation is reported as
  waiting, not as an unreachable authority.** The confirmation coordinator no
  longer calls a registration method the evidence backend never offered; it
  reads the confirmed epoch and leaves the grant `confirmation_pending`
  (ori-runtime #666).
- **Gateway signing with unusable secrets refuses the start.** With the
  gateway and its signing enabled, a current secret that is empty or blank,
  or a previous secret equal to it, used to leave every gateway route off
  after a log line, while the install guide said the start was refused. The
  runtime now refuses it in the reasoning stage, as it does an unusable
  export-encryption secret; a disabled gateway refuses nothing over it
  (ori-runtime #1313).
- **An absent or stalled gateway broker no longer refuses or holds the start
  when firmware command egress is on.** The publisher connects in a
  background task and each publish connects again, so Tier D starts without
  the gateway (ori-runtime #1313).
- **Sensing and Tier D no longer wait on the internet probe or the startup
  DevicePolicy fetch.** Both ran before the sensors stage, and resolving
  either host has no time limit. Both now run in background tasks.
  Until the first probe answers, the elevator and dispatcher get the locally
  known capabilities (configured SMS and WhatsApp, the local model, the relay,
  a gateway heartbeat), the alert sender is told nothing, so it still tries
  WhatsApp, and health reports `capability_posture` as `starting`. Gateway
  reasoning still needs a fresh snapshot. The cached DevicePolicy is loaded
  before any event, so early Tier B and C decisions run under it until the
  fetch applies a newer one; the fetch and the refresh loop are one task.
  This does not bound shutdown, since a resolver call already running is not
  stopped, and sensors still connect one after another (ori-runtime #1328).
- **Tier C recovery at start no longer waits on a safe-default notice's
  provider.** A proposal an earlier process left open is still closed, and
  its safe default settled, before the sensors stage, and nothing is
  replayed. An `alert_sms` or `alert_whatsapp` safe default settled there,
  including one whose intent an earlier process left pending, is now
  committed to the alert outbox with its notice kind and channel, and its
  first provider attempt is the outbox loop's, with the same channel
  failover the inline attempt had. The intent is
  marked executed only once the row is committed; an outbox write that fails
  marks it failed. The promise is custody, not timing: provider acceptance
  waits on the loop's retry interval, its receipt reconciliation, any backlog
  and the provider. The notice is held once in the outbox across a restart
  that interrupts its settlement, at start or at a graceful stop, since it
  takes the proposal's creation time; provider acceptance can still repeat,
  as for any queued notice, and handset delivery is not claimed. Every other
  alert, the safe default of a proposal closed at a graceful stop included,
  still makes its first attempt inline (ori-runtime #1330).

- **Health's capability posture no longer reports what the runtime has not
  read.** runtime-health/v4's `capability_posture` block carries `state`
  (`starting`, `unavailable` or `available`), and `available` is `true`
  exactly when `state` is `available`. With no capability tracker the block
  is `starting` until the startup deadline and `unavailable` after it, and
  carries only `state` and `available`: it no longer reports
  `gateway_reachable: false`, `sms_available: false` and `checked_at_ms: 0`
  as if they had been observed. The posture members are present only while
  `available`, on the socket and in the gateway export. `ori doctor`
  reports the posture as not reported, rather than every capability off,
  while the block is not `available`. Closes ori-runtime #1263.
- **No report-key enrolment proof after a destructive reset.** While the
  store holds alert-delivery/v1's reset mark, the operator socket's
  `report_key_enrolment_proof` answers `key_unavailable` and signs nothing:
  after a detected reset the old key is no longer the report key. It does the
  same when the mark cannot be read. The earlier refusals (`payload_too_large`,
  `invalid_arguments`, `unauthenticated`) keep their order. Closes
  ori-runtime #1300.
- **A skill reload no longer outlives the runtime.** The reload a `SIGHUP`
  requests is a tracked task: `stop()` cancels it and waits for it to end
  before the state store closes, and a `SIGHUP` received once shutdown has
  begun starts no reload. The skill loader's dispatch path without a dispatch
  coordinator is removed: it dispatched each trigger alone, outside the
  discovery barrier and Tier D first, and nothing in the runtime took it.
  `SkillLoader` now takes keyword arguments only, and `register()` refuses a
  loader built without a coordinator.
- **The Ed25519 keys of runtime-config-signing/v2's vectors are refused as
  anchors.** Their private seeds are published in the vendored corpus, so every
  anchor loader that refuses published test keys (configuration signing,
  commissioning, offline tokens, payload signing) now refuses them too.
- **The health export sends only runtime-health/v4's members inside each
  block.** Each block keeps the members v4's remote projection lists, nested
  objects included, so the remote-command lockout's sender phone numbers,
  firmware device identities, zone actuator identities and wiring, refused
  file names, trigger names, verdict reasons, exception and refusal text,
  the firmware operator socket path and the safety registry's internals no
  longer leave the device. Counts take the place of identity lists
  (`sender_count`, `locked_out_sender_count`, `device_count`,
  `unbounded_device_count`, `documents_refused_count` and the alarm-channel
  counts). The top-level members and their JSON types are unchanged;
  `safety` is sent as an empty object.

- **A refused measurement window no longer opens the circuit breaker.** A
  window refused as not a measurement (clipped, off-bias) is the sensor
  answering, so a channel whose signal returns is read on the next poll
  instead of after the breaker's 300 s recovery. A configuration readback
  that could not be performed is now a failed read and counts toward the
  breaker. The hardware fault indicator is lit while a sensor's measurement
  is degraded.
- **An ADS1115 current window that too few samples carry is published at
  quality 0.5,** with the reason in `metadata.unresolved`: fewer than two
  signal-bearing samples per declared cycle. It is a heuristic, a
  reduced-quality reading still counts as credible input, and a pulse no
  sample catches still reads as an idle circuit.
- **The supported-load boundary of `ads1115_current` is stated.** Loads with
  narrow energy-bearing current peaks are outside it; about 2.3 ms of
  conduction is an exclusion guideline, not qualification. Commissioning
  qualifies a circuit by load type. Host-tested, not bench-proven.
- An older DevicePolicy can no longer replace a newer one when two
  acceptances overlap (the refresh loop, `REFRESH_POLICY`, `APPLY_POLICY`, or
  the cached policy loaded at startup). Each checked the version only before
  its fetch, so the one that finished last was applied even when older: a
  suspension could be undone by the entitlement it superseded until the next
  refresh. A policy is now put in force only if its `policy_version` is at
  least the version in force at that moment, checked in the same step as the
  apply; an older one is refused and audited as `below_floor`, and an
  `APPLY_POLICY` that loses reports `referenced DevicePolicy rejected:
  below_floor`. An equal version is still applied. Tier D was never
  affected. Closes #1249.
- **A key repeated inside a YAML merge (`<<`) is refused.** `ori.yaml`,
  posture files and skill manifests loaded a short key repeated in a merged
  mapping with its first value; every repeat now reaches the duplicate-key
  refusal, and so does a repeated `<<`.
- **Integers read alike under any `PYTHONINTMAXSTRDIGITS`.** The strict YAML
  readers parse integer digits themselves, so a document no longer loads in
  one process and fails in another. Skill manifests, parsed before their
  signature is checked, bound an integer at 4,300 digits. An explicit `!!int`
  that is not plain digits is refused, and the refusal does not quote the
  value.
- **A sensor-configuration `number` bound must have a finite double value.**
  A `minimum` or `maximum` written as an integer too large for a double is
  refused, as schema-descriptor/v2 requires. Closes #1267.
- **An operator's decision on the host-state approval workflow is no longer
  lost to a full or failing record queue.** For host-state Tier C actions and
  Tier B actions with `requires_approval`, the decision record and a
  refusal's override are now written and awaited, retried while the store is
  locked, before the result returns and before the secondary contact is
  notified. They no longer wait behind the action records, where the writer's
  ceiling or shutdown could drop them. Any other store error counts the record
  lost at once, so no record is ever written twice. A refused override now
  counts as a lost action record, not a lost decision. The `tier_c_decision_log` row's
  `final_action_result` no longer carries `escalation_delivery`, because the
  decision lands before the escalation is sent; the decision-log export drops
  it from rows earlier releases wrote too. Whether the escalation was
  accepted is now in the runtime log only. Limits are in `docs/DISPATCH_PLAN.md`. Closes #696.
- **A lost state database stays lost until the next start.** Only the
  runtime's start creates the state database. Store reads, skill-hook
  connections, the gateway signing clock, the gateway replay store, the
  firmware provisioner and the commissioning proof operation no longer create
  it, and an empty file counts as absent. The provisioner now refuses when it
  is absent. Before this, any of them could rebuild a lost database. The
  next start then missed alert-delivery/v1's destructive reset and signed
  alert reports under the old key. After a loss, until the next start, store
  and hook reads fail and the gateway refuses every envelope below its replay
  floor. Closes #1273.

- **A damaged courier copy no longer holds back its anchor registration.** The
  copy of a registration kept for the courier is separate from the confirmation
  obligation that holds the same bytes. A copy whose stored bytes were damaged
  before the courier queued it left the route and was never retired, and the
  obligation waited for it indefinitely. The obligation now waits only for a
  copy the route will still carry, and offers its own intact bytes on the
  evidence-exchange/v3 schedule; when no copy was ever handed off, its first
  offer counts as the first offer. The damaged copy stays in the store and
  recorded as a fault, including one whose damage makes it name another device,
  which was counted as another identity's and never recorded. The courier's
  answer to a registration no longer fails on a copy that is not UTF-8, and a
  disposition for one is decided on the obligation's bytes, so damage to the
  copy's stored bytes or digest no longer refuses it or leaves it undecided. A
  damaged copy under a stop stays in health's stopped counts.
- **A replacement identity no longer signs the retired one's actions.** After
  `device.id` was replaced on the same state store, reconciliation signed the
  retired identity's `pending` and `failed` action rows into the new identity's
  chain, and the signed payload does not name the original device. A device now
  attests only the actions and declined Tier C proposals its own `device.id`
  recorded, checked both where they are read and where they are signed. A row
  naming another device, or none, keeps its status, stays in health's
  `attestation_gap_count`, and is logged as a count at each start. Rows already
  signed this way stay in the chain. Closes ori-runtime #1453.

## Upgrade notes

- `actions.coap.retries` must be an integer from 0 to 10. A larger or negative
  value, a quoted number, a boolean or a fraction stops the start; correct it
  before upgrading.

- The CRITICAL log line for a Tier D act that did not report success now starts
  `TIER D ACTION NOT CONFIRMED`. It started `TIER D ACTION FAILED`; change any
  log alert that matches the old text.

- **An installation with runtime state and no configuration record does not
  start.** The first start of this release records the accepted configuration
  set, and only a genuinely empty installation may start without a record.
  An existing installation (a state store, an evidence key, or anything else
  in `data/` beside `ori.yaml` and a delivered `commissioning/binding.json`)
  is refused in every posture, and the refusal names what it found: reinstall
  it once from an empty data directory. On a source checkout or the phone,
  remove `ori_state.db` and `ori_evidence.key` beside `ori.yaml`. There the
  record is per account under `${XDG_STATE_HOME:-~/.local/state}/ori/config-set/`;
  set `XDG_STATE_HOME` per configuration to run two devices on one account.
  To replace the device identity on the same installation, stop the service
  and run `ori config-set retire-identity` (root on a system installation)
  before starting under the new `device.id`; the retired identity is refused
  from then on (docs/CONFIG_SET_RECORD.md).

- **An unattended re-run that would change the interpreter target now
  stops.** A host that has gained `python3.13` or `python3.12` since its last
  install (a Trixie host with the old `python3.12` symlink, for example) would
  install a bundle for another target. The installer now refuses that as
  `target_changed`. Pass `--allow-target-change` to `ori install` or
  `install-linux.sh` once to move to the new target.

- **A device needs `device.site_id` and a v4 signer before this release.**
  The runtime verifies device-policy/v4 only: a v3 policy, fetched or stored,
  is refused, and a runtime with no `device.site_id` refuses every policy. The
  cached v3 policy is dropped at the first start, since v3 sets no floor. Until
  ori-cloud serves the device a v4 policy naming its site and device, it holds
  no verified policy, so Tier B and C are refused; Tier A and Tier D are
  unaffected.

- **Re-sign each commissioned binding with its sensors' sources.** A binding
  without `source_sha256` on every zone's sensor no longer parses. Have the
  commissioning tool issue it again against the device's current `ori.yaml`;
  any change to a sensor's connection settings needs a new binding, and a
  changed source is held to fresh proof. The binding a device already holds
  in force names no source, so its first revision carries no proof leg:
  perform each leg it claims again.

- **Approve `ori_tier_c_approval_v3` before upgrading a WhatsApp deployment.**
  Submit the v3 body in `docs/ALERT_DELIVERY_SETUP.md` and point
  `TWILIO_CONTENT_SID_TIER_C_APPROVAL` at it when the device upgrades. Keep v2
  approved for devices still on an earlier release: this release's fifth
  variable sent through v2 reads "within 5 min, at 19:05 seconds".

- **A store or evidence path in `ori.yaml` is refused or ignored.** A
  runtime-config/v2 document carrying `database`, `evidence.db_path` or
  `evidence.key_path` is refused, so the device does not load it: reissue it
  without them first; a document issued before this change may carry
  `database.path`. A legacy `ori.yaml` has them dropped and reported. The
  installer never wrote one, so a device it installed keeps its store. Any
  `ori.yaml` that put a store, chain or key elsewhere, by hand or from a
  provisioning service (for example `/var/lib/ori/state`), must have those
  files moved beside `ori.yaml` before upgrading, or the runtime starts on
  empty ones.

- **Give the offline-token key its own key pair.** A device whose
  `ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64` holds the same key as another anchor no
  longer loads its configuration. Generate a separate offline-token key pair
  before upgrading.
- **The install command no longer rewrites an existing `ori.yaml`.**
  `--name`, `--location`, `--operator-contact` and `--deployment-type`, and
  their prompts, shape only a config generated where none exists; change an
  installed device's values by editing its `ori.yaml`. A deployed file this
  release's validator refuses stops the upgrade before activation. An upgrade
  no longer asks for a name, location or operator contact; it says the deployed
  config is kept and asks only whether to proceed.
- **Put every variable the config names in the service environment file.** The
  config check and post-install doctor no longer inherit the installer's shell,
  so a `${VAR}` set only by an `export` before the install is now refused. A
  line written as `export NAME=value` in the file is ignored, as systemd
  ignores it; write `NAME=value`. On a system install the file and its
  directories must be owned by root and not writable by group or others, and
  the file must not be a symlink.
- **"Environment variable not set" is now worded differently.** The message
  names the field and the variable, for example
  `actions.sms.incoming_webhook.token names an environment variable that is not
  set: ORI_SMS_TOKEN`; match on the field, not the old text.
- **Verifying keys move to the service environment.** The DevicePolicy key is
  read from `ORI_DEVICE_POLICY_PUBLIC_KEY_B64` and the offline-token key from
  `ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64`, never from `ori.yaml`;
  `device_policy.public_key_b64`, `actions.offline_tokens.public_key_b64` and
  `security.config_signature.trust_anchor_env` are dropped from a legacy
  document and refused in a v2 one. Set both variables in the unit's
  environment file (`/etc/ori/runtime.env`, or `~/.config/ori/runtime.env` at
  user scope) before upgrading. Without the first no DevicePolicy verifies, so
  the device has no paid capability; with offline tokens enabled and no
  second, `ori.yaml` is refused. A key in `ORI_OFFLINE_TOKEN_PUBLIC_KEY_B64`
  that anchor admission refuses (a published test key, a malformed or
  small-order key) refuses `ori.yaml` whether or not offline tokens are
  enabled. A legacy document that named its anchor
  through `trust_anchor_env` is verified against
  `ORI_CONFIG_TRUST_ANCHOR_PUBLIC_KEY_B64`, or the host-level
  `ORI_CONFIG_TRUST_ANCHOR_ENV`, and is otherwise refused as `bad_signature`.
  An Android launcher must export the same variables. Once this release is
  installed, activating or rolling back to a release that does not declare
  the `runtime_config` policy is refused as `release_policy_rollback`.

- **App notices need the gateway's topics granted.** Before a policy turns
  `app_notices` on, grant each device `write` on
  `ori/{device_id}/runtime/app-notice` and `read` on its `/ack`, and the
  gateway the reverse (`docs/MQTT_SECURITY.md`). With a gateway that does not
  answer, each notice is published again for 24 hours and stays `unconfirmed`.
- **Gateway floor: ori-gateway `v1.0.0`.** Upgrade each site's gateway to at
  least this release before the runtime (gateway-api/v2, *The gateway floor*).
  **Before release:** a gateway that admits export items by the earlier member
  set refuses this runtime's reasoning_log and tier_c_decision_log items, so
  the release that ships this change raises the floor to the gateway release that
  adopts the regenerated payload members (ori-platform/ori-gateway#261).
  `reasoning_log` export items now carry `reasoning_source` and no
  `confidence`, `proposed_action` or `action_tier`, and `tier_c_decision_log`
  items no `confidence` (the regenerated gateway-api/v2 payload members). A
  gateway that admits export items only by the earlier member set refuses
  them until it adopts the regenerated set.
- **A binding file in v2's form is refused.** A binding this device already
  holds in force stays in force; the unchanged v2 file beside `ori.yaml` is
  reported `malformed` at `parses` at each start until a v3 binding replaces
  it. A new or revised binding must be signed by a commissioning tool that
  produces v3, and its circuit leg must record the sensor's readings on
  every observation; v2 accepted a circuit leg without them.

- **A host on an earlier release moves with the new bootstrap.** An earlier
  installer cannot read the v3 envelope, so `ori-install-linux` from it
  refuses this release. Run this release's `install-linux.sh` by the
  high-assurance path only — version-pinned, compared with the script at the
  signed version tag (`docs/linux-install.md`, *Moving a host from a release
  before runtime-release-bundle/v3*). After that install, automatic rollback
  to the earlier release is refused as `release_predates_contract`.

- **Gateway: move the gateway and every runtime together.** gateway-api/v3
  has no compatibility window. Give each runtime its own gateway secret
  (`gateway.auth` on the runtime, one secret per device on the gateway; no two
  devices share one), and upgrade the site's gateway to a release that speaks
  gateway-api/v3 in the same change as its runtimes. A gateway still on v2
  publishes no heartbeat this runtime subscribes to, so the runtime reads it
  as unreachable and reasons without it.
  Broker ACLs move the heartbeat grant to `ori/{device_id}/gateway/health`
  and drop the enrichment topics (`docs/MQTT_SECURITY.md`).

- An `ori.yaml` already on a device is not changed. One that lists
  `pc-system-health` starts sending the notices above for the sensors it has;
  add the sensors in `ori.linux.yaml.example` for the others. Under staging or
  production, a `sleep_blocking_process` sensor on Linux now needs `busctl`,
  which ships with systemd, in place of `systemd-inhibit`.

## Known gaps in this release

- The evidence producer still attests only Tier C and Tier D action rows, in
  the payload shape evidence/v3 had before ori-platform/ori-specs#842.
  The amended version refuses that shape. It attests every dispatched row
  under an exact field set and adds `ACTION_RECORDED`. The vendored
  `chain-row-v3.json` and the runtime's corpus checker follow the amendment.
  The producer adopts it together with the evidence authority's verifier,
  as the contract's producer gate requires (ori-runtime#1398).
- The vendored runtime-config schema says `device.timezone` is required
  under production posture. Start does not yet refuse a missing one
  (ori-runtime#1399).

- A firmware device's provisioning grant cannot be confirmed, so no firmware
  command is signed: no contract yet registers a firmware anchor with the
  evidence authority (ori-platform/ori-specs#748). Actuation through the
  local GPIO relay does not depend on it.
- The health export is not yet runtime-health/v4's remote projection: it
  carries no `projection` marker, `unknown_critical_blocks` or minimal
  projection, and still sends `health_socket_path`, which the current
  encoding requires. These follow the snapshot's adoption of v4's status
  triple (ori-runtime#1265).
- The firmware-profile verifier has no production caller.
