# Ori Runtime Design Decisions

This file records security- and architecture-relevant decisions that future
contributors must preserve unless a superseding decision is explicitly added.

Entries are not rewritten. Where later work reversed or narrowed one, a dated
**Status** line under its heading says what is true now; read that line first.

## 2026-06-01 — Runtime Exposes Data, Gateway Owns Cloud (AI) SDKs

**Status:** Accepted

Cloud SDKs like Gemini belong in the gateway and product layer, not in the
safety-critical runtime.

Rules:

- The runtime must not depend on cloud SDKs.
- `ori.yaml.example` must not contain cloud API configuration.
- Gateway/product services own cloud API keys, weekly report
  generation, and Tier C proposal enrichment.
- Runtime responsibility is to expose bounded, provider-neutral export
  primitives: Tier C decision log, action log, reasoning log, sensor history,
  and health status.
- Gateway export transport uses MQTT request/response on
  `ori/{device_id}/export/request` and
  `ori/{device_id}/export/response/{request_id}`. HTTP export endpoints are not
  part of the runtime boundary.
- Export methods must be bounded by time/window and/or `limit` so product-layer
  sync cannot accidentally dump unbounded SQLite state.
- Reasoning-log exports must include structured `reasoning_status` and
  `correlation_id` fields so gateway/cloud sync can join Tier B action results
  with post-action reasoning enrichment without reading SQLite directly.
- Bulk exports must support pagination. Sensor-history exports may use
  `bucket_ms` aggregation so weekly report generation does not require raw
  per-reading transfer.

Rationale:

- Weekly reports and Tier C decision enrichment via cloud AI are
  customer-visible, auditable, and naturally network-dependent.
- Keeping cloud SDKs out of runtime preserves offline-first operation and avoids
  coupling physical safety paths to a cloud provider.
- MQTT keeps gateway integration aligned with the existing LAN broker
  architecture and remains viable when one gateway aggregates multiple edge
  runtimes.

---

## 2026-06-05 — Cloud Reasoning Is a Gateway Backend

**Status:** Accepted

The runtime Intelligence Elevator has three reasoning tiers: rule engine, local
SLM, and gateway reasoning. Cloud reasoning is not a runtime-owned tier.

Rules:

- Runtime reasoning tiers are `rule`, `local_slm`, and `gateway`.
- Skill triggers must not declare `escalate_to: cloud`; they use
  `escalate_to: gateway` when higher reasoning is required.
- The gateway decides whether a gateway reasoning request is answered by a LAN
  model, a cloud provider, or a hybrid provider router.
- The runtime must not depend on cloud provider SDKs by default.
- If direct runtime cloud reasoning is ever needed for a special deployment, it
  must be exposed as an explicit optional extra, not as a default dependency.

Rationale:

- The runtime only sends MQTT reasoning requests and receives provider-neutral
  structured responses. It does not need to know whether the gateway used
  Claude, Gemini, OpenAI, llama.cpp, or another backend.
- Removing runtime-owned cloud reasoning keeps the edge node offline-first,
  provider-neutral, and smaller for Pi and phone deployments.
- Safety properties remain local: Tier D is rule-only, Tier C is
  approval-gated, and gateway availability affects explanation quality, not
  safety authority.

---

## 2026-06-06 — Runtime-Gateway MQTT Envelopes Are Authenticated

> **Status (2026-10-28):** Partly superseded. Replay protection is no longer in-memory: it is gateway-api/v2 Envelope Freshness and Replay, with a persistent replay store and floor (`ori/security/gateway_messages.py`), and signers take time from `ori/security/signing_clock.py`. Under gateway-api/v3 (2026-12-23) the gateway heartbeat is per device on `ori/{device_id}/gateway/health`, signed under that device's secret with the topic's `device_id` and an empty `request_id`; `verify_broadcast` and the site-wide topic are gone.

**Status:** Accepted

Runtime-gateway MQTT messages must support payload-level HMAC authentication
with timestamp skew checks and short-lived replay protection. Broker ACLs and
TLS remain important deployment hardening, but message authenticity is enforced
at the JSON envelope layer so a misconfigured broker or leaked MQTT credential
does not automatically grant message-forgery authority.

Rules:

- Authenticated deployments configure `gateway.auth.enabled: true` and store only
  the env-var name in `ori.yaml`; the shared secret value lives in the runtime
  environment.
- The gateway MQTT shared secret is separate from remote-command secrets. A
  compromise of SMS/WhatsApp command auth must not compromise site-local gateway
  traffic, and vice versa.
- Runtime reasoning requests, gateway reasoning responses, gateway export
  requests, and runtime export responses use an `auth` envelope containing
  `scheme`, `signed_at_ms`, and `signature`.
- MQTT gateway heartbeat authentication uses `GatewayMessageAuthenticator.verify_broadcast`
  when `gateway.auth.enabled: true` (the production recommendation). The
  heartbeat payload carries no `device_id` and uses a LAN-broadcast topic;
  `verify_broadcast` omits device binding but retains HMAC, timestamp skew, and
  replay-TTL protection. When `gateway.auth.enabled: false` (a convenience
  default for initial LAN setup only), unsigned heartbeats are accepted; the
  security guarantee is then conditional on correct broker ACL configuration.
  See the 2026-06-10 entry for the full authentication and routing rationale.
- Replay protection for gateway MQTT messages is in-memory and TTL-bounded.
  Remote commands remain durably audited in SQLite because they are rare and
  state-mutating; gateway messages are short-lived and higher frequency.
- MQTT messages remain read-only for runtime export paths and provider-neutral
  for reasoning paths. They must never mutate runtime config, policy, update
  intent, relay state, or actuator settings outside the separate authenticated
  remote-command path.

Rationale:

- HMAC protects the message even when transport security or broker ACLs are
  imperfect.
- Timestamp and replay checks reduce spoofing and repeated-message risk without
  adding SQLite write pressure to the reasoning/export hot path.
- Verifying gateway-bound requests before provider invocation prevents
  cost-amplification attacks against cloud-backed gateway reasoning.

---

## 2026-06-06 — Runtime-Gateway MQTT TLS Is Transport Defense-in-Depth

**Status:** Accepted

Runtime-gateway MQTT clients support TLS via `mqtts://` broker URLs and the
`gateway.tls` config block. TLS protects transport confidentiality on the site
LAN, but it does not replace broker ACLs or HMAC envelope authentication.

Rules:

- `mqtts://` defaults to port `8883`; `mqtt://` and `tcp://` default to `1883`.
- TLS certificate paths may be configured under `gateway.tls`.
- Private-key passwords are read from the environment variable named by
  `gateway.tls.keyfile_password_env`; the password value itself must not appear
  in `ori.yaml`.
- The runtime does not expose an `insecure_skip_verify` production config flag
  for gateway transport.

Rationale:

- TLS prevents passive LAN sniffing of gateway reasoning/export traffic.
- HMAC remains the message authenticity and replay boundary.
- Avoiding an insecure verification toggle prevents accidental permanent test
  settings on safety-critical deployments.

---

## 2026-06-04 — Local SLM Confidence Is Non-Authoritative

> **Status (2026-12-08):** Superseded by *Reasoning grants no authority* (2026-12-08). No model confidence, action or tier survives receipt; tier selection is the trigger's request held to the tiers that exist, and the deterministic escalation signals are gone.

**Status:** Accepted

The local SLM does not provide a trustworthy confidence signal. Base completion
models do not expose calibrated epistemic uncertainty, and the runtime must not
depend on model honesty for safety or escalation decisions.

Rules:

- Local SLM confidence may be used only as an advisory telemetry signal.
- Gateway escalation is governed by deterministic escalation policy, not by
  model-reported confidence.
- Deterministic escalation signals are evaluated before local SLM inference.
- Signals include: matched trigger declares `escalate_to: gateway`, no baseline
  is available, sensor history query fails, a reading is outside calibrated
  sensor range, or related sensor readings conflict beyond configured
  tolerance.
- For matched triggers, action tier remains trigger-authoritative. The model
  cannot escalate its own physical action authority beyond the tier declared in
  skill YAML.
- If gateway reasoning is invoked when no deterministic trigger matched, the
  gateway response may supply an action tier, but Tier C still requires the
  approval workflow and Tier D remains unreachable through LLM reasoning. Skills
  must not rely on unmatched gateway reasoning for autonomous physical actions.
- Tier D bypasses LLM entirely.
- Gateway escalation uses MQTT request/response on
  `ori/{device_id}/reasoning/request` and
  `ori/{device_id}/reasoning/response`. Non-explicit deterministic signals may
  fall back to local reasoning when gateway transport is unavailable; triggers
  that explicitly declare `escalate_to: gateway` return a gateway-unavailable
  stub instead of silently downgrading to local SLM.
- `gateway.reasoning.timeout_ms` is a per-phase MQTT timeout: one budget for
  connect/subscribe readiness and one budget for the correlated response after
  publish. The worst-case elapsed time may therefore approach 2x the configured
  value.

Rationale:

- Safety properties must not depend on model self-assessment.
- Observable runtime conditions are better escalation inputs than generated
  confidence values.
- Evaluating deterministic escalation before local inference avoids wasting
  edge resources on inputs already known to need gateway reasoning.

---

## 2026-06-04 — Tier B Post-Action Reasoning Policy

**Status:** Accepted

Tier B soft-physical actions are deterministic actions with physical
consequences. They must not wait on local SLM explanation generation unless a
skill author explicitly chooses an approval workflow.

Rules:

- `bypass_llm: true` remains exclusively reserved for Tier D safety-critical
  triggers.
- Physical Tier B triggers must declare either `requires_approval: true` or
  `reasoning_policy: post_action`, never both; a trigger declaring both is
  refused at skill load.
- `requires_approval` is a YAML boolean declared on the trigger. Any other value
  type, and the key on an `actions.available` entry, is refused at skill load.
- `reasoning_policy: post_action` is valid only for Tier B triggers.
- With `post_action`, the runtime dispatches deterministic Tier B default
  actions before invoking local or gateway reasoning.
- `post_action` Tier B triggers must include at least one Tier A default action
  so the runtime has a declared operator follow-up path for successful or
  incomplete explanations.
- Post-action reasoning enriches operator text and audit logs only. It must not
  alter, retry, roll back, or obscure the already-recorded action result.
- If post-action reasoning fails, times out, or no reasoner is available, the
  reasoning audit record must contain `reasoning_status: incomplete` and the
  operator-facing fallback is "Action executed. Explanation unavailable."
  Where the request joined an act another holds, or the trigger names no Tier B
  action, the fallback says that instead of claiming an execution.
- If the Tier B physical action fails, post-action reasoning is skipped, the
  action failure remains in `action_log`, and the reasoning audit record
  contains `reasoning_status: skipped`.
- Tier C and Tier D behavior is unchanged.

Rationale:

- Tier B physical response latency should not depend on LLM latency or model
  availability.
- Tier B needs explicit semantics separate from Tier D's safety bypass.
- Audit records must distinguish "action executed but explanation incomplete"
  from a missing enrichment record.

Cloud sync contract:

- Tier B `action_log` and `reasoning_log` records generated from the same
  event carry the same `correlation_id`. Gateway and ori-cloud sync must use
  this structured ID rather than timestamp proximity matching when joining
  action execution and reasoning enrichment records.

---

## 2026-06-13 — Public SMS Webhook Ingress Requires Signed Bridge Mode

**Status:** Accepted

The runtime keeps token-only SMS webhook authentication for loopback and
existing Africa's Talking deployments, but production public ingress must use a
signed bridge/proxy path. The bridge receives the provider callback and forwards
the raw body to Ori with `x-ori-webhook-signature`,
`x-ori-webhook-timestamp`, and `x-ori-webhook-nonce`.

Rules:

- `actions.sms.incoming_webhook.signature.mode` defaults to `token_only`.
- Public production deployments should use `token_and_hmac` or
  `hmac_required`; HMAC verification happens over the raw HTTP body before JSON
  or form parsing.
- Nonces are replay-protected through `StateStore` when available. The
  in-memory replay cache is only a fallback for tests or ephemeral deployments.
- Remote-command verification remains separate. Webhook HMAC authenticates the
  HTTP envelope; `RemoteCommandVerifier` authenticates state-mutating commands
  inside SMS/WhatsApp payloads.

Rationale: Africa's Talking callbacks do not provide an end-to-end HMAC that
Ori can verify directly. A small signed bridge gives public webhook ingress
message authenticity and replay protection without changing the SMS provider or
weakening offline GSM fallback paths.

---

## 2026-06-01 — Approval Replies Are Not Remote Commands

> **Status (2026-10-28):** Partly superseded. A v1 offline token approves no Tier C and no physical action; a v2 token binds one proposal (`ori/security/offline_tokens.py`). A physical Tier C reply is an approval only once the store commits it.

**Status:** Accepted

Inbound text channels carry two different kinds of operator input: Tier C
approval replies and authenticated remote runtime commands. These must stay
separate because approval replies answer an already-created proposal, while
remote commands attempt to mutate runtime state.

Rules:

- Tier C approval messages must include a short `proposal_id`. Scoped replies
  such as `YES-AB12CD34` and `NO-AB12CD34` are valid only when the suffix
  matches the active proposal.
- Bare remote `YES`/`NO` replies do not approve Tier C by default. They may only
  be accepted in an explicit legacy/test deployment with
  `actions.approval_require_scoped_replies: false`.
- Offline local-console `TOKEN:<value>` approvals remain allowed, but must pass
  the offline token verifier before approving Tier C.
- Structured remote command payloads (`ORI_COMMAND {json}` or raw JSON objects
  containing the remote-command field set) must never be stored or returned as
  approval replies.
- SMS and WhatsApp ingress must route structured commands through
  `RemoteCommandVerifier` and `remote_command_policy` before any runtime side
  effect.
- The local-console approval channel is not a remote command ingress. Structured
  commands found there must be consumed, durably audited, and ignored for
  approval purposes.
- Local-console approval input is strict: scoped `YES-<proposal_id>`, scoped
  `NO-<proposal_id>`, and `TOKEN:<value>` are the only valid forms under the
  hardened default. Unrecognised input must be logged and ignored until the
  proposal times out.

Rationale:

- A command payload must not be able to masquerade as an approval reply and
  accidentally approve a Tier C physical action.
- Proposal IDs prevent delayed replies intended for one Tier C proposal from
  affecting another proposal.
- Keeping local-console approval narrow preserves the offline recovery path
  without creating a second unauthenticated command channel.
- The boundary supports energy and guard deployments where SMS,
  WhatsApp, and local fallback may all be active under degraded connectivity.

---

## 2026-06-01 — Tier C Decisions Must Carry Dataset-Ready Context

**Status:** Accepted

Tier C approval records are a safety audit trail and a future supervised
learning dataset. The runtime must therefore populate them from the real
reasoning and approval flow, not only from direct dispatcher tests.

Rules:

- Elevator dispatch must attach a bounded recent `history_window` to event
  context before Tier C approval logging.
- Runtime sensor events must carry device `site_type`, `location`, and
  `device_timezone` context.
- `ActionDispatcher` remains responsible for writing the Tier C decision row,
  including skill name, trigger name, proposed action, confidence, operator
  decision, latency, safe-default usage, and final action result.
- Tier C export queries must be bounded by `limit` and support optional
  `device_id`, `since_ms`, and `until_ms` filters for future cloud sync.

Rationale:

- Energy and guard deployments need evidence-quality records of operator decisions,
  not just action outcomes.
- Capturing history and site context at runtime avoids fragile reconstruction
  later in the product layer.
- A bounded export primitive prepares cloud/reporting sync without giving the
  product layer direct database access.

---

## 2026-06-01 — Remote Commands Are Bound To Approved Senders

**Status:** Accepted

Remote command authentication requires both a valid command signature and an
approved ingress sender identity. A leaked HMAC secret must not be sufficient to
execute runtime commands from an arbitrary phone number or WhatsApp sender.

Rules:

- `security.remote_commands.allowed_senders` defines approved senders by channel.
- SMS sender identities are normalized to ASCII digits and `+`.
- WhatsApp sender identities are lowercased and whitespace-stripped, in ASCII.
- An inbound sender holding any non-ASCII character normalizes to the empty
  identity, which no allowlist holds. A configured sender drops whitespace of
  any kind first, and one holding a non-ASCII character is refused at load.
- When remote commands are enabled and `allow_unlisted_senders=false`, commands
  from senders outside the channel allowlist must be rejected and audited as
  `sender_not_allowed`.
- Missing allowlists fail closed at verification time. Operators may explicitly
  set `allow_unlisted_senders=true` only for test deployments.
- Sender identity comes from ingress metadata, not from the signed payload body.
- The sender allowlist check fires AFTER HMAC verification, not before. Only a
  caller who already holds the valid shared secret can learn their sender is not
  on the allowlist. Callers without the secret receive a signature-related
  rejection regardless of allowlist status, preventing sender enumeration.

Rationale:

- HMAC verifies command authorship but not operator-channel legitimacy.
- Binding signatures to ingress sender identity limits blast radius if a shared
  secret leaks.
- Fail-closed sender binding is safer for physical actuation commands than
  silently accepting signed commands from unknown phones.

---

## 2026-06-01 — Remote Command Dry Run Is Verified And Audited

**Status:** Accepted

Authenticated executable remote commands may request `args.dry_run=true` to test
operator tooling and runtime preconditions without mutating runtime state. Dry
run is an execution mode, not a verifier bypass.

Rules:

- Dry-run commands must pass the same HMAC verification, timestamp validation,
  replay protection, and attempt audit as normal commands.
- Dry-run execution is allowed only after the command is classified executable
  and command-specific preconditions pass.
- Dry-run execution must not fetch/apply DevicePolicy bundles, refresh remote
  policy, mutate skill config, or write any action-state side effect beyond the
  normal execution audit row.
- Execution audit rows use status `dry_run` and `executed=false`.
- Operator feedback must explicitly say `DRY RUN`.
- Audit-only and unsupported commands do not become executable through dry run.

Rationale:

- Operators need a safe way to test command signing, routing, and runtime
  readiness before sending state-changing maintenance commands.
- Keeping dry run behind the full verifier preserves replay and audit
  guarantees.
- Logging dry run as its own status makes it distinguishable from failed,
  unsupported, and executed commands during incident review.

---

## 2026-06-01 — Remote Command Lockout Tuning Is Configurable, Enforcement Is Not

> **Status (2026-10-28):** Partly superseded. Lockout enforcement exists (`security.remote_commands.lockout.enforcement_enabled`), health reports the configured value, and production posture requires it. The tuning keys below are current.

**Status:** Accepted

Operators may tune advisory remote command lockout risk windows and thresholds
through `security.remote_commands.lockout`, but remote command lockout remains
diagnostic-only. The config exists to adapt health-snapshot sensitivity across
deployment environments without prematurely introducing command blocking.

Rules:

- `security.remote_commands.lockout.risk_window_ms` controls the rejection and
  incident lookback window used for sender risk calculation.
- `state_stale_after_ms` controls when cached sender risk is labelled stale in
  health snapshots.
- `incident_sender_limit` bounds how many recent incident senders are rebuilt
  into runtime health state at startup.
- Incident and rejection thresholds may be tuned, but critical thresholds must
  not be lower than their corresponding elevated thresholds.
- `enforcement_enabled` is accepted only as an explicit no-op. Runtime health
  must report `remote_command_lockout.enforcement_enabled=false` regardless of
  YAML until a future recovery-safe enforcement decision exists.
- Invalid lockout config must fail config validation rather than silently using
  unsafe values.

Rationale:

- Different deployments may need different advisory sensitivity, especially
  when SMS delivery quality or operator phone number rotation varies.
- Tuning diagnostic thresholds does not carry the same safety risk as active
  lockout.
- Keeping enforcement hard-disabled prevents a config-only change from blocking
  the only available recovery channel.

---

## 2026-06-01 — Remote Command Lockout Health Rebuilds From Persisted Incidents

> **Status (2026-10-28):** Partly superseded. The rebuild is current; enforcement is now configurable and required in production.

**Status:** Accepted

Advisory remote command lockout state is cached in memory for health snapshots,
but the source of truth for abuse history is the persisted
`remote_command_security_incident_log`. On runtime startup, recent persisted
incident senders must be reloaded and re-evaluated so diagnostics survive
process restarts.

Rules:

- Runtime startup rebuilds `_remote_command_lockout_states` after `StateStore`
  opens and before health snapshots are served.
- Only recent incident senders within the advisory lockout risk window are
  reloaded.
- Rebuilt states remain advisory. Enforcement stays disabled.
- Rebuild failures must not prevent runtime startup.
- Health freshness metadata still applies to rebuilt sender states.

Rationale:

- Losing advisory abuse state on restart makes diagnostics misleading after a
  crash, power loss, or operator-initiated restart.
- The persisted incident log already contains the sender identities needed to
  rebuild risk without scanning every remote command attempt.
- Keeping the rebuild bounded to recent incidents avoids unbounded health
  snapshot growth.

---

## 2026-06-01 — Remote Command Lockout Health State Can Be Stale

> **Status (2026-10-28):** Partly superseded. Enforcement is live, and re-evaluates per command rather than reading stale health state.

**Status:** Accepted

Advisory remote command lockout state is updated when abuse incidents fire, not
on every inbound command. Health snapshots must therefore label sender risk
entries as fresh or stale instead of implying that a cached state is current
forever.

Rules:

- Runtime health snapshots include `remote_command_lockout.stale_after_ms`.
- Each sender entry includes `stale`.
- Stale sender entries remain visible for diagnostics.
- Stale advisory risk must not be used for enforcement.
- Enforcement remains disabled until a future recovery-safe lockout decision
  defines active re-evaluation, expiry, and recovery behavior.

Rationale:

- Re-evaluating lockout risk on every command would add database work to the
  common path before enforcement exists.
- Keeping stale entries visible helps operators understand recent abuse history.
- Explicit freshness metadata prevents health consumers from treating cached
  advisory risk as a live enforcement signal.

---

## 2026-06-01 — Remote Command Lockout Is Advisory Until Recovery Is Designed

> **Status (2026-10-28):** Superseded. Lockout is enforced when `enforcement_enabled: true` (`ori/security/remote_commands/lockout.py`, `ori/runtime/_remote_commands.py`) and production posture requires it. No later entry records the recovery and override design this entry asked for.

**Status:** Accepted

Remote command abuse incidents now feed a sender risk calculation, but the
runtime must not enforce command lockout yet. The runtime exposes risk levels so
operators and local diagnostics can see when a sender is dangerous, while valid
signed commands remain usable for recovery and maintenance.

Rules:

- Sender lockout risk is calculated from recent rejected command volume and
  recent `remote_command_security_incident_log` entries.
- Risk levels are `normal`, `elevated`, and `critical`.
- `critical` risk does not currently block authenticated commands.
- `remote_command_lockout.enforcement_enabled` must remain `false` until a
  future decision defines recovery commands, expiry behavior, operator override,
  and safe handling when the locked sender is the only available operator path.
- Runtime health snapshots must expose the current advisory sender risk state.
- Any future enforcement must preserve Tier D safety and must not prevent
  authenticated recovery commands from restoring safe operation.

Rationale:

- Locking out the only reachable operator channel can turn an abuse response into
  an availability or safety failure.
- Visibility can ship before enforcement. Operators get diagnostic signal now
  without losing remote recovery access.
- Enforcement needs a separate safety review because remote commands can update
  policies and thresholds that may be required to restore safe behavior.

---

## 2026-06-01 — Remote Command Abuse Incidents Escalate Separately From Throttling

> **Status (2026-10-28):** Partly superseded. Incident counts now feed critical risk, which blocks the sender under enforcement. The incident-log rules are current.

**Status:** Accepted

Remote command rejection-feedback throttling is an abuse signal, not only a
transport concern. When the threshold is crossed for a sender/window, the runtime
must record a durable security incident and, when runtime alerting is available,
emit a Tier A operator alert.

Rules:

- `remote_command_log` remains the complete per-attempt audit trail.
- `remote_command_security_incident_log` records first suppression per
  `channel`/`from_number`/time-window bucket. Duplicate suppressed attempts in
  the same bucket must not create duplicate incidents.
- Incident logging is best-effort and must not block command verification,
  attempt audit, accepted command execution, or Tier C approval replies.
- Incident escalation must not lock out valid signed commands. Lockout policy is
  a separate future decision with a higher safety bar.
- Runtime operator alerting is Tier A. It warns the operator that remote command
  feedback was throttled because repeated rejected commands were detected.
- If runtime alerting is unavailable, the durable incident log is still the
  authoritative escalation record.

Rationale:

- Repeated rejected remote commands may indicate operator misconfiguration,
  credential probing, or active abuse.
- Separating per-attempt logs from incident logs avoids alert fatigue while
  preserving forensic detail.
- Valid signed commands must remain possible during an incident unless a future
  lockout policy explicitly defines safe recovery behavior.

---

## 2026-06-01 — Remote Command Rejection Feedback Is Throttled

**Status:** Accepted

Remote command ingress must continue auditing every accepted and rejected command
attempt, but SMS and WhatsApp should suppress repeated generic rejection replies
from the same sender once the sender crosses the abuse threshold.

Rules:

- Audit remains authoritative. Every structured remote command attempt is logged
  to `remote_command_log`, including rejected attempts.
- Sender identity is part of the audit key: `channel` plus `from_number`.
- Generic rejection feedback is sent for the first 5 rejected remote commands
  from the same `channel`/`from_number` within 10 minutes.
- Once the threshold is crossed, additional generic rejection feedback is
  suppressed for that sender/window while audit logging continues.
- Accepted commands, execution feedback, and plain Tier C approval replies
  (`YES`/`NO`) are not throttled by this rejection-feedback guard.
- Throttle lookup failures fail open for feedback only. They must not prevent
  verification, audit logging, or command execution policy evaluation.

Rationale:

- Rejected remote commands can otherwise become an SMS/WhatsApp spam vector or a
  low-grade verifier oracle.
- The operator still receives initial rejection feedback for honest mistakes.
- The audit trail remains complete for incident review and future lockout policy.

---

## 2026-06-01 — Remote Command Execution Feedback Is Best-Effort

**Status:** Accepted

After an authenticated remote command is handed to the runtime execution policy,
SMS and WhatsApp ingress should send a concise operator-facing response that
states whether the command executed, failed preconditions, failed execution,
is unsupported, or remains audit-only.

Rules:

- Execution/audit state is authoritative in `remote_command_execution_log`.
- Feedback delivery is best-effort and must not change the command execution
  result.
- Authentication failures receive only a generic rejection response. Channel
  responses must not reveal exact verifier reasons such as `missing_signature`,
  `invalid_signature`, or `replay_detected`.
- Scoped Tier C approval replies (`YES-<proposal_id>`/`NO-<proposal_id>`) must
  remain unaffected.
- Response messages must be short enough for SMS transport and safe for
  WhatsApp reuse.

Rationale:

- Operators need closure for state-changing remote commands.
- A failed notification must not cause a successfully executed command to be
  marked failed.
- Generic rejection responses avoid giving attackers an oracle for verifier
  internals.

---

## 2026-05-31 — SET_THRESHOLD Remote Command Handler Spec

> **Status (2026-10-28):** Current. Its "AGENTS.md §13" references now mean AGENTS.md security invariant 12.

**Status:** Accepted

`SET_THRESHOLD` allows an authenticated operator to adjust a numeric skill
configuration key at runtime without restarting the device. The change takes
effect on the next rule evaluation for that skill.

**Command args:**

- `skill_name` (string, required): name of the skill that owns the key
  (e.g. `"energy-anomaly-detector"`).
- `threshold_key` (string, required): the config key to modify (e.g.
  `"dangerous_overcurrent_threshold"`). The key must already exist in the skill's
  config at startup; new keys may not be created remotely.
- `value` (number, required): new numeric value. Must be a positive, finite number.

**Tier D key identification:**
Any skill config key whose name appears as a bare variable reference in a Tier D
trigger condition (`action_tier: D`) is a Tier D threshold key. Detection uses
AST Name-node extraction on the condition string. Example: the condition
`"value > dangerous_overcurrent_threshold"` makes `dangerous_overcurrent_threshold`
a Tier D key.

**Tier D startup-sensitivity invariant (AGENTS.md §13):**
For Tier D threshold keys, the new value must not make the Tier D trigger less
sensitive than the value present in the skill config when the skill was first
loaded at runtime startup. The startup value is captured once at first skill load
and is immutable thereafter. This guard applies regardless of whether a Tier D
condition is currently active.

Examples:

- `value > dangerous_overcurrent_threshold`: the remote value must not be higher
  than startup.
- `value < low_voltage_threshold`: the remote value must not be lower than
  startup.
- Complex Tier D expressions whose sensitivity direction cannot be proven are
  rejected for remote changes. Those changes require local config or a signed
  maintenance workflow.

**Active suppression invariant (AGENTS.md §13):**
If the new value is greater than the current runtime value (raising the threshold)
and any recent sensor reading associated with the skill falls in the range
`(current_value, new_value]`, the change would suppress an active or borderline
Tier D condition and must be rejected. The check uses the most recent reading from
each sensor whose type matches the skill's `sensors_required`.

**Non-Tier-D keys:**
Keys that do not appear in any Tier D trigger condition may be changed to any
positive finite number. No Tier D startup-sensitivity guard and no active
suppression check apply.

**Atomicity:**
The change is applied in-place to the `Skill.config` dict in memory. There is no
on-disk write and no config file reload. The startup-captured values remain
unchanged as the Tier D startup-safety baseline.

**Precondition rejections (all logged and audited):**

- runtime config or loaded skills unavailable
- `skill_name` not found in loaded skills
- `threshold_key` not present in skill config
- `value` is not a positive finite number
- value would make a Tier D key less sensitive than startup config
- the runtime cannot prove a Tier D key's safe sensitivity direction
- change would suppress an active or borderline Tier D condition

---

## 2026-05-31 — Remote APPLY_POLICY Uses Fetch-Then-Verify

**Status:** Accepted

Remote `APPLY_POLICY` must not carry an inline DevicePolicy bundle as the command
payload. The remote command may carry only a reference to the policy bundle, such
as a fetch URL and expected content hash. The runtime must fetch the bundle,
verify that the fetched bytes match the expected hash, and then pass the bundle
through the existing signed DevicePolicy verification chain before applying it.

Rationale:

- SMS payload size limits make inline policy delivery impractical for real
  DevicePolicy bundles.
- Remote command channels should remain authenticated triggers, not privileged
  data carriers.
- Fetch-then-verify reuses the existing policy path: HTTPS transport, device
  authentication, Ed25519 signature verification, timestamp skew checks, and
  monotonic policy-version protection, as `device-policy/v2.md` in `ori-specs`
  specifies them.
- Inline policy application would create a second policy injection surface and
  increase the chance of bypassing existing verification invariants.

Implementation:

- `APPLY_POLICY` may execute only when the authenticated command supplies
  `args.url` and `args.sha256`.
- The URL must use HTTPS.
- The fetched bytes must match the supplied SHA-256 digest before JSON parsing.
- The decoded bundle must then pass the same signed DevicePolicy verification
  chain used by remote policy refresh before the runtime applies it.
- Rejections keep the current policy in place and are audited.
- The device's policy bearer token is forwarded to the reference URL. The URL
  must be within the operator's trust boundary. If the HMAC shared secret is
  ever compromised, an attacker could direct the device to exfiltrate the
  bearer token by supplying a URL they control.

---

## 2026-06-06 — Sensitive MQTT Export Payloads Are Encrypted Above Broker Layer

**Status:** Accepted

Runtime-gateway export responses that carry historical or audit data must be
optionally encrypted at the application layer before publishing to MQTT.

Rules:

- `gateway.encryption.enabled` requires `gateway.auth.enabled`. Encryption
  without authenticated, replay-checked envelopes is not a supported runtime
  posture.
- Sensitive export responses are `sensor_history`, `action_log`,
  `reasoning_log`, and `tier_c_decision_log`.
- Sensitive export payloads are encrypted with AES-GCM before the HMAC envelope
  is applied. The broker sees routing metadata and ciphertext, not `items` or
  audit rows.
- The AES-GCM key is derived from the gateway shared secret using HKDF domain
  separation. The raw HMAC key is not reused directly as the encryption key.
- Health export responses may remain plaintext operational posture.
- Gateway support must decrypt the encrypted response envelope before this is
  enabled in production deployments.

Rationale:

TLS protects the network pipe, but a broker or broker credential compromise can
still expose plaintext JSON routed through MQTT. HMAC proves authenticity and
freshness, but does not hide data. Application-layer encryption protects
historical sensor readings, action logs, reasoning logs, and Tier C approval
audit rows from broker-side plaintext exposure while keeping the runtime-gateway
contract provider-neutral and LAN-compatible.

---

## 2026-06-08 — Alert Outbox Health Is Runtime Health

> **Status (2026-10-28):** Partly superseded. The split is now mandatory versus optional notices: only an optional notice may be withheld, capped or abandoned (`ori/actions/alert_delivery.py`).

**Status:** Accepted

Failed operator notifications are queued locally and retried by the runtime.
The retry policy and backlog state are part of runtime health because delayed
alerts affect operator visibility even when physical safety actions remain
local and deterministic.

Rules:

- `actions.alert_outbox` owns retry interval, retry batch size, non-Tier-D
  abandonment threshold, and Tier D critical warning threshold.
- Runtime health snapshots expose retry policy, pending/failed backlog count,
  oldest queued alert timestamp, and oldest queued alert age.
- Empty outbox snapshots report zero backlog and `null` oldest age/timestamp.
- Tier D action execution never depends on notification delivery. Tier D alerts
  keep retrying and log critical warnings after the configured threshold.
- Non-Tier-D alerts may be abandoned after the configured failed-attempt limit.

Rationale:

Internet reachability affects operator visibility, not action authority. The
gateway needs a structured health signal to surface degraded notification
delivery at site level without inferring it from logs or reading SQLite
directly.

---

## 2026-06-08 — Context-Aware Suppression Uses Deterministic History

**Status:** Accepted

Ori may suppress or soften false-positive anomaly reasoning when a reading
matches the site's historical rhythm for the same local weekday and hour. This
is implemented as a bounded StateStore history primitive, not as an NN
classifier, LLM confidence signal, or cloud reasoning call.

Rules:

- Same-weekday/hour baselines use site-local timezone semantics, not UTC
  SQLite bucketing.
- Multi-week comparisons use the hourly compaction tier. Raw history is too
  short-lived and daily compaction is too coarse for hour-of-day patterns.
- Baseline results include `usable`, `covered_weeks`, and `sample_count` so
  skills fail closed when coverage is weak.
- Compaction from 5-minute to hourly and hourly to daily must use weighted
  averages: `SUM(avg_value * sample_count) / SUM(sample_count)`.
- The weighted compaction fix applies to future compaction runs only; the
  runtime does not retroactively recompute existing compacted rows.
- Tier D safety cutoffs are never suppressed by contextual baselines.

Rationale:

The product claim that Ori learns a site's rhythm should be backed by cheap,
explainable local history. A recurring Monday-morning AC load can be treated
differently from the same draw at an unusual time without asking an LLM to
guess or trusting model-reported confidence.

---

## 2026-06-08 — Retail Occupancy Optimizer Uses Occupancy-Gated Actuation

> **Status (2026-10-28):** Partly superseded. The skill ships notifications only; no load-shed or HVAC action exists, and no deployment setting binds one (CLAUDE.md, Skills).

**Status:** Accepted

Retail energy optimisation combines occupancy and total-power context before
requesting or executing physical energy actions. The runtime treats occupancy
as an actuation guard, not as a safety override.

Rules:

- Business-hours empty/high-load conditions are Tier C. The runtime requests
  operator approval before eco-mode or similar hard physical changes.
- Off-hours empty/high-load conditions may be Tier B with
  `reasoning_policy: post_action`. The deterministic load-shed action executes
  first and reasoning enriches the operator/audit message after execution.
- The Tier B path must include a Tier A follow-up notification default.
- Missing occupancy state, stale power state, or missing power baseline history
  fails closed and does not trigger physical actuation.
- Deployment-specific physical actions such as HVAC eco mode or non-critical
  load shedding are explicit skill capabilities and must be mapped to real
  executors in site configuration before production use.
- Tier D safety remains unrelated and cannot be suppressed by occupancy context.

Rationale:

The skill makes Ori commercially useful for SMEs by reducing wasted overnight
energy while preserving actuation trust during business hours, where occupancy
sensors can be wrong and customers may still be using the space.

---

## 2026-06-08 — ContextEnricher Enriches Prompts, Not Safety Decisions

**Status:** Accepted

The runtime ContextEnricher appends a bounded snapshot of recent peer-sensor
readings to prompts before local SLM or gateway inference. It improves
reasoning quality by giving the model cross-sensor context, but it must never
influence safety decisions or Tier D behaviour.

Rules:

- `reasoning.context_enricher.enabled` defaults to `false`. Enrichment is
  opt-in per deployment.
- Staleness is evaluated at prompt-build time, not at sensor-event-emit time.
  A reading that was fresh when it fired may be stale by the time the prompt
  is assembled; `staleness_window_ms` enforces the freshness window at the
  moment the LLM is called.
- The snapshot is bounded by `max_entries` (1–20, default 5). The DB query
  returns at most `max_entries` rows ordered by `sensor_id` for deterministic
  prompt output.
- `include_sources` is applied in Python after the DB query. An empty list
  admits all sources; a non-empty list admits only the named adapter sources.
  This avoids JSON extraction in SQLite and keeps the query consistent with
  existing `metadata` handling.
- All injected field values (sensor_id, sensor_type, value, unit, quality)
  are sanitised with `re.sub(r"[^\w\s\-\./°%]", "", ...)` before insertion,
  matching the sanitisation applied to triggering-event fields in
  `_build_prompt`.
- Enrichment failure is unconditionally silent: any exception logs a WARNING
  and returns the original prompt. The runtime must never halt or degrade
  safety behaviour because a snapshot query failed.
- Tier D triggers exit the rule engine with `bypass_llm: true` before
  `_build_prompt` is called. The enricher is therefore never invoked on
  safety-critical paths by construction, not by an explicit guard.
- The enricher does not fetch internet data, does not call any LLM, and does
  not add cloud SDK dependencies to the runtime.

Rationale:

- A multi-sensor site (current + voltage + temperature) yields better
  reasoning when the model knows all three values, not just the one that
  triggered the event. Cross-sensor snapshots give the SLM and gateway
  reasoner context comparable to what a human operator would consider.
- Prompt-build-time freshness is the correct semantic: a stale peer reading
  could mislead the model into reasoning about a state that no longer exists.
  Event-emit-time freshness would allow arbitrarily old readings into the
  prompt if the event loop is busy.
- Bounded, deterministic output (ORDER BY sensor_id, LIMIT max_entries)
  prevents prompt length from growing unboundedly as a deployment adds sensors.

---

## 2026-06-10 — Gateway Heartbeat MQTT Subscription and Auth

> **Status (2026-10-28):** Partly superseded. Staging and production refuse auth-disabled brokers, loopback included; only development accepts unsigned heartbeats. Replay protection is gateway-api/v2's persistent store. Under gateway-api/v3 (2026-12-23) the gateway heartbeat is per device on `ori/{device_id}/gateway/health`, signed under that device's secret with the topic's `device_id` and an empty `request_id`; `verify_broadcast` and the site-wide topic are gone.

**Status:** Accepted

Rules:

- `MqttGatewayHeartbeatSubscriber` subscribes to `ori/gateway/health` and
  calls `CapabilityPostureTracker.record_gateway_heartbeat(timestamp_ms)`
  directly via `loop.call_soon_threadsafe` for each valid heartbeat received.
  The sensor `EventBus` is not used; the heartbeat is an infrastructure liveness
  signal, not sensor data.
- When `gateway.auth.enabled: true`, each heartbeat payload is verified by
  `GatewayMessageAuthenticator.verify_broadcast` before posture is updated.
  Heartbeats that fail HMAC verification, timestamp skew, or replay checks are
  discarded with a WARNING.
- `gateway.auth.enabled: true` is the production recommendation. When enabled,
  unsigned heartbeats are rejected in code regardless of broker configuration.
- When `gateway.auth.enabled: false` (the default for initial LAN setup),
  unsigned heartbeats are accepted. The security guarantee is then conditional
  on the broker ACL being correctly configured to restrict `topic write
  ori/gateway/health` to the gateway's MQTT user only (see
  `docs/MQTT_SECURITY.md`). A misconfigured or absent ACL allows any LAN client
  to spoof a heartbeat and cause reasoning-quality degradation (gateway escalation
  times out, falls back to local SLM). This is not a safety failure — Tier D and
  action tier authority are unaffected — but `auth.enabled: false` is a
  convenience default, not a production-endorsed posture.
- `verify_broadcast` uses the same shared secret as `verify` but omits
  `device_id` binding. Replay key: `message_type + signed_at_ms + signature`.
  Device binding is not required on a site-wide broadcast topic: the threat is
  stale replay (making the runtime believe the gateway is alive when it is not),
  which is addressed by timestamp skew and replay TTL.
- Rejection tests for unsigned, stale, and replayed heartbeats are in
  `tests/test_gateway_heartbeat.py`.

Rationale:

- Gateway liveness is tracked via TTL-based `_is_gateway_reachable`: the
  runtime does not initiate any probe to verify gateway health. The heartbeat
  subscription is the only signal path for `gateway_reachable` in
  `CapabilityPosture`. Without it, the elevator silently misroutes Tier 3
  escalations on idle sites — the TTL expires with no implicit liveness signal.
- The gateway is a separate process on a separate machine. The heartbeat is a
  cross-process infrastructure signal; routing it through the sensor `EventBus`
  would conflate two semantically different event streams and expose it to
  wildcard skill subscribers that assume `event.reading` is set. The direct call
  to `record_gateway_heartbeat` is the correct interface — the heartbeat module
  is in the gateway package and knows exactly what it is updating.
- `verify_broadcast` is a distinct method from `verify` because the two
  verification paths have different trust models: per-device reasoning and export
  envelopes bind to `device_id` to prevent cross-device replay; a site-wide
  broadcast does not require device scoping. Both methods share the same HMAC
  key and replay cache, so a compromise of one does not require changes to the
  other.

Security posture when `gateway.auth.enabled: false` (not recommended for production):

- A spoofed heartbeat corrupts `_last_gateway_heartbeat_ms` and makes the
  elevator treat the gateway as reachable when it is not. The elevator then
  attempts Tier 3 escalation, burns the full reasoning timeout budget, and
  falls back to local SLM. This is a functional attack on reasoning quality:
  gateway escalation exists precisely to improve reasoning; the only acceptable
  cause of escalation failure is genuine gateway unavailability within timeout
  limits, not a forged liveness signal.
- Tier D is unaffected by gateway availability by construction; physical safety
  is not compromised. But reasoning quality is the operational value of Tier 3,
  and corrupting gateway liveness state undermines it in a way that is
  indistinguishable from a real outage.
- `auth.enabled: false` is only appropriate for controlled initial setup on a
  site where broker ACL correctness is guaranteed and the gateway is not yet
  configured to sign heartbeats. Any deployment where gateway reasoning quality
  matters must enable auth.

---

## 2026-06-11 — Runtime Node Heartbeat Is Gateway Infrastructure, Not Sensor Data

**Status:** Accepted

> **Status (2026-12-23):** Partly superseded. The gateway heartbeat is per device on `ori/{device_id}/gateway/health` (gateway-api/v3).

Rules:

- The gateway heartbeat (`ori/gateway/health`) tells each runtime whether the
  gateway is reachable.
- The runtime node heartbeat (`ori/{device_id}/runtime/heartbeat`) tells the
  gateway whether a runtime node is alive.
- Runtime node heartbeat payloads are device-scoped and include `device_id`,
  `status`, `last_seen_ms`, `gateway_seen_ms`, and `active_triggers`.
  `gateway_seen_ms` is set to `0` by the runtime and stamped by the gateway when
  it receives the payload.
- Runtime node heartbeat is not routed through the sensor `EventBus`. It is
  gateway infrastructure, not skill input or sensor data.
- When `gateway.auth.enabled: true`, runtime node heartbeat payloads are signed
  with the regular device-bound gateway HMAC envelope using message type
  `runtime.heartbeat`.
- Heartbeat publishes must use `retain=false`; a retained node heartbeat can
  make the gateway believe a disconnected runtime is still alive.

Rationale:

Gateway reachability and runtime liveness are opposite directions of the same
site-health relationship, but they are not the same signal. Keeping them on
separate MQTT topics avoids conflating posture consumed by the runtime with node
state consumed by the gateway. Keeping both out of the sensor EventBus preserves
the sensor/skill boundary and avoids wildcard skill handlers seeing
infrastructure-only payloads.

---

## 2026-06-14 — Production Security Posture Fails Closed

> **Status (2026-10-28):** Partly superseded. Gateway auth and encryption are required on every enabled broker, loopback included; TLS and credentials stay non-loopback only. Posture also requires lockout enforcement and a signed config.

**Status:** Accepted

Development and loopback deployments may use warning-only security posture so a
developer can run the runtime locally without provisioning a full site broker,
certificates, or signed webhook bridge. Production deployments must fail closed
before runtime startup if the network/security posture is unsafe.

Production posture is enabled by either:

- `device.deployment_profile: staging`
- `device.deployment_profile: production`
- `security.enforce_production_posture: true`

`security.enforce_production_posture: false` does not weaken `staging` or
`production` profiles. `development` is the only relaxed profile.

Rules enforced at config load:

- `security.skills.require_signed` must be true. First-party repo-bundled
  skills may still use `signature: bundled`; local/non-core skills require
  verified Ed25519 signatures. (Superseded in part by 2026-08-15 below: skills
  that do not ship with the runtime now verify regardless of this setting, and
  "first-party" means packaged with the runtime rather than merely outside
  `~/.ori/skills`.)
- Non-loopback gateway brokers require TLS (`mqtts://` or
  `gateway.tls.enabled: true`).
- Non-loopback gateway brokers require gateway HMAC envelopes
  (`gateway.auth.enabled: true`).
- Non-loopback gateway brokers require encrypted sensitive exports
  (`gateway.encryption.enabled: true`) so a compromised broker cannot read
  historical sensor/action/reasoning data.
- Public SMS webhook ingress must not run in `token_only` mode. Internet-facing
  webhook deployments must use `token_and_hmac` or `hmac_required` through a
  signing bridge/proxy.
- Remote commands must not allow unlisted senders in production. If remote
  commands are enabled, the sender allowlist must be populated.

Non-goals:

- This does not prove Mosquitto ACLs are correctly configured. Broker ACLs,
  anonymous-client disablement, VLAN/LAN isolation, and firewall rules remain
  deployment responsibilities documented in `docs/MQTT_SECURITY.md`.
- This does not solve Africa's Talking carrier-level sender spoofing. Runtime
  sender allowlisting reduces application-layer spoofing, but public webhook
  deployments still need provider IP allowlisting, firewalling, or a signing
  bridge.
- This does not add live in-band key rotation. Gateway, webhook, and
  remote-command HMAC secrets rotate through configuration/environment changes
  and restart.
- This does not add SQLCipher or row-level database encryption. SQLite
  encryption-at-rest is enforced as filesystem posture in the separate decision
  below.

---

## 2026-06-14 — SQLite At-Rest Protection Uses Filesystem Posture

**Status:** Accepted

The runtime continues to use Python's standard `sqlite3` module. It does not
depend on SQLCipher or custom row-level encryption for v1 because that would
increase Pi deployment complexity, wheel build risk, and dependency surface for
the safety-critical runtime.

Instead, production/staging posture requires the operator to declare that the
SQLite database lives on encrypted storage:

- `state.encryption.mode: filesystem_required`
- either `state.encryption.marker_file` points to an existing deployment-created
  marker file, or the state store (beside the configuration, by the
  installation layout) is under one of
  `state.encryption.encrypted_path_prefixes`

This is an explicit deployment attestation, not a cryptographic proof. The
runtime can fail closed when the configured posture is absent or inconsistent,
and runtime health exports whether the configured posture is satisfied without
leaking local filesystem paths.

The marker file check is intentionally a startup-time liveness probe, not just
syntax validation. If the encrypted volume is not mounted and the marker is
missing, production config load fails before SQLite is opened.

Rationale:

- Encrypted filesystem/mounts are the normal operational control for Pi-class
  devices with physically accessible storage.
- SQLCipher can be revisited later if a deployment requires portable encrypted
  DB files independent of disk encryption.
- Adding SQLCipher now would create native dependency and migration risk without
  changing Tier D safety behavior.

Non-goals:

- This does not validate the underlying kernel/disk encryption mechanism.
- This does not encrypt individual rows or exports. MQTT export payload
  encryption remains handled separately by gateway export encryption.
- This does not protect a running unlocked device from a privileged local
  attacker.

---

## 2026-06-14 — Gateway Broker Posture Is Declared, Not Probed

**Status:** Accepted

The runtime cannot reliably prove Mosquitto or another MQTT broker has
anonymous clients disabled, per-device ACLs loaded, retained-message policy
correct, or network isolation in place. Those are broker/deployment controls.

Production/staging posture therefore requires an explicit broker posture
declaration for non-loopback gateway brokers:

- `gateway.broker_posture.deployment_check: required`
- `gateway.broker_posture.anonymous_access: disabled`
- `gateway.broker_posture.require_credentials: true`
- `gateway.broker_posture.acl_policy: per_device_required`
- `gateway.broker_url` must include MQTT username and password

This is an operator/deployment attestation. It prevents accidental production
configs that use a LAN broker as if it were hardened while still preserving the
runtime/gateway boundary: the runtime does not read Mosquitto files, inspect
broker ACLs, or require broker-specific APIs.

Runtime health exports the declared posture without exposing credentials so the
gateway/cloud layer can surface incomplete broker hardening at site level.

Non-goals:

- This does not validate the broker ACL file contents.
- This does not prove anonymous access is disabled at the broker process.
- This does not replace `docs/MQTT_SECURITY.md` deployment hardening.
- Gateway/deployment tooling should still implement real broker config checks
  where it has access to broker files or admin APIs.

---

## 2026-06-14 — HMAC Secret Rotation Uses Verify-Only Previous Secrets

**Status:** Accepted

Runtime HMAC channels support restart-based secret rotation with a primary
current secret and an optional previous secret:

- runtime-gateway MQTT envelopes:
  `gateway.auth.shared_secret_env` and
  `gateway.auth.previous_shared_secret_env`
- remote commands:
  `security.remote_commands.hmac_secret_env` and
  `security.remote_commands.previous_hmac_secret_env`
- public SMS webhook ingress:
  `actions.sms.incoming_webhook.signature.shared_secret` and
  `actions.sms.incoming_webhook.signature.previous_shared_secret`

The runtime signs new outbound messages with the current secret only. Inbound
verification accepts current first, then previous. Previous-secret acceptance is
verify-only and exists to let a site rotate without a simultaneous cutover of
every producer/consumer.

Remote command acceptance with the previous secret is audited as
`accepted_previous_secret`. Webhook verification returns
`accepted_previous_secret` for the same reason. Gateway MQTT verification does
not change the payload contract; previous-secret use is an operational rotation
state, not a message field.

Current and previous secrets must differ. A previous-secret environment variable
that is configured but empty is ignored with a runtime warning.

Rationale:

- The runtime already requires restarts for most deployment secret changes.
  Adding dual-secret verification provides practical field rotation without
  introducing an in-band key-management protocol.
- Signing with only the current secret prevents the old secret from continuing
  to propagate after a runtime has been rotated.
- Time-based grace windows are intentionally omitted until there is a durable
  rotation-start marker. A process-start-relative grace window would be
  misleading after restarts.

Non-goal:

- This is not live automatic key rotation. ori-cloud/gateway-managed rotation,
  key version IDs, and fleet-wide rollout status remain future platform work.

---

## 2026-06-14 — SMS Webhook Carrier Identity Is A Deployment Boundary

**Status:** Accepted

Runtime SMS webhook verification is split across two layers:

- Runtime-owned HTTP envelope controls: header token auth, optional raw-body
  HMAC, timestamp skew checks, nonce replay protection, source CIDR
  allowlisting, request-size limits, and sender allowlisting for approval
  messages.
- Deployment-owned carrier/provider controls: firewall allowlists, reverse
  proxies, provider-origin verification, and optional signing bridges.

Africa's Talking does not natively provide an Ori HMAC signature header, and the
`from` field delivered by carrier infrastructure is not a cryptographic proof of
operator identity. Runtime sender allowlisting is still mandatory, but it cannot
by itself defeat carrier-level sender spoofing.

The preferred production topology is therefore:

```text
Africa's Talking -> signing bridge/reverse proxy -> runtime localhost webhook
```

The signing bridge verifies provider/network constraints, forwards the raw body
to the runtime, and adds Ori HMAC headers. Direct public runtime webhook ingress
is allowed only when production posture uses HMAC mode plus source CIDR
allowlisting.

Production/staging posture fails closed for public token-only webhook ingress.
Development configs remain warning-only so local and constrained test setups can
run, but startup logs flag non-loopback token-only or non-allowlisted webhook
hosts as unsafe.

Non-goals:

- The runtime does not validate Africa's Talking account configuration.
- The runtime does not maintain provider IP range lists automatically.
- The runtime does not prove carrier-origin sender identity.
- The runtime does not replace firewall or reverse-proxy controls.

---

## 2026-07-10 — Rust Is For Stable Kernels, Not A Runtime Rewrite

**Status:** Accepted

**Supersedes:** the early Phase 2 migration sketch that listed the HAL as the
first Rust migration target ("high I/O frequency... benefits most from
zero-overhead threading") and the EventBus as second.

The runtime stays a Python modular monolith. Rust is reserved for small,
semantically frozen kernels where Python's failure modes have physical or
evidentiary consequences.

Decisions:

- **The general adapter HAL stays Python — permanently, not "for now".** The
  adapter surface is the highest-churn code in the repo (every new inverter,
  meter, and protocol lands here) and the primary community-contribution
  surface. Freezing it in Rust would raise contribution friction exactly
  where the open-core strategy needs it lowest. This reverses the earlier
  migration plan; the community argument outranks the I/O-throughput argument
  at real sensor rates (~1 Hz). Rust may own narrow safety-kernel I/O paths
  that are not part of the community adapter surface; those are kernel
  internals, not HAL adapters.
- **EventBus stays Python.** It is async orchestration glue coupled to skills
  and hooks, which are Python-facing by design. A Rust EventBus buys
  microseconds at IoT event rates and costs a hostile FFI boundary.
- **Rust targets, in order:** (1) the verifiable evidence chain (already built
  as a separate crate), (2) a deterministic Tier D safety kernel, (3) selected
  low-level safety I/O paths only as the kernel needs them. The deduplicator
  joins the kernel only as part of its deterministic input path, not as a
  standalone rewrite.

Rationale for the safety kernel: on intermittent power, devices restart
constantly and the Python runtime takes seconds to tens of seconds to boot
(config, DB, local model load). During that window Tier D evaluation is
absent; a commissioned fail-safe relay/contactor installation can cover the
de-energised default, but active hazard evaluation is absent until the
runtime is up — and NC wiring alone does not prove fail-safe behaviour for
energise-to-trip or incorrectly wired downstream installations. A Rust kernel
boots in milliseconds and holds the safety line through brownout cycles and
Python crashes.

Phasing and versioning:

- v2.x: hardened Python runtime; evidence-chain signing lands as additive
  minor releases. Release notes must distinguish v2 hardening from future
  Rust authority.
- v3.0.0: the Rust safety kernel becomes authoritative for Tier D. Before the
  authority flip, the kernel runs in shadow mode with Python authoritative,
  and the flip requires ALL of:
  - zero unexplained divergences between the Rust kernel and the Python rule
    engine across a full replay of the recorded event corpus from all live
    sites;
  - 30 consecutive live deployment days in shadow mode;
  - a minimum of 250,000 rule evaluations observed in shadow mode;
  - a minimum of 50 Tier D boundary evaluations, from replay or labelled
    synthetic injection (injection must be logged as such);
  - every divergence classified and signed off — "zero divergences" may not
    be satisfied by zero evaluations.
- **Amended 2026-10-02 — the criteria are gated on evidence, never on a
  customer.** A live deployment is any commissioned representative deployment
  running the release-owned typed safety profiles, or a release-owned
  long-running qualification site on reference hardware. Only evaluations of
  those profiles on commissioned inputs count; legacy skill conditions and
  synthetic injection are labelled, and injection counts only toward the
  boundary criterion. Shadow agreement proves decision equivalence, not
  wiring or physical outcome, so the authority flip also requires the
  reference hardware-in-the-loop acceptance on the authoritative path. No
  milestone before v3.0.0 depends on a particular site, and v3.0.0 waits
  rather than lowering a criterion.

Non-goals:

- No broad rewrite of runtime.py, skills, actions, or reasoning orchestration.
- No Rust in the skills SDK or hooks surface.

---

## 2026-07-10 — The Evidence Chain Is Core Infrastructure, Consumed As A Pinned Dependency

**Status:** Accepted

The private evidence chain (device-side Ed25519 signing + hash-chain ledger,
built as a separate artifact) is core runtime infrastructure, not an optional
feature, because **signed evidence cannot be backfilled**: an event not signed
at emission time is permanently unverifiable to any third-party verifier
(insurers, auditors, financiers). The start date of on-device signing is the
one irreversible clock in the roadmap; export, ingestion, and receipt
verification can all arrive later and retroactively consume the chain, but
signing cannot be retrofitted onto history.

Decisions:

- **Separate repository + exact pin is the default boundary.** The runtime
  consumes the evidence crate as an exactly pinned, prebuilt artifact (wheel
  or static binary in the offline wheelhouse), never a floating version. An
  evidence protocol is more credible to auditors as an independently
  specified, independently CI'd artifact than as a subdirectory of the thing
  it attests — and the separation keeps its cross-compilation CI out of the
  runtime's pipeline entirely. Vendoring into this repo is reconsidered only
  if the boundary churns under packaging pressure, and would be a packaging
  decision, not an architectural one.
- **The irreducible first production slice** is: device key generated at
  provisioning/install time; public verification anchor registered outside
  the device; Tier C/D decision/action events signed at emission on the real
  dispatch path; chain head persisted locally; runtime health and node
  heartbeat expose evidence status. Heartbeat visibility is a truncation
  *signal*, not the archive — the locally persisted, exportable chain is the
  evidence object.
- **Atomicity choice (documented fork):** first implementation uses
  **append-after-log with reconciliation** (Option B), explicitly and
  testedly weaker than single-transaction atomicity. Every action_log row
  carries an `attestation_status` (`pending | signed | failed | reconciled`);
  startup reconciliation detects, logs, and repairs missing attestations
  where possible; health exposes `attestation_status` counts,
  `chain_head_hash`, `last_attested_action_id`, and `attestation_gap_count`.
  Single-transaction append (Option A — evidence append and action log in one
  SQLite transaction or a formally equivalent commit protocol) is the target
  for third-party-verifier-grade claims and requires extending the FFI
  boundary to share the state store's connection.
- Signing on Android/Termux may use the existing subprocess/JSON CLI bridge
  pattern with a static binary if the Python-ABI wheel path proves costly;
  the chain format is identical either way.

Non-goals:

- The runtime never fabricates or backfills evidence for events that predate
  signing; gaps are recorded as gaps.
- Chain export receipts and ingestion-side verification are contract work in
  the platform specs, not runtime scope.

## 2026-07-15 — Firmware Telemetry Verification Lands In The Runtime Store, Chain Atomicity Stays The Verifier-Grade Target

> **Status (2026-10-28):** Partly superseded. The receiver contract is now firmware-telemetry/v2.

**Status:** Accepted

The runtime now verifies device-signed firmware telemetry per
`ori-specs/firmware-telemetry/v1.md`: provisioning anchors, capability-hash
pinning, Ed25519 envelope verification, `(boot_id, seq)` freshness, and
receiver-derived trust grades (`attested` / `attested_dev` / `unattested` /
`rejected`).

Decisions:

- **The device registry and freshness high-water marks live in the runtime
  state store**, not in the private evidence-chain database. The replay state is
  consumer-local by contract ("receivers must maintain replay state per
  device_id and public-key epoch"); holding it in `ori_state.db` keeps the
  verification path synchronous and keeps the frozen chain schema untouched.
  The high-water-mark advance is a guarded single-statement
  UPDATE (`WHERE` enforces strict monotonicity), so a stale writer can never
  regress it.
- **Single-transaction atomicity between the high-water-mark advance and a
  private evidence-chain append remains the verifier-grade target**, consistent with
  the evidence module's documented Option B posture. Until the pinned
  artifact exposes a combined operation, the runtime's replay defence is
  authoritative locally and honest about that boundary.
- **Trust grades are receiver-derived metadata, never signed by firmware.**
  `sealed_flash` and `hardware_key` both grade `attested`; the posture field
  is preserved alongside the grade everywhere it is recorded, and
  development-posture readings grade `attested_dev` and are never eligible
  for insurer-facing export.
- **Amended 2026-07-16 — Tier C/D action evidence states the triggering
  input's trust grade and posture.** The dispatcher records
  `input_attestation_grade` and `input_posture` on every action log row.
  Valid action-input grades are `attested`, `attested_dev`, and
  `unattested`; `rejected` is a firmware-ingest verdict and must never be
  presented as an action input. `attested` requires `sealed_flash` or
  `hardware_key` posture, `attested_dev` requires `development` posture, and
  invalid/missing combinations normalize to `unattested` with empty posture.
  New action attestations include both fields in the signed payload,
  so an insurer or auditor can distinguish "Ori acted on sealed/device-key
  attested evidence" from "Ori acted on legacy local adapter input" without
  inference.
- **Heartbeat envelopes (`readings: []`) advance liveness and freshness but
  never construct a `SensorReading`** and never trigger reasoning or
  actions.
- **Signed fault events share the same freshness stream but never become
  readings.** `command_rejected`, local-interlock, sensor, and brownout fault
  messages are verified against the same anchor, manifest pin, signature, and
  `(boot_id, seq)` rules, and recorded in `firmware_fault_events`, keyed by
  the key epoch they were verified under, in the transaction that advances
  the freshness mark. They are evidence about
  firmware-side refusals or backstops, not action authority.
- **MQTT is transport glue, not the trust boundary.** When
  `gateway.firmware_telemetry.enabled` is set, the runtime subscribes to
  `ori/fw/+/telemetry` over the configured gateway broker. Accepted telemetry
  enters the normal `SensorReading`/`OriEvent` path; rejected messages and
  signed faults do not reach skills or action dispatch. Broker ACLs remain an
  operational requirement, but Layer 1 authenticity is Ed25519 at the firmware
  envelope.
- **The shared golden vectors are committed into the runtime test suite.**
  One set of vectors, three repositories: the C producer emits the canonical
  Layer 1 bytes, this Python verifier accepts and normalises them, and the
  private evidence-chain artifact verifies the exact same bytes/signatures.
  CI enforces the shared contract in each repository without pretending the
  chain artifact produces firmware envelopes.

Alternatives considered:

- Registry inside the private evidence-chain database with FFI-mediated access. Rejected
  for now: puts a per-reading FFI hop and thread handoff on the hot
  ingestion path, and the pinned artifact exposes no registry surface yet.
  Revisit when the combined atomic append lands in the artifact.
- Trusting the envelope's posture claim without a registry pin. Rejected:
  posture is part of the signed payload but its trustworthiness derives
  from the provisioning anchor; a device must not be able to upgrade its
  own grade by changing a field.

---

## 2026-08-14 — Installer CLI Compatibility Is Scoped, Not Exempt

**Status:** Accepted

v2.4.0 makes `--scope` required for `ori-install-linux install` and
`uninstall`, and changes that command's default output from JSON to a human
summary with `--json` as the opt-in. Both are breaking changes to a documented
command. Strict Semantic Versioning would make this a major release, but
`v3.0.0` is reserved for the Rust Tier D authority transition (2026-07-10) and
has been published as reserved in the notes for v2.0.0, v2.1.0 and v2.2.0.

The alternative — preserving the old behaviour behind a compatibility path —
was rejected. It would mean restoring a `--scope` that silently defaults to
`user`, and scope decides whether the runtime survives a reboot and whether the
service can rewrite its own code. Shipping a known privilege-relevant weakness
to protect a version number is the wrong trade.

So the installer CLI's compatibility promise is narrowed deliberately, and
written down rather than assumed.

**Stable across v2 minor releases:**

- explicit installer flags and their meanings;
- `--json` output schemas;
- exit statuses and stable failure codes;
- release-bundle and signature contracts;
- the MQTT gateway/export contracts and the typed `ori.integration` boundary.

**May harden in a v2 minor release:**

- an ambiguous omitted argument may become required;
- an unsafe implicit default may become an error;
- default *human* presentation may change, provided machine consumers have an
  explicit `--json` contract.

**Never permitted without a major release:**

- silently selecting greater privilege;
- restoring the implicit user scope for compatibility;
- changing explicit machine-facing behaviour without a major version or a
  versioned schema.

A release exercising the middle category must state the migration in its notes.
For v2.4.0 that is: pass `--scope user|system` explicitly, and pass `--json`
when consuming installer output programmatically.

**v2.4.0 is the one-time transition that establishes this contract, and it is
not a precedent.** Before it, `ori-install-linux install` had no `--json` flag
and printed a JSON summary by default, so there was no explicit machine
contract to preserve — the default output *was* the contract, which is exactly
the ambiguity being removed. v2.4.0 introduces `--json`, gives it a richer
document than the old default carried, adds a stable error document for
failures where nothing parseable was emitted before, and adds one failure code
(`prerequisite_install_failed`).

From v2.4.0 onward the `--json` document is the stable machine-facing contract
for that command. Changing it requires a major version or a versioned schema.
The permission recorded above to change default human presentation exists
*because* an explicit machine contract now exists; it may not be used again to
alter what `--json` emits.

Rationale: what operators and automation actually depend on is the meaning of
the flags they wrote and the exit statuses they branch on. Neither changes
here — no flag is renamed or removed, none acquires a different meaning, and
`0`/`1`/`2` continue to mean what they meant.

The machine-readable *schema* and the failure-code set do change, deliberately
and once, as described above: `--json` is introduced with a richer document
than the old default output carried, failures gain a stable error document, and
`prerequisite_install_failed` is added. That transition is the subject of this
decision, not an exception to it. What is not preserved is an omitted argument
the installer used to guess at, which was never a contract worth keeping.

Non-goals:

- This does not place the installer CLI outside compatibility altogether.
  Renaming or removing an explicit flag remains a major-version change.
- Installed-base size is not a criterion. Whether an interface is breaking is a
  property of the interface, not of how many people have adopted it.

## 2026-08-15 — Action Authority Belongs To The Runtime, Not The Skill

> **Status (2026-10-28):** Partly superseded. The registry is enforced both ways: `register_executor()` refuses an action with no entry, and an action declared above Tier A must be in the registry at skill load. See "Physical capability is an outcome on a zone".

**Status:** Accepted

The Action Tier Framework decides whether an action fires autonomously or waits
for an operator. Until now, the tier it applied came from the skill's own
`skill.yaml` — the file the framework exists to constrain, delivered from a Hub
the runtime does not control. A skill could declare a relay action as Tier A and
reach immediate execution without the Tier C approval workflow, and it could
name that same relay action as its Tier C `safe_default_action`, so refusing the
proposal performed it.

The runtime now owns an action capability registry
(`ori/reasoning/action_registry.py`) recording, for every action it can
execute: the minimum tier it may be dispatched at, whether it actuates
physically, and whether it may serve as a safe default. A skill declaration may
raise an action's tier and never lower it.

**The registry owns the floor, not the ceiling.** Within that floor a skill
still chooses its own tier, and that is intended — most of the framework's value
is skills declaring how much authority their own actions need. Tier D is the
exception, because it is the only tier that removes the operator rather than
adding one: it fires immediately, before any LLM, and cannot be overridden.
Provenance, not signature, decides it. A correctly signed community skill could
otherwise declare an always-true Tier D trigger on a relay action and obtain
autonomous physical actuation with every other check passing — a signature
proves who supplied a skill, not that the runtime granted it that authority.

Tier D triggers are therefore accepted only from skills that ship with the
runtime, enforced at load and again at dispatch through `Skill.first_party`,
which the loader sets from the packaged skill roots and never reads from YAML.
Escalation into Tier D from a skill's `actions.available` list is capped at
Tier C for the same reason. Packaged first-party Tier D skills are unaffected.

This is containment, not the final model — but the general answer is not a
capability grant. A grant binding skill identity, trigger, action and permitted
maximum tier governs **Tier A to C only and can never confer Tier D**: any
issuer gives autonomous safety authority an expiry, a revocation path and a
holder the runtime never reviewed, which is why `device_policy.py` returns for
Tier D before it consults expiry at all. `capability-grant/v1.md` in `ori-specs`
states this and enforces it with a reject vector for a grant claiming Tier D.

The general answer is `safety-profile/v1.md`: release-owned typed conditions
bound to a commissioned zone, carrying no deployment-supplied parameters, with
the safety registry as the sole Tier D path after the cutover. No community
skill holds Tier D under that model either — the question it answers is not
which package may act, but whether a package participates in the decision at
all, and it does not.

Absence of the attribute is absence of the grant. An earlier revision of this
decision defaulted a missing `first_party` to trusted, reasoning that objects
without it come from test doubles and that capping a genuine Tier D dispatch
would mean declining to trip a safety relay. That reasoning was wrong twice
over: it let test convenience choose the production default, and it made every
skill-like object that merely lacked the field carry autonomous safety
authority. The concern it was protecting against is real but belongs elsewhere —
a runtime-owned emergency path, if one is ever needed, should be a distinct API
rather than a hole in this check.

All three checks therefore require an explicit `first_party is True`: the
loader refuses Tier D triggers from non-packaged skills, `dispatch()` lowers an
unproven Tier D to Tier C, and `_execute_immediately()` refuses it outright. The
last refuses rather than lowering because by that point there is no approval
workflow left to fall into. No one of them is authoritative on its own; each
must hold with the others removed.

The same applies in the other direction, which matters more. A skill's action
list could previously escalate an action to Tier D, and Tier D does not mean
"more authority" — it means the approval workflow is skipped and the action
fires immediately. A skill with a Tier A trigger that declared `trip_relay` as
Tier D had the relay energised with no operator involvement, arriving at the
same outcome the understated-tier case was caught attempting. Escalation from a
skill's action list is now capped at Tier C. Tier D comes from the trigger,
evaluated by the rule engine, and nowhere else.

The registry governs actions that have a registered executor. An action name
with no executor cannot actuate anything, so it is left unconstrained;
registering an executor is a first-party code change, which means an action
becomes capable of actuation and becomes governed in the same commit. Keeping
the two in step is a review obligation.

Enforcement is duplicated on purpose. The floor is checked when the skill loads,
again when dispatch begins, and again in `_execute_immediately` — the one method
every path converges on. The same applies to the trigger tier clamp, which is
now reapplied after each extension boundary rather than once before them, and to
the sensor-reading names, which are reserved at skill load, stripped where hook
output is merged, and assigned unconditionally in the rule engine. A boundary
that holds only because an earlier boundary also held is not a boundary; each
must fail closed on its own.

Rationale: upstream review and scanning cannot decide this. The Skills Hub can
detect known-malicious content, but a tier declaration is a semantic claim about
physical authority — there is no signature or scan result that makes
`tier: A` on a contactor safe. The runtime is the last layer before a relay
moves, so it must hold the authority itself.

Non-goals:

- This does not make skill-supplied tiers meaningless. A skill may still raise
  an action above its floor, and most actions have a floor of Tier A.
- This does not govern prompt content. A signed skill can still steer reasoning
  text; once authority is enforced independently, that is bounded reasoning
  manipulation rather than physical authority.

## 2026-08-15 — The In-Process Skill Sandbox Is Removed, Not Repaired

**Status:** Accepted

`ori/skills/sandbox.py` executed community `hooks.py` inside the runtime
interpreter behind a filtered `builtins` mapping and a `sys.meta_path` import
finder, and was described throughout the codebase as a sandbox. It was not one:

1. The namespace was built by copying `builtins` and removing a short denylist,
   leaving `object`, `type`, `getattr` and `__build_class__` in place. Ordinary
   attribute traversal reached the full interpreter.
2. The import finder implemented only `find_module`, a protocol removed in
   Python 3.12. On Ubuntu 24.04 — a supported deployment target — the finder was
   silently ignored by the import system. It failed open, with no error, for as
   long as it was installed.

It is removed rather than hardened. A boundary that can be walked around is
worse than no boundary, because the configuration around it is written as
though the protection exists: `os_sandbox.enabled: false` and an unsupported
Landlock host both degraded to this loader, so the platforms with the weakest
isolation were the ones that ran untrusted code in-process.

Community hook execution is therefore blocked in this release, uniformly.
`load_community_hooks()` refuses unconditionally rather than returning the
OS-isolated runner on hosts that happen to support seccomp/Landlock: that
runner predates the isolation contract it is meant to satisfy — scrubbed
environment, narrow filesystem visibility, resource and process limits, bounded
IPC, artifact manifests binding the executed bytes — and offering it only where
kernel hardening exists would enable community hook execution on precisely the
modern Linux hosts Ori targets, under a design not yet reviewed against that
contract. A posture that holds everywhere except the platforms that matter most
is not the posture the release notes describe.

A non-first-party skill carrying `hooks.py` is refused entirely rather than
loaded with its hooks silently absent — its triggers were written against
derived values the runtime will not produce, and quietly activating a different
skill from the one the author wrote is not a safe degradation.

Provenance is now established positively. A skill is first-party because it
ships inside the package, not because its path failed to match
`~/.ori/skills`. The previous predicate classified the operator-managed skills
directory beside `ori.yaml`, temporary directories and removable media as
first-party.

Executing community hooks outside the runtime interpreter — isolated worker,
artifact manifests binding executable bytes, scrubbed environment, resource and
IPC limits, signer identity and anti-rollback — is being specified in
`ori-specs` before it is implemented. Hub activation stays blocked until that
contract lands.

Two admission properties are enforced now because they precede trust: the
manifest must be a regular file and is read under a 1 MiB cap. Both decisions
come from a single descriptor opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
and inspected with `fstat()`. An earlier version did `lstat()`, validated, then
opened the path separately — check-then-use, where the path can be swapped
between the two calls, so the file inspected need not be the file read. Flags
and `fstat` carry the guarantee instead of a prior check.

**Structural limits are enforced during parsing, not deferred.** A byte bound
does not bound the structure a document expands into: aliases let one node be
referenced repeatedly so the constructed graph grows far beyond the source
size, and deep nesting exhausts the composer's recursion.

An earlier draft of this decision deferred these limits on the grounds that
community activation was blocked. That was wrong on the facts. Only community
skills carrying `hooks.py` are refused; **signed YAML-only community skills are
a supported case**, and an unsigned manifest still reaches the composer before
its signature is rejected, because the manifest must be constructed to be
canonicalised and checked. Parsing therefore always runs on content the runtime
has not yet decided to trust, and the deferral left startup exposed to a
pathological or hostile manifest.

`_UniqueStringKeySafeLoader` now rejects aliases outright and enforces depth,
node-count and collection-size budgets at compose time. Aliases are refused
rather than budgeted: defining expansion semantics that stay safe under
adversarial input is harder than doing without them, no bundled skill uses an
anchor, and a manifest is a declaration rather than a program. Merge keys
(`<<:`) are aliases and are refused with them.

**Workload budgets are runtime safety boundaries, not an authoring contract.**
An earlier draft of this decision called the remaining trigger, sensor, action
and prompt limits an authoring concern. That was wrong: registration creates one
EventBus handler per trigger × required sensor type, and each schedules a
reasoning task on the event loop that Tier D safety processing shares, so an
accepted manifest determines how much work the runtime commits to. A signed
skill declaring 60 triggers and 30 sensors passes every syntax and per-factor
limit and asks for 1,800 subscriptions.

Per-skill caps therefore bound triggers, sensors, the subscription product,
declared actions, prompts and config entries; a cumulative budget bounds
subscriptions and skill count across a whole load, because per-file caps are a
courtesy when sixty legal files add up to an illegal total. Both are enforced at
load and again in `register()`, which is public and does not require `load_all()`.

Four properties of these budgets are easy to get wrong and were, in the first
implementation:

- **The subscription budget counts active handlers, not handlers ever created.**
  A counter that only rose made every reload permanent consumption, so a
  long-running runtime exhausted it through ordinary operation and then failed
  to register replacements *after* removing the previous graph. Unregistration
  returns capacity, and the runtime routes unsubscription through the loader
  rather than the bus so the accounting cannot drift.
- **Reload validates the whole plan before mutating anything.** Registration is
  what enforces the budget, so discovering mid-way that the new set does not fit
  would leave the old handlers gone and only some replacements installed —
  possibly without Tier D coverage.
- **The skill-count cap bounds candidates, not successes.** Counting successes
  made it meaningless against the case it exists for: rejected manifests were
  free, so unlimited invalid ones could each be driven through file admission,
  parsing and validation. Discovery also streams with `os.scandir` under an
  entry ceiling rather than materialising an untrusted directory first.
- **Cost accounting and registration share one definition.** They computed
  distinct sensor types separately and disagreed: cost counted unique types
  while registration created a handler per list entry, so a skill declaring the
  same sensor twenty times was charged once and registered twenty handlers.

`actions.defaults` is bounded by list length and total references, not merely by
key count. The elevator iterates each trigger's list and dispatches every entry,
so a thousand repeated `alert_sms` entries is a thousand messages and a thousand
sequential dispatches — inside every other limit. Repeating an action name
within one list is refused outright.

Skill identity is bounded for the same reason it is authority-adjacent: names
appear in the action records and operator messages used to attribute a physical
action. Duplicates within a load are refused, community skills may not adopt
packaged names, and identity fields are length-bounded.

"Free of control characters" means more than ASCII C0. Unicode format characters
(category `Cf`) include the bidirectional overrides — U+202E and friends — which
reverse how following text *renders* without changing what is stored, so a name
carrying one appears in a log or terminal as something other than what was
recorded. Format characters, line and paragraph separators and surrogates are
refused alongside C0/DEL. Identity fields must also be strings: a numeric
`version: 1.0` previously skipped every check and was then coerced with `str()`
downstream, so the validation silently did not apply to a value that still
reached the logs.

The impersonation guard keys on packaged *directory* names, so an invariant test
asserts every packaged directory name equals its manifest `name` — otherwise a
divergent packaged name would be unprotected.

What remains for the specs arc is the declared *authoring* contract — the
documented limit values skill authors design against, and their versioning —
rather than any runtime exposure.

Non-goals:

- This does not remove `ori/skills/os_sandbox.py`. The OS-isolated runner
  remains for the specs arc to build on.
- This does not weaken first-party hooks. Packaged skills still import
  normally; they are reviewed and released with the runtime.

## 2026-08-17 — The System Service Account Is A Constant, Not A Setting

**Status:** Accepted

The runtime's system service account is always `ori-runtime`. The installer
creates it when absent, and `--service-user` accepts that one name.

A configurable account name has to be carried by the unit file, the permission
checks, the diagnostics, the documentation and every support answer. Each of
those is a place the value can disagree with the others, and the failure that
follows — a unit whose `User=` names an account the permission check never
examined — appears at service start, not at install. `postgres` and `docker` are
not per-host choices for the same reason: a fixed identity is what lets every
one of those refer to the same thing without passing a variable between them.

The installer now creates the account rather than requiring it to exist. This
is consistent with what a distribution package does in its postinst, and with
`prerequisites.ensure`, which already changes the host with consent. The earlier
position — that creating an account was not something the installer does on an
operator's behalf — was asserted, never decided, and it made an operator
hand-perform the step the installer is best placed to get right. Consent is
asked interactively and assumed under `--unattended`, which has already chosen a
system install. Declining stops the installation; it never means proceeding
without the account, which would produce a service that cannot start.

An existing account is adopted exactly as found — no group, home, or shell is
modified, because those may have been set deliberately. Uninstall leaves it in
place: files outside the install root may belong to it, and a freed uid can be
reused by a later account.

**`--service-user` is narrowed, not removed.** It shipped in v2.3.0, and the
compatibility contract recorded on 2026-08-14 holds that explicit installer
flags and their meanings are stable across v2 minor releases. Removing it would
break that promise, and would answer a script that passes it with an
unrecognised-argument error rather than an explanation. It therefore remains,
accepts `ori-runtime`, and refuses any other value with a stable
`service_start_failed` naming the reason. An invocation that omitted the flag or
passed the documented default is unaffected; the only invocation that changes is
one naming a different account, which is the capability being withdrawn.

This narrowing is within the middle category of that contract — an unsafe
implicit default becoming an error — because the account the runtime runs as is
privilege-relevant, and a name that only the unit file knew about was never
verified against the identity the permission checks examined.

## 2026-09-05 — What a signed `ori.yaml` binds, and what reads it

**Environment expansion happens inside a scalar, never over the document text.**
The signature is verified over the document as written, and the runtime used to
build its configuration from a textual substitution of that document. A value
carrying a quote and a newline therefore did not stay inside the scalar it
replaced: it could close the quote and add keys, so a variable the document
merely named could rewrite any key in a verified document —
`device.rated_capacity_amps`, the Tier D threshold input, included. Substituting
into a scalar the parser has already delimited makes that impossible, because
the document's structure is fixed before any environment value is consulted.

**A placeholder in key position is not expanded, and neither is anything inside
a complex key.** The first version of this change expanded every scalar, and a
key is a scalar. That left the same authority reachable a different way:
`rated_capacity_${SUFFIX}` becomes `rated_capacity_amps` when the variable is
set, under a signature that still verifies because the bytes on disk did not
change, and a value of `<<` becomes a merge key that rewrites the mapping it
appears in. Expansion is suppressed for key material, inherited downwards.

**Typing is preserved deliberately, with one deliberate exception.** An unquoted
placeholder still takes implicit typing from the substituted text and has its
surrounding whitespace stripped, because the parser stripped a plain scalar and
the textual substitution ran before it did; without that, a value with a stray
trailing space types as a string and a working deployment stops loading. A
quoted placeholder stays a string, spaces included. The exception is `#`: a hash
in a substituted value is now part of the value rather than a comment that
truncates the scalar. Honouring it would be letting the value alter the document
again, which is the thing this change exists to stop.

**Expansion behaves identically whether or not the document is signed.** There
is one loader. A signature changes what is checked before the configuration is
used, not how the file is read, and a deployment that does not sign its
configuration gets the same containment rather than the old behaviour.

**A duplicate key is refused rather than kept last-wins.** The signature is
computed over the parsed document, so keeping the last of two would mean a
reviewer reading the file top to bottom sees one rated capacity while the
runtime uses another, both consistent with a valid signature. Non-string keys
are refused with them. This matches the skill manifest loader and the
commissioned-binding loader, which already refuse duplicates for the same
reason; the configuration loader had taken their structural limits without
their mapping constructor.

**The file is admitted before it is parsed, and every reader of `ori.yaml`
shares that admission.** There was no size cap, the path was followed if it was
a symlink, and a FIFO blocked in `read()` with no refusal and no timeout — all
before the signature was verified. Refusing a symlinked configuration path
matches the decision the Linux installer already makes at write time, where a
symlinked path or parent is an unsafe destination. The installer's own source
document keeps a separate, deliberately tighter cap, because what arrives there
is generated rather than grown.

## 2026-09-05 — An active pair that is not protecting degrades runtime health

`runtime-health/v2` defines a per-pair `protection_claim` and forbids a reader
deriving it, but says nothing about what the snapshot's overall `status` should
be when a pair claims `unprotected`. That silence is a decision the runtime has
to make, and it is made here rather than left to fall out.

**An active pair claiming `unprotected` degrades the snapshot's `status`.** An
active pair is one the device has undertaken to protect; `unprotected` says it
is not doing so. Without this a fleet view aggregating `status` shows nothing
wrong while a zone the device claims to protect is not being protected, and
commissioning problems already degrade for the same class of fact one step
earlier. It degrades and never raises `critical`.

**Only `active` pairs count.** A pair held for ratification or refused reports
`unprotected` too, and correctly — the device never undertook to protect it.
Degrading on those would leave every device carrying a candidate profile
permanently degraded, which today is every device.

**This changes nothing about Tier D.** The health snapshot is a publication
surface: nothing in the runtime reads `status` back, and the protection path
neither consults it nor is gated by it. A device that is degraded still trips.

**The consequence to expect, stated rather than discovered later.** The
drivability conjunct is a constant `False` until the non-actuating drivability
member on ori-runtime#482, so the first ratified profile makes every device
carrying one permanently degraded on a fully commissioned zone with nothing
else wrong. That is the honest report — the producer genuinely cannot establish
protection — but it is a fleet-wide change on the day ratification lands, and
`degradation_reasons` carries no token that can say why until
ori-platform/ori-specs#171 closes.

**Each conjunct is checked where the claim is made, which is not the same as
each standing alone.** The profile's status is carried onto the active pair and
re-read, and the activation verdict is derived from the registry's active set,
so a regression in the activation checks can no longer produce a false
`protected` and a lying caller is refused. Drivability remains a constant, and
the re-read status is still written only by the branch the earlier check gates.
The gain is real and it is narrower than "every conjunct is independent".
## 2026-09-05 — A withheld measurement escalates; it is never answered by a restart

A device that cannot establish a trustworthy measurement reports it, degrades
its health, and marks the affected safety pairs. What it must not do is treat
its own liveness as the remedy. Two responses suggest themselves and both are
rejected, on their own merits and not as a matter of sequencing.

**A timed self-restart is rejected.** A restart clears the measurement
quarantine and reconfigures the device while the competing writer may still be
there, which is precisely the contest the quarantine refuses; losing it
intermittently produces a plausible number rather than a refusal. It also makes
the process boundary meaningless — the quarantine is process-scoped because a
person is expected to intervene, and an automatic restart turns that into a
retry loop with extra steps. And it repeats a mistake already withdrawn once: a
restart taken to recover one sensor removes protection for every other active
safety pair on the device for its duration, and a restart loop never restores
it. Sensors are inputs; the protected thing is the commissioned zone-and-profile
pair, and a restart takes all of them down together.

**Coupling watchdog feeding to measurement health is rejected.** Withholding
the feed does not report a problem, it resets the controller.
`docs/evidence/2026-09-01-pi4-gpio-controller-loss.md` measured that a reset
clears the driving pad and de-energises the coil, and states that a genuine
watchdog reset was not among the conditions tested. What de-energising does to
the protected circuit is commissioned per channel, and for a zone whose mapping
makes `de_energised` the closed state, a watchdog reset that cleared the pad would
reconnect the load at the exact moment the runtime cannot measure whether that is safe.

**What is adopted instead is escalation, and escalation restores nothing.** A
loss still present after a bounded period is re-notified on a slow cadence and
escalates to the secondary contact: immediate to the primary, a primary
reminder at six hours, the secondary at twelve, then daily. It is Tier A
throughout, invents no physical authority, and travels the structural
policy-exempt outbox so an entitlement cap cannot silence it. There is no
give-up: a still-unprotected channel must not become permanently silent, so the
schedule ends on credible recovery and on nothing else that is implemented
today. The cadence is release-owned rather than site-configurable, because a
setting would let a deployment configure a persistent loss into silence.

**No text anywhere may describe escalation as restoring protection.** It tells a
person that a channel is unprotected. It does not protect it.

**Any reset-based response comes later, and only once platform qualification
and HIL proof establish what a reset does to every relevant actuator, and
commissioning establishes what that actuator state does to the site circuit.**
That is the qualification fixture's work, not a runtime patch.

This decision stands on its own and does not close
`ori-platform/ori-runtime#510`, whose remaining scope is the pair-scoped
supervision mechanism, its health and evidence state, the reset qualification
boundary, and the connect-time contention case.

## 2026-09-12 — The tier letter is two decisions, and reading it as one scale produced defects

> **Status (2026-10-28):** Partly superseded. `emergency_cutoff` was retired; the example is now `trip_relay`.

`A` through `D` looks like a severity scale, and the framework was reasoned
about as one for long enough to produce three defects. It is not a scale. Each
letter is a pair drawn from two independent axes.

**Consequence class** — `informational`, `soft`, `hard` — is what the action
does to the world. Whether opening a circuit is reversible is a fact about site
wiring, established per channel at commissioning, so no skill author is in a
position to hold it and the runtime registry owns it. That reason is stronger
than "the manifest is untrusted input": it holds for a scrupulous author with
no intent to overreach, which is why the boundary does not move when signing
improves.

**Authority basis** — `autonomous`, `operator_approval`, `safety_condition` —
is what licenses one dispatch. The letters are the pairs that exist: A is
informational and autonomous; B is soft, autonomous or approved per deployment;
C is hard and approved; D is hard under a release-owned safety condition,
pre-authorised because no human is reachable in the time the condition allows.

Three consequences follow, and each corrects something that had already gone
wrong:

- **A and D are both autonomous, so a maximum over tiers is not conservative.**
  A dispatch rule taking the greatest tier in a set granted Tier D to every
  non-informational action alongside a trip, and would have let a notification
  accompanying a cutoff inherit the cutoff's authority. On the two axes there is
  nothing to exempt, because consequence class does not travel between actions.
- **`requires_approval` moves a Tier B action along the authority axis** without
  changing its letter. The letter alone therefore never decided whether a soft
  action waits for a human, which is why reading the letter as the whole answer
  kept producing surprises.
- **A Tier D floor is a category error.** D is not more consequence than C; it
  is the same consequence under a different licence, and no registry entry is in
  a position to assert a licence. `emergency_cutoff` is registered at a hard
  floor and reaches D only through a safety condition. That is the model
  working, not a workaround for a registry that cannot express D.

The axes are corrected into `skills-package/v3` in place rather than raised to a
new contract version. A version exists to let implementations disagree about
which one they follow; there is no implementation of the preceding version to
protect, so a new number would record a disagreement nobody is having while
leaving the wrong reasoning standing as the current contract.

## 2026-09-12 — An action's licence is captured when the row is written, never derived at sealing

`evidence/v2` requires every attested `runtime_action` to name what permitted
it. The value cannot be built at sealing time. Attestation reconciliation runs
after a restart and seals from the stored row alone, and the skill, profile or
binding loaded by then may not be the one that licensed the action — frequently
it is not, because the restart is why the row is being reconciled. Anything
derived from present state would be a different claim wearing the same field
name.

**So the complete typed licence is captured when the action row is first
written, as canonical JSON, and replayed verbatim.** A snapshot rather than a
set of columns because the kinds carry different fields — a proposal; a skill
name, version and trigger; a profile, zone and binding sequence; a fixture hash
— and columns would mean a migration per kind. The action log already holds
exactly this shape for firmware registration input, for the same reason.

**A row whose licence was never captured is refused, not sealed.** Historical
rows migrate to null rather than to an empty object: there is nothing truthful
to record, and a snapshot claiming something would be worse than one admitting
nothing was recorded. Signing such a row anyway would consume a sequence number
and read as evidence at a glance while being something a verifier must discount.
The refusal is terminal and carries a closed reason, deliberately outside the
selection the reconciliation loop retries — a transient failure must be retried
and an unrecoverable one must not, or the loop logs the same row for the life of
the device and buries the failures it exists to repair.

**Grammatical validity is not truthfulness, and the two must both be checked.**
A well-formed licence that belongs to a different tier is the harder case: a
Tier D cutoff carrying a valid operator approval would seal a claim, under the
device key, that a human approved a trip nobody was asked about. Tier C admits
only an operator approval; Tier D admits only the safety-condition kinds; any
other tier carries no licence on the evidence path at all. The check runs before
the chain is touched, so a refusal allocates no sequence number and leaves no
gap a verifier reads as a missing row.

**Where the snapshot and a query column name the same fact they must agree.** A
disagreement means one of them was written from something other than the
decision being sealed, and publishing either would assert a licence the row does
not support.

## 2026-09-12 — Physical capability is an outcome on a zone, never an action name

Three registry entries governed physical actions with no executor behind them.
The question filed against them was whether each should gain one. That was the
wrong question, and answering it either way would have invited the next one.

**The architecture was already decided, in three merged contracts, and the
action-name layer is not part of it.** `safety-profile/v1` says a profile
commands an outcome and never an actuator-specific verb, and that the legacy
names survive the profile migration only as the runtime's internal executor
names behind the outcome resolver. `commissioned-safety-binding/v1` owns every
site fact — which actuator, what its mapping resolves an outcome to, what was
proven. The registry-owned Tier D path already dispatches by outcome on a zone
and carries no action name at all. What kept being redesigned was the
transitional layer, because it was the one in front of us.

**So the rule is: a physical capability is an outcome on a commissioned zone.**
A release defines outcomes and their authority floors; commissioning binds an
outcome to a resource at a site. No new physical action name enters the action
registry. A new physical capability is written into the specs as an outcome
first, and the runtime learns to resolve it through the seam — which is what
keeps commissioning a site from requiring a runtime release.

Three consequences settled the filed question without deciding it name by name:

- `emergency_cutoff` and `open_safety_circuit` named an outcome that already had
  a governed path, appeared in no contract, no vector and no shipped skill, and
  were retired.
- `switch_power_source` named an outcome the contracts cannot yet express — a
  supply transfer is not one circuit opening, and its interlocks and sequencing
  belong in commissioning evidence — and was retired. It returns, if it does, as
  an outcome under the source-transfer question the safety-profile contract
  already holds open.
- `close_gas_valve` stays. It is normative vocabulary in the vendored legacy
  set, and the contract states its retirement: it becomes
  `open_protected_circuit` on the valve's zone when the gas condition migrates
  into its profile under the ratification-gated cutover. Renaming it to
  `trip_relay` now — identical physics, truthful name — was proposed and
  refused: it would be a second migration path the contract does not describe,
  a change to a shipped Tier D declaration the contract says needs
  ratification, and an amendment to a normative vector.

**Two invariants hold in both directions.** An executor cannot be registered for
an ungoverned name, and a physical name cannot be governed without an executor
the runtime registers. Both are checked from the source rather than a running
device, because whether one device can drive an outcome is a different fact —
per zone, answered by the health surface's protection claim.

**Two things this decision deliberately leaves to the specs.** Skill-facing
physical vocabulary as outcomes on zones — how a Tier C proposal names what it
wants isolated, on which zone, and how that is approved and recorded — is a
contract to write before any new physical action is added. And an
operator-facing label for a zone, which is where a name like "refrigeration
isolation circuit" belongs, is a binding amendment if it is ever wanted; the
trigger name and profile identifier already carry why an outcome was commanded.


## 2026-10-03 — The Android payload is a lab and contingency profile, not a deployment shape

**Status:** Accepted

The runtime release builds, signs and publishes an Android payload
(`ori-runtime-mobile`). A phone that runs it reads a USB meter and exports
telemetry. It is not where a site's runtime lives. A deployment's runtime runs
on a Linux edge host, which holds the device authority; a phone is an
interface to a site, and running the payload on one is a lab and contingency
profile.

**What the payload is for:** demonstrations, installer diagnostics, supervised
advisory runs, and short data collection where no edge host is available.

**What a release never claims for it:** actuation, Tier D or Tier C authority,
continuous operation, or protection. It accepts only `deployment_type: phone`,
and protection is unavailable wherever it runs.

**Why releases keep shipping it:** a profile that is not built and verified on
every release stops working without anyone noticing, and the contingency it
exists for would then not be there. Keeping it signed and verified costs one
release job; keeping it honest costs these rules.


## 2026-12-08 — Reasoning grants no authority

**Status:** Accepted

The runtime implements `reasoning-authority/v1` (ori-specs). A model explains;
it never chooses what runs, at what tier, or how sure it is.

- **`escalate_to` is a request.** The runtime selects a tier that exists, never
  one above the request (rule, local_slm, gateway, in that order). An omitted
  request, and an unmatched call, request the local model. A failed gateway
  falls back to the local model when it exists; a failed local model answers
  nothing. Tier D is never reasoned.
- **Normalised at receipt.** Local, gateway and hook results become a
  `ReasoningResult` of labelled text and `reasoning_source` (`rule`,
  `local_model`, `gateway_model`, `unavailable`). A reported action, tier or
  confidence reaches no result, log row, operator surface or dispatch.
  Under gateway-api/v3 the reply carries no tier, so nothing of one is kept;
  runtime-health/v5's `gateway_tier_overrides` reports 0.
- **Unmatched gateway reasoning.** An unmatched call may act only on an action
  the skill declares at Tier A that the registry also holds at Tier A, and only
  at Tier A. Any other reported action is not acted on, and nothing replaces
  it: the earlier drop to `log_to_dashboard` is gone.
- **Approval plans come from the trigger.** A Tier C proposal's action, safe
  default and timeout are the matched trigger's declarations; the timeout is
  clamped to the release bounds once, and the decision row records the
  requested value beside the effective one. Approval requests label model text
  as model output and show no confidence.
- **The gateway prompt is the runtime's.** A request carries the runtime's fixed
  prompt and context, never a package's template or anything a hook supplied.

Why: a model's self-reported confidence is uncalibrated and its proposed action
or tier is untrusted input; any path from either to dispatch or to an operator's
decision gives a model authority the tier framework reserves for declarations
and the registry. Deterministic escalation signals (missing baseline, history
failure, calibrated-range breach, related-sensor conflict) also selected a tier
above what a trigger requested, which the contract forbids; they are removed.

## 2026-12-21 — A phone reply names its ask's reply code, and each phone ingress authenticates on its own

**Status:** Accepted

Contracts: tier-c-approvers/v2 (SMS received on the webhook, the modem,
WhatsApp received through the poll) and tier-c-approval/v2 (Admission).

- **Two authenticated SMS ingresses.** The GSM modem, and an SMS webhook that
  signs every request (`hmac_required` or `token_and_hmac`) with a mandatory
  nonce, are both authenticated `sms` ingresses: for a Tier C reply, a Tier B
  `requires_approval` reply and an `ORI-POSSESS-V1` possession text. A
  token-only or nonce-optional webhook authenticates nothing, and the runtime
  stores none of its approval replies. Each stored reply carries the ingress
  that received it, and the set of authenticated ingresses is data the run
  fixes at start (`PhoneIngress`, a closed enum).
- **One authenticated WhatsApp ingress.** The runtime's own poll of its Twilio
  account. Each record is judged on its own fields: inbound, addressed to
  `TWILIO_WHATSAPP_FROM`, from one `whatsapp:`-prefixed E.164 number, with a
  text. The poll reads for every active `whatsapp` credential and pending
  candidate, and passes its floor over a record only once it is handled.
- **One reply code per phone ask.** Each proposal asked on a phone draws an
  8-character code (`A`–`Z`, `0`–`9`, CSPRNG), redrawn against live
  proposal IDs and live codes. The ask carries it (SMS body, WhatsApp template
  slot); a phone reply is decided only as `YES-<code>` or `NO-<code>`.
  A bare reply, or one naming `proposal_id`, is refused before admission,
  whatever `approval_require_scoped_replies` says: that setting governs the
  local console only. A refused reply changes no state and the ask stays open.
- **The code is a credential.** It never appears on the LAN, in exports, in
  logs or in `reasoning_log`; a phone decision records `operator_response` as
  null, and log lines about a reply never carry its text.
- **Phone `ORI-ENROL-V1` authorizes nothing** on any ingress until the
  operator-socket/v4 enrolment ask is adopted; nothing about it is recorded.
- **A Tier C ask goes to each approver on their own credential's channel.** It
  is never failed over to the other, and while `gsm.receive` is true an SMS ask
  goes from the modem only.
- **WhatsApp sends only through templates.** The runtime sends no free-form
  text there, a remote command's result included.

Why: `proposal_id` is public on the LAN (`lan_proposal`), so a reply naming it
proves nothing about who saw the ask; a code only the ask carries does. A
signed, nonce-checked webhook is as strong an ingress as the modem for what it
carries; refusing it would have removed the deployed Tier C route without a
contract asking for it.
