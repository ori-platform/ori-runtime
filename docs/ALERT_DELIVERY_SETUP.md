# Alert Delivery Setup

How to provision real SMS and WhatsApp credentials, and how to prove an alert
actually reached a phone.

Ori is an agent that acts. Two of its Tier A actions are "tell a human". Until a
message has landed on a real handset from a real account, that half of the
product is unproven no matter how green the suite is.

---

## Before anything: which account owns this

Register both providers to a **role address on the company domain** — something
like `alerts@` or `ops@` — not to an individual's mailbox.

These accounts hold billing, API keys, and the sender identity customers will
see. An account tied to one person's address cannot be handed over, cannot be
recovered when that person is unavailable, and mixes personal identity into a
production credential. Create the alias first if it does not exist; everything
below assumes it.

Enable multi-factor authentication on both accounts at creation, before any key
exists to steal.

---

## 1. Africa's Talking — SMS, the primary channel for Nigeria

The runtime reads three variables:

| Variable | Meaning | Default |
| --- | --- | --- |
| `AT_API_KEY` | API key from the dashboard | none — required |
| `AT_USERNAME` | Account username | `sandbox` |
| `AT_SENDER_ID` | Alphanumeric sender shown to the recipient | `ORI` |

### Sandbox first (same day)

1. Create the account on the role address and verify it.
2. Use the **sandbox** application. Its username is literally `sandbox`.
3. Generate an API key for the sandbox app.
4. Add the destination handset to the sandbox's allowed test numbers. Sandbox
   will only deliver to numbers you have registered.
5. Set `AT_USERNAME=sandbox`, `AT_API_KEY=<key>`, and leave `AT_SENDER_ID`
   unset — sandbox delivers from a shared shortcode and ignores custom senders.

Sandbox proves the wiring: credentials, SDK initialisation, the send path, and
the runtime's own failover logic. It does **not** prove sender identity or
production deliverability.

### Live (start now — this is the long pole)

1. Create a **live application** in the same account and generate its own API
   key. The live key is not the sandbox key.
2. Top up credit. Nigerian routes are billed per message part; a long reasoned
   alert is several parts.
3. **Register the alphanumeric sender ID.** This is the step with real lead
   time. Nigerian networks require sender IDs to be registered and approved
   before alphanumeric senders are delivered, and unregistered senders are
   commonly dropped or rewritten. Submit `ORI` (or the chosen sender) as early
   as possible and expect the approval to take days to weeks, not hours.
4. Once approved, set `AT_USERNAME` to the live application username and
   `AT_SENDER_ID` to the approved sender.

Configure both the **Incoming Messages** and **Delivery Reports** callback URLs
in the live application. They may target the same signing bridge and runtime
path: inbound messages contain `from` and `text`, while delivery reports contain
`id` and `status`, and the runtime dispatches them by shape. The bridge must
apply the production controls in `SMS_WEBHOOK_SECURITY.md`; a raw provider
callback cannot generate Ori's HMAC headers itself.

**Plan the freeze around step 3.** If the sender ID is not approved in time, the
demo can still run on sandbox or on a numeric sender, but the message will not
carry the brand identity. Decide which of those is acceptable rather than
discovering it on the day.

---

## 2. Twilio — WhatsApp

The runtime's WhatsApp backend is Twilio. It reads:

| Variable | Meaning |
| --- | --- |
| `TWILIO_ACCOUNT_SID` | Account SID |
| `TWILIO_AUTH_TOKEN` | Auth token |
| `TWILIO_WHATSAPP_FROM` | Sending address, in the form `whatsapp:+14155238886` |

`TWILIO_WHATSAPP_FROM` **must** be `whatsapp:` in lower case, `+` and one
international number, with no space before, in or after it. An address that does
not start with `whatsapp:+`, in capitals or not, is refused at start. One that
does, but is not that exact form, still sends alerts as the provider reads it,
and receives nothing: the runtime logs a CRITICAL line, no WhatsApp reply counts
and no `whatsapp` approver can enrol.

### Sandbox first (same day)

1. Create the account on the role address and verify it.
2. Use the **sandbox** application. Its username is literally `sandbox`.
3. Generate an API key for the sandbox app.
4. Add the destination handset to the sandbox's allowed test numbers. Sandbox
   will only deliver to numbers you have registered.
5. Set `AT_USERNAME=sandbox`, `AT_API_KEY=<key>`, and leave `AT_SENDER_ID`
   unset — sandbox delivers from a shared shortcode and ignores custom senders.

Sandbox proves the wiring: credentials, SDK initialisation, the send path, and
the runtime's own failover logic. It does **not** prove sender identity or
production deliverability.

### Live (start now — this is the long pole)

1. Create a **live application** in the same account and generate its own API
   key. The live key is not the sandbox key.
2. Top up credit. Nigerian routes are billed per message part; a long reasoned
   alert is several parts.
3. **Register the alphanumeric sender ID.** This is the step with real lead
   time. Nigerian networks require sender IDs to be registered and approved
   before alphanumeric senders are delivered, and unregistered senders are
   commonly dropped or rewritten. Submit `ORI` (or the chosen sender) as early
   as possible and expect the approval to take days to weeks, not hours.
4. Once approved, set `AT_USERNAME` to the live application username and
   `AT_SENDER_ID` to the approved sender.

Configure both the **Incoming Messages** and **Delivery Reports** callback URLs
in the live application. They may target the same signing bridge and runtime
path: inbound messages contain `from` and `text`, while delivery reports contain
`id` and `status`, and the runtime dispatches them by shape. The bridge must
apply the production controls in `SMS_WEBHOOK_SECURITY.md`; a raw provider
callback cannot generate Ori's HMAC headers itself.

**Plan the freeze around step 3.** If the sender ID is not approved in time, the
demo can still run on sandbox or on a numeric sender, but the message will not
carry the brand identity. Decide which of those is acceptable rather than
discovering it on the day.

---

## 2. Twilio — WhatsApp

The runtime's WhatsApp backend is Twilio. It reads:

| Variable | Meaning |
| --- | --- |
| `TWILIO_ACCOUNT_SID` | Account SID |
| `TWILIO_AUTH_TOKEN` | Auth token |
| `TWILIO_WHATSAPP_FROM` | Sending address, in the form `whatsapp:+14155238886` |

`TWILIO_WHATSAPP_FROM` **must** be `whatsapp:` in lower case, `+` and one
international number, with no space before, in or after it. An address that does not start
with `whatsapp:+`, in capitals or not, is refused at start. One that does, but is not
that exact form, still sends alerts as the provider reads it, and receives
nothing: the runtime logs a CRITICAL line, no WhatsApp reply counts and no
`whatsapp` approver can enrol.

### Sandbox first (same day)

1. Create the Twilio account on the role address and verify it.
2. Open the WhatsApp sandbox. It gives a shared sending number and a join
   phrase.
3. From each recipient handset, send the join phrase to the sandbox number. A
   handset that has not joined will not receive anything.
4. Set the three variables, using the sandbox number as `TWILIO_WHATSAPP_FROM`.

### Approved business templates

Read this before planning any WhatsApp-first demo.

WhatsApp separates **business-initiated** messages from replies inside a
customer-service window. An Ori alert is business-initiated: nobody messaged us
first. Outside a 24-hour window opened by the recipient's own message, a
business-initiated WhatsApp message must use a **pre-approved template** —
fixed wording with variable placeholders, submitted to Meta for review.

The runtime has four closed business-initiated intents. Each always uses an
approved template, even when a provider-side session window may happen to be
open. That window is remote state the runtime cannot safely infer after a
restart, a missed inbound poll, or a second device.

| Intent | Ordered variables and maximum lengths |
| --- | --- |
| `startup` | site (80), connected sensor count (4), active rule count (4) |
| `tier_a_alert` | configured-risk category (64), site (80), timestamp (32) |
| `tier_c_approval` | proposed action (64), site (80), timestamp (32), reply code (16), expiry (24) |
| `tier_c_escalation` | proposal ID (16), site (80), timestamp (32), safe-default outcome (16) |

Submit these four exact English (`en`) utility templates. The names are
recommended stable deployment names; the body text and placeholder order are
the contract the runtime currently emits:

| Template name | Exact body |
| --- | --- |
| `ori_runtime_startup_v2` | `Ori is online at {{1}}: {{2}} sensors connected and {{3}} rules active. Ori will notify you when it detects a configured risk. No safety cutoff is commissioned, so Ori can warn but cannot intervene.` |
| `ori_tier_a_alert_v2` | `Ori detected configured risk: {{1}} at {{2}} on {{3}}. Check the dashboard or SMS alert for details.` |
| `ori_tier_c_approval_v3` | `Ori proposes {{1}} at {{2}} on {{3}}. Reply YES-{{4}} to approve or NO-{{4}} to reject. Expires in {{5}}. If no valid reply arrives, Ori will use the configured safe default.` |
| `ori_tier_c_escalation_v3` | `Ori Tier C proposal {{1}} at {{2}} timed out on {{3}}. Safe-default execution status: {{4}}. Review the event in Ori.` |

Use representative samples when Twilio asks for placeholder examples: `Ikeja
Office`, `4`, `3`; `overcurrent`, `Ikeja Office`, `2026-08-29 17:00 WAT`;
`open safety circuit`, `Ikeja Office`, `2026-08-29 17:00 WAT`, `AB12CD34`,
`5 min, at 17:05`; and `AB12CD34`, `Ikeja Office`, `2026-08-29 17:05 WAT`, `completed`.
Do not change wording after approval without versioning the template name and
reviewing the matching runtime intent.

The approval template's fifth variable is the expiry as the SMS states it: the
window in whole minutes, rounded down, and the local time it ends (`5 min, at
17:05`; `under 1 min, at 17:01` for a window shorter than a minute). Releases
before this one emit `ori_tier_c_approval_v2`, whose fifth variable is the
window in seconds:

| Template name | Exact body |
| --- | --- |
| `ori_tier_c_approval_v2` | `Ori proposes {{1}} at {{2}} on {{3}}. Reply YES-{{4}} to approve or NO-{{4}} to reject within {{5}} seconds. If no valid reply arrives, Ori will use the configured safe default.` |

Keep v2 approved until every device on the account runs a release that emits
v3. Point `TWILIO_CONTENT_SID_TIER_C_APPROVAL` at v3 in the same change that
upgrades a device: a v3 runtime sending through the v2 template would read
"within 5 min, at 17:05 seconds".

The time slot in each template is the runtime's own clock at the moment it
detected the risk, proposed the action, or timed out — never the reading's own
timestamp, which a device reports from a clock nobody can vouch for. The Tier C
approval body carries both, under their own names (`Measured:` and
`Detected:`), so a device clock that runs ahead is visible rather than
corrected. A firmware device reports no measurement time, so for its readings
`Measured:` reads `not reported by device`, followed by `polled no more than A
ago, as of T` when the runtime that signed the reading's liveness nonce can
bound how long ago the device polled. A Tier A body carries whatever the skill composed, and the runtime's
fallback body carries the value alone.

Template wording must be purpose-specific and fixed around those fields. Do not
submit a template such as `ORI ALERT — {{1}}`: carrying arbitrary model output
in one variable recreates the free-form path inside a nominal template. The
detailed reasoning remains in SMS and the audit/dashboard surfaces.

The runtime sends no free-form WhatsApp text, a reply inside the 24-hour window
included. A remote command sent on WhatsApp is verified, run and recorded only
while a Tier B approval request is waiting for that number's reply on WhatsApp;
at any other time it is passed over, with nothing run or recorded. Its result
is never sent back there. Send remote commands by SMS.

#### The enrolment possession template

Enrolling a `whatsapp` approver needs one more template,
`enrolment_possession`: an Authentication-category template with a copy-code
button, whose one variable is the 15-character code. Its text is the
provider's. Without it a `whatsapp` candidate is refused
`channel_unauthenticated` when the enrolment is requested; every other use of
WhatsApp is unaffected. The candidate answers with the code alone, within 10
minutes.

```yaml
      enrolment_possession: "${TWILIO_CONTENT_SID_ENROLMENT_POSSESSION}"
```

### What the runtime reads from WhatsApp

The runtime polls its own Twilio account for messages sent to
`TWILIO_WHATSAPP_FROM`; it needs no public address. That poll is the
authenticated `whatsapp` ingress for Tier C replies and possession codes
(tier-c-approvers/v2), and it runs while WhatsApp is enabled and the Twilio
client is ready.

- A record counts only if it is inbound, addressed to that number, sent from
  one international number and carries a text.
- A Tier C ask goes to each enrolled approver on their own channel. A
  `whatsapp` approver answers `YES-<code>` or `NO-<code>` on WhatsApp, and an
  SMS does not answer for them.
- Requests to Twilio are spaced, and wait out a rate limit. A reply read after
  its ask expired approves nothing.
- Each approver may leave 10 messages a minute (a burst of 5). One past that
  waits and is read again, up to the approver's newest 100, and holds back only
  their own later messages. A reply still waiting at its ask's deadline
  approves nothing.
- An ask whose send was not confirmed as accepted is sent again, so an approver
  may receive the same ask, with the same code, more than once.
- Twilio's clock and the device's may differ by up to five minutes. A device
  clock further ahead than that when the runtime starts leaves the poll reading
  nothing until real time passes the start time it showed, less the five
  minutes, or the clock is corrected.

### Production WhatsApp (long lead time)

Business verification with Meta, a WhatsApp Business Account, a dedicated sender
number, and four template approvals. Start it now if WhatsApp is meant to be a
launch channel; do not assume it can be compressed.

After approval, configure the provider Content SIDs by intent. All four are
required whenever WhatsApp is enabled, and configuration fails closed if one is
missing or is not an `HX` Content SID:

```yaml
actions:
  whatsapp:
    enabled: true
    to_number: "${OWNER_WHATSAPP_NUMBER}"
    templates:
      startup: "${TWILIO_CONTENT_SID_STARTUP}"
      tier_a_alert: "${TWILIO_CONTENT_SID_TIER_A_ALERT}"
      tier_c_approval: "${TWILIO_CONTENT_SID_TIER_C_APPROVAL}"
      tier_c_escalation: "${TWILIO_CONTENT_SID_TIER_C_ESCALATION}"
```

Content SIDs are deployment configuration, not literals in runtime code. Keep
the actual approved identifiers in the root-owned service environment alongside
the provider credentials.

---

## 3. Where the credentials live on a device

Never in `ori.yaml`. The config carries the *names* of environment variables and
the recipient numbers, not the secrets:

```yaml
actions:
  primary_alert_channel: sms
  sms:
    enabled: true
    to_number: "${OWNER_PHONE_NUMBER}"
  whatsapp:
    enabled: true
    to_number: "${OWNER_WHATSAPP_NUMBER}"
    templates:
      startup: "${TWILIO_CONTENT_SID_STARTUP}"
      tier_a_alert: "${TWILIO_CONTENT_SID_TIER_A_ALERT}"
      tier_c_approval: "${TWILIO_CONTENT_SID_TIER_C_APPROVAL}"
      tier_c_escalation: "${TWILIO_CONTENT_SID_TIER_C_ESCALATION}"
```

Secrets belong in the service environment file, readable only by the runtime
user, alongside the other runtime secrets. Rotate the provider keys on the same
schedule as everything else, and never commit a real key — the bench
configuration lives outside version control for this reason.

---

## 4. Proving it, rather than assuming it

A green suite proves the code calls the provider. It does not prove a message
arrived. The proof is a handset.

**Minimum evidence before live alert delivery is claimed:**

1. A sandbox SMS lands on a registered handset.
2. Each of the four approved WhatsApp templates lands on a joined handset from
   the real sender; sandbox free-form acceptance does not prove this path.
3. A live SMS lands from the approved sender ID.
4. A Tier C approval message lands, the operator replies `YES-<reply_code>`,
   and the runtime executes the approved action.
5. The failover path is exercised deliberately: break the primary channel's
   credentials and confirm the secondary carries the alert.
6. For each WhatsApp send, retain the provider message identifier and initial
   acceptance status, then a later `delivered` or `read` observation.
7. For each SMS send, retain the Africa's Talking `messageId` and initial
   `Success` acceptance, then the authenticated delivery report for that same
   ID with final `Success`, `Failed`, or `Rejected` status.
8. Send a real inbound WhatsApp reply to a live ask and retain the provider
   inbound message ID, sender, receipt time and the decision it reached. A reply
   accepted only by a mock does not count.
9. Send a real inbound SMS through the signing bridge, confirm its HMAC and
   replay controls accept it once, and use `YES-<reply_code>` to approve a
   deliberately scoped Tier C test action. Use a non-energising test executor
   unless the physical channel has separately completed commissioning.

Item 5 matters more than it looks. `AlertFailoverSender` is the component that
decides an operator hears anything at all when a provider is down, and it has
never been exercised against two real providers failing for real reasons.

Redact recipient numbers and message content from retained evidence. Keep the
intent, provider message identifier, provider status, and observation times so
the acceptance-to-delivery transition remains reproducible.

For every run, retain one redacted record with these fields:

| Field | Required evidence |
| --- | --- |
| build | deployed commit SHA and runtime version |
| configuration | deployment profile, primary channel, redacted Content SID suffixes, sender identities, and webhook mode |
| submission | intent, channel, provider message ID, acceptance status, and acceptance time |
| receipt | same provider message ID, terminal status, observation time, and redacted provider callback/export |
| handset | timestamped screenshot or operator observation tied to the provider message ID and test case |
| failover | refused primary attempt, accepted secondary attempt, and proof that only one handset message arrived |
| inbound | provider inbound ID, authenticated webhook/poll observation, sender binding, proposal ID where applicable, and runtime outcome |

Record each case as pass or fail; do not replace a failed attempt with a later
successful screenshot. The failed record is needed to prove retry and
deduplication behaviour.

---

## 5. The startup notification

`setup_success_message` in `ori/runtime/_alert_text.py` builds the notification
the runtime sends once it has connected sensors, loaded and registered skills,
started background services, completed reconciliation and reached normal
health. Failed delivery is queued in the durable alert outbox, so a provider
outage does not block startup.

The notification is deliberately limited to facts the runtime has established:

> Ori is online at Ikeja Office: 4 sensors connected and 3 rules active. Ori
> will notify you when it detects a configured risk. No safety cutoff is
> commissioned, so Ori can warn but cannot intervene.

"Rules active" means each counted rule belongs to a loaded skill that declares
at least one sensor type with a successfully connected adapter. A rule is
counted once even if several of its declared types are connected. This does not
mean its condition is currently true, that history is available, or that an
actuator exists.

The location is normalised and independently shortened when necessary so the
complete message stays within 320 characters. The fixed no-cutoff disclaimer is
never passed through general tail truncation.

Relay configuration, GPIO library availability and an adapter connection are
not evidence of a commissioned physical safety outcome, so none can strengthen
this wording. A positive intervention claim requires the separately reviewed
safety registry and commissioned actuator posture; until those exist, every
startup notification states that Ori can warn but cannot intervene.

Every boot with setup notifications enabled exercises the configured
exact-channel sender, its credentials and the durable queue-on-failure path.
Automatic channel failover is a separate path and must be tested deliberately.
