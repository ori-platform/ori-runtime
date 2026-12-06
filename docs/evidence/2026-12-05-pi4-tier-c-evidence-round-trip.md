# An approved Tier C action's evidence round trip, live on the bench Pi

**Result: on the bench Raspberry Pi, a physical Tier C action was proposed,
approved by a scoped SMS reply from an enrolled approver, executed on a
commissioned zone, attested, delivered through the site gateway to the evidence
authority and receipted, and the device verified the receipt. The round trip
ran twice, the second time with every MQTT hop on TLS. Refused and expired
proposals each ran their non-actuating safe default, recorded with the decision
in the action log and, as evidence/v3 requires, not attested.**

Run on 2026-12-05 on the bench Raspberry Pi 4 Model B (Raspberry Pi OS Trixie,
Python 3.13), runtime `2.5.1-rc.98` installed by the release installer, device
`ori-runtime-738-bench`, site `lagos-bench`, development profile. The site
gateway ran on the workstation against the evidence authority's live
deployment.

## The setup

- **Zone `bench`**: GPIO 26, `active_high: true`, relay channel 1 switching
  the live conductor of a 100 W filament lamp (COM1 to NO1). The relay at rest
  holds the lamp off.
- **Commissioning**: binding 1, `sha256:b2ae7c07…5b7d5a`, signed with the
  bench-only commissioning key. Both legs were proven on the day by two
  consented `binding prove` commands. The circuit leg is
  `actuate_and_observe`, with the operator's eye on the lamp as the
  instrument, which commissioned-safety-binding/v2 admits ("a clamp meter, a
  continuity test, a lamp"). The declared current sensor contributed no
  reading: its bias network was not holding on the day.
- **Skill**: a bench-signed skill, `bench-tierc-probe`, whose Tier C trigger
  fires `trip_relay` on a synthetic gas reading above 400, with
  `requires_approval: true` and the safe default `log_to_dashboard`.
  `trip_relay` commands `open_protected_circuit`, the coil state the zone was
  already in, so nothing moved and the lamp stayed off.
- **Approver**: the registry was initialised for the device and site, a local
  `lan_ed25519` approver was seeded, and that approver enrolled one `sms`
  approver, which proved possession by replying with the runtime's code
  (registry revision 3).
- **SMS channel, bench only**: an Android SMS gateway app on a dual-SIM handset.
  Outbound, the runtime's GSM transport talked to a bench stand-in modem on a
  pty, which sent through the app on the runtime's SIM. Inbound, the app's
  received-SMS webhook reached a bench bridge that kept only the approver's
  texts on the runtime's SIM, and signed them for the runtime's webhook
  (`token_and_hmac`, `require_nonce`). Neither bridge is product code.
- **Broker**: mosquitto on the Pi. For the first approved run, the runtime
  used the plaintext listener on loopback, and the gateway reached the broker
  through an SSH tunnel. For the second, the runtime connected over TLS on
  loopback port 8883, and the gateway over the LAN to the Pi's port 8883. Each
  verified the broker's certificate against a bench CA
  (`gateway.tls.ca_certfile` on the runtime, `tls.ca_certfile` on the gateway).
  Every broker connection either client logged or held during that run was on
  8883.

## Approved, first run: proposal `0M2CJSJY`

- **Proposed**: rule `bench_tierc_probe` matched at tier C, 19:00:29.
- **Approved**: `YES-0M2CJSJY` over `sms`, admitted under credential
  `c-9927…39c7` at registry revision 3.
- **Executed**: `open_protected_circuit`, coil de-energised and pin low,
  under binding 1, at 19:03:55.
- **Attested**: `SAFETY_ACTION_EXECUTED` with authority
  `{kind: tier_c_approval, proposal_id: 0M2CJSJY}`, chain sequence 1.
- **Custody**: acknowledged by the gateway at 19:03:56.
- **Receipted**: the device accepted the `delivery_receipt` at 19:04:01.
- **Verified**: ledger `receipt_state: accepted`, under the authority's
  receipt key `sha256:70cf7cb1…0fce`.

The envelope digest is `sha256:717ccc95…a48c`.

## Approved over TLS: proposal `4HDT3FUH`

- **Approved**: `YES-4HDT3FUH` over `sms`, admitted under credential
  `c-9927…39c7` at registry revision 3.
- **Executed**: `open_protected_circuit`, coil de-energised and pin low,
  under binding 1, at 20:30:38.
- **Attested**: `SAFETY_ACTION_EXECUTED` under `tier_c_approval`, chain
  sequence 2.
- **Custody**: acknowledged by the gateway at 20:30:38.
- **Receipted**: the device accepted the `delivery_receipt` at 20:30:44.
- **Verified**: ledger `receipt_state: accepted`, under the same receipt key.

The envelope digest is `sha256:416e78f1…9c4d`.

## Refused and expired

- **`X1K5CT9Z`**, refused by `NO-X1K5CT9Z`: decision `rejected`, the
  safe default `log_to_dashboard` ran, no relay command, attestation refused
  with `authority_unavailable`.
- **`U1B8NOQU`**, unanswered: decision `proposal_expired` (`timeout`), the
  same safe default ran, no relay command, attestation refused with
  `authority_unavailable`.
- **`9MEHH238`**, unanswered (the operator found the approver's SIM had no
  airtime to reply): expired the same way, with the same outcome.

The runtime this record observed (`2.5.1-rc.98`) offered these rows for
attestation and refused them. Later releases never offer a Tier C row nobody
approved, so such a row ends with no attestation status and no ERROR.

evidence/v3 attests a `runtime_action` only under an authority that licensed a
physical act, and a safe default licenses none, so none of these rows was attested.
Each safe default is recorded in the action log with its proposal ID, and the
decision in the proposal's record.

## What this does not establish

- **That the ask reached the approver before it expired.** The approval
  request went out as a multi-part UCS-2 SMS. The runtime's log shows the
  modem accepted it; the phone gateway reported a send failure after some
  parts, and the handset did not show it. The cause was the sending SIM's
  airtime balance: after a top-up, the operator resent the undelivered
  requests unchanged, and each then arrived whole. In both approved runs the
  approver replied using the proposal ID read from the device's own record,
  so the replies' scoping and admission are proven independently of the
  request.
- **Who refused.** A refusal is heard only from enrolled approvers, but the
  refused proposal's record keeps no ingress channel or credential.
- **A circuit leg measured by the declared sensor.** The zone's circuit leg
  rests on the operator's observation of the lamp, not on a current reading.
- **A coil transition under approval.** The approved command matched the
  coil's existing state, by design, in both runs.
