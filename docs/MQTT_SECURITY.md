# Runtime-Gateway MQTT Security Hardening

Ori uses MQTT as the LAN transport between the runtime and the site gateway for:

- Tier 3 reasoning requests/responses
- Runtime-owned export requests/responses
- Sensor/adapter integrations that already speak MQTT

This document covers deployment hardening for the broker layer. It complements,
but does not replace, runtime-gateway HMAC envelopes.

## Where the broker runs

The runtime and the gateway normally run on the **same device**. The gateway is
the site coordinator for every Ori deployment at that site; `ori-cloud` is the
fleet coordinator across sites. So a site has one coordinator device, and the
broker runs there.

That produces two client positions with different requirements:

| | Broker reached over | Requirements |
|---|---|---|
| Coordinator device | loopback (`mqtt://127.0.0.1:1883`) | HMAC auth **and** payload encryption |
| Other devices at the site | site LAN | the above, **plus** TLS and a declared `broker_posture` |

Production posture requires `gateway.auth.enabled` and
`gateway.encryption.enabled` for **every** enabled broker, loopback included.
Co-location removes the network attacker, not the local-process one — any
process on the device can reach a loopback listener, so payload protections
still carry the weight. TLS and declared broker posture relax on loopback
because there is no wire to intercept.

**The broker is operator-managed infrastructure.** The runtime does not install,
start, or supervise one, and the installer will not: an MQTT broker is a shared
system component, and installing those is not the installer's authority to take.
A config declaring `gateway.enabled: true` asserts that a broker exists.
`ori doctor` reports whether one actually answers, as a warning rather than a
failure — a broker may legitimately start after the runtime, and gateway
reasoning is discretionary, since Tier D fires from the rule path regardless.

**The shared secret is supplied by the environment, never by the config.**
`gateway.auth.shared_secret_env` names a variable; the value belongs in the
service environment. A config that enables auth without that variable present
fails at runtime startup, so config generation and secret delivery have to land
together.

`ori doctor` reports the *configured variable name* and nothing more. A system
service reads its environment from `/etc/ori/runtime.env` and a user service
from `~/.config/ori/runtime.env`. An `ori doctor` run from a shell inherits
neither, so a claim about presence would describe the caller rather than the
service. The doctor the installer runs after activation does receive the
variables from that file, but it still reports only the name. Delivery is
enforced where it is observable — at runtime startup.

## Security Model

Use layered controls:

1. **Payload authentication**: enable `gateway.auth` so reasoning/export
   envelopes are HMAC signed and replay-checked under gateway-api/v3
   Envelope Freshness and Replay. The secret is this runtime's own: the
   gateway holds one per runtime device, and no two runtimes may share one
   (gateway-api/v3 *Device credentials*, a deployment requirement the runtime
   cannot check). Kept, it stops a runtime signing as the gateway toward a
   sibling or opening a sibling's exports. Gateway reasoning runs only with it: an
   unauthenticated response is no gateway answer (reasoning-authority/v1),
   so without `gateway.auth` the runtime builds no gateway tier. Held
   envelope keys and the replay floor are persisted to the state database by
   default
   (`gateway.auth.persistent_replay_cache: true`). Every dropped or evicted
   key raises the floor past its signing time, and each start takes the
   greater of the stored floor and its own clock, so a power cycle — an
   attacker-influenceable event on a physically accessible device — a raised
   `max_clock_skew_ms` and a clock stepped back do not reopen the replay
   window, outside the limits that section states. The cost: an envelope
   signed before a start is refused as `before_replay_floor`, and a sender
   whose clock runs behind the runtime's is refused for that lag after each
   start; a warning names the floor and the clock. The runtime signs every
   envelope from one clock whose values never repeat, kept in the state
   database, and refuses to sign once the values it has claimed run out
   while the database stalls; health then reads degraded. A replay store that
   cannot be read or written refuses every gateway envelope as
   `before_replay_floor` until it answers, retried every few seconds off the
   receiving path; it never falls back to memory, which a restart would
   forget. With `persistent_replay_cache: false` the runtime still reads a
   floor an earlier run stored, and never writes one. Tier D and dispatch
   never consult the floor.
2. **Payload encryption**: enable `gateway.encryption` so sensitive runtime
   export responses are sealed (AES-256-GCM, format `ori.gateway_export.v1`)
   before the broker sees them.
3. **Broker authentication and ACLs**: require MQTT usernames/passwords and
   restrict each client to the smallest topic set it needs.
4. **Network isolation**: keep the broker on the site LAN/VLAN, never exposed to
   the public internet.
5. **TLS where practical**: use MQTT over TLS for deployments where certificate
   provisioning is operationally manageable.

Broker credentials authenticate a client to the broker. HMAC envelopes
authenticate the JSON message content end-to-end between runtime and gateway.
AES-GCM encryption hides sensitive export response bodies from a broker that can
observe routed messages. TLS encrypts the transport pipe. All are separate
controls; TLS is not a substitute for HMAC or payload encryption.

The runtime bounds every topic the gateway publishes to it in size and rate
before it reads anything (`gateway-api/v3` Payload Size and Payload Volume), so
the bound holds even when the gateway itself misbehaves. Because the rate is
counted before the envelope is verified, any client that can publish on one of
those topics spends the gateway's budget: junk on `ori/dev-01/gateway/health` can
crowd out real heartbeats and make the gateway read as offline. Only broker
ACLs stop that. Grant publish on the runtime's inbound topics to the gateway's
MQTT user alone.

## Runtime Config

Production deployments should enable gateway message authentication:

```yaml
gateway:
  enabled: true
  broker_url: mqtts://ori-runtime:${ORI_RUNTIME_MQTT_PASSWORD}@192.168.1.10:8883
  broker_posture:
    deployment_check: required
    anonymous_access: disabled
    require_credentials: true
    acl_policy: per_device_required
  tls:
    enabled: true
    ca_certfile: /etc/ori/certs/site-ca.crt
    certfile: ""
    keyfile: ""
    keyfile_password_env: ""
  auth:
    enabled: true
    shared_secret_env: GATEWAY_SHARED_SECRET
    previous_shared_secret_env: ""
    max_clock_skew_ms: 300000
    replay_ttl_ms: 300000 # Minimum from receipt; also retained until the envelope is stale.
  encryption:
    enabled: true
  reasoning:
    enabled: true
    timeout_ms: 10000
```

Store the actual secret in the runtime environment:

```bash
export GATEWAY_SHARED_SECRET='replace-with-site-local-random-secret'
```

Do not reuse remote-command secrets. `GATEWAY_SHARED_SECRET` is for site-local
runtime-gateway MQTT envelopes only.

`gateway.broker_posture` is a production declaration that the deployment has
disabled anonymous clients, requires per-device ACLs, and requires MQTT
credentials. It is not broker introspection; production operators must still
apply the Mosquitto configuration below or equivalent broker-side controls.

For gateway HMAC rotation, set `previous_shared_secret_env` to the old secret's
environment variable while `shared_secret_env` points at the new secret. The
runtime signs new outbound MQTT envelopes with the current secret only, but
accepts inbound envelopes signed with either current or previous. Remove
`previous_shared_secret_env` after the gateway and runtime are both confirmed on
the new secret.

`gateway.encryption.enabled` requires `gateway.auth.enabled`. Sensitive export
responses (`sensor_history`, `action_log`, `reasoning_log` and
`tier_c_decision_log`) are sealed in the format `ori.gateway_export.v1`, as
gateway-api/v3 *Export Encryption* defines it, under this device's secret. The runtime derives a separate
AES-256-GCM key from `GATEWAY_SHARED_SECRET` with HKDF domain separation, so the
raw HMAC key is never the encryption key, and seals under the current secret
only. Each envelope names its secret by `key_id`. Health export responses
remain plaintext, so basic operational posture can be inspected without
decrypting historical business and audit data. Inside each block they
carry only the members runtime-health/v4's remote projection lists: sender
numbers, device and actuator identities, prose and every path but
`health_socket_path`, which the current encoding requires, stay on the device,
and counts take the place of identity lists.

With encryption enabled, in every deployment profile, the runtime refuses to
start when the current or previous shared secret holds fewer than 32 bytes once
leading and trailing white space is removed, or holds any of U+001C to U+001F.
Replace a shorter secret on both the runtime and the gateway before upgrading.
A gateway that has not adopted `ori.gateway_export.v1` refuses these envelopes
and its sensitive exports fail, so upgrade the runtime and the gateway
together.

## Topic Contract

For a runtime with `device_id=dev-01`, the gateway integration uses:

| Direction | Publisher | Subscriber | Topic |
| --- | --- | --- | --- |
| Reasoning request | runtime | gateway | `ori/dev-01/reasoning/request` |
| Reasoning response | gateway | runtime | `ori/dev-01/reasoning/response` |
| Export request | gateway | runtime | `ori/dev-01/export/request` |
| Export response | runtime | gateway | `ori/dev-01/export/response/+` |
| Gateway heartbeat | gateway | runtime | `ori/dev-01/gateway/health` |
| Runtime node heartbeat | runtime | gateway | `ori/dev-01/runtime/heartbeat` |
| Evidence outbound carriage | runtime | gateway | `ori/dev-01/evidence/outbound` |
| Evidence outbound acknowledgement | gateway | runtime | `ori/dev-01/evidence/outbound/ack` |
| Evidence inbound delivery | gateway | runtime | `ori/dev-01/evidence/inbound` |
| Evidence inbound acknowledgement | runtime | gateway | `ori/dev-01/evidence/inbound/ack` |
| LAN proposal projection | runtime | gateway | `ori/dev-01/lan/proposal` |
| LAN customer reply | gateway | runtime | `ori/dev-01/lan/reply` |
| LAN disclosure check | gateway | runtime | `ori/dev-01/lan/disclosure/request` |
| LAN disclosure decision | runtime | gateway | `ori/dev-01/lan/disclosure/response/+` |
| Record relay batch (not built in the runtime) | runtime | gateway | `ori/dev-01/relay/batch` |
| Record relay acceptance (not built in the runtime) | gateway | runtime | `ori/dev-01/relay/acceptance` |
| Runtime posture record | runtime | gateway | `ori/dev-01/runtime/posture` |
| Runtime node-state record | runtime | gateway | `ori/dev-01/runtime/node-state` |
| Runtime alert delivery record | runtime | gateway | `ori/dev-01/runtime/alert-delivery` |
| Runtime alert delivery acknowledgement | gateway | runtime | `ori/dev-01/runtime/alert-delivery/ack` |
| Runtime app notice | runtime | gateway | `ori/dev-01/runtime/app-notice` |
| Runtime app notice acknowledgement | gateway | runtime | `ori/dev-01/runtime/app-notice/ack` |

The gateway publishes a heartbeat for each runtime on
`ori/{device_id}/gateway/health` every 30 s (configurable), signed under that
device's secret (gateway-api/v3). A runtime subscribes to its own device's
topic only. When `gateway.auth.enabled: true`, the heartbeat must carry a
valid HMAC ``auth`` envelope for this device; unsigned, other-device, stale
and replayed heartbeats are discarded with a WARNING. Staging/production posture rejects auth-disabled
gateway brokers at config load — loopback included, since local processes can
still reach a loopback broker (development deployments get a WARNING) — so
hardened deployments never accept unsigned heartbeats.

`ori/{device_id}/runtime/heartbeat` is the runtime's device-scoped liveness
signal to the gateway. It is not sensor data and must not be routed through the
runtime EventBus. When `gateway.auth.enabled: true`, the runtime signs the
payload with the regular device-bound HMAC envelope using message type
`runtime.heartbeat`.

`ori/{device_id}/runtime/app-notice` carries one operator notice's signed
record, its text included, in the regular device-bound HMAC envelope under
message type `app_notice`, at QoS 1. The runtime publishes on it only while the
verified DevicePolicy's `app_notices` is `true`. The text is not encrypted: on a
broker without TLS, whoever reads the topic reads the notice. It carries no
international phone number and neither configured contact. The acknowledgement
on `.../ack` is a gateway envelope (`app_notice_ack`) and is refused before
anything is recorded when it is unsigned, for another device, stale or
replayed.

The evidence topics are different. The carriage payload on
`evidence/outbound` deliberately carries no HMAC envelope: every artifact in it
is already signed end to end by the device, so a carriage HMAC would prove
nothing a gateway holding that key could not forge. The two acknowledgement
topics and the inbound delivery topic do carry the envelope
(`evidence_outbound_ack`, `evidence_inbound`, `evidence_inbound_ack`), and
both sides use persistent MQTT sessions so a message published during a
restart is not lost. Broker ACLs are defence in depth on these topics, never
the authentication: each artifact is verified under its own key material.

That protects authenticity, not availability. A client that can publish on a
device's `ori/{device_id}/evidence/outbound` topic forges nothing, but it can
fill that device's courier capacity, or send a well-formed artifact the
evidence authority refuses terminally, which the gateway then holds at the
head of the device's evidence lane. A per-device authenticated publish ACL on
each device's evidence outbound topic is therefore a deployment requirement
for the availability of evidence delivery. Ori does not verify it:
`acl_policy: per_device_required` declares it, and enforcing it is the
operator's broker configuration.
The gateway's per-device capacity shares keep traffic charged to one device
ID from starving the others, but they neither authenticate the publisher nor
confine a principal allowed to publish on several devices' topics: no
principal should hold publish on more than one device's evidence topic.
ori-specs records this as an accepted risk (ori-platform/ori-specs#207).

Do not grant normal clients broad `#` wildcard access. Use exact topics where
possible and `+` only where the protocol requires a request ID segment.

## Retained Messages

Runtime-gateway request/response topics must never use retained MQTT messages.
Reasoning and export payloads are request-scoped and timestamped. A retained
`reasoning/response` or `export/response` can deliver stale data to a fresh
subscriber after reconnect and cause confusing or unsafe operator-facing
behavior.

Publishers must set `retain=false` for:

- `ori/{device_id}/reasoning/request`
- `ori/{device_id}/reasoning/response`
- `ori/{device_id}/export/request`
- `ori/{device_id}/export/response/{request_id}`
- `ori/{device_id}/gateway/health`
- `ori/{device_id}/runtime/heartbeat`
- `ori/{device_id}/evidence/outbound`
- `ori/{device_id}/evidence/outbound/ack`
- `ori/{device_id}/evidence/inbound`
- `ori/{device_id}/evidence/inbound/ack`
- `ori/{device_id}/lan/proposal`
- `ori/{device_id}/lan/reply`
- `ori/{device_id}/lan/disclosure/request`
- `ori/{device_id}/lan/disclosure/response/{request_id}`
- `ori/{device_id}/relay/batch`
- `ori/{device_id}/relay/acceptance`
- `ori/{device_id}/runtime/alert-delivery`
- `ori/{device_id}/runtime/alert-delivery/ack`
- `ori/{device_id}/runtime/app-notice`
- `ori/{device_id}/runtime/app-notice/ack`

`ori/{device_id}/runtime/posture` and `ori/{device_id}/runtime/node-state` are
the exceptions: gateway-api/v3 publishes both retained. The runtime does not
publish a node-state/v1 record yet; the topic is listed so an ACL written now
already covers it.

A retained evidence artifact is a statement about a moment replayed to a
reconnecting client as a current one.

A retained gateway heartbeat would make a freshly-connected runtime
believe the gateway is alive based on a stale heartbeat, defeating the TTL-based
liveness window in ``CapabilityPostureTracker``.
A retained runtime node heartbeat would make the gateway believe a runtime node
is alive after it has disconnected.

The runtime already publishes gateway reasoning requests with `retain=false`,
and export responses use the MQTT library default (`retain=false`). Gateway
implementations must do the same. If the broker supports policy plugins that
deny retained publishes on `ori/+/reasoning/#`, `ori/+/export/#`,
`ori/+/tier_c/#`, `ori/+/evidence/#`, `ori/+/lan/#`, `ori/+/runtime/heartbeat`,
`ori/+/runtime/alert-delivery`, `ori/+/runtime/alert-delivery/ack`,
`ori/+/runtime/app-notice` and `ori/+/runtime/app-notice/ack`, enable that
policy in production. Never deny them on `ori/+/runtime/posture` or
`ori/+/runtime/node-state`, which are retained.

## Mosquitto Example

`/etc/mosquitto/conf.d/ori-site.conf`:

```conf
listener 1883 192.168.1.10
allow_anonymous false
password_file /etc/mosquitto/ori.passwd
acl_file /etc/mosquitto/ori.acl
persistence true
log_type error
log_type warning
log_type notice
```

Create separate users:

```bash
sudo mosquitto_passwd -c /etc/mosquitto/ori.passwd ori-runtime-dev-01
sudo mosquitto_passwd /etc/mosquitto/ori.passwd ori-gateway-site-a
sudo systemctl restart mosquitto
```

`/etc/mosquitto/ori.acl`:

```conf
# Runtime for device dev-01.
user ori-runtime-dev-01
topic write ori/dev-01/reasoning/request
topic read  ori/dev-01/reasoning/response
topic read  ori/dev-01/export/request
topic write ori/dev-01/export/response/+
topic read  ori/dev-01/gateway/health
topic write ori/dev-01/runtime/heartbeat
topic write ori/dev-01/evidence/outbound
topic read  ori/dev-01/evidence/outbound/ack
topic read  ori/dev-01/evidence/inbound
topic write ori/dev-01/evidence/inbound/ack
topic write ori/dev-01/lan/proposal
topic read  ori/dev-01/lan/reply
topic read  ori/dev-01/lan/disclosure/request
topic write ori/dev-01/lan/disclosure/response/+
topic write ori/dev-01/relay/batch
topic read  ori/dev-01/relay/acceptance
topic write ori/dev-01/runtime/posture
topic write ori/dev-01/runtime/node-state
topic write ori/dev-01/runtime/alert-delivery
topic read  ori/dev-01/runtime/alert-delivery/ack
topic write ori/dev-01/runtime/app-notice
topic read  ori/dev-01/runtime/app-notice/ack

# Gateway for the same site/device.
user ori-gateway-site-a
topic read  ori/dev-01/reasoning/request
topic write ori/dev-01/reasoning/response
topic write ori/dev-01/export/request
topic read  ori/dev-01/export/response/+
topic write ori/dev-01/gateway/health
topic read  ori/dev-01/runtime/heartbeat
topic read  ori/dev-01/evidence/outbound
topic write ori/dev-01/evidence/outbound/ack
topic write ori/dev-01/evidence/inbound
topic read  ori/dev-01/evidence/inbound/ack
topic read  ori/dev-01/lan/proposal
topic write ori/dev-01/lan/reply
topic write ori/dev-01/lan/disclosure/request
topic read  ori/dev-01/lan/disclosure/response/+
topic read  ori/dev-01/relay/batch
topic write ori/dev-01/relay/acceptance
topic read  ori/dev-01/runtime/posture
topic read  ori/dev-01/runtime/node-state
topic read  ori/dev-01/runtime/alert-delivery
topic write ori/dev-01/runtime/alert-delivery/ack
topic read  ori/dev-01/runtime/app-notice
topic write ori/dev-01/runtime/app-notice/ack
```

For a multi-device site, repeat the runtime block for each device and grant the
gateway only the device namespaces it is responsible for. Do not give the
gateway global `ori/#` access unless it is an explicitly trusted integration
environment.

Mosquitto's `acl_file` does not refuse a subscription it denies: it grants it
and then delivers nothing on the topic. An MQTT sensor whose user the ACL does
not let read its topic therefore connects and stays silent. The runtime health
surface shows it connected with `last_seen_ms` null and, past its silence
bound, `stale`, and the stale-sensor alert says it has had no reading
accepted since it connected. Check the sensor user's `topic read` lines first.

## TLS Option

TLS protects MQTT transport confidentiality and prevents passive LAN sniffing.
It is defense-in-depth over HMAC, not a substitute for HMAC.

Example Mosquitto TLS listener:

```conf
listener 8883 192.168.1.10
allow_anonymous false
password_file /etc/mosquitto/ori.passwd
acl_file /etc/mosquitto/ori.acl
cafile /etc/mosquitto/certs/site-ca.crt
certfile /etc/mosquitto/certs/broker.crt
keyfile /etc/mosquitto/certs/broker.key
require_certificate false
```

Runtime MQTT adapter TLS options are available for sensor adapters. Runtime
gateway reasoning/export transport also supports `mqtts://` broker URLs and the
`gateway.tls` config block shown above.

## Deployment Checklist

- [ ] Broker listens only on the site LAN/VLAN address.
- [ ] `allow_anonymous false`.
- [ ] Runtime and gateway use separate MQTT users.
- [ ] ACLs grant only the exact `ori/{device_id}/...` topics needed.
- [ ] Runtime ACL includes `topic read ori/{device_id}/gateway/health` and
      `topic write ori/{device_id}/runtime/heartbeat`; gateway ACL includes
      `topic write ori/{device_id}/gateway/health` and
      `topic read ori/{device_id}/runtime/heartbeat`.
- [ ] Where evidence is enabled, each side's ACL covers exactly its
      direction on `ori/{device_id}/evidence/*` as listed above, and nothing
      wider.
- [ ] Where the LAN reply relay, the posture record, the node-state record, the
      alert delivery record or app notices are enabled, each side's ACL covers exactly its
      direction on `ori/{device_id}/lan/*`, `ori/{device_id}/runtime/posture`,
      `ori/{device_id}/runtime/node-state`,
      `ori/{device_id}/runtime/alert-delivery` and its `/ack`, and
      `ori/{device_id}/runtime/app-notice` and its `/ack`, as listed above.
- [ ] Retained publishes are forbidden by client policy or broker policy on
      `ori/{device_id}/reasoning/*`, `ori/{device_id}/export/*`, and
      heartbeat topics.
- [ ] `gateway.auth.enabled: true` for every gateway broker, loopback included.
- [ ] `GATEWAY_SHARED_SECRET` is unique per site and separate from remote-command
      secrets.
- [ ] Broker credentials and HMAC secret are provisioned outside git-tracked
      files.
- [ ] Broker logs are monitored for repeated rejected connections or ACL
      denials.

## Non-Goals

- MQTT messages must not mutate runtime config, policy, update intent, relay
  state, or actuator settings. Those paths remain under authenticated remote
  command handling.
- Tier D safety does not depend on MQTT, broker reachability, gateway reasoning,
  or cloud services.
- mTLS is not required for all deployments. It can be added for enterprise
  deployments with certificate lifecycle tooling, but HMAC + ACLs + network
  isolation are the baseline.
