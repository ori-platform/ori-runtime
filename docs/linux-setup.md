# Linux Setup Guide

This guide walks you through running Ori on a Linux machine (Ubuntu, Debian, Fedora, or any modern distro) **from a source checkout**, for development and evaluation. No Raspberry Pi or external hardware is required — Ori's **pc-system-health** skill runs on any laptop using `psutil`.

> To deploy a signed release onto a device as a managed service, use
> [`linux-install.md`](linux-install.md) instead. That path verifies a
> KMS-signed bundle before anything is unpacked; this one does not.

---

## Prerequisites

- **Python 3.11+** — check with `python3 --version`
- **Git** — check with `git --version`
- **4GB+ RAM** — for running with a local SLM model (optional)
- **A Linux machine** — laptop, desktop, or server

No hardware wiring, no Raspberry Pi, no sensors needed for this setup.

---

## Step 1 — Clone and Install

```bash
# Clone the repository
git clone https://github.com/ori-platform/ori-runtime.git
cd ori-runtime

# Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Upgrade pip (required for modern editable installs)
pip install --upgrade pip

# One-command bootstrap (dependencies + git hooks + formatting)
bash scripts/bootstrap.sh

# Verify the installation works
pytest tests/ -v
python -c "import ori; print('imports ok')"
```

---

## Step 2 — Create Your Config File

Ori requires a config file named `ori.yaml` to start. This repository provides a minimal Linux-ready example:

```bash
cp ori.linux.yaml.example ori.yaml
```

Then edit `ori.yaml` and replace the placeholders:

| Field                        | What to put                  | Example           |
| ---------------------------- | ---------------------------- | ----------------- |
| `device.id`                  | Unique identifier, no spaces | `my-laptop-01`    |
| `device.name`                | Human-readable device name   | `My Linux Laptop` |
| `device.location`            | Your city and country        | `Lagos, Nigeria`  |
| `device.timezone`            | IANA timezone                | `Africa/Lagos`    |

**All other fields have working defaults** — you do not need to change them to get started.

### Required Config Fields Reference

These fields are **required** by the runtime. Missing any of them will cause a `ConfigValidationError`:

| Field                        | Required | Type   | Description                                              |
| ---------------------------- | -------- | ------ | -------------------------------------------------------- |
| `device.id`                  | Yes      | string | Unique device identifier (no spaces)                     |
| `device.name`                | Yes      | string | Human-readable device name                               |
| `device.location`            | Yes      | string | Physical location (city, country)                        |
| `reasoning.default_tier`     | No       | string | Defaults to `rule` (`rule \| local`) |
| `reasoning.local_model`      | No       | string | GGUF model filename (only needed for `local` tier)       |
| `reasoning.model_path`       | No       | string | Directory containing GGUF models                         |

### Reasoning tier selection and availability

The Intelligence Elevator evaluates the rule engine first and selects the
cheapest reasoning tier capable of handling the event. Tier D returns
immediately from the rule path and never depends on an LLM. The local SLM
provides offline reasoning; deterministic escalation signals reach the gateway
when local reasoning is insufficient.

Availability cannot remove or weaken a matched rule's action decision. Ordinary
gateway escalation falls back to the local SLM when the gateway is unavailable.
A trigger that explicitly declares `escalate_to: gateway` establishes a minimum
reasoning tier: if the gateway is unavailable, the runtime returns a
gateway-unavailable stub rather than substituting local reasoning. In either
case, the matched rule's action tier and proposed action remain authoritative.
If local inference is unavailable, only explanatory reasoning is lost.
Low-battery operation may cap reasoning to the rule path. These behaviours are
structural and cannot be disabled through configuration.

Optional but recommended:

| Field                           | Description                                     |
| ------------------------------- | ----------------------------------------------- |
| `actions.operator_contact`      | Phone number for alerts and Tier D failure notices; Tier C approvals go to enrolled approvers |
| `actions.primary_alert_channel` | `sms` (Africa's Talking) or `whatsapp` (Twilio) |

---

## Step 3 — (Optional) Download a Local SLM Model

For local LLM reasoning (Tier 2), download a GGUF model. The Qwen2.5 0.5B is the recommended starting point:

```bash
# Create models directory
mkdir -p /home/$USER/models

# Download the model
curl -L https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf \
  -o /home/$USER/models/qwen2.5-0.5b-instruct-q4_k_m.gguf
```

Then update your `ori.yaml`:

```yaml
reasoning:
  default_tier: local
  local_model: qwen2.5-0.5b-instruct-q4_k_m
  model_path: /home/$USER/models/
```

> **macOS users:** use `/Users/$USER/models/` instead of `/home/$USER/models/`.

Install the llama-cpp-python runtime:

```bash
pip install --no-cache-dir llama-cpp-python
```

---

## Step 4 — Set Up Environment Variables (Optional)

If you want to enable alert channels (WhatsApp via Twilio or SMS via Africa's Talking), create a `.env` file:

```bash
cp .env.example .env
```

Edit `.env` and fill in your credentials:

```bash
# WhatsApp (Twilio)
TWILIO_ACCOUNT_SID=your_sid_here
TWILIO_AUTH_TOKEN=your_token_here
TWILIO_WHATSAPP_FROM=whatsapp:+14155238886

# SMS (Africa's Talking)
AT_API_KEY=your_api_key_here
AT_USERNAME=your_username_here

# Operator phone number
OWNER_PHONE_NUMBER=+234XXXXXXXXXX
```

If you enable inbound SMS webhooks (Tier B and Tier C approval replies,
approver possession replies and remote commands; only a webhook that signs
every request with a mandatory nonce stores an approval reply),
keep the runtime listener on `127.0.0.1` unless a reverse proxy or signing
bridge is in front of it. Public Africa's Talking webhook ingress must follow
[`SMS_WEBHOOK_SECURITY.md`](SMS_WEBHOOK_SECURITY.md): use raw-body HMAC,
source CIDR allowlisting, and operator sender allowlisting. Runtime sender
checks do not prove carrier-origin identity by themselves.

SMS approval replies can also be read from the GSM modem
(`actions.sms.gsm.receive: true`). Its first read lists every message stored on the SIM
(`AT+CMGL=4`) and deletes each, including any stored before receive was turned on, so save
any you need before enabling it.

Then set `ORI_AUTOLOAD_DOTENV=true` before starting Ori so it picks up the `.env` file automatically:

```bash
export ORI_AUTOLOAD_DOTENV=true
```

---

## Step 5 — Start Ori

```bash
# Start the runtime
python -m ori.runtime --config ori.yaml
```

### Skill Reload Semantics (SIGHUP)

If you send `SIGHUP` to reload skills, the new YAML/hooks apply to **new events only**.
Any in-flight `reason_and_dispatch` tasks continue under the skill/config snapshot they
started with. This is intentional for safety consistency (for example, a Tier C approval
flow already in progress is not rewritten mid-flight).

A reload still running when the runtime stops is cancelled before the state
store closes, and a `SIGHUP` received once shutdown has begun starts no reload.

A reload re-reads the skills `skills:` named at start, and loads no others; the
list is read with the rest of `ori.yaml`, and its signature, only at start. To
add or remove a skill, edit `skills:` and restart the runtime.

You should see output like:

```bash
[ori] Ori runtime starting...
[ori] Loaded skill: pc-system-health v0.1.0
[ori] Sensor system-cpu polling at 5000ms
[ori] Sensor system-memory polling at 10000ms
[ori] Sensor system-temp polling at 10000ms
[ori] Sensor system-disk polling at 60000ms
[ori] Sensor system-disk-writes polling at 60000ms
[ori] Sensor system-sleep-blockers polling at 60000ms
[ori] Sensor system-battery-drain polling at 10000ms
[ori] Sensor system-battery polling at 60000ms
[ori] Runtime started. Monitoring active.
```

---

## Platform Notes

### Watchdog Permission Warning

You may see a warning like:

```md
WARNING: cannot open /dev/watchdog — Permission denied
```

This is **non-critical**. Access to `/dev/watchdog` is distro-dependent and usually controlled by the device's owning group:

```bash
# Option 1: Run with sudo (not recommended for development)
sudo python -m ori.runtime --config ori.yaml

# Option 2: Add your user to the watchdog device group (persistent)
WATCHDOG_GROUP="$(stat -c '%G' /dev/watchdog)"
sudo usermod -aG "$WATCHDOG_GROUP" "$USER"
# Then log out and back in

# Option 3: Ignore the warning — it does not affect runtime functionality
```

The default config has `external_watchdog.enabled: false`, so this warning only appears if you explicitly enable it.

### No Hardware Required

The `psutil` adapter reads CPU usage, memory, temperature, disk use, disk writes, battery and the programs blocking sleep from the host OS. It works on every Linux machine — no GPIO, I2C, or serial hardware needed. The programs blocking sleep come from logind, through systemd's `busctl`.

On a machine without a battery, delete the two battery sensors from `ori.yaml`. Left in, they read at quality 0, raise no notice and do not mark the installation degraded.

### What pc-system-health does

| Trigger | When | What Ori does |
| --- | --- | --- |
| `high_cpu` | a CPU reading above 90% | logs it |
| `high_memory` | memory above 85% | sends a notice |
| `disk_almost_full` | the root disk above 90% | sends a notice |
| `abnormal_disk_writes` | more than 50 MB per minute written between two readings | logs it |
| `cpu_overheating` | the processor above 80 °C, where a Raspberry Pi starts to slow down | sends a notice |
| `excessive_sleep_drain` | more than 5% of battery lost per hour while Ori was asleep or stopped for at least 30 minutes | usually sends a notice; none if the battery sensor reads before the drain sensor after the wake |
| `sleep_blocked` | a program holds a lock that keeps the machine awake | sends a notice |
| `sleep_blocked_terminate_candidate` | a process holding such a lock belongs to the user Ori runs as, or Ori runs as root | asks an enrolled approver before it ends the process (Tier C) |

A notice goes by SMS first, and by WhatsApp when SMS is off or the provider refuses it. When the monthly SMS cap is spent the notice is withheld: it does not go by WhatsApp instead, even where WhatsApp has no cap. A condition that lasts is sent or logged again after an hour (`sleep_blocked` after 30 minutes).

A service installed system-wide runs as its own user, so there Ori names the programs your desktop session runs but does not ask to end them.

### Skipping Tests That Need Hardware

Hardware-dependent tests are automatically skipped on non-Raspberry-Pi platforms. If you want to be explicit:

```bash
pytest tests/ -v -m "not hardware"
```

---

## Troubleshooting

| Problem                                                                                 | Solution                                                                                                                 |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `FileNotFoundError: No such file or directory: 'ori.yaml'`                              | Run `cp ori.linux.yaml.example ori.yaml`                                                                                 |
| `ConfigValidationError: 'device.id' is required but missing`                            | Fill in all `device.*` fields in your `ori.yaml`                                                                         |
| `ConfigValidationError: 'device.name' is required but missing`                          | Add `name:` under `device:` in your `ori.yaml`                                                                           |
| `ConfigValidationError: 'device.location' is required but missing`                      | Add `location:` under `device:` in your `ori.yaml`                                                                       |
| `... names an environment variable that is not set: NAME`                               | Set required vars in `.env` and export `ORI_AUTOLOAD_DOTENV=true`, or replace `${VAR}` with literal values in `ori.yaml` |
| `Failed to create llama_context`                                                        | Reinstall llama-cpp-python: `pip install --no-cache-dir --force-reinstall llama-cpp-python`                              |
| `ori-runtime: command not found`                                                        | Install entrypoint: `pip install -e .`, or use `python -m ori.runtime`                                                   |
| `notice not sent: operator_contact is not configured` | A **warning** in development. Staging, production and `enforce_production_posture: true` refuse to start without it when SMS or WhatsApp is enabled. Set `actions.operator_contact` to a phone number |

---

## Next Steps

- Read [CONTRIBUTING.md](../CONTRIBUTING.md) to learn how to contribute
- Browse [open issues](https://github.com/ori-platform/ori-runtime/issues) for things to work on
- Explore [AGENTS.md](../AGENTS.md) for the five extension patterns
- Read [PRINCIPLES.md](../PRINCIPLES.md) for the design philosophy
