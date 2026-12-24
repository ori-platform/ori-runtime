# Installing Ori Runtime on Linux

This guide covers installing a **signed Ori Runtime release** onto a Linux
device as a managed systemd service. Every byte is verified against a release
key whose private half never leaves AWS KMS, and nothing is unpacked or
executed until that verification succeeds.

If you want to run Ori from a source checkout for development, see
[`linux-setup.md`](linux-setup.md) instead. That is a different path with
different guarantees.

---

## Requirements

| Requirement | Why |
| --- | --- |
| Linux on `x86_64` or `aarch64` | The only published targets |
| Python 3.11, 3.12 or 3.13 | Bundles are built per interpreter version |
| SQLite 3.39 or newer | The state store's history queries need it, and `sqlite3` uses the library the host supplies |
| Bash | The bootstrap is a Bash/Python polyglot and refuses other shells |
| OpenSSL 3 or newer | Ed25519 verification needs `pkeyutl -rawin` |
| systemd | The runtime is installed as a managed service |

**Production support is expressed as tested platform tuples**, not one global
interpreter version:

| Platform | Architecture | Python | Status |
| --- | --- | --- | --- |
| Raspberry Pi OS Trixie (64-bit) | `aarch64` | 3.13 (stock) | Production-supported — the Raspberry Pi target, see `docs/RASPBERRY_PI_SUPPORT.md` |
| Ubuntu 24.04 | `x86_64` | 3.12 (stock) | Production-supported |
| Raspberry Pi OS Bookworm | `aarch64` | 3.11 (stock) | Bundle published, not a certified target: the GPIO pin factory the runtime stages is Trixie's |
| Other published bundles | `x86_64`, `aarch64` | 3.11, 3.12, 3.13 | Community compatibility |

Every tuple above uses the interpreter its distribution ships, so no manual
Python installation is required.

Both production-supported tuples are certified on the published `v2.5.0-rc.7`
bundle: each was installed from the release origin against the production trust
anchor, survived a genuine reboot, rolled back off a deliberately failing
candidate onto the restored release, and uninstalled cleanly. The records are
`docs/releases/evidence/v2.5.0-rc.7-published-systemd-host-linux-aarch64-python3.13.md`
with `docs/releases/evidence/v2.5.0-rc.7-rollback-published-linux-aarch64-python3.13.md`,
and `docs/releases/evidence/v2.5.0-rc.7-published-systemd-host-linux-x86_64-python3.12.md`.
The installer has changed since that candidate, and neither `v2.5.0` nor `v2.5.2` has been
through the runbook; the release notes' known gaps say what changed.

Building, signing and passing the suite for a tuple is a different claim from
installing on it, which is why the other bundles are listed as published rather
than supported: nothing has been installed and rebooted on them.

Where the distribution's `python3` is some other version, the installer looks
for a supported one rather than refusing the host: it tries `python3.13`,
`python3.12`, `python3.11`, then `python3`, and uses the first that reports a
supported version. A workstation whose default is 3.10 installs normally as
long as one of those is present. If none is, the installer says so — and names
a package only after asking `apt-cache policy` whether this host can actually
install it, so it never sends you to a command that cannot work.

### Trixie before 3.13 bundles existed

Earlier releases published 3.11 and 3.12 only, so a stock Trixie host reported
`unsupported_target` despite being perfectly capable. The documented workaround
was to install 3.12 and point a root-owned `/usr/local/bin/python3.12` at it,
which `ori/installer/trusted_paths.py` accepts deliberately — a root-owned
symlink under a root-owned prefix satisfies the system-scope trust check.

**That step is no longer needed.** It remains valid, and an installation made
that way keeps working, but a fresh Trixie install should simply use the stock
`python3`. If you set up such a symlink, note that re-running the installer now
selects `python3.13` ahead of it, which would install the 3.13 bundle rather
than the 3.12 one. The installer refuses that as `target_changed` (see
[Upgrading](#upgrading)); pass `--allow-target-change` to move to 3.13.
Identity and data are preserved across the switch.

**System scope additionally requires that interpreter to be one only root can
change.** The release's environment is built from it and links back to it, so a
Python installed under pyenv, a home directory, or any other prefix an
unprivileged account can write would produce a release whose executing code
that account could replace. The installer checks this before it changes
anything and stops with the package-manager command if it fails; a distribution
Python (`sudo apt install python3`) satisfies it. User scope is unaffected —
it never claims code the runtime cannot rewrite.

**Raspberry Pi OS Bullseye is not supported.** It ships OpenSSL 1.1.1, which
cannot perform the required verification — the installer reports
`crypto_unavailable` rather than pretending otherwise.

**SQLite comes from the distribution, not from the bundle.** Python's `sqlite3`
binds to the library the host provides, so it is the one dependency the
hash-locked wheelhouse cannot pin. The runtime refuses to open its state store
below 3.39, because the sensor-history averages use a `HAVING` clause on an
aggregate query with no `GROUP BY` and older libraries reject that form.

The stock distribution rows above ship newer libraries already — Trixie
3.46.1, Ubuntu 24.04 3.45.1, Bookworm 3.40.1. "Other published bundles" makes no
claim here, because a bundle carries no SQLite. And clearing the Python
requirement does not imply clearing this one: an interpreter installed at a
trusted path on an older distribution satisfies the first while the host library
stays where the distribution left it.

**Fedora is deferred.** Its current releases ship Python 3.13, which is now a
published target, so the interpreter is no longer the obstacle. What remains is
that no Fedora tuple has been evidenced end to end.

---

## Missing OS prerequisites

If something the installation needs is absent, the installer tells you what and
why, shows the exact command, and asks. The default answer is **No**:

```text
Some OS packages this installation needs are missing:
  python3-venv             python3-venv  — building the offline runtime

On Raspberry Pi OS Bookworm, this would run exactly:
    apt-get install --no-install-recommends --yes python3-venv
apt may install required OS dependencies and update package-manager state.
No Python packages are downloaded from package indexes.

Install these packages now? [y/N]:
```

Declining leaves the host exactly as it was and stops the install with
`prerequisite_install_failed` and the command to run yourself. So do lacking
administrator privileges, running on a distribution the installer does not know
how to prepare, and cancelling the prompt. "No" means "do not change my
system" — never "continue without something the installation needs".

Package names come from a fixed allowlist and are placed into a fixed argument
array; nothing is passed through a shell, and operating-system components such
as `systemd`, `python3` and `bash` are never candidates. Automatic help is
available on Raspberry Pi OS and Debian Bookworm, and on Ubuntu 24.04.

**Unattended runs never prompt and never modify the host.** They fail with the
same code and the same command, so automation stays reproducible.

This check runs only after the release bundle has been authenticated. An
unsigned or tampered bundle can never reach a package prompt.

---

### If you enable the gateway

The installer does not enable the gateway, and a default installation needs no
broker. If you later install a config with `gateway.enabled: true` — the site
coordinator role — that config asserts an MQTT broker exists on the device.

The installer will not install one. A broker is shared system infrastructure,
the same reason `openssl` and `ca-certificates` are reported rather than
installed. Provide it with your distribution's package manager and harden it as
described in [MQTT_SECURITY.md](MQTT_SECURITY.md).

`ori doctor` warns when no broker answers at the configured address. That is
advisory: a broker may start after the runtime, and Tier D safety actions fire
from the rule path regardless of broker availability.

Doctor also reports which environment variable the gateway reads its shared
secret from, but not whether the secret arrived. An `ori doctor` run from a
shell does not inherit the service environment; the one the installer runs
receives the variables from the service environment file and still reports only
the name. A missing secret prevents runtime startup, which is where it becomes
visible.

An enabled gateway with an unusable `broker_url` — bad scheme, no host, invalid
port — fails config validation rather than being reported later.

## Install

### Interactive

```sh
curl -fsSL \
  https://github.com/ori-platform/ori-runtime/releases/download/v2.5.2/install-linux.sh \
  | bash -s -- --version 2.5.2 -- --scope system
```

The bootstrap needs the installation scope (`--scope system` or `--scope user`,
or `--root`) before it verifies anything, because the bundle is checked against
the signature policies kept by the installation it will replace; without one it
stops before downloading. You are then asked, in order: a device ID, a device
name, a location, and an optional operator contact. Then the values are read back and
you confirm. Nothing durable has been written to the host at that point — the
bundle has been verified, but packages, the service account, the install root
and the environment all follow your confirmation.

Piped installs reopen `/dev/tty` for those prompts; if no terminal is available
the install fails rather than silently choosing defaults. Prompts and progress
go to stderr, so `--json` output stays parseable even during an interactive run.

`ori-install-linux` and `ori install`, run without `--scope`, ask for the scope
first, and there is no silent default:

```text
Installation scope:

  1. System — recommended for deployed devices
     Starts during boot without login.
     Runs as dedicated unprivileged user ori-runtime.
     Requires administrator privileges.

  2. User — intended for workstation evaluation
     Runs as your login user.
     Stops after your last session unless lingering is enabled.
     Does not start at boot without lingering.

Type 1 or 2. Press Enter to accept 1 (system).
Choose [1]:
```

Pressing Enter accepts the shown default, but you must submit the prompt —
a non-interactive run never inherits it. Choosing system scope without root
ends the install with the exact command to repeat; the installer will not call
`sudo` for you.

Device ID and name are suggested from this host's name, with the rules and
examples shown:

```text
  1-128 characters: letters, digits, dots, dashes, underscores.
  Examples: pi-ikeja-01, hvac.roof.3, meter_02
Device ID [pi-ikeja-01]:
```

Enter accepts the suggestion. A stock-image hostname — `raspberrypi`,
`localhost`, `ubuntu` — gets a short random suffix, because otherwise every
device flashed from that image would share an identity.

Location and operator contact are never suggested. The installer cannot know
them, and a plausible-looking location in a fleet report is worse than a blank
one. Operator contact may be left empty.

Rejected input is never echoed back.

Use `bash`, not `sh`. Under `dash` — which is `/bin/sh` on Debian and Ubuntu —
the script exits with a message telling you to re-run it with Bash.

### Unattended

Every identity value must be supplied; unattended mode never prompts.

```sh
curl -fsSL \
  https://github.com/ori-platform/ori-runtime/releases/download/v2.5.2/install-linux.sh \
  | bash -s -- --version 2.5.2 -- \
      --scope system \
      --unattended \
      --device-id energy-monitor-ikeja-01 \
      --name "Ikeja Office Energy Monitor" \
      --location "Lagos, Nigeria" \
      --deployment-type pi
```

### High-assurance install

`curl | bash` trusts HTTPS and GitHub release delivery for the bootstrap script
itself — the key embedded in the script cannot authenticate the file containing
it. The `install-linux.sh.sha256` published beside the script comes through the
same channel, so it detects corruption, not substitution. To remove that
residual trust, pin a version and compare the downloaded script with the one at
the release's signed, immutable version tag, after verifying the tag's
signature:

```sh
version=2.6.0
git clone --depth 1 --branch "v${version}" https://github.com/ori-platform/ori-runtime.git
git -C ori-runtime verify-tag "v${version}"   # needs the maintainers' signing key
curl -fsSLO "https://github.com/ori-platform/ori-runtime/releases/download/v${version}/install-linux.sh"
cmp install-linux.sh ori-runtime/scripts/install-linux.sh
less install-linux.sh
bash install-linux.sh --version "${version}" -- --scope system --unattended ...
```

Everything after the bootstrap is already covered by the KMS signature.

---

## Scope: user or system

| | `--scope user` | `--scope system` |
| --- | --- | --- |
| Runs as | Your login account | An unprivileged service account |
| Install root | `~/.local/ori` | `/opt/ori` |
| Unit file | `~/.config/systemd/user/ori-runtime.service` | `/etc/systemd/system/ori-runtime.service` |
| Environment file | `~/.config/ori/runtime.env` | `/etc/ori/runtime.env` |
| Requires root | No — and refuses to run as root | Yes |
| Starts at boot | Only if lingering is enabled | Yes |

System scope runs the runtime as **`ori-runtime`**, an unprivileged account with
no home directory and no login shell. The name is fixed and is not
configurable — like `postgres` or `docker`, it is the same on every host, so the
unit file, the permission checks, the documentation and any support answer all
refer to the same identity.

The installer creates the account if it does not exist. That happens after the
bundle signature is verified and after you confirm the device values — an
unsigned bundle must not be able to leave an account behind — and before any
package is installed or the environment is built. You are asked first;
declining stops the installation and prints the command, since a system service
whose account is missing cannot start. Under `--unattended` it is created
without asking, because automation that selected system scope has already
chosen a system install.

An account that already exists is used exactly as found — its group, home, and
shell are never modified, since they may have been set deliberately. Uninstall
leaves the account in place: files outside the install root may belong to it,
and a freed uid can be reused by a later account.

If you prefer to create it yourself beforehand:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ori-runtime
```

Under system scope the installed code stays root-owned and read-only to the
service: the runtime can read its config and create its health socket, but
cannot modify the code it executes. `ori doctor` proves this with a mandatory
`permissions.code` check.

**User scope cannot offer that property, and does not pretend to.** The release
and the runtime share one Unix owner, so the account running the code can
always restore write access to it — read-only permission bits would describe
the current state, not a boundary. `ori doctor` therefore reports
`permissions.code` as a warning under user scope. The installation is complete
and usable; what it lacks is privilege separation, which only system scope
provides.

Choose **system** for devices in the field. Choose **user** for a workstation
or a trial where you do not want a root-owned install.

### The operator identity

The runtime's operator socket (Tier C reconciliation, the commissioning
reference and the approver registry) admits root and at most one other user: the
installed operator identity. A system install records it only when you name it:

```sh
sudo ori install --bundle ... --signature ... --scope system \
  --operator-uid "$(id -u ada)"
```

- **What it grants.** The runtime admits that user, as it admits root, to every
  operation on the socket, including settling an uncertain Tier C dispatch. It
  grants no access to the state store or to the install root: `/opt/ori` stays
  closed to other accounts, so that user cannot run the bridge installed there
  (`ori.cli_bridge evidence reconcile-tier-c`) without further access. Name the
  person responsible at the site, not a shared account.
- **What is accepted.** One decimal user ID of an account that exists on the
  host, never `0` and never the service account's. Anything else, an empty value
  or a user-scope install is refused with `config_validation_failed` before
  anything is changed. It is never prompted for and never inferred from
  `SUDO_UID`, the user running the installer or `ori.yaml`.
- **What is written.** `operator-uid` at the install root: root-owned, mode
  0644, the user ID and a newline, put in place by one rename before the service
  starts. The install is refused with `unsafe_install_root` if the runtime would
  not accept it, for example under a root whose parent another account can
  write, or if something other than a small regular file is already there.
- **Reinstall and upgrade.** Without the option the file is left exactly as it
  is, valid or not. With it the file is replaced, and a rollback restores what
  was there. To withdraw the identity, delete the file as root and restart the
  service.
- **The grant follows the user ID, not the account.** Withdraw it before
  deleting that account: an account later created with the same ID would hold
  it.
- **Uninstall** always removes it, with or without `--remove-data`.

`ori doctor` reports it as `operator.identity`: `installed`, `missing` or
`invalid`. Only `invalid` is a warning: naming no operator is a complete
configuration in which root alone is admitted. It never
reports the user ID; root can read that from the file.

---

## What the installer does

1. Verifies the bundle signature, digest, size, version, and target before any
   archive is opened.
2. Builds an isolated environment from the bundle's hash-locked wheelhouse with
   no package-index access — no live PyPI resolution, ever.
3. Validates the config through the new release's own validator. An existing
   `ori.yaml` is kept as deployed; a minimal one is generated only when none
   exists. Credentials are never collected here; secrets belong in the
   environment file.
4. Installs the systemd unit and activates the new release atomically.
5. Restarts the service and waits for the runtime's health socket to report
   healthy for the configured device.
6. Only then enables the service for boot.

If any step fails, the previous release is restored along with its config and
unit, and the service is restarted against them. A first install that fails
leaves no Ori installation behind.

One thing is not undone: OS packages you approved earlier in the run. They are
installed by your system's package manager on your explicit instruction, and
removing them automatically could break unrelated software that now depends on
them. If an installation fails after that point, those packages remain, and the
failure message says so.

On success the installer prints a human summary naming the installation and
what happens to it after a reboot:

```text
Ori Runtime installed

  version   2.5.2
  scope     system
  device    energy-monitor-ikeja-01
  root      /opt/ori
  release   /opt/ori/releases/2.5.2
  config    /opt/ori/data/ori.yaml
  data      /opt/ori/data
  socket    /opt/ori/data/health.sock
  unit      /etc/systemd/system/ori-runtime.service
  runs as   ori-runtime

  Starts during boot without anyone logging in.
```

Colour is suppressed when output is not a terminal, when `NO_COLOR` is set, or
when `TERM=dumb`.

Pass `--json` when a program consumes the result. Stdout then carries exactly
one JSON document — on failure as well as success — while prompts and progress
go to stderr:

```json
{"active_release":"/opt/ori/releases/2.5.2",
 "boot_persistence":true,
 "changed":true,
 "config_path":"/opt/ori/data/ori.yaml",
 "data_path":"/opt/ori/data",
 "device_id":"energy-monitor-ikeja-01",
 "diagnostics":[{"name":"install.identity","status":"PASS","mandatory":false,
                 "message":"Ori 2.5.2 installed in system scope at /opt/ori"}],
 "health":{"device_id":"energy-monitor-ikeja-01","critical":false},
 "health_socket":"/opt/ori/data/health.sock",
 "install_root":"/opt/ori",
 "launcher_installed":true,
 "launcher_path":"/usr/local/bin/ori",
 "next_step":"Run `ori doctor` at any time to check this installation.",
 "scope":"system",
 "service_user":"ori-runtime",
 "status":"healthy",
 "unit_path":"/etc/systemd/system/ori-runtime.service",
 "version":"2.5.2",
 "warnings":[]}
```

Every key above is always present on a successful install. `diagnostics`
carries the full doctor report and `health` the runtime snapshot; both are
abridged here for readability.

A failed `--json` run emits a stable error document instead:

```json
{"error":{"code":"unsupported_target","detail":"installer requires Linux"},
 "ok":false,"schema_version":1}
```

---

## The `ori` command

The installer writes a launcher so one command works regardless of which
release is active:

| Scope | Launcher |
| --- | --- |
| `user` | `~/.local/bin/ori` |
| `system` | `/usr/local/bin/ori` |

It resolves the active release when it runs, so upgrades and rollbacks take
effect without rewriting it. Available commands:

```sh
ori doctor              # diagnose this installation
ori status              # where it lives and whether it is running
ori config validate     # check the installed config
ori install             # verify and install a release bundle
ori uninstall --scope   # stop the service and remove the installation
ori --version
```

Every command has `--help` covering examples, scope behaviour, exit-status
meaning, and `--json` where relevant. Exit statuses are consistent: **0**
succeeded, **1** ran and reported a failure, **2** could not run at all — no
installation found, an ambiguous scope, or a refusal on safety grounds.

If the launcher directory is not on your `PATH`, the installer says so and
gives you the exact line rather than claiming the command is ready:

```text
/home/pi/.local/bin is not on your PATH, so the `ori` command will not be
found yet.
Add it for this shell:
    export PATH="/home/pi/.local/bin:$PATH"
To make it permanent, add that line to ~/.profile (or ~/.bashrc, or ~/.zshrc
for zsh).
```

A user-scope launcher refuses to run as root before reaching any release code,
because a user installation is writable by its owner and running it under
`sudo` would execute unprivileged code with full privilege. Re-run it as the
account that owns the installation.

The installer replaces or removes only launchers it wrote. A file you put at
that path yourself is left alone, and the install reports the conflict rather
than failing.

---

## Automatic diagnostics

After the service is enabled, the installer runs the installed `ori doctor` by
its absolute path — never through `PATH`, which could resolve a different
release — bound to the installation it just activated. It checks:

- the config parses and validates through the runtime's own loader;
- the runtime answers on its health socket and reports the expected device;
- the service is active, and whether it is enabled;
- boot persistence, and where it comes from;
- the service account can read its config, execute its interpreter and write
  its data — and **cannot** modify the verified release;
- host prerequisites;
- under system scope, whether an [operator identity](#the-operator-identity) is
  installed;
- optional capabilities: sensors, relay, messaging, gateway, local SLM.

Each result is `PASS`, `WARN` or `FAIL`. A **mandatory** failure — invalid or
unreadable config, wrong runtime identity, an inactive service, unsafe
permissions — fails the installation and rolls it back to the previous release.

Warnings do not roll anything back. A user service that will not survive a
reboot is a real warning worth acting on, but it is a working installation.
Deliberately disabled integrations are informational, not faults.

Run it yourself at any time:

```sh
ori doctor                    # the only installation present
ori doctor --scope system     # when both user and system exist
ori doctor --json             # one JSON document on stdout
```

Scope is never inferred from whether you used `sudo`. If both a user and a
system installation exist, `ori doctor` refuses to guess and asks for
`--scope`.

An install root that cannot be read is not treated as one that is absent. A
system installation leaves `/opt/ori` owned by root with the service account's
group and mode 0750 — traversable by the runtime, not by an ordinary operator
account — so inspecting it without privilege gives a permission error rather
than an answer — including
after a system install has rolled back and left the directory behind. When one
installation is definitely present and the other cannot be read, the readable
one is selected and named in the report; the unreadable one cannot be the
installation this account is running. When nothing can be established either
way, the command says so and asks for `--scope`, and reports the path it could
not inspect. No diagnostic command ends in a traceback because of a filesystem
permission.

---

## Boot persistence

System installs are enabled for boot and the installer fails if that cannot be
confirmed.

User installs depend on lingering, which is off by default. Without it the
service stops after your **last session ends**, and does not start at boot.
Closing a terminal is not the same thing: a desktop session, or another SSH
connection, keeps the service alive — which is why a user install can appear to
survive logging out and then be gone after a reboot.

Persistence for a user install needs **both** lingering enabled and the unit
enabled; `ori doctor` reports the two states separately and names which one is
missing. The installer reports this rather than implying persistence you do not
have. If `boot_persistence` is `false`:

```sh
sudo loginctl enable-linger "$USER"
```

---

## Keeping the clock in step with the site

On a site LAN the runtime host follows the site gateway's clock. The gateway
serves NTP to the site (see "Keeping site clocks in step" in the gateway's
operations guide), and the runtime host is a client of it. The installer does
not touch the host's time service, so set this up yourself. The host must
reach UDP port 123 on the gateway host. Phone runtimes are not covered here.

Use chrony, set to step the clock only while it first synchronises. A
client that steps at any time carries a wrong step on the gateway host
straight to the runtime, and a forward step then holds up gateway messages
until real time catches up (see below). With chrony, a later error on the
gateway is slewed, at most about 83 ms per second, rather than stepped.

```sh
sudo apt install chrony      # replaces systemd-timesyncd
```

```text
# /etc/chrony/conf.d/ori-site-time.conf
server <gateway host> iburst
makestep 1 3
```

Then comment out the `pool` and `server` lines in `/etc/chrony/chrony.conf`
that point outside the site, and the `sourcedir` lines that read servers
from DHCP or `/etc/chrony/sources.d`, so the host follows the site alone.
Check:

```sh
sudo systemctl restart chrony
chronyc sources              # the gateway host, marked ^*
chronyc tracking             # Leap status: Normal
```

chrony steps only in its first three updates after it starts, so each
restart of chrony opens that window again. chrony itself does not save the
clock across a power cut. A host without a
real-time clock (a Raspberry Pi 4, for example) starts with an old time,
and gateway messages wait for the first synchronisation.

Alternatively, keep systemd-timesyncd, the default on Raspberry Pi OS and
Debian. It needs no new package, and it saves the clock to disk, so a host
without a real-time clock restarts near the time it stopped. It steps the
clock whenever its offset reaches 0.4 seconds, at any time, so it carries a
wrong step on the gateway host straight to the runtime. Point it at the
gateway with a drop-in:

```ini
# /etc/systemd/timesyncd.conf.d/ori-site-time.conf
[Time]
NTP=<gateway host>
FallbackNTP=
```

```sh
sudo systemctl restart systemd-timesyncd
timedatectl timesync-status   # Server: should name the gateway host
timedatectl                   # System clock synchronized: yes
```

A site that runs its own NTP server can name that server instead of the
gateway, with either client.

Ori starts without waiting for the clock, and nothing in it waits on
`time-sync.target`. A wrong clock still matters, in four ways:

- **Gateway messages.** The runtime signs every message to the gateway with a
  signing time that never repeats, even across a restart. If the clock steps
  back, the runtime refuses to sign, and never blocks, until the wall clock
  catches up with the last time it issued. A clock that ran ahead and was
  then corrected therefore stops gateway traffic for about as long as it ran
  ahead.
  The gateway has the same limit on its own messages.
- **DevicePolicy.** A policy expires by the wall clock. A clock that runs
  ahead expires it early, and the Tier B and C actions it grants are then
  refused. A clock that runs behind keeps an expired policy granting them.
  Tier A actions are always permitted, and Tier D never consults expiry.
- **Offline approval tokens.** A token's issue and expiry times are judged
  against the wall clock, within `actions.offline_tokens.max_clock_skew_s`
  (300 seconds by default). A clock off by more than that refuses valid
  tokens, or accepts expired ones. A token approves only an action that
  needs approval: a v2 token one open Tier C proposal, a v1 token a
  host-state action.
- **Signed requests from other devices.** Gateway envelopes and signed SMS
  webhooks are refused when their signing time falls outside the configured
  skew.

---

## Upgrading

Run the same install command with the new version. The installer verifies the
new bundle, prepares it alongside the current release, and only switches over
once the new one is healthy.

Downgrades are refused unless you pass `--allow-downgrade`, so a stale command
cannot quietly roll a fleet backwards.

The installer picks its bundle target from the interpreter it runs under, and
the bootstrap prefers the newest supported one, so a host that has gained
`python3.12` or `python3.13` since the last install would detect a different
target. Activating a release built for another target than the active one's
verified manifest names is refused as `target_changed`, before anything is
built, unless you pass `--allow-target-change`. A same-version re-run keeps
the release it has, and an active release with no manifest is not compared.

The installer keeps the signature policies each release declares
(`release-policies.json` at the install root) and refuses a release below them
as `release_policy_rollback`; `--allow-downgrade` never overrides that.
`uninstall --remove-data` deletes the kept policies; otherwise only a failed
first install that leaves nothing else under the root takes them with it.
Every install entry point settles the scope before it verifies the bundle, so
it reads the kept policies of the installation it will actually change.

### Moving a host from a release before runtime-release-bundle/v3

An installer from an earlier release cannot read a v3 signature envelope, so a
host running one cannot upgrade in place: `ori-install-linux` from the old
release refuses the new bundle. Move it once, with the bootstrap of the new
release, by the [high-assurance install](#high-assurance-install) path only:
a version-pinned script checked against the signed version tag. No installer
can tell how it was obtained, so this step is the operator's to follow.

That first install records the new release's policies. From then on an
automatic rollback to the earlier release is refused as
`release_predates_contract`: if the new release fails its health check it is
reported as `post_install_health_failed` with the refusal in the detail, the
new release stays active, and recovery is installing a release that carries
the kept policies.

An upgrade keeps the deployed `ori.yaml`: its sensors, skills, relay and every
other setting carry over unchanged. The new release's validator must admit it
before anything is activated. If it refuses the file, the install stops with
`config_validation_failed` naming the refusal, the file's content is left in
place, and the running release is untouched; correct the file and run the
command again.

An upgrade asks only whether to proceed. It says that the deployed `ori.yaml` is
kept and does not ask for a device name, location or operator contact. Those
flags (`--name`, `--location`, `--operator-contact`, `--deployment-type`) shape
only a config generated where none exists. On an upgrade the first three are
reported as not used; `--deployment-type` has a default, so it is ignored
without a report. To change an installed device's values, edit its `ori.yaml`.

### The config check and the service environment file

A config may take values from the service environment, such as
`token: "${ORI_SMS_TOKEN}"`. The config check before activation and the doctor
after it run with the variables from the service environment file
(`/etc/ori/runtime.env`, or `~/.config/ori/runtime.env` for a user install), so
a value the service resolves from that file is resolved for the check too. They
do not reproduce anything else about the service: not its user, working
directory or sandboxing.

- **Only the file counts.** The checks run with a fixed minimal environment
  (`PATH`, and for a user install the session variables `HOME`, `USER`,
  `LOGNAME`, `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`) plus the file.
  A variable exported in the shell that runs the installer does not make a
  check pass. A variable the config names and the file does not set is refused
  with `config_validation_failed`, naming the field and the variable.
- **Parsed as systemd parses it, never by a shell.** Nothing is sourced,
  evaluated or expanded: `$(...)` and `${...}` in a value stay literal. Quoting,
  backslash escapes, line continuations and `#` or `;` comments follow
  systemd's `EnvironmentFile=` rules, and a later assignment replaces an earlier
  one. A line systemd ignores is ignored here too, including one without `=`
  and a shell-style `export NAME=value`. A file with invalid UTF-8 in an
  assignment is ignored whole, as the unit's optional `EnvironmentFile=-` does.
- **A system install trusts only a root-controlled file.** The installer runs
  as root, so it refuses with `config_validation_failed` a file that is a
  symlink, is not a regular file, is not owned by root or is writable by group
  or others, and a file under a directory root does not control. A file larger
  than 1 MiB is refused in either scope.
- **Values stay out of output.** They reach the checks only through the
  subprocess environment, never the command line, and no refusal or report
  quotes them: a configuration error names the field and the variable.
- **The installer adds at most one variable, the evidence device secret.**
  Otherwise a missing file contributes nothing, as it does for the service.

### The evidence device secret

`evidence.enabled: true` needs a random install secret in the variable
`evidence.device_secret_env` names (`ORI_EVIDENCE_DEVICE_SECRET` unless the
deployed config names another); it seals the evidence key, and the runtime
refuses to start without it. This installer is the route that generates it;
`scripts/install-pi.sh` and `scripts/install-phone.sh` do not. It generates one
whether evidence is enabled yet or not. The result reports `evidence_secret` as
`generated` or `not_generated: <reason>`, and the summary prints the same. The
value itself is never printed, logged or placed in `ori.yaml`.

It fails an install in one case only: the secret was written but its directory
could not be synced (`config_validation_failed`, "could not be made durable").
The secret is in the file and a re-run keeps it; fix the storage fault, then run
the installer again.

- **Where it looks.** Only this environment file, and whether the unit has a
  drop-in directory (`ori-runtime.service.d` beside the unit) holding any
  `*.conf` entry. If it does, or the directory cannot be read, nothing is
  generated (`drop_in_present`), whatever the drop-ins say: set the secret in
  this environment file yourself. A secret given by `systemctl
  set-environment`, `environment.d` or a dotenv file is not seen, and the
  assignment generated here would override it, so set it in this file.
- **How it is written.** 32 bytes from the operating system's CSPRNG, appended
  after the file's existing content through a new owner-only (`0600`) file
  renamed into place; the file then is `0600` and owned by the installing
  account, and its earlier bytes are unchanged. An empty assignment counts as
  none: no key can be sealed under an empty secret, so the generated line goes
  after it and systemd reads the last one.
- **What it never touches.** A file that assigns the variable a non-empty value
  is not written at all, on install, re-install or upgrade
  (`existing_secret`). Nothing is generated while `ori_evidence.key`, even a
  dangling link, exists in the data directory (`key_already_sealed`): a new
  secret could not open that key.
- **When it writes nothing,** and why: the config does not name a variable the
  installer can resolve, such as one taken from `${...}` (`name_unresolved`);
  it names a process or loader variable, or another credential the runtime
  reads (`name_not_allowed`); the file is a symlink, not a regular file, or
  owned by another account (`env_file_unsafe`), cannot be read
  (`env_file_unreadable`), or ends inside a value or is one systemd would read
  differently (`unparseable_env_file`); the directory is a symlink, is owned by
  another account, fails the system trust check, or cannot be created or opened
  for any reason, such as `EACCES` or `ENOSPC` (`directory_unsafe`), or is
  writable by another account (`directory_writable_by_others`); another
  installer holds it (`locked_by_another_installer`); whether the key exists
  cannot be checked (`key_uninspectable`); or the write failed
  (`write_failed`). The file is left as it was, and the install continues.

A run that writes first removes temporary files an interrupted run of the same
account left beside the file.

Uninstall leaves the file, and the secret in it, in place. With
`--remove-data` the sealed key goes with the data directory, and the next
install seals a new key under the kept secret.

Re-running the same version is safe: it re-verifies, re-validates the deployed
config, re-applies its ownership and mode and every other permission, and
reports `"changed": false`.

---

## Rollback

Rollback is automatic. There is no manual rollback command because there is no
window in which you need one: if the new release fails to start or fails its
health check, the installer restores the previous release, its config, its unit,
and the operator identity if the run replaced it, restarts the service, and
confirms the previous release is healthy before reporting failure.

The failure is reported as `post_install_health_failed`. Rollback goes only to
a release whose declared policies meet the kept ones; when it is refused, the
detail says so (`release_policy_rollback` or `release_predates_contract`), no
rollback runs, the failed release stays active, and recovery is installing a
release that carries the kept policies. If the rollback itself
fails — which means the device may be running neither release — the code is
`rollback_failed` and the device needs attention.

### What a rollback or downgrade keeps

The state store (`ori_state.db`), the evidence store (`ori_evidence.db`) and
its key (`ori_evidence.key`) live in the data directory, beside `ori.yaml`; no
document chooses their location. They sit outside every
release. No install, rollback or `--allow-downgrade` snapshots, restores or
reverts their contents; only `uninstall --remove-data` removes them. A
system-scope install re-applies their ownership and modes. The provisioned
`ori.yaml` is the one data file the installer writes: a first install generates
it, a later install keeps its content and re-applies its ownership and mode, and
a rollback restores the earlier one, or removes it after a failed first install.

So a release always opens the stores as the last release to run left them:

- A new release that started before failing its health check may already have
  migrated them, and the release rolled back to opens them migrated.
- No schema version is checked, and an older release is not guaranteed to read
  a store a newer one changed. A store it cannot use fails its health check:
  `rollback_failed` after an automatic rollback, or `post_install_health_failed`
  for a downgrade, which then returns to the release that was running.
- A downgrade across a release that changed the runtime's evidence anchor epoch
  is allowed with `--allow-downgrade`. The older release seals under the epoch
  it derives, and an epoch it registered and had confirmed before keeps that
  confirmation, so nothing is re-registered.

---

## Uninstall

```sh
sudo ori-install-linux uninstall --scope system
```

This stops and removes the service, deletes the operator identity and the
installed releases, and removes the `ori` launcher. **Your data is kept** —
config, database, and logs under the data directory survive.

Only a launcher this installer wrote for this installation is removed. A file
you placed at that path, or one belonging to a different Ori installation, is
left alone. `--scope` is required so the wrong installation cannot be removed
by accident.

To remove data as well:

```sh
sudo ori-install-linux uninstall --scope system --remove-data
```

That is irreversible. Take a copy of `ori.yaml` and the state database first if
you may need them.

---

## Diagnostics

### Is it running?

```sh
systemctl status ori-runtime           # system scope
systemctl --user status ori-runtime    # user scope
```

### Logs

```sh
journalctl -u ori-runtime -f           # system scope
journalctl --user -u ori-runtime -f    # user scope
```

### Health

The runtime exposes a local read-only health socket at `<data>/health.sock`:

```sh
sudo /opt/ori/current/venv/bin/python -m ori.cli_bridge health snapshot \
  --socket /opt/ori/data/health.sock --timeout-ms 2000
```

This returns the same snapshot the installer health-gates on: device identity,
uptime, sensor state, capability posture, and whether any subsystem is
critical.

### Config

```sh
sudo /opt/ori/current/venv/bin/python -m ori.cli_bridge config validate \
  --path /opt/ori/data/ori.yaml
```

### Failure codes

Every failure exits `2` and prints `code: detail` to stderr. The codes are
stable and defined by `ori-specs/runtime-release-bundle/v3`.

| Code | Meaning |
| --- | --- |
| `unsupported_target` | Not Linux, or an unsupported architecture or Python version, or — for `--scope system` — a supported Python whose installation path is not root-controlled |
| `crypto_unavailable` | The host cannot verify an algorithm the signature set carries: OpenSSL missing or older than 3, or, in the bootstrap, older than 3.5 for an `ml-dsa-87` component — not a bad signature |
| `untrusted_release_key` | The bundle names a key set that is not pinned, or is revoked, or has no key for a component's algorithm |
| `invalid_signature_envelope` | The detached signature envelope is malformed or larger than 16,384 bytes |
| `malformed_signature_set` | The envelope's signature set is not well formed |
| `unknown_algorithm` | The signature set names an algorithm the suite does not define |
| `algorithm_not_accepted` | The signature set carries an algorithm this installer does not accept |
| `missing_required_component` | The signature set lacks an algorithm this installer requires |
| `signature_verification_failed` | A signature did not verify against the pinned key |
| `release_policy_rollback` | The release is below a kept signature policy, or omits a kept purpose; also in a health-failure detail when automatic rollback is refused |
| `release_predates_contract` | The envelope is from a release before runtime-release-bundle/v3; also in a health-failure detail when rollback to such a release is refused |
| `invalid_release_key_registry` | The pinned key registry is invalid — a defect in the release, not the host |
| `shared_release_key` | The pinned registry holds one public key in two key sets — a defect in the release |
| `invalid_signature_policy` | The installer's own signature policy is invalid — a defect in the release |
| `artifact_integrity_mismatch` | Size or digest mismatch, or a download problem |
| `unsafe_bundle_archive` | The archive contains something unsafe to extract |
| `bundle_manifest_mismatch` | Extracted files do not match the signed manifest |
| `invalid_release_version` | The requested version is malformed |
| `downgrade_forbidden` | Older than what is installed; pass `--allow-downgrade` if intended |
| `target_changed` | The release would run on another interpreter or architecture than the active one was installed for; pass `--allow-target-change` if intended |
| `unsafe_install_root` | The install root or a path within it is unsafe |
| `offline_install_failed` | The offline environment could not be built from the wheelhouse |
| `prerequisite_install_failed` | A required OS prerequisite is missing and was not installed |
| `config_validation_failed` | The release's validator refused the deployed or generated config, the deployed config could not be read, or an identity value was invalid |
| `service_start_failed` | The systemd unit or service identity could not be set up |
| `post_install_health_failed` | The new release did not become healthy; it was rolled back, unless the detail says rollback was refused |
| `rollback_failed` | Activation failed **and** rollback failed — the device needs attention |

`crypto_unavailable` is worth calling out: it means the host cannot perform the
verification, not that the release is bad. It is the expected result on
OpenSSL 1.1.1 systems such as Raspberry Pi OS Bullseye.

---

## Verifying what you installed

The release key is the `ed25519` key of the key set `ori-runtime-release-2026-01`,
pinned in this repository (`ori/installer/release-keys.json`) and in the
bootstrap, and normatively recorded in `ori-specs/runtime-release-bundle/v3`.
Its fingerprint:

```text
Public key   aDlW3MqinQM8y96szEqNske2ytKkxbmMDl87CuLbAQ8=
SHA-256      d4f44308d60fb78a33f709eebc85271f2b8c0d4e59e50bb77bf08f5864918c90
```

See [`RELEASE_SIGNING.md`](RELEASE_SIGNING.md) for the signing authority, its
custody, and the controls around it.
