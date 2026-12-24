# The configuration set's record

runtime-config-orchestration/v1 requires the consumer to hold its accepted
configuration set durably: the latch, the accepted provisioning generation, and
the bindings it retains. This is the runtime's record of that set. Code:
`ori/config_set/`.

## Where it lives

The location comes from where the running release is installed, never from
`--config`, a document or an installer argument. A managed installation's
location reads no environment variable. An unmanaged run's is relative to the
account's environment (`XDG_STATE_HOME`, then `HOME`), as the XDG rule says.

- **Managed installation:** `<root>/data/config-set/record.json`. `<root>` is
  found by walking up from the running module to `<root>/releases/<version>`,
  and the installation's `current` must name that same release
  (`ori/installer/paths.py` `resolve_install_layout`, which reads no
  document). Code under a `releases/` directory that is not the
  installation's active release is refused, never treated as unmanaged. A symlinked root resolves to one record.
- **Not a managed installation** (a source checkout, a pip install, the
  phone): `${XDG_STATE_HOME:-~/.local/state}/ori/config-set/record.json`, one
  per account. A relative `XDG_STATE_HOME` is ignored, as the XDG rule says.
  Limit: two development configurations for different devices on one account
  share a record, and the second is refused as another device's, unless each
  runs with its own `XDG_STATE_HOME`.

The directory is created owner-only (0700). It is refused when it is a
symlink, when its group or others may write to it, or when another account
owns it. Running as root, the installer also accepts a directory owned by the
installation's service account, the account it gave the directory to; no
other owner is ever accepted (`ori/config_set/lock.py`). Root hands a directory
it has just created to that account through the directory's no-follow
descriptor, once the descriptor shows root's own directory at mode 0700. The
system service account is the installer's fixed `ori-runtime`; running as
root on a system installation where it does not exist, the installers and
`commissioning deliver` refuse rather than create or accept a root-owned
directory the service would refuse.

## What it holds

Positions only. Binding bodies stay in the state store.

```text
{"schema": "ori.config-set-record.v1",
 "device_id": "<the device's id>",
 "latched": true | false,
 "provisioning": null
               | {"generation": 1, "legacy_derived": true}        (unlatched only)
               | {"generation": <int >= 1>, "config_sha256": "<hex64>"}   (latched only),
 "bindings": {"accepted": P | null, "pending": P | null, "withdrawn": P | null},
 "digest": "<hex64>"}

P = {"binding_seq": <int >= 1>, "canonical_hash": "<hex64>",
     "inventory_generation": <int >= 1>, "supersedes": "<hex64>" | null}
```

- `config_sha256` is the SHA-256 of the accepted document's `config` member in
  runtime-config-signing/v2's canonical bytes (sorted keys, no whitespace,
  UTF-8 as written).
- `digest` is the SHA-256 of the canonical JSON of every other member, with
  sorted keys, no whitespace and ASCII escapes. The file holds that same
  canonical form, digest included.
- `withdrawn` is the binding the latch withdrew. It licenses nothing, and it
  remains the predecessor for `binding_seq` and `supersedes`.

A record that does not parse under exactly this form is refused at start in
every posture. That includes an unknown or repeated member, a wrong type, a
digest that does not match, more than 64 KiB, a symlink or a non-regular file.
A record that mixes the two sets is refused the same way:

- an unlatched record holding a v2 document or a withdrawn binding;
- a latched record holding the legacy document;
- binding positions that are not strictly increasing in the order withdrawn,
  accepted, pending;
- an unlatched accepted binding with no accepted document.

## Missing records and occupied installations

A missing record is read as unlatched only on a genuinely empty installation.
The installation is occupied, and a missing record refuses the start in every
posture, when any of these exists (`ori/config_set/occupancy.py`):

- any entry in the record directory, except the writer's own uncommitted
  temporary file (`.record.json.<16 hex>.tmp`), which holds nothing accepted;
  the next commit removes it;
- the state store or the evidence key beside the presented document
  (`ori_state.db`, `ori_evidence.key`). The installation layout fixes both
  names; runtime-config/v2 retires `database.path`, `evidence.db_path` and
  `evidence.key_path`, so no document chooses them;
- on a managed installation, any entry in `<root>/data/` other than what is
  laid down before a first start: `ori.yaml`, the record directory, and a
  binding delivered to `commissioning/binding.json` with the temporary files
  `commissioning deliver` writes it through (`.binding.json.<random>.tmp`).
  Anything else in `commissioning/` counts. This is judged from the layout,
  whatever `--config` names. A `data/` or `commissioning/` that cannot be
  listed, or is a symlink, counts as occupied. The anchors live in the
  service environment, not in `data/`.

The refusal names each entry that occupies the installation.

An empty record directory records nothing, so it does not count. Nothing
clears the record; `ori config-set retire-identity` retires it (below).

## Replacing the device identity

evidence-exchange's identity replacement re-provisions the device under a new
`device.id` on the same installation, keeping the retired identity's evidence
store. Renaming `device.id` under the record is refused as another device's.
The runtime's step is `ori config-set retire-identity`, run with the service
stopped (`ori/config_set/retire.py`):

- Under the acceptance lock it renames `record.json` to
  `record.retired-<sha256 of device_id>.json`, kept for audit. It links the
  new name first, so an existing retired record is never replaced. A run
  stopped after the link completes when run again before the service starts;
  once the service has rewritten `record.json`, the retire is refused until
  the stray retired file is removed by hand.
- A system installation's record is retired by root only; a user
  installation's by its account. No remote command, configuration or
  installer argument reaches it.
- A record directory that holds only retired records, beside nothing but the
  writer's temporary file, starts fresh for a `device.id` none of them names,
  whatever runtime state the retired identities left. Every retired
  `device.id` is refused, at start and for a binding.
- Such an installation licenses no host-derived identity: the installers
  generate no `ori.yaml` there, so the new identity starts only under a
  presented document.
- A retired record that cannot be read, or whose name is not its own
  `device_id`'s, refuses the start. A retired record beside anything else in
  the record directory, a live record included, makes it no fresh start: a
  live record binds its device as before.

The state store is kept, and the new identity attests only the actions and
declined Tier C proposals its own `device.id` recorded.
An action the retired identity left `pending` or `failed` is never signed into
the new chain: it keeps its status and stays in health's
`attestation_gap_count`, and each start logs how many there are. A declined
Tier C proposal the retired identity opened is not attested by the new one
either, including one the new identity's start closes.

Limit: the record directory belongs to the service account, which can already
rewrite `record.json` itself, so the record and its retired copies bind what
an installer, a delivery or a presented document can do, never that account.
"Root only" refuses the command, not the account's own file writes.

The first start under the new `device.id` completes the replacement
(`ori/runtime/_config_set_wiring.py`). Over a record directory that holds only
retired records, and after every other refusal, it opens the state store beside
the presented document and, in one transaction, before the new record is
committed:

- drops every alert report not yet acknowledged, signed or not, and every
  withholding tally, each counted in runtime-health/v4's `alert_reports`
  (alert-delivery/v1, *Key changes*). A later observation of an attempt the
  retired identity made is counted there too, never signed;
- ends every open app-notice handover. The notice is not published again, and
  an attempt with nothing recorded is recorded `unconfirmed`;
- leaves the alert outbox to be sent as before. Later attempts of a notice
  queued then are counted as unreported attempts.

A start stopped before the record is committed does it again, and drops and
counts nothing twice. A store that is locked, damaged or cannot be written
refuses the start, and nothing is recorded; an absent store is left absent.
Limits:

- Only the store beside the first presented document is covered. A store
  another identity used, put there later, is not recognised: what it holds is
  published, and its unsigned reports signed, as this identity's.
- The retired identity's process must have ended before the first start under
  the new one. Reports it records after the drop are published as the new
  identity's.
- A `record.json` lost while retired records remain reads as a replacement. The
  current identity's queued reports are then dropped and counted.
- No new report key is made (ori-runtime#1478). Before the first start under
  the new identity, move the retired identity's `ori_evidence.key` and evidence
  store out of the document's directory, and keep them. Left there, the key
  signs the new identity's reports, which a receiver refuses as
  `key_not_enrolled`.

Limits:

- An unmanaged run has no data root, so only the store and the key beside the
  presented document count. A state store kept anywhere else is not seen.
- On a managed installation, anything else in `data/` occupies it, and the
  start refuses: a `.env`, a `skills/` directory, a model, or the installer's
  interrupted-write temporary file (`.ori.yaml.<hex>.tmp`).

## Writing

The runtime's start step (`ori/config_set/start.py`) is the only writer. It
holds an exclusive `flock` on the record directory from reading the record to
the commit. The commit writes a synced temporary file in that directory,
renames it over `record.json` and syncs the directory, so the rename is the
one commit point. `tests/config_set/test_writer_boundary.py` refuses any other
module that names the writer, and any module but the runtime's start
(`ori/runtime/_config_set_wiring.py`) that names `accept_presented` or
`accept_binding`. Validation, the doctor, dry runs and candidate loads
therefore never advance the latch or the generation.

A binding's position is committed only after its body is written to the
state store, in the same acquisition of the lock: a crash between the two
leaves a body the record does not name. Over an unlatched record the next
start presents it again and records it; under the latch it stays unlicensed
(see *Bindings*). The reverse order would leave the record
naming a body the store lacks, and presenting it again would be `stale`.

The record is committed only for a presented document accepted whole: its own
stages, freshness and the latch, and every rule `Config.load` applies to it,
posture included, so a production document must carry a verified signature. The start
report carries that `Config`, so the runtime starts on the configuration that
was decided rather than loading the file again. A refusal of any kind,
including a record directory that cannot be created, locked or written, is a
`refuse` report and commits nothing.

## At start

The runtime's first startup stage, `configuration`, calls the start step
(`ori/runtime/_config_set_wiring.py`) instead of loading `ori.yaml` itself, in
every posture, development included. It runs before the state store or the
evidence key is created, so the first commit lands first. The start's host
checks (an autoloaded `.env` under hardened posture, the required runtime
capabilities, a commissioning anchor that is the provisioning anchor) run on
the decided Config under the lock, before the commit, so a host refusal never
advances the accepted generation. Any refusal stops the start with a
`ConfigValidationError`.

- **Managed installation:** the installer creates the record directory inside
  `data/` and gives it to the service account, so the directory is owned by
  the account that locks it at every start.
- **Development and tests:** one record per account. Developers running two
  configurations for different devices on one account set `XDG_STATE_HOME` per
  configuration; otherwise the second is refused as another device's. The test
  suite gives each test its own `XDG_STATE_HOME` (`tests/conftest.py`).

## Bindings

The commissioning stage decides a presented `commissioning/binding.json`
that passed the binding contract's own stages through `accept_binding`, under
the lock, with the one decision function `decide_binding`
(`ori/config_set/transitions.py`): the record's freshness against its
accepted, pending and withdrawn positions, then composition with the accepted
document's `inventory_generation`. An `accepted` binding's body is written to
the store, then its position is committed. `inventory_ahead` is held pending.
A refusal is the stage's `last_verdict` (`freshness`, or `composition` for
`inventory_behind`), and the binding in force is unchanged. The set's verdict
on a binding is a closed set (`accepted`, `inventory_ahead`,
`inventory_behind`, `stale`, `malformed`).

A binding the record names, as its accepted or pending position, presented
again is `accepted` or `inventory_ahead` with nothing committed. An `accepted`
one whose body the store lacks is written to the store again; that holds
while the store still holds its predecessor, since the store's own freshness
judges it first.

The store's binding in force presented again, when the record does not name
it:

- **Unlatched record:** it is decided as any binding, so a device
  commissioned before the record existed, or one that crashed between the
  store write and the record commit, is recorded at its next start.
- **Latched record:** store presence alone never establishes an accepted
  position. It is decided as a new arrival, and the store's freshness refuses
  it as `stale`, since it is the store's newest binding. This covers a record
  latched with no withdrawn position although a binding was in force.

Actuation is licensed only when the record's accepted position names the
store's binding in force (`canonical_hash`) and, once the record is latched,
that position is at the accepted document's inventory generation. Otherwise
the binding in force is withheld. The cause is set as `last_verdict` at stage
`composition`, replacing any verdict this start recorded and whether or not a
binding file was presented: `inventory_mismatch`, `withdrawn` or
`not_accepted`. These three are runtime-local diagnostics, not
runtime-config-orchestration/v1 verdicts. Unlicensed actuation is distinct
from the start's outcome: with declared actuating hardware, a hardened start
refuses and a development start continues degraded. Neither establishes
physical protection.

Limits, each failing closed:

- **A crash while a binding is accepted under the latch,** the first or any
  later revision. Its body reaches the store and the record commit is lost.
  The record and the store cannot tell this from a binding the record never
  accepted, so it stays unlicensed, and
  a re-issued binding cannot pass both checks: the store expects it to
  supersede the stranded binding, the record the predecessor it names.
- **A lost store with the record intact.** The record's accepted binding
  presented again is retained again only when it names no predecessor;
  otherwise the store's freshness refuses it. No new binding can pass both
  checks: the store expects no predecessor, the record its accepted one.

Each requires a separately defined recovery procedure; none exists yet, and
removing the record's latch or freshness state would discard the guarantees
these refusals keep. Until then the device stays unlicensed.

A record written before bindings were recorded holds no binding position,
so, while unlatched, it is healed only by presenting the store's binding in
force; a revision presented first is judged against the record alone.

## Delivery and the installers

Each reads the record under the acceptance lock and never writes it. A
corrupt record refuses each of them; one bound to another device refuses
delivery and `ori-config-install`, which judge a document against it.

- **`ori commissioning deliver`** holds its delivery lock on the configuration
  directory, then the acceptance lock, from reading the binding in force to
  writing the staged file. It decides as the next start does: the presented
  document over the record, then the delivered binding over the set that
  leaves, through `decide_binding`. `stale` and `inventory_behind` are
  refused, and `inventory_ahead` is staged and reported `pending`. The binding
  in force delivered again is reported `in_force` only when the record will
  license it; otherwise it is refused at `composition` with the reason the
  start would withhold it. A record that cannot be held is
  `config_record_unavailable`; a record, or a presented document, the start
  would refuse is `config_record_refused`.
- **`ori-config-install`** verifies the generated document, decides it over
  the record as the start would (freshness, the latch, the device, and
  `Config.load`), and replaces the destination with the lock held.
- **The Linux installer** creates `data/config-set/` and gives it to the
  service account, then refuses an installation with a corrupt record, or an
  occupied one with no record, before it writes `ori.yaml`
  (`ori/installer/config_record.py`). It does not judge the document it
  writes against the record; the next start does.

A missing record on an occupied installation refuses both installers. The
install pre-checks do not run the start's anchor-set check or its host checks
(an autoloaded `.env`, the runtime capabilities, the commissioning anchor);
the start runs them.
