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
symlink, when it is owned by another account, or when its group or others may
write to it.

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
clears the record.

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

- **Managed installation:** the runtime creates the record directory inside
  `data/`, which the installer gives the service account, so the directory is
  owned by the account that locks it.
- **Development and tests:** one record per account. Developers running two
  configurations for different devices on one account set `XDG_STATE_HOME` per
  configuration; otherwise the second is refused as another device's. The test
  suite gives each test its own `XDG_STATE_HOME` (`tests/conftest.py`).

## Not yet wired

- **Bindings.** The binding loader does not yet commit binding positions
  (`accept_binding`), so the record holds none. The start does not read the
  start step's actuation outcome: the binding in force gates actuation at the
  commissioning stage, as before. Until the binding loader is wired, a latched
  record's withdrawal of the binding it held is not applied to actuation.
  A device that latches before then holds a `Latched` record with no
  withdrawn binding position, although a binding was in force. The binding
  loader's change must refuse or reconcile such a record, so that a binding
  with a lower `binding_seq` than the one in force is never accepted; that is
  in its scope.
- **The installer's pre-check.** `ori-config-install` does not yet take the
  acceptance lock or read the record before replacing a document.
