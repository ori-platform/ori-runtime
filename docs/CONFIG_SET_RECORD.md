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
  (`ori/installer/paths.py` `resolve_identity`). Code under a `releases/`
  directory that is not the installation's active release is refused, never
  treated as unmanaged. A symlinked root resolves to one record.
- **Not a managed installation** (a source checkout, a pip install, the
  phone): `${XDG_STATE_HOME:-~/.local/state}/ori/config-set/record.json`, one
  per account. A relative `XDG_STATE_HOME` is ignored, as the XDG rule says.
  Limit: two development configurations for different devices on one account
  share a record, and the second is refused as another device's.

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
The installation is occupied, and a missing record refuses the start, when
either of these exists:

- any entry in the record directory, except the writer's own uncommitted
  temporary file (`.record.json.<16 hex>.tmp`), which holds nothing accepted;
  the next commit removes it;
- runtime state the consumer created, such as the state store or the evidence
  key.

An empty record directory records nothing, so it does not count. Nothing
clears the record.

## Writing

The runtime's start step (`ori/config_set/start.py`) is the only writer. It
holds an exclusive `flock` on the record directory from reading the record to
the commit. The commit writes a synced temporary file in that directory,
renames it over `record.json` and syncs the directory, so the rename is the
one commit point. `tests/config_set/test_writer_boundary.py` refuses any other
module that names the writer, and, for now, any module that names
`accept_presented` or `accept_binding`. Validation, the doctor, dry runs and
candidate loads therefore never advance the latch or the generation.

The record is committed only for a presented document accepted whole: its own
stages, freshness and the latch, and every rule `Config.load` applies to it,
posture included, so a production document must carry a verified signature. The start
report carries that `Config`, so the runtime starts on the configuration that
was decided rather than loading the file again. A refusal of any kind,
including a record directory that cannot be created, locked or written, is a
`refuse` report and commits nothing.

## Open for the start-path wiring

The start step is not yet called by the runtime. Wiring it in owes these:

- The first commit must land before the state store or the evidence key is
  created, or a power cut between them leaves an occupied installation with no
  record, which refuses every start.
- The lock refuses a record directory not owned by the effective user. A
  managed installation's directory created by a root installer would then
  refuse the runtime's own account; who creates it, and as whom, is open.
- `record_directory` reads the installation's identity through
  `resolve_identity`, which parses `data/ori.yaml`: the record's location then
  depends on parsing the presented document. Whether it may, or must read the
  identity without it, is open.
