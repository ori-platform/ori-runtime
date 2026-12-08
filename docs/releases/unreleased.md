# Ori Runtime — Unreleased

Changes merged to `main` after `v2.5.2` are collected here until the next
release is cut.

## Added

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

## Upgrade notes

- **Gateway floor: ori-gateway `v1.0.0`.** Unchanged from `v2.5.2`: upgrade
  each site's gateway to at least this release before the runtime
  (gateway-api/v2, *The gateway floor*).
