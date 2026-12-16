# Runtime Release Bundle Signing

This document describes the implementation boundary for
[`runtime-release-bundle/v3`](https://github.com/ori-platform/ori-specs/blob/main/runtime-release-bundle/v3.md).
A release is signed as a `signature-suite/v1` signature set: the envelope
`ori.runtime_release_bundle_signature.v2` carries a `signatures` set and the
`signature_policies` the release operates under, and the pinned registry
`ori.runtime_release_keys.v2` names key sets, each holding one key per
algorithm.

## Migration step

This release is at step **S1** for the purpose `runtime_release_bundle`: the
signer produces `ed25519`; the installer accepts `ed25519` and `ml-dsa-87` and
requires `ed25519`, at generation 1. S1 is not post-quantum protection; that
begins at S3. The envelope also declares the runtime's
`commissioned_safety_binding`, `commissioned_firmware_profile`,
`lan_tier_c_reply` and `runtime_config` policies.
The installer keeps every declared policy at the install root
(`release-policies.json`, outside `data/`) before it switches `current`, and
refuses a later release, or an automatic rollback, below them
(`release_policy_rollback`). An envelope in v1's schema is refused as
`release_predates_contract`.

The installed runtime verifies ML-DSA through the shipped `cryptography` wheel,
which bundles its own OpenSSL. The standalone bootstrap verifies with the host's
`openssl` CLI, which needs OpenSSL 3.5 or later for an `ml-dsa-87` component;
an older one refuses such a component as `crypto_unavailable`. At S1 no
release carries one.

### ML-DSA-87 cost

Measured with `scripts/measure_release_ml_dsa.py` over a 1,840-byte signing
input, through the hash-locked `cryptography` 50.0.2 wheel with its bundled
OpenSSL 4.0.3: on a Raspberry Pi 4 Model B (Raspberry Pi OS Trixie `aarch64`,
Python 3.13.5), and on CI's `x86_64` runner (Ubuntu 26.04, Python 3.12.16),
where the latency job records it on every run:

| Measurement | Pi 4 `aarch64` | CI `x86_64` |
| --- | --- | --- |
| ML-DSA-87 verify, 500 runs | median 1.04 ms, p99 1.07 ms | median 0.22 ms, p99 0.23 ms |
| ML-DSA-87 key load and verify, 500 runs | median 1.08 ms | median 0.23 ms |
| Ed25519 verify, 500 runs, for comparison | median 0.27 ms | median 0.09 ms |
| Peak RSS of a fresh process after imports, then after one verify | about 24.9 MB, unchanged | about 28.1 MB, unchanged |
| One `openssl pkeyutl -verify` process, 50 runs | median 14.2 ms (OpenSSL 3.5.6) | median 3.1 ms (OpenSSL 3.5.5) |

The Pi 4 is the slowest supported host. The pinned wheel is one `abi3` build
per architecture, so it serves every published Python target; CI's Linux test
jobs verify the corpus's ML-DSA cases through it on `x86_64`.

## Build without signing authority

A trusted native Linux builder produces the hash-locked wheelhouse and exact
unsigned bundle without access to any private release key:

```bash
ORI_WHEELHOUSE_TARGET=generic \
ORI_RELEASE_BUNDLE_VERSION=2.3.0 \
SOURCE_DATE_EPOCH=1700000000 \
bash scripts/build-wheelhouse.sh
```

The output under `dist/releases/` contains the deterministic `.tar.gz` bundle
and its convenience `.sha256` file. The checksum detects transport corruption;
it does not authenticate the release.

The builder accepts only the v1 Linux/Python targets defined by the contract.
It excludes the legacy wheelhouse `MANIFEST.sha256` because that file contains
builder-specific paths; `BUNDLE-MANIFEST.json` is the exact portable manifest.

## Sign in the approved signing environment

`scripts/sign-release-bundle.py` is a local adapter for an isolated signing
environment. It is intentionally disabled when `GITHUB_ACTIONS=true`. It does
not read private keys from environment variables, repository configuration, or
`ori.yaml`.

```bash
python scripts/sign-release-bundle.py \
  --artifact dist/releases/ori-runtime-2.3.0-linux-x86_64-python3.12.tar.gz \
  --runtime-version 2.3.0 \
  --target linux-x86_64-python3.12 \
  --key-id ori-runtime-release-example \
  --key-registry /trusted/release-keys.json \
  --private-key-file /signer/ori-runtime-release-example.pem \
  --output dist/releases/ori-runtime-2.3.0-linux-x86_64-python3.12.signature.json
```

The private-key file must be a non-symlink regular file with no group or other
permissions. Its Ed25519 public key must exactly match the `ed25519` key of an
`active` key set in the pinned registry. A `verify_only` or `revoked` key set
cannot sign a new release. At S1 the signer produces the `ed25519` component
only.

This local adapter is not authorization to copy production private keys onto a
general-purpose CI runner. The protected release workflow must call the
approved external signing system and receive only the detached signature or
signed envelope. That system's identity, authentication, and API remain an
explicit prerequisite for release-workflow implementation.

## Trust-anchor ceremony

Before the first usable installer release:

1. generate the dedicated Ed25519 key inside the approved signing system;
2. export only its raw 32-byte public key;
3. assign a stable key-set ID and add the key to an `active` key set in the
   reviewed pinned `ori.runtime_release_keys.v2` registry;
4. embed or ship that registry with the reviewed installer bootstrap;
5. publish the public key fingerprint through an independent operator channel;
6. verify a candidate bundle through the same code path the installer uses;
7. retain recovery and revocation procedures without exporting the private key.

The repository intentionally contains no production release private key and no
placeholder public key that could be mistaken for production authority.
