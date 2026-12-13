#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Sign an Ori Runtime release bundle through a purpose-bound AWS KMS key."""

from __future__ import annotations

import argparse
import base64
import sys

from ori.security.aws_kms_release_signer import AwsKmsReleaseSigner
from ori.security.release_bundles import (
    ReleaseBundleError,
    ReleaseKey,
    create_signature_envelope,
    load_release_key_registry,
    write_signature_envelope,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sign an Ori Runtime release bundle with an immutable AWS KMS key."
    )
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--runtime-version", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--key-registry", required=True)
    parser.add_argument("--kms-key-arn", required=True)
    parser.add_argument("--aws-region", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    try:
        registry = load_release_key_registry(args.key_registry)
        key_set = registry.get(args.key_id)
        if (
            key_set is None
            or key_set.status != "active"
            or "ed25519" not in key_set.keys
        ):
            raise ReleaseBundleError(
                "signing_failed",
                "signing key set must be active, with an Ed25519 key, in the pinned registry",
            )
        signer = AwsKmsReleaseSigner(
            key_arn=args.kms_key_arn,
            region=args.aws_region,
            release_key=ReleaseKey(
                key_id=key_set.key_id,
                public_key_b64=base64.b64encode(key_set.keys["ed25519"]).decode(
                    "ascii"
                ),
            ),
        )
        signer.validate_identity()
        # Migration step S1: the release is signed with Ed25519 alone.
        envelope = create_signature_envelope(
            artifact_path=args.artifact,
            runtime_version=args.runtime_version,
            target=args.target,
            key_id=args.key_id,
            signers={"ed25519": signer.sign},
        )
        write_signature_envelope(args.output, envelope)
    except ReleaseBundleError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
