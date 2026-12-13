# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Measure ML-DSA-87 release verification on this host.

Prints JSON: verification time through the installed `cryptography` wheel and
the OpenSSL it bundles, peak RSS of a fresh process before and after one
verification, and the time of one `openssl pkeyutl -verify` process, which is
how the standalone bootstrap verifies. runtime-release-bundle/v3 owes these
numbers for every supported host before step S1.

Usage: python scripts/measure_release_ml_dsa.py
"""

from __future__ import annotations

import json
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

# About the largest signing input a release envelope produces.
MESSAGE = b"ori.signature_suite.v1\0ed25519,ml-dsa-87\0" + b"x" * 1800
ROUNDS = 500
CLI_ROUNDS = 50


def _peak_rss_kb() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def _timed(call: Callable[[], object], rounds: int) -> dict[str, Any]:
    samples = []
    for _ in range(rounds):
        start = time.perf_counter_ns()
        call()
        samples.append((time.perf_counter_ns() - start) / 1e6)
    samples.sort()
    return {
        "n": rounds,
        "median_ms": round(statistics.median(samples), 3),
        "p99_ms": round(samples[int(rounds * 0.99) - 1], 3),
        "max_ms": round(samples[-1], 3),
    }


def _child(mode: str, *arguments: str) -> dict[str, Any]:
    done = subprocess.run(
        [sys.executable, __file__, mode, *arguments],
        capture_output=True,
        text=True,
        check=True,
    )
    return dict(json.loads(done.stdout))


def _verify_once(public_hex: str, signature_hex: str) -> None:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

    public = MLDSA87PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    before = _peak_rss_kb()
    public.verify(bytes.fromhex(signature_hex), MESSAGE)
    print(json.dumps({"before_kb": before, "maxrss_kb": _peak_rss_kb()}))


def _openssl_cli(public_der: bytes, signature: bytes) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        (root / "key.der").write_bytes(public_der)
        (root / "message.bin").write_bytes(MESSAGE)
        (root / "signature.bin").write_bytes(signature)
        command = [
            "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
            "-inkey", str(root / "key.der"), "-rawin",
            "-in", str(root / "message.bin"), "-sigfile", str(root / "signature.bin"),
        ]  # fmt: skip
        samples = []
        for _ in range(CLI_ROUNDS):
            start = time.perf_counter_ns()
            done = subprocess.run(command, capture_output=True, check=False)
            samples.append((time.perf_counter_ns() - start) / 1e6)
            if done.returncode != 0:
                return {"error": done.stderr.decode(errors="replace").strip()}
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True)
    samples.sort()
    return {
        "openssl": version.stdout.strip(),
        "n": CLI_ROUNDS,
        "median_ms": round(statistics.median(samples), 1),
        "max_ms": round(samples[-1], 1),
    }


def _os_release() -> str:
    try:
        lines = Path("/etc/os-release").read_text().splitlines()
    except OSError:
        return platform.platform()
    fields = dict(line.split("=", 1) for line in lines if "=" in line)
    return fields.get("PRETTY_NAME", "").strip('"') or platform.platform()


def measure() -> dict[str, Any]:
    """Return every measurement for this host."""
    from cryptography.hazmat.backends.openssl.backend import backend
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA87PrivateKey,
        MLDSA87PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = MLDSA87PrivateKey.generate()
    public = key.public_key()
    signature = key.sign(MESSAGE)
    raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    ed_key = Ed25519PrivateKey.generate()
    ed_public, ed_signature = ed_key.public_key(), ed_key.sign(MESSAGE)
    public.verify(signature, MESSAGE)  # warm up

    baseline = _child("baseline")
    one = _child("one", raw.hex(), signature.hex())
    return {
        "os": _os_release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "wheel_openssl": backend.openssl_version_text(),
        "key_bytes": len(raw),
        "signature_bytes": len(signature),
        "mldsa87_verify": _timed(lambda: public.verify(signature, MESSAGE), ROUNDS),
        "mldsa87_load_and_verify": _timed(
            lambda: MLDSA87PublicKey.from_public_bytes(raw).verify(signature, MESSAGE),
            ROUNDS,
        ),
        "ed25519_verify": _timed(
            lambda: ed_public.verify(ed_signature, MESSAGE), ROUNDS
        ),
        "peak_rss_kb": {
            "after_imports": baseline["maxrss_kb"],
            "after_one_verify": one["maxrss_kb"],
            "delta": one["maxrss_kb"] - baseline["maxrss_kb"],
        },
        "openssl_cli_mldsa87_verify_process": _openssl_cli(
            public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
            signature,
        ),
    }


def main(argv: list[str]) -> None:
    """Run the measurement, or one of its fresh-process children."""
    if argv[:1] == ["baseline"]:
        import cryptography.hazmat.primitives.asymmetric.mldsa  # noqa: F401

        print(json.dumps({"maxrss_kb": _peak_rss_kb()}))
    elif argv[:1] == ["one"]:
        _verify_once(argv[1], argv[2])
    else:
        print(json.dumps(measure(), indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])
