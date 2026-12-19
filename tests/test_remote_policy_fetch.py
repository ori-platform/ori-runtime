# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ori.policy.device_policy import DevicePolicy
from ori.policy.remote_fetch import (
    RemotePolicyFetchError,
    fetch_remote_device_policy_bundle,
    fetch_remote_device_policy_bundle_by_reference,
)
from ori.skills.signing import canonical_signed_payload


def _base_config(public_key_b64: str) -> dict:
    return {
        "enabled": True,
        "url": "https://example.com/device-policy",
        "auth_token": "test-token",
        "public_key_b64": public_key_b64,
        "request_timeout_ms": 3000,
        "max_clock_skew_s": 300,
    }


def _signed_payload(private_key, **overrides) -> dict:
    payload = {
        "tier": "cloud",
        "relay_b_enabled": True,
        "relay_c_enabled": True,
        "cloud_llm_enabled": True,
        "valid_until": int(time.time()) + 3600,
        "policy_version": 2,
        "issued_at": int(time.time()) - 10,
        "timestamp": int(time.time()),
    }
    payload.update(overrides)
    sig = private_key.sign(canonical_signed_payload(payload))
    payload["signature"] = "ed25519:" + base64.b64encode(sig).decode("ascii")
    return payload


@pytest.mark.asyncio
async def test_fetch_remote_policy_accepts_valid_signed_payload(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key)

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (json.dumps(payload), payload),
    )
    fetched = await fetch_remote_device_policy_bundle(_base_config(public_key_b64))
    policy = fetched.policy
    assert policy.policy_version == 2
    assert policy.relay_b_enabled is True
    assert policy.signature.startswith("ed25519:")


@pytest.mark.asyncio
async def test_fetch_remote_policy_accepts_alert_caps(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(
        private_key,
        alert_sms_monthly_cap=3,
        alert_whatsapp_monthly_cap=5,
    )

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (json.dumps(payload), payload),
    )
    fetched = await fetch_remote_device_policy_bundle(_base_config(public_key_b64))

    assert fetched.policy.alert_sms_monthly_cap == 3
    assert fetched.policy.alert_whatsapp_monthly_cap == 5
    assert fetched.policy.permits_external_alert(
        channel="sms",
        action_tier="A",
        current_month_count=2,
    )
    assert not fetched.policy.permits_external_alert(
        channel="sms",
        action_tier="A",
        current_month_count=3,
    )
    assert fetched.policy.permits_external_alert(
        channel="sms",
        action_tier="D",
        current_month_count=999,
    )


@pytest.mark.asyncio
async def test_fetch_remote_policy_rejects_alert_cap_below_minus_one(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key, alert_sms_monthly_cap=-2)
    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (json.dumps(payload), payload),
    )

    with pytest.raises(
        RemotePolicyFetchError, match="must be null, -1, or non-negative"
    ):
        await fetch_remote_device_policy_bundle(_base_config(public_key_b64))


def test_device_policy_constructor_rejects_alert_cap_below_minus_one() -> None:
    with pytest.raises(ValueError, match="must be null, -1, or non-negative"):
        DevicePolicy(
            tier="cloud",
            relay_b_enabled=True,
            relay_c_enabled=True,
            cloud_llm_enabled=True,
            valid_until=1,
            policy_version=1,
            issued_at=1,
            signature="test",
            alert_sms_monthly_cap=-2,
        )


@pytest.mark.asyncio
async def test_fetch_remote_policy_bundle_returns_exact_raw_payload(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key)
    raw_payload = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (raw_payload, payload),
    )
    fetched = await fetch_remote_device_policy_bundle(_base_config(public_key_b64))
    assert fetched.raw_payload == raw_payload
    assert fetched.policy.policy_version == int(payload["policy_version"])


@pytest.mark.asyncio
async def test_fetch_remote_policy_rejects_stale_timestamp(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key, timestamp=int(time.time()) - 1000)

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (json.dumps(payload), payload),
    )
    with pytest.raises(RemotePolicyFetchError, match="skew window") as exc:
        await fetch_remote_device_policy_bundle(
            {**_base_config(public_key_b64), "max_clock_skew_s": 5}
        )
    assert exc.value.code == "stale_timestamp"


@pytest.mark.asyncio
async def test_fetch_remote_policy_rejects_version_downgrade(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key, policy_version=1)

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (json.dumps(payload), payload),
    )
    with pytest.raises(RemotePolicyFetchError, match="lower than current") as exc:
        await fetch_remote_device_policy_bundle(
            _base_config(public_key_b64),
            current_policy_version=3,
        )
    assert exc.value.code == "version_downgrade"


@pytest.mark.asyncio
async def test_fetch_remote_policy_rejects_invalid_signature(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    another_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        another_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key)

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: (json.dumps(payload), payload),
    )
    with pytest.raises(
        RemotePolicyFetchError,
        match="signature verification failed",
    ) as exc:
        await fetch_remote_device_policy_bundle(_base_config(public_key_b64))
    assert exc.value.code == "invalid_signature"


@pytest.mark.asyncio
async def test_fetch_remote_policy_refuses_a_lone_surrogate_as_invalid(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key)
    payload["note"] = "\ud800"

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json",
        lambda _cfg: ("{}", payload),
    )
    with pytest.raises(RemotePolicyFetchError, match="lone surrogate") as exc:
        await fetch_remote_device_policy_bundle(_base_config(public_key_b64))
    assert exc.value.code == "invalid_signature"


@pytest.mark.asyncio
async def test_fetch_remote_policy_rejects_non_https_url():
    with pytest.raises(RemotePolicyFetchError, match="https://") as exc:
        await fetch_remote_device_policy_bundle(
            {
                "enabled": True,
                "url": "http://example.com/device-policy",
                "auth_token": "token",
                "public_key_b64": "abc",
            }
        )
    assert exc.value.code == "invalid_config"


@pytest.mark.asyncio
async def test_fetch_remote_policy_reference_rejects_non_https_url():
    with pytest.raises(RemotePolicyFetchError, match="https://") as exc:
        await fetch_remote_device_policy_bundle_by_reference(
            _base_config("abc"),
            url="http://example.com/device-policy",
            expected_sha256="a" * 64,
        )
    assert exc.value.code == "invalid_config"


@pytest.mark.asyncio
async def test_fetch_remote_policy_reference_rejects_invalid_hash_format():
    with pytest.raises(RemotePolicyFetchError, match="64-character") as exc:
        await fetch_remote_device_policy_bundle_by_reference(
            _base_config("abc"),
            url="https://example.com/device-policy",
            expected_sha256="not-a-sha256",
        )
    assert exc.value.code == "invalid_config"


@pytest.mark.asyncio
async def test_fetch_remote_policy_reference_rejects_hash_mismatch(monkeypatch):
    body = b'{"policy_version":2}'

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json_bytes",
        lambda _cfg: body,
    )

    with pytest.raises(RemotePolicyFetchError, match="content hash") as exc:
        await fetch_remote_device_policy_bundle_by_reference(
            _base_config("abc"),
            url="https://example.com/device-policy",
            expected_sha256="0" * 64,
        )
    assert exc.value.code == "hash_mismatch"


@pytest.mark.asyncio
async def test_fetch_remote_policy_reference_accepts_hash_and_signed_payload(
    monkeypatch,
):
    private_key = Ed25519PrivateKey.generate()
    public_key_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
    ).decode("ascii")
    payload = _signed_payload(private_key)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    monkeypatch.setattr(
        "ori.policy.remote_fetch._http_get_json_bytes",
        lambda _cfg: body,
    )

    fetched = await fetch_remote_device_policy_bundle_by_reference(
        _base_config(public_key_b64),
        url="https://example.com/device-policy",
        expected_sha256=hashlib.sha256(body).hexdigest(),
    )

    assert fetched.raw_payload == body.decode("utf-8")
    assert fetched.policy.policy_version == 2


@pytest.mark.asyncio
async def test_fetch_remote_policy_reference_refuses_a_malformed_url_without_echoing_it():
    for url in ("https://[::1", "https://u:hunter2@host／x/p"):
        with pytest.raises(RemotePolicyFetchError, match="not a valid URL") as exc:
            await fetch_remote_device_policy_bundle_by_reference(
                _base_config("abc"),
                url=url,
                expected_sha256="a" * 64,
            )
        assert exc.value.code == "invalid_config"
        assert "hunter2" not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://u:hunter2@ho st/p",
        "https://u:hunter2@host/p\n",
        "https://u:hunter2@host/p\x00",
        "https://u:hunter2@host／x/p",
    ],
)
async def test_a_url_urllib_refuses_is_invalid_config_and_never_echoed(url):
    """Every path from the configured URL to the request refuses the same way."""
    with pytest.raises(RemotePolicyFetchError) as direct:
        await fetch_remote_device_policy_bundle(
            {**_base_config("abc"), "url": url}, current_policy_version=None
        )
    with pytest.raises(RemotePolicyFetchError) as referenced:
        await fetch_remote_device_policy_bundle_by_reference(
            _base_config("abc"), url=url, expected_sha256="a" * 64
        )
    for exc in (direct.value, referenced.value):
        assert exc.code == "invalid_config"
        assert "hunter2" not in str(exc)


@pytest.mark.asyncio
@pytest.mark.parametrize("skew", [0, 301])
async def test_the_fetcher_refuses_a_clock_skew_outside_one_to_300(skew: int):
    """The fetcher holds the bound itself, not only because config load did."""
    with pytest.raises(RemotePolicyFetchError, match="max_clock_skew_s") as exc:
        await fetch_remote_device_policy_bundle_by_reference(
            {**_base_config("abc"), "max_clock_skew_s": skew},
            url="https://example.com/device-policy",
            expected_sha256="a" * 64,
        )
    assert exc.value.code == "invalid_config"
