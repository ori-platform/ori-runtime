# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Secure remote DevicePolicy fetch: the direct fetch and APPLY_POLICY by reference."""

import asyncio
import hashlib
import http.client
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, cast

from ori.policy.device_policy import DevicePolicy
from ori.policy.device_policy_v4 import (
    DEVICE_POLICY_POLICY,
    Freshness,
    PolicyRefusedError,
    Recipient,
    VersionFloor,
    decide_device_policy,
    decode_payload,
)
from ori.security.commissioning.anchors import AnchorError
from ori.security.commissioning.key_sets import KeySet
from ori.security.config_anchors_v2 import (
    COMMERCIAL_ENV,
    COMMERCIAL_ML_DSA_65_ENV,
    commercial_anchor,
)


class RemotePolicyFetchError(PolicyRefusedError):
    """A fetch refused before or around verification, with a machine-readable code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        policy_version: int | None = None,
        payload_timestamp: int | None = None,
    ) -> None:
        super().__init__(
            code,
            message,
            stage="fetch",
            policy_version=policy_version,
            payload_timestamp=payload_timestamp,
        )


@dataclass(frozen=True)
class RemotePolicyFetchConfig:
    url: str
    auth_token: str
    request_timeout_ms: int = 3000
    max_clock_skew_s: int = 300


@dataclass(frozen=True)
class FetchedRemotePolicy:
    policy: DevicePolicy
    raw_payload: str
    payload: dict[str, Any]


def _to_int(value: Any, field: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise RemotePolicyFetchError(
            "invalid_config",
            f"device_policy.{field} must be an integer",
        ) from exc


def _build_config(raw: dict[str, Any]) -> RemotePolicyFetchConfig:
    url = str(raw.get("url", "") or "").strip()
    auth_token = str(raw.get("auth_token", "") or "").strip()
    request_timeout_ms = _to_int(
        raw.get("request_timeout_ms", 3000), "request_timeout_ms"
    )
    max_clock_skew_s = _to_int(raw.get("max_clock_skew_s", 300), "max_clock_skew_s")
    return RemotePolicyFetchConfig(
        url=url,
        auth_token=auth_token,
        request_timeout_ms=request_timeout_ms,
        max_clock_skew_s=max_clock_skew_s,
    )


def _http_get_json_bytes(cfg: RemotePolicyFetchConfig) -> bytes:
    timeout_s = max(0.1, cfg.request_timeout_ms / 1000.0)
    try:
        req = urllib.request.Request(
            cfg.url,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {cfg.auth_token}",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw_body = resp.read()
            body = raw_body if isinstance(raw_body, bytes) else bytes(raw_body)
            status = int(getattr(resp, "status", 200))
    except (ValueError, http.client.InvalidURL):
        # Never echoed: urllib's message can quote the URL's userinfo.
        raise RemotePolicyFetchError(
            "invalid_config", "device_policy.url is not a valid URL"
        ) from None
    except urllib.error.HTTPError as exc:
        raise RemotePolicyFetchError(
            "auth_or_http_error",
            f"policy endpoint returned HTTP {exc.code}",
        ) from exc
    except urllib.error.URLError as exc:
        raise RemotePolicyFetchError(
            "network_error",
            f"policy endpoint network error: {exc.reason}",
        ) from exc
    except TimeoutError as exc:
        raise RemotePolicyFetchError(
            "network_timeout", "policy endpoint timed out"
        ) from exc

    if status != 200:
        raise RemotePolicyFetchError(
            "auth_or_http_error",
            f"policy endpoint returned HTTP {status}",
        )
    return body


def policy_anchor(raw_config: dict[str, Any]) -> KeySet:
    """The commercial anchor's key set from the configured texts, admitted."""
    try:
        anchor = commercial_anchor(
            {
                COMMERCIAL_ENV: str(raw_config.get("public_key_b64", "") or "").strip(),
                COMMERCIAL_ML_DSA_65_ENV: str(
                    raw_config.get("ml_dsa_65_public_key_b64", "") or ""
                ).strip(),
            }
        )
    except AnchorError as exc:
        raise RemotePolicyFetchError("invalid_config", str(exc)) from None
    if anchor is None:
        raise RemotePolicyFetchError(
            "invalid_config",
            "ORI_DEVICE_POLICY_PUBLIC_KEY_B64 is not set in the service environment",
        )
    return anchor


def _verify_body(
    body: bytes,
    anchor: KeySet,
    cfg: RemotePolicyFetchConfig,
    *,
    recipient: Recipient,
    floor: VersionFloor,
) -> FetchedRemotePolicy:
    """Decide a fetched body under device-policy/v4, skew included."""
    payload = decode_payload(body)
    policy = decide_device_policy(
        payload,
        anchor=anchor,
        policy=DEVICE_POLICY_POLICY,
        recipient=recipient,
        floor=floor,
        freshness=Freshness(int(time.time()), cfg.max_clock_skew_s),
    )
    # decode_payload parsed these bytes as UTF-8, so this cannot fail.
    # decide_device_policy refused anything but an object.
    return FetchedRemotePolicy(
        policy=policy,
        raw_payload=body.decode("utf-8"),
        payload=cast(dict[str, Any], payload),
    )


def decide_stored_device_policy(
    raw_payload: str,
    raw_config: dict[str, Any],
    *,
    recipient: Recipient,
    floor: VersionFloor,
) -> DevicePolicy:
    """The stored policy at load: steps 1 to 4, then the version check, no skew."""
    anchor = policy_anchor(raw_config)
    return decide_device_policy(
        decode_payload(raw_payload),
        anchor=anchor,
        policy=DEVICE_POLICY_POLICY,
        recipient=recipient,
        floor=floor,
        freshness=None,
    )


def _validate_fetch_config(cfg: RemotePolicyFetchConfig) -> None:
    if not cfg.url.startswith("https://"):
        raise RemotePolicyFetchError(
            "invalid_config",
            "device_policy.url must start with https://",
        )
    try:
        netloc = urllib.parse.urlsplit(cfg.url).netloc
    except ValueError:  # never echoed: it can quote the URL's userinfo
        raise RemotePolicyFetchError(
            "invalid_config", "device_policy.url is not a valid URL"
        ) from None
    if "@" in netloc:
        raise RemotePolicyFetchError(
            "invalid_config",
            "device_policy.url must not carry a username or password; "
            "set device_policy.auth_token",
        )
    if not cfg.auth_token:
        raise RemotePolicyFetchError(
            "invalid_config", "device_policy.auth_token is empty"
        )
    if cfg.request_timeout_ms < 100:
        raise RemotePolicyFetchError(
            "invalid_config",
            "device_policy.request_timeout_ms must be >= 100",
        )
    if not 1 <= cfg.max_clock_skew_s <= 300:
        raise RemotePolicyFetchError(
            "invalid_config",
            "device_policy.max_clock_skew_s must be between 1 and 300",
        )


async def fetch_remote_device_policy_bundle(
    raw_config: dict[str, Any],
    *,
    recipient: Recipient,
    floor: VersionFloor,
) -> FetchedRemotePolicy:
    """Fetch, then decide under device-policy/v4; the policy and its exact bytes."""
    cfg = _build_config(raw_config)
    _validate_fetch_config(cfg)
    anchor = policy_anchor(raw_config)

    body = await asyncio.to_thread(_http_get_json_bytes, cfg)
    return _verify_body(body, anchor, cfg, recipient=recipient, floor=floor)


async def fetch_remote_device_policy_bundle_by_reference(
    raw_config: dict[str, Any],
    *,
    url: str,
    expected_sha256: str,
    recipient: Recipient,
    floor: VersionFloor,
) -> FetchedRemotePolicy:
    """Fetch a referenced signed DevicePolicy bundle after content-hash check."""
    ref_url = str(url or "").strip()
    digest = str(expected_sha256 or "").strip().lower()
    if not ref_url:
        raise RemotePolicyFetchError("invalid_config", "policy reference URL is empty")
    if not ref_url.startswith("https://"):
        raise RemotePolicyFetchError(
            "invalid_config",
            "policy reference URL must start with https://",
        )
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise RemotePolicyFetchError(
            "invalid_config",
            "policy reference sha256 must be a 64-character hex digest",
        )

    cfg = _build_config({**raw_config, "url": ref_url})
    _validate_fetch_config(cfg)
    anchor = policy_anchor(raw_config)

    body = await asyncio.to_thread(_http_get_json_bytes, cfg)
    actual_digest = hashlib.sha256(body).hexdigest()
    if actual_digest != digest:
        raise RemotePolicyFetchError(
            "hash_mismatch",
            "policy reference content hash does not match expected sha256",
        )

    return _verify_body(body, anchor, cfg, recipient=recipient, floor=floor)
