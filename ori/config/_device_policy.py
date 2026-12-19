# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The ``device_policy`` section."""

import os
from typing import Any

from ori.config._fields import ConfigValidationError, parse_config_url
from ori.security.config_anchors_v2 import COMMERCIAL_ENV, COMMERCIAL_ML_DSA_65_ENV
from ori.utils.bool_utils import is_truthy


def parse_device_policy(data: Any) -> dict:
    """Parse remote DevicePolicy fetch settings.

    The verifying key set is the commercial anchor, read from its fixed
    environment variables and never from this document. Without it no policy verifies, so
    the device has no paid capability.
    """
    default_policy = {
        "enabled": False,
        "url": "",
        "auth_token": "",
        "public_key_b64": _commercial_anchor(COMMERCIAL_ENV),
        "ml_dsa_65_public_key_b64": _commercial_anchor(COMMERCIAL_ML_DSA_65_ENV),
        "request_timeout_ms": 3000,
        "max_clock_skew_s": 300,
        "refresh_enabled": False,
        "refresh_interval_s": 21600,
    }

    if data is None:
        return default_policy

    # Its default is the unrestricted self-hosted host, so a section that does
    # not parse is refused rather than read as no policy source.
    if not isinstance(data, dict):
        raise ConfigValidationError("device_policy must be a mapping.")

    try:
        enabled = is_truthy(data.get("enabled", False))
        url = str(data.get("url", "") or "").strip()
        auth_token = str(data.get("auth_token", "") or "").strip()
        request_timeout_ms = int(data.get("request_timeout_ms", 3000))
        max_clock_skew_s = int(data.get("max_clock_skew_s", 300))
        refresh_enabled = is_truthy(data.get("refresh_enabled", False))
        refresh_interval_s = int(data.get("refresh_interval_s", 21600))
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(f"device_policy has invalid types: {exc}") from exc

    if request_timeout_ms < 100:
        raise ConfigValidationError("device_policy.request_timeout_ms must be >= 100.")
    if not 1 <= max_clock_skew_s <= 300:
        raise ConfigValidationError(
            "device_policy.max_clock_skew_s must be between 1 and 300."
        )
    if refresh_interval_s < 60:
        raise ConfigValidationError("device_policy.refresh_interval_s must be >= 60.")

    if enabled:
        if not url:
            raise ConfigValidationError(
                "device_policy.enabled is true but 'url' is empty."
            )
        if not url.startswith("https://"):
            raise ConfigValidationError(
                "device_policy.url must start with https:// when enabled."
            )
        parse_config_url(
            url, "device_policy.url", credentials="set device_policy.auth_token"
        )
        if not auth_token or "${" in auth_token:
            raise ConfigValidationError(
                "device_policy.auth_token is missing or not properly interpolated."
            )

    out: dict[str, Any] = {
        "enabled": enabled,
        "url": url,
        "auth_token": auth_token,
        "public_key_b64": _commercial_anchor(COMMERCIAL_ENV),
        "ml_dsa_65_public_key_b64": _commercial_anchor(COMMERCIAL_ML_DSA_65_ENV),
        "request_timeout_ms": request_timeout_ms,
        "max_clock_skew_s": max_clock_skew_s,
        "refresh_enabled": refresh_enabled,
        "refresh_interval_s": refresh_interval_s,
    }
    return out


def _commercial_anchor(name: str) -> str:
    return os.environ.get(name, "").strip()
