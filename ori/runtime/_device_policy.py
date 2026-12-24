# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""DevicePolicy: the cached policy at startup, the remote refresh, and its audit."""

import asyncio
import json
import logging

from ori.config import Config
from ori.policy.device_policy import DevicePolicy
from ori.policy.device_policy_v4 import (
    FloorUnavailable,
    PolicyRefusedError,
    Recipient,
    VersionFloor,
)
from ori.policy.remote_fetch import (
    FetchedRemotePolicy,
    decide_stored_device_policy,
    fetch_remote_device_policy_bundle,
    fetch_remote_device_policy_bundle_by_reference,
)
from ori.reasoning.action_dispatcher import ActionDispatcher
from ori.runtime._constants import DEVICE_POLICY_TRANSIENT_AUDIT_SUPPRESS_MS
from ori.runtime._core import RuntimeCore
from ori.state._device_policy_schema import DevicePolicyFloorError
from ori.utils.time_utils import now_ms

logger = logging.getLogger("ori.runtime")


def policy_recipient(config: Config) -> Recipient:
    """The recipient a policy must name: this runtime's own configured identity."""
    return Recipient(site_id=config.device.site_id, device_id=config.device.id)


class DevicePolicyRefresh(RuntimeCore):
    """Loading, refreshing and auditing DevicePolicy."""

    async def _maybe_refresh_remote_device_policy_once(
        self,
        config: Config,
        dispatcher: ActionDispatcher,
    ) -> None:
        """Optionally fetch and apply a verified remote DevicePolicy once at startup."""
        policy_cfg = (
            config.device_policy if isinstance(config.device_policy, dict) else {}
        )
        if not bool(policy_cfg.get("enabled", False)):
            return

        await self._refresh_remote_device_policy_once(
            config=config,
            dispatcher=dispatcher,
            suppress_transient_audit=False,
        )
        if dispatcher.current_policy_version() is None:
            logger.warning(
                "[runtime] no verified DevicePolicy is held: Tier B and C "
                "actions are refused until one verifies (at startup, by the "
                "refresh loop, or a REFRESH_POLICY command)"
            )

    async def _refresh_remote_device_policy_once(
        self,
        *,
        config: Config,
        dispatcher: ActionDispatcher,
        suppress_transient_audit: bool,
    ) -> bool:
        recipient = policy_recipient(config)
        try:
            fetched = await fetch_remote_device_policy_bundle(
                config.device_policy,
                recipient=recipient,
                floor=await self._read_policy_floor(recipient),
            )
            await self._apply_fetched_remote_device_policy(
                config=config,
                fetched=fetched,
                dispatcher=dispatcher,
            )
            return True
        except PolicyRefusedError as exc:
            logger.warning(
                "[runtime] remote DevicePolicy rejected code=%s detail=%s",
                exc.code,
                str(exc),
            )
            if (
                suppress_transient_audit
                and self._should_suppress_transient_policy_audit(
                    reason_code=exc.code,
                    detail=str(exc),
                )
            ):
                return False
            await self._audit_policy_rejection(
                device_id=config.device.id,
                reason_code=exc.code,
                detail=str(exc),
                policy_version=exc.policy_version,
                payload_timestamp=exc.payload_timestamp,
            )
            return False
        except Exception:
            logger.exception("[runtime] unexpected remote DevicePolicy fetch error")
            await self._audit_policy_rejection(
                device_id=config.device.id,
                reason_code="unexpected_error",
                detail="unexpected exception during remote policy fetch",
                policy_version=None,
                payload_timestamp=None,
            )
            return False

    async def _fetch_policy_by_reference(
        self, config: Config, *, url: str, expected_sha256: str
    ) -> FetchedRemotePolicy:
        """APPLY_POLICY's fetch, decided for this runtime's recipient and floor."""
        recipient = policy_recipient(config)
        return await fetch_remote_device_policy_bundle_by_reference(
            config.device_policy,
            url=url,
            expected_sha256=expected_sha256,
            recipient=recipient,
            floor=await self._read_policy_floor(recipient),
        )

    async def _read_policy_floor(self, recipient: Recipient) -> VersionFloor:
        """The recipient's version floor; unavailable when it cannot be read."""
        if self._state_store is None:
            return FloorUnavailable.UNAVAILABLE
        try:
            return await self._state_store.get_device_policy_floor(
                recipient.site_id, recipient.device_id
            )
        except Exception:
            logger.exception("[runtime] the DevicePolicy version floor is unreadable")
            return FloorUnavailable.UNAVAILABLE

    async def _apply_fetched_remote_device_policy(
        self,
        *,
        config: Config,
        fetched: FetchedRemotePolicy,
        dispatcher: ActionDispatcher,
    ) -> None:
        """Commit a verified policy as its recipient's floor, then put it in force.

        Raises `PolicyRefusedError` when the floor refuses it or the write
        fails; the policy in force then stays.
        """
        policy = fetched.policy
        timestamp = int(fetched.payload["timestamp"])
        recipient = policy_recipient(config)
        try:
            if self._state_store is None:
                raise RuntimeError("no state store holds the version floor")
            await self._state_store.record_device_policy(
                site_id=recipient.site_id,
                device_id=recipient.device_id,
                policy_version=policy.policy_version,
                tier=policy.tier,
                relay_b_enabled=policy.relay_b_enabled,
                relay_c_enabled=policy.relay_c_enabled,
                cloud_llm_enabled=policy.cloud_llm_enabled,
                valid_until=policy.valid_until,
                issued_at=policy.issued_at,
                signature=policy.signature,
                raw_payload=fetched.raw_payload,
            )
        except DevicePolicyFloorError as exc:
            raise PolicyRefusedError(
                exc.code,
                str(exc),
                stage="version",
                policy_version=policy.policy_version,
                payload_timestamp=timestamp,
            ) from None
        except Exception:
            logger.exception("[runtime] failed to persist verified DevicePolicy")
            raise PolicyRefusedError(
                "cache_write_failed",
                "verified policy not applied: its version floor was not committed",
                stage="persist",
                policy_version=policy.policy_version,
                payload_timestamp=timestamp,
            ) from None
        self._admit_device_policy(dispatcher, policy, payload_timestamp=timestamp)
        logger.info(
            "[runtime] remote DevicePolicy applied — version=%s tier=%s valid_until=%s",
            policy.policy_version,
            policy.tier,
            policy.valid_until,
        )

    def _admit_device_policy(
        self,
        dispatcher: ActionDispatcher,
        policy: DevicePolicy,
        *,
        payload_timestamp: int | None,
    ) -> None:
        """Put ``policy`` in force unless a higher version already is.

        The check and ``update_policy`` are one synchronous step: no await lies
        between them, so overlapping acceptances cannot apply an older version.
        Raises ``PolicyRefusedError("below_floor")`` when refused: the version
        in force was committed to the floor before it was admitted.
        """
        in_force = dispatcher.current_policy_version()
        if in_force is not None and policy.policy_version < in_force:
            raise PolicyRefusedError(
                "below_floor",
                "policy_version is lower than the version in force",
                stage="version",
                policy_version=policy.policy_version,
                payload_timestamp=payload_timestamp,
            )
        dispatcher.update_policy(policy)
        self._offer_accepted_policy_to_export(policy.policy_version)

    def _offer_accepted_policy_to_export(self, policy_version: int) -> None:
        """Tell the exporter a device policy was applied; nothing comes back.

        A newer policy ends a terminal-refusal suspension (runtime-telemetry/v4).
        Telemetry never reaches the policy path, so a failure here stays here.
        """
        if self._telemetry_exporter is None:
            return
        try:
            self._telemetry_exporter.device_policy_accepted(policy_version)
        except Exception:
            logger.exception("[runtime] telemetry export was not told of a policy")

    async def _device_policy_fetch_then_refresh(
        self,
        *,
        config: Config,
        dispatcher: ActionDispatcher,
        refresh_interval_s: float | None,
    ) -> None:
        """The startup fetch, then the refresh loop when *refresh_interval_s* is set.

        A background task, so the start never waits on the network.
        """
        try:
            await self._maybe_refresh_remote_device_policy_once(config, dispatcher)
        except Exception:
            logger.exception("[runtime] the startup DevicePolicy fetch failed")
        if refresh_interval_s is not None:
            await self._device_policy_refresh_loop(
                config=config,
                dispatcher=dispatcher,
                refresh_interval_s=refresh_interval_s,
            )

    async def _device_policy_refresh_loop(
        self,
        *,
        config: Config,
        dispatcher: ActionDispatcher,
        refresh_interval_s: float,
    ) -> None:
        """Periodically refresh and apply remote DevicePolicy while runtime is running."""
        interval = max(1.0, float(refresh_interval_s))
        while not self._shutdown_event.is_set():
            try:
                await asyncio.wait_for(self._shutdown_event.wait(), timeout=interval)
                break
            except asyncio.TimeoutError:
                pass  # the refresh interval elapsed: fetch the policy again
            await self._refresh_remote_device_policy_once(
                config=config,
                dispatcher=dispatcher,
                suppress_transient_audit=True,
            )

    def _should_suppress_transient_policy_audit(
        self,
        *,
        reason_code: str,
        detail: str,
    ) -> bool:
        """Deduplicate repeated transient network policy-refresh audit rows."""
        if reason_code not in {"network_error", "network_timeout"}:
            return False
        key = f"{reason_code}:{detail}"
        now = now_ms()
        last = self._last_policy_refresh_transient_audit_ms.get(key)
        if (
            last is not None
            and (now - last) < DEVICE_POLICY_TRANSIENT_AUDIT_SUPPRESS_MS
        ):
            return True
        self._last_policy_refresh_transient_audit_ms[key] = now
        return False

    async def _load_cached_device_policy(
        self,
        config: Config,
        dispatcher: ActionDispatcher,
    ) -> None:
        """Decide the stored policy for this recipient at start, before any fetch.

        Steps 1 to 4 and the version check, no skew. A refused stored policy
        stays in the cache, so its version stays the floor.
        """
        if self._state_store is None:
            return
        recipient = policy_recipient(config)
        try:
            cached = await self._state_store.get_latest_device_policy_cache(
                recipient.site_id, recipient.device_id
            )
        except Exception:
            logger.exception("[runtime] failed to read cached DevicePolicy")
            await self._audit_policy_rejection(
                device_id=config.device.id,
                reason_code="cache_read_failed",
                detail="failed to read device_policy_cache row",
                policy_version=None,
                payload_timestamp=None,
            )
            return
        if not cached:
            return
        try:
            cached_policy = decide_stored_device_policy(
                str(cached["raw_payload"]),
                config.device_policy,
                recipient=recipient,
                floor=await self._read_policy_floor(recipient),
            )
            self._admit_device_policy(dispatcher, cached_policy, payload_timestamp=None)
        except PolicyRefusedError as exc:
            logger.warning("[runtime] stored DevicePolicy refused: %s", exc)
            version = exc.policy_version
            if version is None and isinstance(cached.get("policy_version"), int):
                version = cached["policy_version"]
            await self._audit_policy_rejection(
                device_id=config.device.id,
                reason_code=exc.code,
                detail=f"stored policy: {exc}",
                policy_version=version,
                payload_timestamp=exc.payload_timestamp,
            )
            return
        except Exception:
            logger.exception(
                "[runtime] unexpected error deciding the stored DevicePolicy"
            )
            await self._audit_policy_rejection(
                device_id=config.device.id,
                reason_code="unexpected_error",
                detail="unexpected exception deciding the stored policy",
                policy_version=None,
                payload_timestamp=None,
            )
            return
        logger.info(
            "[runtime] cached DevicePolicy applied — version=%s tier=%s valid_until=%s",
            cached_policy.policy_version,
            cached_policy.tier,
            cached_policy.valid_until,
        )

    async def _audit_policy_rejection(
        self,
        *,
        device_id: str,
        reason_code: str,
        detail: str,
        policy_version: int | None,
        payload_timestamp: int | None,
    ) -> None:
        if self._state_store is None:
            return
        audit_reason = json.dumps(
            {
                "code": reason_code,
                "detail": detail,
                "policy_version": policy_version,
                "payload_timestamp": payload_timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        try:
            await self._state_store.log_override(
                trigger_name="device_policy_refresh",
                action="refresh_device_policy",
                reason=audit_reason,
                operator_response=None,
                override_type="policy_rejection",
                device_id=device_id,
            )
        except Exception:
            logger.exception("[runtime] failed to persist policy rejection audit trail")
