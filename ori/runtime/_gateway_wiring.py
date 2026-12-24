# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Builders for the runtime-gateway MQTT services, and gateway posture warnings."""

import logging
import os
import stat
from collections.abc import Awaitable, Callable, Iterable
from typing import Any
from urllib.parse import urlparse

from ori.config import Config, ConfigValidationError
from ori.gateway.alert_delivery_publisher import (
    AlertDeliveryPublisher,
    AlertReportSigning,
    report_version,
)
from ori.gateway.app_notice_publisher import AppNoticePublisher
from ori.gateway.envelope_auth import (
    MISSING_SHARED_SECRET,
    gateway_auth_secrets,
)
from ori.gateway.envelope_auth import (
    build_gateway_message_auth as _build_gateway_message_auth,
)
from ori.gateway.evidence_inbound import MqttEvidenceInboundSubscriber
from ori.gateway.heartbeat import (
    MqttGatewayHeartbeatSubscriber,
    gateway_health_topic,
)
from ori.gateway.lan_disclosure import LanDisclosureResponder, MqttLanDisclosureServer
from ori.gateway.lan_reply_relay import LanProposalProjector, LanReplyRouter
from ori.gateway.node_heartbeat import (
    GATEWAY_FLOOR_RELEASE,
    MqttRuntimeNodeHeartbeatPublisher,
    _default_client_factory,
)
from ori.gateway.payload_bounds import LAN_REPLY
from ori.gateway.posture_publisher import (
    PostureContent,
    PostureSigner,
    RuntimePosturePublisher,
)
from ori.gateway.reasoning import MqttGatewayReasoner
from ori.reasoning.capability_posture import CapabilityPostureTracker
from ori.reasoning.context_enricher import ContextEnricher, ContextEnricherConfig
from ori.runtime._alert_reporting import AlertReporter
from ori.runtime._app_notices import AppNotices
from ori.security.evidence.first_party import FirstPartyEvidenceAttestor
from ori.security.gateway_export_encryption import (
    ExportSecretError,
    GatewayExportSealer,
    check_export_secret,
    export_secret_bytes,
)
from ori.security.gateway_messages import GatewayEnvelopeState, checked_auth_secrets
from ori.state.store import StateStore
from ori.utils.net_utils import is_loopback_host, strip_white_space

logger = logging.getLogger("ori.runtime")


def build_gateway_reasoner(
    config: Config, envelope_state: GatewayEnvelopeState | None = None
) -> MqttGatewayReasoner | None:
    """Instantiate the MQTT Tier 3 gateway reasoner when configured."""
    if not bool(config.gateway.enabled):
        return None
    reasoning_cfg = (
        config.gateway.reasoning if isinstance(config.gateway.reasoning, dict) else {}
    )
    if not bool(reasoning_cfg.get("enabled", True)):
        return None
    if not bool((getattr(config.gateway, "auth", {}) or {}).get("enabled", False)):
        # Only an authenticated response is a gateway answer
        # (reasoning-authority/v1): without auth there is no gateway tier.
        logger.warning(
            "[runtime] gateway reasoning disabled: it needs gateway.auth.enabled"
        )
        return None
    try:
        reasoner = MqttGatewayReasoner(
            broker_url=config.gateway.broker_url,
            device_id=config.device.id,
            timeout_ms=int(reasoning_cfg.get("timeout_ms", 10_000)),
            tls_config=getattr(config.gateway, "tls", {}),
            message_auth=_build_gateway_message_auth(config, envelope_state),
        )
    except Exception:
        logger.exception("[runtime] invalid gateway reasoning configuration")
        return None
    logger.info(
        "[runtime] MQTT gateway reasoning enabled on ori/%s/reasoning/request",
        config.device.id,
    )
    return reasoner


def _export_encryption_secrets(config: Config) -> list[tuple[str, str]]:
    """The current secret, then any previous one, each with its config key.

    Empty when export encryption is off. A previous secret that is unset, or
    only white space, is no secret, as for envelope auth.
    """
    raw_encryption = getattr(config.gateway, "encryption", {})
    encryption_cfg = raw_encryption if isinstance(raw_encryption, dict) else {}
    if not bool(encryption_cfg.get("enabled", False)):
        return []
    raw_auth = getattr(config.gateway, "auth", {})
    auth_cfg = raw_auth if isinstance(raw_auth, dict) else {}
    current, previous = gateway_auth_secrets(auth_cfg)
    secrets = [("gateway.auth.shared_secret_env", current)]
    if export_secret_bytes(previous):
        secrets.append(("gateway.auth.previous_shared_secret_env", previous))
    return secrets


def refuse_unusable_export_secrets(config: Config) -> None:
    """Refuse the start when export encryption is on and a secret is unusable.

    gateway-api/v2 *Export Encryption* applies the floor to the current and
    the previous secret, in every deployment profile.
    """
    for key, secret in _export_encryption_secrets(config):
        try:
            check_export_secret(secret, name=f"the secret {key} names")
        except ExportSecretError as exc:
            raise ConfigValidationError(str(exc)) from exc


def refuse_unusable_gateway_signing_secrets(config: Config) -> None:
    """Refuse the start when gateway signing is on and its secrets are unusable.

    Unusable is whatever the authenticator refuses to hold: a current secret
    empty or blank, or a previous one equal to it. A configuration fault on
    this host, not a gateway condition: every gateway route would otherwise
    stay off. A disabled gateway reads no secret and refuses nothing.
    """
    raw_auth = getattr(config.gateway, "auth", {})
    auth_cfg = raw_auth if isinstance(raw_auth, dict) else {}
    if not bool(config.gateway.enabled) or not bool(auth_cfg.get("enabled", False)):
        return
    current, previous = gateway_auth_secrets(auth_cfg)
    if not current.strip():
        raise ConfigValidationError(MISSING_SHARED_SECRET)
    try:
        checked_auth_secrets(current, previous)
    except ValueError as exc:
        raise ConfigValidationError(f"gateway.auth: {exc}") from exc


def build_gateway_export_sealer(config: Config) -> GatewayExportSealer | None:
    """Build the sealer for sensitive export responses, when encryption is on."""
    secrets = _export_encryption_secrets(config)
    if not secrets:
        return None
    raw_auth = getattr(config.gateway, "auth", {})
    auth_cfg = raw_auth if isinstance(raw_auth, dict) else {}
    if not bool(auth_cfg.get("enabled", False)):
        raise ValueError("gateway encryption requires gateway auth")
    return GatewayExportSealer(secrets[0][1])


def build_gateway_heartbeat_subscriber(
    config: Config,
    posture_tracker: CapabilityPostureTracker,
    envelope_state: GatewayEnvelopeState | None = None,
) -> MqttGatewayHeartbeatSubscriber | None:
    """Instantiate the MQTT gateway heartbeat subscriber when configured."""
    if not bool(config.gateway.enabled):
        return None
    auth_cfg = getattr(config.gateway, "auth", {}) or {}
    auth_enabled = bool(auth_cfg.get("enabled", False))
    if not auth_enabled:
        logger.warning(
            "[gateway-heartbeat] gateway.auth.enabled is false — heartbeat "
            "payloads are accepted without HMAC verification. A spoofed "
            "heartbeat can corrupt gateway liveness state and cause the "
            "elevator to burn escalation timeout budget on a non-existent "
            "gateway. Enable gateway.auth for all production deployments."
        )
    try:
        subscriber = MqttGatewayHeartbeatSubscriber(
            broker_url=config.gateway.broker_url,
            posture_tracker=posture_tracker,
            device_id=config.device.id,
            tls_config=getattr(config.gateway, "tls", {}),
            authenticator=_build_gateway_message_auth(config, envelope_state),
        )
    except Exception:
        logger.exception("[runtime] invalid gateway heartbeat configuration")
        return None
    logger.info(
        "[runtime] MQTT gateway heartbeat subscriber enabled on %s (auth=%s)",
        gateway_health_topic(config.device.id),
        "enabled" if auth_enabled else "disabled",
    )
    return subscriber


def build_lan_reply_relay(
    config: Config,
    store: Any,
    approvers: Any,
    envelope_state: GatewayEnvelopeState | None = None,
) -> (
    tuple[MqttEvidenceInboundSubscriber, LanProposalProjector, MqttLanDisclosureServer]
    | None
):
    """The LAN Tier C reply relay, its proposal projection and its
    disclosure check, or None.

    gateway-api/v2 requires the runtime-gateway HMAC secret on every LAN
    topic, whatever else a deployment disables, so without it there is no
    relay and no LAN reply is heard. Built only with an approver registry
    service, whose `lan_replies` switch it turns on.
    """
    if not bool(config.gateway.enabled) or store is None or approvers is None:
        return None
    try:
        auth = _build_gateway_message_auth(config, envelope_state)
    except Exception:
        logger.exception("[runtime] invalid gateway auth for the LAN reply relay")
        return None
    if auth is None:
        logger.info("[runtime] LAN reply relay off: gateway.auth is not enabled")
        return None
    registry = lambda: getattr(approvers, "registry", None)  # noqa: E731
    try:
        subscriber = MqttEvidenceInboundSubscriber(
            broker_url=config.gateway.broker_url,
            router=LanReplyRouter(
                device_id=config.device.id,
                store=store,
                message_auth=auth,
                registry=registry,
            ),
            device_id=config.device.id,
            tls_config=getattr(config.gateway, "tls", {}),
            name="lan-reply",
            client_id_prefix="ori-lan-reply",
            family=LAN_REPLY,
            refused="reply refused before recording",
        )
    except Exception:
        logger.exception("[runtime] invalid LAN reply relay configuration")
        return None
    projector = LanProposalProjector(
        device_id=config.device.id,
        store=store,
        message_auth=auth,
        registry=registry,
        publish=subscriber.publish,
        session=lambda: subscriber.session_token,
    )
    try:
        disclosure = MqttLanDisclosureServer(
            broker_url=config.gateway.broker_url,
            responder=LanDisclosureResponder(
                device_id=config.device.id,
                store=store,
                message_auth=auth,
                registry=registry,
            ),
            tls_config=getattr(config.gateway, "tls", {}),
        )
    except Exception:
        logger.exception("[runtime] invalid LAN disclosure configuration")
        return None
    approvers.lan_replies = True
    logger.info("[runtime] LAN reply relay enabled on %s", subscriber.topic)
    return subscriber, projector, disclosure


def read_private_key_file(path: str) -> bytes:
    """Read one root/runtime-owned private-key file without following symlinks."""
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("secure private-key file opening is unsupported")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("cannot open firmware MQTT client CA private key") from exc
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise RuntimeError(
                "firmware MQTT client CA private key must be a regular file"
            )
        if file_stat.st_uid not in {0, os.geteuid()}:
            raise RuntimeError(
                "firmware MQTT client CA private key has an invalid owner"
            )
        if file_stat.st_mode & 0o077:
            raise RuntimeError(
                "firmware MQTT client CA private key must have mode 0o600 or stricter"
            )
        with os.fdopen(fd, "rb", closefd=False) as handle:
            value = handle.read(64 * 1024 + 1)
    finally:
        os.close(fd)
    if not value or len(value) > 64 * 1024:
        raise RuntimeError("firmware MQTT client CA private key size is invalid")
    return value


def read_public_pem_file(path: str) -> bytes:
    """Read bounded public PEM material without accepting a private key."""
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("secure certificate file opening is unsupported")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("cannot open firmware MQTT public certificate file") from exc
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise RuntimeError(
                "firmware MQTT public certificate must be a regular file"
            )
        with os.fdopen(fd, "rb", closefd=False) as handle:
            value = handle.read(64 * 1024 + 1)
    finally:
        os.close(fd)
    if not value or len(value) > 64 * 1024 or b"PRIVATE KEY" in value.upper():
        raise RuntimeError("firmware MQTT public certificate material is invalid")
    return value


def build_runtime_node_heartbeat_publisher(
    config: Config,
    health_snapshot_provider: Callable[[], dict[str, Any] | Awaitable[dict[str, Any]]],
    envelope_state: GatewayEnvelopeState | None = None,
) -> MqttRuntimeNodeHeartbeatPublisher | None:
    """Instantiate the runtime-to-gateway node heartbeat publisher when configured."""
    if not bool(config.gateway.enabled):
        return None
    heartbeat_cfg = (
        config.gateway.node_heartbeat
        if isinstance(getattr(config.gateway, "node_heartbeat", {}), dict)
        else {}
    )
    if not bool(heartbeat_cfg.get("enabled", True)):
        return None
    auth_cfg = getattr(config.gateway, "auth", {}) or {}
    auth_enabled = bool(auth_cfg.get("enabled", False))
    if not auth_enabled:
        logger.warning(
            "[runtime-heartbeat] gateway.auth.enabled is false — node heartbeat "
            "payloads are published without HMAC. Enable gateway.auth for "
            "production deployments."
        )
    try:
        publisher = MqttRuntimeNodeHeartbeatPublisher(
            broker_url=config.gateway.broker_url,
            device_id=config.device.id,
            health_snapshot_provider=health_snapshot_provider,
            interval_seconds=float(heartbeat_cfg.get("interval_seconds", 30)),
            tls_config=getattr(config.gateway, "tls", {}),
            authenticator=_build_gateway_message_auth(config, envelope_state),
        )
    except Exception:
        logger.exception("[runtime] invalid runtime node heartbeat configuration")
        return None
    logger.info(
        "[runtime] MQTT runtime node heartbeat publisher enabled on ori/%s/runtime/heartbeat (auth=%s)",
        config.device.id,
        "enabled" if auth_enabled else "disabled",
    )
    return publisher


def build_runtime_posture_publisher(
    config: Config,
    envelope_state: GatewayEnvelopeState | None,
    signer: PostureSigner | None,
    content: Callable[[], PostureContent | None],
) -> RuntimePosturePublisher | None:
    """runtime-posture/v1's publisher, when the gateway, its signing clock and
    the evidence key all exist; otherwise none, and the device reads `unknown`
    or `stale` at the gateway."""
    if not bool(config.gateway.enabled):
        return None
    if (
        envelope_state is None
        or signer is None
        or not envelope_state.signing_clock.durable
    ):
        logger.warning(
            "[runtime-posture] no posture record is published: it needs gateway "
            "authentication with a durable store (the signing clock) and evidence "
            "(the posture key)"
        )
        return None
    try:
        publisher = RuntimePosturePublisher(
            broker_url=config.gateway.broker_url,
            device_id=config.device.id,
            content=content,
            signer=signer,
            issue_time=envelope_state.signing_clock.issue,
            client_factory=_default_client_factory,
            tls_config=getattr(config.gateway, "tls", {}),
        )
    except Exception:
        logger.exception("[runtime] invalid runtime posture configuration")
        return None
    logger.info(
        "[runtime] runtime posture publisher enabled on ori/%s/runtime/posture",
        config.device.id,
    )
    return publisher


def _reports_available(
    config: Config,
    envelope_state: GatewayEnvelopeState | None,
    signer: Any,
    store: Any,
) -> bool:
    """Whether alert-delivery/v1 reports can exist: a gateway, its durable
    signing clock, the evidence attestor (the report key) and the store."""
    return (
        bool(config.gateway.enabled)
        and envelope_state is not None
        and envelope_state.signing_clock.durable
        and signer is not None
        and store is not None
    )


def build_alert_reporter(
    config: Config,
    store: Any,
    envelope_state: GatewayEnvelopeState | None,
    signer: Any,
) -> AlertReporter | None:
    """alert-delivery/v1's attempts, observations and tallies, or None while
    reports are unavailable; notices are sent the same either way."""
    if not _reports_available(config, envelope_state, signer, store):
        logger.warning(
            "[alert-delivery] notices are not reported: reports need gateway "
            "authentication with a durable store (the signing clock) and "
            "evidence (the report key)"
        )
        return None
    assert envelope_state is not None
    signing = AlertReportSigning(
        store,
        device_id=str(config.device.id),
        signer=signer,
        issue_time=envelope_state.signing_clock.issue,
    )
    return AlertReporter(
        store,
        issue_time=envelope_state.signing_clock.issue,
        key_identity=signing.key_identity,
        version=report_version(GATEWAY_FLOOR_RELEASE),
    )


def build_alert_delivery_publisher(
    config: Config,
    store: Any,
    envelope_state: GatewayEnvelopeState | None,
    signer: Any,
) -> AlertDeliveryPublisher | None:
    """alert-delivery/v1's publisher, or None while reports are unavailable.

    Acknowledgements are authenticated envelopes, so it needs gateway auth.
    """
    if not _reports_available(config, envelope_state, signer, store):
        return None
    assert envelope_state is not None
    try:
        auth = _build_gateway_message_auth(config, envelope_state)
        if auth is None:
            return None
        return AlertDeliveryPublisher(
            broker_url=config.gateway.broker_url,
            device_id=str(config.device.id),
            store=store,
            signing=AlertReportSigning(
                store,
                device_id=str(config.device.id),
                signer=signer,
                issue_time=envelope_state.signing_clock.issue,
                version=report_version(GATEWAY_FLOOR_RELEASE),
            ),
            message_auth=auth,
            client_factory=_default_client_factory,
            tls_config=getattr(config.gateway, "tls", {}),
        )
    except Exception:
        logger.exception("[runtime] invalid alert-delivery publisher configuration")
        return None


def build_app_notices(
    config: Config,
    store: StateStore | None,
    envelope_state: GatewayEnvelopeState | None,
    signer: FirstPartyEvidenceAttestor | None,
    reporter: AlertReporter | None,
    *,
    switch_on: Callable[[], bool],
    contacts: Callable[[], Iterable[str]],
    secrets_held: Iterable[str],
) -> tuple[AppNotices, AppNoticePublisher] | None:
    """app-notice/v1's attempts and their publisher, or None where notices are
    not reported or the route cannot be built.

    Built whatever the policy says: *switch_on* is read at each notice, each
    publication and each acknowledgement.
    """
    if reporter is None or envelope_state is None or store is None or signer is None:
        return None
    try:
        auth = _build_gateway_message_auth(config, envelope_state)
        if auth is None:
            return None
        publisher = AppNoticePublisher(
            broker_url=config.gateway.broker_url,
            device_id=str(config.device.id),
            store=store,
            message_auth=auth,
            client_factory=_default_client_factory,
            tls_config=getattr(config.gateway, "tls", {}),
            switch_on=switch_on,
        )
    except Exception:
        logger.exception("[runtime] invalid app-notice publisher configuration")
        return None
    notices = AppNotices(
        store,
        device_id=str(config.device.id),
        reporter=reporter,
        seal=signer.sign_app_notice_record,
        switch_on=switch_on,
        contacts=contacts,
        secrets_held=secrets_held,
    )
    return notices, publisher


def build_context_enricher(config: Config) -> ContextEnricher | None:
    """Build ContextEnricher from reasoning.context_enricher config block."""
    enricher_raw = getattr(config.reasoning, "context_enricher", {}) or {}
    if not bool(enricher_raw.get("enabled", False)):
        return None
    try:
        cfg = ContextEnricherConfig(
            enabled=True,
            staleness_window_ms=int(enricher_raw.get("staleness_window_ms", 60_000)),
            max_entries=int(enricher_raw.get("max_entries", 5)),
            include_sources=list(enricher_raw.get("include_sources") or []),
        )
        return ContextEnricher(cfg)
    except Exception:
        logger.exception(
            "[runtime] failed to construct ContextEnricher — enrichment disabled"
        )
        return None


def warn_gateway_security_posture(config: Config) -> None:
    """Emit startup warnings for gateway security posture gaps.

    Called once during runtime startup after all gateway components are built.
    Does not raise — posture issues are warnings, not startup failures, because
    loopback-only sites are intentionally configured without TLS or auth.
    """
    if not bool(config.gateway.enabled):
        return

    auth_cfg = getattr(config.gateway, "auth", {}) or {}
    tls_cfg = getattr(config.gateway, "tls", {}) or {}
    broker_url = strip_white_space(str(getattr(config.gateway, "broker_url", "") or ""))

    auth_enabled = bool(auth_cfg.get("enabled", False))
    tls_enabled = bool(tls_cfg.get("enabled", False))
    # Parse the host out rather than prefix-matching the URL. Production
    # posture requires broker credentials, so the very configuration this
    # runtime asks for — `mqtt://user:pass@127.0.0.1:1883` — carries userinfo
    # ahead of the host and matches no prefix. Classifying that as a public
    # broker made the runtime log, at ERROR, that traffic was unauthenticated
    # while it was in fact authenticated. A security channel that cries wolf
    # is worse than a silent one: the operator either acts on a false alarm or
    # learns to ignore it.
    parsed = urlparse(broker_url if "://" in broker_url else f"mqtt://{broker_url}")
    is_loopback = is_loopback_host(parsed.hostname)

    if not auth_enabled:
        if not is_loopback:
            logger.error(
                "[runtime-security] GATEWAY: gateway.auth.enabled is false and broker "
                "is not loopback — MQTT traffic is unauthenticated. "
                "Set gateway.auth.enabled: true and provide GATEWAY_SHARED_SECRET."
            )
        else:
            logger.warning(
                "[runtime-security] gateway.auth.enabled is false — HMAC envelope "
                "authentication disabled. Acceptable for loopback-only deployments only."
            )

    if not tls_enabled and not is_loopback:
        logger.warning(
            "[runtime-security] GATEWAY: gateway.tls.enabled is false and broker is "
            "not loopback — MQTT payloads are unencrypted on the network. "
            "Enable TLS for any non-loopback gateway deployment."
        )

    if auth_enabled and not tls_enabled and not is_loopback:
        logger.warning(
            "[runtime-security] GATEWAY: HMAC auth is enabled but TLS is not. "
            "Payloads are authenticated but visible in transit on the LAN. "
            "Enable gateway.tls for defense-in-depth."
        )
