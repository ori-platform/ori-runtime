# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""``Config``: the parsed device configuration and the loader that builds it."""

import logging
import re
from dataclasses import dataclass, field, replace
from typing import Any

from ori.config._actions import ActionChannelConfig, parse_actions
from ori.config._database import (
    STATE_STORE_NAME,
    anchor_to_config,
    resolve_database_path,
)
from ori.config._device import DeviceConfig, parse_device
from ori.config._device_policy import parse_device_policy
from ori.config._env import (
    recording_substitutions,
    unresolved_value_message,
    withheld_if_quoting,
)
from ori.config._evidence import EvidenceConfig, parse_evidence
from ori.config._fields import ConfigValidationError, read_flag
from ori.config._fields import checked_device_endpoint as _checked_device_endpoint
from ori.config._firmware_mqtt_provisioning import parse_firmware_mqtt_provisioning
from ori.config._gateway import (
    GatewayConfig,
    parse_gateway,
    warn_gateway_network_posture,
)
from ori.config._hal import HalConfig, parse_hal
from ori.config._health_socket import parse_health_socket
from ori.config._logging import LoggingConfig, parse_logging
from ori.config._posture import validate_production_security_posture
from ori.config._provisioning import (
    ProvisioningDocument,
    decide_provisioning_document,
)
from ori.config._reasoning import ReasoningConfig, parse_reasoning
from ori.config._runtime_config_v2 import shipped_schema
from ori.config._security import parse_security, validate_sms_webhook_source_cidrs
from ori.config._sensors import (
    SensorConfig,
    parse_sensors,
    refuse_unusable_sensor_config,
    refuse_wildcard_mqtt_topic,
    sensor_sources,
    sensor_where,
    validate_coap_sensor_allowlist,
)
from ori.config._skills import SkillConfig, parse_skills
from ori.config._state import StateConfig, parse_state
from ori.config._telemetry_export import TelemetryExportConfig, parse_telemetry_export
from ori.hal.protocol_registry import MQTT_FAMILY_PROTOCOLS
from ori.utils.bool_utils import is_truthy
from ori.utils.path_utils import shown

logger = logging.getLogger("ori.config")


_TWILIO_CONTENT_SID_RE = re.compile(r"^HX[0-9a-fA-F]{32}\Z")
_WHATSAPP_TEMPLATE_INTENTS = (
    "startup",
    "tier_a_alert",
    "tier_c_approval",
    "tier_c_escalation",
)
# Not required; each is checked like the others when present.
_OPTIONAL_WHATSAPP_TEMPLATE_INTENTS = ("enrolment_possession", "enrolment_ask")


def _validate_whatsapp_templates(templates: object) -> None:
    """Each required intent, and each optional one present, names a Content SID."""
    if not isinstance(templates, dict):
        raise ConfigValidationError(
            "actions.whatsapp.templates must configure approved Content SIDs "
            "for startup, tier_a_alert, tier_c_approval, and tier_c_escalation."
        )
    for intent in (
        *_WHATSAPP_TEMPLATE_INTENTS,
        *(i for i in _OPTIONAL_WHATSAPP_TEMPLATE_INTENTS if i in templates),
    ):
        content_sid = str(templates.get(intent, "") or "").strip()
        if not _TWILIO_CONTENT_SID_RE.fullmatch(content_sid):
            raise ConfigValidationError(
                f"actions.whatsapp.templates.{intent} must be an approved "
                "Twilio Content SID in the form HX followed by 32 hexadecimal "
                "characters."
            )


def _validate_sms_incoming_webhook(sms: dict) -> None:
    """Validate the SMS webhook whenever the runtime would start it.

    The runtime starts it on `is_truthy(incoming_webhook.enabled)` and never
    reads `actions.sms.enabled`, so neither may gate these checks: otherwise a
    disabled or oddly spelled SMS flag let a placeholder secret through.
    """
    incoming = sms.get("incoming_webhook") or {}
    if isinstance(incoming, dict):
        # The runtime starts the webhook on `is_truthy`, so it is
        # validated on the same reading: "on" or "yes" must not skip
        # the secret checks and still start the webhook.
        webhook_enabled = is_truthy(incoming.get("enabled", False))
        if webhook_enabled:
            validate_sms_webhook_source_cidrs(incoming.get("allowed_source_cidrs"))
            try:
                port = int(incoming.get("port", 8080))
            except (TypeError, ValueError, OverflowError) as exc:
                raise ConfigValidationError(
                    "actions.sms.incoming_webhook.port must be an integer."
                ) from exc
            # The range the server's bind accepts; 0 asks for any free port.
            if not 0 <= port <= 65535:
                raise ConfigValidationError(
                    "actions.sms.incoming_webhook.port must be between 0 and 65535."
                )
            signature_cfg = incoming.get("signature") or {}
            if signature_cfg and not isinstance(signature_cfg, dict):
                raise ConfigValidationError(
                    "actions.sms.incoming_webhook.signature must be a mapping."
                )
            mode = "token_only"
            if isinstance(signature_cfg, dict):
                mode = str(signature_cfg.get("mode", "token_only")).strip().lower()
                if mode not in {
                    "token_only",
                    "hmac_required",
                    "token_and_hmac",
                }:
                    raise ConfigValidationError(
                        "actions.sms.incoming_webhook.signature.mode must be one of: "
                        "token_only, hmac_required, token_and_hmac."
                    )
            token = str(incoming.get("token", "")).strip()
            if mode != "hmac_required" and (not token or "${" in token):
                raise ConfigValidationError(
                    unresolved_value_message(
                        "actions.sms.incoming_webhook.token", token
                    )
                )
            if isinstance(signature_cfg, dict):
                if mode != "token_only":
                    secret = str(signature_cfg.get("shared_secret", ""))
                    if not secret or "${" in secret:
                        raise ConfigValidationError(
                            unresolved_value_message(
                                "actions.sms.incoming_webhook.signature.shared_secret",
                                secret,
                            )
                        )
                    previous_secret = str(
                        signature_cfg.get("previous_shared_secret", "")
                    )
                    if previous_secret and "${" in previous_secret:
                        raise ConfigValidationError(
                            unresolved_value_message(
                                "actions.sms.incoming_webhook.signature."
                                "previous_shared_secret",
                                previous_secret,
                            )
                        )
                    if previous_secret and previous_secret == secret:
                        raise ConfigValidationError(
                            "actions.sms.incoming_webhook.signature.previous_shared_secret "
                            "must differ from shared_secret"
                        )
                for key in ("max_skew_seconds", "replay_ttl_seconds"):
                    if key in signature_cfg:
                        try:
                            value = int(signature_cfg[key])
                        except (TypeError, ValueError) as exc:
                            raise ConfigValidationError(
                                f"actions.sms.incoming_webhook.signature.{key} must be an integer."
                            ) from exc
                        if value < 0:
                            raise ConfigValidationError(
                                f"actions.sms.incoming_webhook.signature.{key} must be >= 0."
                            )


def _check_gsm(sms: dict, sms_enabled: bool) -> tuple[bool, str]:
    """Validate the modem block as the SMS action reads it; (enabled, port).

    The action parses the block whether or not SMS is on, so its flag is
    stored as a bool and its numbers are checked whenever it is a mapping.
    """
    gsm_cfg = sms.get("gsm") or {}
    if not isinstance(gsm_cfg, dict):
        if sms_enabled:
            raise ConfigValidationError("actions.sms.gsm must be a mapping.")
        return False, ""
    gsm_enabled = read_flag(gsm_cfg, "enabled")
    gsm_port = str(gsm_cfg.get("port", "")).strip()
    _check_gsm_receive(gsm_cfg, gsm_enabled, gsm_port)
    if gsm_enabled and not gsm_port:
        raise ConfigValidationError(
            "actions.sms.gsm.port is required when actions.sms.gsm.enabled=true."
        )
    try:
        baud = int(gsm_cfg.get("baud", 115200))
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            "actions.sms.gsm.baud must be a valid integer."
        ) from exc
    if gsm_enabled and baud <= 0:
        raise ConfigValidationError("actions.sms.gsm.baud must be > 0.")
    for key in ("timeout_s", "command_timeout_s", "write_timeout_s"):
        if key in gsm_cfg:
            try:
                float(gsm_cfg[key])
            except (TypeError, ValueError) as exc:
                raise ConfigValidationError(
                    f"actions.sms.gsm.{key} must be a number."
                ) from exc
    return gsm_enabled, gsm_port


def _sensor_section(
    data: dict[str, Any],
    actions: ActionChannelConfig,
    provisioning: ProvisioningDocument,
) -> tuple[list[SensorConfig], dict[str, dict[str, Any] | None]]:
    """The sensors, and each one's source mapping from the document as signed:
    its `sensors`, and the `actions.coap` a fallback names, with runtime-config/v2's
    defaults."""
    external = dict(data)
    external["actions"] = {"coap": actions.coap}
    sensors = parse_sensors(data.get("sensors", []), external=external)
    signed = provisioning.as_signed if isinstance(provisioning.as_signed, dict) else {}
    actions_signed = signed.get("actions")
    coap = actions_signed.get("coap") if isinstance(actions_signed, dict) else None
    # Not a mapping as signed (a `${VAR}` that expanded falsy): parse_actions read it as {}.
    coap = coap if isinstance(coap, dict) else {}
    signed_external = dict(signed)
    signed_external["actions"] = {
        "coap": {**shipped_schema().defaults_at("actions.coap"), **coap}
    }
    return sensors, sensor_sources(
        signed.get("sensors"), sensors, external=signed_external
    )


@dataclass
class Config:
    device: DeviceConfig
    sensors: list[SensorConfig]
    skills: list[SkillConfig]
    reasoning: ReasoningConfig
    gateway: GatewayConfig
    telemetry_export: TelemetryExportConfig
    actions: ActionChannelConfig
    hal: HalConfig
    logging: LoggingConfig
    database_path: str = "ori_state.db"
    device_policy: dict = field(default_factory=dict)
    security: dict = field(default_factory=dict)
    health_socket: dict = field(default_factory=dict)
    firmware_mqtt_provisioning: dict = field(default_factory=dict)
    state: StateConfig = field(default_factory=StateConfig)
    evidence: EvidenceConfig = field(default_factory=EvidenceConfig)
    # Each sensor's source mapping by id; None when it cannot be bound.
    sensor_sources: dict[str, dict[str, Any] | None] = field(default_factory=dict)
    raw: dict = field(default_factory=dict, repr=False)

    @classmethod
    def load(
        cls, path: str, *, provisioning: ProvisioningDocument | None = None
    ) -> "Config":
        """Load and validate a device configuration.

        *provisioning* is `path`'s document as the start step already decided
        it; every later stage of the load runs on it unchanged.

        Every failure is a ``ConfigValidationError``. Classifying the parse
        step alone is not enough: interpreting the parsed document converts
        values, and a conversion refuses in its own vocabulary. ``float()`` on
        a 309-digit integer raises ``OverflowError``, on a string
        ``ValueError``, on a list ``TypeError``. Neither `Config.load`'s callers in
        `ori/runtime/` nor `ori/config/installer.py` catch those, so each
        would leave startup as an interpreter traceback and a restart loop.

        A defect in a section parser is classified here too. That is the
        deliberate cost: only the exception type survives, since its message
        and traceback can carry a configured secret, and a loader whose
        contract is refusal must not have a second, unclassified way to fail.

        The file is admitted before it is parsed: opened with ``O_NOFOLLOW``
        and ``O_NONBLOCK``, refused unless ``fstat`` on that descriptor says it
        is a regular file, and read no further than one byte past a 1 MiB cap.
        A FIFO, a device, a directory and a symlinked path are all refused
        rather than blocking or being followed. The document is then decided
        by `decide_provisioning_document` before any section is built.

        Nothing that leaves the load quotes a value an environment variable
        supplied: a refusal, or an ``ori.config`` record logged during it, that
        may quote one is withheld whole and names the variables instead.
        """
        with recording_substitutions() as recorded:
            try:
                return cls._interpret(path, provisioning)
            except ConfigValidationError as exc:
                # Unchained: the original message may quote an expanded value.
                raise ConfigValidationError(
                    withheld_if_quoting(
                        str(exc),
                        recorded.supplied,
                        unset=recorded.unset,
                        exempt=shown(path),
                    )
                ) from None
            except Exception as exc:
                # The type only, unchained: a library's message can quote a
                # configured value, a secret included, and startup prints it.
                raise ConfigValidationError(
                    f"Config file {shown(path)} could not be interpreted: "
                    f"{type(exc).__name__}"
                ) from None

    @classmethod
    def _interpret(cls, path: str, decided: ProvisioningDocument | None) -> "Config":
        provisioning = decided or decide_provisioning_document(path)
        config_signature_verification = provisioning.signature
        data = provisioning.data

        device = parse_device(data.get("device", {}))
        actions = parse_actions(data.get("actions", {}))
        sensors, sources = _sensor_section(data, actions, provisioning)
        skills = parse_skills(data.get("skills", []))
        reasoning = parse_reasoning(data.get("reasoning", {}))
        gateway = parse_gateway(data.get("gateway", {}))
        telemetry_export = parse_telemetry_export(data.get("telemetry_export"))
        hal = parse_hal(data.get("hal"))
        device_policy = parse_device_policy(data.get("device_policy"))
        security = parse_security(data.get("security"))
        security["config_signature"]["verified"] = (
            config_signature_verification.verified
        )
        security["config_signature"]["required"] = (
            config_signature_verification.required
        )
        security["config_signature"]["signer_id"] = (
            config_signature_verification.signer_id
        )
        security["config_signature"]["signed_at_ms"] = (
            config_signature_verification.signed_at_ms
        )
        health_socket = parse_health_socket(data.get("health_socket"))
        firmware_mqtt_provisioning = parse_firmware_mqtt_provisioning(
            data.get("firmware_mqtt_provisioning")
        )
        state_cfg = parse_state(data.get("state"))
        evidence_cfg = parse_evidence(data.get("evidence"))
        database_path = resolve_database_path(STATE_STORE_NAME, path)
        logging_cfg = parse_logging(data.get("logging"))
        # The runtime writes these, so where they land must be the installation
        # the configuration describes rather than wherever it was started. The
        # evidence key is sealed on first use, so a second working directory
        # would seal a second device identity for one device.
        logging_cfg = replace(
            logging_cfg, file=anchor_to_config(logging_cfg.file, path)
        )
        evidence_cfg = replace(
            evidence_cfg,
            db_path=anchor_to_config(evidence_cfg.db_path, path),
            key_path=anchor_to_config(evidence_cfg.key_path, path),
        )
        reasoning = replace(
            reasoning, model_path=anchor_to_config(reasoning.model_path, path)
        )
        for section, keys in (
            (health_socket, ("path",)),
            (gateway.tls, ("ca_certfile", "certfile", "keyfile")),
            (gateway.firmware_telemetry, ("controller_profiles_dir",)),
        ):
            if not isinstance(section, dict):
                continue
            for key in keys:
                declared = section.get(key)
                if isinstance(declared, str):
                    # An empty value means unset, and the anchor returns it
                    # unchanged rather than resolving to the config directory.
                    section[key] = anchor_to_config(declared, path)

        for index, sensor in enumerate(sensors):
            _check_sensor(index, sensor, path)

        gsm = actions.sms.get("gsm") if isinstance(actions.sms, dict) else None
        if isinstance(gsm, dict) and isinstance(gsm.get("port"), str):
            # The modem is opened with `Serial()`, which takes a port name.
            gsm["port"] = _checked_device_endpoint(
                gsm["port"], "actions.sms.gsm.port", urls_supported=False
            )
        validate_coap_sensor_allowlist(sensors, actions.coap)
        warn_gateway_network_posture(gateway)
        validate_production_security_posture(
            device=device,
            gateway=gateway,
            actions=actions,
            security=security,
            state=state_cfg,
            database_path=database_path,
            config_signature_verified=config_signature_verification.verified,
        )

        if not actions.operator_contact or "${" in actions.operator_contact:
            logger.warning(
                "[config] actions.operator_contact is missing or not properly interpolated. Tier C emergency actions will fail."
            )
        if actions.secondary_contact and "${" in actions.secondary_contact:
            logger.warning(
                "[config] actions.secondary_contact contains uninterpolated variable. Escalations may fail."
            )

        whatsapp_enabled = read_flag(actions.whatsapp, "enabled")
        if whatsapp_enabled:
            for v in (
                "TWILIO_ACCOUNT_SID",
                "TWILIO_AUTH_TOKEN",
                "TWILIO_WHATSAPP_FROM",
            ):
                val = str(actions.whatsapp.get(v, ""))
                if not val or "${" in val:
                    raise ConfigValidationError(
                        unresolved_value_message(f"actions.whatsapp.{v}", val)
                    )
            twilio_from = str(actions.whatsapp.get("TWILIO_WHATSAPP_FROM", "")).strip()
            if not twilio_from.lower().startswith("whatsapp:+"):
                raise ConfigValidationError(
                    "actions.whatsapp.TWILIO_WHATSAPP_FROM must start with 'whatsapp:+' "
                    "(example: 'whatsapp:+14155238886')."
                )
            _validate_whatsapp_templates(actions.whatsapp.get("templates"))

        sms_enabled = read_flag(actions.sms, "enabled")
        gsm_enabled, gsm_port = _check_gsm(actions.sms, sms_enabled)
        if sms_enabled:
            sms_transport = str(actions.sms.get("transport", "hybrid")).strip().lower()
            if sms_transport not in {"ip", "gsm", "hybrid"}:
                raise ConfigValidationError(
                    "actions.sms.transport must be one of: ip, gsm, hybrid."
                )

            at_api_key = str(actions.sms.get("AT_API_KEY", ""))
            at_username = str(actions.sms.get("AT_USERNAME", ""))
            ip_configured = bool(
                at_api_key
                and "${" not in at_api_key
                and at_username
                and "${" not in at_username
            )

            gsm_configured = bool(gsm_enabled and gsm_port)

            if sms_transport == "ip":
                for v in ("AT_API_KEY", "AT_USERNAME"):
                    val = str(actions.sms.get(v, ""))
                    if not val or "${" in val:
                        raise ConfigValidationError(
                            unresolved_value_message(f"actions.sms.{v}", val)
                        )

            if sms_transport == "gsm" and not gsm_configured:
                raise ConfigValidationError(
                    "actions.sms.transport=gsm requires actions.sms.gsm.enabled=true and actions.sms.gsm.port."
                )

            if sms_transport == "hybrid":
                # If hybrid explicitly includes AT fields, validate them
                # instead of collapsing to a generic "no path configured" error.
                for v in ("AT_API_KEY", "AT_USERNAME"):
                    if v in actions.sms:
                        val = str(actions.sms.get(v, ""))
                        if not val or "${" in val:
                            raise ConfigValidationError(
                                unresolved_value_message(f"actions.sms.{v}", val)
                            )

            if sms_transport == "hybrid" and not (ip_configured or gsm_configured):
                raise ConfigValidationError(
                    "actions.sms.transport=hybrid requires at least one configured transport path (IP credentials or GSM modem config)."
                )

        _validate_sms_incoming_webhook(
            actions.sms if isinstance(actions.sms, dict) else {}
        )

        if device.deployment_type == "phone":
            logger.info(
                "[config] phone deployment mode enabled — no GPIO/relay hardware path is expected on this target."
            )
            if is_truthy(actions.relay.get("enabled", False)):
                logger.warning(
                    "[config] deployment_type=phone with actions.relay.enabled=true. "
                    "Relay actions are not supported on phone gateways."
                )

        status_cfg = (
            hal.status_signaling if isinstance(hal.status_signaling, dict) else {}
        )
        if is_truthy(status_cfg.get("enabled", False)):
            relay_pin = actions.relay.get("gpio_pin")
            if relay_pin is not None and int(
                status_cfg.get("relay_led_pin", 27)
            ) == int(relay_pin):
                raise ConfigValidationError(
                    "hal.status_signaling.relay_led_pin conflicts with actions.relay.gpio_pin."
                )

        return cls(
            device=device,
            sensors=sensors,
            sensor_sources=sources,
            skills=skills,
            reasoning=reasoning,
            gateway=gateway,
            telemetry_export=telemetry_export,
            actions=actions,
            hal=hal,
            device_policy=device_policy,
            security=security,
            health_socket=health_socket,
            firmware_mqtt_provisioning=firmware_mqtt_provisioning,
            state=state_cfg,
            evidence=evidence_cfg,
            logging=logging_cfg,
            database_path=database_path,
            raw=data,
        )


#: The key each protocol opens as a local device (sensor-configuration/v2
#: rule 3). `smart` passes it to `smartctl` as an argv element, so requiring it
#: absolute also keeps a value beginning with `-` from arriving as an option.
DEVICE_ENDPOINT_KEYS: dict[str, str] = {
    "serial": "port",
    "usb_serial": "device_path",
    "smart": "device",
}
#: `usb_serial` opens a URL through `serial_for_url`; the others call `Serial()`
#: or a tool, which take a device path only.
URL_ENDPOINT_PROTOCOLS: frozenset[str] = frozenset({"usb_serial"})


def _check_sensor(index: int, sensor: SensorConfig, path: str) -> None:
    """Anchor a sensor's files and endpoint, then run its adapter's checks on them."""
    # A sensor carries its own transport material and device endpoint.
    # The schema canonicalises every deprecated TLS spelling into
    # `mqtt.tls.*` before this runs, so anchoring the canonical name covers
    # each of them; a sweep over the aliases as well anchored nothing.
    mqtt_cfg = sensor.metadata.get("mqtt")
    if sensor.protocol in MQTT_FAMILY_PROTOCOLS:
        refuse_wildcard_mqtt_topic(index, sensor.id, sensor.metadata)
    tls = mqtt_cfg.get("tls") if isinstance(mqtt_cfg, dict) else None
    if isinstance(tls, dict):
        for key in ("ca_certfile", "certfile", "keyfile"):
            declared = tls.get(key)
            if isinstance(declared, str):
                tls[key] = anchor_to_config(declared, path)

    endpoint = DEVICE_ENDPOINT_KEYS.get(sensor.protocol)
    declared = sensor.metadata.get(endpoint) if endpoint else None
    if endpoint and isinstance(declared, str):
        sensor.metadata[endpoint] = _checked_device_endpoint(
            declared,
            f"{sensor_where(index, sensor.id)}.{endpoint}",
            urls_supported=sensor.protocol in URL_ENDPOINT_PROTOCOLS,
        )
    refuse_unusable_sensor_config(index, sensor)


def _check_gsm_receive(gsm_cfg: dict, gsm_enabled: bool, gsm_port: str) -> None:
    """Refuse ``actions.sms.gsm.receive`` unless it is a boolean on an enabled modem with a port."""
    if "receive" not in gsm_cfg:
        return
    receive = gsm_cfg["receive"]
    if not isinstance(receive, bool):
        raise ConfigValidationError(
            f"actions.sms.gsm.receive must be true or false, not {receive!r}."
        )
    if receive and not (gsm_enabled and gsm_port):
        raise ConfigValidationError(
            "actions.sms.gsm.receive=true requires actions.sms.gsm.enabled=true "
            "and a non-empty actions.sms.gsm.port."
        )
