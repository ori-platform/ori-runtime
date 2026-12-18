# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The ``sensors`` section."""

from dataclasses import dataclass, field
from typing import Any

from ori.config._fields import DEVICE_ID_RE, ConfigValidationError, parse_config_url
from ori.hal.base import AdapterConnectionError
from ori.hal.config_schema import (
    DocumentError,
    SchemaError,
    validate_document,
    validate_schema,
)
from ori.hal.mqtt_base import topic_wildcards
from ori.hal.protocol_registry import (
    SUPPORTED_SENSOR_PROTOCOLS,
    connect_config,
    protocol_config_check,
    protocol_schemas,
)

_SENSOR_ENVELOPE_SCHEMA = validate_schema(
    {
        "id": {"type": "string", "required": True},
        "type": {"type": "string", "required": True},
        "protocol": {"type": "string", "required": True},
        "poll_interval_ms": {
            "type": "integer",
            "default": 1000,
            "minimum": 100,
            "maximum": 60_000,
        },
    },
    name="sensors[] envelope",
)

# Supplied by ori/runtime/_device_io.py when it assembles an adapter's
# connect() config, and therefore not settable on a sensor. `calibration` is
# absent because it is already a first-class sensor key and never reaches
# metadata.
RESERVED_SENSOR_METADATA_KEYS = frozenset(
    {"sensor_id", "sensor_type", "circuit_breaker"}
)


@dataclass
class SensorConfig:
    id: str
    type: str
    protocol: str
    poll_interval_ms: int
    metadata: dict = field(default_factory=dict)
    calibration: dict = field(default_factory=dict)


def sensor_where(index: int, sensor_id: object) -> str:
    """How a refusal names a sensor: its position and the id as written,
    escaped, so a quote or newline in an id cannot reshape the message."""
    return f"sensors[{index}] (id={sensor_id!r})"


def parse_sensors(
    data: Any, *, external: dict[str, Any] | None = None
) -> list[SensorConfig]:
    if not isinstance(data, list):
        raise ConfigValidationError("'sensors' must be a list.")

    sensors = []
    seen_ids: dict[str, int] = {}
    for i, item in enumerate(data):
        if not isinstance(item, dict):
            raise ConfigValidationError(f"sensors[{i}] must be a mapping.")

        section = f"sensors[{i}]"
        canonical = {
            key: item[key]
            for key in ("id", "type", "protocol", "poll_interval_ms")
            if key in item
        }
        # A refusal names the sensor by the id written, where there is one.
        written_id = item.get("id")
        named = (
            sensor_where(i, written_id)
            if isinstance(written_id, str) and written_id.strip()
            else section
        )
        try:
            envelope = validate_document(
                canonical, _SENSOR_ENVELOPE_SCHEMA, context=named
            )
        except DocumentError as exc:
            raise ConfigValidationError(str(exc)) from exc

        # One identifier rule for device.id and sensors[].id, matched against
        # the value as written: whitespace or a control character in an id
        # would reach logs and operator alerts (sensor-configuration/v2).
        if DEVICE_ID_RE.fullmatch(envelope["id"]) is None:
            raise ConfigValidationError(
                f"{section}.id: {envelope['id']!r} is refused; a sensor id is 1 to "
                "128 characters from A-Z, a-z, 0-9, '.', '_' and '-'."
            )
        sensor_id = envelope["id"]
        sensor_type = envelope["type"].strip()
        protocol = envelope["protocol"].strip()
        poll_ms = envelope["poll_interval_ms"]
        if protocol not in SUPPORTED_SENSOR_PROTOCOLS:
            raise ConfigValidationError(
                f"{sensor_where(i, sensor_id)}: unknown protocol {protocol!r}. "
                f"Supported protocols: {sorted(SUPPORTED_SENSOR_PROTOCOLS)}."
            )
        if sensor_id in seen_ids:
            raise ConfigValidationError(
                f"{section}.id: {sensor_id!r} is already used by "
                f"sensors[{seen_ids[sensor_id]}]. Per-sensor state is keyed by "
                f"id, so two entries sharing one do not produce two sensors."
            )
        seen_ids[sensor_id] = i

        # Everything outside the canonical envelope is protocol configuration.
        # It is closed by the declaration selected above; forwarding a key that
        # no adapter claims is the configuration defect this boundary ends.
        known = {"id", "type", "protocol", "poll_interval_ms", "calibration"}
        protocol_config = {k: v for k, v in item.items() if k not in known}
        _refuse_reserved_sensor_metadata(protocol_config, section, sensor_id)
        try:
            protocol_schema, calibration_schemas = protocol_schemas(protocol)
            metadata = validate_document(
                protocol_config,
                protocol_schema,
                context=f"{section} (id={sensor_id!r}, protocol={protocol!r})",
                external=external,
            )
            calibration = item.get("calibration", {})
            where = (
                f"{section}.calibration (id={sensor_id!r}, "
                f"protocol={protocol!r}, type={sensor_type!r})"
            )
            if not isinstance(calibration, dict):
                raise ConfigValidationError(
                    f"{where}: expected object, got {type(calibration).__name__}."
                )
            calibration_schema = calibration_schemas.get(sensor_type)
            if calibration_schema is None:
                if calibration:
                    raise ConfigValidationError(
                        f"{where}: the protocol and type declare no calibration schema."
                    )
            else:
                calibration = validate_document(
                    calibration, calibration_schema, context=where, external=external
                )
        except (DocumentError, SchemaError, ValueError) as exc:
            raise ConfigValidationError(str(exc)) from exc

        sensors.append(
            SensorConfig(
                id=sensor_id,
                type=sensor_type,
                protocol=protocol,
                poll_interval_ms=poll_ms,
                metadata=metadata,
                calibration=calibration,
            )
        )
    return sensors


_NOT_PROTOCOL_CONFIG = frozenset(
    {"id", "type", "protocol", "poll_interval_ms", "calibration"}
)


def sensor_sources(
    signed: object,
    sensors: list[SensorConfig],
    *,
    external: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any] | None]:
    """Each sensor's source mapping (commissioned-safety-binding/v3), by id.

    Its protocol and protocol configuration as signed, before `${VAR}`
    expansion, validated at the sensor boundary so aliases are resolved and
    defaults applied. None when the entry as signed cannot be validated: such a
    sensor cannot be bound.
    """
    entries = signed if isinstance(signed, list) and len(signed) == len(sensors) else []
    sources: dict[str, dict[str, Any] | None] = {}
    for index, sensor in enumerate(sensors):
        entry = entries[index] if entries else None
        sources[sensor.id] = _source_mapping(sensor, entry, external)
    return sources


def _source_mapping(
    sensor: SensorConfig, entry: object, external: dict[str, Any] | None
) -> dict[str, Any] | None:
    if not isinstance(entry, dict) or entry.get("id") != sensor.id:
        return None
    protocol = entry.get("protocol")
    if not isinstance(protocol, str) or protocol.strip() != sensor.protocol:
        return None
    written = {k: v for k, v in entry.items() if k not in _NOT_PROTOCOL_CONFIG}
    try:
        schema, _ = protocol_schemas(sensor.protocol)
        resolved = validate_document(
            written,
            schema,
            context=f"source of sensor {sensor.id!r}",
            external=external,
        )
    except (DocumentError, SchemaError, ValueError):
        return None
    return {"protocol": protocol, **resolved}


def refuse_unusable_sensor_config(index: int, sensor: SensorConfig) -> None:
    """Run the adapter's own configuration check, as its connect() would.

    It imports the adapter's module and constructs nothing, so a missing driver
    or an unreachable endpoint stays a connect-time failure.
    """
    try:
        check = protocol_config_check(sensor.protocol)
        check(
            connect_config(
                sensor.metadata,
                sensor_id=sensor.id,
                sensor_type=sensor.type,
                poll_interval_ms=sensor.poll_interval_ms,
                calibration=sensor.calibration,
            )
        )
    except (AdapterConnectionError, ValueError) as exc:
        raise ConfigValidationError(
            f"sensors[{index}] (id={sensor.id!r}, protocol={sensor.protocol!r}): {exc}"
        ) from exc


def _refuse_reserved_sensor_metadata(
    metadata: dict[str, Any], section: str, sensor_id: str
) -> None:
    """Refuse a sensor key that would displace a value the runtime supplies.

    `ori/runtime/_device_io.py` builds the adapter's config by injecting the
    sensor's identity and the HAL circuit-breaker settings, then spreading
    metadata over the top. Metadata therefore wins, and these three names are
    not in the first-class set, so a sensor entry could set them.

    Both consequences are severe enough to refuse rather than resolve by
    precedence. `circuit_breaker` makes hardware recovery configurable per
    sensor, which is the bypass the HAL rules forbid. `sensor_type` decides what
    the adapter reads and in what unit, so a sensor declared one way reaches its
    adapter as another, and the reading is produced under an identity the
    operator did not declare.

    An operator who wrote one of these meant something by it, and silently
    preferring the runtime's value would be the same defect one level down.
    """
    reserved = sorted(RESERVED_SENSOR_METADATA_KEYS & set(metadata))
    if reserved:
        raise ConfigValidationError(
            f"{section} (id={sensor_id!r}): {', '.join(repr(k) for k in reserved)} "
            f"{'is' if len(reserved) == 1 else 'are'} supplied by the runtime and "
            f"cannot be set on a sensor. Use 'id' and 'type' for sensor identity, "
            f"and 'hal.circuit_breaker' for breaker settings."
        )


def validate_coap_sensor_allowlist(
    sensors: list[SensorConfig], coap_actions_cfg: dict[str, Any]
) -> None:
    coap_sensors = [
        (index, sensor)
        for index, sensor in enumerate(sensors)
        if sensor.protocol == "coap"
    ]
    if not coap_sensors:
        return

    global_allow = coap_actions_cfg.get("allowed_hosts") if coap_actions_cfg else None
    if not isinstance(global_allow, list) or not all(
        isinstance(host, str) and host.strip() for host in global_allow
    ):
        raise ConfigValidationError(
            "actions.coap.allowed_hosts must be configured as a non-empty list "
            "when using protocol=coap sensors."
        )
    global_allow_set = {str(host).strip().lower() for host in global_allow}
    if not global_allow_set:
        raise ConfigValidationError(
            "actions.coap.allowed_hosts must be non-empty when using protocol=coap sensors."
        )

    for index, sensor in coap_sensors:
        uri = str(sensor.metadata.get("uri", "")).strip()
        where = f"{sensor_where(index, sensor.id)}: coap uri"
        parsed = parse_config_url(uri, where, credentials="a CoAP URI has no userinfo")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise ConfigValidationError(
                f"{sensor_where(index, sensor.id)}: coap uri must include a host."
            )
        if host not in global_allow_set:
            raise ConfigValidationError(
                f"{sensor_where(index, sensor.id)}: coap uri host {host!r} is not "
                "listed in actions.coap.allowed_hosts."
            )


# The sensor keys an MQTT-family adapter builds its subscription from.
_MQTT_TOPIC_KEYS = ("topic", "portal_id")


def refuse_wildcard_mqtt_topic(
    index: int, sensor_id: str, metadata: dict[str, Any]
) -> None:
    """A sensor reads one concrete topic; a wildcard is refused by name."""
    for key in _MQTT_TOPIC_KEYS:
        value = metadata.get(key)
        if not isinstance(value, str):
            continue
        wildcards = topic_wildcards(value)
        if wildcards:
            raise ConfigValidationError(
                f"{sensor_where(index, sensor_id)}.{key}: {value!r} is refused; it carries "
                f"the MQTT wildcard {' and '.join(repr(w) for w in wildcards)}. "
                "A value is cached under the topic of the message that carried "
                "it and read under the configured one, so a sensor on a wildcard "
                "subscription never reads. Name one concrete topic per sensor."
            )
