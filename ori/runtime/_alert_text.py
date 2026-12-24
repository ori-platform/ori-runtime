# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Alert and notification text, alert identity, and the keys alert policy counts by."""

import datetime as dt
import hashlib
import json
import logging
import re
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ori.actions.alert_delivery import AlertSendReceipt, NoticeKind, OutboundAlert
from ori.config import Config
from ori.reasoning.elevator import SkillContext
from ori.reasoning.tier_c_recovery_context import ProposalContext
from ori.runtime._known_readings import KNOWN_SENSOR_TYPES, KNOWN_UNITS
from ori.utils.time_utils import now_ms

logger = logging.getLogger("ori.runtime")

SETUP_NOTIFICATION_MAX_CHARS = 320
#: A name an app notice may show: one short token, never prose.
_SHOWN_TOKEN = re.compile(r"[\w%°/.:²³-]{1,64}")


# ── Helpers ───────────────────────────────────────────────────────────────────


def _cap_sms_message(message: str, limit: int = 160) -> str:
    compact = " ".join(message.split())
    if len(compact) <= limit:
        return compact
    return compact[: max(limit - 3, 0)].rstrip() + "..."


def message_from_context(
    ctx: SkillContext,
    fallback: str,
    channel: str = "sms",
) -> str:
    """Build a channel-aware alert message string from a SkillContext."""
    event_ctx = (
        ctx.event.context if ctx.event and isinstance(ctx.event.context, dict) else {}
    )
    channel_key = str(channel or "").strip().lower()

    msg = ""
    channel_messages = event_ctx.get("channel_messages")
    if isinstance(channel_messages, dict):
        raw_channel = channel_messages.get(channel_key) or channel_messages.get(
            "default"
        )
        if isinstance(raw_channel, str) and raw_channel.strip():
            msg = raw_channel.strip()
    if not msg:
        raw_operator = event_ctx.get("operator_message")
        if isinstance(raw_operator, str) and raw_operator.strip():
            msg = raw_operator.strip()

    # Fallback for raw sensor alerts that did not pass through a skill composer.
    if not msg and ctx.event and ctx.event.reading:
        r = ctx.event.reading
        if channel_key == "whatsapp":
            msg = (
                f"[{ctx.event.device_id}] {r.sensor_id} ({r.sensor_type})\n"
                f"Value: {r.value} {r.unit}"
            )
        else:
            msg = f"[{ctx.event.device_id}] {r.sensor_id} ({r.sensor_type}): {r.value} {r.unit}"

    if not msg:
        msg = str(fallback)

    if channel_key == "sms":
        return _cap_sms_message(msg)
    return msg


def app_text_from_context(ctx: SkillContext) -> str:
    """A triggered notice's `app` text: the runtime's words around typed fields.

    A message composed for SMS or WhatsApp can hold a model's, a hook's or a
    device's own prose, which app-notice/v1 text never carries. Never raises:
    the notice's other channels are sent after it.
    """
    try:
        return _app_text(ctx)
    except Exception:
        logger.exception("[runtime] an app notice's text could not be composed")
        return "Ori alert: a configured rule."


def _app_text(ctx: SkillContext) -> str:

    def shown(value: object) -> str:
        text = str(value or "").strip()
        return text if _SHOWN_TOKEN.fullmatch(text) else ""

    event = ctx.event if ctx else None
    named = [shown(resolve_trigger_name(ctx))]
    if event is None:
        return f"Ori alert: {named[0] or 'a configured rule'}."
    if isinstance(ctx, ProposalContext) and ctx.safe_default:
        context = event.context if isinstance(event.context, dict) else {}
        proposal = shown(context.get("proposal_id"))
        named.append(
            f"safe default for proposal {proposal}" if proposal else "safe default"
        )
    elif event.reading is not None:
        r = event.reading
        source = shown(r.sensor_id) or "a sensor"
        number = isinstance(r.value, (int, float)) and not isinstance(r.value, bool)
        kind = r.sensor_type if r.sensor_type in KNOWN_SENSOR_TYPES else ""
        unit = KNOWN_UNITS.get(r.unit, "")
        named.append(
            f"{source}{f' ({kind})' if kind else ''} "
            + (f"read {r.value} {unit}" if number else "gave no number")
        )
    elif shown(event.sensor_id) != named[0]:
        named.append(shown(event.sensor_id))
    facts = ": ".join(part.strip() for part in named if part)
    return f"Ori alert: {facts or 'a configured rule'}."


def resolve_setup_notification_channels(
    raw_channels: Any,
    primary_alert_channel: str,
) -> list[str]:
    if isinstance(raw_channels, str):
        candidates = [raw_channels]
    elif isinstance(raw_channels, list):
        candidates = raw_channels
    else:
        candidates = ["primary"]

    primary = str(primary_alert_channel or "sms").strip().lower()
    if primary not in {"sms", "whatsapp"}:
        primary = "sms"

    resolved: list[str] = []
    for raw in candidates:
        channel = str(raw).strip().lower()
        if channel == "primary":
            channel = primary
        if channel in {"sms", "whatsapp"} and channel not in resolved:
            resolved.append(channel)
    return resolved


def setup_success_message(
    *,
    config: Config,
    connected_sensor_count: int,
    active_trigger_count: int,
) -> str:
    """Describe only the notification posture established at startup.

    The safety disclaimer is fixed text and must never be removed by a generic
    tail truncation.  ``device.location`` is operator-controlled and unbounded
    by the config schema, so only that field is compacted and shortened to fit.
    """
    location = " ".join(str(config.device.location or "").split()) or "site"
    sensor_label = "sensor" if connected_sensor_count == 1 else "sensors"
    rule_label = "rule" if active_trigger_count == 1 else "rules"
    prefix = "Ori is online at "
    suffix = (
        f": {connected_sensor_count} {sensor_label} connected and "
        f"{active_trigger_count} {rule_label} active. "
        "Ori will notify you when it detects a configured risk. "
        "No safety cutoff is commissioned, so Ori can warn but cannot intervene."
    )
    location_budget = max(
        SETUP_NOTIFICATION_MAX_CHARS - len(prefix) - len(suffix),
        0,
    )
    if len(location) > location_budget:
        if location_budget <= 3:
            location = "." * location_budget
        else:
            location = location[: location_budget - 3].rstrip() + "..."
    return prefix + location + suffix


def count_active_triggers(
    *,
    configured_sensors: list[Any],
    connected_sensor_ids: set[str],
    loaded_skills: list[Any],
) -> int:
    """Count registered rules with at least one connected declared input.

    A skill's triggers are registered for every type in ``sensors_required``.
    Matching more than one connected type therefore makes a trigger reachable
    through more than one subscription, but it remains one rule and is counted
    once.  Skills without a declared type are excluded conservatively: a
    wildcard subscription is not a declared operator-facing input contract.
    """
    connected_types: set[str] = set()
    for sensor in configured_sensors:
        sensor_id = str(getattr(sensor, "id", ""))
        sensor_type = getattr(sensor, "type", "")
        if (
            sensor_id in connected_sensor_ids
            and isinstance(sensor_type, str)
            and sensor_type
        ):
            connected_types.add(sensor_type)

    active_count = 0
    for skill in loaded_skills:
        required = getattr(skill, "sensors_required", [])
        if not isinstance(required, list):
            continue
        declared_types: set[str] = set()
        for item in required:
            if not isinstance(item, dict):
                continue
            sensor_type = item.get("type")
            if isinstance(sensor_type, str) and sensor_type:
                declared_types.add(sensor_type)
        if not connected_types.intersection(declared_types):
            continue
        triggers = getattr(skill, "triggers", [])
        if isinstance(triggers, list):
            active_count += len(triggers)
    return active_count


def resolve_skill_identity(ctx: SkillContext) -> tuple[str, bool]:
    """The skill's name and whether the loader marked it first-party.

    `first_party` is set by the loader from the packaged roots and never read
    from `skill.yaml`, so a skill cannot claim it. Anything that cannot be
    resolved reads as community, which resolves to no class.
    """
    skill = getattr(ctx, "skill", None) if ctx else None
    name = getattr(skill, "name", "") if skill is not None else ""
    first_party = bool(getattr(skill, "first_party", False))
    return (str(name or "").strip(), first_party)


def resolve_trigger_name(ctx: SkillContext) -> str:
    if ctx and isinstance(getattr(ctx, "trigger_name", ""), str):
        trigger_name = ctx.trigger_name.strip()
        if trigger_name:
            return trigger_name
    if ctx and ctx.event and isinstance(getattr(ctx.event, "sensor_id", ""), str):
        return ctx.event.sensor_id
    return ""


def resolve_notice_key(ctx: SkillContext) -> str:
    """One notice's name on every channel its trigger sends it on: the event,
    the skill's trigger, the notice's kind, and for a safe default that it is
    one and the proposal it follows. "" where no event names it."""
    event_id = getattr(ctx.event, "event_id", "") if ctx and ctx.event else ""
    if not event_id:
        return ""
    safe_default = isinstance(ctx, ProposalContext) and ctx.safe_default
    named = getattr(ctx.event, "context", None) if safe_default else None
    proposal = named.get("proposal_id", "") if isinstance(named, dict) else ""
    return "\n".join(
        (
            str(event_id),
            *map(str, resolve_skill_identity(ctx)),
            resolve_trigger_name(ctx),
            resolve_notice_kind(ctx),
            "safe_default" if safe_default else "",
            str(proposal),
        )
    )


def resolve_notice_kind(ctx: SkillContext) -> str:
    """``tier_d`` for a notice of a first-party skill's matched Tier D trigger.

    Read from the exact trigger the dispatch names, never from the action's
    declared tier, and never with the sensor-id fallback: a notice whose
    trigger is absent, unmatched or community-owned is optional. A Tier C safe
    default's notice the dispatcher marks is ``protection_degraded``.
    """
    if isinstance(ctx, ProposalContext) and ctx.protection_degraded:
        return NoticeKind.PROTECTION_DEGRADED.value
    skill = getattr(ctx, "skill", None) if ctx else None
    name = getattr(ctx, "trigger_name", "") if ctx else ""
    if skill is None or getattr(skill, "first_party", False) is not True:
        return NoticeKind.OPTIONAL.value
    if not isinstance(name, str) or not name.strip():
        return NoticeKind.OPTIONAL.value
    for trigger in getattr(skill, "triggers", None) or ():
        if isinstance(trigger, dict):
            trigger_name, tier = trigger.get("name"), trigger.get("action_tier")
        else:
            trigger_name = getattr(trigger, "name", None)
            tier = getattr(trigger, "action_tier", None)
        if trigger_name == name.strip():
            if str(tier or "").strip().upper() == "D":
                return NoticeKind.TIER_D.value
            return NoticeKind.OPTIONAL.value
    return NoticeKind.OPTIONAL.value


def resolve_original_ts(ctx: SkillContext) -> int:
    if ctx and ctx.event:
        try:
            return int(ctx.event.timestamp)
        except Exception:
            pass  # an unreadable timestamp falls back to now
    return now_ms()


def resolve_notice_proposal(ctx: SkillContext) -> str:
    """The proposal a ``protection_degraded`` safe-default notice is held by."""
    if isinstance(ctx, ProposalContext) and ctx.protection_degraded:
        return ctx.proposal_id
    return ""


def build_alert_id(
    *,
    channel: str,
    recipient: str,
    alert: OutboundAlert,
    action_tier: str,
    trigger_name: str,
    original_ts: int,
    notice_kind: str,
    proposal_id: str = "",
) -> str:
    """The outbox identity of one notice on one channel.

    A ``protection_degraded`` notice for *proposal_id* is identified by the
    proposal alone, whatever its text, time or channel: alert-delivery/v3 allows
    one per proposal, and a restart resumes it under another context.

    A mandatory kind is part of it, so an optional notice with the same text
    never stands in for one. An optional notice's identity names no kind, as in
    earlier releases, so one already queued is still held once.
    """
    if proposal_id and notice_kind == NoticeKind.PROTECTION_DEGRADED.value:
        raw = f"{notice_kind}|proposal|{proposal_id}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
    variables = json.dumps(
        list(alert.template_variables), separators=(",", ":"), ensure_ascii=False
    )
    raw = (
        f"{channel}|{recipient}|{action_tier}|{trigger_name}|{original_ts}|"
        f"{alert.intent.value}|{variables}|{alert.sms_body}"
    )
    if notice_kind != NoticeKind.OPTIONAL.value:
        raw = f"{notice_kind}|{raw}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def format_alert_timestamp(timestamp_ms: int, timezone_name: str) -> str:
    try:
        timezone: dt.tzinfo = ZoneInfo(str(timezone_name or "UTC"))
    except ZoneInfoNotFoundError:
        timezone = dt.UTC
    return dt.datetime.fromtimestamp(
        max(0, int(timestamp_ms)) / 1000,
        tz=timezone,
    ).strftime("%Y-%m-%d %H:%M %Z")


def coerce_alert_send_receipt(
    value: object,
    *,
    fallback_channel: str,
) -> AlertSendReceipt:
    """Keep legacy test doubles safe while production senders use receipts."""

    if isinstance(value, AlertSendReceipt):
        return value
    if value is True:
        return AlertSendReceipt.accepted_without_provider_receipt(
            channel=fallback_channel
        )
    return AlertSendReceipt.refused(channel=fallback_channel, error="sender_refused")


def withheld_tally_key(
    reason: str, channel: str, alert_class: str | None, timestamp_ms: int
) -> str:
    """The tally of optional notices withheld for *reason* on one channel, class and month.

    *reason* is ``disabled`` (a customer preference) or ``capped`` (a spent
    monthly cap).
    """
    month = dt.datetime.fromtimestamp(
        max(0, int(timestamp_ms)) / 1000,
        tz=dt.UTC,
    ).strftime("%Y-%m")
    normalized = str(channel or "").strip().lower() or "unknown"
    return f"{reason}:{normalized}:{alert_class or 'unclassified'}:{month}"


def alert_policy_count_key(channel: str, timestamp_ms: int) -> str:
    month = dt.datetime.fromtimestamp(
        max(0, int(timestamp_ms)) / 1000,
        tz=dt.UTC,
    ).strftime("%Y-%m")
    normalized = str(channel or "").strip().lower() or "unknown"
    return f"external_alert_count:{normalized}:{month}"
