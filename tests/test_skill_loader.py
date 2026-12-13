# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

import asyncio
import base64
import importlib.metadata
import json
import logging
import secrets
import shutil
import sysconfig
import textwrap
import unicodedata
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from ori.network.event_bus import EventBus
from ori.network.events import OriEvent, SensorReading
from ori.skills._manifest import ACTION_ALLOWED_KEYS, TRIGGER_ALLOWED_KEYS
from ori.skills._provenance import _source_checkout
from ori.skills._registration import _CooldownTracker
from ori.skills.loader import (
    Skill,
    SkillLoader,
    SkillSelectionError,
    SkillValidationError,
    Trigger,
    first_party_skill_roots,
)
from ori.skills.sandbox import SkillAnchorError, SkillSecurityError
from ori.skills.signing import (
    canonical_skill_payload,
    verify_community_skill_signature,
)
from tests.package_layout import patch_skill_loader
from tests.skill_races import POINTS as RACE_POINTS
from tests.skill_races import swap_at as _swap_at

# ─── Fixtures ─────────────────────────────────────────────────────────────────


# A syntactically valid anchor for tests about a *skill's* faults. A stand-in
# that is not a well-formed anchor makes the deployment-level check answer
# first, and the test then proves nothing about the skill.
_A_WELL_FORMED_ANCHOR = base64.b64encode(
    Ed25519PrivateKey.from_private_bytes(secrets.token_bytes(32))
    .public_key()
    .public_bytes(Encoding.Raw, PublicFormat.Raw)
).decode("ascii")


def _first_party_loader(**kwargs) -> SkillLoader:
    """A loader that treats scratch skill directories as packaged skills.

    Most tests here exercise parsing, validation and handler registration, and
    write their fixtures to ``tmp_path``. Provenance is not what they are
    testing, but it is now decided positively: only skills shipped inside the
    package are first-party, and everything else must carry a verified
    signature. Rather than sign every fixture, these tests state plainly that
    the scratch directory stands in for the packaged one.

    Tests that *are* about provenance or signatures construct ``SkillLoader``
    directly and must keep doing so.
    """
    loader = SkillLoader(**kwargs)
    loader._is_core_bundled_skill = lambda skill_dir: True  # type: ignore[method-assign]
    return loader


def _write_skill_yaml(skill_dir: Path, content: str) -> None:
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "skill.yaml").write_text(textwrap.dedent(content))


def _write_skill_yaml_mapping(skill_dir: Path, content: dict) -> None:
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "skill.yaml").write_text(
        yaml.safe_dump(content, sort_keys=False),
        encoding="utf-8",
    )


def _minimal_yaml(
    name: str = "test-skill",
    action_tier: str = "A",
    bypass_llm: bool | None = None,
    safe_default: str | None = None,
) -> str:
    # 12 spaces keeps indentation correct after textwrap.dedent strips 8 spaces
    bypass_line = (
        f"\n            bypass_llm: {str(bypass_llm).lower()}"
        if bypass_llm is not None
        else ""
    )
    safe_line = (
        f"\n            safe_default_action: {safe_default}" if safe_default else ""
    )
    return f"""\
        name: {name}
        version: 0.1.0
        author: test
        signature: bundled
        sensors_required:
          - type: current_clamp
            protocol: i2c
        triggers:
          - name: over_threshold
            condition: "value > 5.0"
            cooldown_seconds: 10
            action_tier: {action_tier}{bypass_line}{safe_line}
        actions:
          available:
            - name: alert_whatsapp
              tier: A
          defaults:
            over_threshold: [alert_whatsapp]
    """


def _make_event(sensor_type: str = "current_clamp", value: float = 6.0) -> OriEvent:
    reading = SensorReading(
        sensor_id="load-current",
        sensor_type=sensor_type,
        value=value,
        unit="ampere",
        timestamp=1_000_000,
        quality=1.0,
    )
    return OriEvent.from_reading(reading, "dev-01")


def _community_skill_mapping(name: str = "community-skill") -> dict:
    return {
        "name": name,
        "version": "0.1.0",
        "author": "community-author",
        "sensors_required": [{"type": "current_clamp", "protocol": "i2c"}],
        "triggers": [
            {
                "name": "over_threshold",
                "condition": "value > 5.0",
                "cooldown_seconds": 10,
                "action_tier": "A",
            }
        ],
        "actions": {
            "available": [{"name": "alert_whatsapp", "tier": "A"}],
            "defaults": {"over_threshold": ["alert_whatsapp"]},
        },
    }


def _public_key_b64(private_key) -> str:  # type: ignore[no-untyped-def]
    """The base64 spelling of a key's public half, as an anchor is configured."""
    return base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=Encoding.Raw,  # type: ignore[union-attr]
            format=PublicFormat.Raw,  # type: ignore[union-attr]
        )
    ).decode("ascii")


def _sign_skill(raw_skill: dict, private_key: Ed25519PrivateKey) -> str:  # type: ignore
    payload = canonical_skill_payload(raw_skill)
    signature = private_key.sign(payload)
    return "ed25519:" + base64.b64encode(signature).decode("ascii")


# ─── Trigger dataclass ────────────────────────────────────────────────────────


class TestTrigger:
    def test_defaults(self):
        t = Trigger(name="t", condition="x > 1", action_tier="A")
        assert t.cooldown_seconds == 0
        assert t.escalate_to == "local_slm"
        assert t.bypass_llm is False
        assert t.approval_timeout_seconds == 300
        assert t.safe_default_action == "log_to_dashboard"

    def test_required_fields(self):
        t = Trigger(name="n", condition="c", action_tier="D")
        assert t.action_tier == "D"


# ─── Skill.get_default_actions ────────────────────────────────────────────────


class TestSkillGetDefaultActions:
    def _skill_with_defaults(self) -> Skill:
        return Skill(
            name="s",
            version="0.1.0",
            author="a",
            sensors_required=[{"type": "current_clamp", "protocol": "i2c"}],
            triggers=[Trigger(name="over_threshold", condition="x>1", action_tier="A")],
            actions={
                "defaults": {"over_threshold": ["alert_whatsapp", "log_to_dashboard"]}
            },
        )

    def test_returns_actions_for_matching_sensor(self):
        skill = self._skill_with_defaults()
        actions = skill.get_default_actions("current_clamp")
        assert actions == ["alert_whatsapp", "log_to_dashboard"]

    def test_returns_empty_for_unknown_sensor(self):
        skill = self._skill_with_defaults()
        assert skill.get_default_actions("voltage") == []

    def test_returns_empty_when_no_defaults_configured(self):
        skill = Skill(
            name="s",
            version="0.1.0",
            author="a",
            sensors_required=[{"type": "current_clamp"}],
            triggers=[Trigger(name="t", condition="x>1", action_tier="A")],
            actions={},
        )
        assert skill.get_default_actions("current_clamp") == []


# ─── _CooldownTracker ────────────────────────────────────────────────────────


class TestCooldownTracker:
    def test_first_call_always_allowed(self):
        tracker = _CooldownTracker()
        assert tracker.can_fire("t", cooldown_seconds=60) is True

    def test_fires_immediately_after_record(self):
        tracker = _CooldownTracker()
        tracker.record_fire("t")
        assert tracker.can_fire("t", cooldown_seconds=60) is False

    def test_fires_after_cooldown_expires(self):
        tracker = _CooldownTracker()
        tracker.record_fire("t")
        # Manually backdate the last_fired time
        tracker._last_fired["t"] -= 61
        assert tracker.can_fire("t", cooldown_seconds=60) is True

    def test_zero_cooldown_always_fires(self):
        tracker = _CooldownTracker()
        tracker.record_fire("t")
        assert tracker.can_fire("t", cooldown_seconds=0) is True

    def test_independent_triggers(self):
        tracker = _CooldownTracker()
        tracker.record_fire("trigger_a")
        assert tracker.can_fire("trigger_b", cooldown_seconds=60) is True


# ─── SkillLoader.load_one ─────────────────────────────────────────────────────


class TestLoadOne:
    def test_loads_valid_skill(self, tmp_path):
        skill_dir = tmp_path / "my-skill"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.name == "test-skill"
        assert skill.version == "0.1.0"
        assert len(skill.triggers) == 1
        assert skill.triggers[0].name == "over_threshold"

    @pytest.mark.parametrize(
        "yaml_content, message",
        [
            (
                """
                name: first-name
                name: second-name
                version: 0.1.0
                author: test
                signature: bundled
                triggers: []
                actions: {}
                """,
                "duplicate skill mapping key 'name'",
            ),
            (
                """
                name: invalid-key
                version: 0.1.0
                author: test
                signature: bundled
                triggers: []
                actions:
                  available:
                    - name: alert_whatsapp
                      tier: A
                  defaults:
                    1: [alert_whatsapp]
                """,
                "skill mapping keys must be strings",
            ),
            (
                """
                <<: [{x: A}, {x: C}]
                name: merged
                version: 0.1.0
                author: test
                signature: bundled
                triggers: []
                actions: {}
                """,
                "duplicate skill mapping key 'x'",
            ),
            (
                """
                <<: {x: A}
                <<: {y: C}
                name: merged
                version: 0.1.0
                author: test
                signature: bundled
                triggers: []
                actions: {}
                """,
                "duplicate skill mapping key '<<'",
            ),
            (
                "\n                limit: "
                + "7" * 4301
                + "\n                name: merged\n",
                "an integer may have at most 4300 digits",
            ),
        ],
    )
    def test_rejects_ambiguous_or_non_json_yaml_mappings(
        self,
        tmp_path,
        yaml_content,
        message,
    ):
        skill_dir = tmp_path / "invalid-mapping"
        _write_skill_yaml(skill_dir, yaml_content)

        with pytest.raises(yaml.constructor.ConstructorError, match=message):
            _first_party_loader().load_one(skill_dir)

    def test_trigger_action_tier_parsed(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml(action_tier="B"))
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.triggers[0].action_tier == "B"

    def test_trigger_reasoning_policy_parsed(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(
            skill_dir,
            """
            name: test-skill
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
                protocol: i2c
            triggers:
              - name: over_threshold
                condition: "value > 5.0"
                action_tier: B
                reasoning_policy: post_action
            actions:
              available:
                - name: coap_command
                  tier: B
                - name: alert_whatsapp
                  tier: A
              defaults:
                over_threshold: [coap_command, alert_whatsapp]
            """,
        )
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.triggers[0].reasoning_policy == "post_action"

    def test_trigger_requires_approval_parsed(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(
            skill_dir,
            """
            name: test-skill
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
                protocol: i2c
            triggers:
              - name: over_threshold
                condition: "value > 5.0"
                action_tier: B
                requires_approval: true
            actions:
              available:
                - name: coap_command
                  tier: B
              defaults:
                over_threshold: [coap_command]
            """,
        )
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.triggers[0].requires_approval is True

    def test_rejects_cloud_escalation_tier(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(
            skill_dir,
            """
            name: test-skill
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
                protocol: i2c
            triggers:
              - name: over_threshold
                condition: "value > 5.0"
                action_tier: A
                escalate_to: cloud
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                over_threshold: [alert_whatsapp]
            """,
        )
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="use escalate_to: gateway"):
            loader.load_one(skill_dir)

    def test_tier_d_forces_bypass_llm_true(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml(action_tier="D"))
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.triggers[0].bypass_llm is True

    def test_tier_d_bypass_llm_already_true_is_fine(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml(action_tier="D", bypass_llm=True))
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.triggers[0].bypass_llm is True

    def test_sensors_required_parsed(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.sensors_required == [{"type": "current_clamp", "protocol": "i2c"}]

    def test_actions_defaults_parsed(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.actions["defaults"]["over_threshold"] == ["alert_whatsapp"]

    def test_hooks_none_when_no_hooks_file(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.hooks is None

    def test_hooks_loaded_when_present(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        (skill_dir / "hooks.py").write_text("LOADED = True\n")
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.hooks is not None
        assert skill.hooks.LOADED is True

    def test_hooks_none_when_hooks_has_syntax_error(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        (skill_dir / "hooks.py").write_text("def bad(:\n")
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)  # must not raise
        assert skill.hooks is None

    def test_raises_file_not_found_when_no_yaml(self, tmp_path):
        skill_dir = tmp_path / "empty"
        skill_dir.mkdir()
        loader = _first_party_loader()
        with pytest.raises(FileNotFoundError):
            loader.load_one(skill_dir)

    def test_loads_valid_signed_community_skill(self, tmp_path, monkeypatch):
        skill_dir = tmp_path / "community-valid"
        raw = _community_skill_mapping()
        private_key = Ed25519PrivateKey.generate()
        public_key_b64 = base64.b64encode(
            private_key.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        ).decode("ascii")
        raw["signature"] = _sign_skill(raw, private_key)
        _write_skill_yaml_mapping(skill_dir, raw)

        patch_skill_loader(
            monkeypatch,
            "HUB_ROOT_PUBLIC_KEY_B64",
            public_key_b64,
        )
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            skill = loader.load_one(skill_dir)
        assert skill.name == raw["name"]

    def test_rejects_tampered_community_skill(self, tmp_path, monkeypatch):
        skill_dir = tmp_path / "community-tampered"
        raw = _community_skill_mapping()
        private_key = Ed25519PrivateKey.generate()
        public_key_b64 = base64.b64encode(
            private_key.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        ).decode("ascii")
        raw["signature"] = _sign_skill(raw, private_key)
        raw["version"] = "0.2.0"  # tamper after signature
        _write_skill_yaml_mapping(skill_dir, raw)

        patch_skill_loader(
            monkeypatch,
            "HUB_ROOT_PUBLIC_KEY_B64",
            public_key_b64,
        )
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(
                SkillSecurityError,
                match="signature verification failed",
            ):
                loader.load_one(skill_dir)

    def test_rejects_missing_community_signature(self, tmp_path, monkeypatch):
        skill_dir = tmp_path / "community-missing-signature"
        raw = _community_skill_mapping()
        _write_skill_yaml_mapping(skill_dir, raw)
        patch_skill_loader(
            monkeypatch,
            "HUB_ROOT_PUBLIC_KEY_B64",
            _A_WELL_FORMED_ANCHOR,
        )
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(
                SkillSecurityError,
                match="missing required 'signature' field",
            ):
                loader.load_one(skill_dir)

    def test_rejects_invalid_signature_scheme(self, tmp_path, monkeypatch):
        skill_dir = tmp_path / "community-invalid-scheme"
        raw = _community_skill_mapping()
        raw["signature"] = "rsa:abc"
        _write_skill_yaml_mapping(skill_dir, raw)
        patch_skill_loader(
            monkeypatch,
            "HUB_ROOT_PUBLIC_KEY_B64",
            _A_WELL_FORMED_ANCHOR,
        )
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(
                SkillSecurityError,
                match="unsupported signature scheme",
            ):
                loader.load_one(skill_dir)

    def test_rejects_bundled_signature_sentinel_for_community_skill(
        self, tmp_path, monkeypatch
    ):
        skill_dir = tmp_path / "community-bundled-sentinel"
        raw = _community_skill_mapping()
        raw["signature"] = "bundled"
        _write_skill_yaml_mapping(skill_dir, raw)
        patch_skill_loader(
            monkeypatch,
            "HUB_ROOT_PUBLIC_KEY_B64",
            _A_WELL_FORMED_ANCHOR,
        )
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(
                SkillSecurityError,
                match="bundled signature sentinel but does not ship with the runtime",
            ):
                loader.load_one(skill_dir)

    def test_loads_signed_community_skill_with_env_trust_anchor(
        self, tmp_path, monkeypatch
    ):
        skill_dir = tmp_path / "community-valid-env-anchor"
        raw = _community_skill_mapping()
        private_key = Ed25519PrivateKey.generate()
        public_key_b64 = base64.b64encode(
            private_key.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        ).decode("ascii")
        raw["signature"] = _sign_skill(raw, private_key)
        _write_skill_yaml_mapping(skill_dir, raw)

        patch_skill_loader(
            monkeypatch,
            "HUB_ROOT_PUBLIC_KEY_B64",
            "PENDING_REPLACE_AT_HUB_LAUNCH",
        )
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", public_key_b64)

        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            skill = loader.load_one(skill_dir)
        assert skill.name == raw["name"]

    def test_constructor_trust_anchor_overrides_env(self, tmp_path, monkeypatch):
        skill_dir = tmp_path / "community-valid-ctor-anchor"
        raw = _community_skill_mapping()
        signing_key = Ed25519PrivateKey.generate()
        signing_public_key_b64 = base64.b64encode(
            signing_key.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        ).decode("ascii")
        raw["signature"] = _sign_skill(raw, signing_key)
        _write_skill_yaml_mapping(skill_dir, raw)

        wrong_key = Ed25519PrivateKey.generate()
        wrong_public_key_b64 = base64.b64encode(
            wrong_key.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        ).decode("ascii")
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", wrong_public_key_b64)

        loader = SkillLoader(
            community_trust_anchor_public_key_b64=signing_public_key_b64
        )
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            skill = loader.load_one(skill_dir)
        assert skill.name == raw["name"]

    def test_a_published_hub_anchor_refuses_a_community_skill(
        self, tmp_path, monkeypatch
    ):
        """A key whose private seed ships here authenticates nobody.

        Driven through `load_one` rather than the helper, because the anchor is
        only authority at the point a skill is admitted on the strength of it.
        """
        import base64 as _b64

        from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

        # Signed BY the published seed, so without the guard this skill verifies
        # and loads. A test that signs with a fresh key is refused either way and
        # only measures which message appears.
        published_key = Ed25519PrivateKey.from_private_bytes(  # type: ignore[union-attr]
            bytes(range(32))
        )
        published = _public_key_b64(published_key)
        assert _b64.b64decode(published) in PUBLISHED_TEST_KEYS

        skill_dir = tmp_path / "community-published-anchor"
        raw = _community_skill_mapping()
        raw["signature"] = _sign_skill(raw, published_key)
        _write_skill_yaml_mapping(skill_dir, raw)

        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", published)

        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(SkillSecurityError) as refusal:
                loader.load_one(skill_dir)
        assert "private seed is published" in str(refusal.value)
        assert "ORI_HUB_ROOT_PUBLIC_KEY_B64" in str(refusal.value)

    def test_a_published_key_is_refused_from_the_constructor_too(
        self, tmp_path, monkeypatch
    ):
        """The constructor override outranks the environment, so it is not exempt."""
        published_key = Ed25519PrivateKey.from_private_bytes(  # type: ignore[union-attr]
            bytes(range(32))
        )
        published = _public_key_b64(published_key)

        skill_dir = tmp_path / "community-published-ctor"
        raw = _community_skill_mapping()
        raw["signature"] = _sign_skill(raw, published_key)
        _write_skill_yaml_mapping(skill_dir, raw)

        monkeypatch.delenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", raising=False)

        loader = SkillLoader(community_trust_anchor_public_key_b64=published)
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(SkillSecurityError) as refusal:
                loader.load_one(skill_dir)
        assert "private seed is published" in str(refusal.value)
        assert "given to SkillLoader" in str(refusal.value)

    def test_a_malformed_hub_anchor_is_the_deployments_fault(
        self, tmp_path, monkeypatch
    ):
        """One fault, one message, and it names where the anchor came from.

        An anchor that decodes to nothing refuses every community skill on the
        device, so it is answered where that can be said once rather than per
        skill in a vocabulary no report reads.
        """
        skill_dir = tmp_path / "community-malformed-anchor"
        raw = _community_skill_mapping()
        raw["signature"] = _sign_skill(
            raw,
            Ed25519PrivateKey.generate(),  # type: ignore[union-attr]
        )
        _write_skill_yaml_mapping(skill_dir, raw)

        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", "not-base64!!")

        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=False):
            with pytest.raises(SkillAnchorError) as refusal:
                loader.load_one(skill_dir)
        assert "private seed is published" not in str(refusal.value)
        assert str(refusal.value) == ("ORI_HUB_ROOT_PUBLIC_KEY_B64 is not valid base64")

    def test_bundled_unsigned_skill_still_loads(self, tmp_path):
        skill_dir = tmp_path / "bundled-unsigned"
        _write_skill_yaml(skill_dir, _minimal_yaml(name="bundled-unsigned"))
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=True):
            skill = loader.load_one(skill_dir)
        assert skill.name == "bundled-unsigned"

    def test_require_signed_allows_core_bundled_sentinel(self, tmp_path):
        skill_dir = tmp_path / "core-bundled"
        _write_skill_yaml(skill_dir, _minimal_yaml(name="core-bundled"))
        loader = SkillLoader(require_signed=True)
        with (
            patch.object(loader, "_is_core_bundled_skill", return_value=True),
        ):
            skill = loader.load_one(skill_dir)
        assert skill.name == "core-bundled"

    @pytest.mark.parametrize("require_signed", [True, False])
    def test_non_core_sentinel_rejected_regardless_of_require_signed(
        self, tmp_path, require_signed
    ):
        """An unsigned local skill is refused whether or not signing is required.

        ``require_signed: false`` used to exempt any skill outside
        ``~/.ori/skills`` from verification entirely — which included the
        operator-managed skills directory beside ori.yaml. Verification no
        longer depends on that setting for skills that do not ship with the
        runtime; the setting governs how strict first-party packaging is, not
        whether untrusted content is checked at all.
        """
        skill_dir = tmp_path / "local-unsigned"
        _write_skill_yaml(skill_dir, _minimal_yaml(name="local-unsigned"))
        loader = SkillLoader(require_signed=require_signed)
        with (
            patch.object(loader, "_is_core_bundled_skill", return_value=False),
            pytest.raises(
                SkillSecurityError,
                match="does not ship with the runtime",
            ),
        ):
            loader.load_one(skill_dir)

    def test_bundled_skill_rejects_unknown_signature_sentinel(self, tmp_path):
        skill_dir = tmp_path / "bundled-bad-signature"
        raw = _minimal_yaml(name="bundled-bad-signature").replace(
            "signature: bundled", "signature: pending"
        )
        _write_skill_yaml(skill_dir, raw)
        loader = _first_party_loader()
        with patch.object(loader, "_is_core_bundled_skill", return_value=True):
            with pytest.raises(
                SkillValidationError,
                match="bundled skill signature must be either",
            ):
                loader.load_one(skill_dir)


# ─── SkillLoader validation ───────────────────────────────────────────────────


class TestValidation:
    def test_history_placeholders_above_limit_raise(self, tmp_path):
        placeholders = " ".join(
            [f"{{history.last_n('load-current', {i})}}" for i in range(1, 18)]
        )
        yaml_content = f"""\
            name: too-many-history-placeholders
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: A
            prompts:
              over_threshold: "{placeholders}"
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                over_threshold: [alert_whatsapp]
        """
        skill_dir = tmp_path / "too-many-history-placeholders"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError,
            match="contains 17 history placeholders; maximum allowed is 16",
        ):
            loader.load_one(skill_dir)

    def test_history_placeholders_at_limit_loads(self, tmp_path):
        placeholders = " ".join(
            [f"{{history.last_n('load-current', {i})}}" for i in range(1, 17)]
        )
        yaml_content = f"""\
            name: max-history-placeholders
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: A
            prompts:
              over_threshold: "{placeholders}"
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                over_threshold: [alert_whatsapp]
        """
        skill_dir = tmp_path / "max-history-placeholders"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.name == "max-history-placeholders"

    def test_missing_action_tier_raises(self, tmp_path):
        yaml_content = """\
            name: bad-skill
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: no_tier
                condition: "value > 5"
                cooldown_seconds: 0
        """
        skill_dir = tmp_path / "bad"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError, match="missing required field 'action_tier'"
        ):
            loader.load_one(skill_dir)

    def test_invalid_action_tier_raises(self, tmp_path):
        yaml_content = """\
            name: bad-skill
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: bad_tier
                condition: "value > 5"
                action_tier: Z
        """
        skill_dir = tmp_path / "bad"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="invalid action_tier"):
            loader.load_one(skill_dir)

    def test_bypass_llm_without_tier_d_raises(self, tmp_path):
        skill_dir = tmp_path / "bad"
        _write_skill_yaml(skill_dir, _minimal_yaml(action_tier="A", bypass_llm=True))
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError, match="bypass_llm is reserved for Tier D"
        ):
            loader.load_one(skill_dir)

    def test_post_action_without_tier_b_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-post-action"
        _write_skill_yaml(
            skill_dir,
            """
            name: bad-post-action
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: A
                reasoning_policy: post_action
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                over_threshold: [alert_whatsapp]
            """,
        )
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="post_action is reserved"):
            loader.load_one(skill_dir)

    def test_invalid_reasoning_policy_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-reasoning-policy"
        _write_skill_yaml(
            skill_dir,
            """
            name: bad-reasoning-policy
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: B
                reasoning_policy: wait_for_reasoning
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                over_threshold: [alert_whatsapp]
            """,
        )
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="invalid reasoning_policy"):
            loader.load_one(skill_dir)

    def test_physical_tier_b_without_explicit_policy_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-tier-b"
        _write_skill_yaml(
            skill_dir,
            """
            name: bad-tier-b
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: B
            actions:
              available:
                - name: coap_command
                  tier: B
              defaults:
                over_threshold: [coap_command]
            """,
        )
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError,
            match="declares neither requires_approval=true nor reasoning_policy=post_action",
        ):
            loader.load_one(skill_dir)

    def test_post_action_tier_b_without_tier_a_notification_raises(self, tmp_path):
        skill_dir = tmp_path / "bad-post-action-notification"
        _write_skill_yaml(
            skill_dir,
            """
            name: bad-post-action-notification
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: B
                reasoning_policy: post_action
            actions:
              available:
                - name: coap_command
                  tier: B
              defaults:
                over_threshold: [coap_command]
            """,
        )
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError,
            match="no Tier A default action for post-action operator notification",
        ):
            loader.load_one(skill_dir)

    @staticmethod
    def _tier_b_policy_skill(
        skill_dir: Path, trigger_fields: dict, available: list | None = None
    ) -> None:
        trigger = {
            "name": "over_threshold",
            "condition": "value > 5",
            "action_tier": "B",
            **trigger_fields,
        }
        _write_skill_yaml_mapping(
            skill_dir,
            {
                "name": "tier-b-policy",
                "version": "0.1.0",
                "author": "test",
                "signature": "bundled",
                "sensors_required": [{"type": "current_clamp"}],
                "triggers": [trigger],
                "actions": {
                    "available": available
                    or [
                        {"name": "coap_command", "tier": "B"},
                        {"name": "alert_whatsapp", "tier": "A"},
                    ],
                    "defaults": {"over_threshold": ["coap_command", "alert_whatsapp"]},
                },
            },
        )

    def test_requires_approval_with_post_action_is_refused(self, tmp_path):
        skill_dir = tmp_path / "both"
        self._tier_b_policy_skill(
            skill_dir,
            {"requires_approval": True, "reasoning_policy": "post_action"},
        )
        with pytest.raises(
            SkillValidationError,
            match="declares both requires_approval=true and reasoning_policy=post_action",
        ):
            _first_party_loader().load_one(skill_dir)

    def test_requires_approval_with_post_action_refused_without_physical_default(
        self, tmp_path
    ):
        skill_dir = tmp_path / "both-informational"
        _write_skill_yaml_mapping(
            skill_dir,
            {
                "name": "tier-b-informational",
                "version": "0.1.0",
                "author": "test",
                "signature": "bundled",
                "sensors_required": [{"type": "current_clamp"}],
                "triggers": [
                    {
                        "name": "over_threshold",
                        "condition": "value > 5",
                        "action_tier": "B",
                        "requires_approval": True,
                        "reasoning_policy": "post_action",
                    }
                ],
                "actions": {
                    "available": [{"name": "alert_whatsapp", "tier": "A"}],
                    "defaults": {"over_threshold": ["alert_whatsapp"]},
                },
            },
        )
        with pytest.raises(SkillValidationError, match="declares both"):
            _first_party_loader().load_one(skill_dir)

    @pytest.mark.parametrize(
        "trigger_fields",
        [
            {"requires_approval": True},
            {"reasoning_policy": "post_action"},
            {"requires_approval": False, "reasoning_policy": "post_action"},
        ],
        ids=repr,
    )
    def test_either_policy_alone_loads(self, tmp_path, trigger_fields):
        skill_dir = tmp_path / "one"
        self._tier_b_policy_skill(skill_dir, trigger_fields)
        skill = _first_party_loader().load_one(skill_dir)
        trigger = skill.triggers[0]
        assert not (
            trigger.requires_approval and trigger.reasoning_policy == "post_action"
        )

    @pytest.mark.parametrize(
        "value",
        [
            "true",
            "false",
            "True",
            "yes",
            "no",
            "0",
            "off",
            "",
            1,
            0,
            1.0,
            None,
            [True],
            {"on": True},
        ],
        ids=repr,
    )
    @pytest.mark.parametrize("with_post_action", [False, True])
    def test_non_boolean_requires_approval_is_refused(
        self, tmp_path, value, with_post_action
    ):
        skill_dir = tmp_path / "non-boolean"
        fields: dict = {"requires_approval": value}
        if with_post_action:
            fields["reasoning_policy"] = "post_action"
        self._tier_b_policy_skill(skill_dir, fields)
        with pytest.raises(SkillValidationError) as excinfo:
            _first_party_loader().load_one(skill_dir)
        message = str(excinfo.value)
        assert f"requires_approval={value!r}" in message
        assert type(value).__name__ in message
        assert "YAML boolean" in message
        assert "declares both" not in message

    @pytest.mark.parametrize("value", ["yes", "no", "on", "off"])
    def test_quoted_yaml_boolean_word_is_refused(self, tmp_path, value):
        skill_dir = tmp_path / "quoted"
        _write_skill_yaml(
            skill_dir,
            f"""
            name: quoted
            version: 0.1.0
            author: test
            signature: bundled
            sensors_required:
              - type: current_clamp
            triggers:
              - name: over_threshold
                condition: "value > 5"
                action_tier: B
                requires_approval: "{value}"
            actions:
              available:
                - name: coap_command
                  tier: B
              defaults:
                over_threshold: [coap_command]
            """,
        )
        with pytest.raises(SkillValidationError, match="must be a YAML boolean"):
            _first_party_loader().load_one(skill_dir)

    @pytest.mark.parametrize("value", [True, False, "true", None])
    @pytest.mark.parametrize("tier", ["A", "B"])
    def test_requires_approval_on_action_entry_is_refused(self, tmp_path, value, tier):
        skill_dir = tmp_path / "per-action"
        action = "alert_whatsapp" if tier == "A" else "coap_command"
        self._tier_b_policy_skill(
            skill_dir,
            {"reasoning_policy": "post_action"},
            available=[
                {"name": "coap_command", "tier": "B"},
                {"name": "alert_whatsapp", "tier": "A"},
            ],
        )
        manifest = yaml.safe_load((skill_dir / "skill.yaml").read_text())
        for entry in manifest["actions"]["available"]:
            if entry["name"] == action:
                entry["requires_approval"] = value
        _write_skill_yaml_mapping(skill_dir, manifest)
        with pytest.raises(SkillValidationError) as excinfo:
            _first_party_loader().load_one(skill_dir)
        message = str(excinfo.value)
        assert repr(action) in message
        assert "actions.available" in message
        assert "on the trigger" in message

    def test_padded_post_action_with_requires_approval_is_refused(self, tmp_path):
        skill_dir = tmp_path / "padded"
        self._tier_b_policy_skill(
            skill_dir,
            {"requires_approval": True, "reasoning_policy": "  post_action "},
        )
        with pytest.raises(SkillValidationError, match="declares both"):
            _first_party_loader().load_one(skill_dir)

    def test_mixed_case_post_action_with_requires_approval_is_refused(self, tmp_path):
        skill_dir = tmp_path / "mixed-case"
        self._tier_b_policy_skill(
            skill_dir,
            {"requires_approval": True, "reasoning_policy": "Post_Action"},
        )
        with pytest.raises(SkillValidationError, match="invalid reasoning_policy"):
            _first_party_loader().load_one(skill_dir)

    def test_tier_c_without_safe_default_raises(self, tmp_path):
        yaml_content = """\
            name: c-skill
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: hard_physical
                condition: "value > 10"
                action_tier: C
                safe_default_action: ""
        """
        skill_dir = tmp_path / "c"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="safe_default_action"):
            loader.load_one(skill_dir)

    def test_tier_c_with_safe_default_is_valid(self, tmp_path):
        skill_dir = tmp_path / "c"
        _write_skill_yaml(
            skill_dir, _minimal_yaml(action_tier="C", safe_default="log_to_dashboard")
        )
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        assert skill.triggers[0].action_tier == "C"
        assert skill.triggers[0].safe_default_action == "log_to_dashboard"

    def test_missing_name_raises(self, tmp_path):
        yaml_content = """\
            version: 0.1.0
            author: test
            triggers:
              - name: t1
                condition: "value > 5"
                action_tier: A
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                t1: [alert_whatsapp]
        """
        skill_dir = tmp_path / "bad-meta"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="missing required field 'name'"):
            loader.load_one(skill_dir)

    def test_empty_trigger_name_raises(self, tmp_path):
        yaml_content = """\
            name: bad-trigger
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: "   "
                condition: "value > 5"
                action_tier: A
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                bad_trigger: [alert_whatsapp]
        """
        skill_dir = tmp_path / "bad-trigger"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="missing/empty name"):
            loader.load_one(skill_dir)

    def test_trigger_name_with_space_raises(self, tmp_path):
        yaml_content = """\
            name: bad-trigger
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: "bad trigger"
                condition: "value > 5"
                action_tier: A
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                bad trigger: [alert_whatsapp]
        """
        skill_dir = tmp_path / "bad-trigger-space"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="invalid name format"):
            loader.load_one(skill_dir)

    def test_duplicate_trigger_names_raise(self, tmp_path):
        yaml_content = """\
            name: dup-trigger
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: overcurrent
                condition: "value > 5"
                action_tier: A
              - name: overcurrent
                condition: "value > 10"
                action_tier: C
                safe_default_action: log_to_dashboard
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
                - name: log_to_dashboard
                  tier: A
              defaults:
                overcurrent: [alert_whatsapp]
        """
        skill_dir = tmp_path / "dup-trigger"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="duplicate trigger name"):
            loader.load_one(skill_dir)

    def test_empty_triggers_raises(self, tmp_path):
        yaml_content = """\
            name: bad
            version: 0.1.0
            author: test
            triggers: []
            actions: {}
        """
        skill_dir = tmp_path / "bad-meta"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError, match="triggers must be a non-empty list"
        ):
            loader.load_one(skill_dir)

    def test_missing_defaults_mapping_for_trigger_raises(self, tmp_path):
        yaml_content = """\
            name: bad-defaults
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: t1
                condition: "value > 5"
                action_tier: A
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults: {}
        """
        skill_dir = tmp_path / "bad-defaults"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(
            SkillValidationError, match="missing actions.defaults mapping"
        ):
            loader.load_one(skill_dir)

    def test_extra_defaults_key_without_trigger_raises(self, tmp_path):
        yaml_content = """\
            name: bad-defaults
            version: 0.1.0
            author: test
            sensors_required:
              - type: current_clamp
            triggers:
              - name: t1
                condition: "value > 5"
                action_tier: A
            actions:
              available:
                - name: alert_whatsapp
                  tier: A
              defaults:
                t1: [alert_whatsapp]
                t2: [alert_whatsapp]
        """
        skill_dir = tmp_path / "bad-defaults"
        _write_skill_yaml(skill_dir, yaml_content)
        loader = _first_party_loader()
        with pytest.raises(SkillValidationError, match="unknown trigger"):
            loader.load_one(skill_dir)


# ─── SkillLoader.load_all ────────────────────────────────────────────────────


class TestLoadAll:
    def test_loads_multiple_skills(self, tmp_path):
        _write_skill_yaml(tmp_path / "skill-a", _minimal_yaml(name="skill-a"))
        _write_skill_yaml(tmp_path / "skill-b", _minimal_yaml(name="skill-b"))
        loader = _first_party_loader()
        skills = loader.load_all(str(tmp_path))
        assert len(skills) == 2
        names = {s.name for s in skills}
        assert names == {"skill-a", "skill-b"}

    def test_skips_directories_without_skill_yaml(self, tmp_path):
        _write_skill_yaml(tmp_path / "good-skill", _minimal_yaml())
        (tmp_path / "no-yaml-here").mkdir()
        loader = _first_party_loader()
        skills = loader.load_all(str(tmp_path))
        assert len(skills) == 1

    def test_bad_skill_skipped_does_not_abort(self, tmp_path):
        _write_skill_yaml(tmp_path / "good-skill", _minimal_yaml())
        # Skill with missing action_tier — will fail validation
        bad_yaml = """\
            name: bad
            version: 0.1.0
            author: x
            triggers:
              - name: t
                condition: "x > 1"
        """
        _write_skill_yaml(tmp_path / "bad-skill", bad_yaml)
        loader = _first_party_loader()
        skills = loader.load_all(str(tmp_path))
        assert len(skills) == 1
        assert skills[0].name == "test-skill"

    def test_returns_empty_for_nonexistent_dir(self, tmp_path):
        loader = _first_party_loader()
        skills = loader.load_all(str(tmp_path / "does-not-exist"))
        assert skills == []

    def test_returns_empty_when_no_skills_present(self, tmp_path):
        (tmp_path / "readme.txt").write_text("nothing here")
        loader = _first_party_loader()
        skills = loader.load_all(str(tmp_path))
        assert skills == []

    def test_template_directory_is_skipped(self, tmp_path):
        _write_skill_yaml(tmp_path / "template", _minimal_yaml(name="template"))
        _write_skill_yaml(tmp_path / "real-skill", _minimal_yaml(name="real-skill"))
        loader = _first_party_loader()
        skills = loader.load_all(str(tmp_path))
        names = {s.name for s in skills}
        assert "real-skill" in names
        assert "template" not in names

    def test_security_failed_skill_is_skipped(self, tmp_path):
        _write_skill_yaml(tmp_path / "good-skill", _minimal_yaml(name="good-skill"))
        _write_skill_yaml(
            tmp_path / "bad-community-skill",
            _minimal_yaml(name="bad-community-skill"),
        )
        loader = _first_party_loader()
        original_load_one = loader.load_one

        def _fake_load_one(path):
            if Path(path).name == "bad-community-skill":
                raise SkillSecurityError("signature verification failed")
            return original_load_one(path)

        with patch.object(loader, "load_one", side_effect=_fake_load_one):
            skills = loader.load_all(str(tmp_path))

        assert len(skills) == 1
        assert skills[0].name == "good-skill"


@pytest.mark.parametrize(
    "example",
    sorted(Path(__file__).resolve().parents[1].glob("ori*.yaml*example")),
    ids=lambda path: path.name,
)
def test_every_example_configuration_names_skills_that_resolve(
    example: Path, tmp_path: Path
) -> None:
    entries = yaml.safe_load(example.read_text(encoding="utf-8")).get("skills") or []
    selection = [(entry["name"], str(entry.get("version") or "")) for entry in entries]
    assert selection, f"{example.name} names no skill"
    skills = SkillLoader().load_selected(selection, str(tmp_path))
    assert [skill.name for skill in skills] == [name for name, _ in selection]


def _layout(
    tmp_path: Path, monkeypatch, *, pyproject: str | None, site: str = "site-packages"
) -> Path:
    """A package directory with a planted ``skills`` beside it, nothing installed.

    The installed-data root points at an empty scratch directory too, so a
    wheel installed in the interpreter running the suite contributes nothing.
    """
    parent = tmp_path / unicodedata.normalize("NFC", site)
    data_root = tmp_path / "data"
    data_root.mkdir()
    real_get_path = sysconfig.get_path
    monkeypatch.setattr(
        sysconfig,
        "get_path",
        lambda name, *args, **kwargs: (
            str(data_root) if name == "data" else real_get_path(name, *args, **kwargs)
        ),
    )
    packaged = Path(__file__).resolve().parents[1] / "skills"
    shutil.copytree(
        packaged / "energy-anomaly-detector",
        parent / "skills" / "energy-anomaly-detector",
    )
    if pyproject is not None:
        (parent / "pyproject.toml").write_text(pyproject)
    module = parent / "ori" / "skills" / "loader.py"
    module.parent.mkdir(parents=True)
    (parent / "ori" / "__init__.py").write_text("")
    module.write_text("")
    monkeypatch.setattr("ori.skills._provenance.__file__", str(module))
    monkeypatch.setattr(importlib.metadata, "distributions", lambda **_: [])
    _source_checkout.cache_clear()
    return parent


class _Dist:
    """An installed ``ori-runtime`` as importlib.metadata describes one."""

    def __init__(self, site: Path, *, record: list[str], direct_url: str | None):
        self._site = site
        self._record = record
        self._direct_url = direct_url

    @property
    def files(self) -> list[Any]:
        return [importlib.metadata.PackagePath(entry) for entry in self._record]

    def locate_file(self, entry: Any) -> Path:
        return self._site / str(entry)

    def read_text(self, name: str) -> str | None:
        if name == "RECORD":
            return "\n".join(self._record) if self._record else None
        if name == "direct_url.json":
            return self._direct_url
        return None


@pytest.mark.parametrize(
    "pyproject",
    [None, "", '[project]\nname = "someone-else"\n', "not toml ["],
)
def test_nothing_beside_a_package_without_its_declaration_is_first_party(
    tmp_path: Path, monkeypatch, pyproject: str | None
) -> None:
    parent = _layout(tmp_path, monkeypatch, pyproject=pyproject)
    assert (parent / "skills").resolve() not in first_party_skill_roots()
    with pytest.raises(SkillSelectionError, match="is neither"):
        SkillLoader(require_signed=True).load_selected(
            [("energy-anomaly-detector", "")], str(tmp_path / "absent")
        )
    # Named from skills_dir it is community content: unsigned, so not admitted.
    loader = SkillLoader(require_signed=True)
    assert (
        loader.load_selected([("energy-anomaly-detector", "")], str(parent / "skills"))
        == []
    )
    assert loader.community_admission().refused_skills == 1


def _folds_names(directory: Path) -> bool:
    """Whether *directory*'s filesystem finds a file under another case."""
    probe = directory / "Case-Probe"
    probe.write_text("")
    try:
        return (directory / "case-probe").exists()
    finally:
        probe.unlink()


_SPELLINGS = ["relative", "absolute", "parent-relative"]
_ALIASES = ["upper-basename", "upper-parent", "nfd-parent"]


@pytest.mark.parametrize("spelling", _SPELLINGS + _ALIASES)
@pytest.mark.parametrize("editable_first", [False, True])
def test_a_wheel_installation_has_no_checkout_whatever_sits_beside_it(
    tmp_path: Path, monkeypatch, spelling: str, editable_first: bool
) -> None:
    """RECORD names a file however it likes; the file is what decides.

    The aliases name the module only on a case- and normalisation-insensitive
    filesystem, as macOS's is; elsewhere they name nothing, and are skipped.
    """
    parent = _layout(
        tmp_path,
        monkeypatch,
        pyproject='[project]\nname = "ori-runtime"\n',
        site="site-packagés",
    )
    if spelling in _ALIASES and not _folds_names(parent):
        pytest.skip("this filesystem tells names apart by case and normalisation")
    absolute = (parent / "ori" / "skills" / "loader.py").resolve()
    entry = {
        "relative": "ori/skills/loader.py",
        "absolute": str(absolute),
        "parent-relative": f"../{parent.name}/ori/skills/loader.py",
        "upper-basename": "ori/skills/LOADER.PY",
        "upper-parent": "ori/SKILLS/loader.py",
        "nfd-parent": unicodedata.normalize("NFD", str(absolute)),
    }[spelling]
    assert spelling != "nfd-parent" or entry != str(absolute)
    wheel = _Dist(parent, record=["ori/__init__.py", entry], direct_url=None)
    editable = _Dist(
        tmp_path / "venv",
        record=["__editable__.ori_runtime.pth"],
        direct_url=json.dumps(
            {"url": parent.resolve().as_uri(), "dir_info": {"editable": True}}
        ),
    )
    found = [editable, wheel] if editable_first else [wheel, editable]
    monkeypatch.setattr(importlib.metadata, "distributions", lambda **_: found)
    assert (parent / "skills").resolve() not in first_party_skill_roots()
    with pytest.raises(SkillSelectionError, match="is neither"):
        SkillLoader(require_signed=True).load_selected(
            [("energy-anomaly-detector", "")], str(tmp_path / "absent")
        )


def test_an_editable_record_with_a_repeated_member_names_no_checkout(
    tmp_path: Path, monkeypatch
) -> None:
    parent = _layout(tmp_path, monkeypatch, pyproject=None)
    here = parent.resolve().as_uri()
    elsewhere = (tmp_path / "elsewhere").resolve().as_uri()
    repeated = (
        f'{{"url": "{elsewhere}", "url": "{here}", "dir_info": {{"editable": true}}}}'
    )
    editable = _Dist(
        tmp_path / "venv", record=["__editable__.ori_runtime.pth"], direct_url=repeated
    )
    monkeypatch.setattr(importlib.metadata, "distributions", lambda **_: [editable])
    assert (parent / "skills").resolve() not in first_party_skill_roots()


@pytest.mark.parametrize(
    ("pyproject", "editable_at", "trusted"),
    [
        ('[project]\nname = "ori-runtime"\n', None, True),
        (None, "site-packages", True),
        (None, "elsewhere", False),
    ],
)
def test_a_checkout_declares_itself_or_is_installed_editable(
    tmp_path: Path,
    monkeypatch,
    pyproject: str | None,
    editable_at: str | None,
    trusted: bool,
) -> None:
    parent = _layout(tmp_path, monkeypatch, pyproject=pyproject)
    if editable_at is not None:
        url = (tmp_path / editable_at).resolve().as_uri()
        editable = _Dist(
            tmp_path / "venv",
            record=["__editable__.ori_runtime.pth"],
            direct_url=json.dumps({"url": url, "dir_info": {"editable": True}}),
        )
        monkeypatch.setattr(importlib.metadata, "distributions", lambda **_: [editable])
    roots = first_party_skill_roots()
    assert ((parent / "skills").resolve() in roots) is trusted


class TestLoadSelected:
    """``skills:`` names what runs, wherever the runtime is installed."""

    def test_a_packaged_skill_loads_from_an_empty_deployment_directory(self, tmp_path):
        skills = SkillLoader().load_selected([("pc-system-health", "")], str(tmp_path))
        assert [skill.name for skill in skills] == ["pc-system-health"]
        assert skills[0].first_party

    def test_a_packaged_skill_loads_with_no_deployment_directory(self, tmp_path):
        skills = SkillLoader().load_selected(
            [("pc-system-health", "")], str(tmp_path / "absent")
        )
        assert [skill.name for skill in skills] == ["pc-system-health"]

    def test_only_listed_deployment_skills_load(self, tmp_path):
        _write_skill_yaml(tmp_path / "skill-a", _minimal_yaml(name="skill-a"))
        _write_skill_yaml(tmp_path / "skill-b", _minimal_yaml(name="skill-b"))
        skills = _first_party_loader().load_selected([("skill-a", "")], str(tmp_path))
        assert [skill.name for skill in skills] == ["skill-a"]

    def test_an_empty_list_loads_nothing(self, tmp_path):
        _write_skill_yaml(tmp_path / "skill-a", _minimal_yaml(name="skill-a"))
        assert _first_party_loader().load_selected([], str(tmp_path)) == []

    def test_an_unlisted_deployment_skill_is_named(self, tmp_path, caplog):
        _community_skill_dir(tmp_path, "left-out")
        with caplog.at_level(logging.WARNING, logger="ori.skills.loader"):
            SkillLoader().load_selected([("pc-system-health", "")], str(tmp_path))
        assert any(
            "left-out" in record.getMessage() and "not loaded" in record.getMessage()
            for record in caplog.records
        )

    @pytest.mark.parametrize(
        ("name", "refusal"),
        [("no-such-skill", "is neither"), ("template", "is a scaffold")],
    )
    def test_a_name_that_resolves_to_nothing_is_refused(self, tmp_path, name, refusal):
        with pytest.raises(SkillSelectionError, match=f"{name!r} {refusal}"):
            SkillLoader().load_selected([(name, "")], str(tmp_path))

    def test_a_template_directory_is_never_a_skill(self, tmp_path):
        _write_skill_yaml(tmp_path / "template", _minimal_yaml(name="template"))
        with pytest.raises(SkillSelectionError, match="'template' is a scaffold"):
            _first_party_loader().load_selected([("template", "")], str(tmp_path))

    def test_every_unresolved_name_is_named_at_once(self, tmp_path):
        with pytest.raises(SkillSelectionError) as raised:
            SkillLoader().load_selected(
                [
                    ("first-missing", ""),
                    ("pc-system-health", ""),
                    ("second-missing", ""),
                ],
                str(tmp_path),
            )
        assert "'first-missing'" in str(raised.value)
        assert "'second-missing'" in str(raised.value)

    def test_a_deployment_directory_shadowing_a_packaged_skill_is_refused(
        self, tmp_path
    ):
        _write_skill_yaml(
            tmp_path / "pc-system-health", _minimal_yaml(name="pc-system-health")
        )
        with pytest.raises(SkillSelectionError, match="both a skill that ships"):
            SkillLoader().load_selected([("pc-system-health", "")], str(tmp_path))

    def test_a_symlinked_directory_does_not_resolve(self, tmp_path):
        real = tmp_path / "elsewhere" / "linked"
        _write_skill_yaml(real, _minimal_yaml(name="linked"))
        root = tmp_path / "skills"
        root.mkdir()
        (root / "linked").symlink_to(real, target_is_directory=True)
        with pytest.raises(SkillSelectionError, match="'linked'"):
            _first_party_loader().load_selected([("linked", "")], str(root))

    def test_a_manifest_declaring_another_name_is_refused(self, tmp_path):
        _write_skill_yaml(tmp_path / "listed", _minimal_yaml(name="declared"))
        with pytest.raises(SkillSelectionError, match="declares the name 'declared'"):
            _first_party_loader().load_selected([("listed", "")], str(tmp_path))

    def test_a_packaged_root_as_skills_dir_names_what_it_leaves_out(self, caplog):
        packaged = Path(__file__).resolve().parents[1] / "skills"
        with caplog.at_level(logging.WARNING, logger="ori.skills.loader"):
            skills = SkillLoader().load_selected(
                [("pc-system-health", "")], str(packaged)
            )
        assert [skill.name for skill in skills] == ["pc-system-health"]
        named = [
            r.getMessage() for r in caplog.records if "not loaded" in r.getMessage()
        ]
        assert named and "energy-anomaly-detector" in named[0]
        assert "pc-system-health," not in named[0]

    def test_a_symlink_to_the_packaged_root_resolves_once(self, tmp_path):
        packaged = Path(__file__).resolve().parents[1] / "skills"
        (tmp_path / "skills").symlink_to(packaged, target_is_directory=True)
        skills = SkillLoader().load_selected(
            [("pc-system-health", "")], str(tmp_path / "skills")
        )
        assert [skill.name for skill in skills] == ["pc-system-health"]

    def test_an_empty_list_is_named(self, tmp_path, caplog):
        with caplog.at_level(logging.WARNING, logger="ori.skills.loader"):
            assert SkillLoader().load_selected([], str(tmp_path)) == []
        assert any("names no skill" in r.getMessage() for r in caplog.records)

    def test_a_listed_packaged_skill_that_does_not_load_refuses(
        self, tmp_path, monkeypatch
    ):
        original = SkillLoader.load_one

        def refuse_one(self, skill_dir, **kwargs):
            if Path(skill_dir).name == "pc-system-health":
                raise SkillValidationError("broken in the package")
            return original(self, skill_dir, **kwargs)

        monkeypatch.setattr(SkillLoader, "load_one", refuse_one)
        with pytest.raises(SkillSelectionError, match="'pc-system-health' ships"):
            SkillLoader().load_selected(
                [("pc-system-health", ""), ("energy-anomaly-detector", "")],
                str(tmp_path),
            )

    def test_a_listed_community_skill_not_admitted_degrades(self, tmp_path):
        _community_skill_dir(tmp_path, "community-skill")
        loader = SkillLoader()
        skills = loader.load_selected(
            [("pc-system-health", ""), ("community-skill", "")], str(tmp_path)
        )
        assert [skill.name for skill in skills] == ["pc-system-health"]
        assert loader.community_admission().refused_skills == 1

    @pytest.mark.parametrize(
        ("selection", "refusal"),
        [
            ([("../skills/pc-system-health", "")], "is not a skill name"),
            ([("/abs/pc-system-health", "")], "is not a skill name"),
            ([("x" * 65, "")], "is not a skill name"),
            ([("pc-system-health", ""), ("pc-system-health", "")], "second time"),
            ([("pc-system-health", ""), ("PC-System-Health", "")], "second time"),
        ],
    )
    def test_the_loader_checks_names_before_reading_any(
        self, tmp_path, selection, refusal
    ):
        read: list[Path] = []
        loader = SkillLoader()
        loader.load_one = lambda skill_dir, **_: read.append(skill_dir)  # type: ignore[method-assign,assignment,func-returns-value,return-value]
        with pytest.raises(SkillSelectionError, match=refusal):
            loader.load_selected(selection, str(tmp_path))
        assert read == []

    @pytest.mark.parametrize("order", [("a", "b"), ("b", "a")])
    def test_two_entries_declaring_one_name_are_refused_in_any_order(
        self, tmp_path, order
    ):
        _write_skill_yaml(tmp_path / "a", _minimal_yaml(name="b"))
        _write_skill_yaml(tmp_path / "b", _minimal_yaml(name="b"))
        with pytest.raises(SkillSelectionError, match="'a' resolves to .* 'b'"):
            _first_party_loader().load_selected(
                [(name, "") for name in order], str(tmp_path)
            )

    def test_two_packaged_roots_resolve_to_the_first(self, tmp_path, monkeypatch):
        checkout = Path(__file__).resolve().parents[1] / "skills"
        installed = tmp_path / "share" / "skills"
        shutil.copytree(checkout / "pc-system-health", installed / "pc-system-health")
        patch_skill_loader(
            monkeypatch,
            "first_party_skill_roots",
            lambda: (checkout.resolve(), installed.resolve()),
        )
        skills = SkillLoader().load_selected(
            [("pc-system-health", "")], str(tmp_path / "absent")
        )
        assert [skill.name for skill in skills] == ["pc-system-health"]

    @staticmethod
    def _unsigned_community_loader(monkeypatch) -> SkillLoader:
        """Scratch skills are community content, admitted without a signature."""
        packaged = (Path(__file__).resolve().parents[1] / "skills").resolve()
        monkeypatch.setattr(
            SkillLoader,
            "_is_core_bundled_skill",
            lambda self, skill_dir: Path(skill_dir).resolve().is_relative_to(packaged),
        )
        monkeypatch.setattr(
            SkillLoader,
            "_verify_community_signature",
            lambda self, raw, skill_dir: None,
        )
        return SkillLoader()

    def test_community_skills_cannot_spend_a_packaged_skills_budget(
        self, tmp_path, monkeypatch
    ):
        loader = self._unsigned_community_loader(monkeypatch)
        packaged = loader.load_selected([("pc-system-health", "")], str(tmp_path))
        patch_skill_loader(
            monkeypatch,
            "MAX_TOTAL_SUBSCRIPTIONS",
            loader._subscription_cost(packaged[0]),
        )
        _write_skill_yaml(tmp_path / "community", _minimal_yaml(name="community"))
        skills = loader.load_selected(
            [("community", ""), ("pc-system-health", "")], str(tmp_path)
        )
        assert [skill.name for skill in skills] == ["pc-system-health"]
        assert loader.community_admission().refused_skills == 1

    def test_a_community_duplicate_is_counted(self, tmp_path, monkeypatch):
        loader = self._unsigned_community_loader(monkeypatch)
        _write_skill_yaml(tmp_path / "a", _minimal_yaml(name="same"))
        _write_skill_yaml(tmp_path / "b", _minimal_yaml(name="same"))
        assert [skill.name for skill in loader.load_all(str(tmp_path))] == ["same"]
        assert loader.community_admission().refused_skills == 1

    @pytest.mark.parametrize("swap_point", RACE_POINTS)
    def test_a_packaged_skill_swapped_out_before_its_load_is_refused(
        self, tmp_path, monkeypatch, swap_point
    ):
        packaged = Path(__file__).resolve().parents[1] / "skills"
        root = tmp_path / "packaged"
        for name in ("energy-anomaly-detector", "pc-system-health"):
            shutil.copytree(packaged / name, root / name)
        external = tmp_path / "external" / "energy-anomaly-detector"
        shutil.copytree(packaged / "energy-anomaly-detector", external)
        patch_skill_loader(
            monkeypatch, "first_party_skill_roots", lambda: (root.resolve(),)
        )

        def swap() -> None:
            target = root / "energy-anomaly-detector"
            if not target.is_symlink():
                shutil.rmtree(target)
                target.symlink_to(external, target_is_directory=True)

        _swap_at(monkeypatch, swap_point, swap)
        selection = [("energy-anomaly-detector", ""), ("pc-system-health", "")]
        with pytest.raises(SkillSelectionError, match="'energy-anomaly-detector'"):
            SkillLoader().load_selected(selection, str(tmp_path / "absent"))

    def test_a_skill_loaded_with_other_provenance_is_refused_once(
        self, tmp_path, monkeypatch
    ):
        original = SkillLoader.load_one

        def as_community(self, skill_dir, **kwargs):
            return replace(original(self, skill_dir, **kwargs), first_party=False)

        monkeypatch.setattr(SkillLoader, "load_one", as_community)
        with pytest.raises(SkillSelectionError) as raised:
            SkillLoader().load_selected([("pc-system-health", "")], str(tmp_path))
        assert str(raised.value) == (
            "'pc-system-health' changed provenance between resolution and load"
        )

    def test_a_pinned_version_must_match(self, tmp_path):
        with pytest.raises(SkillSelectionError, match="pins version '0.2.1'"):
            SkillLoader().load_selected([("pc-system-health", "0.2.1")], str(tmp_path))
        skills = SkillLoader().load_selected(
            [("pc-system-health", "0.1.0")], str(tmp_path)
        )
        assert [skill.version for skill in skills] == ["0.1.0"]

    def test_more_names_than_one_load_reads_are_refused(self, tmp_path):
        selection = [(f"skill-{i}", "") for i in range(65)]
        with pytest.raises(SkillSelectionError, match="limit per load is 64"):
            _first_party_loader().load_selected(selection, str(tmp_path))


# ─── SkillLoader.register — EventBus handler ─────────────────────────────────


class TestRegister:
    async def test_handler_subscribed_for_each_sensor_type(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        loader = _first_party_loader()
        skill = loader.load_one(skill_dir)
        bus = EventBus()
        loader.register(skill, bus)
        # One trigger × one sensor_type → one handler
        assert bus.subscriber_count("current_clamp") == 1

    async def test_handler_fires_create_task_when_elevator_present(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())

        mock_elevator = MagicMock()
        mock_elevator.reason_and_dispatch = AsyncMock(return_value=None)

        loader = _first_party_loader(elevator=mock_elevator)
        skill = loader.load_one(skill_dir)
        bus = EventBus()
        loader.register(skill, bus)

        event = _make_event()

        # patch asyncio.create_task to capture the coroutine
        created_coros = []

        def fake_create_task(coro, **_kwargs):
            created_coros.append(coro)
            # Schedule it so it actually runs
            return asyncio.ensure_future(coro)

        with patch(
            "ori.skills._registration.asyncio.create_task", side_effect=fake_create_task
        ):
            await bus.publish(event)
            # Flush tasks
            await asyncio.sleep(0)

        assert len(created_coros) == 1
        mock_elevator.reason_and_dispatch.assert_awaited_once()

    async def test_handler_respects_cooldown(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())

        mock_elevator = MagicMock()
        mock_elevator.reason_and_dispatch = AsyncMock(return_value=None)

        loader = _first_party_loader(elevator=mock_elevator)
        skill = loader.load_one(skill_dir)
        bus = EventBus()
        loader.register(skill, bus)

        event = _make_event()

        task_calls = []

        def fake_create_task(coro, **_kwargs):
            task_calls.append(coro)
            return asyncio.ensure_future(coro)

        with patch(
            "ori.skills._registration.asyncio.create_task", side_effect=fake_create_task
        ):
            await bus.publish(event)  # first — fires
            await bus.publish(event)  # second — blocked by cooldown (10s)
            await asyncio.sleep(0)

        # Only one task should have been created
        assert len(task_calls) == 1

    async def test_handler_no_elevator_does_not_raise(self, tmp_path):
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())
        loader = _first_party_loader(elevator=None)
        skill = loader.load_one(skill_dir)
        bus = EventBus()
        loader.register(skill, bus)
        # Must not raise even without an elevator
        await bus.publish(_make_event())

    async def test_handler_returns_immediately(self, tmp_path):
        """Handler must return before the background task completes."""
        skill_dir = tmp_path / "s"
        _write_skill_yaml(skill_dir, _minimal_yaml())

        finished_order: list[str] = []

        async def slow_reason(*args, **kwargs):
            await asyncio.sleep(0.05)
            finished_order.append("reason_done")

        mock_elevator = MagicMock()
        mock_elevator.reason_and_dispatch = slow_reason

        loader = _first_party_loader(elevator=mock_elevator)
        skill = loader.load_one(skill_dir)
        bus = EventBus()
        loader.register(skill, bus)

        await bus.publish(_make_event())
        finished_order.append("publish_returned")

        # publish_returned must appear before reason_done
        assert finished_order == ["publish_returned"]

        # Clean up the background task
        await asyncio.sleep(0.1)


# ─── Integration: load_all + register ────────────────────────────────────────


class TestIntegration:
    async def test_pc_system_health_loads_and_registers(self):
        """Load the real pc-system-health skill and register it."""
        skills_root = Path(__file__).parent.parent / "skills"
        if not (skills_root / "pc-system-health" / "skill.yaml").exists():
            pytest.skip("skills directory not present")

        mock_elevator = MagicMock()
        mock_elevator.reason_and_dispatch = AsyncMock(return_value=None)

        loader = _first_party_loader(elevator=mock_elevator)
        skills = loader.load_all(str(skills_root))
        assert any(s.name == "pc-system-health" for s in skills)

        bus = EventBus()
        for skill in skills:
            loader.register(skill, bus)

        # EventBus should have handlers for cpu_percent (first sensor type)
        assert bus.subscriber_count("cpu_percent") >= 1


# ─── Community trust anchor as a deployment fact ──────────────────────────────


def _published_anchor_b64() -> str:
    from ori.security.published_test_keys import PUBLISHED_TEST_KEYS

    return base64.b64encode(next(iter(PUBLISHED_TEST_KEYS))).decode("ascii")


def _community_skill_dir(root: Path, name: str, *, skill_name: str = "") -> Path:
    """A skill directory that is community content whatever the anchor says.

    The directory name and the declared skill name are separate: a directory
    is whatever someone created on the filesystem, while a skill name is a
    validated identity field the loader refuses control characters in.
    """
    skill_dir = root / name
    raw = _community_skill_mapping(skill_name or name)
    raw["signature"] = "ed25519:" + base64.b64encode(b"x" * 64).decode("ascii")
    _write_skill_yaml_mapping(skill_dir, raw)
    return skill_dir


class TestCommunityAnchorAdmission:
    def test_a_published_anchor_is_a_fault_before_any_skill_is_read(self, monkeypatch):
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _published_anchor_b64())

        fault = SkillLoader().community_anchor_fault()

        assert fault is not None
        assert "private seed is published" in fault

    @pytest.mark.parametrize("configured", [None, "", "   "])
    def test_an_unconfigured_anchor_is_a_fault(self, monkeypatch, configured):
        """An empty value is unconfigured, not an empty anchor.

        Both an empty constructor value and an empty environment variable fall
        through to the shipped sentinel, so this is the answer either way.
        """
        monkeypatch.delenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", raising=False)
        if configured is not None:
            monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", configured)

        assert (
            SkillLoader(
                community_trust_anchor_public_key_b64=configured
            ).community_anchor_fault()
            == "community skill verification trust anchor is not configured"
        )

    @pytest.mark.parametrize(
        ("anchor", "expected"),
        [
            ("not-a-key", "ORI_HUB_ROOT_PUBLIC_KEY_B64 is not valid base64"),
            (
                base64.b64encode(b"x" * 16).decode("ascii"),
                "ORI_HUB_ROOT_PUBLIC_KEY_B64 does not decode to a 32-byte "
                "Ed25519 public key; it decodes to 16 bytes",
            ),
            (
                # Decodes to the right 32 bytes, spelled with the discarded
                # bits set. The shared verifier refuses this, so a pre-check
                # that accepted it would report usable and refuse every skill.
                "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2t=",
                "ORI_HUB_ROOT_PUBLIC_KEY_B64 is not canonical base64",
            ),
        ],
    )
    def test_every_way_an_anchor_authenticates_nothing_is_a_fault(
        self, monkeypatch, anchor, expected
    ):
        """Not only the two shapes that have a guard of their own.

        Anything the anchor cannot be refuses every community skill on the
        device just as completely as a published key does, and a report that
        answers only the recognised faults calls the rest usable.
        """
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", anchor)

        assert SkillLoader().community_anchor_fault() == expected

    def test_a_malformed_anchor_is_counted_as_a_refusal(self, tmp_path, monkeypatch):
        """The count is what degrades the device, so it has to include these."""
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", "not-a-key")
        for index in range(2):
            _community_skill_dir(tmp_path, f"community-{index}")
        loader = SkillLoader()

        assert loader.load_all(str(tmp_path)) == []
        admission = loader.community_admission()
        assert admission.anchor_usable is False
        assert admission.refused_skills == 2

    def test_a_real_anchor_is_no_fault(self, monkeypatch):
        monkeypatch.setenv(
            "ORI_HUB_ROOT_PUBLIC_KEY_B64",
            _public_key_b64(Ed25519PrivateKey.generate()),
        )

        assert SkillLoader().community_anchor_fault() is None

    def test_the_refusal_and_the_report_come_from_one_answer(
        self, tmp_path, monkeypatch
    ):
        """The message a skill is refused with is the fault the report names.

        Two expressions for one condition is how a device ends up refusing
        skills while reporting that it can load them.
        """
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _published_anchor_b64())
        loader = SkillLoader()

        with pytest.raises(SkillAnchorError) as refusal:
            loader.load_one(_community_skill_dir(tmp_path, "community-one"))

        assert str(refusal.value) == loader.community_anchor_fault()

    def test_one_anchor_fault_is_reported_once_not_once_per_skill(
        self, tmp_path, monkeypatch, caplog
    ):
        """A device with N community skills has one misconfiguration, not N."""
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _published_anchor_b64())
        for index in range(3):
            _community_skill_dir(tmp_path, f"community-{index}")
        loader = SkillLoader()

        with caplog.at_level("ERROR"):
            loaded = loader.load_all(str(tmp_path))

        assert loaded == []
        anchor_records = [
            record
            for record in caplog.records
            if "private seed is published" in record.getMessage()
        ]
        assert len(anchor_records) == 1
        assert loader.community_admission().refused_skills == 3
        assert loader.community_admission().anchor_usable is False

    def test_the_affected_directory_names_are_escaped_in_that_report(
        self, tmp_path, monkeypatch, caplog
    ):
        """A skill directory is whatever someone put in the skills directory.

        Its name reaches an operator's terminal through this log line, so it
        is rendered rather than obeyed.
        """
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _published_anchor_b64())
        _community_skill_dir(
            tmp_path, "community\x1b[2K-forged", skill_name="community-forged"
        )
        loader = SkillLoader()

        with caplog.at_level("ERROR"):
            loader.load_all(str(tmp_path))

        emitted = "\n".join(record.getMessage() for record in caplog.records)
        assert "\x1b" not in emitted
        assert "\\x1b[2K" in emitted

    def test_a_usable_anchor_admits_a_community_skill_and_reports_clean(
        self, tmp_path, monkeypatch
    ):
        """Nothing refused is not the same statement as nothing attempted."""
        private_key = Ed25519PrivateKey.generate()
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _public_key_b64(private_key))
        raw = _community_skill_mapping("community-signed")
        raw["signature"] = _sign_skill(raw, private_key)
        _write_skill_yaml_mapping(tmp_path / "community-signed", raw)
        loader = SkillLoader()

        loaded = loader.load_all(str(tmp_path))

        assert [skill.name for skill in loaded] == ["community-signed"]
        admission = loader.community_admission()
        assert admission.anchor_usable is True
        assert admission.anchor_fault is None
        assert admission.refused_skills == 0

    def test_an_unconfigured_anchor_refuses_nothing_without_community_skills(
        self, tmp_path, monkeypatch
    ):
        """The default anchor is unconfigured on every device shipped so far.

        Reporting that as a refusal would degrade every one of them for a
        capability they are not using.
        """
        monkeypatch.delenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", raising=False)
        loader = SkillLoader()

        loader.load_all(str(tmp_path))

        admission = loader.community_admission()
        assert admission.anchor_usable is False
        assert admission.refused_skills == 0

    def test_an_anchor_that_verifies_nothing_is_still_counted(
        self, tmp_path, monkeypatch
    ):
        """A well-formed key that is simply not the Hub's.

        Nothing about the refusal says whether the anchor is wrong or the
        skill is tampered with, so it is not attributed to the anchor. The
        device still knows every community skill it has failed to load, and
        reporting that does not depend on knowing whose fault it is.
        """
        monkeypatch.setenv(
            "ORI_HUB_ROOT_PUBLIC_KEY_B64",
            _public_key_b64(Ed25519PrivateKey.generate()),
        )
        raw = _community_skill_mapping("community-signed")
        raw["signature"] = _sign_skill(raw, Ed25519PrivateKey.generate())
        _write_skill_yaml_mapping(tmp_path / "community-signed", raw)
        loader = SkillLoader()

        assert loader.load_all(str(tmp_path)) == []
        admission = loader.community_admission()
        assert admission.anchor_usable is True
        assert admission.anchor_fault is None
        assert admission.refused_skills == 1

    def test_a_packaged_skill_that_fails_is_not_a_community_refusal(
        self, tmp_path, monkeypatch
    ):
        """The count is about community admission, not about packaging.

        A packaged skill that will not load is a fault in the release, and
        counting it here would attribute it to a capability the deployment
        may not even use.
        """
        monkeypatch.delenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", raising=False)
        skill_dir = tmp_path / "packaged-broken"
        skill_dir.mkdir()
        (skill_dir / "skill.yaml").write_text("name: broken\n", encoding="utf-8")
        loader = _first_party_loader()

        assert loader.load_all(str(tmp_path)) == []
        assert loader.community_admission().refused_skills == 0

    @pytest.mark.parametrize(
        "anchor",
        [
            "not-a-key",
            "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2t=",
            "",
            "PENDING_REPLACE_AT_HUB_LAUNCH",
        ],
    )
    def test_the_pre_check_and_the_verifier_agree_on_what_an_anchor_fault_is(
        self, tmp_path, monkeypatch, anchor
    ):
        """Two answers to one question is how a report drifts from a refusal.

        Whatever the pre-check calls a fault, the shared verifier must also
        refuse, and whatever it clears must reach the verifier for the
        signature itself to decide.
        """
        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", anchor)
        raw = _community_skill_mapping("community-signed")
        private_key = Ed25519PrivateKey.generate()
        raw["signature"] = _sign_skill(raw, private_key)

        pre_check = SkillLoader().community_anchor_fault()

        verifier_refused = False
        try:
            verify_community_skill_signature(
                raw_skill=raw,
                trust_anchor_public_key_b64=anchor,
            )
        except SkillSecurityError:
            verifier_refused = True

        assert (pre_check is not None) is verifier_refused

    def test_a_second_load_replaces_the_previous_count(self, tmp_path, monkeypatch):
        """A reload after the anchor is fixed must clear what it reported.

        The skill is signed by the key the anchor is corrected to, so the
        second load admits it: a count that stayed above zero because the
        skill was unsignable would prove nothing about the anchor.
        """
        private_key = Ed25519PrivateKey.generate()
        raw = _community_skill_mapping("community-one")
        raw["signature"] = _sign_skill(raw, private_key)
        _write_skill_yaml_mapping(tmp_path / "community-one", raw)

        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _published_anchor_b64())
        loader = SkillLoader()
        loader.load_all(str(tmp_path))
        assert loader.community_admission().refused_skills == 1
        assert loader.community_admission().anchor_usable is False

        monkeypatch.setenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", _public_key_b64(private_key))
        loaded = loader.load_all(str(tmp_path))

        assert [skill.name for skill in loaded] == ["community-one"]
        assert loader.community_admission().refused_skills == 0
        assert loader.community_admission().anchor_usable is True

    def test_a_skill_directorys_name_is_escaped_when_its_load_fails(
        self, tmp_path, monkeypatch, caplog
    ):
        """Every load failure names the directory it was reading.

        A skills directory holds whatever was put there, so the name in that
        line is not always one an operator chose, and it reaches their
        terminal whichever way the load failed.
        """
        monkeypatch.delenv("ORI_HUB_ROOT_PUBLIC_KEY_B64", raising=False)
        skill_dir = tmp_path / "malformed\x1b[2K-forged"
        skill_dir.mkdir()
        (skill_dir / "skill.yaml").write_text("name: no-triggers\n", encoding="utf-8")

        with caplog.at_level("ERROR"):
            SkillLoader().load_all(str(tmp_path))

        emitted = "\n".join(record.getMessage() for record in caplog.records)
        assert "\x1b" not in emitted
        assert "\\x1b[2K" in emitted


_REPO_SKILLS = sorted(
    (Path(__file__).resolve().parents[1] / "skills").glob("*/skill.yaml")
)


@pytest.mark.parametrize("manifest", _REPO_SKILLS, ids=lambda p: p.parent.name)
def test_every_bundled_skill_loads(manifest: Path) -> None:
    skill = SkillLoader().load_one(manifest.parent, load_hooks=False)
    assert skill.first_party
    for trigger in skill.triggers:
        assert isinstance(trigger.requires_approval, bool)


# ---------------------------------------------------------------------------
# Unknown-key rejection tests (Issue #709)
# ---------------------------------------------------------------------------
# These tests are built from the loader's own allowed-key sets so that if a
# new key is ever added to the grammar, the tests adapt automatically rather
# than silently becoming stale.


def _a_key_outside(allowed: frozenset[str]) -> str:
    """Return a key string that is definitely not in *allowed*."""
    candidate = "unknown_key"
    while candidate in allowed:
        candidate = "_" + candidate
    return candidate


# -- Trigger unknown-key tests -----------------------------------------------


@pytest.mark.parametrize(
    "bad_key",
    [
        _a_key_outside(TRIGGER_ALLOWED_KEYS),
        "Requires_Approval",  # capital-R typo from the issue
        "requiresApproval",  # camelCase typo from the issue
    ],
)
def test_rejects_unknown_keys_in_trigger(tmp_path: Path, bad_key: str) -> None:
    """Loader must refuse any key not in TRIGGER_ALLOWED_KEYS."""
    skill_dir = tmp_path / "s"
    # Inject the bad key inside the trigger block by appending after action_tier
    yaml_text = _minimal_yaml().replace(
        "            action_tier: A",
        f"            action_tier: A\n            {bad_key}: true",
    )
    _write_skill_yaml(skill_dir, yaml_text)
    with pytest.raises(SkillValidationError, match="unrecognized key"):
        _first_party_loader().load_one(skill_dir)


@pytest.mark.parametrize(
    "bad_key",
    [
        "Requires_Approval",
        "requiresApproval",
    ],
)
def test_rejects_unknown_trigger_key_through_load_all(
    tmp_path: Path, bad_key: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Unknown trigger keys must also surface when discovered via load_all.

    The skill must be absent from the result *because of the bad key*: the
    logged error message must name it, not some other skip reason such as a
    quota or duplicate name.  A control pass without the bad key confirms the
    fixture itself is valid.
    """
    skill_dir = tmp_path / "bad-skill"
    yaml_text = _minimal_yaml().replace(
        "            action_tier: A",
        f"            action_tier: A\n            {bad_key}: true",
    )
    _write_skill_yaml(skill_dir, yaml_text)

    with caplog.at_level(logging.ERROR, logger="ori.skills.loader"):
        skills = _first_party_loader().load_all(str(tmp_path))

    assert not any(s.name == "test-skill" for s in skills)
    # The logged reason must name the offending key so operators can diagnose it.
    assert bad_key in caplog.text

    # Control: the same fixture without the bad key loads successfully.
    good_dir = tmp_path / "good-skill"
    _write_skill_yaml(good_dir, _minimal_yaml())
    good_skills = _first_party_loader().load_all(str(good_dir.parent))
    assert any(s.name == "test-skill" for s in good_skills)


# -- Action unknown-key tests ------------------------------------------------


@pytest.mark.parametrize(
    "bad_key",
    [
        _a_key_outside(ACTION_ALLOWED_KEYS),
        "Requires_Approval",
        "requiresApproval",
    ],
)
def test_rejects_unknown_keys_in_action(tmp_path: Path, bad_key: str) -> None:
    """Loader must refuse any key not in ACTION_ALLOWED_KEYS."""
    skill_dir = tmp_path / "s"
    yaml_text = _minimal_yaml().replace(
        "- name: alert_whatsapp\n              tier: A",
        f"- name: alert_whatsapp\n              tier: A\n              {bad_key}: false",
    )
    _write_skill_yaml(skill_dir, yaml_text)
    with pytest.raises(SkillValidationError, match="unrecognized key"):
        _first_party_loader().load_one(skill_dir)


@pytest.mark.parametrize(
    "bad_key",
    [
        "Requires_Approval",
        "requiresApproval",
    ],
)
def test_rejects_unknown_action_key_through_load_all(
    tmp_path: Path, bad_key: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Unknown action keys must also surface when discovered via load_all.

    The skill must be absent because of the bad key, not any other reason.
    The logged error must name the offending key; a control pass confirms the
    fixture is otherwise valid.
    """
    skill_dir = tmp_path / "bad-skill"
    yaml_text = _minimal_yaml().replace(
        "- name: alert_whatsapp\n              tier: A",
        f"- name: alert_whatsapp\n              tier: A\n              {bad_key}: false",
    )
    _write_skill_yaml(skill_dir, yaml_text)

    with caplog.at_level(logging.ERROR, logger="ori.skills.loader"):
        skills = _first_party_loader().load_all(str(tmp_path))

    assert not any(s.name == "test-skill" for s in skills)
    # The logged reason must name the offending key so operators can diagnose it.
    assert bad_key in caplog.text

    # Control: the same fixture without the bad key loads successfully.
    good_dir = tmp_path / "good-skill"
    _write_skill_yaml(good_dir, _minimal_yaml())
    good_skills = _first_party_loader().load_all(str(good_dir.parent))
    assert any(s.name == "test-skill" for s in good_skills)


@pytest.mark.parametrize("process_limit", [0, 640, 4300])
def test_a_manifest_integer_reads_alike_under_any_process_digit_limit(
    process_limit: int,
) -> None:
    """Parsed before its signature is checked, so the process must not decide."""
    import sys
    from decimal import Decimal

    import yaml

    from ori.skills._manifest import UniqueStringKeySafeLoader

    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(process_limit)
    try:
        loaded = yaml.load("v: " + "7" * 4300, Loader=UniqueStringKeySafeLoader)
        assert loaded["v"] == int(Decimal("7" * 4300))
        with pytest.raises(yaml.YAMLError, match="at most 4300 digits"):
            yaml.load("v: " + "7" * 4301, Loader=UniqueStringKeySafeLoader)
    finally:
        sys.set_int_max_str_digits(before)


@pytest.mark.parametrize("process_limit", [0, 640])
@pytest.mark.parametrize(
    "spelling",
    ["\u0661" * 4400, " " + "1" * 4400, "1:-" + "1" * 4400, "-+" + "1" * 4400],
)
def test_an_explicit_int_that_is_not_ascii_digits_is_refused_alike(
    process_limit: int, spelling: str
) -> None:
    import sys

    import yaml

    from ori.config._document import _BoundedConfigSafeLoader
    from ori.config._runtime_config_v2 import _ProvisioningDocumentLoader
    from ori.skills._manifest import UniqueStringKeySafeLoader

    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(process_limit)
    try:
        for loader in (UniqueStringKeySafeLoader, _ProvisioningDocumentLoader):
            with pytest.raises(yaml.YAMLError):
                yaml.load(f"v: !!int '{spelling}'", Loader=loader)
        with pytest.raises(yaml.YAMLError):
            yaml.load(f"v: !!int '{spelling[:900]}'", Loader=_BoundedConfigSafeLoader)
    finally:
        sys.set_int_max_str_digits(before)
