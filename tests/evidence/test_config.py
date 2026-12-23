# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Evidence configuration and attestor construction.

These invariants moved here when the private-artifact tests were retired. They
are not artifact-shaped: whether evidence is off by default, whether an empty
secret fails loudly, and that no document chooses where the chain and its key
live are properties of the platform, and the deleted file was the only place they were
asserted.
"""

from __future__ import annotations

import logging
from typing import cast

import pytest

from ori.config import Config, ConfigValidationError, EvidenceConfig
from ori.config._evidence import parse_evidence as _parse_evidence
from ori.runtime._evidence_wiring import (
    build_evidence_attestor as _build_evidence_attestor,
)
from ori.security.evidence.custody_keys import derive_custody_key_id


class _Device:
    id = "energy-monitor-ikeja-01"


class _Gateway:
    """Carries both secret sections, because their separation is the point.

    A stub with only `auth` cannot see the defect this file now guards: custody
    reading the envelope secret looks correct until something holds the two
    apart.
    """

    def __init__(self, auth: dict | None = None, custody: dict | None = None) -> None:
        self.auth = auth if auth is not None else {}
        self.custody = custody if custody is not None else {}


class _Config:
    """The three attributes `_build_evidence_attestor` actually reads.

    Deliberately narrow rather than a full `Config`: constructing one would add
    a dozen unrelated sections whose values this test does not control and does
    not care about, which makes a failure harder to read, not easier. The cast
    at each call site records that the narrowness is intentional.
    """

    def __init__(
        self, evidence: EvidenceConfig, gateway: "_Gateway | None" = None
    ) -> None:
        self.evidence = evidence
        self.device = _Device()
        self.gateway = gateway if gateway is not None else _Gateway()


class TestEvidenceConfigParsing:
    def test_evidence_is_disabled_by_default(self) -> None:
        """Signing is opt-in. A device does not start keeping evidence unasked."""
        assert _parse_evidence(None).enabled is False
        assert _parse_evidence({}).enabled is False

    def test_an_absent_section_yields_safe_defaults(self) -> None:
        cfg = _parse_evidence(None)
        assert cfg.enabled is False
        assert cfg.db_path and cfg.key_path
        assert cfg.device_secret_env == "ORI_EVIDENCE_DEVICE_SECRET"

    def test_an_enabled_section_parses(self) -> None:
        cfg = _parse_evidence({"enabled": True, "device_secret_env": "ORI_TEST_SECRET"})
        assert cfg.enabled is True
        assert cfg.device_secret_env == "ORI_TEST_SECRET"

    def test_the_section_never_chooses_the_chain_or_key_location(self) -> None:
        """runtime-config/v2 retires both keys: the installation layout fixes them."""
        cfg = _parse_evidence(
            {
                "enabled": True,
                "db_path": "/var/lib/ori/e.db",
                "key_path": "/var/lib/ori/e.key",
            }
        )
        assert (cfg.db_path, cfg.key_path) == ("ori_evidence.db", "ori_evidence.key")

    def test_a_non_mapping_section_is_refused(self) -> None:
        with pytest.raises(ConfigValidationError):
            _parse_evidence(["enabled"])

    @pytest.mark.parametrize(
        "env_name", ["", "  ", "not a name", "1LEADING_DIGIT", "has-dash"]
    )
    def test_an_invalid_secret_env_name_is_refused(self, env_name: str) -> None:
        """A malformed name cannot resolve, so evidence would silently never key."""
        with pytest.raises(ConfigValidationError):
            _parse_evidence({"enabled": True, "device_secret_env": env_name})


class TestReleaseOwnedSettingsAreRefused:
    """A site operator is the party evidence exists to constrain.

    Both of these were briefly accepted as site configuration, which was a
    security regression: an operator who can choose the authority trust root can
    make arbitrary receipts trusted, and one who can widen the checkpoint cadence
    can make the obligation meaningless without disabling anything.
    """

    @pytest.mark.parametrize(
        "key, value",
        [
            ("authority_keys_path", "/tmp/keys.json"),
            ("checkpoint_interval_s", 900.0),
            ("checkpoint_interval_s", float("inf")),
        ],
    )
    def test_a_release_owned_setting_in_site_config_is_refused(
        self, key: str, value: object
    ) -> None:
        with pytest.raises(ConfigValidationError, match="not a site setting"):
            _parse_evidence({"enabled": True, key: value})

    def test_the_config_surface_carries_neither_field(self) -> None:
        """Refusing the key is not enough if the dataclass still holds one."""
        cfg = _parse_evidence({"enabled": True})
        assert not hasattr(cfg, "authority_keys_path")
        assert not hasattr(cfg, "checkpoint_interval_s")

    def test_the_derived_identifiers_are_not_configurable(self) -> None:
        """They are sealed into immutable envelopes; an operator-set value could
        not be corrected afterwards."""
        cfg = _parse_evidence({"enabled": True})
        assert not hasattr(cfg, "anchor_epoch_id")
        assert not hasattr(cfg, "key_id")


def _assert_custody_unusable(caplog, reason: str, build) -> None:
    """Custody is refused, start goes on, and the error says what to fix."""
    with caplog.at_level(logging.ERROR, logger="ori.runtime"):
        attestor = build()
    assert attestor is not None
    assert not attestor.custody_configured
    assert reason in caplog.text
    assert "custody_unconfigured" in caplog.text


class TestAttestorConstruction:
    def test_disabled_config_builds_no_attestor(self) -> None:
        assert _build_evidence_attestor(cast(Config, _Config(EvidenceConfig()))) is None

    @pytest.mark.parametrize("value", [None, ""])
    async def test_a_missing_secret_keys_nothing_and_never_stops_start(
        self, monkeypatch, tmp_path, caplog, value
    ) -> None:
        """No chain is keyed from an absent secret, and evidence is no start gate.

        The attestor is built so health can report ``signing_unavailable``; its
        start refuses, and the error names the variable, never a value.
        """
        if value is None:
            monkeypatch.delenv("ORI_TEST_EVIDENCE_SECRET", raising=False)
        else:
            monkeypatch.setenv("ORI_TEST_EVIDENCE_SECRET", value)
        cfg = _Config(
            EvidenceConfig(
                enabled=True,
                device_secret_env="ORI_TEST_EVIDENCE_SECRET",
                db_path=str(tmp_path / "evidence.db"),
                key_path=str(tmp_path / "evidence.key"),
            )
        )
        with caplog.at_level(logging.ERROR, logger="ori.runtime"):
            attestor = _build_evidence_attestor(cast(Config, cfg))
        assert attestor is not None
        assert "ORI_TEST_EVIDENCE_SECRET" in caplog.text
        assert await attestor.start() is False
        assert not attestor.available
        assert not (tmp_path / "evidence.key").exists()

    def test_enabled_with_a_secret_builds_an_attestor(
        self, monkeypatch, tmp_path
    ) -> None:
        monkeypatch.setenv("ORI_TEST_EVIDENCE_SECRET", "install-secret")
        cfg = _Config(
            EvidenceConfig(
                enabled=True,
                db_path=str(tmp_path / "e.db"),
                key_path=str(tmp_path / "e.key"),
                device_secret_env="ORI_TEST_EVIDENCE_SECRET",
            )
        )
        attestor = _build_evidence_attestor(cast(Config, cfg))
        assert attestor is not None
        try:
            assert attestor.available is False, "construction must not open anything"
        finally:
            attestor.close()

    def test_the_release_ships_one_receipt_and_one_epoch_key(self) -> None:
        """The packaged registry is the authority generation this release trusts.

        Exactly one active key for each purpose the release verifies, and none
        for dispositions, which no verifier here consumes. Any other set means
        the registry was replaced without a new export.
        """
        from ori.runtime._evidence_wiring import _load_authority_keys

        shipped = _load_authority_keys()
        assert not shipped.refused
        assert {
            (purpose, key.status) for (purpose, _), key in shipped.keys.items()
        } == {
            ("evidence_authority_epoch", "active"),
            ("evidence_authority_receipt", "active"),
        }


class TestConfigLoadWiresTheEvidenceParser:
    """`_parse_evidence` being correct is not enough if nothing calls it.

    The retired test exercised `Config.load()` end to end. A replacement that
    only calls the parser directly cannot catch `load()` failing to invoke it,
    or assigning its result somewhere else — which would leave every parser
    assertion above true and the runtime reading a default nobody chose.
    """

    @staticmethod
    def _write(tmp_path, evidence_block: str) -> str:
        path = tmp_path / "ori.yaml"
        path.write_text(
            "device:\n"
            "  id: energy-monitor-ikeja-01\n"
            "  name: Test Device\n"
            "  location: Lagos\n"
            "sensors: []\n"
            "skills: []\n" + evidence_block,
            encoding="utf-8",
        )
        return str(path)

    def test_an_absent_section_loads_as_disabled(self, tmp_path) -> None:
        cfg = Config.load(self._write(tmp_path, ""))
        assert cfg.evidence.enabled is False

    def test_an_enabled_section_reaches_the_loaded_config(self, tmp_path) -> None:
        """Proves the parser's result is what `load()` actually assigns."""
        cfg = Config.load(
            self._write(
                tmp_path,
                "evidence:\n  enabled: true\n",
            )
        )
        assert cfg.evidence.enabled is True
        assert cfg.evidence.db_path == str(tmp_path / "ori_evidence.db")
        assert cfg.evidence.key_path == str(tmp_path / "ori_evidence.key")

    def test_a_release_owned_setting_never_applies_through_load(
        self, tmp_path, caplog
    ) -> None:
        """A legacy document drops it and says so; a v2 document is refused."""
        block = "evidence:\n  enabled: true\n  checkpoint_interval_s: 900\n"
        with caplog.at_level("WARNING", logger="ori.config"):
            cfg = Config.load(self._write(tmp_path, block))
        assert cfg.evidence.enabled is True
        assert "evidence.checkpoint_interval_s dropped" in caplog.text

        with pytest.raises(
            ConfigValidationError,
            match="evidence.checkpoint_interval_s: forbidden_content",
        ):
            Config.load(
                self._write(tmp_path, "schema: ori.runtime-config.v2\n" + block)
            )


class TestCustodyKeysReachTheIngestPath:
    """The seam: config -> environment -> registry -> attestor -> ingest.

    Every piece was covered in isolation while the whole was wrong. The runtime
    passed the runtime-gateway envelope secret into custody verification, the
    conformance tests passed the custody secret directly, and nothing built the
    attestor the way the runtime builds it. Both ends were proven and the join
    was not.
    """

    CUSTODY = "site-custody-secret-not-the-envelope-one"
    ENVELOPE = "site-envelope-secret"

    def _config(self, tmp_path, custody: dict) -> Config:
        evidence = EvidenceConfig(
            enabled=True,
            db_path=str(tmp_path / "e.db"),
            key_path=str(tmp_path / "e.key"),
            device_secret_env="ORI_TEST_DEVICE_SECRET",
        )
        gateway = _Gateway(
            auth={
                "shared_secret_env": "ORI_TEST_ENVELOPE",
                "previous_shared_secret_env": "",
            },
            custody=custody,
        )
        return cast(Config, _Config(evidence, gateway))

    def test_the_attestor_verifies_under_the_custody_secret_not_the_envelope_one(
        self, tmp_path, monkeypatch
    ) -> None:
        """The device-secret regression, driven through the real constructor."""
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")
        monkeypatch.setenv("ORI_TEST_ENVELOPE", self.ENVELOPE)
        monkeypatch.setenv("ORI_TEST_CUSTODY", self.CUSTODY)

        attestor = _build_evidence_attestor(
            self._config(
                tmp_path,
                {
                    "secret_env": "ORI_TEST_CUSTODY",
                    "previous_secret_env": "",
                    "retired_key_ids": [],
                },
            )
        )
        assert attestor is not None
        registry = attestor._custody_keys
        assert registry is not None

        # The custody secret is the one that resolves; the envelope secret is
        # not held at all. Before this, the registry would have carried the
        # envelope secret and every real acknowledgement would have failed.
        assert registry.lookup(derive_custody_key_id(self.CUSTODY)) is not None
        assert registry.lookup(derive_custody_key_id(self.ENVELOPE)) is None

    def test_reusing_the_envelope_secret_for_custody_is_refused(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        """Pointing both settings at one value is refused on the bytes."""
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")
        monkeypatch.setenv("ORI_TEST_ENVELOPE", self.ENVELOPE)
        monkeypatch.setenv("ORI_TEST_CUSTODY_SAME", self.ENVELOPE)

        _assert_custody_unusable(
            caplog,
            "envelope secret",
            lambda: _build_evidence_attestor(
                self._config(
                    tmp_path,
                    {
                        "secret_env": "ORI_TEST_CUSTODY_SAME",
                        "previous_secret_env": "",
                        "retired_key_ids": [],
                    },
                )
            ),
        )

    def test_a_configured_but_missing_custody_secret_is_reported_not_absent(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        """Declared-and-broken is not the same as not configured.

        Custody is refused, as with none configured, but the error names the
        variable, so the deployment never reads as one deliberately running
        without custody. Start continues: evidence is never a start gate.
        """
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")
        monkeypatch.delenv("ORI_TEST_CUSTODY_ABSENT", raising=False)

        _assert_custody_unusable(
            caplog,
            "ORI_TEST_CUSTODY_ABSENT",
            lambda: _build_evidence_attestor(
                self._config(
                    tmp_path,
                    {
                        "secret_env": "ORI_TEST_CUSTODY_ABSENT",
                        "previous_secret_env": "",
                        "retired_key_ids": [],
                    },
                )
            ),
        )

    def test_an_unset_previous_custody_secret_is_reported_not_ignored(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        """A rotation window without its outgoing secret refuses custody."""
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")
        monkeypatch.setenv("ORI_TEST_CUSTODY_ACTIVE", "custody-secret")
        monkeypatch.delenv("ORI_TEST_CUSTODY_PREVIOUS", raising=False)
        _assert_custody_unusable(
            caplog,
            "ORI_TEST_CUSTODY_PREVIOUS",
            lambda: _build_evidence_attestor(
                self._config(
                    tmp_path,
                    {
                        "secret_env": "ORI_TEST_CUSTODY_ACTIVE",
                        "previous_secret_env": "ORI_TEST_CUSTODY_PREVIOUS",
                        "retired_key_ids": [],
                    },
                )
            ),
        )

    def test_no_custody_configuration_stays_optional(
        self, tmp_path, monkeypatch
    ) -> None:
        """Absence is a choice and must not become a startup failure."""
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")

        attestor = _build_evidence_attestor(self._config(tmp_path, {"secret_env": ""}))
        assert attestor is not None
        assert attestor._custody_keys is None

    @pytest.mark.parametrize(
        "provisioned",
        ["custody-secret\n", "custody-secret ", " custody-secret", "\tcustody-secret"],
    )
    def test_a_custody_secret_carrying_whitespace_is_refused(
        self, tmp_path, monkeypatch, caplog, provisioned
    ) -> None:
        """The key is the secret's exact bytes, so the runtime must not trim.

        Trimming here and not on the far side -- or the reverse -- derives two
        identifiers from one provisioned secret, and every acknowledgement then
        fails as `bad_authenticator` while both sides believe they hold the
        same key. Refusing custody is the only outcome that cannot diverge
        silently.
        """
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")
        monkeypatch.setenv("ORI_TEST_ENVELOPE", self.ENVELOPE)
        monkeypatch.setenv("ORI_TEST_CUSTODY_UNTRIMMED", provisioned)

        _assert_custody_unusable(
            caplog,
            "whitespace",
            lambda: _build_evidence_attestor(
                self._config(
                    tmp_path,
                    {
                        "secret_env": "ORI_TEST_CUSTODY_UNTRIMMED",
                        "previous_secret_env": "",
                        "retired_key_ids": [],
                    },
                )
            ),
        )

    def test_whitespace_cannot_smuggle_the_envelope_secret_into_custody(
        self, tmp_path, monkeypatch, caplog
    ) -> None:
        """Separation compares key material, not the keystrokes around it.

        An envelope secret provisioned with a trailing newline is the same
        secret as the custody one to any peer that trims it, so comparing only
        the bytes as provisioned would call this configuration separated while
        both purposes ran on one key.
        """
        monkeypatch.setenv("ORI_TEST_DEVICE_SECRET", "a-random-install-secret")
        monkeypatch.setenv("ORI_TEST_ENVELOPE", self.ENVELOPE + "\n")
        monkeypatch.setenv("ORI_TEST_CUSTODY_TRIMMED", self.ENVELOPE)

        _assert_custody_unusable(
            caplog,
            "envelope secret",
            lambda: _build_evidence_attestor(
                self._config(
                    tmp_path,
                    {
                        "secret_env": "ORI_TEST_CUSTODY_TRIMMED",
                        "previous_secret_env": "",
                        "retired_key_ids": [],
                    },
                )
            ),
        )
