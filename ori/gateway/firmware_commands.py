# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""MQTT egress for signed firmware approvals and commands.

The cryptographic grammar lives in :mod:`ori.security.firmware.commands`.
This module owns only the transport binding from
``ori-specs/firmware-commands/v1.md``:

* retained provisioning approvals on ``ori/fw/<device_id>/provision``;
* non-retained commands on ``ori/fw/<device_id>/cmd``;
* non-retained runtime liveness on ``ori/fw/<device_id>/runtime``.

Commands are never retained. Provisioning approvals are retained so a rebooted
device can reload the current runtime command key for its accepted manifest
epoch. A revoked identity, and one not promoted since it was registered or
reinstated, has its retained approval cleared by a zero-length retained
publish, repeated until a promotion (firmware-commands/v2, *Provisioning
Approval*).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import math
import os
import socket
import time
from typing import Any, Callable, cast

from ori.gateway.mqtt_security import apply_tls_context, parse_gateway_broker_url
from ori.security.firmware.commands import (
    FirmwareCommandError,
    FirmwareCommandSigner,
    build_provisioning_approval_bytes,
    build_provisioning_approval_v2_bytes,
)
from ori.security.firmware.liveness import (
    FirmwareLivenessSigner,
    FirmwareLivenessSupervisor,
    SupervisedDevice,
)
from ori.security.firmware.reading_age import LivenessTable
from ori.security.firmware.signing_domains import (
    declares_signature_sets,
    declares_signing_domains,
)
from ori.security.firmware.telemetry import is_firmware_device_id
from ori.security.published_test_keys import is_published_seed

logger = logging.getLogger(__name__)

#: How often the provisioning topics of withdrawn identities are cleared
#: again. firmware-commands/v2 bounds no convergence time.
PROVISIONING_CLEAR_INTERVAL_S = 60.0

mqtt: Any
try:
    import paho.mqtt.client as mqtt

    _PAHO_AVAILABLE = True
except ImportError:  # pragma: no cover - paho is installed in production images
    mqtt = None
    _PAHO_AVAILABLE = False


class FirmwareCommandPublishError(RuntimeError):
    """The command/approval could not be handed to the broker."""


class MqttFirmwareCommandPublisher:
    """Publishes signed firmware command-channel messages."""

    def __init__(
        self,
        *,
        broker_url: str,
        runtime_device_id: str,
        qos: int = 1,
        tls_config: dict[str, Any] | None = None,
        client_factory: Callable[..., Any] | None = None,
        publish_timeout_s: float = 10.0,
    ) -> None:
        if not _PAHO_AVAILABLE or mqtt is None:
            raise RuntimeError("paho-mqtt is not installed")
        if int(qos) != 1:
            raise ValueError("firmware command MQTT binding requires QoS 1")
        if (
            isinstance(publish_timeout_s, bool)
            or not isinstance(publish_timeout_s, (int, float))
            or not math.isfinite(publish_timeout_s)
            or publish_timeout_s <= 0
        ):
            raise ValueError("publish_timeout_s must be a finite positive number")
        self._broker = parse_gateway_broker_url(broker_url, tls_config=tls_config)
        self._runtime_device_id = str(runtime_device_id)
        self._qos = int(qos)
        self._client_factory = client_factory or _default_client_factory
        self._publish_timeout_s = float(publish_timeout_s)
        self._client: Any = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        async with self._lock:
            await self._connect_locked()

    async def _connect_locked(self) -> None:
        client = self._client_factory(client_id=f"ori-fw-cmd-{self._runtime_device_id}")
        if self._broker.username:
            client.username_pw_set(self._broker.username, self._broker.password)
        apply_tls_context(client, self._broker)
        # Recorded before any thread hop: a cancelled connect leaves a client
        # that close() stops and the next send retires, never an orphan.
        self._client = client
        await asyncio.to_thread(
            client.connect,
            self._broker.host,
            int(self._broker.port),
            60,
        )
        await asyncio.to_thread(client.loop_start)
        # Publishing waits for the session: a publish before the broker's
        # acknowledgement would be refused as disconnected.
        deadline = time.monotonic() + self._publish_timeout_s
        while not client.is_connected() and time.monotonic() < deadline:
            await asyncio.sleep(0.02)

    async def close(self) -> None:
        async with self._lock:
            client = self._client
            self._client = None
        if client is not None:
            await _stop_client(client)

    def _retire(self, client: Any) -> None:
        """Stop a client from writing anything more, without awaiting.

        A client that failed a publication may still hold it, unwritten,
        behind its network loop, after whatever authority signed it was
        withdrawn. A graceful disconnect would write it first, so the socket
        is shut before anything else: nothing pending reaches the wire. The
        client never reconnects on its own (see ``_default_client_factory``),
        so no new socket follows. The shutdown is a plain socket call; the
        disconnect and loop stop, which take paho's locks, run off the event
        loop. Nothing awaits, so cancellation cannot skip it.
        """
        if self._client is client:
            self._client = None
        _shut_socket(client)
        stopped = asyncio.get_running_loop().run_in_executor(
            None, _disconnect_and_stop, client
        )
        stopped.add_done_callback(_consume)

    async def publish_provisioning_approval(
        self, device_id: str, message: bytes
    ) -> None:
        await self._publish(
            _topic(device_id, "provision"),
            message,
            retain=True,
        )

    async def clear_provisioning_approval(self, device_id: str) -> None:
        """Delete the topic's retained approval: the one empty payload sent."""
        await self._send(_topic(device_id, "provision"), b"", retain=True)

    async def publish_command(self, device_id: str, message: bytes) -> None:
        await self._publish(
            _topic(device_id, "cmd"),
            message,
            retain=False,
        )

    async def publish_runtime_liveness(self, device_id: str, message: bytes) -> None:
        """Publish one signed liveness message.

        ``retain=False`` is not a default here, it is the contract. A
        retained liveness message is the broker asserting, on behalf of a
        runtime that may since have died, that an authority is watching —
        so a device reconnecting after this runtime dies would suppress
        its own backstop for a full expiry window. No ACL can forbid it;
        this call site is where it is prevented.
        """
        await self._publish(
            _topic(device_id, "runtime"),
            message,
            retain=False,
        )

    async def _publish(self, topic: str, message: bytes, *, retain: bool) -> None:
        if not isinstance(message, bytes) or not message:
            raise FirmwareCommandPublishError("firmware command payload must be bytes")
        await self._send(topic, message, retain=retain)

    async def _send(self, topic: str, message: bytes, *, retain: bool) -> None:
        # A publication that fails is never delivered later by this process:
        # nothing is handed to a disconnected client, which would queue it,
        # and a client that took a message and failed it is discarded. A
        # disconnected client is replaced at once rather than left to its
        # own reconnect backoff.
        async with self._lock:
            stale = self._client
            if stale is not None and not stale.is_connected():
                self._retire(stale)
            if self._client is None:
                try:
                    await self._connect_locked()
                except Exception as exc:
                    raise FirmwareCommandPublishError(
                        "firmware command publisher is not connected"
                    ) from exc
            client = self._client
        if client is None or not client.is_connected():
            raise FirmwareCommandPublishError(
                "firmware command publisher is not connected; nothing was queued"
            )
        try:
            info = await asyncio.to_thread(
                client.publish,
                topic,
                payload=message,
                qos=self._qos,
                retain=retain,
            )
            rc = int(getattr(info, "rc", 0))
            if rc != 0:
                raise FirmwareCommandPublishError(f"MQTT publish failed rc={rc}")
            # wait_for_publish returns None whether or not the broker
            # acknowledged; only is_published says which.
            await asyncio.to_thread(info.wait_for_publish, self._publish_timeout_s)
            if not info.is_published():
                raise FirmwareCommandPublishError("MQTT publish timed out")
        except BaseException as exc:
            # Cancellation included: an outer timeout must not leave the
            # message queued in a live client.
            self._retire(client)
            if isinstance(exc, (FirmwareCommandPublishError, asyncio.CancelledError)):
                raise
            if not isinstance(exc, Exception):
                raise
            raise FirmwareCommandPublishError(f"MQTT publish failed: {exc}") from exc


class FirmwareCommandService:
    """Store-backed approval and command egress for firmware devices."""

    def __init__(
        self,
        *,
        store: Any,
        publisher: MqttFirmwareCommandPublisher,
        runtime_command_key_bytes: bytes,
        provisioner_key_bytes: bytes,
        liveness_supervisor: FirmwareLivenessSupervisor,
        liveness_table: LivenessTable | None,
    ) -> None:
        self._store = store
        self._publisher = publisher
        self._signer = FirmwareCommandSigner(store, runtime_command_key_bytes)
        # Required, and never defaulted. Supervision is established on the
        # telemetry side; a service holding its own instance would read a
        # map nothing writes to and refuse every device forever, which
        # looks exactly like a fleet that is simply quiet. Callers that
        # only need command egress must still pass one explicitly, so the
        # choice is visible at the call site instead of inferred here.
        #
        # The SAME key the device pins for commands: no new key material,
        # no second trust root.
        self._liveness = FirmwareLivenessSigner(
            store,
            runtime_command_key_bytes,
            supervisor=liveness_supervisor,
            # Required, like the supervisor: the telemetry gate matches
            # nonces against this table, so a private one would bound nothing.
            table=liveness_table,
        )
        self._runtime_public_key_b64 = base64.b64encode(
            self._signer.public_key_bytes()
        ).decode("ascii")
        if (
            not isinstance(provisioner_key_bytes, bytes)
            or len(provisioner_key_bytes) != 32
        ):
            raise FirmwareCommandError(
                "provisioner key must be 32 raw Ed25519 seed bytes"
            )
        if provisioner_key_bytes == runtime_command_key_bytes:
            # The runtime command key signs only the two domain preimages; a
            # provisioning approval is signed over its bare bytes.
            raise FirmwareCommandError(
                "the provisioning authority key and the runtime command key are "
                "the same key; they must differ"
            )
        self._provisioner_key_bytes = provisioner_key_bytes
        # Orders approvals after any clear that read the authority they
        # replace: a clear landing after a promotion's approval would leave
        # the topic empty with nothing to repeat it.
        self._provision_lock = asyncio.Lock()

    async def undeclared_device_ids(self) -> tuple[str, ...]:
        """Held, unrevoked devices whose accepted manifest does not declare the domains.

        Read from the registry on every call, so it follows each acceptance.
        A registry that cannot be listed raises: an empty answer would claim
        that every device declares them.
        """
        manifests = await self._store.list_firmware_device_manifests()
        return tuple(
            sorted(
                device_id
                for device_id, manifest in manifests
                if not declares_signing_domains(manifest)
            )
        )

    async def report_undeclared_devices(self) -> None:
        """Warn for every held device whose manifest does not declare the domains.

        Their runtime_commanded actions are unavailable and nothing is signed
        for them. A store that cannot list devices is reported, not ignored.
        """
        try:
            undeclared = await self.undeclared_device_ids()
        except Exception:
            logger.exception(
                "[firmware-commands] could not read device manifests to report "
                "undeclared signing domains"
            )
            return
        for device_id in undeclared:
            logger.warning(
                "[firmware-commands] device %r does not declare runtime_key_domains; "
                "no command or liveness is signed for it and its runtime_commanded "
                "actions are unavailable",
                device_id,
            )

    async def publish_provisioning_approval(self, device_id: str) -> bytes:
        async with self._provision_lock:
            return await self._publish_provisioning_approval(device_id)

    async def clear_withdrawn_provisioning_approvals(self) -> None:
        """Clear the retained approval of every revoked or unpromoted identity.

        Every identity is attempted, so one that keeps failing holds back no
        other; if any failed, the pass raises once it has tried them all.
        """
        failed: list[tuple[str, Exception]] = []
        async with self._provision_lock:
            device_ids = await self._store.list_firmware_devices_revoked_or_unpromoted()
            for device_id in device_ids:
                try:
                    await self._publisher.clear_provisioning_approval(device_id)
                except Exception as exc:
                    failed.append((device_id, exc))
        if failed:
            device_id, first = failed[0]
            raise FirmwareCommandPublishError(
                f"{len(failed)} of {len(device_ids)} clears failed, first "
                f"{device_id!r}: {first}"
            ) from first

    async def clear_provisioning_until(
        self,
        stop: asyncio.Event,
        *,
        interval_s: float = PROVISIONING_CLEAR_INTERVAL_S,
    ) -> None:
        """Clear at once, then every *interval_s*, until *stop* is set."""
        while not stop.is_set():
            try:
                await self.clear_withdrawn_provisioning_approvals()
            except Exception as exc:
                logger.warning(
                    "[firmware-commands] could not clear the retained approvals of "
                    "revoked or unpromoted identities (%s); retrying in %.0fs",
                    exc,
                    interval_s,
                )
            # The wait ends at the interval, or at once when stop is set.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), interval_s)

    async def _publish_provisioning_approval(self, device_id: str) -> bytes:
        row = await self._require_approved_device(device_id)
        # The approval names this row's capability_hash, so the form is the one
        # that manifest declares: firmware-commands/v3 accepts only "v":2.
        fields: dict[str, Any] = {
            "capability_hash": row["capability_hash"],
            "device_id": row["device_id"],
            "posture": row["posture"],
            "public_key_b64": row["public_key_b64"],
            "runtime_public_key_b64": self._runtime_public_key_b64,
            "provisioner_private_key_bytes": self._provisioner_key_bytes,
        }
        if declares_signature_sets(row.get("manifest")):
            message = build_provisioning_approval_v2_bytes(**fields)
        else:
            message = build_provisioning_approval_bytes(**fields)
        # The checks above span several reads. The approval is retained, so
        # it is published only if the anchor it names still holds, in one.
        if not await self._store.firmware_command_authority_holds(
            device_id, verified_against=row
        ):
            raise FirmwareCommandError(
                f"device {device_id!r} authority changed before the approval "
                "was published; nothing was published"
            )
        await self._publisher.publish_provisioning_approval(row["device_id"], message)
        return message

    async def publish_command(
        self,
        *,
        device_id: str,
        action: str,
        channel: str,
    ) -> bytes:
        message = await self._signer.sign_command(
            device_id=device_id,
            action=action,
            channel=channel,
        )
        await self._publisher.publish_command(device_id, message)
        return message

    @property
    def liveness_supervisor(self) -> FirmwareLivenessSupervisor:
        """Hand this to the telemetry subscriber so accepted telemetry
        establishes supervision."""
        return self._liveness.supervisor

    def supervised_devices(self) -> tuple[SupervisedDevice, ...]:
        """Snapshot for a publish loop. Every value signing needs is here,
        so a scheduler never queries the registry to decide who to publish
        for — that would turn an event-driven map into a fleet poll."""
        return self._liveness.supervisor.supervised_devices()

    async def publish_runtime_liveness(
        self,
        *,
        device_id: str,
        boot_id: int,
        capability_hash: str,
    ) -> bytes:
        """Sign and publish one interval's liveness for a supervised device.

        This is the application-facing API, and the publisher's raw
        ``publish_runtime_liveness`` is transport glue beneath it. Going
        through here is what makes the supervision refusal load-bearing:
        the signer declines when this runtime is no longer receiving from
        the device, and nothing is published. Calling the transport
        directly bypasses that, so application code must not.

        firmware-commands/v2, Which ``v`` the runtime publishes: one message
        at ``v`` 2, and a failure to sign or publish it is raised with nothing
        sent in its place.
        """
        message = await self._liveness.sign_liveness(
            device_id=device_id, boot_id=boot_id, capability_hash=capability_hash
        )
        # Held here, at the one door every liveness publication goes through:
        # whatever produced the message, no `v` 1 leaves this runtime.
        if json.loads(message)["liveness"].get("v") != 2:
            # A defect, not a supervision refusal, so it is counted failed.
            raise RuntimeError(
                f"{device_id}: refusing to publish liveness that is not at v 2"
            )
        await self._publisher.publish_runtime_liveness(device_id, message)
        return message

    async def _require_approved_device(self, device_id: str) -> dict[str, Any]:
        row = await self._store.get_firmware_device(device_id)
        if row is None:
            raise FirmwareCommandError(f"unknown firmware device: {device_id!r}")
        if row.get("revoked"):
            raise FirmwareCommandError(f"device {device_id!r} is revoked")
        if not row.get("approved"):
            raise FirmwareCommandError(f"device {device_id!r} is not approved")

        # The local `approved` flag is only intent. Authority becomes
        # effective when the evidence store has confirmed the identical
        # anchor_epoch_id (ori-specs/device-provisioning/v1.md). A command
        # or approval MUST NOT reach firmware until then, so this gate --
        # not `approved` -- decides whether the grant may be published. A
        # store without the confirmation surface (older schema) is treated
        # as unconfirmed rather than silently bypassing the gate.
        epoch = str(row.get("anchor_epoch_id", "") or "")
        status = None
        if epoch and hasattr(self._store, "get_firmware_confirmation_status"):
            status = await self._store.get_firmware_confirmation_status(
                device_id, epoch
            )
        if status != "confirmed":
            raise FirmwareCommandError(
                f"device {device_id!r} epoch is not cross-store confirmed "
                f"(status={status or 'unknown'!r}); the evidence store has not "
                "confirmed the same anchor_epoch_id, so the approval must not "
                "reach firmware yet"
            )
        return cast(dict[str, Any], row)


def _refuse_published_seed(seed: bytes, env_name: str, label: str) -> None:
    """A signing seed this repository publishes signs for anyone who has it.

    A seed whose key cannot be derived is refused rather than allowed through:
    the length and canonical encoding are already checked above, so reaching
    that state means the check could not be made, and a security refusal that
    cannot be made must not pass.
    """
    try:
        published = is_published_seed(seed)
    except Exception as exc:
        raise FirmwareCommandError(
            f"{label} env var {env_name!r} could not be checked against the "
            "published-key set, so it is refused rather than trusted"
        ) from exc
    if published:
        raise FirmwareCommandError(
            f"{label} env var {env_name!r} holds a seed this repository "
            "publishes as test material, so anyone with a clone signs the same "
            "firmware approvals or commands this device would accept. Generate "
            "a signing key that has never left the producer."
        )


def load_raw_ed25519_seed_from_env(env_name: str, *, label: str) -> bytes:
    clean_name = str(env_name or "").strip()
    if not clean_name:
        raise FirmwareCommandError(f"{label} env var name is required")
    raw_value = os.environ.get(clean_name, "")
    if not raw_value:
        raise FirmwareCommandError(f"{label} env var {clean_name!r} is empty")
    try:
        seed = base64.b64decode(raw_value.encode("ascii"), validate=True)
    except Exception as exc:
        raise FirmwareCommandError(
            f"{label} env var {clean_name!r} must be base64"
        ) from exc
    if len(seed) != 32 or base64.b64encode(seed).decode("ascii") != raw_value:
        raise FirmwareCommandError(
            f"{label} env var {clean_name!r} must encode exactly 32 bytes"
        )
    _refuse_published_seed(seed, clean_name, label)
    return seed


def _topic(device_id: str, leaf: str) -> str:
    if not is_firmware_device_id(device_id):
        raise FirmwareCommandPublishError(
            f"device_id is not a valid MQTT fleet identifier: {device_id!r}"
        )
    return f"ori/fw/{device_id}/{leaf}"


def _shut_socket(client: Any) -> None:
    sock_of = getattr(client, "socket", None)
    sock: Any = sock_of() if callable(sock_of) else None
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # Already shut or closed: nothing can be written through it
            # either way, which is all retirement needs.
            pass


def _disconnect_and_stop(client: Any) -> None:
    try:
        client.disconnect()
    finally:
        client.loop_stop()


def _consume(future: Any) -> None:
    if not future.cancelled() and future.exception() is not None:
        logger.debug("[firmware-commands] stopping a retired client failed")


async def _stop_client(client: Any) -> None:
    try:
        await asyncio.to_thread(client.loop_stop)
    finally:
        await asyncio.to_thread(client.disconnect)


def _default_client_factory(**kwargs: Any) -> Any:
    assert mqtt is not None
    callback_api_version = getattr(mqtt, "CallbackAPIVersion", None)
    if callback_api_version is not None:
        kwargs.setdefault("callback_api_version", callback_api_version.VERSION2)
    # A lost connection is never resumed: paho would resend what the client
    # still held, after the runtime reported it failed. The publisher
    # replaces a disconnected client instead.
    kwargs["reconnect_on_failure"] = False
    return mqtt.Client(**kwargs)
