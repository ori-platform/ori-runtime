# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Refuse a re-run that would silently move an installation to another target.

The target an installed release was built for is the `target` of the verified
manifest the installer left in it. A host that gains a newer supported
interpreter makes the installer detect a different target; activating a release
built for it is refused unless the operator passes `--allow-target-change`.
"""

from __future__ import annotations

from pathlib import Path

from ori.security.release_bundles import installed_release_target
from ori.security.release_signature import ReleaseBundleError


def admit_target(active: Path | None, incoming: Path, target: str | None) -> None:
    """Refuse, as `target_changed`, activating *incoming* on another target than
    the *active* release was installed for.

    *target* is what a newly built *incoming* release would be built for; None
    compares nothing, which is how an allowed change is carried. An *incoming*
    release already installed keeps the target it was built for. Nothing is
    compared when either side has no recorded target.
    """
    if target is None or active is None:
        return
    recorded = installed_release_target(active)
    # A kept release keeps the target it was built for; an unsafe destination
    # is not read here, and is refused by the installer after this check.
    kept = incoming.is_dir() and not incoming.is_symlink()
    arriving = installed_release_target(incoming) if kept else target
    if recorded is not None and arriving is not None and arriving != recorded:
        raise ReleaseBundleError(
            "target_changed",
            f"the active release was installed for {recorded} and this run would "
            f"activate {arriving}; pass --allow-target-change to switch",
        )


def admit_upgrade(
    version: str,
    previous: Path | None,
    destination: Path,
    allow_downgrade: bool,
    target: str | None,
) -> None:
    """Refuse a downgrade, then a target change: the target check follows every
    earlier refusal, which keeps its own code, and comes before any build."""
    from ori.installer.linux import LinuxInstallError, _version_key

    older = previous is not None and _version_key(version) < _version_key(previous.name)
    if older and not allow_downgrade:
        raise LinuxInstallError(
            "downgrade_forbidden", "use explicit downgrade approval"
        )
    admit_target(previous, destination, target)
