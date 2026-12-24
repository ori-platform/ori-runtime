# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""PC-Ori process manager action (Tier C): terminate user processes safely."""

import logging
import re
from dataclasses import dataclass
from typing import Any

try:
    import psutil

    _PSUTIL_AVAILABLE = True
except Exception:
    psutil = None
    _PSUTIL_AVAILABLE = False

logger = logging.getLogger(__name__)

_SYSTEM_PROCESS_BLOCKLIST = frozenset(
    {
        "kernel",
        "launchd",
        "systemd",
        "init",
        "kthreadd",
        "sshd",
        "cron",
        "cupsd",
        "bluetoothd",
        "configd",
    }
)


#: The longest name an ask shows; a longer one is not asked about.
_SHOWN_NAME_LENGTH = 128


def _shown_name(name: str) -> str:
    """*name*, never cut, with each space or punctuation mark as ``_``, or "".

    Any local process chooses its own name, so it can form no sentence, line,
    link or ``YES-<code>`` in an ask. One with a non-ASCII or control character,
    with no letter or digit, or too long is not shown at all.
    """
    if len(name) > _SHOWN_NAME_LENGTH or not (name.isascii() and name.isprintable()):
        return ""
    word = re.sub(r"[^A-Za-z0-9]", "_", name)
    return word if word.strip("_") else ""


@dataclass(frozen=True)
class ProcessTarget:
    """One running process: equal only at the same pid, name and start time."""

    pid: int
    name: str
    #: psutil's handle, which compares by pid and start time.
    process: Any

    @property
    def shown(self) -> str:
        name = _shown_name(self.name)
        return f"pid {self.pid} ({name})" if name else ""

    @property
    def resource(self) -> dict[str, str]:
        return {"target": f"{self.pid}:{self.process.create_time()}:{self.name}"}


class ProcessManagerAction:
    """Terminate one resolved process after strict safety checks.

    All methods are fail-safe and never raise exceptions to callers.
    """

    def resolve(self, pid: int, name: str) -> ProcessTarget | None:
        """The process at *pid*, or None unless it is running under *name*, its
        start time can be read, and it is not system-owned."""
        requested = str(name or "").strip().lower()
        if not requested or requested in _SYSTEM_PROCESS_BLOCKLIST:
            logger.error("ProcessManagerAction: refusing process name %r", name)
            return None
        if not _PSUTIL_AVAILABLE or psutil is None:
            logger.warning(
                "ProcessManagerAction: psutil is not installed; process control disabled."
            )
            return None
        try:
            process = psutil.Process(int(pid))
            # A handle that could not read the start time compares by pid alone.
            process.create_time()
            actual = str(process.name() or "")
        except Exception as exc:
            logger.error(
                "ProcessManagerAction: pid=%s cannot be identified (%s)",
                pid,
                type(exc).__name__,
            )
            return None
        if actual.strip().lower() != requested:
            logger.error(
                "ProcessManagerAction: name mismatch (pid=%s requested=%r actual=%r)",
                pid,
                name,
                actual,
            )
            return None
        return ProcessTarget(pid=int(pid), name=actual, process=process)

    async def terminate_process(self, target: ProcessTarget) -> bool:
        """Send SIGTERM to *target*; True only when the signal was sent.

        The process at its pid is identified again first. One that is gone, or
        that started at another time or runs under another name, gets none.
        """
        current = self.resolve(target.pid, target.name)
        if current is None or current != target:
            logger.error(
                "ProcessManagerAction: pid=%s is no longer the process resolved "
                "as %r (ended, or pid reuse)",
                target.pid,
                target.name,
            )
            return False
        try:
            current.process.terminate()
            return True
        except Exception as exc:
            logger.error(
                "ProcessManagerAction: could not terminate pid=%s name=%r (%s)",
                target.pid,
                target.name,
                type(exc).__name__,
            )
            return False
