# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""Hold the stricter ruff rules to a committed list of existing violations.

`[tool.ruff.lint] select` is what every change must already meet. The rules
here are stricter, and the tree does not meet them yet: `Any` in a signature,
too many returns or branches in one function, collapsible conditionals,
needless `else` after `return`, comprehension and idiom slips. A repository
wide rewrite to meet them is out of scope, so each is held where it stands:
new code meets them at once, and existing code meets them when a change
touches it.

The baseline records, per file, how many violations of each rule it holds.
As `scripts/pyright_ratchet.py` does, the check is strict in both directions:
a rise fails, and so does a fall, asking for the baseline to be lowered, so
the room a fix made cannot be spent later.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = REPO_ROOT / "ruff-baseline.json"

#: The ratcheted rules. A code here never also appears in the lint `select`:
#: that list must pass outright, and these are held where they stand.
RULES: tuple[str, ...] = ("ANN401", "PLR0911", "PLR0912", "SIM", "RET", "C4", "PIE")
TREES: tuple[str, ...] = ("ori", "tests", "scripts")

BASELINE_NOTE = (
    "Violations of the ratcheted ruff rules, per file and rule. A count may "
    "only fall: lower it with `python scripts/ruff_ratchet.py --update` when "
    "a change removes violations. A new file or a rise is fixed, not recorded."
)

Counts = dict[str, dict[str, int]]


def run_ruff() -> list[dict]:
    """Every violation of the ratcheted rules, through this interpreter's ruff."""
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--no-cache",
            "--no-fix",
            "--exit-zero",
            "--output-format",
            "json",
            "--select",
            ",".join(RULES),
            *TREES,
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    try:
        violations: list[dict] = json.loads(completed.stdout)
    except json.JSONDecodeError:
        sys.stderr.write("ruff did not produce JSON; is it installed here?\n")
        sys.stderr.write(completed.stdout[-2000:])
        sys.stderr.write(completed.stderr[-2000:])
        raise SystemExit(2) from None
    return violations


def count(violations: list[dict]) -> Counts:
    """Violations per file (repository-relative, POSIX) and rule."""
    per_file: dict[str, Counter[str]] = {}
    for violation in violations:
        path = Path(str(violation.get("filename") or ""))
        try:
            name = path.resolve().relative_to(REPO_ROOT).as_posix()
        except (ValueError, OSError):
            name = path.as_posix()
        per_file.setdefault(name, Counter())[str(violation.get("code"))] += 1
    return {
        name: dict(sorted(rules.items())) for name, rules in sorted(per_file.items())
    }


def compare(current: Counts, recorded: Counts) -> tuple[list[str], list[str]]:
    """(rises, falls), each as `file  rule  before -> now` lines."""
    rises: list[str] = []
    falls: list[str] = []
    for name in sorted(set(current) | set(recorded)):
        now, before = current.get(name, {}), recorded.get(name, {})
        for rule in sorted(set(now) | set(before)):
            a, b = before.get(rule, 0), now.get(rule, 0)
            line = f"    {name}  {rule}  {a} -> {b}"
            if b > a:
                rises.append(line)
            elif b < a:
                falls.append(line)
    return rises, falls


def read_baseline() -> Counts:
    if not BASELINE_PATH.exists():
        sys.stderr.write(f"no baseline at {BASELINE_PATH.name}; run --update\n")
        raise SystemExit(2)
    data = json.loads(BASELINE_PATH.read_text())
    if list(data.get("rules", [])) != list(RULES):
        sys.stderr.write(
            "the baseline was recorded for other rules; re-record it with "
            "--update --allow-raise after changing RULES\n"
        )
        raise SystemExit(2)
    return {
        str(name): {str(rule): int(n) for rule, n in rules.items()}
        for name, rules in data.get("files", {}).items()
    }


def write_baseline(current: Counts) -> None:
    total = sum(sum(rules.values()) for rules in current.values())
    BASELINE_PATH.write_text(
        json.dumps(
            {
                "rules": list(RULES),
                "total": total,
                "files": current,
                "note": BASELINE_NOTE,
            },
            indent=2,
        )
        + "\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ruff stricter-rule ratchet")
    parser.add_argument("--update", action="store_true", help="record the counts")
    parser.add_argument(
        "--allow-raise",
        action="store_true",
        help="with --update, permit recording a rise",
    )
    args = parser.parse_args(argv)

    current = count(run_ruff())
    if args.update and args.allow_raise and not BASELINE_PATH.exists():
        write_baseline(current)
        print("baseline recorded")
        return 0
    recorded = read_baseline()
    rises, falls = compare(current, recorded)

    if args.update:
        if rises and not args.allow_raise:
            print("refusing to record a rise; fix these instead:", file=sys.stderr)
            print(*rises, sep="\n", file=sys.stderr)
            return 1
        write_baseline(current)
        print(f"baseline recorded ({len(falls)} lowered, {len(rises)} raised)")
        return 0

    if rises:
        print("ratcheted ruff violations rose:", file=sys.stderr)
        print(*rises, sep="\n", file=sys.stderr)
        print(
            f"  See them with: ruff check --select {','.join(RULES)} <file>",
            file=sys.stderr,
        )
        return 1
    if falls:
        print("ratcheted ruff violations fell:", file=sys.stderr)
        print(*falls, sep="\n", file=sys.stderr)
        print(
            "  Lower the baseline so the room cannot be spent later:\n"
            "    python scripts/ruff_ratchet.py --update",
            file=sys.stderr,
        )
        return 1
    total = sum(sum(rules.values()) for rules in current.values())
    print(f"ratcheted ruff violations: {total}, baseline unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
