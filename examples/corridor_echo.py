"""End-to-end corridor echo short-test-box replay.

Run with::

    PYTHONPATH=/workspace python3 examples/corridor_echo.py

It runs the two legal installation arrangements and the conflict /
revocation / redo acceptance sequence, prints the human-readable audit report,
and writes the structured state to ``corridor_echo_result.json`` in the
repository root.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from privacy_desk.corridor import run_corridor_demo


def _all_checks_true(checks: dict) -> bool:
    for key, value in checks.items():
        if isinstance(value, bool):
            if not value:
                return False
        elif isinstance(value, dict):
            if not _all_checks_true(value):
                return False
        # Structured trace/derivation data is inspected by the test suite.
    return True


def main() -> int:
    runs = run_corridor_demo()
    root = Path(__file__).resolve().parents[1]
    out_path = root / "corridor_echo_result.json"
    out_path.write_text(
        json.dumps(
            [{"name": run.name, **run.data} for run in runs],
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    for run in runs:
        print(run.render())
        print()

    failed = [run.name for run in runs if not _all_checks_true(run.data.get("checks", {}))]
    print(f"structured result written: {out_path}")
    if failed:
        print(f"FAILED corridor checks: {failed}", file=sys.stderr)
        return 1
    print("all corridor replay checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
