#!/usr/bin/env python3
"""Print one mix_holdout trial report's gate results, so a failed trial reads at a glance.

Used by the Day 3 qualification runners, which now collect a report whether its gate
passed or failed: a failure that misses one gate by a single hit is the most useful
result in the set, and it used to be discarded with the disposable VM.
"""

import json
from pathlib import Path
import sys


def summarise(path: Path) -> int:
    """Print the trial's gates. Returns 0 if it passed, 1 if it did not, 2 if unreadable."""
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        print(f"  unreadable report {path}: {e}", file=sys.stderr)
        return 2
    trial = doc.get("timing_margin_trial")
    if not isinstance(trial, dict):
        print(f"  {path} carries no timing_margin_trial", file=sys.stderr)
        return 2
    passed = trial.get("passed")
    print(f"  timing_margin_trial.passed = {passed}")
    checks = trial.get("checks")
    if isinstance(checks, dict):
        for gate, ok in sorted(checks.items()):
            print(f"    {'PASS' if ok else 'FAIL'}  {gate}")
        failed = sorted(g for g, ok in checks.items() if not ok)
        if failed:
            print(f"  failed gate(s): {', '.join(failed)}")
    if trial.get("seed") is not None:
        print(f"  seed = {trial['seed']}  started = {trial.get('started')}")
    return 0 if passed else 1


def main(argv: list[str]) -> int:
    """Summarise the one report named on the command line."""
    if len(argv) != 1:
        print("usage: mix_trial_summary.py REPORT.json", file=sys.stderr)
        return 2
    return summarise(Path(argv[0]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
