#!/usr/bin/env python3
"""Qualify repeated timing-margin trials from aggregate holdout reports."""

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import random


OBSERVERS = ("timing_sensitivity", "prior_timing_sensitivity", "combined_timing_sensitivity")
REGIONS = frozenset({"us-central1", "europe-west3", "asia-southeast1"})
BOOTSTRAP_SAMPLES = 10000

# The gate needs one passing trial per region, so a manifest legitimately names fewer
# trials than were run. Which attempts were left out is part of the result, not a matter
# for the prose around it: the qualifying manifest was once edited from a failed trial to
# a passing one in the same commit as unrelated work, and nothing in the output said so.
ATTEMPT_GLOB = "SHARED_ACCESS_GCP_*.json"
ATTEMPT_REGIONS = {"US": "us-central1", "EU": "europe-west3", "ASIA": "asia-southeast1"}


def trial_day(report):
    """Use the recorded UTC day even when a runner reports a local offset."""
    started = datetime.fromisoformat(report["timing_margin_trial"]["started"].replace("Z", "+00:00"))
    if started.utcoffset() is None:
        raise ValueError("trial start requires a UTC offset")
    return started.astimezone(timezone.utc).date()


def upper_bound(captures):
    """Conservative maximum of one-sided Wilson and whole-capture bootstrap estimates."""
    total_hits = sum(hits for hits, _ in captures)
    attempts = sum(events for _, events in captures)
    score = total_hits / attempts
    z = 1.6448536269514722
    z2 = z * z
    wilson = (score + z2 / (2 * attempts) + z * math.sqrt((score * (1 - score) + z2 / (4 * attempts)) / attempts)) / (
        1 + z2 / attempts
    )
    rng = random.Random(0)  # noqa: S311 - reproducible resampling
    samples = []
    for _ in range(BOOTSTRAP_SAMPLES):
        sample = rng.choices(captures, k=len(captures))
        samples.append(sum(hits for hits, _ in sample) / sum(events for _, events in sample))
    samples.sort()
    return dict(top1=score, events=attempts, upper_95=max(wilson, samples[math.ceil(0.95 * BOOTSTRAP_SAMPLES) - 1]))


def attempt_region(path):
    """The region an attempt report is named for, or None when its name does not say."""
    for token, region in ATTEMPT_REGIONS.items():
        if f"_GCP_{token}_" in path.name:
            return region
    return None


def attempt_ledger(directory, used_digests):
    """Every trial report in `directory`, split into the ones this manifest used and the rest.

    A report is matched by its `capture_sha256`, not by its path, so renaming or copying a
    file cannot move an attempt between the two lists.
    """
    considered, excluded = [], []
    for path in sorted(Path(directory).glob(ATTEMPT_GLOB)):
        try:
            doc = json.loads(path.read_text())
            trial = doc["timing_margin_trial"]
            digest = doc["capture_sha256"]
        except (OSError, ValueError, KeyError, TypeError):
            continue  # an aggregate or qualification file, not a single trial
        row = dict(
            report=path.name,
            region=attempt_region(path),
            utc_day=str(trial_day(doc)),
            seed=trial.get("seed"),
            passed=bool(trial.get("passed")),
            failed_checks=sorted(k for k, ok in (trial.get("checks") or {}).items() if not ok),
            mix_seconds=(doc.get("mix") or {}).get("mix_seconds"),
        )
        (considered if digest in used_digests else excluded).append(row)
    return considered, excluded


def qualify(trials, *, attempts_dir=None):
    """Aggregate run evidence without treating repeated or sparse trials as qualification."""
    if not trials:
        raise ValueError("at least one trial is required")
    rows = [trial["report"] for trial in trials]
    if len({report["capture_sha256"] for report in rows}) != len(rows):
        raise ValueError("duplicate capture")
    checks = {
        "three_days": len({trial_day(report) for report in rows}) >= 3,
        "distinct_seeds": len({report["timing_margin_trial"]["seed"] for report in rows}) == len(rows),
        "gcp_regions": REGIONS <= {trial["region"] for trial in trials},
        "720_requests_each": all(report["mix"]["request_count"] >= 720 for report in rows),
        "single_trial_gates": all(report["timing_margin_trial"]["passed"] for report in rows),
    }
    observers = {}
    for observer in OBSERVERS:
        blocks_by_run = [report["mix"][observer]["time_blocks"] for report in rows]
        captures = []
        block_margin = True
        for blocks, report in zip(blocks_by_run, rows, strict=True):
            hits = sum(block["top1_hits"] for block in blocks)
            events = sum(block["events"] for block in blocks)
            if events != report["mix"]["arrivals"] or not 0 <= hits <= events or not events:
                raise ValueError("invalid observer aggregate")
            captures.append((hits, events))
            block_margin &= len(blocks) == 5 and all(
                b["events"] >= 50 and 0 <= b["top1_hits"] <= 0.08 * b["events"] for b in blocks
            )
        result = upper_bound(captures)
        result["each_block_at_most_8_percent"] = block_margin
        result["passed"] = block_margin and result["upper_95"] < 0.1
        observers[observer] = result
    result = dict(
        schema=1,
        scope="timing-margin mix pilot; GCP remains one provider",
        trials=len(rows),
        checks=checks,
        observers=observers,
        passed=all(checks.values()) and all(result["passed"] for result in observers.values()),
    )
    if attempts_dir is not None:
        considered, excluded = attempt_ledger(attempts_dir, {report["capture_sha256"] for report in rows})
        result["attempts_considered"] = considered
        result["attempts_excluded"] = excluded
        result["attempts_total"] = len(considered) + len(excluded)
    return result


def main():
    """Read a manifest of region and report paths and write an aggregate result."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="JSON list of objects with region and report path")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--attempts-dir",
        type=Path,
        help="directory of trial reports to record as the attempt ledger (default: the directory --out is written to)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing --out (refused by default so a qualification result is never replaced silently)",
    )
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    trials = [
        dict(region=row["region"], report=json.loads((args.manifest.parent / row["report"]).read_text()))
        for row in manifest
    ]
    attempts_dir = args.attempts_dir if args.attempts_dir is not None else args.out.parent
    result = qualify(trials, attempts_dir=attempts_dir if attempts_dir.is_dir() else None)
    # Refusing to overwrite is right - this file is evidence - but `open("x")` made a
    # re-run fail with a bare FileExistsError and no way through, so a second attempt
    # had to delete the previous result by hand.
    if args.out.exists() and not args.force:
        raise SystemExit(
            f"{args.out} already exists; move it aside or pass --force to replace it "
            "(the previous result is evidence, so it is not overwritten by default)"
        )
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
