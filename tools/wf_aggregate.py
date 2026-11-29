#!/usr/bin/env python3
"""Reduce a raw wf_replication.py result to the committed aggregate evidence record.

`tools/wf_replication.py` writes a full result (hundreds of KiB) carrying one
`window_evidence` entry per capture window and a per-source capture audit. The
record committed under `docs/evidence/` is an aggregate of that: the acceptance
verdict and paired comparison verbatim, the per-variant cost block verbatim, the
primary classifier view for each direction, and counts standing in for the
per-window detail.

Deriving that aggregate here, rather than trimming it by hand, keeps the
committed evidence reproducible from the raw run: the counts are defined by the
same predicates `local_acceptance` uses, so the aggregate cannot disagree with
the verdict beside it.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

VIEW_FIELDS = (
    "accuracy",
    "ci95_round_bootstrap",
    "p_value",
    "p_holm_all_nine_primary_views",
    "evaluated",
    "excluded",
)


def _primary(view: dict) -> dict:
    """The primary analysis of one direction view, from a raw or already-flat record."""
    return view.get("primary", view)


def invalid_capture_windows(variant: dict) -> int:
    """Windows whose capture was not valid evidence (`no_invalid_capture_windows`)."""
    excluded = len(variant.get("excluded") or ())
    return excluded or sum(
        1 for window in variant.get("window_evidence") or () if not (window.get("capture_validity") or {}).get("valid")
    )


def underlay_audit_failures(variant: dict) -> int:
    """Sources whose capture saw unexpected outgoing metadata (`underlay_metadata_audit`)."""
    return sum(
        1 for source in variant.get("sources") or () if (source.get("capture") or {}).get("unexpected_outgoing") != 0
    )


def unexpected_protection_windows(variant: dict) -> int:
    """Windows that recorded a protection sample which should not have been there.

    Counted from `unexpected_samples` rather than `all_samples_protected`, because the
    latter is role-dependent: the undefended control is unprotected by construction and
    reports `all_samples_protected: false` for every window, while its own validity
    lives in `control_samples_valid`. `unexpected_samples` means the same thing for
    every arm, so the count is comparable across them.
    """
    return sum(
        1
        for window in variant.get("window_evidence") or ()
        if (window.get("protection_observations") or {}).get("unexpected_samples", 0)
    )


def aggregate(raw: dict, *, date_utc: str, host: str, source_commit: str) -> dict:
    """The aggregate evidence record for a completed raw replication result."""
    if raw.get("status") != "complete":
        raise ValueError(f"refusing to aggregate a partial result: status={raw.get('status')!r}")
    for key in ("local_acceptance", "paired_against_control", "variants"):
        if key not in raw:
            raise ValueError(f"raw result is missing {key!r}")

    variants = {}
    for name, variant in raw["variants"].items():
        views = {
            view: {field: _primary(body)[field] for field in VIEW_FIELDS if field in _primary(body)}
            for view, body in (variant.get("views") or {}).items()
        }
        variants[name] = {
            "chance": variant["chance"],
            "cost": variant["cost"],
            "capture_windows_total": variant.get("windows", len(variant.get("window_evidence") or ())),
            "invalid_capture_windows": invalid_capture_windows(variant),
            "underlay_audit_failures": underlay_audit_failures(variant),
            "unexpected_protection_windows": unexpected_protection_windows(variant),
            "views": views,
        }

    return {
        "schema": 1,
        "date_utc": date_utc,
        "host": host,
        "source_commit": source_commit,
        "attempts": sum(v["cost"]["attempts"] for v in raw["variants"].values()),
        "permutations": (raw.get("method") or {}).get("permutations", raw.get("permutations")),
        "status": raw["status"],
        "local_acceptance": raw["local_acceptance"],
        "paired_against_control": raw["paired_against_control"],
        "variants": variants,
    }


def main() -> None:
    """Write the aggregate evidence record for a raw replication result."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path, help="raw replication-result.json from the run")
    parser.add_argument("--out", type=Path, required=True, help="aggregate record to write")
    parser.add_argument("--date-utc", required=True, help="UTC collection date, YYYY-MM-DD")
    parser.add_argument("--host", required=True, help="one line describing the measurement host")
    parser.add_argument("--source-commit", required=True, help="the signed commit measured")
    args = parser.parse_args()

    record = aggregate(
        json.loads(args.raw.read_text()),
        date_utc=args.date_utc,
        host=args.host,
        source_commit=args.source_commit,
    )
    args.out.write_text(json.dumps(record, indent=1) + "\n")
    checks = record["local_acceptance"]
    print(f"wrote {args.out} (acceptance={checks['status']}, promotes_default={checks['promotes_default']})")


if __name__ == "__main__":
    main()
