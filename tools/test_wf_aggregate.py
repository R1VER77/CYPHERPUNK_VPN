"""The committed WF aggregate must be derived from the raw run, never disagree with its verdict."""

import json
from pathlib import Path
import unittest

import wf_aggregate

ROOT = Path(__file__).resolve().parents[1]
COMMITTED = ROOT / "docs/evidence/WF_REPLICATION_WIRECLOCK_20261128.json"


def raw_variant(name, *, windows=2, invalid=0, unexpected_protection=0, unexpected_outgoing=0):
    """A raw per-variant block with `windows` capture windows, some of them flawed."""
    evidence = []
    for index in range(windows):
        evidence.append(
            {
                "round": 1,
                "site": f"site{index}.example",
                "status": "ok",
                "capture_validity": {"valid": index >= invalid},
                "protection_observations": {
                    # An unprotected control arm reports all_samples_protected false for
                    # every window; the count must key on unexpected_samples instead.
                    "all_samples_protected": False,
                    "control_samples_valid": True,
                    "unexpected_samples": 0 if index >= unexpected_protection else 1,
                },
            }
        )
    return {
        "chance": 0.05,
        "cost": {"attempts": windows, "success": windows, "status_counts": {"ok": windows}},
        "windows": windows,
        "excluded": [],
        "sources": [{"capture": {"unexpected_outgoing": unexpected_outgoing}}],
        "window_evidence": evidence,
        "views": {
            "both": {
                "primary": {
                    "accuracy": 0.05,
                    "ci95_round_bootstrap": [0.0, 0.1],
                    "p_value": 0.5,
                    "p_holm_all_nine_primary_views": 0.9,
                    "evaluated": windows,
                    "excluded": 0,
                    "by_site": {"dropped": "detail"},
                },
                "secondary": {"accuracy": 0.04},
                "seconds": 12.5,
            }
        },
    }


def raw_result(**variant_kwargs):
    """A complete raw result carrying one named variant."""
    return {
        "status": "complete",
        "method": {"permutations": 1000},
        "local_acceptance": {"status": "failed", "promotes_default": False, "checks": {}},
        "paired_against_control": {"relay30": {"pairs": 2}},
        "variants": {"relay30": raw_variant("relay30", **variant_kwargs)},
    }


class AggregateRecord(unittest.TestCase):
    def test_a_partial_or_incomplete_raw_result_is_refused(self):
        running = raw_result()
        running["status"] = "running"
        with self.assertRaises(ValueError):
            wf_aggregate.aggregate(running, date_utc="2026-11-29", host="h", source_commit="c")
        for missing in ("local_acceptance", "paired_against_control", "variants"):
            truncated = raw_result()
            del truncated[missing]
            with self.assertRaises(ValueError):
                wf_aggregate.aggregate(truncated, date_utc="2026-11-29", host="h", source_commit="c")

    def test_views_keep_the_primary_analysis_and_drop_per_site_detail(self):
        record = wf_aggregate.aggregate(raw_result(), date_utc="2026-11-29", host="h", source_commit="c")
        view = record["variants"]["relay30"]["views"]["both"]
        self.assertEqual(set(view), set(wf_aggregate.VIEW_FIELDS))
        self.assertEqual(view["accuracy"], 0.05)
        self.assertEqual(view["p_holm_all_nine_primary_views"], 0.9)

    def test_an_already_flat_view_survives_a_second_aggregation_unchanged(self):
        once = wf_aggregate.aggregate(raw_result(), date_utc="2026-11-29", host="h", source_commit="c")
        twice = wf_aggregate.aggregate(
            {**once, "method": {"permutations": 1000}},
            date_utc="2026-11-29",
            host="h",
            source_commit="c",
        )
        self.assertEqual(once["variants"]["relay30"]["views"], twice["variants"]["relay30"]["views"])

    def test_the_window_counts_follow_the_same_predicates_as_local_acceptance(self):
        record = wf_aggregate.aggregate(
            raw_result(windows=4, invalid=1, unexpected_protection=2, unexpected_outgoing=3),
            date_utc="2026-11-29",
            host="h",
            source_commit="c",
        )
        variant = record["variants"]["relay30"]
        self.assertEqual(variant["capture_windows_total"], 4)
        self.assertEqual(variant["invalid_capture_windows"], 1)
        self.assertEqual(variant["unexpected_protection_windows"], 2)
        self.assertEqual(variant["underlay_audit_failures"], 1)

    def test_a_clean_run_reports_no_flawed_windows(self):
        variant = wf_aggregate.aggregate(raw_result(windows=3), date_utc="2026-11-29", host="h", source_commit="c")[
            "variants"
        ]["relay30"]
        self.assertEqual(
            (
                variant["invalid_capture_windows"],
                variant["unexpected_protection_windows"],
                variant["underlay_audit_failures"],
            ),
            (0, 0, 0),
        )

    def test_the_derived_record_matches_the_committed_evidence_shape(self):
        committed = json.loads(COMMITTED.read_text())
        derived = wf_aggregate.aggregate(raw_result(), date_utc="2026-11-28", host="h", source_commit="c")
        self.assertEqual(set(derived), set(committed))
        self.assertEqual(
            set(derived["variants"]["relay30"]),
            set(committed["variants"]["relay30"]),
        )
        self.assertEqual(
            set(derived["variants"]["relay30"]["views"]["both"]),
            set(committed["variants"]["relay30"]["views"]["both"]),
        )


if __name__ == "__main__":
    unittest.main()
