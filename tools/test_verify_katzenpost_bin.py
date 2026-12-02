#!/usr/bin/env python3
"""A mix trial is only evidence about the pinned release if it ran the pinned programs."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_katzenpost_bin import main, pinned, verify  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class VerifyKatzenpostBin(unittest.TestCase):
    def sources(self, directory, programs):
        """A SOURCES.json pinning exactly `programs`."""
        path = Path(directory) / "SOURCES.json"
        path.write_text(
            json.dumps(
                {
                    "katzenpost": {
                        "version": "v0.0.110",
                        "revision": "b" * 40,
                        "programs": programs,
                    }
                }
            )
        )
        return path

    def test_the_real_sources_file_pins_every_program_the_build_script_builds(self):
        version, revision, programs = pinned()
        self.assertEqual(version, "v0.0.110")
        self.assertEqual(len(revision), 40)
        built = (ROOT / "third_party" / "katzenpost" / "build.sh").read_text()
        listed = next(
            line.split("=", 1)[1].strip().strip('"') for line in built.splitlines() if line.startswith("PROGRAMS=")
        )
        self.assertEqual(sorted(listed.split()), sorted(programs), "build.sh and SOURCES.json disagree")
        # Every hash is a full SHA-256, not a placeholder.
        for name, digest in programs.items():
            self.assertRegex(digest, r"\A[0-9a-f]{64}\Z", name)

    def test_a_matching_directory_verifies_and_names_the_pinned_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            body = b"the pinned program"
            digest = hashlib.sha256(body).hexdigest()
            src = self.sources(tmp, {"kpclientd": digest})
            binaries = Path(tmp) / "bin"
            binaries.mkdir()
            (binaries / "kpclientd").write_bytes(body)
            report = verify(binaries, sources=src)
            self.assertTrue(report["verified"])
            self.assertEqual(report["katzenpost_version"], "v0.0.110")
            self.assertEqual(report["programs"]["kpclientd"]["status"], "match")

    def test_a_substituted_or_missing_program_refuses_rather_than_running_the_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = hashlib.sha256(b"pinned").hexdigest()
            src = self.sources(tmp, {"kpclientd": good, "server": good})
            binaries = Path(tmp) / "bin"
            binaries.mkdir()
            # One substituted, one absent.
            (binaries / "kpclientd").write_bytes(b"something else entirely")
            report = verify(binaries, sources=src)
            self.assertFalse(report["verified"])
            self.assertEqual(report["programs"]["kpclientd"]["status"], "mismatch")
            self.assertEqual(report["programs"]["server"]["status"], "missing")
            self.assertIsNone(report["programs"]["server"]["actual"])

    def test_an_empty_pin_list_is_an_error_not_a_vacuous_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = self.sources(tmp, {})
            with self.assertRaisesRegex(ValueError, "no katzenpost program hashes"):
                verify(Path(tmp), sources=src)

    def test_asking_for_a_program_that_is_not_pinned_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = self.sources(tmp, {"kpclientd": hashlib.sha256(b"x").hexdigest()})
            with self.assertRaisesRegex(ValueError, "not pinned"):
                verify(Path(tmp), programs=["kpclientd", "invented"], sources=src)

    def test_the_command_exits_nonzero_on_a_directory_that_does_not_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            self.assertEqual(main([tmp, "--json", str(out)]), 1)
            self.assertFalse(json.loads(out.read_text())["verified"])


if __name__ == "__main__":
    unittest.main()
