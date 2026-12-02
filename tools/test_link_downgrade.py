"""The paced link never answers the weaker v1 suite unless an operator says so.

`src/link.rs` speaks two handshake versions: v1 (X25519 + ML-KEM-768 + a single
HKDF-SHA256) and v2 (X25519 + ML-KEM-1024 + the dual-PRF HKDF-SHA-512 XOR
HKDF-SHA3-512). Nothing this project ships initiates v1 -- `Initiator` is test-only --
so a v1 offer on a live link is a stale peer or a downgrade attempt. Until
2026-12-01 the responder answered one silently, with no counter and no log, which is
the "zero silent downgrade" failure AGENTS.md forbids.

These pins hold the refusal against the real file, in the source-contract style of
test_mesh_fail_closed.py: if someone removes the guard, loosens the opt-in to a
truthiness check, or makes the refusal invisible, a test fails here first.
"""

import re
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

REPO = TOOLS.parent
LINK = (REPO / "src/link.rs").read_text()


def admit_body() -> str:
    """The body of `fn admit`, which is the only responder dispatch."""
    found = re.search(r"\nfn admit\(.*?\n\) -> Option<Vec<u8>> \{(.*?)\n\}\n", LINK, re.S)
    assert found is not None, "fn admit must stay the single responder dispatch"
    return found.group(1)


class LinkDowngradePins(unittest.TestCase):
    def test_the_responder_refuses_a_v1_offer_before_it_can_answer_one(self):
        body = admit_body()
        self.assertIn(
            "if kind == OFFER && !v1_responder_enabled() {",
            body,
            "the v1 guard must stand in the responder dispatch, not merely exist as a helper",
        )
        guard = body.index("if kind == OFFER && !v1_responder_enabled() {")
        self.assertLess(
            guard,
            body.index("respond(&psks["),
            "the guard must precede the v1 responder call, or it guards nothing",
        )

    def test_a_refused_offer_is_counted_so_the_refusal_is_visible(self):
        self.assertIn("V1_OFFERS_REFUSED.fetch_add(1, Ordering::Relaxed);", admit_body())
        self.assertIn("pub fn v1_offers_refused() -> u64 {", LINK)

    def test_the_opt_in_is_an_exact_match_not_a_truthiness_check(self):
        found = re.search(r"fn v1_responder_from\(value: Option<&str>\) -> bool \{(.*?)\n\}", LINK, re.S)
        self.assertIsNotNone(found, "the parse must stay separable from the environment read")
        self.assertEqual(found.group(1).strip(), 'value == Some("1")')
        for loose in (".is_some()", "unwrap_or", "to_lowercase", '!= Some("0")'):
            self.assertNotIn(loose, found.group(1), f"{loose} would let a stray value downgrade the link")

    def test_nothing_shipped_initiates_v1(self):
        """The guard is safe to default-on only because we never send a v1 offer."""
        self.assertIn("#[cfg_attr(not(test), allow(dead_code))]\nstruct Initiator", LINK)

    def test_the_default_is_refusal(self):
        """No code path enables v1 without the environment variable."""
        callers = re.findall(r"(?<!fn )v1_responder_enabled\(\)", LINK)
        self.assertEqual(len(callers), 1, "exactly one caller decides the policy")
        self.assertIn('v1_responder_from(std::env::var("CPVPN_LINK_V1_RESPONDER")', LINK)


if __name__ == "__main__":
    unittest.main()
