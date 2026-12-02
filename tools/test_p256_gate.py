"""No new NIST P-256 dependency reaches production code unnoticed.

AGENTS.md: "Never introduce new NIST P-256 dependencies. Use SafeCurves (`Ed25519`,
`X25519`, `X448`) strictly as classical legs inside hybrids, never standalone where PQ is
required."

Until 2026-12-01 that rule had no automated gate: tools/test_curve_inventory.py *records*
where P-256 appears and asserts the scan still finds it, which documents the surface but
cannot stop a new one appearing. This module is the gate. Every production file that
mentions P-256 must be named below with the reason it is allowed; a new file fails here.

Adding an entry is a deliberate act that should be argued in the pull request, not a
formality -- the three standing reasons are the CTAP 2.x PIN/UV channel (the FIDO2 spec's
own, not ours), the cloak's facade certificate (camouflage, never protection), and keys
generated so a test can prove they are refused.
"""

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from test_curve_inventory import scan_tree  # noqa: E402  (path set above)

PRIMITIVE = "P-256/ES256"

# file -> why this one is allowed to mention P-256.
ALLOWED: dict[str, str] = {
    # --- CTAP 2.x PIN/UV: the FIDO2 specification's own key agreement, not a choice of ours.
    "src/config.rs": "ES256 is one of the two accepted FIDO2 device-key formats (uncompressed P-256 point)",
    "src/session_auth.rs": "verifies ES256 FIDO2 assertions; the session itself is authenticated by ML-DSA-65",
    "tools/session_auth.py": "parses the enrolled credential's COSE key; ES256 and EdDSA only, others refused",
    "tools/hwkey.py": "the CTAP PIN/UV protocol 1/2 P-256 ECDH channel, flagged not blocked (ROADMAP section 3)",
    # --- Camouflage, deliberately classical.
    "tools/managed_profile.py": "the HTTP/3 cloak's facade certificate, which must look like a web server's; "
    "the tunnel is gated on X25519MLKEM768 regardless, so this key protects nothing",
    # --- Generated so a test can prove it is refused.
    "tools/provision.py": "generates an ECDSA P-256 key for the refusal tests",
    "tools/session_auth_vectors.py": "software ES256 signer for the hardware-session test vectors",
    # --- Prose only: these name P-256 to describe the CTAP boundary, and use none.
    "src/bin/cypherpunk-vpn-mixnode.rs": "comment recording that the SECP256R1 groups are deliberately NOT offered",
    "tools/device_compatibility_lab.py": "comment describing the CTAP USB channel",
    "tools/handshake_accounting.py": "accounting rows describing the CTAP PIN/UV channel",
    "tools/vault_vm.py": "boundary description string for the Basic tier",
}


class P256Gate(unittest.TestCase):
    def test_no_production_file_uses_p256_without_a_recorded_reason(self):
        found = set(scan_tree()["production"].get(PRIMITIVE, []))
        new = sorted(found - set(ALLOWED))
        self.assertEqual(
            new,
            [],
            "new NIST P-256 dependency in production code, which AGENTS.md forbids: "
            f"{new}. If it is genuinely unavoidable (a CTAP or camouflage boundary), add it "
            "to ALLOWED in this file with the reason, and add the matching row to "
            "tools/test_curve_inventory.py.",
        )

    def test_the_allow_list_has_no_dead_entries(self):
        """A file that stopped using P-256 must leave the list, or the list stops meaning anything."""
        found = set(scan_tree()["production"].get(PRIMITIVE, []))
        stale = sorted(set(ALLOWED) - found)
        self.assertEqual(stale, [], f"these no longer mention P-256 and should be removed from ALLOWED: {stale}")

    def test_every_exception_states_a_reason(self):
        for path, reason in ALLOWED.items():
            self.assertGreater(len(reason), 20, f"{path} needs a real reason, not a placeholder")

    def test_the_mixnode_fetcher_does_not_offer_a_nist_group(self):
        """The one site fixed on 2026-12-01: it used the unrestricted aws-lc-rs default
        provider, whose group list includes SECP256R1 and SECP256R1MLKEM768."""
        src = (TOOLS.parent / "src/bin/cypherpunk-vpn-mixnode.rs").read_text()
        self.assertIn("provider.kx_groups = vec![", src, "the fetcher must pin its own group list")
        groups = src.split("provider.kx_groups = vec![", 1)[1].split("];", 1)[0]
        self.assertNotIn("SECP256R1", groups.upper(), "a NIST group must never be offered")
        self.assertIn("X25519MLKEM768", groups)


if __name__ == "__main__":
    unittest.main()
