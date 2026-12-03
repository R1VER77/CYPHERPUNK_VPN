"""The pad generator must not quietly become a keystream.

A one-time-pad claim needs key material whose entropy is at least the message's and
independent of it. Two of `padbook`'s three contributions cannot supply that by
construction: the kernel's `getrandom(2)` is a ChaCha20 DRBG and the Nitrokey's `rng` is
"a ChaCha8 stream seeded per boot" (`tools/padbook.py` lines 5, 11, 217). Both expand a
bounded seed, so a pad drawn from them alone has `H(K) <= seed` however many bytes are
taken, and against the unbounded adversary an information-theoretic claim is about, it
collapses to computational. Only the raw jitter leg can carry the claim at all.

`padbook.edge_claim` encodes that discipline, and `docs/INFORMATION_THEORETIC_REVIEW_20261117.md`
enumerates the assumptions still unproven even for the raw leg. Nothing tested the
discipline, so nothing stopped a future edit from routing a pad through `os.urandom`
alone, or dropping the "conditional" qualifier, and voiding even the scoped claim
silently. These tests are that gate. They deliberately prove no entropy property: they
pin where the claim may and may not be made.
"""

import os
import unittest

import padbook


def _raw(h_used=4096.0):
    return {"h_used": h_used}


def _contrib(delivery="in_person", raw=True, h_used=4096.0):
    c = {"delivery": delivery}
    if raw:
        c["raw"] = _raw(h_used)
    return {"m": c}


class EdgeClaimStaysHonest(unittest.TestCase):
    """The claim label tracks what the construction can actually support."""

    def test_kernel_and_nitrokey_alone_are_only_computational(self):
        # No raw leg: both remaining sources are PRG streams, so no IT claim is available
        # however the pad is delivered.
        for delivery in ("in_person", "remote", "post", None):
            self.assertEqual(
                padbook.edge_claim(_contrib(delivery=delivery, raw=False)),
                "computational",
                f"delivery={delivery} with no raw source must stay computational",
            )

    def test_a_raw_source_without_in_person_custody_is_computational(self):
        self.assertEqual(padbook.edge_claim(_contrib(delivery="remote")), "computational")

    def test_a_raw_source_crediting_no_entropy_is_computational(self):
        # h_used == 0 means the assessment counted nothing; the leg is present but empty.
        self.assertEqual(padbook.edge_claim(_contrib(h_used=0)), "computational")
        self.assertEqual(padbook.edge_claim(_contrib(h_used=0.0)), "computational")

    def test_a_chain_is_computational_whatever_its_contributions(self):
        # Ratchet pads are SHA-256 expansions of a finite seed: computational even from a
        # physically random seed (review line 118).
        self.assertEqual(padbook.edge_claim(_contrib(), kind="chain"), "computational")

    def test_the_full_case_is_the_only_one_that_claims_anything_more(self):
        self.assertEqual(padbook.edge_claim(_contrib()), "conditional-information-theoretic")

    def test_the_claim_is_never_unqualified(self):
        # "information-theoretic" without "conditional" would assert the assumptions the
        # review lists as unproven. The qualifier is the claim.
        for kind in ("book", "chain"):
            for c in (_contrib(), _contrib(raw=False), _contrib(delivery="remote")):
                label = padbook.edge_claim(c, kind=kind)
                self.assertIn(label, ("computational", "conditional-information-theoretic"))
                if "information-theoretic" in label:
                    self.assertTrue(
                        label.startswith("conditional-"),
                        f"{label!r} drops the qualifier the review requires",
                    )


class TheRawLegIsActuallyMixedIn(unittest.TestCase):
    """A raw source that does not change the pad is not contributing to it."""

    def test_the_raw_source_changes_the_contribution(self):
        n = 64
        fixed_kernel = lambda k: bytes(k)  # all zeros: isolates the other legs
        nitro = lambda k, _nitropy=None: bytes([0xA5]) * k
        rawfn = lambda k, _raw, _rec: bytes([0x5A]) * k

        without = padbook.contribution_bytes(n, getrandom=fixed_kernel, nitrokey=nitro)
        with_raw = padbook.contribution_bytes(
            n,
            raw=_raw(),
            recorder=object(),
            getrandom=fixed_kernel,
            nitrokey=nitro,
            rawfn=rawfn,
        )
        self.assertEqual(len(without), n)
        self.assertEqual(len(with_raw), n)
        self.assertNotEqual(without, with_raw, "the raw leg must reach the pad, not be dropped")

    def test_a_raw_source_without_its_recorder_is_refused(self):
        # Fail closed: a raw claim with no recorder has no assessment behind it.
        #
        # The kernel and Nitrokey legs are stubbed because `contribution_bytes` draws them
        # before it validates the recorder (padbook.py:341-344). Without the stubs the
        # Nitrokey leg runs first and `nitropy_path` raises RuntimeError on any machine
        # with no token attached, so the test would assert nothing about the refusal and
        # would fail wherever the hardware is absent -- as it did in CI.
        with self.assertRaises(ValueError):
            padbook.contribution_bytes(
                32,
                raw=_raw(),
                recorder=None,
                getrandom=lambda k: bytes(k),
                nitrokey=lambda k, _nitropy=None: bytes(k),
            )

    def test_the_kernel_leg_is_drawn_through_getrandom(self):
        # The standing rule is that all randomness comes from getrandom(2); padbook must
        # keep using it for its kernel leg even though that leg cannot carry the IT claim.
        seen = []

        def spy(k):
            seen.append(k)
            return bytes(k)

        padbook.contribution_bytes(48, getrandom=spy, nitrokey=lambda k, _n=None: bytes(k))
        self.assertEqual(seen, [48], "the kernel leg must still be drawn, once, in full")
        self.assertIs(padbook.contribution_bytes.__defaults__[3], os.urandom)


if __name__ == "__main__":
    unittest.main()
