"""The curve25519 stack must stay on the side of RUSTSEC-2026-0620 that is patched.

RUSTSEC-2026-0620 is an arithmetic bug in `curve25519-dalek`'s AVX-512 backend:
`F51x4Unreduced::negate_lazy` adds a 16p bias that underflows for limbs above 2^55, which
corrupts Edwards and Ristretto scalar multiplication on attacker-chosen points. It is
patched in `curve25519-dalek >= 5.1.0`, reached here through `x25519-dalek >= 3.0.0`.

The advisory says "x25519-dalek (x-only multiplication) is unaffected", and x25519-dalek is
this tree's only consumer of curve25519-dalek, so the tree was never exploitable. That is
exactly why a gate is needed rather than a note: an unaffected-today argument rests on two
facts a future edit can silently remove -- that nothing but x25519-dalek consumes
curve25519-dalek, and that the locked version is the patched one. Reasoning that holds by
accident is not a control.

Every lock file is checked, not just the root one. `fuzz/Cargo.lock` is its own resolution
and was missed by the first version of this gate; it matters more than most, because the
`fuzz` CI job is the only one that sets `RUSTC_BOOTSTRAP: 1`, and on 4.x the affected
AVX-512 backend needs a nightly-capable build to be compiled at all.

`TheNoiseHandshakeDrawsFromTheKernel` pins the other half of the upgrade. x25519-dalek 3.0.0
replaced `random_from_rng(rng)` with a `getrandom`-backed `random()`, so the WireGuard
handshake's ephemeral secret now comes from `getrandom(2)` directly instead of through a
userspace RNG wrapper. That is the project's standing randomness rule, and it is now load
bearing on the upgrade, so it is tested rather than assumed.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The advisory's patched floor, and the x25519-dalek release that requires it.
CURVE25519_PATCHED = (5, 1, 0)
X25519_PATCHED = (3, 0, 0)

# Sites that generate a long-lived or per-handshake X25519 secret in the carrier.
NOISE_SOURCES = (
    ROOT / "vendor/gotatun/src/noise/handshake.rs",
    ROOT / "vendor/gotatun/src/noise/mod.rs",
)


def lock_files():
    """Every Cargo.lock that is actually resolved for a build in this repository.

    `target/` holds copies of no consequence. `research/zk-membership` is its own RISC Zero
    workspace on a separate toolchain and is never built here (root `Cargo.toml` excludes
    it), so it is out of scope by the same rule that excludes it from the build.
    """
    return sorted(
        p for p in ROOT.rglob("Cargo.lock") if "target" not in p.parts and "research" not in p.relative_to(ROOT).parts
    )


def _version(name, lock_text):
    """The single locked version of `name`, or None when the crate is absent.

    Raises when the text holds more than one version of the crate: the advisory is
    version-scoped, so a second copy is a finding, not something to pick a winner from.
    """
    found = re.findall(
        r'^\[\[package\]\]\nname = "%s"\nversion = "([^"]+)"' % re.escape(name),
        lock_text,
        re.MULTILINE,
    )
    if not found:
        return None
    if len(set(found)) > 1:
        raise AssertionError(f"{name} is locked at several versions: {sorted(set(found))}")
    return tuple(int(p) for p in found[0].split(".")[:3])


def _curve_consumers(lock_text):
    blocks = re.findall(r"^\[\[package\]\]\n(.*?)(?=\n\[\[package\]\]|\Z)", lock_text, re.S | re.M)
    consumers = set()
    for block in blocks:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        deps = re.search(r"^dependencies = \[(.*?)\]", block, re.S | re.M)
        if name and deps and re.search(r'"curve25519-dalek"', deps.group(1)):
            consumers.add(name.group(1))
    return consumers


class ThePatchedCurveLibraryIsTheOneLocked(unittest.TestCase):
    def test_at_least_the_root_and_fuzz_locks_are_examined(self):
        # Guards every test below from passing because discovery returned nothing.
        found = {p.relative_to(ROOT).as_posix() for p in lock_files()}
        self.assertIn("Cargo.lock", found)
        self.assertIn("fuzz/Cargo.lock", found)

    def test_every_lock_file_is_at_or_above_the_patched_release(self):
        seen = 0
        for lock in lock_files():
            got = _version("curve25519-dalek", lock.read_text())
            if got is None:
                continue
            seen += 1
            self.assertGreaterEqual(
                got,
                CURVE25519_PATCHED,
                f"{lock.relative_to(ROOT)} locks curve25519-dalek {got}, below the "
                f"RUSTSEC-2026-0620 fix {CURVE25519_PATCHED}; the AVX-512 negate_lazy "
                "bias is unpatched there",
            )
        self.assertGreater(seen, 0, "no lock file mentions curve25519-dalek at all")

    def test_every_lock_file_pulls_the_fix_through_x25519_dalek(self):
        for lock in lock_files():
            text = lock.read_text()
            if _version("curve25519-dalek", text) is None:
                continue
            got = _version("x25519-dalek", text)
            self.assertIsNotNone(got, f"{lock.relative_to(ROOT)} has no x25519-dalek")
            self.assertGreaterEqual(got, X25519_PATCHED, f"in {lock.relative_to(ROOT)}")

    def test_x25519_dalek_is_the_only_consumer_of_the_curve_library(self):
        # The "unaffected" argument is x25519-only x-only multiplication. Any other
        # consumer -- ed25519-dalek above all -- reaches the affected Edwards/Ristretto
        # paths and the argument stops holding.
        for lock in lock_files():
            text = lock.read_text()
            if _version("curve25519-dalek", text) is None:
                continue
            self.assertEqual(
                _curve_consumers(text),
                {"x25519-dalek"},
                f"{lock.relative_to(ROOT)}: curve25519-dalek gained a consumer beyond "
                "x25519-dalek, so RUSTSEC-2026-0620's x-only exemption no longer covers it",
            )

    def test_no_ed25519_dalek_is_present(self):
        # Named separately from the consumer check so the failure says which risk arrived.
        for lock in lock_files():
            self.assertIsNone(
                _version("ed25519-dalek", lock.read_text()),
                f"{lock.relative_to(ROOT)}: ed25519-dalek reaches the affected Edwards "
                "paths; re-triage RUSTSEC-2026-0620 before allowing it",
            )

    def test_a_vulnerable_lock_file_is_actually_refused(self):
        # Proves the parser, not just the current locks: the real files passing could also
        # mean the regex matched nothing.
        vulnerable = '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n'
        self.assertEqual(_version("curve25519-dalek", vulnerable), (4, 1, 3))
        self.assertLess((4, 1, 3), CURVE25519_PATCHED)

    def test_an_extra_consumer_is_actually_detected(self):
        text = (
            '[[package]]\nname = "curve25519-dalek"\nversion = "5.1.0"\n\n'
            '[[package]]\nname = "ed25519-dalek"\nversion = "2.1.1"\n'
            'dependencies = [\n "curve25519-dalek",\n]\n'
        )
        self.assertEqual(_curve_consumers(text), {"ed25519-dalek"})

    def test_two_locked_copies_are_a_finding(self):
        doubled = (
            '[[package]]\nname = "curve25519-dalek"\nversion = "5.1.0"\n\n'
            '[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\n'
        )
        with self.assertRaises(AssertionError):
            _version("curve25519-dalek", doubled)


class TheNoiseHandshakeDrawsFromTheKernel(unittest.TestCase):
    def test_no_secret_is_generated_from_a_userspace_rng(self):
        for path in NOISE_SOURCES:
            text = path.read_text()
            self.assertNotIn(
                "random_from_rng",
                text,
                f"{path.relative_to(ROOT)} generates an X25519 secret from a passed-in "
                "RNG; x25519-dalek 3.0.0's random() draws from getrandom(2) instead",
            )
            self.assertNotIn(
                "rand_core::OsRng",
                text,
                f"{path.relative_to(ROOT)} reintroduced the rand_core RNG wrapper",
            )

    def test_the_handshake_still_generates_an_ephemeral_secret(self):
        # Guards the test above from passing because the call site was deleted rather
        # than converted.
        text = (ROOT / "vendor/gotatun/src/noise/handshake.rs").read_text()
        self.assertIn("x25519::ReusableSecret::random()", text)

    def test_gotatun_no_longer_depends_on_rand_core(self):
        manifest = (ROOT / "vendor/gotatun/Cargo.toml").read_text()
        self.assertNotIn("[dependencies.rand_core]", manifest)

    def test_the_getrandom_feature_that_random_needs_is_enabled(self):
        # `random()` is #[cfg(feature = "getrandom")]; without the feature the call site
        # would not compile, so this pins the reason it does.
        manifest = (ROOT / "vendor/gotatun/Cargo.toml").read_text()
        block = re.search(r"\[dependencies\.x25519-dalek\]\n(.*?)(?=\n\[|\Z)", manifest, re.S)
        self.assertIsNotNone(block, "x25519-dalek dependency block missing from gotatun")
        self.assertIn('"getrandom"', block.group(1))


if __name__ == "__main__":
    unittest.main()
