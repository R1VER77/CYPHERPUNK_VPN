# Lattice risk review, 1 December 2026

A standing assessment of what the 30 November 2026 Module-LWE results mean for this project,
The published analysis gives no practical attack on the deployed parameter sets. The review tracks the risk of relying on one post-quantum family.

Companion to [PQ_INVENTORY.md](PQ_INVENTORY.md), which remains the authoritative per-layer
record. This file adds only the risk analysis and the trigger conditions.

## What was published

On 30 November 2026 Anthropic released four lattice-cryptography papers with Lean 4
formalizations at [`anthropics/formal-math/lattices`](https://github.com/anthropics/formal-math/tree/main/lattices).
The results were found by an internal research model; the formalization was written by AI
models and machine-checked against Lean's three standard axioms (`propext`,
`Classical.choice`, `Quot.sound`). The headline paper is *"Galactic quasi-polynomial quantum
algorithms for integral and module lattices"*, which gives a quantum algorithm for **search
Module-LWE** over power-of-two cyclotomic rings. ML-KEM and ML-DSA use module-lattice
assumptions. The optional paced-link v3 HQC leg uses a code-based assumption, and the
shared-access pilot also uses a hash-based signature.

Machine-checked means the proofs prove the stated theorems. It does not mean the formal
statements say what the paper titles say — Anthropic's own repository puts that judgement on
the reader, and the CSA notes that formalization "accelerates verification of correctness but
not of practical impact."

## What the results do not do

| Limit | Detail |
|---|---|
| Asymptotic, not practical | Anthropic: *"The results are asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA."* The term *galactic* is used deliberately. |
| Wrong scaling axis | The speedup accrues as the ring **degree `n`** grows. ML-KEM and ML-DSA fix `n = 256` and reach higher security levels by raising the **rank `k`** instead. The cost is exponential in `k`. |
| Far outside reach | The formalized bound is `2^(O(k^8 · log²n))`. CIRG states that even 2^1000 quantum operations would fall far below the cost against the *smallest* parameter sets, ML-KEM-512 and ML-DSA-44. |
| Wrong degree by orders of magnitude | The CSA reads the ML-KEM-like key-recovery theorem as applying only to families with ring degree at least `2^29`, against 256 in the standard. |
| Search, not decision | The result concerns **search** Module-LWE. ML-KEM's security proof is over the **decision** variant. |
| No classical improvement | Anthropic reports no improvement to classical attacks on mainstream lattice systems, and no quantum improvement against unstructured lattices. |
| Extension attempted and failed | Anthropic reports it tried to turn the method into a practical attack on deployed schemes and could not. |

Cloudflare's assessment, cited by the CSA, is that a straightforward implementation would need
at least billions of logical qubits, and that quantum computers remain far more likely to break
elliptic curves and RSA before lattices.

## What they do change

CIRG: *"it is reasonable to expect that the attack will be improved in the near future."* The
exposure is **concentration risk**, not a break. Both CIRG and the CSA recommend the same four
things: continue the post-quantum transition without delay, choose the highest security level
each application supports, build algorithm agility, and hybridise across **distinct
mathematical families**.

The last of those is the one that bites here. The CSA states plainly that *"classical-plus-lattice
hybrids do not hedge against a quantum attacker"* — against an adversary with a quantum
computer, a classical leg contributes nothing, so a hybrid with one post-quantum leg has no
post-quantum redundancy at all.

`AGENTS.md` already commits this project to the same doctrine: *"Post-quantum standards are
early-stage and individual algebraic families may break. Whenever practical, combine independent
cryptographic families … so breaking any single assumption does not undo protection."* The
recipe it names for key exchange, `X25519 + X448 + ML-KEM-1024`, is three legs of which
**one** is post-quantum. X25519 and X448 both fall to Shor.

## Our exposure, per surface

Derived from the enforcement sites, not from prose. "PQ families" counts only legs that
survive a quantum adversary.

| Surface | PQ families | Enforced at | Exposure if Module-LWE falls |
|---|---|---|---|
| Inner and outer QUIC tunnels | **1** (lattice) — `X25519MLKEM768` | `src/tls.rs` `provider`, pinned post-handshake at `src/tls.rs:276-281` | **Highest.** Carries user traffic; harvest-now-decrypt-later applies, so a future break is retroactive against traffic recorded today. |
| Cloak front | **1** (lattice) — same group | `src/cloak.rs` `quic_hybrid`, `tls_hybrid` | Same as the tunnels; the v2 role proof is symmetric over the hybrid exporter, so it inherits the exchange's security. |
| Links between servers | Default v2 has **1** (lattice). Optional v3 adds HQC-256 for **2** (lattice and code-based). | `src/link.rs` `session_keys_v2`, `session_keys_v3` | Default v2 has one post-quantum KEM assumption despite its dual-hash KDF. The `hqc` feature is off by default. |
| Carrier PSK sealing | **1** (lattice) — ML-KEM-768 via `kem_seal` | `tools/keyguard.py` | Retroactive. `kem_seal_v2` (X448 + ML-KEM-1024 + dual KDF) exists and is tested but is not yet on the live enrollment path. |
| Oblivious control plane | **1** (lattice) — HPKE ML-KEM-768 + X25519 | `tools/ohttp.py` | Retroactive but low-value traffic. |
| TLS authentication | **1** (lattice) — ML-DSA-65, sole accepted scheme | `src/tls.rs:52`, asserted at `:54-78` | **Not retroactive.** Forging needs a cryptographically relevant quantum computer live at connection time. |
| Enrollment signatures | **1** PQ + 1 classical — ML-DSA-65 **and** FIDO2 COSE | `tools/managed_profile.py` | Not retroactive; the classical half adds copied-key protection, not quantum protection. |
| Shared-access pilot | **2** (lattice + hash) — ML-DSA-87 ∧ SLH-DSA ∧ Ed25519 | `tools/shared_pq.py:259-311` | **Correct already.** Disabled by default and not on the data plane. |

## Which gap is urgent

[PQ_INVENTORY.md's "Which failures may wait"](PQ_INVENTORY.md#which-failures-may-wait)
taxonomy already settles this, and the same rule decides the order of work here:

- **Key exchange is silent and retroactive.** Traffic recorded today is decrypted later. A
  second post-quantum KEM family is the urgent work, and it has to be added *before* a break,
  not after, because adding it afterwards does nothing for what was already captured. The CSA
  makes the same point: agility *"cannot retroactively protect long-lived data already
  encrypted under an affected scheme and captured by an adversary."*
- **Signatures are loud and live.** Forging an ML-DSA-65 certificate needs a quantum computer
  at the moment of the connection. There is no harvest-now equivalent, so a second signature
  family is scheduled work, prioritised to long-lived, low-volume keys — which is also the
  CSA's advice, since SLH-DSA's cost suits root and release keys rather than high-volume
  session leaves.

## Trigger conditions

Any of the following moves this from hedge to incident and should reopen this file:

1. A result that applies at ring degree `n = 256`, rather than asymptotically in `n`.
2. Any improvement removing or materially reducing the `k^8` term in the exponent.
3. Any extension from **search** Module-LWE to **decision** Module-LWE.
4. A NIST, CIRG or equivalent advisory naming deployed ML-KEM or ML-DSA parameter sets.
5. Any result extending to NTRU lattices, which would additionally implicate FN-DSA. The CSA
   flags this as unestablished; the papers' scope on NTRU is not stated.
6. A practical implementation of any of the four papers' algorithms, as opposed to an
   asymptotic one.

## What we are doing

Recorded as [D022](DECISIONS.md). A second post-quantum KEM family (HQC-256, code-based) is
added above QUIC rather than inside TLS, because `rustls 0.23.46` exposes no SafeCurves-based
ML-KEM-1024 hybrid and no external-PSK API. The tunnel's TLS group stays `X25519MLKEM768`; the
alternatives would have required either a NIST P-curve or the loss of the classical leg.

**Landed on the paced link (1 December 2026).** Link v3 (`OFFER_V3`/`ANSWER_V3`) carries
X25519 + ML-KEM-1024 + HQC-256 through the same dual-PRF combiner. It cost no wire break,
because the handshake already had a version byte. Every field is fixed-length and both
messages are hashed whole into the transcript, so no leg can be dropped, shortened or
reordered. HQC's randomness comes from the same `SystemRandom` as the rest of the handshake,
through the deterministic entry points, rather than from a second generator.

`formal/link/link_v3.spthy` proves the property this is all for, as
`one_family_is_not_enough`: an adversary who breaks **every structured-lattice assumption at
once** -- X25519 to Shor and ML-KEM to this line of work -- and who also holds the link PSK,
still does not learn the session key. Three mutants, each dropping one leg from the KDF,
falsify as they must.

It ships **behind the `hqc` cargo feature and off by default**, so the default build is still
single-family. The gate for turning it on is a final FIPS 207 and `hqc-kem` reaching a stable
1.0 with a third-party audit. **Still single-family: the QUIC tunnels and the cloak**, which
are the surfaces where harvest-now-decrypt-later actually applies. That is the next piece of
work, and it is larger, because rustls owns that key schedule.

## Signature family diversity: assessed, staged, not done

Authentication rests on ML-DSA-65 alone (`src/tls.rs`), a single lattice family, which
`AGENTS.md` says should not happen. It ranks below the key-exchange work because by the
inventory's own taxonomy a signature break is not retroactive, and the assessment landed
on staging rather than shipping:

- **ML-DSA-87 is now accepted, not issued.** `rustls 0.23.46` and `aws-lc-rs 1.19.0`
  support it for signing and verification, and `ACCEPTED_SIGNATURE_SCHEMES` now lists it
  beside ML-DSA-65. Accepting it had to land before any identity could be issued under
  it. Be clear what this buys: while both are accepted, the strength is the **weaker** of
  the two, so this is a migration path, not yet an improvement. The gain comes at the
  cutover, when issuance moves to category 5 and the list drops ML-DSA-65 -- a flag day
  for every enrolled identity.
- **A hash-based second family is blocked on a runtime dependency.** SLH-DSA is absent
  from the pinned `cryptography` 50 and reachable only through OpenSSL 3.5 by `ctypes`,
  the way `tools/shared_pq.py` does it, with 17,088-byte signatures. Putting that on the
  core enrollment or descriptor path would make every node hard-require OpenSSL 3.5 --
  which is exactly why the shared-access pilot that already does this is disabled by
  default. The three-family pattern is built and tested there
  (`tools/shared_pq.py:259-311`, `tools/test_shared_session.py:343-446`) and is ready to
  lift once that dependency is acceptable.
- **Per-session leaves stay ML-DSA-65 deliberately.** Volume is high and lifetime is
  capped at 12 hours; SLH-DSA's signing cost is the wrong trade there, which is also the
  CSA's advice. This is a decision, not an oversight.
- **The Basic tier's consent key has no post-quantum half at all** and is now named as
  exception 8 in [PQ_INVENTORY.md](PQ_INVENTORY.md), with an additive ML-DSA-65 half as
  its replacement path.

## What we are not doing

- **Not replacing ML-KEM or ML-DSA.** Both CIRG and the CSA say to continue deploying them, and
  delaying the transition would prolong reliance on primitives a much smaller quantum computer
  breaks.
- **Not rotating keys or revoking anything.** No deployed key is affected.
- **Not changing any published security claim about current protection.** The claim in
  `PQ_INVENTORY.md` was accurate before these papers and remains accurate; what changes is the
  family-diversity target, which was already written down in `AGENTS.md` and is now being met.

## Sources

- [anthropics/formal-math, `lattices/`](https://github.com/anthropics/formal-math/tree/main/lattices) — the papers, the Lean formalization, and the ML-KEM/ML-DSA practicality statement.
- [CIRG, "Initial Assessment of Anthropic's Findings on Lattice Cryptography"](https://cirg.org/statements/1/), 30 November 2026 — the 2^1000 comparison, the `n`-versus-`k` scaling note, and the four recommendations.
- [Cloud Security Alliance, "Structured-Lattice Monoculture: AI-Found Quantum Attacks and PQC Migration"](https://labs.cloudsecurityalliance.org/research/csa-research-note-structured-lattice-monoculture-pqc-2026120/), 1 December 2026 — the concentration-risk framing, the `2^29` degree reading, and the distinct-families hybrid recommendation.
