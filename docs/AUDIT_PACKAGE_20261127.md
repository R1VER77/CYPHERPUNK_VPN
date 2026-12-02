# External Cryptographic & Systems Audit Package — `cypherpunk_vpn` (`v0.11.1`, 27 November 2026)

This document is a self-contained handoff dossier for an **independent third-party cryptographic and systems auditor**. It maps every security claim to its exact source implementation, formal verification model, mutant test, and known honest boundary.

## 1. Reproducible Offline Verification

Run the complete local verification suite with zero external network dependencies:

```bash
bash tools/audit_verify.sh
```

What `tools/audit_verify.sh` verifies:
1. Rust formatting (`cargo fmt --check`), zero-warning lint (`cargo clippy --locked --offline ... -D warnings`), and all library, DNS forwarder, and CLI tests (`cargo test --locked --offline`).
2. Python formatting and lint (`ruff format --check`, `ruff check tools`).
3. Unit and integration suites covering shared-access admission, multi-family PQ combiners, wire-clock controls, I2P PQ adoption, server egress NTS/quota, managed profiles, split signing VM, hardware carrier ECDH, STARK nullifier ledger, and onion-only shielded checkout (`tools/test_*.py` + `research/shared-access/test_*.py`).
4. Symbolic formal proofs and mandatory mutant falsification under Tamarin 1.12.0 / Maude 3.5.1 (`tools/tamarin_check.py`).
5. Live Linux kernel namespace proofs (`tools/tor_lab.py` for `D021` Tor-over-tunnel leak direction, `research/shared-access/gotatun_shared_lab.py` for two-hop GotaTun DAITA shared admission, and `tools/vault_vm_lab.py` for the hardwareless `vault-vm` signing lifecycle).

Steps 4 and 5 are conditional on their tools being present: the script prints an explicit
`SKIP:` line and exits non-zero when `tamarin-prover`, `unshare` or the release WireGuard
binary is unavailable, rather than reporting a complete pass. It is also narrower than CI:
it runs a named subset of the Python suite and 4 of the 19 registered Tamarin models, so a
green `audit_verify.sh` is not a reproduction of the CI matrix.

---

## 2. Cryptographic Architecture & Audit Surface Map

| Surface | Implementation | Formal Proof / Harness | Key Security Property & Combiner |
|---|---|---|---|
| **Inner/Outer QUIC Tunnels** | `src/tls.rs` | `tests/crypto_tests.rs`, `formal/session/session_auth.spthy` | TLS 1.3 `X25519MLKEM768` only + `ML-DSA-65` mutual cert auth; BBR congestion control (`4 MiB` windows); no 0-RTT or resumption |
| **Cloak Camouflage (HTTP/3 & TCP/TLS)** | `src/cloak.rs` | `formal/cloak/cloak.spthy`, `cloak::tests::*` | Role-separated exporter HMAC (`cloak/v2`), fail-closed UDP→TCP refusal when `WireClock` active, OS-CSPRNG zero-mean monotonic drift-free `SlotJitter` (`±75 µs`, floor `50 µs`; fails closed to the bare grid if the generator fails) — measured on 2026-11-29 to remove the residual upstream WF signal (10.4% → 5.0%), see exception 5; bidirectional constant-rate decoy cells on opt-in clocked TCP |
| **Server-to-Server Paced Links (v2)** | `src/link.rs` | `formal/link/link.spthy`, `formal/link/link_v3.spthy`, `link::forward_secrecy_tests::*`, `link::three_family_tests::*` | Ephemeral `X25519 + ML-KEM-1024` every 120 s + dual-PRF `HKDF-SHA-512 ⊕ HKDF-SHA3-512` over `SHA-512 \|\| SHA3-512` transcript. **Updated 2026-12-01:** the v1 `ML-KEM-768` responder is no longer kept for compatibility -- it is refused unless `CPVPN_LINK_V1_RESPONDER=1`, and refusals are counted. A **v3** adding a code-based `HQC-256` leg (two post-quantum families) is implemented behind the `hqc` cargo feature but **off by default**, so the shipped exchange is unchanged; see [PQ_LATTICE_RISK_20261201.md](PQ_LATTICE_RISK_20261201.md) |
| **Shared-Access Admission Handshake** | `tools/shared_session.py`, `tools/shared_pq.py` | `formal/shared/shared_pq_handshake.spthy` (3 lemmas + 3 mutants) | Triple-KEX (`X25519 + X448 + ML-KEM-1024`) + dual-PRF `HKDF-SHA-512 ⊕ HKDF-SHA3-512` + pinned 3-family server auth (`ML-DSA-87 ∧ SLH-DSA-SHA2-128f ∧ Ed25519`) over dual `SHA-512 \|\| SHA3-512`, `Ed25519` TLS 1.3 (`OP_NO_TICKET`), zero NIST P-256, `49,152`-byte padded frames |
| **Shared-Access Composite Credits** | `tools/shared_admission.py`, `tools/shared_pq.py`, `tools/shared_wallet.py`, `research/shared-access/checkout_service.py` | `formal/shared/shared_pq_credits.spthy` (3 lemmas + 2 mutants) | RFC 9578 blind-RSA (information-theoretic blindness under the RSA-BSSA blinding step) + RFC 9576 split-authority `PqEpochStamper` (`ML-DSA-87 ∧ SLH-DSA-SHA2-128f ∧ Ed25519`) + atomic SQLite replay ledger + shuffled constant-size Nitrokey-sealed wallet (`320 KiB` stamped / `8 KiB` legacy) |
| **Enrollment & PSK Sealing** | `tools/keyguard.py` | `formal/kem_seal/kem_seal.spthy`, `formal/enrollment/enrollment.spthy` | `schema=1` (`X25519 + ML-KEM-768`) + `schema=2` (`X25519 + X448 + ML-KEM-1024 + dual HKDF-SHA-512 ⊕ HKDF-SHA3-512`), FIDO2 + `ML-DSA-65` dual operator signatures |
| **Exit DNS-over-TLS Forwarder** | `src/bin/cypherpunk-vpn-dns.rs`, `tools/managed_profile.py` | `cypherpunk-vpn-dns` tests | Enforces `X25519MLKEM768` on every upstream; supports per-query randomized multi-upstream DoT pools (`upstreams`) and optional local recursive Unbound (`--dns-recursive`) |
| **v1.0 STARK Forward-Private Credits** | `tools/zk_credits.py`, `tools/zkid.py`, `research/zk-membership/` | `formal/zk/forward_private_nullifiers.spthy` | Hash-based forward-private nullifiers `H^k(s0)` + Merkle membership + action binding (scaffold pending reproducible RISC Zero `image_id` & Sybil gate) |
| **Split Signing VM, 3-Tier Modes & Hardware Carrier** | `tools/vault_vm.py`, `tools/signing_vm.py`, `tools/hw_carrier.py`, `deploy/qubes/` | `test_roadmap_scaffolds.py`, `tools/vault_vm_lab.py` | Basic (hardwareless `vault-vm`), Advanced (Nitrokey/FIDO2), and Cypherpunk (hardware + VM isolation + bounded utmost-protection overrides with an Advanced-mode floor enforced on input **and at connect time**: the signer binding is checked against `protection.json`, `hop_topology` against the operator-signed profile, and a corrupt saved policy refuses the connection; `cover_defense` is recorded only — exception 5); Qubes `qrexec` / KVM `AF_UNIX` boundary; OpenPGP v3.4 / SLIP-0017 / TKey hybrid PSK. The listed harnesses are scaffold and policy tests: no physical token, Qubes guest or KVM guest is exercised |

---

## 3. Explicit Scope Boundaries & Open Exceptions

1. **Public shared access stays disabled (`shared_access_enabled = False`)** and **public checkout sales stay disabled** until independent external review, 3-distinct-day GCP qualification (**6 trials recorded, 2 passing**: `us-central1` `2026-11-26` `6/6` and `europe-west3` `2026-11-29` `6/6`, the latter after two failed `europe-west3` attempts on `2026-11-27` (5/6 `positive_control`, then 4/6 `coverage` + `worst_window_margin`); both `asia-southeast1` attempts on `2026-11-28` failed `worst_window_margin` (4/6, 5/6) and the region is to be re-run `2026-11-30`. Every attempt is preserved in `docs/evidence/`, the qualifying manifest names one trial per region, run duration rose from `--mix-seconds 1200` to `1800` between Day 1 and the qualifying Day 2 trial, and `tools/mix_qualification.py` has never been run to completion, so no aggregate qualification record exists yet), and independent third-party operators are established.
2. **Hardware FIDO2 boundary:** `tools/keyguard.py` uses CTAP `hmac-secret` via `python-fido2` (CTAP PIN/UV protocols use P-256 ECDH locally between host and authenticator; tracked transparently in [PQ_INVENTORY.md](PQ_INVENTORY.md)).
3. **Split-authority non-collusion assumption:** Composite PQ credits preserve RFC 9578 unlinkability provided the Checkout Attester and `PqEpochStamper` are operated independently and do not collude (resolved structurally once v1.0 STARK credits ship).
4. **Desktop GUI transitive crate:** Dependabot Alert `#1` (`glib = 0.18.5`, `GHSA-wrw7-89jp-8q8g`, patched only in GTK4-only `glib >= 0.20.0`) is pinned transitively inside `apps/cypherpunk-vpn/src-tauri/Cargo.lock` by `tauri = 2.12.6` → `gtk = 0.18.2` / `webkit2gtk = 2.0.2` / `tao = 0.37.2` / `wry = 0.57.2` (GTK3 bindings); `cypherpunk-vpn-gui` has zero direct `glib` calls and `glib::VariantStrIter` is unreachable.
5. **Wire-clock traffic-analysis controls are experimental and opt-in, and are not enabled by any production path** (only `CPVPN_WIRE_CLOCK_PPS`, set by `tools/wf_experiment.py` and `tools/throughput_bench.py`). The frozen 720-attempt replication of `2026-11-29` on signed `545c42e` cleared every classifier check for the first time (all nine primary views at the 5.0% chance floor, Holm p = 1.000, 95% upper bounds inside the 10% ceiling, 99.2% positive control) but **failed** page-load success non-inferiority: 227/240 and 228/240 against a perfect control, paired two-way cluster CI95 `[-10.8, -1.2]` and `[-10.4, -0.8]` points against a `-5` point gate. `promotes_default` stays `false`, and Cypherpunk mode records `cover_defense` without applying it (owner decision, `2026-11-29`). See [WF_REPLICATION.md](WF_REPLICATION.md).
6. **Internal vs. Independent review:** [SECURITY_PEER_REVIEW_20261127.md](SECURITY_PEER_REVIEW_20261127.md) is an internal AI-assisted technical review and does **not** substitute for third-party external audit sign-off.
