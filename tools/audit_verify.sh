#!/usr/bin/env bash
# Reproducible offline verification script for independent third-party auditors.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
if [ ! -x "$PYTHON" ]; then
  PYTHON="$(command -v python3)"
fi
export PATH="$(dirname "$PYTHON"):$HOME/.cargo/bin:$HOME/.local/bin:/usr/sbin:/sbin:$PATH"

echo "=== 1. Rust formatting, lint (-D warnings), and locked offline tests ==="
cargo fmt --check
cargo clippy --locked --offline \
  --lib --bin cypherpunk-vpn --bin cypherpunk-vpn-cloak \
  --bin cypherpunk-vpn-wireguard --bin cypherpunk-vpn-dns \
  --bin cypherpunk --test cypherpunk_cli -- -D warnings
cargo test --locked --offline --lib
cargo test --locked --offline --bin cypherpunk-vpn-dns
cargo test --locked --offline --test cypherpunk_cli

echo "=== 2. Python unit & integration suites ==="
PYTHONPATH="$ROOT/tools" "$PYTHON" -m unittest \
  test_i2p \
  test_roadmap_scaffolds \
  test_desktop_setup \
  test_shared_admission \
  test_shared_session \
  test_docs \
  test_names \
  test_whitepaper_claims \
  test_controller_json \
  test_server_fees \
  test_dalek_advisory_gate
"$PYTHON" -m unittest discover -s research/shared-access -p 'test_*.py'

# An auditor reads the final line as the verdict, so every step that did not run has to
# say so and the exit status has to reflect it. Section 4 previously had no else branch at
# all: without `unshare`, all three live proofs were skipped in silence and the script
# still printed COMPLETE with status 0.
SKIPPED=""
skip() {
  echo "SKIP: $1" >&2
  SKIPPED="$SKIPPED
  - $1"
}

echo "=== 3. Tamarin formal models & mutant falsification (when installed) ==="
if command -v tamarin-prover >/dev/null 2>&1; then
  "$PYTHON" tools/tamarin_check.py \
    formal/shared/shared_pq_handshake.spthy \
    formal/shared/shared_pq_credits.spthy \
    formal/cloak/cloak.spthy \
    formal/link/link.spthy
else
  skip "tamarin-prover not found on PATH: the formal proofs and mutant falsification did not run"
fi

echo "=== 4. Live Linux namespace proofs (when unshare available) ==="
if command -v unshare >/dev/null 2>&1; then
  unshare --user --map-root-user --net -- "$PYTHON" tools/tor_lab.py
  unshare --user --map-root-user --net -- "$PYTHON" tools/vault_vm_lab.py --require-namespace
  if [ -x "$ROOT/target/release/cypherpunk-vpn-wireguard" ]; then
    unshare --user --map-root-user --net --mount -- "$PYTHON" \
      research/shared-access/gotatun_shared_lab.py \
      --bin "$ROOT/target/release/cypherpunk-vpn-wireguard"
  else
    skip "target/release/cypherpunk-vpn-wireguard is missing: the two-hop GotaTun shared-admission proof did not run (cargo build --release)"
  fi
else
  skip "unshare not found on PATH: the Tor-over-tunnel, vault-vm and GotaTun namespace proofs did not run"
fi

if [ -n "$SKIPPED" ]; then
  echo "=== AUDIT VERIFICATION INCOMPLETE ===" >&2
  echo "The following steps did not run, so this is not a full pass:$SKIPPED" >&2
  exit 1
fi

echo "=== AUDIT VERIFICATION COMPLETE ==="
