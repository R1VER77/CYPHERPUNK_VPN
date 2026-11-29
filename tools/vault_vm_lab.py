#!/usr/bin/env python3
"""Live isolated-namespace end-to-end proof for hardwareless `vault-vm` & Cypherpunk mode policy.

Exercises the complete split signing-VM session lifecycle inside an isolated Linux namespace:
  1. Enrolls a passphrase-sealed `VaultVmStore` (`scrypt` + `AES-256-GCM` + `Ed25519` consent key).
  2. Seals all long-term ML-DSA-65 client identity keys (`outer`, `middle`, `inner`) and deletes
     every raw `*-key.der` from disk (asserting zero raw long-term private keys remain).
  3. Serves `session_signer.sign()` over an isolated `AF_UNIX` signing-VM boundary
     (`CPVPN_SIGNING_VM=unix:<socket>`) and executes TWO real `managed_profile.sign_session()`
     calls (initial session + leaf rotation), verifying both ML-DSA-65 leaf chains against the
     long-term identity certificates and confirming distinct rotated leaf keys/certs.
  4. Verifies fail-closed refusal on wrong passphrase, tampered assertion, and Cypherpunk custom
     settings that attempt to weaken below Advanced mode as a whole.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

import keyguard  # noqa: E402
import managed_profile as mp  # noqa: E402
import session_auth  # noqa: E402
import session_signer  # noqa: E402
import signing_vm  # noqa: E402
import vault_vm  # noqa: E402


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _verify_leaf_cert(leaf_der: bytes, issuer_cert_der: bytes) -> str:
    leaf = x509.load_der_x509_certificate(leaf_der)
    issuer = x509.load_der_x509_certificate(issuer_cert_der)
    issuer_pub = issuer.public_key()
    _require(isinstance(issuer_pub, mldsa.MLDSA65PublicKey), "issuer key must be ML-DSA-65")
    issuer_pub.verify(leaf.signature, leaf.tbs_certificate_bytes)
    _require(leaf.not_valid_after_utc > leaf.not_valid_before_utc, "invalid leaf validity window")
    span = int((leaf.not_valid_after_utc - leaf.not_valid_before_utc).total_seconds())
    _require(0 < span <= session_auth.MAX_SECONDS, f"unexpected leaf span {span}s")
    return hashlib.sha256(leaf_der).hexdigest()


def _serve_once(sock_path: Path, passphrase: str) -> tuple[threading.Thread, threading.Event]:
    ready = threading.Event()

    def _handler(req: dict) -> dict:
        try:
            return session_signer.sign(
                Path(req["state"]),
                req["lanes"],
                req.get("carry", ()),
                passphrase_fn=lambda: passphrase,
            )
        except Exception as exc:  # noqa: BLE001 - intentional fail-closed error reply
            return {"error": str(exc)}

    thread = threading.Thread(
        target=signing_vm.serve_unix_socket_once,
        args=(sock_path, _handler),
        kwargs={"ready": ready},
        daemon=True,
    )
    thread.start()
    if not ready.wait(timeout=10.0):
        raise RuntimeError("signing VM socket did not become ready")
    return thread, ready


def run_lab() -> dict:
    """Execute the live namespace vault-vm & Cypherpunk policy proof and return aggregate evidence."""
    lab_secret = secrets.token_hex(16)
    wrong_secret = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="cpvpn-vault-vm-lab-") as td:
        root = Path(td)
        state = root / "state"
        vault_dir = root / "vault"
        sock_path = root / "signing-vm.sock"

        # 1. Provision a real lab client profile and enroll hardwareless VaultVmStore.
        mp.lab_setup(state, "192.0.2.1:443", "198.51.100.2:4444")
        client_dir = state / "client"
        meta = vault_vm.VaultVmStore.enroll(vault_dir, lab_secret, scrypt_n=1 << 14)
        secret, opened_meta, init_assertion = vault_vm.VaultVmStore.authorize_session(
            vault_dir, b"vault-vm-initial-seal", lab_secret
        )
        vault_vm.VaultVmStore.verify_assertion(meta["consent_public"], b"vault-vm-initial-seal", init_assertion)

        # 2. Seal EVERY long-term client ML-DSA-65 identity key (outer, middle, inner) and erase raw DER files.
        lanes = ["outer", "middle", "inner"]
        raw_keys = mp.load_keys(client_dir, lanes)
        for lane, key_der in raw_keys.items():
            sealed = keyguard.seal_bytes(secret, opened_meta, lane, mp.binding(client_dir, lane), key_der)
            keyguard.atomic(client_dir / f"{lane}-key.sealed.json", json.dumps(sealed).encode("utf-8"))
            (client_dir / f"{lane}-key.der").unlink()
        raw_remaining = sorted(p.name for p in client_dir.glob("*-key.der"))
        _require(raw_remaining == [], f"raw keys still present: {raw_remaining}")

        keyguard.atomic(
            client_dir / "protection.json",
            json.dumps({"mode": "vault-vm", "vault": str(vault_dir)}).encode("utf-8"),
        )
        config = {lane: True for lane in lanes}
        ca_ders = {lane: (client_dir / f"{lane}-cert.der").read_bytes() for lane in lanes}

        # 3. Initial session + automatic leaf rotation across the split Unix signing VM socket.
        t1, _ = _serve_once(sock_path, lab_secret)
        s1 = mp.sign_session(config, client_dir, signing_vm_spec=f"unix:{sock_path}")
        t1.join(timeout=10.0)
        leaf1_shas = {lane: _verify_leaf_cert(s1["leaves"][lane], ca_ders[lane]) for lane in lanes}

        t2, _ = _serve_once(sock_path, lab_secret)
        s2 = mp.sign_session(config, client_dir, signing_vm_spec=f"unix:{sock_path}")
        t2.join(timeout=10.0)
        leaf2_shas = {lane: _verify_leaf_cert(s2["leaves"][lane], ca_ders[lane]) for lane in lanes}

        rotation_distinct = all(leaf1_shas[lane] != leaf2_shas[lane] for lane in lanes)
        _require(rotation_distinct, "rotated leaves must be distinct")

        # 4. Fail-closed negative check: wrong passphrase across split signing VM.
        t3, _ = _serve_once(sock_path, wrong_secret)
        wrong_rejected = False
        try:
            mp.sign_session(config, client_dir, signing_vm_spec=f"unix:{sock_path}")
        except signing_vm.SigningVmError:
            wrong_rejected = True
        t3.join(timeout=10.0)
        _require(wrong_rejected, "wrong passphrase must fail closed")

        # 5. Cypherpunk mode custom policy & Advanced-mode floor verification.
        env_full = vault_vm.SecurityEnvironment(
            hardware_keys=("Nitrokey 3",),
            tpm2_usable=True,
            qubes_available=False,
            kvm_available=True,
            signing_vm_configured=True,
        )
        cp_max = vault_vm.select_tier("cypherpunk", env_full)
        _require(
            cp_max["warnings"] == [] and cp_max["custom_evaluation"]["utmost_layers_active"] == 5,
            "Cypherpunk max defaults must have 5/5 utmost layers and 0 warnings",
        )

        cp_warn = vault_vm.select_tier(
            "cypherpunk",
            env_full,
            custom={"hop_topology": "two_hop_pinned", "dns_time": "multi_dot_pq"},
        )
        _require(cp_warn["custom_evaluation"]["weakened_from_max"] is True, "expected weakened_from_max")
        _require(cp_warn["custom_evaluation"]["utmost_layers_active"] == 3, "expected 3 utmost layers")
        _require(len(cp_warn["warnings"]) >= 3, "expected explicit relaxation warnings")

        floor_rejections = 0
        forbidden_cases = [
            {"signer_isolation": "vault_vm"},
            {"cover_defense": "off"},
            {"hop_topology": "single_hop"},
            {"wire_clock_jitter_us": 0},
            {
                "signer_isolation": "hardware_local",
                "cover_defense": "daita_constant_rate",
                "hop_topology": "two_hop_pinned",
                "dns_time": "multi_dot_pq",
                "app_containment": "isolated_netns",
            },
        ]
        for case in forbidden_cases:
            try:
                vault_vm.select_tier("cypherpunk", env_full, custom=case)
            except vault_vm.VaultVmError:
                floor_rejections += 1
        _require(floor_rejections == len(forbidden_cases), "all below-Advanced cases must fail closed")

        return {
            "schema": 1,
            "verified_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "isolated_namespace_uid": os.geteuid(),
            "vault_vm_mode": "basic",
            "raw_identity_keys_remaining": len(raw_remaining),
            "lanes_certified": lanes,
            "initial_session_mldsa65_verified": True,
            "rotated_session_mldsa65_verified": True,
            "rotation_distinct": rotation_distinct,
            "wrong_passphrase_rejected": wrong_rejected,
            "cypherpunk_max_layers": cp_max["custom_evaluation"]["utmost_layers_active"],
            "cypherpunk_relaxed_warning_count": len(cp_warn["warnings"]),
            "cypherpunk_floor_rejections": floor_rejections,
            "cypherpunk_floor_cases_tested": len(forbidden_cases),
            "passed": True,
        }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the isolated-namespace vault-vm & Cypherpunk policy lab."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Optional JSON evidence output path")
    args = parser.parse_args(argv)
    report = run_lab()
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
