#!/usr/bin/env python3
"""End-to-end functional proof of the hardwareless `vault-vm` signing lifecycle.

What this does exercise, with real cryptography and a real process boundary:
  1. Enrolls a passphrase-sealed `VaultVmStore` (`scrypt` + `AES-256-GCM` + `Ed25519` consent key).
  2. Seals all long-term ML-DSA-65 client identity keys (`outer`, `middle`, `inner`) and deletes
     every raw `*-key.der` from disk (asserting zero raw long-term private keys remain).
  3. Runs the signer in a **separate process** (`tools/signing_vm_serve.py`) reached over the
     documented `CPVPN_SIGNING_VM=unix:<socket>` transport, and executes two real
     `managed_profile.sign_session()` calls (initial session + leaf rotation), verifying both
     ML-DSA-65 leaf chains against the long-term identity certificates and confirming the
     rotated leaf keys and certificates differ.
  4. Checks fail-closed refusal on a wrong passphrase, and that Cypherpunk custom settings
     which would weaken below Advanced mode as a whole are refused.

What it does **not** establish, and the evidence says so:
  - It is not a proof of VM or hypervisor isolation. The separate process is an ordinary
    child process; `qrexec` and KVM guests are not exercised. Namespace containment is
    detected and recorded (`--require-namespace` makes it mandatory), but nothing here
    touches the network, so no isolation property is measured.
  - The Cypherpunk policy checks run against a synthetic `SecurityEnvironment`: no physical
    token, TPM or VM is present. They are assertions about the policy table, not about
    hardware.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402

import keyguard  # noqa: E402
import managed_profile as mp  # noqa: E402
import session_auth  # noqa: E402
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


SERVER = Path(__file__).resolve().parent / "signing_vm_serve.py"


def _ns_inode(path: str) -> int | None:
    """The namespace inode at `path`, or None when it cannot be read."""
    try:
        return os.stat(path).st_ino
    except OSError:
        return None


def _namespaces() -> dict:
    """Whether this process is in its own user and network namespace.

    The effective uid cannot tell a namespace apart from plain `sudo`, so this records
    evidence that can be checked unprivileged. `/proc/1/ns/*` needs ptrace access to the
    init process and is usually unreadable, so a failure to compare inodes is reported as
    `contained: None` ("could not determine") and never as a negative result:
      - user: `unshare --map-root-user` leaves a single-row `uid_map` whose inside and
        outside ids differ, which an ordinary process does not have;
      - net: `/proc/net/dev` is per-namespace, and a freshly unshared network namespace
        holds nothing but loopback. (`/sys/class/net` is not usable for this: without a
        fresh sysfs mount it keeps listing the host's interfaces.)
    """
    try:
        rows = [line.split() for line in Path("/proc/self/uid_map").read_text().splitlines() if line.strip()]
    except OSError:
        rows = None
    user = {
        "uid_map_rows": rows,
        "contained": (len(rows) == 1 and rows[0][0] != rows[0][1]) if rows else None,
    }

    try:
        rows_dev = Path("/proc/net/dev").read_text().splitlines()[2:]
        interfaces = sorted(line.split(":", 1)[0].strip() for line in rows_dev if ":" in line)
    except OSError:
        interfaces = []
    mine, init = _ns_inode("/proc/self/ns/net"), _ns_inode("/proc/1/ns/net")
    if mine is not None and init is not None:
        contained = mine != init
    elif interfaces:
        contained = interfaces == ["lo"]
    else:
        contained = None
    net = {"inode": mine, "init_inode": init, "interfaces": interfaces, "contained": contained}
    return {"user": user, "net": net}


def _serve_once(sock_path: Path, passphrase: str) -> subprocess.Popen:
    """Start the signer in its own process and wait until its socket is listening."""
    proc = subprocess.Popen(  # noqa: S603 - fixed interpreter and script path
        [sys.executable, str(SERVER), "--socket", str(sock_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env={**os.environ, "PYTHONPATH": str(SERVER.parent)},
    )
    proc.stdin.write(passphrase + "\n")
    proc.stdin.flush()
    proc.stdin.close()
    line = proc.stdout.readline()
    if line.strip() != "READY":
        proc.kill()
        raise RuntimeError(f"signing VM did not become ready: {line!r}")
    return proc


def _reap(proc: subprocess.Popen, what: str) -> None:
    """Wait for the signer to exit, refusing to pass a run where it hung."""
    try:
        proc.wait(timeout=30.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise RuntimeError(f"signing VM process did not exit after {what}") from None


def run_lab(*, require_namespace: bool = False) -> dict:
    """Run the vault-vm and Cypherpunk policy proof and return its evidence."""
    namespaces = _namespaces()
    if require_namespace:
        for kind, info in namespaces.items():
            _require(
                info["contained"] is True,
                f"this run was asked to prove {kind} namespace containment, and containment is "
                + ("undetermined here" if info["contained"] is None else "absent"),
            )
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
        signer1 = _serve_once(sock_path, lab_secret)
        s1 = mp.sign_session(config, client_dir, signing_vm_spec=f"unix:{sock_path}")
        _reap(signer1, "the initial session")
        leaf1_shas = {lane: _verify_leaf_cert(s1["leaves"][lane], ca_ders[lane]) for lane in lanes}

        signer2 = _serve_once(sock_path, lab_secret)
        s2 = mp.sign_session(config, client_dir, signing_vm_spec=f"unix:{sock_path}")
        _reap(signer2, "the leaf rotation")
        leaf2_shas = {lane: _verify_leaf_cert(s2["leaves"][lane], ca_ders[lane]) for lane in lanes}

        rotation_distinct = all(leaf1_shas[lane] != leaf2_shas[lane] for lane in lanes)
        _require(rotation_distinct, "rotated leaves must be distinct")

        # 4. Fail-closed negative check: wrong passphrase across split signing VM.
        signer3 = _serve_once(sock_path, wrong_secret)
        wrong_rejected = False
        try:
            mp.sign_session(config, client_dir, signing_vm_spec=f"unix:{sock_path}")
        except signing_vm.SigningVmError:
            wrong_rejected = True
        _reap(signer3, "the wrong-passphrase refusal")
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
            "schema": 2,
            "verified_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "effective_uid": os.geteuid(),
            "namespaces": _namespaces(),
            "signer_boundary": "separate process over AF_UNIX (CPVPN_SIGNING_VM=unix:<socket>)",
            "scope": (
                "functional proof of the vault-vm signing lifecycle and the Cypherpunk policy floor; "
                "not a proof of VM or hypervisor isolation, and no physical token, TPM, Qubes or KVM "
                "guest is exercised"
            ),
            "vault_vm_mode": "basic",
            "raw_identity_keys_remaining": len(raw_remaining),
            "lanes_certified": lanes,
            # The leaf digests are what the ML-DSA-65 chain verification actually produced.
            "initial_session_leaf_sha256": leaf1_shas,
            "rotated_session_leaf_sha256": leaf2_shas,
            "rotation_distinct": rotation_distinct,
            "wrong_passphrase_rejected": wrong_rejected,
            "cypherpunk_environment": "synthetic SecurityEnvironment(hardware_keys=['Nitrokey 3'], tpm2_usable=True, kvm_available=True, signing_vm_configured=True)",
            "cypherpunk_max_layers": cp_max["custom_evaluation"]["utmost_layers_active"],
            "cypherpunk_relaxed_warning_count": len(cp_warn["warnings"]),
            "cypherpunk_floor_rejections": floor_rejections,
            "cypherpunk_floor_cases_tested": len(forbidden_cases),
        }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the vault-vm and Cypherpunk policy lab."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Optional JSON evidence output path")
    parser.add_argument(
        "--require-namespace",
        action="store_true",
        help="fail unless this process is in its own network and user namespace",
    )
    args = parser.parse_args(argv)
    report = run_lab(require_namespace=args.require_namespace)
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
