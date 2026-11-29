#!/usr/bin/env python3
"""Live dual-operator Zcash testnet watcher probe & Tor v3 .onion shielded checkout runner.

Modes:
  --probe-only     Boot an isolated Tor SOCKS5 proxy, query two independent live Zcash testnet
                   operators (testnet.zec.rocks gRPC and api.testnet.cipherscan.app REST) over
                   Tor, and verify byte-for-byte agreement on a live confirmed block hash.
  --txid <64-hex>  Additionally verify that a funded shielded Orchard testnet transaction is
                   present and sufficiently confirmed, agreeing byte-for-byte across both
                   watchers over Tor, and write aggregate evidence.

Scope: this verifies the two independent watchers and, with --txid, one transaction. It does
not perform a checkout. Minting RFC 9578 + PqEpochStamper blind credits over a Tor v3 .onion
and redeeming them through `shared_admission` is a separate step that still needs a funded
testnet address; nothing here exercises it.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO_ROOT / "tools"))

from checkout_policy import CheckoutError, REQUIRED_CONFIRMATIONS  # noqa: E402
from checkout_service import TorOnionBridge  # noqa: E402
from zcash_watchers import (  # noqa: E402
    _encode_varint,
    http_json_request,
    lightwalletd_grpc_call,
    parse_protobuf_fields,
)

LWD_HOST = "testnet.zec.rocks"
LWD_PORT = 443
CS_HOST = "api.testnet.cipherscan.app"
CS_PORT = 443


def probe_dual_live_watchers(socks_port: int) -> dict:
    """Query both independent Zcash testnet watchers over Tor SOCKS5 and confirm chain agreement."""
    info = dict(parse_protobuf_fields(lightwalletd_grpc_call(LWD_HOST, LWD_PORT, "GetLightdInfo", b"", socks_port)))
    if info.get(4) != b"test":
        raise CheckoutError("testnet.zec.rocks did not report Zcash testnet chain")
    latest = dict(parse_protobuf_fields(lightwalletd_grpc_call(LWD_HOST, LWD_PORT, "GetLatestBlock", b"", socks_port)))
    lwd_tip = int(latest.get(1, 0))
    if lwd_tip <= REQUIRED_CONFIRMATIONS:
        raise CheckoutError(f"unexpected lightwalletd tip height {lwd_tip}")

    st_info, cs_info = http_json_request(
        host=CS_HOST,
        port=CS_PORT,
        method="GET",
        path="/api/info",
        use_tls=True,
        socks_proxy=("127.0.0.1", socks_port),
    )
    if st_info != 200 or not isinstance(cs_info.get("height"), int):
        raise CheckoutError(f"cipherscan /api/info failed (status {st_info})")
    cs_tip = int(cs_info["height"])

    # Compare a confirmed block at min(lwd_tip, cs_tip) - REQUIRED_CONFIRMATIONS so minor tip lag
    # between independent operators never causes a false mismatch.
    check_height = min(lwd_tip, cs_tip) - REQUIRED_CONFIRMATIONS
    blk_fields = dict(
        parse_protobuf_fields(
            lightwalletd_grpc_call(LWD_HOST, LWD_PORT, "GetBlock", b"\x08" + _encode_varint(check_height), socks_port)
        )
    )
    lwd_hash_le = blk_fields.get(3)
    if not isinstance(lwd_hash_le, bytes) or len(lwd_hash_le) != 32:
        raise CheckoutError("lightwalletd returned missing block hash")
    lwd_hash_hex = lwd_hash_le[::-1].hex()

    st_blk, cs_blk = http_json_request(
        host=CS_HOST,
        port=CS_PORT,
        method="GET",
        path=f"/api/block/{check_height}",
        use_tls=True,
        socks_proxy=("127.0.0.1", socks_port),
    )
    if st_blk != 200 or not isinstance(cs_blk.get("hash"), str):
        raise CheckoutError(f"cipherscan /api/block/{check_height} failed (status {st_blk})")
    cs_hash_hex = cs_blk["hash"].lower()

    agreed = lwd_hash_hex == cs_hash_hex
    if not agreed:
        raise CheckoutError(f"watcher hash mismatch at height {check_height}: {lwd_hash_hex} != {cs_hash_hex}")

    return {
        "schema": 1,
        "checked_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "network": "testnet",
        # Every request above went through the SOCKS5 proxy this run started; the exit
        # IP is not independently confirmed, so this names the proxy, not anonymity.
        "socks_proxy_used": True,
        "watchers": [
            {"operator": "zec.rocks", "endpoint": f"{LWD_HOST}:{LWD_PORT}", "tip_height": lwd_tip},
            {"operator": "cipherscan", "endpoint": f"{CS_HOST}:{CS_PORT}", "tip_height": cs_tip},
        ],
        "verified_block_height": check_height,
        "verified_block_hash": lwd_hash_hex,
        "independent_agreement": agreed,
    }


def verify_live_tx_across_watchers(socks_port: int, txid_hex: str) -> dict:
    """Confirm a live testnet txid exists with >= REQUIRED_CONFIRMATIONS on BOTH independent watchers."""
    txid = bytes.fromhex(txid_hex)
    if len(txid) != 32:
        raise CheckoutError("txid must be 32 bytes (64 hex chars)")

    latest = dict(parse_protobuf_fields(lightwalletd_grpc_call(LWD_HOST, LWD_PORT, "GetLatestBlock", b"", socks_port)))
    lwd_tip = int(latest.get(1, 0))
    tx_req = b"\x1a" + _encode_varint(32) + txid[::-1]
    raw_fields = dict(
        parse_protobuf_fields(lightwalletd_grpc_call(LWD_HOST, LWD_PORT, "GetTransaction", tx_req, socks_port))
    )
    lwd_raw = raw_fields.get(1)
    lwd_height = int(raw_fields.get(2, 0))
    if not isinstance(lwd_raw, bytes) or not lwd_raw or lwd_height <= 0:
        raise CheckoutError("txid not found or unconfirmed on lightwalletd")
    if lwd_tip - lwd_height + 1 < REQUIRED_CONFIRMATIONS:
        raise CheckoutError(
            f"insufficient confirmations on lightwalletd ({lwd_tip - lwd_height + 1} < {REQUIRED_CONFIRMATIONS})"
        )

    st_tx, cs_tx = http_json_request(
        host=CS_HOST,
        port=CS_PORT,
        method="GET",
        path=f"/api/tx/{txid_hex}",
        use_tls=True,
        socks_proxy=("127.0.0.1", socks_port),
    )
    if st_tx != 200:
        raise CheckoutError(f"txid not found on cipherscan (status {st_tx})")
    cs_height = int(cs_tx.get("block_height") or cs_tx.get("height") or 0)
    cs_raw_hex = cs_tx.get("hex") or cs_tx.get("raw") or ""
    if cs_height != lwd_height or not cs_raw_hex:
        raise CheckoutError(f"watcher height/raw mismatch ({cs_height} vs {lwd_height})")
    if hashlib.sha256(lwd_raw).hexdigest() != hashlib.sha256(bytes.fromhex(cs_raw_hex)).hexdigest():
        raise CheckoutError("raw transaction bytes disagree across independent watchers")

    return {
        "tx_sha256_agreed": True,
        "confirmed_height": lwd_height,
        "confirmations": lwd_tip - lwd_height + 1,
        "required_confirmations": REQUIRED_CONFIRMATIONS,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for live dual-watcher Zcash testnet probing and txid verification."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--probe-only", action="store_true", help="Verify dual live testnet watchers over Tor without a txid"
    )
    parser.add_argument("--txid", help="64-hex confirmed Zcash testnet transaction id to verify across both watchers")
    parser.add_argument("--out", type=Path, help="Optional JSON output path")
    args = parser.parse_args(argv)
    if not args.probe_only and not args.txid:
        parser.error("pass either --probe-only or --txid <64-hex>")

    with tempfile.TemporaryDirectory(prefix="cpvpn-taz-live-") as td:
        bridge = TorOnionBridge(target_port=1, root=Path(td))
        try:
            bridge.start(wait_bootstrap=True, timeout=90.0)
            report = probe_dual_live_watchers(bridge.socks_port)
            if args.txid:
                report["live_tx_verification"] = verify_live_tx_across_watchers(bridge.socks_port, args.txid.strip())
                report["status"] = "live_tx_dual_verified"
            else:
                report["status"] = "dual_watchers_verified_awaiting_funded_taz_txid"
        finally:
            bridge.stop()

    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
