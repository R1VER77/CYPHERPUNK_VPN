#!/usr/bin/env python3
"""Serve one signing request on an `AF_UNIX` socket, in a process of its own.

This is the signing side of `CPVPN_SIGNING_VM=unix:<socket>`. It exists so the split can
be exercised across a real process boundary: a signer running in a thread of the client's
own interpreter shares its address space, so it demonstrates the wire protocol but not the
isolation the Cypherpunk tier is built on.

The vault passphrase is read from a file descriptor rather than the command line or the
environment, so it never appears in `/proc/<pid>/cmdline` or in an inherited environment.
Prints `READY` on stdout once the socket is bound and listening, so a caller can wait for
it without polling, then serves exactly one request and exits.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import threading

import session_signer
import signing_vm


def serve(socket_path: Path, passphrase: str) -> None:
    """Bind `socket_path`, announce readiness, and answer one signing request."""

    def handler(req: dict) -> dict:
        try:
            return session_signer.sign(
                Path(req["state"]),
                req["lanes"],
                req.get("carry", ()),
                passphrase_fn=lambda: passphrase,
            )
        except Exception as exc:  # noqa: BLE001 - the reply carries the refusal
            return {"error": str(exc)}

    ready = threading.Event()

    def announce() -> None:
        if ready.wait(timeout=30.0):
            sys.stdout.write("READY\n")
            sys.stdout.flush()

    waiter = threading.Thread(target=announce, daemon=True)
    waiter.start()
    signing_vm.serve_unix_socket_once(socket_path, handler, ready=ready)
    waiter.join(timeout=1.0)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: one request, then exit."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True, help="AF_UNIX socket to bind (0600)")
    parser.add_argument(
        "--passphrase-fd",
        type=int,
        default=0,
        help="file descriptor to read the vault passphrase from (default: stdin)",
    )
    args = parser.parse_args(argv)
    with os.fdopen(args.passphrase_fd, "r", encoding="utf-8") as src:
        passphrase = src.readline().rstrip("\n")
    if not passphrase:
        parser.error("no passphrase was supplied on the passphrase descriptor")
    serve(args.socket, passphrase)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
