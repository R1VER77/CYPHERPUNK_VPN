#!/usr/bin/env python3
"""Verify a directory of Katzenpost programs against the pinned hashes in SOURCES.json.

The mix-lane qualification runners accept a local binary directory through
`KP_BIN_LOCAL` and upload it to the trial VM. Nothing checked what was in it, so a
qualification could be produced by programs that were not the pinned `v0.0.110` build -
and the alternative, building from source on the VM, currently fails outright (the
`sqisign` cgo dependency ships a static library with an LLVM LTO section that the Go
linker refuses). A result is only evidence if the thing measured is the thing pinned, so
this refuses by default and names every mismatch.

    tools/verify_katzenpost_bin.py BIN_DIR [--programs kpclientd,server] [--json OUT]
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ROOT / "third_party" / "SOURCES.json"


def pinned(sources=SOURCES):
    """The pinned release and its per-program SHA-256 hashes."""
    entry = json.loads(Path(sources).read_text())["katzenpost"]
    programs = entry.get("programs") or {}
    if not programs:
        raise ValueError(f"{sources} records no katzenpost program hashes")
    return entry["version"], entry["revision"], programs


def verify(bin_dir, programs=None, sources=SOURCES):
    """Compare each pinned program in `bin_dir` against its recorded hash.

    `programs` limits the check to the named subset; the default is every pinned program.
    Returns a report whose `verified` is true only when every requested program is
    present and matches.
    """
    version, revision, want = pinned(sources)
    if programs:
        missing_pins = sorted(set(programs) - set(want))
        if missing_pins:
            raise ValueError(f"not pinned in {sources}: {', '.join(missing_pins)}")
        want = {name: digest for name, digest in want.items() if name in programs}
    bin_dir = Path(bin_dir)
    results = {}
    for name, digest in sorted(want.items()):
        path = bin_dir / name
        if not path.is_file():
            results[name] = dict(status="missing", expected=digest, actual=None)
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        results[name] = dict(
            status="match" if actual == digest else "mismatch",
            expected=digest,
            actual=actual,
        )
    return dict(
        schema=1,
        bin_dir=str(bin_dir),
        katzenpost_version=version,
        katzenpost_revision=revision,
        programs=results,
        verified=all(r["status"] == "match" for r in results.values()) and bool(results),
    )


def main(argv=None):
    """Verify a binary directory; exit nonzero unless every requested program matches."""
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("bin_dir", type=Path)
    p.add_argument("--programs", help="comma-separated subset to check (default: all pinned)")
    p.add_argument("--json", type=Path, help="also write the report here")
    a = p.parse_args(argv)
    programs = [s.strip() for s in a.programs.split(",") if s.strip()] if a.programs else None
    report = verify(a.bin_dir, programs)
    if a.json:
        a.json.write_text(json.dumps(report, indent=1) + "\n")
    print(f"katzenpost {report['katzenpost_version']} ({report['katzenpost_revision'][:12]}) in {report['bin_dir']}")
    for name, r in report["programs"].items():
        print(f"  {r['status']:9s} {name}")
        if r["status"] == "mismatch":
            print(f"    pinned {r['expected']}")
            print(f"    found  {r['actual']}")
    if not report["verified"]:
        print(
            "refusing: these are not the pinned Katzenpost programs, so a trial run "
            "against them would not be evidence about the pinned release",
            file=sys.stderr,
        )
        return 1
    print("all pinned programs verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
