#!/usr/bin/env python3
# ruff: noqa: T201
"""Cut a proof about one work from a MARD 0.2 bundle.

    python prove.py BUNDLE.json SORT_KEY [--out FILE]

SORT_KEY is ``iswc:T0345246801`` or ``local:<id>``; a bare ISWC is accepted. The
proof shows that the signed declaration lists the work (an inclusion proof, which
shows that work and no other) or does not (an absence proof). Absence from the
list is not clearance: a blanket statement still covers a work that is not listed.
The proof file is checked with ``verify.py``. Requires Python 3.11+ and
``cryptography``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mard  # noqa: E402


def sort_key(text: str) -> str:
    return f"iswc:{text}" if mard.is_iswc(text) else text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bundle", help="a MARD 0.2 bundle (.json)")
    parser.add_argument("sort_key", help="iswc:T... or local:<id>, or a bare ISWC")
    parser.add_argument("--out", help="write the proof here (default: standard output)")
    args = parser.parse_args(argv)
    try:
        document = mard.parse_json(Path(args.bundle).read_bytes())
        proof = mard.prove(document, sort_key(args.sort_key))
        data = mard.file_bytes(proof)
        if args.out:
            Path(args.out).write_bytes(data)
        else:
            sys.stdout.write(data.decode("utf-8"))
    except (mard.MardError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    kind = proof["proof"]["type"]
    print(
        f"This is an {kind} proof for {proof['proof'].get('sort_key') or proof['proof']['leaf']['sort_key']}.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
