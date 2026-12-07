# ruff: noqa: T201, RUF100
"""A small reference signer for MARD, so anyone can issue with their own key.

    python sign.py keygen --holder NAME --out DIR [--valid-from YYYY-MM-DD] [--post-quantum]
    python sign.py sign INPUT.json --key issuer-key.pem --key-record FP.json --out BUNDLE.mard.json [--pq-seed FILE]
    python sign.py attach BUNDLE.mard.json PROOF.ots --out BUNDLE.mard.json
    python sign.py request BUNDLE.mard.json --key issuer-key.pem --out SUBMISSION.json

``keygen`` makes an Ed25519 key, and with ``--post-quantum`` an ML-DSA-87 key beside
it. ``sign`` signs a MARD 0.2 declaration with the Ed25519 key, or a MARD 0.3
declaration with both keys when ``--pq-seed`` is given. It turns a plain description of the
declaration (see examples/sign-input.json) into a signed bundle, plus the signed
declaration file to timestamp. ``attach`` puts an OpenTimestamps proof into the
bundle. ``request`` asks the Music AI Register to publish a bundle: it signs a
publish request with the same key and writes the submission to send. Writers named in the input are only committed to: they never enter the
bundle, and their opening is written to a private file beside it.

A declaration is dated evidence of a public, machine-readable reservation; it does
not stop anyone training a model. Requires Python 3.11+ and ``cryptography``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from . import ots, sign_pq
from .sign_build import TOP, build, only

mard = importlib.import_module(__package__)
COMMAND = "python sign.py"


class KeySigner:
    """An Ed25519 private key as the library's ``Signer``."""

    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key

    @property
    def public_key_raw(self) -> bytes:
        raw: bytes = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return raw

    def sign(self, message: bytes) -> bytes:
        signature: bytes = self._key.sign(message)
        return signature


def write_new(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write a file that must not exist yet."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except FileExistsError:
        raise mard.MardError(f"{path} already exists; not overwriting it") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def keygen(args: argparse.Namespace) -> int:
    holder = args.holder.strip()
    valid_from = dt.date.fromisoformat(args.valid_from) if args.valid_from else None
    key = Ed25519PrivateKey.generate()
    signer = KeySigner(key)
    valid_from = valid_from or dt.datetime.now(dt.UTC).date()
    seed = None
    if args.post_quantum:
        record, seed = sign_pq.keygen_composite(
            signer.public_key_raw, holder, valid_from
        )
    else:
        record = mard.key_record(signer.public_key_raw, holder, valid_from)
        mard.check_key_record(record)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    write_new(out / "issuer-key.pem", pem, 0o600)
    write_new(out / f"{record['fingerprint']}.json", mard.file_bytes(record))
    if seed is not None:
        write_new(out / sign_pq.SEED_FILE, seed, 0o600)
        print(f"ML-DSA-87 seed (keep it secret, back it up): {out / sign_pq.SEED_FILE}")
    print(f"Private key (keep it secret, back it up): {out / 'issuer-key.pem'}")
    print(f"Public key record (publish it): {out / (record['fingerprint'] + '.json')}")
    return 0


def load_signer(path: Path) -> KeySigner:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise mard.MardError("the key file is not an Ed25519 private key")
    return KeySigner(key)


def sign_command(args: argparse.Namespace) -> int:
    spec = only(mard.parse_json(Path(args.input).read_bytes()), TOP, "the input")
    record = mard.parse_json(Path(args.key_record).read_bytes())
    signer = load_signer(Path(args.key))
    pq = sign_pq.load_pq_signer(args.pq_seed)
    sign_pq.check_record(record, signer.public_key_raw, pq)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    fmt = mard.FORMAT if pq is None else mard.FORMAT_0_3
    declaration, records, openings = build(spec, record["fingerprint"], now, fmt)
    pq_signature = None
    if pq is None:
        signature = mard.sign(declaration, signer)
    else:
        signature, pq_signature = mard.sign_both(declaration, signer, pq)
    document = mard.bundle(declaration, signature, record, records, [], pq_signature)
    mard.verify_bundle(document)
    out = Path(args.out)
    name = f"{declaration['declaration_id']}.mard-signed.json"
    signed_path = out.with_name(name)
    signed_path.write_bytes(
        mard.signed_file_bytes(declaration, signature, pq_signature)
    )
    out.write_bytes(mard.file_bytes(document))
    print(f"Wrote the bundle {out} and the signed declaration file {signed_path}")
    if openings:
        private = out.with_name(out.name + ".openings.json")
        data = mard.file_bytes(openings)
        fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        print(
            f"Wrote {private}: it names the writers. It is private; do not publish it."
        )
    print(f"Next, timestamp the signed file: ots stamp {name}")
    print(
        "(from `pip install opentimestamps-client`), or drop it on opentimestamps.org."
    )
    print(f"Then: {COMMAND} attach {out} {name}.ots --out {out}")
    return 0


def attach(args: argparse.Namespace) -> int:
    document = mard.parse_json(Path(args.bundle).read_bytes())
    proof = Path(args.proof).read_bytes()
    try:
        held = ots.read_proof(proof)
    except ots.OtsError as exc:
        raise mard.MardError(f"{args.proof}: {exc}") from exc
    d = mard.verify_bundle(document)
    signed = mard.signed_file_bytes(
        d, document["signature"], document.get("pq_signature")
    )
    entry = mard.opentimestamps(proof)
    mard.check_timestamps([entry], signed)
    # verify_bundle showed every OpenTimestamps entry is for this signed file,
    # as the new proof is: it replaces the first, or is added.
    stamps = list(document["timestamps"])
    held_at = [i for i, t in enumerate(stamps) if t["type"] == "opentimestamps"]
    if held_at:
        stamps[held_at[0]] = entry
    else:
        stamps.append(entry)
    document["timestamps"] = stamps
    mard.verify_bundle(document)
    Path(args.out).write_bytes(mard.file_bytes(document))
    state = "it names a Bitcoin block" if held.bitcoin else "still waiting for Bitcoin"
    print(f"Attached the timestamp proof ({state}) in {args.out}")
    return 0


def request(args: argparse.Namespace) -> int:
    document = mard.parse_json(Path(args.bundle).read_bytes())
    made = mard.submission(document, load_signer(Path(args.key)))
    write_new(Path(args.out), mard.file_bytes(made))
    print(f"Wrote the submission {args.out}. To publish it, send it to the register:")
    print(
        f"curl --data-binary @{args.out} -H 'Content-Type: application/json'"
        " https://musicairegister.org/submit"
    )
    return 0


def main(argv: list[str] | None = None, prog: str | None = None) -> int:
    global COMMAND
    if prog:
        COMMAND = prog
    parser = argparse.ArgumentParser(prog=prog, description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    k = sub.add_parser("keygen", help="make an issuer key")
    k.add_argument("--holder", required=True)
    k.add_argument("--out", required=True)
    k.add_argument("--valid-from", metavar="YYYY-MM-DD")
    k.add_argument("--post-quantum", action="store_true", help="add an ML-DSA-87 key")
    s = sub.add_parser("sign", help="sign a declaration")
    s.add_argument("input")
    s.add_argument("--key", required=True)
    s.add_argument("--key-record", required=True)
    s.add_argument("--pq-seed", metavar="FILE", help="sign 0.3: the ML-DSA-87 seed")
    s.add_argument("--out", required=True)
    a = sub.add_parser("attach", help="attach an OpenTimestamps proof")
    a.add_argument("bundle")
    a.add_argument("proof")
    a.add_argument("--out", required=True)
    r = sub.add_parser("request", help="ask the register to publish a bundle")
    r.add_argument("bundle")
    r.add_argument("--key", required=True)
    r.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    run = {
        "keygen": keygen,
        "sign": sign_command,
        "attach": attach,
        "request": request,
    }[args.command]
    try:
        return run(args)
    except (mard.MardError, OSError, ValueError, TypeError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
