"""Building, signing and checking a MARD declaration and its bundle (SPEC.md
sections 7 to 9).

The issuer signs the declaration's canonical bytes with Ed25519 (and, in a
0.3 file, with ML-DSA-87 as well: see ``pq``). Timestamps are over the signed
declaration file: the canonical bytes of the declaration with its signatures. A bundle adds the issuer's key record and the listed works.
Checking here is of the file against itself; whether the issuer's key is one
the reader trusts, and what Bitcoin says, is the verifier's job. Nothing here
reads a file, a database or the network.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import (
    MardError,
    b64decode,
    b64encode,
    canonical,
    instant,
    is_date,
    is_text,
    nfc,
    sha256_hex,
)
from .declaration import (
    FORMAT,
    FORMAT_0_3,
    MAX_NAME,
    check_work_in,
    exact,
    validate_declaration,
)
from .pq import (
    BUNDLE_FORMAT_0_3,
    COMPOSITE,
    SIGNED_KEYS_0_3,
    check_both,
    check_composite_record,
    is_v03,
)
from .tree import check_order, commitment, ordered, validate_record

BUNDLE_FORMAT = "mard-bundle/0.2"
SIGNED_KEYS = frozenset({"declaration", "signature", "issuer_key", "timestamps"})
_KEY_RECORD = ("algorithm", "public_key", "fingerprint", "holder", "valid_from")
#: An OpenTimestamps detached proof of a SHA-256 digest starts with these bytes.
OTS_HEADER = (
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08"
)


class Signer(Protocol):
    """Whatever holds the issuer's private key."""

    @property
    def public_key_raw(self) -> bytes: ...

    def sign(self, message: bytes) -> bytes: ...


def fingerprint(public_key_raw: bytes) -> str:
    """A key's name in a declaration: the SHA-256 of its raw 32 bytes."""
    return sha256_hex(public_key_raw)


def key_record(
    public_key_raw: bytes, holder: str, valid_from: dt.date
) -> dict[str, Any]:
    """The public record of an issuer's key."""
    return {
        "algorithm": "ed25519",
        "public_key": b64encode(public_key_raw),
        "fingerprint": fingerprint(public_key_raw),
        "holder": holder,
        "valid_from": valid_from.isoformat(),
    }


def check_any_key_record(record: Any) -> tuple[bytes, bytes | None]:
    """The raw Ed25519 key of an ``ed25519`` or ``ed25519+ml-dsa-87`` key
    record, and the raw ML-DSA-87 key of a composite one (else None)."""
    if isinstance(record, dict) and record.get("algorithm") == COMPOSITE:
        ed, pq = check_composite_record(record)
        return ed, pq
    return check_key_record(record), None


def check_key_record(record: Any) -> bytes:
    """The raw public key of a key record. An issuer's own extra members are
    left alone."""
    if not isinstance(record, dict) or not set(_KEY_RECORD) <= set(record):
        raise MardError(f"a key record needs the members {sorted(_KEY_RECORD)}")
    if record["algorithm"] != "ed25519":
        raise MardError("a key record's algorithm must be ed25519")
    raw = b64decode(record["public_key"], "a key record's public_key", 32)
    if record["fingerprint"] != fingerprint(raw):
        raise MardError("a key record's fingerprint is not its key's")
    if not is_text(record["holder"], MAX_NAME, 1) or not is_date(record["valid_from"]):
        raise MardError(
            "a key record's holder or valid_from does not follow the format"
        )
    return raw


def build_declaration(
    *,
    declaration_id: str,
    stream: str,
    supersedes: str | None,
    declared_at: dt.datetime,
    declarant: Mapping[str, Any],
    issuer_name: str,
    signing_key: str,
    catalog_default: Mapping[str, Any] | None,
    licensing_route: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]] = (),
    attestations: Sequence[Mapping[str, Any]] = (),
    territories: Sequence[str] = ("world",),
    status: str = "active",
    declaration_format: str = FORMAT,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The unsigned declaration and its works in tree order, validated. Every
    string is put into NFC first."""
    works = ordered([validate_record(nfc(dict(r))) for r in records])
    declaration = validate_declaration(
        nfc(
            {
                "format": declaration_format,
                "declaration_id": declaration_id,
                "stream": stream,
                "supersedes": supersedes,
                "status": status,
                "declared_at": instant(declared_at),
                "declarant": dict(declarant),
                "issuer": {"name": issuer_name, "signing_key": signing_key},
                "authority": {"territories": list(territories)},
                "catalog_default": None
                if catalog_default is None
                else dict(catalog_default),
                "licensing_route": dict(licensing_route),
                "works_commitment": commitment(works),
                "attestations": [dict(a) for a in attestations],
            }
        )
    )
    for record in works:
        check_work_in(declaration, record["work"])
    return declaration, works


def sign(declaration: Mapping[str, Any], signer: Signer) -> str:
    """The base64 signature over the declaration's canonical bytes, checked
    before it is returned."""
    d = validate_declaration(dict(declaration))
    raw = signer.public_key_raw
    if d["issuer"]["signing_key"] != fingerprint(raw):
        raise MardError("the declaration names another key than the signer's")
    message = canonical(d)
    signature = signer.sign(message)
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(signature, message)
    except InvalidSignature as exc:
        raise MardError("the signature does not verify") from exc
    return b64encode(signature)


def signed_file_bytes(
    declaration: Mapping[str, Any],
    signature: str,
    pq_signature: str | None = None,
) -> bytes:
    """The signed declaration file: the exact bytes a timestamp is for. A 0.3
    file holds its ML-DSA-87 signature too."""
    signed = {"declaration": dict(declaration), "signature": signature}
    if pq_signature is not None:
        signed["pq_signature"] = pq_signature
    return canonical(signed)


def opentimestamps(proof: bytes) -> dict[str, str]:
    """A ``timestamps`` entry for an OpenTimestamps proof."""
    return {"type": "opentimestamps", "proof": b64encode(proof)}


def ots_digest(proof: bytes) -> bytes:
    """The SHA-256 digest an OpenTimestamps proof is for."""
    if not proof.startswith(OTS_HEADER) or len(proof) < len(OTS_HEADER) + 32:
        raise MardError("a timestamp is not an OpenTimestamps SHA-256 proof")
    return proof[len(OTS_HEADER) : len(OTS_HEADER) + 32]


def check_timestamps(timestamps: Any, signed: bytes) -> list[dict[str, Any]]:
    """The list, once every OpenTimestamps proof in it is for these signed
    bytes. Types this version does not know are left for the reader."""
    if not isinstance(timestamps, list):
        raise MardError("timestamps must be a list")
    for entry in timestamps:
        if not isinstance(entry, dict) or not is_text(entry.get("type"), 50, 1):
            raise MardError("a timestamp needs a type")
        if entry["type"] != "opentimestamps":
            continue
        exact(entry, {"type", "proof"}, "an OpenTimestamps timestamp")
        proof = b64decode(entry["proof"], "a timestamp proof")
        if ots_digest(proof) != hashlib.sha256(signed).digest():
            raise MardError("a timestamp proof is for something else than this file")
    return timestamps


def check_signed(document: Mapping[str, Any]) -> dict[str, Any]:
    """The declaration of a bundle or proof, once it follows the format, the
    key record is the issuer's key, the signature verifies and each
    OpenTimestamps proof is for the signed file."""
    d = validate_declaration(document["declaration"])
    if is_v03(document.get("format")) != (d["format"] == FORMAT_0_3):
        raise MardError("the declaration's format is not the file's version")
    if d["format"] == FORMAT_0_3:
        check_both(document, d)
    else:
        raw = check_key_record(document["issuer_key"])
        if d["issuer"]["signing_key"] != fingerprint(raw):
            raise MardError("the key record is not the declaration's signing key")
        signature = b64decode(document["signature"], "the signature", 64)
        try:
            Ed25519PublicKey.from_public_bytes(raw).verify(signature, canonical(d))
        except InvalidSignature as exc:
            raise MardError("the signature does not verify") from exc
    signed = signed_file_bytes(d, document["signature"], document.get("pq_signature"))
    check_timestamps(document["timestamps"], signed)
    return d


def bundle(
    declaration: Mapping[str, Any],
    signature: str,
    issuer_key: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    timestamps: Sequence[Mapping[str, Any]],
    pq_signature: str | None = None,
) -> dict[str, Any]:
    """The file a declarant downloads and may publish: a 0.3 bundle when it
    is given an ML-DSA-87 signature."""
    made = {
        "format": BUNDLE_FORMAT if pq_signature is None else BUNDLE_FORMAT_0_3,
        "declaration": dict(declaration),
        "signature": signature,
        "issuer_key": dict(issuer_key),
        "works": [dict(r) for r in records],
        "timestamps": [dict(t) for t in timestamps],
    }
    if pq_signature is not None:
        made["pq_signature"] = pq_signature
    return made


def verify_bundle(document: Any) -> dict[str, Any]:
    """The declaration of a bundle, once it is signed by the key it carries
    and its works are exactly the ones the signed root commits to."""
    canonical(document)  # the whole file: NFC, no lone surrogate, whole numbers
    is_03 = isinstance(document, dict) and document.get("format") == BUNDLE_FORMAT_0_3
    keys = SIGNED_KEYS_0_3 if is_03 else SIGNED_KEYS
    doc = exact(document, keys | {"format", "works"}, "the bundle")
    if doc["format"] not in (BUNDLE_FORMAT, BUNDLE_FORMAT_0_3):
        raise MardError(f"this is not a {BUNDLE_FORMAT} file")
    d = check_signed(doc)
    if not isinstance(doc["works"], list):
        raise MardError("works must be a list")
    records = [validate_record(r) for r in doc["works"]]
    check_order(records)
    for record in records:
        check_work_in(d, record["work"])
    if commitment(records) != d["works_commitment"]:
        raise MardError("the works are not the ones the declaration commits to")
    return d


def file_bytes(document: Mapping[str, Any]) -> bytes:
    """A bundle or proof as a readable file. Its layout is not what is
    signed: every canonical form is recomputed on check."""
    canonical(document)  # refuse what no MARD file may hold, before writing it
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False)
    return (text + "\n").encode("utf-8")
