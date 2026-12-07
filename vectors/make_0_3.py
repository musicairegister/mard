#!/usr/bin/env python3
# ruff: noqa: T201, RUF100
"""Write the MARD 0.3 test key record, example and test vectors.

    python vectors/make_0_3.py

Everything is signed with fixed TEST keys, never a real issuer's: the Ed25519 key
is made from the SHA-256 of one fixed label, the ML-DSA-87 key (from its 32-byte
seed, FIPS 204 ``ML-DSA.KeyGen_internal``) from that of another. Ed25519 signing
is deterministic; ML-DSA-87 signing is randomised, so running this again writes
different, equally valid ML-DSA-87 signatures. Files written:

    examples/test-keys-0.3/<fingerprint>.json   the composite test key record
    examples/0.3/reserved.json              a signed 0.3 bundle
    vectors/vectors-0.3.json                keys, bytes and signatures to reproduce
    vectors/invalid-0.3.json                0.3 files a checker must refuse
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import mard
from mard.cmd_sign import KeySigner

ED_LABEL = b"mard 0.3 example: ed25519 TEST key"
PQ_LABEL = b"mard 0.3 example: ml-dsa-87 TEST key"
ED_SEED = hashlib.sha256(ED_LABEL).digest()
PQ_SEED = hashlib.sha256(PQ_LABEL).digest()
HOLDER = "Example 0.3 test issuer key (not a real issuer's)"
CALENDAR = b"https://calendar.example.invalid"
USES = {
    "UseForDataMining": "reserved",
    "UseForTrainingGenerativeAI": "reserved",
    "UseForTrainingNonGenerativeAI": "not_stated",
}
ED_SIGNER = KeySigner(Ed25519PrivateKey.from_private_bytes(ED_SEED))
PQ_SIGNER = mard.MlDsaKeySigner(PQ_SEED)
RECORD = mard.composite_key_record(
    ED_SIGNER.public_key_raw,
    PQ_SIGNER.public_key_raw,
    HOLDER,
    dt.date(2026, 1, 1),
)
#: The same Ed25519 key as an Ed25519-only record (what a 0.3 file must not use).
ED_ONLY_RECORD = mard.key_record(ED_SIGNER.public_key_raw, HOLDER, dt.date(2026, 1, 1))
Change = Any


def varbytes(data: bytes) -> bytes:
    return bytes([len(data)]) + data  # every length here is under 128


def pending_proof(signed: bytes) -> bytes:
    """An OpenTimestamps proof for ``signed`` that ends in a pending attestation
    from a calendar that does not exist."""
    pending = bytes.fromhex("83dfe30d2ef90c8e") + varbytes(varbytes(CALENDAR))
    path = b"\xf0" + varbytes(bytes(16)) + b"\x08" + b"\x00" + pending
    return mard.OTS_HEADER + hashlib.sha256(signed).digest() + path


def works() -> list[dict[str, Any]]:
    def salt(label: str) -> str:
        return hashlib.sha256(f"mard 0.3 example salt: {label}".encode()).hexdigest()[
            :32
        ]

    base = {"embodied_in_isrcs": [], "writers_commitment": None, "uses": USES}
    first = {
        "title": "Example Song One",
        "iswc": "T0345246801",
        "components": ["music", "lyrics"],
        **base,
    }
    second = {
        "title": "Example Song Two",
        "iswc": None,
        "components": ["music"],
        **base,
    }
    return [
        {"salt": salt("one"), "sort_key": mard.sort_key_of(first), "work": first},
        {"salt": salt("two"), "sort_key": "local:example-two", "work": second},
    ]


def declaration(records: list[dict[str, Any]]) -> dict[str, Any]:
    built, _ = mard.build_declaration(
        declaration_id="00000000-0000-4000-8000-000000000003",
        stream="example-0.3",
        supersedes=None,
        declared_at=dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.UTC),
        declarant={"name": "Example Music Publishing", "role": None, "identifiers": []},
        issuer_name="Example Issuer (0.3 test key)",
        signing_key=RECORD["fingerprint"],
        catalog_default={"uses": USES, "confirmed_at": "2026-12-10T11:58:00Z"},
        licensing_route={"enquiries": "closed"},
        records=records,
        declaration_format=mard.FORMAT_0_3,
    )
    return built


def stamped(document: dict[str, Any]) -> dict[str, Any]:
    d, sig = document["declaration"], document["signature"]
    signed = mard.signed_file_bytes(d, sig, document.get("pq_signature"))
    document["timestamps"] = [mard.opentimestamps(pending_proof(signed))]
    return document


def valid_bundle() -> dict[str, Any]:
    records = works()
    d = declaration(records)
    signature, pq_signature = mard.sign_both(d, ED_SIGNER, PQ_SIGNER)
    document = mard.bundle(d, signature, RECORD, records, [], pq_signature)
    return stamped(document)


def resigned(document: dict[str, Any], *, ed: bool, pq: bool, context: bytes) -> Any:
    """The document with the declaration's signatures made again over its
    canonical bytes: Ed25519 when ``ed``, ML-DSA-87 under ``context`` when ``pq``."""
    message = mard.canonical(document["declaration"])
    if ed:
        document["signature"] = mard.b64encode(ED_SIGNER.sign(message))
    if pq:
        document["pq_signature"] = mard.b64encode(PQ_SIGNER.sign(message, context))
    return stamped(document)


def flip(text: str) -> str:
    """The base64 with its first byte changed."""
    raw = bytearray(mard.b64decode(text, "a signature"))
    raw[0] ^= 1
    return mard.b64encode(bytes(raw))


def case(name: str, why: str, make: Change) -> dict[str, Any]:
    document = valid_bundle()
    changed = make(document) or document
    return {"name": name, "why": why, "document": changed}


def alter(document: dict[str, Any]) -> None:
    document["declaration"]["stream"] = "example-0.3-altered"


def altered_ml_dsa_stale(document: dict[str, Any]) -> Any:
    alter(document)
    return resigned(document, ed=True, pq=False, context=mard.ML_DSA_CONTEXT)


def altered_ed25519_stale(document: dict[str, Any]) -> Any:
    alter(document)
    return resigned(document, ed=False, pq=True, context=mard.ML_DSA_CONTEXT)


def wrong_context(context: bytes) -> Change:
    def make(document: dict[str, Any]) -> Any:
        return resigned(document, ed=False, pq=True, context=context)

    return make


def ed25519_only_record(document: dict[str, Any]) -> Any:
    """Correct signatures by the same two keys, but the declaration names the
    Ed25519 key alone and the file carries an Ed25519-only record."""
    d = document["declaration"]
    d["issuer"]["signing_key"] = ED_ONLY_RECORD["fingerprint"]
    document["issuer_key"] = copy.deepcopy(ED_ONLY_RECORD)
    return resigned(document, ed=True, pq=True, context=mard.ML_DSA_CONTEXT)


def drop(document: dict[str, Any]) -> None:
    del document["pq_signature"]


def flip_ed(document: dict[str, Any]) -> None:
    document["signature"] = flip(document["signature"])


def flip_pq(document: dict[str, Any]) -> None:
    document["pq_signature"] = flip(document["pq_signature"])


CASES: list[tuple[str, str, Change]] = [
    ("declaration_altered", "the declaration changed after both signatures", alter),
    (
        "altered_only_ml_dsa_stale",
        "Ed25519 made again, ML-DSA-87 stale",
        altered_ml_dsa_stale,
    ),
    (
        "altered_only_ed25519_stale",
        "ML-DSA-87 made again, Ed25519 stale",
        altered_ed25519_stale,
    ),
    ("missing_ml_dsa_signature", "a 0.3 file without pq_signature", drop),
    ("ml_dsa_no_context", "ML-DSA-87 signed with an empty context", wrong_context(b"")),
    (
        "ml_dsa_wrong_context",
        "ML-DSA-87 signed with the context 'MARD declarations'",
        wrong_context(b"MARD declarations"),
    ),
    ("ed25519_signature_altered", "one bit of the Ed25519 signature changed", flip_ed),
    ("ml_dsa_signature_altered", "one bit of the ML-DSA-87 signature changed", flip_pq),
    (
        "ed25519_only_record",
        "a 0.3 file under an Ed25519-only key record",
        ed25519_only_record,
    ),
]


def invalid_cases() -> list[dict[str, Any]]:
    return [case(name, why, make) for name, why, make in CASES]


def vectors(document: dict[str, Any]) -> dict[str, Any]:
    d = document["declaration"]
    signed = mard.signed_file_bytes(d, document["signature"], document["pq_signature"])
    return {
        "format": "mard-vectors/0.3",
        "about": "TEST keys only, made from the fixed labels below. ML-DSA-87 signing is "
        "randomised: any valid signature is as good as the stored one.",
        "test_keys": {
            "ed25519_seed_label": ED_LABEL.decode(),
            "ed25519_seed_hex": ED_SEED.hex(),
            "pq_seed_label": PQ_LABEL.decode(),
            "pq_seed_hex": PQ_SEED.hex(),
            "record": RECORD,
        },
        "ml_dsa_context": mard.ML_DSA_CONTEXT.decode("ascii"),
        "ml_dsa_context_hex": mard.ML_DSA_CONTEXT.hex(),
        "signed": {
            "declaration": d,
            "declaration_utf8_hex": mard.canonical(d).hex(),
            "signature": document["signature"],
            "pq_signature": document["pq_signature"],
            "signed_file_utf8_hex": signed.hex(),
            "signed_file_sha256": hashlib.sha256(signed).hexdigest(),
        },
        "valid_files": ["examples/0.3/reserved.json"],
    }


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(f"wrote {path.relative_to(ROOT)}")


def text(value: Any) -> bytes:
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode()


def main() -> int:
    document = valid_bundle()
    mard.verify_bundle(document)
    write(
        ROOT / "examples" / "test-keys-0.3" / f"{RECORD['fingerprint']}.json",
        text(RECORD),
    )
    write(ROOT / "examples" / "0.3" / "reserved.json", mard.file_bytes(document))
    write(ROOT / "vectors" / "vectors-0.3.json", text(vectors(document)))
    write(ROOT / "vectors" / "invalid-0.3.json", text({"cases": invalid_cases()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
