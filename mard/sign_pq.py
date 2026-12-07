"""The post-quantum side of ``mard sign``: a composite key and a 0.3 signature.

A 0.3 declaration is signed with the Ed25519 key and an ML-DSA-87 key together.
The ML-DSA-87 private key is its 32-byte seed, written as base64 in a file.
"""

from __future__ import annotations

import datetime as dt
import secrets
from pathlib import Path
from typing import Any

from .bundle import check_any_key_record
from .canonical import MardError, b64decode, b64encode
from .pq import COMPOSITE, MlDsaKeySigner, composite_key_record

SEED_FILE = "pq-seed.b64"


def load_pq_signer(path: str | None) -> MlDsaKeySigner | None:
    """The ML-DSA-87 signer for a seed file, or None when no file is given."""
    if path is None:
        return None
    text = Path(path).read_text(encoding="ascii").strip()
    return MlDsaKeySigner(b64decode(text, "the ML-DSA-87 seed", 32))


def check_record(record: Any, ed_raw: bytes, pq: MlDsaKeySigner | None) -> None:
    """The key record must be the composite one of these keys when there is an
    ML-DSA-87 key, and an Ed25519-only one of the Ed25519 key when there is not."""
    composite = isinstance(record, dict) and record.get("algorithm") == COMPOSITE
    if pq is None and composite:
        raise MardError(
            "the key record holds an ML-DSA-87 key: give its seed with "
            "--pq-seed to sign a 0.3 declaration"
        )
    if pq is not None and not composite:
        raise MardError(
            f"--pq-seed signs a 0.3 declaration, which needs a {COMPOSITE} key record"
        )
    ed, pq_raw = check_any_key_record(record)
    if ed != ed_raw or (pq is not None and pq_raw != pq.public_key_raw):
        raise MardError("the key record is not for those private keys")


def keygen_composite(
    ed_raw: bytes, holder: str, valid_from: dt.date
) -> tuple[dict[str, Any], bytes]:
    """A fresh ML-DSA-87 key beside an Ed25519 one: the composite key record
    and the seed file's bytes."""
    seed = secrets.token_bytes(32)
    record = composite_key_record(
        ed_raw, MlDsaKeySigner(seed).public_key_raw, holder, valid_from
    )
    check_any_key_record(record)
    return record, b64encode(seed).encode("ascii") + b"\n"
