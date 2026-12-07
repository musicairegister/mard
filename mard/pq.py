"""MARD 0.3: the post-quantum signature and the composite key record (SPEC.md
sections 7 and 9).

A 0.3 declaration carries two signatures over the same bytes, the canonical
bytes of the declaration: Ed25519, as in 0.2, and ML-DSA-87 (FIPS 204, pure
mode, context ``MARD declaration``). A file counts only when both verify, under
a composite key record that holds both public keys and one fingerprint for the
pair. Nothing here reads a file, a database or the network.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import (
    MardError,
    b64decode,
    b64encode,
    canonical,
    is_date,
    is_text,
    sha256_hex,
)
from .declaration import FORMAT_0_3, MAX_NAME, validate_declaration

if TYPE_CHECKING:
    from .bundle import Signer

BUNDLE_FORMAT_0_3 = "mard-bundle/0.3"
PROOF_FORMAT_0_3 = "mard-proof/0.3"
SIGNED_KEYS_0_3 = frozenset(
    {"declaration", "signature", "pq_signature", "issuer_key", "timestamps"}
)
# The parameter set, in one place: change these four lines to change it (a new
# parameter set is a new format version, and a new algorithm string).
COMPOSITE = "ed25519+ml-dsa-87"
ML_DSA_PRIVATE = mldsa.MLDSA87PrivateKey
ML_DSA_PUBLIC = mldsa.MLDSA87PublicKey
ML_DSA_KEY_LENGTH, ML_DSA_SIGNATURE_LENGTH = 2592, 4627
#: The context string of every ML-DSA-87 signature: 16 ASCII bytes.
ML_DSA_CONTEXT = b"MARD declaration"
ED25519_KEY_LENGTH = 32
ML_DSA_SEED_LENGTH = 32
_COMPOSITE_RECORD = (
    "algorithm",
    "public_key",
    "pq_public_key",
    "fingerprint",
    "holder",
    "valid_from",
)


class MlDsaSigner(Protocol):
    """Whatever holds the issuer's ML-DSA-87 private key."""

    @property
    def public_key_raw(self) -> bytes: ...

    def sign(self, message: bytes, context: bytes) -> bytes: ...


class MlDsaKeySigner:
    """An ML-DSA-87 private key, made from its 32-byte seed, as an ``MlDsaSigner``."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != ML_DSA_SEED_LENGTH:
            raise MardError(f"an ML-DSA-87 seed is {ML_DSA_SEED_LENGTH} bytes")
        self._key = ML_DSA_PRIVATE.from_seed_bytes(seed)

    @property
    def public_key_raw(self) -> bytes:
        raw: bytes = self._key.public_key().public_bytes_raw()
        return raw

    def sign(self, message: bytes, context: bytes) -> bytes:
        signature: bytes = self._key.sign(message, context)
        return signature


def is_v03(format_name: Any) -> bool:
    """Whether a declaration, bundle or proof format name is a 0.3 one."""
    return isinstance(format_name, str) and format_name.endswith("/0.3")


def composite_fingerprint(ed25519_raw: bytes, ml_dsa_raw: bytes) -> str:
    """The name of a composite key: the SHA-256 of the Ed25519 raw bytes
    followed by the ML-DSA-87 raw bytes."""
    return sha256_hex(ed25519_raw + ml_dsa_raw)


def composite_key_record(
    ed25519_raw: bytes, ml_dsa_raw: bytes, holder: str, valid_from: dt.date
) -> dict[str, Any]:
    """The public record of an issuer's composite key."""
    return {
        "algorithm": COMPOSITE,
        "public_key": b64encode(ed25519_raw),
        "pq_public_key": b64encode(ml_dsa_raw),
        "fingerprint": composite_fingerprint(ed25519_raw, ml_dsa_raw),
        "holder": holder,
        "valid_from": valid_from.isoformat(),
    }


def check_composite_record(record: Any) -> tuple[bytes, bytes]:
    """The raw Ed25519 and ML-DSA-87 public keys of a composite key record.
    An issuer's own extra members are left alone."""
    if not isinstance(record, dict) or not set(_COMPOSITE_RECORD) <= set(record):
        raise MardError(f"a key record needs the members {sorted(_COMPOSITE_RECORD)}")
    if record["algorithm"] != COMPOSITE:
        raise MardError(f"a composite key record's algorithm must be {COMPOSITE}")
    ed = b64decode(record["public_key"], "a key record's public_key", 32)
    name = "a key record's pq_public_key"
    pq = b64decode(record["pq_public_key"], name, ML_DSA_KEY_LENGTH)
    if record["fingerprint"] != composite_fingerprint(ed, pq):
        raise MardError("a key record's fingerprint is not its keys'")
    if not is_text(record["holder"], MAX_NAME, 1) or not is_date(record["valid_from"]):
        raise MardError(
            "a key record's holder or valid_from does not follow the format"
        )
    return ed, pq


def ml_dsa_verify(public_raw: bytes, signature: bytes, message: bytes) -> None:
    """Raise ``MardError`` unless this is an ML-DSA-87 signature of ``message``
    under the context ``MARD declaration``."""
    try:
        key = ML_DSA_PUBLIC.from_public_bytes(public_raw)
        key.verify(signature, message, ML_DSA_CONTEXT)
    except (InvalidSignature, ValueError) as exc:
        raise MardError("the ML-DSA-87 signature does not verify") from exc


def sign_both(
    declaration: Mapping[str, Any], signer: Signer, pq_signer: MlDsaSigner
) -> tuple[str, str]:
    """The base64 Ed25519 and ML-DSA-87 signatures over the declaration's
    canonical bytes, each checked before they are returned."""
    d = validate_declaration(dict(declaration))
    if d["format"] != FORMAT_0_3:
        raise MardError(f"only a {FORMAT_0_3} declaration carries two signatures")
    ed, pq = signer.public_key_raw, pq_signer.public_key_raw
    if d["issuer"]["signing_key"] != composite_fingerprint(ed, pq):
        raise MardError("the declaration names another key than the signers'")
    message = canonical(d)
    signature = signer.sign(message)
    try:
        Ed25519PublicKey.from_public_bytes(ed).verify(signature, message)
    except InvalidSignature as exc:
        raise MardError("the Ed25519 signature does not verify") from exc
    pq_signature = pq_signer.sign(message, ML_DSA_CONTEXT)
    ml_dsa_verify(pq, pq_signature, message)
    return b64encode(signature), b64encode(pq_signature)


def check_both(document: Mapping[str, Any], d: Mapping[str, Any]) -> None:
    """Raise ``MardError`` unless the document's key record is the declaration's
    composite signing key and both of its signatures verify."""
    record = document["issuer_key"]
    if not isinstance(record, dict) or record.get("algorithm") != COMPOSITE:
        raise MardError(
            f"a {FORMAT_0_3} declaration must be signed under a {COMPOSITE} key record"
        )
    ed, pq = check_composite_record(record)
    if d["issuer"]["signing_key"] != composite_fingerprint(ed, pq):
        raise MardError("the key record is not the declaration's signing key")
    signature = b64decode(document["signature"], "the signature", 64)
    pq_name = "the ML-DSA-87 signature"
    pq_signature = b64decode(document["pq_signature"], pq_name, ML_DSA_SIGNATURE_LENGTH)
    message = canonical(d)
    try:
        Ed25519PublicKey.from_public_bytes(ed).verify(signature, message)
    except InvalidSignature as exc:
        raise MardError("the Ed25519 signature does not verify") from exc
    ml_dsa_verify(pq, pq_signature, message)
