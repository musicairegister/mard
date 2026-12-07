"""Asking the Music AI Register to publish a bundle (REGISTER.md section 10).

A valid bundle proves who signed a declaration, not that its issuer wants it
published: a declarant may hold a bundle its issuer has signed and not
published. So a submission carries the bundle and a publish request: the
issuer's signature, with the same key, over a fixed line and the hash of the
signed declaration file. The line cannot be the start of a canonical JSON
object, so a request signature can never be taken for a declaration's.

Nothing here reads a file, a database or the network.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .bundle import (
    Signer,
    check_any_key_record,
    signed_file_bytes,
    verify_bundle,
)
from .canonical import MardError, b64decode, b64encode, is_hash, sha256_hex
from .declaration import exact

SUBMISSION_FORMAT = "mar-submission/1"
REQUEST_LINE = b"MARD publish request 1\n"


def signed_of(declaration: Mapping[str, Any], document: Mapping[str, Any]) -> bytes:
    """The signed declaration file of a bundle, whichever version it is."""
    return signed_file_bytes(
        declaration, document["signature"], document.get("pq_signature")
    )


def request_message(signed_sha256: str) -> bytes:
    """The bytes a publish request signs: the fixed line, then the hash."""
    if not is_hash(signed_sha256):
        raise MardError("signed_sha256 must be a hash")
    return REQUEST_LINE + signed_sha256.encode("ascii")


def submission(document: Mapping[str, Any], signer: Signer) -> dict[str, Any]:
    """A submission of a bundle, its publish request signed by ``signer``,
    which must hold the key that signed the declaration."""
    declaration = verify_bundle(document)
    if check_any_key_record(document["issuer_key"])[0] != signer.public_key_raw:
        raise MardError("the declaration was signed with another key than this one")
    signed_sha256 = sha256_hex(signed_of(declaration, document))
    signature = signer.sign(request_message(signed_sha256))
    made = {
        "format": SUBMISSION_FORMAT,
        "bundle": dict(document),
        "request": {"signed_sha256": signed_sha256, "signature": b64encode(signature)},
    }
    check_submission(made)
    return made


def check_submission(document: Any) -> dict[str, Any]:
    """The declaration of a submission, once its bundle checks and its publish
    request is signed by the key that signed the declaration, over the hash of
    that declaration's signed file."""
    doc = exact(document, {"format", "bundle", "request"}, "the submission")
    if doc["format"] != SUBMISSION_FORMAT:
        raise MardError(f"this is not a {SUBMISSION_FORMAT} file")
    request = exact(doc["request"], {"signed_sha256", "signature"}, "the request")
    message = request_message(request["signed_sha256"])
    declaration = verify_bundle(doc["bundle"])
    bundle = doc["bundle"]
    if request["signed_sha256"] != sha256_hex(signed_of(declaration, bundle)):
        raise MardError("the request is for another declaration than the bundle's")
    raw = check_any_key_record(bundle["issuer_key"])[0]
    signature = b64decode(request["signature"], "the request's signature", 64)
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(signature, message)
    except InvalidSignature as exc:
        raise MardError("the request is not signed by the declaration's key") from exc
    return declaration
