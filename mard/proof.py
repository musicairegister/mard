"""Proofs about one work (SPEC.md section 10): that a signed declaration
lists it, or that it does not, without showing any other work's contents.

Nothing here reads a file, a database or the network.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .bundle import SIGNED_KEYS, check_signed, verify_bundle
from .canonical import MardError, canonical, is_hash, is_salt, sha256_hex
from .declaration import check_work_in, exact
from .pq import PROOF_FORMAT_0_3, SIGNED_KEYS_0_3, is_v03
from .tree import (
    audit_path,
    is_sort_key,
    leaf_data,
    leaf_hash,
    path_hashes,
    record_leaf,
    root_from_path,
    validate_record,
)

PROOF_FORMAT = "mard-proof/0.2"


def _neighbour(
    index: int, records: Sequence[Mapping[str, Any]], leaves: Sequence[bytes]
) -> dict[str, Any] | None:
    """A neighbour as an absence proof shows it: its salt, key and the hash
    of its work, never the work."""
    if not 0 <= index < len(records):
        return None
    record = records[index]
    return {
        "leaf_index": index,
        "leaf": {
            "salt": record["salt"],
            "sort_key": record["sort_key"],
            "work_sha256": sha256_hex(canonical(record["work"])),
        },
        "audit_path": [h.hex() for h in audit_path(index, leaves)],
    }


def prove(bundle_document: Mapping[str, Any], sort_key: str) -> dict[str, Any]:
    """A proof file for one sort key, cut from a bundle: inclusion when the
    declaration lists it, absence when it does not."""
    verify_bundle(bundle_document)
    if not is_sort_key(sort_key):
        raise MardError("that is not a sort key: iswc:<ISWC> or local:<id>")
    records = bundle_document["works"]
    leaves = [record_leaf(r) for r in records]
    keys = [r["sort_key"] for r in records]
    if sort_key in keys:
        index = keys.index(sort_key)
        proof: dict[str, Any] = {
            "type": "inclusion",
            "leaf_index": index,
            "leaf": dict(records[index]),
            "audit_path": [h.hex() for h in audit_path(index, leaves)],
        }
    else:
        target = sort_key.encode("utf-8")
        after = sum(1 for key in keys if key.encode("utf-8") < target)
        proof = {
            "type": "absence",
            "sort_key": sort_key,
            "left": _neighbour(after - 1, records, leaves),
            "right": _neighbour(after, records, leaves),
        }
    if is_v03(bundle_document["format"]):
        fmt, signed_keys = PROOF_FORMAT_0_3, SIGNED_KEYS_0_3
    else:
        fmt, signed_keys = PROOF_FORMAT, SIGNED_KEYS
    return {
        "format": fmt,
        **{name: bundle_document[name] for name in sorted(signed_keys)},
        "proof": proof,
    }


def _check_inclusion(d: Mapping[str, Any], proof: Any) -> dict[str, Any]:
    p = exact(proof, {"type", "leaf_index", "leaf", "audit_path"}, "the proof")
    record = validate_record(p["leaf"])
    check_work_in(d, record["work"])
    _to_root(d, p["leaf_index"], record_leaf(record), p["audit_path"])
    return {"type": "inclusion", "sort_key": record["sort_key"], "work": record["work"]}


def _to_root(d: Mapping[str, Any], index: Any, leaf: bytes, path: Any) -> None:
    commitment = d["works_commitment"]
    if type(index) is not int:
        raise MardError("the proof's leaf_index is not a whole number")
    hashes = path_hashes(path, "the proof's audit_path")
    root = root_from_path(index, commitment["work_count"], leaf, hashes)
    if root.hex() != commitment["root"]:
        raise MardError("the proof does not lead to the declaration's signed root")


def _check_neighbour(d: Mapping[str, Any], value: Any, what: str) -> tuple[int, bytes]:
    """A neighbour's position and sort key, once its path leads to the root."""
    n = exact(value, {"leaf_index", "leaf", "audit_path"}, what)
    leaf = exact(n["leaf"], {"salt", "sort_key", "work_sha256"}, f"{what}.leaf")
    if not (
        is_salt(leaf["salt"])
        and is_sort_key(leaf["sort_key"])
        and is_hash(leaf["work_sha256"])
    ):
        raise MardError(f"{what}.leaf does not follow the format")
    data = leaf_data(leaf["salt"], leaf["sort_key"], leaf["work_sha256"])
    _to_root(d, n["leaf_index"], leaf_hash(data), n["audit_path"])
    return n["leaf_index"], leaf["sort_key"].encode("utf-8")


def _check_absence(d: Mapping[str, Any], proof: Any) -> dict[str, Any]:
    p = exact(proof, {"type", "sort_key", "left", "right"}, "the proof")
    if not is_sort_key(p["sort_key"]):
        raise MardError("the proof's sort_key does not follow the format")
    target, count = p["sort_key"].encode("utf-8"), d["works_commitment"]["work_count"]
    left = None if p["left"] is None else _check_neighbour(d, p["left"], "left")
    right = None if p["right"] is None else _check_neighbour(d, p["right"], "right")
    if count == 0:
        ok = left is None and right is None
    else:
        ok = (
            (left is not None or right is not None)
            and (left is None or left[1] < target)
            and (right is None or target < right[1])
            and (left[0] if left else -1) + 1 == (right[0] if right else count)
        )
    if not ok:
        raise MardError("the neighbours shown do not prove the work is absent")
    return {"type": "absence", "sort_key": p["sort_key"], "work": None}


def verify_proof(document: Any) -> dict[str, Any]:
    """What a proof file shows, once it checks: its ``type``, the
    ``sort_key``, the ``work`` (None for absence) and the ``declaration``."""
    canonical(document)  # the whole file: NFC, no lone surrogate, whole numbers
    is_03 = isinstance(document, dict) and document.get("format") == PROOF_FORMAT_0_3
    keys = SIGNED_KEYS_0_3 if is_03 else SIGNED_KEYS
    doc = exact(document, keys | {"format", "proof"}, "the proof file")
    if doc["format"] not in (PROOF_FORMAT, PROOF_FORMAT_0_3):
        raise MardError(f"this is not a {PROOF_FORMAT} file")
    d = check_signed(doc)
    kind = doc["proof"].get("type") if isinstance(doc["proof"], dict) else None
    if kind == "inclusion":
        shown = _check_inclusion(d, doc["proof"])
    elif kind == "absence":
        shown = _check_absence(d, doc["proof"])
    else:
        raise MardError("the proof's type must be inclusion or absence")
    return {**shown, "declaration": d}
