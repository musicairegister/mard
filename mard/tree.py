"""The commitment to a declaration's works (SPEC.md sections 5.1 and 6).

A sorted, salted RFC 6962 Merkle tree: one work can be proven, or shown to be
absent, without showing any other work's contents. Nothing here reads a file,
a database or the network.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from itertools import pairwise
from typing import Any

from .canonical import MardError, canonical, is_hash, is_iswc, is_salt, sha256_hex
from .declaration import TREE, exact, validate_work

_LOCAL_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")


def is_sort_key(value: Any) -> bool:
    """``iswc:`` and an ISWC whose check digit is right, or ``local:<id>``."""
    if not isinstance(value, str):
        return False
    kind, _, rest = value.partition(":")
    if kind == "iswc":
        return is_iswc(rest)
    return kind == "local" and _LOCAL_ID.fullmatch(rest) is not None


def sort_key_of(work: Mapping[str, Any], local_id: str | None = None) -> str:
    """``iswc:<ISWC>`` for a work with an ISWC, otherwise ``local:<id>``."""
    if work["iswc"] is not None:
        return f"iswc:{work['iswc']}"
    if local_id is None or not _LOCAL_ID.fullmatch(local_id):
        raise MardError("a work without an ISWC needs a local id")
    return f"local:{local_id}"


def validate_record(record: Any) -> dict[str, Any]:
    """A listed work with its salt and sort key, or ``MardError``."""
    r = exact(record, {"salt", "sort_key", "work"}, "a works entry")
    if not is_salt(r["salt"]):
        raise MardError("a works entry's salt is not 32 lowercase hex characters")
    work = validate_work(r["work"])
    key = r["sort_key"]
    if not is_sort_key(key) or key.startswith("iswc:") != (work["iswc"] is not None):
        raise MardError("a works entry's sort_key does not follow the format")
    if work["iswc"] is not None and key != f"iswc:{work['iswc']}":
        raise MardError("a works entry's sort_key is not its work's ISWC")
    return r


def leaf_data(salt: str, sort_key: str, work_sha256: str) -> bytes:
    """What a leaf hashes: the salt, the key and the hash of the work, never
    the work itself, so a neighbour can be shown without its contents."""
    return canonical({"salt": salt, "sort_key": sort_key, "work_sha256": work_sha256})


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def record_leaf(record: Mapping[str, Any]) -> bytes:
    """The leaf hash of a listed work."""
    work_sha256 = sha256_hex(canonical(record["work"]))
    return leaf_hash(leaf_data(record["salt"], record["sort_key"], work_sha256))


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(count: int) -> int:
    """The largest power of two smaller than ``count`` (which is above 1)."""
    k = 1
    while k * 2 < count:
        k *= 2
    return k


def _root(leaves: Sequence[bytes], start: int, end: int) -> bytes:
    if end - start == 1:
        return leaves[start]
    middle = start + _split(end - start)
    return _node(_root(leaves, start, middle), _root(leaves, middle, end))


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """The RFC 6962 tree hash of leaf hashes, in the order given."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    return _root(leaves, 0, len(leaves))


def audit_path(index: int, leaves: Sequence[bytes]) -> list[bytes]:
    """RFC 6962 section 2.1.1: the hashes that lead leaf ``index`` to the root."""
    if not 0 <= index < len(leaves):
        raise MardError("no such leaf")
    path: list[bytes] = []
    start, end = 0, len(leaves)
    while end - start > 1:
        middle = start + _split(end - start)
        if index < middle:
            path.append(_root(leaves, middle, end))
            end = middle
        else:
            path.append(_root(leaves, start, middle))
            start = middle
    path.reverse()
    return path


def root_from_path(index: int, size: int, leaf: bytes, path: Sequence[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2: the root a leaf and its audit path lead to."""
    if not 0 <= index < size:
        raise MardError("the proof's leaf_index is outside the tree")
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            raise MardError("the proof's audit path is too long")
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = _node(r, p)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise MardError("the proof's audit path is too short")
    return r


def ordered(records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The entries in tree order, refusing two with one sort key."""
    result = sorted((dict(r) for r in records), key=lambda r: r["sort_key"].encode())
    check_order(result)
    return result


def check_order(records: Sequence[Mapping[str, Any]]) -> None:
    keys = [r["sort_key"].encode("utf-8") for r in records]
    for before, after in pairwise(keys):
        if before == after:
            raise MardError(f"two works share the sort key {after.decode()}")
        if before > after:
            raise MardError("the works are not in sort key order")


def commitment(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """``works_commitment`` for entries already validated and in order."""
    check_order(records)
    root = merkle_root([record_leaf(r) for r in records])
    return {"tree": TREE, "work_count": len(records), "root": root.hex()}


def writers_commitment(salt: str, writers: Sequence[Any]) -> str:
    """The hash that commits to a work's writers without naming them. The
    salt and the list are the opening, kept privately."""
    if not is_salt(salt):
        raise MardError("a writers salt is not 32 lowercase hex characters")
    if not isinstance(writers, list | tuple):
        raise MardError("a writers list must be a list")
    return sha256_hex(canonical({"salt": salt, "writers": list(writers)}))


def path_hashes(value: Any, what: str) -> list[bytes]:
    """An audit path as written in a proof file."""
    if not isinstance(value, list) or not all(is_hash(item) for item in value):
        raise MardError(f"{what} is not a list of hashes")
    return [bytes.fromhex(item) for item in value]
