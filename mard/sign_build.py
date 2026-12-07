"""What ``mard sign`` reads from a plain description of a declaration, and the
declaration and works it builds from it (see examples/sign-input.json)."""

from __future__ import annotations

import datetime as dt
import importlib
import secrets
import uuid
from typing import Any

mard = importlib.import_module(__package__)

TOP = {
    "stream",
    "supersedes",
    "status",
    "declarant",
    "issuer_name",
    "territories",
    "catalog_default_uses",
    "catalog_default_confirmed_at",
    "licensing_route",
    "attestations",
    "works",
}
WORK = {
    "title",
    "iswc",
    "local_id",
    "components",
    "embodied_in_isrcs",
    "uses",
    "licensing_route",
    "writers",
}


def only(value: Any, allowed: set[str], what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise mard.MardError(f"{what} must be an object")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise mard.MardError(f"{what} has members the signer does not know: {unknown}")
    return value


def make_record(entry: Any) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """A works entry with a fresh salt, and the opening of its writers."""
    w = only(entry, WORK, "a work")
    for need in ("title", "iswc", "components", "uses"):
        if need not in w:
            raise mard.MardError(f"a work needs {need!r}")
    writers, opening = mard.nfc(w.get("writers")), None
    work: dict[str, Any] = {
        "title": w["title"],
        "iswc": w["iswc"],
        "components": w["components"],
        "embodied_in_isrcs": sorted(set(w.get("embodied_in_isrcs", []))),
        "writers_commitment": None,
        "uses": w["uses"],
    }
    if "licensing_route" in w:
        work["licensing_route"] = w["licensing_route"]
    if writers:
        opening = {"salt": secrets.token_hex(16), "writers": writers}
        work["writers_commitment"] = mard.writers_commitment(opening["salt"], writers)
    key = mard.sort_key_of(work, w.get("local_id"))
    return {"salt": secrets.token_hex(16), "sort_key": key, "work": work}, opening


def build(
    spec: dict[str, Any],
    fingerprint: str,
    now: dt.datetime,
    declaration_format: str = mard.FORMAT,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    """The declaration, its works in order, and the writers' openings."""
    records, openings = [], {}
    for entry in spec.get("works", []):
        record, opening = make_record(entry)
        records.append(record)
        if opening is not None:
            openings[record["sort_key"]] = opening
    uses = spec.get("catalog_default_uses")
    default = None
    if uses is not None:
        said = spec.get("catalog_default_confirmed_at") or mard.instant(now)
        default = {"uses": uses, "confirmed_at": said}
    declaration, ordered = mard.build_declaration(
        declaration_id=str(uuid.uuid4()),
        stream=spec.get("stream", ""),
        supersedes=spec.get("supersedes"),
        declared_at=now,
        declarant=spec.get("declarant", {}),
        issuer_name=spec.get("issuer_name", ""),
        signing_key=fingerprint,
        catalog_default=default,
        licensing_route=spec.get("licensing_route", mard.CLOSED),
        records=records,
        attestations=spec.get("attestations", []),
        territories=spec.get("territories", ["world"]),
        status=spec.get("status", "active"),
        declaration_format=declaration_format,
    )
    return declaration, ordered, openings
