"""The MARD declaration and work: what each must hold (SPEC.md sections 4 and 5).

Nothing here reads a file, a database or the network.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from typing import Any

from .canonical import (
    MAX_INT,
    MardError,
    canonical,
    is_date,
    is_hash,
    is_instant,
    is_ipi_name,
    is_isrc,
    is_iswc,
    is_text,
    is_uuid,
)

FORMAT = "mard/0.2"
FORMAT_0_3 = "mard/0.3"
TREE = "rfc6962-sha256"
#: The DDEX allowed value set 12 UseType names, word for word.
USE_TYPES = (
    "UseForDataMining",
    "UseForTrainingGenerativeAI",
    "UseForTrainingNonGenerativeAI",
)
USE_VALUES = ("reserved", "not_stated")
ROLES = ("publisher", "writer", "administrator", "agent_for_members")
ENQUIRIES = ("closed", "direct", "via_society")
ATTESTATION_TYPES = (
    "email_domain",
    "domain_matches_public_record",
    "society_acknowledgement",
    "registration_rating",
)
COMPONENTS = (["music"], ["lyrics"], ["music", "lyrics"])
CLOSED = {"enquiries": "closed"}
#: The RFC 6962 hash of no leaves.
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
MAX_NAME = 200
MAX_TITLE = 1_000
MAX_CONTACT = 300
MAX_DETAILS = 16
#: A licensing contact is one of these (SPEC.md section 4.3): an ``https``
#: address with a plain host, or a plain email address. Nothing else, so a
#: page that shows a contact as a link can never be handed a script.
CONTACT_HTTPS = (
    r"https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?"
    r"(?:[/?#][\x21-\x7e]*)?"
)
CONTACT_EMAIL = (
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
_CONTACT = re.compile(f"(?:{CONTACT_HTTPS})|(?:{CONTACT_EMAIL})")
_STREAM = re.compile(r"[A-Za-z0-9._~-]{1,128}")
_TERRITORY = re.compile(r"[A-Z]{2}")
_DETAIL_KEY = re.compile(r"[a-z][a-z0-9_]{0,31}")
_DECLARATION = frozenset(
    {
        "format",
        "declaration_id",
        "stream",
        "supersedes",
        "status",
        "declared_at",
        "declarant",
        "issuer",
        "authority",
        "catalog_default",
        "licensing_route",
        "works_commitment",
        "attestations",
    }
)
_WORK = frozenset(
    {"title", "iswc", "components", "embodied_in_isrcs", "writers_commitment", "uses"}
)


def exact(
    value: Any, keys: Iterable[str], what: str, optional: Iterable[str] = ()
) -> dict[str, Any]:
    """The object, once it has exactly these members (and maybe the optional ones)."""
    required = set(keys)
    if not isinstance(value, dict) or not required <= set(value) <= required | set(
        optional
    ):
        raise MardError(f"{what} does not have exactly the members {sorted(required)}")
    return value


def _need(ok: bool, what: str) -> None:
    if not ok:
        raise MardError(f"{what} does not follow the format")


def check_uses(value: Any, what: str) -> None:
    uses = exact(value, USE_TYPES, what)
    _need(all(word in USE_VALUES for word in uses.values()), what)


def is_contact(value: Any) -> bool:
    """An ``https://`` address or a plain email address, of at most 300
    characters: the only two things a licensing contact may be."""
    return is_text(value, MAX_CONTACT, 1) and _CONTACT.fullmatch(value) is not None


def check_route(value: Any, what: str) -> None:
    _need(isinstance(value, dict) and value.get("enquiries") in ENQUIRIES, what)
    if value["enquiries"] == "direct":
        exact(value, {"enquiries", "contact"}, what)
        _need(is_contact(value["contact"]), f"{what}.contact")
    elif value["enquiries"] == "via_society":
        exact(value, {"enquiries"}, what, optional={"society"})
        if "society" in value:
            _need(is_text(value["society"], MAX_NAME, 1), f"{what}.society")
    else:
        exact(value, {"enquiries"}, what)


def _check_declarant(value: Any) -> None:
    declarant = exact(value, {"name", "role", "identifiers"}, "declarant")
    _need(is_text(declarant["name"], MAX_NAME, 1), "declarant.name")
    role = declarant["role"]
    _need(role is None or role in ROLES, "declarant.role")
    identifiers = declarant["identifiers"]
    _need(isinstance(identifiers, list), "declarant.identifiers")
    seen = set()
    for entry in identifiers:
        exact(entry, {"scheme", "value"}, "declarant.identifiers[]")
        ok = entry["scheme"] == "ipi_name" and is_ipi_name(entry["value"])
        _need(ok and entry["value"] not in seen, "declarant.identifiers[]")
        seen.add(entry["value"])


def _check_authority(value: Any) -> None:
    territories = exact(value, {"territories"}, "authority")["territories"]
    _need(isinstance(territories, list) and bool(territories), "authority.territories")
    if territories == ["world"]:
        return
    codes_ok = all(
        isinstance(code, str) and _TERRITORY.fullmatch(code) for code in territories
    )
    _need(codes_ok and territories == sorted(set(territories)), "authority.territories")


def _check_attestations(value: Any) -> None:
    _need(isinstance(value, list), "attestations")
    for entry in value:
        keys = {"type", "value", "checked_at"}
        exact(entry, keys, "attestations[]", optional={"details"})
        _need(entry["type"] in ATTESTATION_TYPES, "attestations[].type")
        _need(is_text(entry["value"], MAX_CONTACT, 1), "attestations[].value")
        _need(is_date(entry["checked_at"]), "attestations[].checked_at")
        if "details" in entry:
            _check_details(entry["details"])


def _check_details(value: Any) -> None:
    """An attestation's details: a flat object of text and whole numbers."""
    what = "attestations[].details"
    _need(isinstance(value, dict) and 1 <= len(value) <= MAX_DETAILS, what)
    for key, item in value.items():
        _need(isinstance(key, str) and bool(_DETAIL_KEY.fullmatch(key)), what)
        number = type(item) is int and 0 <= item <= MAX_INT
        _need(number or is_text(item, MAX_CONTACT, 1), f"{what}.{key}")


def _check_statement(d: dict[str, Any]) -> None:
    """What an active declaration must say, and a withdrawn one must not."""
    default, commitment = d["catalog_default"], d["works_commitment"]
    if default is not None:
        exact(default, {"uses", "confirmed_at"}, "catalog_default")
        check_uses(default["uses"], "catalog_default.uses")
        _need(is_instant(default["confirmed_at"]), "catalog_default.confirmed_at")
        if "reserved" not in default["uses"].values():
            raise MardError("catalog_default reserves nothing; write null instead")
    exact(commitment, {"tree", "work_count", "root"}, "works_commitment")
    count = commitment["work_count"]
    _need(commitment["tree"] == TREE, "works_commitment.tree")
    _need(type(count) is int and count >= 0, "works_commitment.work_count")
    _need(is_hash(commitment["root"]), "works_commitment.root")
    if count == 0 and commitment["root"] != EMPTY_ROOT:
        raise MardError("works_commitment.root is not the root of no works")
    if d["status"] == "active":
        if default is None and count == 0:
            raise MardError("the declaration declares nothing")
        return
    withdrawn_ok = (
        d["supersedes"] is not None
        and default is None
        and d["licensing_route"] == CLOSED
        and count == 0
        and d["attestations"] == []
    )
    if not withdrawn_ok:
        raise MardError(
            "a withdrawn declaration must supersede one and declare nothing"
        )


def validate_declaration(declaration: Any) -> dict[str, Any]:
    """The declaration, or ``MardError`` naming what does not follow the format."""
    d = exact(declaration, _DECLARATION, "the declaration")
    _need(d["format"] in (FORMAT, FORMAT_0_3), "format")
    _need(is_uuid(d["declaration_id"]), "declaration_id")
    stream = d["stream"]
    _need(isinstance(stream, str) and bool(_STREAM.fullmatch(stream)), "stream")
    _need(d["supersedes"] is None or is_uuid(d["supersedes"]), "supersedes")
    _need(d["supersedes"] != d["declaration_id"], "supersedes")
    _need(d["status"] in ("active", "withdrawn"), "status")
    _need(is_instant(d["declared_at"]), "declared_at")
    _check_declarant(d["declarant"])
    issuer = exact(d["issuer"], {"name", "signing_key"}, "issuer")
    _need(is_text(issuer["name"], MAX_NAME, 1), "issuer.name")
    _need(is_hash(issuer["signing_key"]), "issuer.signing_key")
    _check_authority(d["authority"])
    check_route(d["licensing_route"], "licensing_route")
    _check_attestations(d["attestations"])
    _check_statement(d)
    canonical(d)  # every string in NFC, no lone surrogate
    return d


def validate_work(work: Any) -> dict[str, Any]:
    """One work, or ``MardError``. A work never names its writers."""
    w = exact(work, _WORK, "a work", optional={"licensing_route"})
    _need(is_text(w["title"], MAX_TITLE), "work.title")
    _need(w["iswc"] is None or is_iswc(w["iswc"]), "work.iswc")
    _need(w["components"] in COMPONENTS, "work.components")
    isrcs = w["embodied_in_isrcs"]
    _need(
        isinstance(isrcs, list)
        and all(is_isrc(code) for code in isrcs)
        and isrcs == sorted(set(isrcs)),
        "work.embodied_in_isrcs",
    )
    commitment = w["writers_commitment"]
    _need(commitment is None or is_hash(commitment), "work.writers_commitment")
    check_uses(w["uses"], "work.uses")
    if "licensing_route" in w:
        check_route(w["licensing_route"], "work.licensing_route")
    canonical(w)
    return w


def check_work_in(declaration: Mapping[str, Any], work: Mapping[str, Any]) -> None:
    """The rules a work keeps against the declaration that lists it."""
    if declaration["status"] != "active":
        raise MardError("a withdrawn declaration lists no works")
    if work.get("licensing_route") == declaration["licensing_route"]:
        raise MardError("a work repeats the declaration's licensing_route")
    stated = "reserved" in work["uses"].values()
    if not stated and declaration["catalog_default"] is None:
        raise MardError("a work with nothing declared is listed")
