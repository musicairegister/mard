# ruff: noqa: T201, RUF100
"""The report ``verify.py`` prints: its lines, and what a declaration says.

Every line goes through ``out``, which writes anything a file supplied that is
not a visible character as an escape, so no file can add a line or a terminal
code to the report.
"""

from __future__ import annotations

from typing import Any

MEANINGS = {
    "email_domain": "the declarant confirmed from an email address at {}",
    "domain_matches_public_record": "{} is the website a public record lists "
    "for the declarant's identifier",
    "society_acknowledgement": "the issuer itself fetched {}'s acknowledgement of "
    "works from this declarant",
    "registration_rating": "an independent rating of the catalogue's registrations "
    "exists (statement {})",
}
ABSENT = (
    "Not listed. Absence from the list is not clearance: a blanket statement "
    "still covers a work that is not listed."
)


class Report:
    def __init__(self) -> None:
        self.failed = self.unchecked = False

    def line(self, verdict: str, text: str) -> None:
        self.failed |= verdict == "FAIL"
        self.unchecked |= verdict == "NOT CHECKED"
        out(f"{verdict:<12}{text}")

    def exit_code(self) -> int:
        return 1 if self.failed else 3 if self.unchecked else 0


def out(line: str = "") -> None:
    """Print one line of the report. Whatever a file supplied (a name, a
    contact, a calendar address) that is not a visible character is written
    as an escape, so no file can add a line or a terminal code to the report."""
    print(
        "".join(
            ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
            for ch in line
        )
    )


def uses_text(work: dict[str, Any]) -> str:
    reserved = [name for name, word in work["uses"].items() if word == "reserved"]
    return (
        "reserves " + ", ".join(reserved)
        if reserved
        else "nothing stated: taken out of the blanket statement"
    )


def work_line(work: dict[str, Any]) -> str:
    parts = f"{'+'.join(work['components'])}; {uses_text(work)}"
    return f"  {work['title']!r} {work['iswc'] or '(no ISWC)'}: {parts}"


def route_text(route: dict[str, Any]) -> str:
    if route["enquiries"] == "direct":
        return f"the declarant, at {route['contact']}"
    if route["enquiries"] == "via_society":
        return "a society" + (f" ({route['society']})" if "society" in route else "")
    return "nobody: enquiries are closed"


def print_summary(d: dict[str, Any], shown: dict[str, Any], holder: str) -> None:
    """What the declaration says. ``holder`` is the signing key's holder on
    the reader's own trusted list: the issuer as the reader knows it."""
    who, default = d["declarant"], d["catalog_default"]
    ids = ", ".join(f"{i['scheme']} {i['value']}" for i in who["identifiers"])
    role = who["role"] or "no role stated"
    out()
    out(f"Declarant: {who['name']}, {role}, {ids or 'no identifiers'}")
    out("  (the declarant's own statement)")
    out(f"Issuer: {holder} (the key's holder on your trusted list)")
    if d["issuer"]["name"] != holder:
        out(f"  the declaration names its issuer as: {d['issuer']['name']}")
    out(f"Status: {d['status']}; declared at {d['declared_at']}")
    if d["status"] == "withdrawn":
        out(
            "Withdrawn: this declaration declares nothing and ends the stream's "
            "earlier declarations."
        )
    out(f"Territories: {', '.join(d['authority']['territories'])}")
    out("Blanket statement:" + (" none" if default is None else ""))
    for use, word in (default or {"uses": {}})["uses"].items():
        out(f"  {use}: {word}")
    out(f"Licence requests go to: {route_text(d['licensing_route'])}")
    for att in d["attestations"]:
        meaning = MEANINGS[att["type"]].format(att["value"])
        out(f"  the issuer checked: {meaning} (on {att['checked_at']})")
        for name, item in sorted(att.get("details", {}).items()):
            out(f"    {name}: {item}")
    if shown["type"] == "absence":
        out(ABSENT)
    if shown["type"] == "inclusion":
        out("The work:")
        out(work_line(shown["work"]))
    works = shown.get("works")
    if works is not None:
        out(f"Works listed: {len(works)}")
        for record in works[:20]:
            out(work_line(record["work"]))
        if len(works) > 20:
            out(f"  ... and {len(works) - 20} more")
