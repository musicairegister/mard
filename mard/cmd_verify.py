"""Check a MARD 0.2 or 0.3 file: signature(s), issuer key, works, timestamp.

    python verify.py FILE [--trusted-keys DIR] [--bitcoin-explorer URL] [--export DIR]

FILE is a bundle or a proof for one work. Offline except the Bitcoin lookup, which
happens only with --bitcoin-explorer (an Esplora-style API; only the block height
is sent). --trusted-keys is a folder of issuer key records (default the keys
that ship with the tools), with retirements in retired/<fingerprint>.json.

A declaration is dated evidence of a public, machine-readable reservation. It does
not stop anyone training a model, and its legal effect on a party who never looked
at it is untested.

A 0.3 file passes only when both its Ed25519 and its ML-DSA-87 signature verify,
under a composite key record on your trusted list; a 0.2 file is checked as before.

Exit codes: 0 every check passed; 1 a check failed; 3 nothing failed but something
could not be checked. Requires Python 3.11+ and ``cryptography``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib
from pathlib import Path
from typing import Any

from . import ots
from .report import Report, out, print_summary

mard = importlib.import_module(__package__)
KEYS = Path(__file__).resolve().parent / "keys"

OLD_FORMAT = "trackforge-ai-rights-bundle/0.1"


def day(value: str) -> dt.date:
    return dt.date.fromisoformat(value[:10])


def load(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """The file's document and what checking it showed."""
    try:
        doc = mard.parse_json(path.read_bytes())
    except OSError as exc:
        raise mard.MardError(f"cannot read {path}: {exc.strerror}") from exc
    kind = doc.get("format") if isinstance(doc, dict) else None
    if kind == OLD_FORMAT:
        raise mard.MardError(
            "this is a 0.1 draft file; MARD 0.3 tools do not read draft files"
        )
    if kind in (mard.BUNDLE_FORMAT, mard.BUNDLE_FORMAT_0_3):
        shown = {"declaration": mard.verify_bundle(doc), "type": "bundle"}
        return doc, {**shown, "works": doc["works"]}
    if kind in (mard.PROOF_FORMAT, mard.PROOF_FORMAT_0_3):
        return doc, mard.verify_proof(doc)
    raise mard.MardError("this is not a MARD 0.2 or 0.3 bundle or proof file")


def report_structure(
    report: Report, doc: dict[str, Any], shown: dict[str, Any]
) -> None:
    count = shown["declaration"]["works_commitment"]["work_count"]
    key, kind = doc["issuer_key"]["fingerprint"], shown["type"]
    report.line(
        "PASS",
        f"format {doc['format']}" + (f", {count} works" if kind == "bundle" else ""),
    )
    if shown["declaration"]["format"] == mard.FORMAT_0_3:
        report.line("PASS", f"the Ed25519 signature by key {key} checks")
        report.line(
            "PASS", f"the ML-DSA-87 (post-quantum) signature by key {key} checks"
        )
    else:
        report.line("PASS", f"the signature by key {key} checks")
        report.line(
            "NOTE",
            "this file carries an Ed25519 signature only: it has no post-quantum "
            "(ML-DSA-87) signature",
        )
    if kind == "bundle":
        report.line("PASS", "the works are the ones the signed declaration commits to")
        return
    word = "is listed" if kind == "inclusion" else "is not listed"
    report.line("PASS", f"the work with sort key {shown['sort_key']} {word}")


def trusted_keys(folder: Path, report: Report) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for path in sorted(folder.glob("*.json")):
        try:
            record = mard.parse_json(path.read_bytes())
            mard.check_any_key_record(record)
        except (OSError, mard.MardError) as exc:
            report.line("NOTE", f"ignored {path.name} in the trusted keys: {exc}")
            continue
        found[record["fingerprint"]] = record
    return found


NOT_SHOWN = "the contents are not shown, because the signer is not trusted"


def trusted_record(
    report: Report, doc: dict[str, Any], d: dict[str, Any], folder: Path
) -> dict[str, Any] | None:
    """The reader's own record of the key that signed, or None after saying
    why the signer is not trusted. Anyone can sign a file that names any
    declarant, so nothing is reported as passed, and nothing the file says is
    shown, until the key is one the reader trusts."""
    key = doc["issuer_key"]
    trusted = trusted_keys(folder, report).get(key["fingerprint"])
    if trusted is None or any(
        trusted.get(name) != key.get(name)
        for name in ("algorithm", "public_key", "pq_public_key")
    ):
        report.line(
            "FAIL",
            f"signed by a key that is not on your trusted list (key {key['fingerprint']})",
        )
    elif day(trusted["valid_from"]) > day(d["declared_at"]):
        report.line(
            "FAIL",
            f"the signing key was not valid until {trusted['valid_from']}, "
            "after this declaration's date",
        )
    else:
        return trusted
    report.line("NOTE", NOT_SHOWN)
    return None


def proven_day(times: list[int]) -> dt.date | None:
    """The day the earliest confirmed timestamp proves the file existed by."""
    return dt.datetime.fromtimestamp(min(times), dt.UTC).date() if times else None


def read_retirement(path: Path, fp: str) -> tuple[dt.date, str] | None:
    """The day and reason of a retirement record, or None when malformed."""
    try:
        note = mard.parse_json(path.read_bytes())
        if note["fingerprint"] != fp or not isinstance(note["reason"], str):
            return None
        if not mard.is_date(note["date"]):
            return None
        return day(note["date"]), note["reason"]
    except (OSError, mard.MardError, KeyError, TypeError, ValueError):
        return None


def retirement(
    doc: dict[str, Any], d: dict[str, Any], folder: Path, proven: dt.date | None
) -> tuple[str, str] | None:
    """The verdict and line for a retired signing key, or None when the
    reader's list holds no retirement of it. A leaked key can sign a
    declaration with any stated date, so one signed by a retired key counts
    only when a timestamp dates it before the retirement."""
    fp = doc["issuer_key"]["fingerprint"]
    path = folder / "retired" / f"{fp}.json"
    if not path.is_file():
        return None
    retired = read_retirement(path, fp)
    if retired is None:
        return "FAIL", f"the retirement record {path.name} is not well formed"
    date, reason = retired
    why = f"the key was retired on {date} ({reason})"
    if day(d["declared_at"]) >= date:
        return "FAIL", f"{why}; the declaration is dated on or after that day"
    if proven is None:
        return (
            "NOT CHECKED",
            f"{why}; only a timestamp dated before then shows the declaration "
            "was made in time",
        )
    if proven < date:
        return "PASS", f"{why}; a timestamp dates the declaration before then"
    return "FAIL", f"{why}; the timestamp is dated on or after that day"


def export(doc: dict[str, Any], d: dict[str, Any], folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    name = f"{d['declaration_id']}.mard-signed.json"
    signed = mard.signed_file_bytes(d, doc["signature"], doc.get("pq_signature"))
    (folder / name).write_bytes(signed)
    written = [name]
    proofs = [t for t in doc["timestamps"] if t["type"] == "opentimestamps"]
    for number, entry in enumerate(proofs, 1):
        ending = ".ots" if number == 1 else f".{number}.ots"
        (folder / (name + ending)).write_bytes(mard.b64decode(entry["proof"], "proof"))
        written.append(name + ending)
    out()
    out(f"Wrote {', '.join(written)} to {folder}")
    out("The signed file and its .ots proof can both be dropped on opentimestamps.org.")


def run(args: argparse.Namespace) -> int:
    report = Report()
    try:
        doc, shown = load(Path(args.file))
    except mard.MardError as exc:
        report.line("FAIL", str(exc))
        return 1
    d = shown["declaration"]
    folder = Path(args.trusted_keys)
    trusted = trusted_record(report, doc, d, folder)
    if trusted is None:
        return report.exit_code()
    stamps, times = ots.assess(doc["timestamps"], args.bitcoin_explorer)
    retired = retirement(doc, d, folder, proven_day(times))
    if retired is not None and retired[0] != "PASS":
        for verdict, text in [*stamps, retired]:
            report.line(verdict, text)
        report.line("NOTE", NOT_SHOWN + " while its key's retirement stands")
        return report.exit_code()
    report_structure(report, doc, shown)
    holder = trusted["holder"]
    report.line("PASS", f"the key is on your trusted list, held by {holder}")
    if d["issuer"]["name"] != holder:
        report.line(
            "NOTE",
            f"the declaration names its issuer as {d['issuer']['name']!r}; "
            f"your trusted list holds this key as {holder!r}",
        )
    for verdict, text in [*stamps, *([retired] if retired else [])]:
        report.line(verdict, text)
    if times:
        report.line(
            "NOTE",
            f"the stated time ({d['declared_at']}) is the issuer's statement; the "
            f"proof shows the file existed no later than {ots.moment(min(times))} "
            "(a Bitcoin block's time is accurate to about two hours)",
        )
    report.line(
        "NOTE",
        "supersession was not checked: run offline, this checker cannot tell "
        f"whether a later declaration in stream {d['stream']} has replaced this one",
    )
    if d["supersedes"] is not None:
        report.line("NOTE", f"this declaration replaces {d['supersedes']}")
    print_summary(d, shown, holder)
    if args.export:
        export(doc, d, Path(args.export))
    return report.exit_code()


def main(argv: list[str] | None = None, prog: str | None = None) -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__.split("\n\n")[0])
    parser.add_argument("file", help="a MARD 0.2 or 0.3 bundle or proof (.json)")
    parser.add_argument("--trusted-keys", default=str(KEYS))
    parser.add_argument("--bitcoin-explorer", default="", metavar="URL")
    parser.add_argument("--export", metavar="DIR")
    return run(parser.parse_args(argv))
