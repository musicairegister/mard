"""Read an OpenTimestamps detached proof, and ask a block explorer about a block.

No OpenTimestamps client is needed. ``read_proof`` follows the proof's operations to
the attestations at its leaves; the one network call is ``fetch_block``.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
BITCOIN_TAG = bytes.fromhex("0588960d73d71901")
PENDING_TAG = bytes.fromhex("83dfe30d2ef90c8e")
MAX_MESSAGE = 4096
MAX_DEPTH = 256
MAX_OPERAND = 4096
MAX_PAYLOAD = 8192
_HASHES = {0x08: "sha256", 0x02: "sha1", 0x03: "ripemd160"}


class OtsError(ValueError):
    """The proof is truncated, has unknown operations or is otherwise malformed."""


@dataclass(frozen=True)
class BitcoinAttestation:
    height: int
    merkle_root: str  # as block explorers print it


@dataclass
class OtsProof:
    digest: bytes
    bitcoin: list[BitcoinAttestation] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)
    unreadable: int = 0


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise OtsError("the timestamp proof is cut short")
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def varuint(self) -> int:
        value = 0
        for shift in range(0, 63, 7):
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
        raise OtsError("a number in the timestamp proof is too long")

    def varbytes(self, limit: int) -> bytes:
        length = self.varuint()
        if length > limit:
            raise OtsError("a field in the timestamp proof is too long")
        return self.take(length)

    @property
    def done(self) -> bool:
        return self.pos == len(self.data)


def _apply(tag: int, msg: bytes | None, reader: _Reader) -> bytes | None:
    """The message after one operation; None when this reader cannot follow it
    (it could not do an earlier one, or cannot do this one). The operand is
    read either way, to keep our place in the proof."""
    operand = reader.varbytes(MAX_OPERAND) if tag in (0xF0, 0xF1) else b""
    if tag not in (0xF0, 0xF1, 0xF2, 0xF3, 0x67, *_HASHES):
        raise OtsError(f"the timestamp proof has an unknown operation {tag:#04x}")
    if msg is None or tag == 0x67:  # keccak256 is not in hashlib
        return None
    if tag in (0xF0, 0xF1):
        result = msg + operand if tag == 0xF0 else operand + msg
    elif tag == 0xF2:
        result = msg[::-1]
    elif tag == 0xF3:
        result = msg.hex().encode("ascii")
    else:
        try:
            result = hashlib.new(_HASHES[tag], msg).digest()
        except ValueError:
            return None
    if len(result) > MAX_MESSAGE:
        raise OtsError("the timestamp proof builds a message that is too long")
    return result


def _attestation(reader: _Reader, msg: bytes | None, out: OtsProof) -> None:
    tag = reader.take(8)
    payload = _Reader(reader.varbytes(MAX_PAYLOAD))
    if tag == PENDING_TAG:
        try:
            out.pending.append(payload.varbytes(MAX_PAYLOAD).decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise OtsError("a calendar address is not text") from exc
    elif tag == BITCOIN_TAG:
        height = payload.varuint()
        if msg is None or len(msg) != 32:
            out.unreadable += 1
        else:
            out.bitcoin.append(BitcoinAttestation(height, msg[::-1].hex()))
    else:
        return
    if not payload.done:
        raise OtsError("an attestation in the timestamp proof has extra bytes")


def _tag(reader: _Reader, msg: bytes | None, depth: int, out: OtsProof) -> None:
    tag = reader.byte()
    if tag == 0x00:
        _attestation(reader, msg, out)
        return
    after = _apply(tag, msg, reader)
    if after is None and msg is not None:
        out.unreadable += 1
    _tree(reader, after, depth + 1, out)


def _tree(reader: _Reader, msg: bytes | None, depth: int, out: OtsProof) -> None:
    if depth > MAX_DEPTH:
        raise OtsError("the timestamp proof is nested too deeply")
    tag = reader.data[reader.pos] if not reader.done else None
    while tag == 0xFF:
        reader.byte()
        _tag(reader, msg, depth, out)
        tag = reader.data[reader.pos] if not reader.done else None
    _tag(reader, msg, depth, out)


def read_proof(data: bytes) -> OtsProof:
    """What a detached proof says: its digest, Bitcoin attestations and the
    calendars it is still waiting on. Raises ``OtsError`` when malformed."""
    reader = _Reader(data)
    if reader.take(len(MAGIC)) != MAGIC:
        raise OtsError("this is not an OpenTimestamps proof")
    if reader.varuint() != 1:
        raise OtsError("this OpenTimestamps proof's version is not known")
    if reader.byte() != 0x08:
        raise OtsError("this OpenTimestamps proof is not for a SHA-256 digest")
    out = OtsProof(digest=reader.take(32))
    _tree(reader, out.digest, 0, out)
    if not reader.done:
        raise OtsError("the timestamp proof has bytes after its end")
    return out


#: No Bitcoin block is older than 3 January 2009; an explorer that says so is wrong.
_FIRST_BLOCK = 1230940800
_THIS_COMPUTER = ("localhost", "127.0.0.1", "::1")


def _allowed(url: str) -> bool:
    """``https`` anywhere; plain ``http`` only to this computer, where nothing
    on the way can alter the answer."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (
        parts.scheme == "http" and parts.hostname in _THIS_COMPUTER
    )


class _NoOtherScheme(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, *rest: Any) -> Any:
        newurl = str(rest[-1])  # (fp, code, msg, headers, newurl)
        if urllib.parse.urlsplit(newurl).scheme != req.type or not _allowed(newurl):
            raise OtsError("the block explorer sent us to another kind of address")
        return super().redirect_request(req, *rest)


def _get(url: str) -> bytes:
    if not _allowed(url):
        raise OtsError(
            "the block explorer address must start with https "
            "(plain http only for this computer)"
        )
    request = urllib.request.Request(url, headers={"User-Agent": "mard-verify"})  # noqa: S310, RUF100
    with urllib.request.build_opener(_NoOtherScheme).open(request, timeout=20) as reply:
        body: bytes = reply.read(1_000_000)
    return body


def fetch_block(explorer: str, height: int) -> tuple[str, int]:
    """The merkle root (as explorers print it) and Unix time of a Bitcoin block,
    from an Esplora-style API such as ``https://blockstream.info/api``. Only the
    height is sent. Any trouble is an ``OtsError`` saying what."""
    base = explorer.rstrip("/")
    try:
        block_hash = _get(f"{base}/block-height/{height}").decode("ascii").strip()
        if len(block_hash) != 64 or any(
            c not in "0123456789abcdef" for c in block_hash
        ):
            raise OtsError("the explorer did not answer with a block hash")
        info = json.loads(_get(f"{base}/block/{block_hash}"))
        root, when = info["merkle_root"], info["timestamp"]
    except OtsError:
        raise
    except (urllib.error.URLError, OSError, UnicodeDecodeError) as exc:
        raise OtsError(f"the explorer could not be reached ({exc})") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise OtsError("the explorer's answer was not what was expected") from exc
    if not isinstance(root, str) or type(when) is not int:
        raise OtsError("the explorer's answer was not what was expected")
    if not _FIRST_BLOCK <= when <= time.time() + 7200:
        raise OtsError("the explorer gave a block time no Bitcoin block can have")
    return root.lower(), when


def moment(unix: int) -> str:
    try:
        when = dt.datetime.fromtimestamp(unix, dt.UTC)
    except (OverflowError, OSError, ValueError):
        return f"Unix time {unix}"
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def confirm(att: BitcoinAttestation, explorer: str) -> tuple[str, str, int | None]:
    """The report line (verdict, text) and proven Unix time for one Bitcoin
    attestation, checked against ``explorer`` (empty: not checked)."""
    if not explorer:
        return (
            "NOT CHECKED",
            f"the proof says Bitcoin block {att.height} commits to this file. To "
            f"confirm, compare that block's merkle root with {att.merkle_root} on "
            "any Bitcoin node or block explorer, run this again with "
            "--bitcoin-explorer, or use --export and opentimestamps.org.",
            None,
        )
    try:
        root, when = fetch_block(explorer, att.height)
    except OtsError as exc:
        return "NOT CHECKED", f"Bitcoin block {att.height}: {exc}", None
    except Exception as exc:  # noqa: BLE001, RUF100 - no answer of any shape is our crash
        why = f"the explorer's answer could not be read ({type(exc).__name__})"
        return "NOT CHECKED", f"Bitcoin block {att.height}: {why}", None
    if root != att.merkle_root:
        return "FAIL", f"Bitcoin block {att.height} does not commit to this file", None
    host = urllib.parse.urlsplit(explorer).hostname or explorer
    return (
        "PASS",
        f"Bitcoin block {att.height} commits to this signed declaration: it existed "
        f"no later than {moment(when)} (block data from {host})",
        when,
    )


def assess(
    entries: list[dict[str, str]], explorer: str
) -> tuple[list[tuple[str, str]], list[int]]:
    """Report lines (verdict, text) for a bundle's ``timestamps``, and the Unix
    times Bitcoin proved. Each proof must already be for the signed file."""
    lines: list[tuple[str, str]] = []
    times: list[int] = []
    seen: set[BitcoinAttestation] = set()
    if not entries:
        lines.append(("NOT CHECKED", "no timestamp: nothing backs the stated time"))
    for entry in entries:
        if entry["type"] != "opentimestamps":
            lines.append(
                ("NOT CHECKED", f"timestamp type {entry['type']!r} is not known")
            )
            continue
        try:
            proof = read_proof(base64.b64decode(entry["proof"], validate=True))
        except (OtsError, ValueError) as exc:
            lines.append(("FAIL", f"timestamp: {exc}"))
            continue
        # A proof often reaches one block by several paths: one line a block.
        for att in dict.fromkeys(a for a in proof.bitcoin if a not in seen):
            seen.add(att)
            verdict, text, when = confirm(att, explorer)
            lines.append((verdict, text))
            times.extend([] if when is None else [when])
        if not proof.bitcoin:
            lines.append(("NOT CHECKED", _waiting(proof.pending)))
    return lines, times


def _waiting(calendars: list[str]) -> str:
    where = ", ".join(dict.fromkeys(calendars))
    if not where:
        return "the timestamp holds nothing this checker reads"
    return f"the timestamp is waiting for Bitcoin ({where}); get the file again later"
