"""MARD canonical JSON and simple types (SPEC.md sections 2 and 3).

Canonical JSON is RFC 8785 with three limits of this format: every string is in
Unicode NFC, the only numbers are integers from 0 to 2**53 - 1, and no object
repeats a member name. Nothing here reads a file, a database or the network.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
import re
import unicodedata
from typing import Any

MAX_INT = 9007199254740991
#: How deep arrays and objects may sit inside one another; the file itself is 1.
MAX_NESTING = 32
_TOO_DEEP = f"the file is nested more than {MAX_NESTING} arrays and objects deep"
_INSTANT = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z"
)
_DATE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HASH = re.compile(r"[0-9a-f]{64}")
_SALT = re.compile(r"[0-9a-f]{32}")
_ISWC = re.compile(r"T[0-9]{10}")
_ISRC = re.compile(r"[A-Z]{2}[A-Z0-9]{3}[0-9]{7}")
_IPI_NAME = re.compile(r"[0-9]{11}")
_INTEGER = re.compile(r"0|[1-9][0-9]*")
#: What no text in a MARD file may hold: control characters, the line and
#: paragraph separators, and the characters that change the direction text is
#: shown in. With them a name could add lines to a report or show reversed.
_LINE_BREAKS = "\t\n\x0b\x0c\r\x85\u2028\u2029"
_FORBIDDEN = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


class MardError(ValueError):
    """A document does not follow the format, or does not check."""


def clean_text(value: str) -> str:
    """The text without what no MARD file may hold: a tab or line break
    becomes a space, any other control or direction character is dropped."""
    spaced = value.translate(dict.fromkeys(map(ord, _LINE_BREAKS), " "))
    return _FORBIDDEN.sub("", spaced)


def _string(value: str) -> str:
    if _FORBIDDEN.search(value):
        raise MardError("a string holds a control or text-direction character")
    if not unicodedata.is_normalized("NFC", value):
        raise MardError("a string is not in Unicode NFC")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise MardError("a string holds a lone surrogate") from exc
    return json.dumps(value, ensure_ascii=False)


def _write(value: Any, out: list[str], depth: int = 0) -> None:
    if value is None or value is True or value is False:
        out.append({None: "null", True: "true", False: "false"}[value])
    elif isinstance(value, int):
        if not 0 <= value <= MAX_INT:
            raise MardError("a number is outside 0 to 9007199254740991")
        out.append(str(value))
    elif isinstance(value, str):
        out.append(_string(value))
    elif isinstance(value, list | tuple):
        if depth >= MAX_NESTING:
            raise MardError(_TOO_DEEP)
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _write(item, out, depth + 1)
        out.append("]")
    elif isinstance(value, dict):
        if depth >= MAX_NESTING:
            raise MardError(_TOO_DEEP)
        _write_object(value, out, depth + 1)
    else:
        raise MardError(f"a {type(value).__name__} is not allowed in this format")


def _write_object(value: dict[Any, Any], out: list[str], depth: int) -> None:
    if not all(isinstance(key, str) for key in value):
        raise MardError("an object member name is not a string")
    # Checked before sorting: a lone surrogate has no UTF-16 form to sort by.
    names = {key: _string(key) for key in value}
    out.append("{")
    # RFC 8785 orders member names by their UTF-16 code units.
    for index, key in enumerate(sorted(value, key=lambda k: k.encode("utf-16-be"))):
        if index:
            out.append(",")
        out.append(names[key])
        out.append(":")
        _write(value[key], out, depth)
    out.append("}")


def canonical(value: Any) -> bytes:
    """The canonical bytes of a JSON value, or ``MardError``."""
    out: list[str] = []
    _write(value, out)
    return "".join(out).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def nfc(value: Any, depth: int = 0) -> Any:
    """The value with every string, member names included, put into NFC."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list | tuple | dict) and depth >= MAX_NESTING:
        raise MardError(_TOO_DEEP)
    if isinstance(value, list | tuple):
        return [nfc(item, depth + 1) for item in value]
    if isinstance(value, dict):
        result = {nfc(key): nfc(item, depth + 1) for key, item in value.items()}
        if len(result) != len(value):
            raise MardError("two member names are the same once put into NFC")
        return result
    return value


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise MardError(f"the member {key!r} appears twice in one object")
        seen[key] = value
    return seen


def _refuse(text: str) -> Any:
    raise MardError(f"the number {text} is not allowed: integers from 0 only")


def _integer(text: str) -> int:
    if not _INTEGER.fullmatch(text):
        _refuse(text)
    return int(text)


def _check_nesting(value: Any) -> None:
    """Refuse a value nested deeper than the format allows, without recursing."""
    level: list[Any] = [value]
    for _ in range(MAX_NESTING):
        inner: list[Any] = []
        for item in level:
            if isinstance(item, dict):
                inner.extend(item.values())
            elif isinstance(item, list):
                inner.extend(item)
        level = [item for item in inner if isinstance(item, dict | list)]
        if not level:
            return
    raise MardError(_TOO_DEEP)


def parse_json(data: bytes) -> Any:
    """A file's JSON, refusing a repeated member name, any number that is not
    an integer and nesting past the format's limit: a reader would otherwise
    see one value and a checker another."""
    try:
        value = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_int=_integer,
            parse_float=_refuse,
            parse_constant=_refuse,
        )
    except RecursionError as exc:
        raise MardError(_TOO_DEEP) from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MardError(f"not valid JSON ({exc})") from exc
    _check_nesting(value)
    return value


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(value: Any, what: str, length: int | None = None) -> bytes:
    """Standard base64 with padding, in its one canonical spelling."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise MardError(f"{what} is not base64") from exc
    if b64encode(raw) != value:
        raise MardError(f"{what} is not canonical base64")
    if length is not None and len(raw) != length:
        raise MardError(f"{what} must be {length} bytes")
    return raw


def _matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def is_text(value: Any, longest: int, least: int = 0) -> bool:
    """Lengths count Unicode code points."""
    if not isinstance(value, str) or _FORBIDDEN.search(value):
        return False
    return least <= len(value) <= longest


def is_instant(value: Any) -> bool:
    found = _INSTANT.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return False
    year, month, day, hour, minute, second = (int(part) for part in found.groups())
    try:
        dt.datetime(year, month, day, hour, minute, second, tzinfo=dt.UTC)
    except ValueError:
        return False
    return True


def is_date(value: Any) -> bool:
    found = _DATE.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return False
    try:
        dt.date(*(int(part) for part in found.groups()))
    except ValueError:
        return False
    return True


def is_uuid(value: Any) -> bool:
    return _matches(_UUID, value)


def is_hash(value: Any) -> bool:
    return _matches(_HASH, value)


def is_salt(value: Any) -> bool:
    return _matches(_SALT, value)


def iswc_check_digit(nine_digits: str) -> int:
    """ISO 15707: 1 plus each digit times its position; ten minus that, modulo ten."""
    total = 1 + sum(int(digit) * place for place, digit in enumerate(nine_digits, 1))
    return (10 - total % 10) % 10


def is_iswc(value: Any) -> bool:
    return _matches(_ISWC, value) and int(value[10]) == iswc_check_digit(value[1:10])


def is_isrc(value: Any) -> bool:
    return _matches(_ISRC, value)


def is_ipi_name(value: Any) -> bool:
    return _matches(_IPI_NAME, value)


def instant(moment: dt.datetime) -> str:
    """A moment as the format writes it: UTC to the second, ``Z``."""
    if moment.tzinfo is None:
        raise MardError("a moment needs its time zone")
    utc = moment.astimezone(dt.UTC)
    return f"{utc.year:04d}-{utc:%m-%dT%H:%M:%S}Z"
