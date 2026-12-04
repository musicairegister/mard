# ruff: noqa: T201, RUF100
"""The ``mard`` command: ``mard verify``, ``mard sign`` and ``mard prove``.

Each subcommand is the same tool as the script of that name in the format
repository (``python verify.py`` and so on), with the same arguments, output and
exit codes.
"""

from __future__ import annotations

import sys

from . import cmd_prove, cmd_sign, cmd_verify

TOOLS = {
    "verify": (cmd_verify.main, "check a MARD file: signature, issuer key, timestamp"),
    "sign": (cmd_sign.main, "issue a declaration with your own key (reference signer)"),
    "prove": (cmd_prove.main, "cut a proof about one work from a bundle"),
}


def usage() -> str:
    lines = ["usage: mard {verify,sign,prove} ...", ""]
    lines += [f"  {name:<8}{help_}" for name, (_, help_) in TOOLS.items()]
    lines += ["", "Run `mard COMMAND --help` for a command's arguments."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        print(usage())
        return 0 if args else 2
    entry = TOOLS.get(args[0])
    if entry is None:
        print(f"mard: unknown command {args[0]!r}\n\n{usage()}", file=sys.stderr)
        return 2
    return entry[0](args[1:], prog=f"mard {args[0]}")


if __name__ == "__main__":
    sys.exit(main())
