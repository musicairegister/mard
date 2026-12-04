#!/usr/bin/env python3
"""A small reference signer for MARD 0.2.

    python sign.py keygen|sign|attach ...

This script runs the same code as ``mard sign``; see ``mard/cmd_sign.py``.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mard.cmd_sign import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
