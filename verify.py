#!/usr/bin/env python3
"""Check a MARD 0.3 file: signature, issuer key, works, timestamp.

    python verify.py FILE [--trusted-keys DIR] [--bitcoin-explorer URL] [--export DIR]

This script runs the same code as ``mard verify``; see ``mard/cmd_verify.py``.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mard.cmd_verify import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
