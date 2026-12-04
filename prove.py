#!/usr/bin/env python3
"""Cut a proof about one work from a MARD 0.2 bundle.

    python prove.py BUNDLE.json SORT_KEY [--out FILE]

This script runs the same code as ``mard prove``; see ``mard/cmd_prove.py``.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mard.cmd_prove import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
