"""Module entrypoint for `python3 -m solguard_sarif`."""

from __future__ import annotations

import sys

from solguard_sarif.cli import main

if __name__ == "__main__":
    sys.exit(main())
