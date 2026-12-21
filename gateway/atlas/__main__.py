"""Allow running the Architecture Atlas via ``python3 -m gateway.atlas``."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
