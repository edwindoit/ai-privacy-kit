"""Allow running the benchmark harness via `python3 -m gateway.privacy_bench ...`."""

from .cli import main

raise SystemExit(main())
