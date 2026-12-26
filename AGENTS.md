# AI Privacy Kit — Repository Operating Rules

## Scope & Single Source of Truth

- `ai-privacy-kit` (`gateway/core/`) is the **single upstream source of truth** for the portable privacy engine (`contracts`, `egress`, `router`, `encoded_scanner`, `airlock`, `proxy`, `telemetry`, `schema_exec`, `keystore`, `control_center`, `dashboard`, `masked_mirror`, `diff_risk`, `reconciler_review`, `privacy_mcp`, `rules_inheritance`, `vision_reader`, `web_search`, `browser_agent`, `desktop_agent`, `diagnostics`, `launcher`).
- Downstream host integrations should import `gateway.core` live via editable install (`pip install --no-build-isolation --no-deps -e .`) or a `.pth` link and a thin package alias shim — **never duplicate `core/*.py` files downstream**.
- Keep all host-specific adapters, personal paths, credentials, private hostnames/IPs, and local service configs out of this public repository.

## Non-Negotiable Invariants

- **Stdlib-only runtime:** Zero third-party dependencies (`dependencies = []` in `pyproject.toml`, Python 3.11+). Only `gateway/core/airlock.py` may lazily import optional `cryptography`, `gliner`, or `newmean_pii`.
- **Public purity:** Zero personal or client names, absolute local home paths, private tailnet hostnames/IPs, real email addresses, or secrets anywhere in code, docs, tests, or generated HTML. Always keep `tests/test_public_purity.py` green.
- **Strict acyclic DAG:** Keep `gateway/core/` and `gateway/` strictly acyclic (verified by `tests/test_core.py` and the self-contained AST module-graph cycle check in `tests/test_public_purity.py`).
- **Filesystem & egress hygiene:** Never call `os.chmod` on pathnames — use `O_NOFOLLOW` + `fchmod` (`0600` files, `0700` dirs). Enforce fail-closed egress, outbound leak guards, and OS sandbox confinement on every outbound path.
- **Dashboard CSP parity:** Whenever `gateway/core/dashboard.py` changes, verify that the live `/` and `/dashboard` responses enforce a strict `sha256-...` CSP header matching the rendered inline `<script>` (no checked-in `docs/dashboard.html` duplicate).

## Verification Commands

Run before committing or pushing to `main`:

```sh
python3 -W error -m unittest discover -s tests -p "test_*.py"
```

## Mandatory Live-Update Rule (Upstream to Live Downstream Host)

When this checkout is linked live into a local host environment, every merge to `main` becomes active downstream on service restart. Whenever a change lands on `main`:

1. **Apply matching downstream adapter updates (when needed):** If core signatures, toggles, or callbacks changed, update any linked downstream host adapters and run the downstream test suites.
2. **Restart affected live local services immediately** so changes can be tested right away (proxy, mirror sync, and shadow runners as applicable), then verify local `/health` and `/dashboard` endpoints return HTTP 200.
3. **Host-specific deployment commands:** If a git-ignored `.local/HOST-DEPLOY.md` file is present in this checkout, follow its exact downstream test, service restart, and health-check steps immediately after landing changes on `main`.

## Parallel Execution & Review Workflow

- **Default to isolated worktrees:** For parallel features, optimizations, refactors, or benchmarks, run async helpers in isolated git worktrees so concurrent edits never collide on the main checkout. Use `OMNI_GATEWAY_CORE_REPO=<worktree>` when verifying an unmerged worktree branch against a downstream consumer.
- **Keep coordinator/Home turns thin:** Plan, decide, track status, and dispatch helpers from the main/Home thread — never run long builds, multi-round benchmarks, or large edits directly inside the coordinator thread.
- **Mandatory read-only review:** Request a separate read-only security and public-purity review before pushing changes that touch privacy masking, leak guards, egress, sandbox isolation, Control Center toggles, or public docs.
