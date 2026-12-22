"""Repository-wide public purity, stdlib-only, and DAG acyclicity audit tests."""

from __future__ import annotations

import ast
import base64
import ipaddress
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.atlas.introspect import introspect_package  # noqa: E402

_SCAN_DIRS = ("gateway", "tests", "docs", "scripts", "examples")
_SCAN_ROOT_FILES = ("README.md", "AGENT-GUIDE.md", "pyproject.toml")
_SKIP_DIRS = frozenset({".git", ".local", "__pycache__", ".pytest_cache", ".mypy_cache"})

# Built dynamically so this test file itself contains zero forbidden literals.
_HOME_PATH_RE = re.compile(
    r"(?:" + r"/" + r"(?:Users|home)/|C:\\" + r"Users\\)",
    re.IGNORECASE,
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Encoded forbidden private/host-repo & retired tier terms (checked case-insensitively across all public files).
_FORBIDDEN_PRIVATE_B64: tuple[str, ...] = (
    "c2Vjb25kIGJyYWlu",                  # private vault repo name
    "b21uaWxvcmQ=",                      # private host tool name
    "dGVsbG93",                          # private bookkeeping tool name
    "Ym9hcmQtY2xlYW51cA==",              # private routine name
    "c2Itcm91dGluZXM=",                  # private state directory name
    "dGFpbGJhNDg0OQ==",                  # private tailnet suffix
    "ZWR3aW5fbWFpbGJveF9sYWJlbHM=",      # private mailbox allowlist constant
    "aW5mcmEub21uaV9nYXRld2F5",          # private dotted package namespace
    "b21uaV9nYXRld2F5",                  # private package directory name
    "dGllcjJfdGVl",                      # retired module/tier name
    "c2VtYW50aWNfc3BsaXR0ZXI=",          # retired pipeline name
    "c3BsaXR0ZXI=",                      # retired split module/term
    "dGluZm9pbA==",                      # retired TEE vendor name
    "cHJpdmF0ZW1vZGU=",                  # retired TEE vendor name
)

_RESERVED_EMAIL_TLDS = (
    ".example",
    ".invalid",
    ".test",
    ".localhost",
    ".example.com",
    ".example.org",
    ".example.net",
)
_RESERVED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net", "127.0.0.1"})
_ALLOWED_SYNTHETIC_DEMO_DOMAINS = frozenset({
    "acme-work.example",
    "client-alpha.example",
    "gmail.com",
    "icloud.com",
})
_V2_TEST_FILES = frozenset({
    "tests/test_core.py",
    "tests/test_airlock.py",
    "tests/test_proxy.py",
    "tests/test_dashboard.py",
    "tests/test_vault.py",
    "tests/test_privacy_bench.py",
    "tests/test_atlas.py",
    "tests/test_v2_cli.py",
    "tests/test_public_purity.py",
})
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")

# Optional lazy imports allowed strictly inside gateway/core/airlock.py
_ALLOWED_OPTIONAL_THIRD_PARTY: dict[str, frozenset[str]] = {
    "core/airlock.py": frozenset({"cryptography", "gliner"}),
}


def _iter_public_files() -> list[Path]:
    files: list[Path] = []
    for name in _SCAN_ROOT_FILES:
        p = REPO_ROOT / name
        if p.is_file():
            files.append(p)
    for dname in _SCAN_DIRS:
        base = REPO_ROOT / dname
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            files.append(p)
    return sorted(set(files))


class PublicPurityAndArchitectureTests(unittest.TestCase):
    def test_zero_local_home_paths_anywhere(self) -> None:
        violations: list[str] = []
        for path in _iter_public_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            m = _HOME_PATH_RE.search(text)
            if m:
                violations.append(f"{path.relative_to(REPO_ROOT)}: matched {m.group(0)!r}")
        self.assertEqual(violations, [], f"Local home directory path leaked: {violations}")

    def test_zero_real_private_tailscale_ips(self) -> None:
        violations: list[str] = []
        for path in _iter_public_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            is_test = rel.startswith("tests/")
            text = path.read_text(encoding="utf-8", errors="ignore")
            for ip_str in _IPV4_RE.findall(text):
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if ip not in _CGNAT_NET:
                    continue
                if not is_test:
                    if ip_str != "100.64.0.0":
                        violations.append(f"{rel}: {ip_str}")
                else:
                    # Allow only RFC 6598 boundary/doc test prefixes in unit tests.
                    if not (ip_str.startswith("100.64.") or ip_str.startswith("100.127.255.")):
                        violations.append(f"{rel}: {ip_str}")
        self.assertEqual(violations, [], f"Non-example Tailscale/CGNAT IP found: {violations}")

    def test_zero_forbidden_private_identifiers(self) -> None:
        terms = [base64.b64decode(tok).decode("utf-8") for tok in _FORBIDDEN_PRIVATE_B64]
        violations: list[str] = []
        for path in _iter_public_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8", errors="ignore")
            lowered = text.lower()
            for term in terms:
                if term in lowered:
                    violations.append(f"{rel}: matched forbidden private term")
        self.assertEqual(violations, [], f"Forbidden private identifiers found: {violations}")

    def test_no_non_reserved_real_emails_in_v2_modules_or_docs(self) -> None:
        violations: list[str] = []
        for path in _iter_public_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith("tests/") and rel not in _V2_TEST_FILES:
                # Legacy v1 redactor unit tests include synthetic email redaction fixtures.
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for local_part, domain in _EMAIL_RE.findall(text):
                d = domain.lower()
                if d in _RESERVED_EMAIL_DOMAINS or d.endswith(_RESERVED_EMAIL_TLDS):
                    continue
                if d in _ALLOWED_SYNTHETIC_DEMO_DOMAINS:
                    continue
                if d in ("docs.google.com", "google.com") and "noreply" in local_part.lower():
                    continue
                violations.append(f"{rel}: {local_part}@{domain}")
        self.assertEqual(violations, [], f"Unexpected email domain in public source/docs/v2 tests: {violations}")

    def test_gateway_package_module_dag_is_strictly_acyclic(self) -> None:
        gateway_root = REPO_ROOT / "gateway"
        intro = introspect_package(gateway_root, package_name="gateway")
        self.assertEqual(intro["parse_errors"], [], f"AST parse errors: {intro['parse_errors']}")

        graph: dict[str, list[str]] = {
            rel: list(mod["imports"]) for rel, mod in intro["modules"].items()
        }
        self.assertGreaterEqual(len(graph), 40)

        # Standard 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=done)
        state: dict[str, int] = {node: 0 for node in graph}
        stack: list[str] = []
        cycles: list[list[str]] = []

        def dfs(node: str) -> None:
            state[node] = 1
            stack.append(node)
            for nxt in graph.get(node, ()):
                if nxt not in state:
                    continue
                if state[nxt] == 1:
                    idx = stack.index(nxt)
                    cycles.append(stack[idx:] + [nxt])
                elif state[nxt] == 0:
                    dfs(nxt)
            stack.pop()
            state[node] = 2

        for mod in sorted(graph):
            if state[mod] == 0:
                dfs(mod)

        self.assertEqual(cycles, [], f"Cyclic module imports detected in gateway/: {cycles}")

    def test_gateway_package_stdlib_only_runtime_imports(self) -> None:
        gateway_root = REPO_ROOT / "gateway"
        violations: list[str] = []
        for py_file in sorted(gateway_root.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rel = py_file.relative_to(gateway_root).as_posix()
            allowed_optional = _ALLOWED_OPTIONAL_THIRD_PARTY.get(rel, frozenset())
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top == "gateway" or top in sys.stdlib_module_names or top in allowed_optional:
                            continue
                        violations.append(f"{rel}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0 or not node.module:
                        continue
                    top = node.module.split(".")[0]
                    if top == "gateway" or top in sys.stdlib_module_names or top in allowed_optional:
                        continue
                    violations.append(f"{rel}: from {node.module} import ...")
        self.assertEqual(violations, [], f"Non-stdlib runtime imports found: {violations}")


if __name__ == "__main__":
    unittest.main()
