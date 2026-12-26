"""Repository-wide public purity, stdlib-only, and DAG acyclicity audit tests."""

from __future__ import annotations

import ast
import ipaddress
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_SCAN_DIRS = ("gateway", "tests", "docs", "scripts")
_SCAN_ROOT_FILES = (
    "README.md",
    "AGENT-GUIDE.md",
    "AGENTS.md",
    "llms-install.md",
    "pyproject.toml",
    "MANIFEST.in",
)
_SKIP_DIRS = frozenset({".git", ".local", "__pycache__", ".pytest_cache", ".mypy_cache"})

# Built dynamically so this test file itself contains zero forbidden literals.
_HOME_PATH_RE = re.compile(
    r"(?:" + r"/" + r"(?:Users|home)/|C:\\" + r"Users\\)",
    re.IGNORECASE,
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Generic retired-module terms and private tailnet pattern (zero private/personal identifiers stored here).
_RETIRED_MODULE_TERMS: tuple[str, ...] = (
    "tier2_tee",
    "semantic_splitter",
    "privatemode",
)
_REAL_TAILNET_SUFFIX_RE = re.compile(r"\b[a-z0-9-]+\.tail[0-9a-f]{4,}\.ts\.net\b", re.IGNORECASE)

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
# Only legacy redactor unit tests contain synthetic non-example email fixtures.
_EMAIL_EXEMPT_TEST_FILES = frozenset({
    "tests/test_redactor.py",
})
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")

# Optional lazy imports allowed strictly inside gateway/core/airlock.py
_ALLOWED_OPTIONAL_THIRD_PARTY: dict[str, frozenset[str]] = {
    "core/airlock.py": frozenset({"cryptography", "gliner", "newmean_pii"}),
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


def _build_gateway_import_graph(gateway_root: Path) -> dict[str, list[str]]:
    """Build the intra-package AST import graph for a `gateway/` tree."""
    py_files = sorted(
        p for p in gateway_root.rglob("*.py")
        if not any(part in _SKIP_DIRS for part in p.parts)
    )
    known = {p.relative_to(gateway_root).as_posix() for p in py_files}

    def resolve(parts: list[str]) -> str | None:
        if not parts:
            return "__init__.py" if "__init__.py" in known else None
        for n in range(len(parts), 0, -1):
            prefix = "/".join(parts[:n])
            if f"{prefix}.py" in known:
                return f"{prefix}.py"
            if f"{prefix}/__init__.py" in known:
                return f"{prefix}/__init__.py"
        return None

    def add_from_edges(
        deps: set[str],
        mod_parts: list[str],
        names: list[ast.alias],
        *,
        include_base: bool,
    ) -> None:
        if include_base:
            hit = resolve(mod_parts)
            if hit:
                deps.add(hit)
        for alias in names:
            if alias.name == "*":
                if not include_base:
                    hit = resolve(mod_parts)
                    if hit:
                        deps.add(hit)
                continue
            child = resolve(mod_parts + [alias.name])
            if child:
                deps.add(child)

    graph: dict[str, list[str]] = {}
    for py_file in py_files:
        rel = py_file.relative_to(gateway_root).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=rel)
        parts = [p for p in rel[:-3].split("/") if p]
        pkg_parts = parts[:-1]
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    up = node.level - 1
                    if up > len(pkg_parts):
                        continue
                    base = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
                    if node.module:
                        add_from_edges(
                            deps,
                            base + node.module.split("."),
                            node.names,
                            include_base=True,
                        )
                    else:
                        add_from_edges(deps, base, node.names, include_base=False)
                elif node.module == "gateway":
                    add_from_edges(deps, [], node.names, include_base=True)
                elif node.module and node.module.startswith("gateway."):
                    add_from_edges(
                        deps,
                        node.module[len("gateway.") :].split("."),
                        node.names,
                        include_base=True,
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "gateway":
                        hit = resolve([])
                        if hit:
                            deps.add(hit)
                    elif alias.name.startswith("gateway."):
                        hit = resolve(alias.name[len("gateway.") :].split("."))
                        if hit:
                            deps.add(hit)
        deps.discard(rel)
        graph[rel] = sorted(deps)
    return graph


def _find_import_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    """Return all directed cycles found via 3-color DFS (0=unvisited, 1=visiting, 2=done)."""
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
    return cycles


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

    def test_zero_retired_terms_or_real_tailnet_hostnames(self) -> None:
        violations: list[str] = []
        for path in _iter_public_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel == "tests/test_public_purity.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            lowered = text.lower()
            for term in _RETIRED_MODULE_TERMS:
                if term in lowered:
                    violations.append(f"{rel}: matched retired term {term!r}")
            m_ts = _REAL_TAILNET_SUFFIX_RE.search(text)
            if m_ts:
                violations.append(f"{rel}: matched non-example tailnet host {m_ts.group(0)!r}")
        self.assertEqual(violations, [], f"Forbidden terms or real tailnet host found: {violations}")

    def test_no_non_reserved_real_emails_in_v2_modules_or_docs(self) -> None:
        violations: list[str] = []
        for path in _iter_public_files():
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel in _EMAIL_EXEMPT_TEST_FILES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for local_part, domain in _EMAIL_RE.findall(text):
                d = domain.lower()
                if re.fullmatch(r"\d+(?:\.\d+){1,2}", d):
                    continue
                if d in _RESERVED_EMAIL_DOMAINS or d.endswith(_RESERVED_EMAIL_TLDS):
                    continue
                if d in _ALLOWED_SYNTHETIC_DEMO_DOMAINS:
                    continue
                if d in ("docs.google.com", "google.com") and "noreply" in local_part.lower():
                    continue
                violations.append(f"{rel}: {local_part}@{domain}")
        self.assertEqual(violations, [], f"Unexpected email domain in public source/docs/tests: {violations}")

    def test_gateway_package_module_dag_is_strictly_acyclic(self) -> None:
        graph = _build_gateway_import_graph(REPO_ROOT / "gateway")
        self.assertGreaterEqual(len(graph), 30)
        cycles = _find_import_cycles(graph)
        self.assertEqual(cycles, [], f"Cyclic module imports detected in gateway/: {cycles}")

    def test_import_cycle_detector_catches_all_cycle_shapes(self) -> None:
        cases: list[tuple[str, dict[str, str], set[str]]] = [
            (
                "relative_from_pkg_import_submod",
                {
                    "__init__.py": "",
                    "caller.py": "from .pkg import submod\n",
                    "pkg/__init__.py": "",
                    "pkg/submod.py": "from .. import caller\n",
                },
                {"caller.py", "pkg/submod.py"},
            ),
            (
                "absolute_from_gateway_core_import_submod",
                {
                    "__init__.py": "",
                    "caller.py": "from gateway.core import submod\n",
                    "core/__init__.py": "",
                    "core/submod.py": "from gateway import caller\n",
                },
                {"caller.py", "core/submod.py"},
            ),
            (
                "bare_import_gateway",
                {
                    "__init__.py": "from gateway.helper import VALUE\n",
                    "helper.py": "import gateway\nVALUE = 1\n",
                },
                {"__init__.py", "helper.py"},
            ),
            (
                "direct_relative_cycle",
                {
                    "__init__.py": "",
                    "alpha.py": "from . import beta\n",
                    "beta.py": "from . import alpha\n",
                },
                {"alpha.py", "beta.py"},
            ),
        ]
        for label, files, expected_nodes in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "gateway"
                for rel_path, content in files.items():
                    target = root / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                graph = _build_gateway_import_graph(root)
                cycles = _find_import_cycles(graph)
                self.assertTrue(cycles, f"Expected cycle for {label}, graph={graph}")
                self.assertTrue(
                    any(expected_nodes.issubset(set(cycle)) for cycle in cycles),
                    f"Expected cycle covering {expected_nodes} for {label}, got {cycles}",
                )

        # Acyclic tree reports zero cycles.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "gateway"
            for rel_path, content in {
                "__init__.py": "from gateway.caller import run\n",
                "caller.py": "from .pkg import submod\nfrom gateway.core import leaf\nrun = 1\n",
                "pkg/__init__.py": "",
                "pkg/submod.py": "from gateway.core import leaf\n",
                "core/__init__.py": "",
                "core/leaf.py": "VALUE = 1\n",
            }.items():
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            self.assertEqual(_find_import_cycles(_build_gateway_import_graph(root)), [])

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
