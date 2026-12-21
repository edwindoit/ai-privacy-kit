"""AST-only static code introspector for the ai-privacy-kit Architecture Atlas.

Scans a Python package directory using ``ast.parse`` without importing or
executing any target code, and without reading runtime configs, logs, or chats.
Exports strictly structural metadata (relative paths, line counts, intra-package
import edges, and generic public class/function names) — never raw docstrings,
top-level constants, string literals, or absolute filesystem paths.
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({"__pycache__", ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
MAX_METHODS_PER_CLASS = 12

_BLOCKED_SYMBOL_TOKENS = frozenset({"mailbox", "owner", "personal"})
_GENERIC_OS_USERS = frozenset({"root", "user", "admin", "runner", "ci", "dev"})
_CAMEL_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+")


def default_package_root() -> Path:
    """Return the live ``gateway/`` package directory."""
    return Path(__file__).resolve().parent.parent


def _runtime_owner_tokens() -> frozenset[str]:
    """Derive local OS username tokens dynamically so source stays generic."""
    tokens: set[str] = set()
    for raw in (Path.home().name, os.environ.get("USER", ""), os.environ.get("LOGNAME", "")):
        cleaned = re.sub(r"[^a-z0-9]", "", raw.lower())
        if len(cleaned) >= 3 and cleaned not in _GENERIC_OS_USERS:
            tokens.add(cleaned)
    return frozenset(tokens)


def _symbol_tokens(name: str) -> set[str]:
    tokens: set[str] = set()
    for chunk in name.split("_"):
        if not chunk:
            continue
        tokens.add(chunk.lower())
        for part in _CAMEL_SPLIT_RE.findall(chunk):
            tokens.add(part.lower())
    return tokens


def _is_public_generic_symbol(name: str, owner_tokens: frozenset[str]) -> bool:
    """Return True only for generic public class, function, or method names."""
    if not name or name.startswith("_") or name.isupper():
        return False
    lowered = name.lower()
    if any(tok in lowered for tok in owner_tokens):
        return False
    if _symbol_tokens(name) & _BLOCKED_SYMBOL_TOKENS:
        return False
    return True


def _rel_path_to_module_parts(rel_path: str) -> list[str]:
    pure = rel_path[:-3] if rel_path.endswith(".py") else rel_path
    parts = [p for p in pure.split("/") if p]
    if parts and parts[-1] == "__init__":
        return parts[:-1]
    return parts


def _rel_path_to_module_id(rel_path: str) -> str:
    pure = rel_path[:-3] if rel_path.endswith(".py") else rel_path
    return pure.replace("/", ".")


def _resolve_target(
    candidate_parts: list[str],
    known_rel_paths: set[str],
) -> str | None:
    """Resolve a dotted intra-package path to an existing relative ``.py`` path."""
    if not candidate_parts:
        return "__init__.py" if "__init__.py" in known_rel_paths else None
    for length in range(len(candidate_parts), 0, -1):
        prefix = "/".join(candidate_parts[:length])
        file_rel = f"{prefix}.py"
        if file_rel in known_rel_paths:
            return file_rel
        pkg_rel = f"{prefix}/__init__.py"
        if pkg_rel in known_rel_paths:
            return pkg_rel
    return None


def _extract_internal_imports(
    tree: ast.Module,
    rel_path: str,
    known_rel_paths: set[str],
    package_aliases: tuple[str, ...],
) -> list[str]:
    """Extract sorted unique intra-package target ``rel_path`` dependencies."""
    cur_parts = _rel_path_to_module_parts(rel_path)
    is_init = rel_path.endswith("/__init__.py") or rel_path == "__init__.py"
    cur_pkg_parts = cur_parts if is_init else cur_parts[:-1]

    targets: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level > 0:
                up = node.level - 1
                if up > len(cur_pkg_parts):
                    continue
                base = cur_pkg_parts[: len(cur_pkg_parts) - up] if up > 0 else list(cur_pkg_parts)
                if node.module:
                    mod_parts = base + node.module.split(".")
                    resolved = _resolve_target(mod_parts, known_rel_paths)
                    if resolved:
                        targets.add(resolved)
                    else:
                        for alias in node.names:
                            if alias.name == "*":
                                continue
                            child = _resolve_target(mod_parts + [alias.name], known_rel_paths)
                            if child:
                                targets.add(child)
                else:
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        resolved = _resolve_target(base + [alias.name], known_rel_paths)
                        if resolved:
                            targets.add(resolved)
            elif node.module:
                for alias_prefix in package_aliases:
                    if node.module == alias_prefix:
                        for alias in node.names:
                            if alias.name == "*":
                                continue
                            resolved = _resolve_target([alias.name], known_rel_paths)
                            if resolved:
                                targets.add(resolved)
                    elif node.module.startswith(alias_prefix + "."):
                        sub = node.module[len(alias_prefix) + 1 :].split(".")
                        resolved = _resolve_target(sub, known_rel_paths)
                        if resolved:
                            targets.add(resolved)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                for alias_prefix in package_aliases:
                    if alias.name.startswith(alias_prefix + "."):
                        sub = alias.name[len(alias_prefix) + 1 :].split(".")
                        resolved = _resolve_target(sub, known_rel_paths)
                        if resolved:
                            targets.add(resolved)

    targets.discard(rel_path)
    return sorted(targets)


def _discover_python_files(root: Path) -> tuple[list[tuple[str, Path]], list[dict[str, str]]]:
    """Safely discover regular ``*.py`` files inside ``root``.

    Records relative-path-only errors for unreadable directories or symlinks
    escaping ``root`` so callers fail closed without leaking absolute paths.
    """
    resolved_root = root.resolve()
    found: list[tuple[str, Path]] = []
    errors: list[dict[str, str]] = []

    def _rel_str(path: Path) -> str:
        try:
            rel = path.relative_to(resolved_root).as_posix()
            return rel or "."
        except ValueError:
            return path.name

    def _walk(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            errors.append(
                {
                    "rel_path": _rel_str(directory),
                    "error": f"{type(exc).__name__}: directory unreadable",
                }
            )
            return
        for entry in entries:
            name = entry.name
            if name.startswith(".") or name in SKIP_DIRS:
                continue
            rel = _rel_str(entry)
            if entry.is_symlink():
                try:
                    resolved = entry.resolve(strict=True)
                    resolved.relative_to(resolved_root)
                except (OSError, ValueError):
                    if entry.suffix == ".py" or not entry.suffix:
                        errors.append(
                            {
                                "rel_path": rel,
                                "error": "SymlinkError: symlink escapes package root or is broken",
                            }
                        )
                continue
            try:
                resolved = entry.resolve(strict=True)
                resolved.relative_to(resolved_root)
            except (OSError, ValueError) as exc:
                if entry.suffix == ".py" or entry.is_dir():
                    errors.append(
                        {
                            "rel_path": rel,
                            "error": f"{type(exc).__name__}: path escapes package root or is unreadable",
                        }
                    )
                continue
            if entry.is_dir():
                _walk(entry)
            elif entry.is_file() and entry.suffix == ".py":
                found.append((resolved.relative_to(resolved_root).as_posix(), resolved))

    _walk(resolved_root)
    found.sort(key=lambda item: item[0])
    errors.sort(key=lambda item: (item["rel_path"], item["error"]))
    return found, errors


def introspect_package(
    root: Path | None = None,
    package_name: str = "gateway",
) -> dict[str, Any]:
    """Statically introspect all Python modules under ``root`` via ``ast``.

    Returns a JSON-serializable dict with ``modules`` (keyed by ``rel_path``),
    ``edges`` (list of ``{from, to}`` dicts), ``parse_errors`` (relative paths
    and sanitized error messages only), and aggregate ``stats``.
    """
    pkg_root = (root or default_package_root()).resolve()
    files, parse_errors = _discover_python_files(pkg_root)
    known_rel_paths = {rel for rel, _ in files}
    owner_tokens = _runtime_owner_tokens()

    aliases = tuple(
        dict.fromkeys(
            [
                package_name,
                pkg_root.name,
            ]
        )
    )

    modules: dict[str, dict[str, Any]] = {}
    subpackages: set[str] = set()

    for rel_path, file_path in files:
        try:
            source = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            parse_errors.append(
                {
                    "rel_path": rel_path,
                    "error": "UnicodeDecodeError: invalid UTF-8",
                }
            )
            continue
        except OSError as exc:
            parse_errors.append(
                {
                    "rel_path": rel_path,
                    "error": f"{type(exc).__name__}: unreadable file",
                }
            )
            continue

        loc = len(source.splitlines())
        parts = rel_path.split("/")
        subpkg = parts[0] if len(parts) > 1 else ""

        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            parse_errors.append(
                {
                    "rel_path": rel_path,
                    "error": "SyntaxError: invalid Python syntax",
                }
            )
            continue
        except ValueError:
            parse_errors.append(
                {
                    "rel_path": rel_path,
                    "error": "ValueError: invalid source content",
                }
            )
            continue

        if subpkg:
            subpackages.add(subpkg)

        classes: list[dict[str, Any]] = []
        functions: list[dict[str, Any]] = []
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and _is_public_generic_symbol(node.name, owner_tokens):
                bases = [
                    base.id
                    for base in node.bases
                    if isinstance(base, ast.Name) and _is_public_generic_symbol(base.id, owner_tokens)
                ]
                methods = [
                    m.name
                    for m in node.body
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and _is_public_generic_symbol(m.name, owner_tokens)
                ][:MAX_METHODS_PER_CLASS]
                classes.append(
                    {
                        "name": node.name,
                        "bases": bases,
                        "methods": methods,
                    }
                )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_public_generic_symbol(
                node.name, owner_tokens
            ):
                functions.append(
                    {
                        "name": node.name,
                        "is_async": isinstance(node, ast.AsyncFunctionDef),
                    }
                )

        imports = _extract_internal_imports(tree, rel_path, known_rel_paths, aliases)
        modules[rel_path] = {
            "rel_path": rel_path,
            "module_id": _rel_path_to_module_id(rel_path),
            "subpackage": subpkg,
            "loc": loc,
            "classes": classes,
            "functions": functions,
            "imports": imports,
            "imported_by": [],
        }

    parse_errors.sort(key=lambda item: (item["rel_path"], item["error"]))

    edges: list[dict[str, str]] = []
    for src_rel, mod in modules.items():
        for dst_rel in mod["imports"]:
            if dst_rel in modules:
                modules[dst_rel]["imported_by"].append(src_rel)
                edges.append({"from": src_rel, "to": dst_rel})
    for mod in modules.values():
        mod["imported_by"].sort()

    total_loc = sum(m["loc"] for m in modules.values())
    total_classes = sum(len(m["classes"]) for m in modules.values())
    total_functions = sum(len(m["functions"]) for m in modules.values())

    return {
        "package_name": package_name,
        "modules": modules,
        "edges": edges,
        "parse_errors": parse_errors,
        "stats": {
            "module_count": len(modules),
            "total_loc": total_loc,
            "total_classes": total_classes,
            "total_functions": total_functions,
            "edge_count": len(edges),
            "parse_error_count": len(parse_errors),
            "subpackages": sorted(subpackages),
        },
    }
