"""Interactive, self-contained Architecture & Component Atlas for ai-privacy-kit."""

from __future__ import annotations

from .cli import build_parser, main
from .introspect import default_package_root, introspect_package
from .model import (
    ATLAS_SCHEMA_VERSION,
    BOUNDARY_META,
    COMPONENTS,
    FLOWS,
    LAYERS,
    THREAT_MATRIX,
    TIER_COMPARISON,
    build_atlas_snapshot,
    check_catalog_coverage,
)
from .render import CSP_POLICY, build_csp_policy, render_html, script_sha256_source

__all__ = [
    "ATLAS_SCHEMA_VERSION",
    "BOUNDARY_META",
    "COMPONENTS",
    "CSP_POLICY",
    "FLOWS",
    "LAYERS",
    "THREAT_MATRIX",
    "TIER_COMPARISON",
    "build_atlas_snapshot",
    "build_csp_policy",
    "build_parser",
    "check_catalog_coverage",
    "default_package_root",
    "introspect_package",
    "main",
    "render_html",
    "script_sha256_source",
]
