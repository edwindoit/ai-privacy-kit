"""Pluggable read-only message source adapters."""

from gateway.sources.base import MessageSource
from gateway.sources.jsonl_source import JsonlMessageSource

__all__ = ["MessageSource", "JsonlMessageSource"]
