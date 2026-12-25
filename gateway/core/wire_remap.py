"""Per-Session Wire-Edge Token Remapper (Python 3 stdlib only).

Translates persistent on-disk Masked Mirror tokens (``<<LABEL_<disk_nonce>_<id>>>``,
URL-encoded ``%3C%3C...%3E%3E``, and registered bare filename/wikilink tokens
``LABEL_<disk_nonce>_<id>``) into fresh per-session random wire tokens
(``<<LABEL_<wire_nonce>_<rand_id>>>``) at the outbound cloud edge, and translates
wire tokens deterministically back to disk tokens on the inbound path.

Security & privacy properties:
- Zero third-party dependencies, zero internal ``gateway`` imports (strictly acyclic).
- Fresh per-session CSPRNG ``wire_nonce`` (48-bit hex) guaranteed distinct from every
  persistent mirror ``session_nonce`` passed via ``avoid_nonces`` / ``disk_nonces``.
- Random non-sequential per-session wire numeric IDs drawn without replacement from
  ``1000..99999`` (``secrets.randbelow(99000) + 1000``), preventing cross-session and
  cross-provider token correlation without rebuilding on-disk mirrors.
- Strict bijective mapping protected by ``threading.RLock``.
- Never modifies permanent redaction markers (``[SECRET_REDACTED]``, ``[IBAN_REDACTED]``,
  etc.) and never fabricates mappings for unknown/hallucinated wire tokens.
- ``StreamingWireRemapper`` provides bounded-holdback streaming remapping safe across
  1-character and arbitrary chunk boundaries.
"""

from __future__ import annotations

import re
import secrets
import threading
from typing import Any, Iterable, Literal, Mapping

ENTITY_LABELS: tuple[str, ...] = (
    "PERSON",
    "ORG",
    "LOC",
    "EMAIL",
    "PHONE",
    "IBAN",
    "NATIONAL_ID",
    "CARD",
    "SECRET",
    "DATE",
    "AMOUNT",
)
_ENTITY_LABEL_SET: frozenset[str] = frozenset(ENTITY_LABELS)
_LABEL_FIRST_CHARS: frozenset[str] = frozenset(lbl[0] for lbl in ENTITY_LABELS)
_ENTITY_LABELS_PAT = "|".join(sorted(ENTITY_LABELS, key=len, reverse=True))

_NONCE_RE = re.compile(r"^[0-9a-f]{6,16}$")
_PCT_BYTE_RE = re.compile(r"^%[0-9A-Fa-f]{2}$")
_DIGITS_ID_PREFIX_RE = re.compile(r"^(?:|[1-9]\d{0,4})$")

# Canonical wrapped token: <<LABEL_<nonce>_<id>>>
_WRAPPED_TOKEN_RE = re.compile(
    rf"<<({_ENTITY_LABELS_PAT})_([0-9a-f]{{6,16}})_([1-9]\d{{0,4}})>>"
)

# URL-encoded wrapped token: %3C%3CLABEL_<nonce>_<id>%3E%3E (case-insensitive hex)
_URL_WRAPPED_TOKEN_RE = re.compile(
    rf"(?i:(%3C%3C))({_ENTITY_LABELS_PAT})_([0-9a-f]{{6,16}})_([1-9]\d{{0,4}})(?i:(%3E%3E))"
)

# Inbound markdown-escaped wrapped token: <<PERSON\_<wire_nonce>\_<id>>>
_ESCAPED_WRAPPED_TOKEN_RE = re.compile(
    r"<<([A-Z]+(?:\\?_[A-Z]+)*)\\_([0-9a-f]{6,16})\\_([1-9]\d{0,4})>>"
)

WIRE_ID_MIN = 1000
WIRE_ID_MAX = 99999
WIRE_ID_SPAN = WIRE_ID_MAX - WIRE_ID_MIN + 1  # 99,000
_WIRE_ID_SATURATION_THRESHOLD = 90000

DEFAULT_WIRE_HOLDBACK_CHARS = 128
MIN_WIRE_HOLDBACK_CHARS = 64

# Maximum length of any valid wrapped / URL-encoded / escaped / bare token prefix.
_MAX_WRAPPED_TOKEN_CHARS = 48
_MAX_URL_WRAPPED_TOKEN_CHARS = 58
_MAX_BARE_TOKEN_CHARS = 36


class WireRemapError(RuntimeError):
    """Raised on invalid wire-remapper configuration or ID-space exhaustion."""


def _normalize_nonce(nonce: str, *, field_name: str = "nonce") -> str:
    if not isinstance(nonce, str):
        raise ValueError(f"{field_name} must be a hex string.")
    cleaned = nonce.strip().lower()
    if not _NONCE_RE.fullmatch(cleaned):
        raise ValueError(f"{field_name} must be 6..16 lowercase hex characters.")
    return cleaned


def _is_ascii_alnum(ch: str) -> bool:
    return bool(ch) and ch.isascii() and ch.isalnum()


def _is_wrapped_incomplete_prefix(tail: str, *, allow_escaped: bool) -> bool:
    """Return True if `tail` is a valid incomplete prefix of a wrapped `<<LABEL_nonce_id>>` token."""
    if not tail or tail[0] != "<" or len(tail) > _MAX_WRAPPED_TOKEN_CHARS:
        return False
    if tail == "<":
        return True
    if not tail.startswith("<<") or ">>" in tail:
        return False
    body = tail[2:]
    if not body:
        return True

    # Normalize markdown-escaped underscores when scanning inbound streams.
    scan_body = body.replace(r"\_", "_") if allow_escaped else body
    if allow_escaped and scan_body.endswith("\\"):
        scan_body = scan_body[:-1]

    # Stage 1: still matching entity label prefix before first delimiter '_'
    matched_labels: list[str] = []
    for lbl in ENTITY_LABELS:
        if lbl.startswith(scan_body):
            return True
        if scan_body.startswith(lbl + "_"):
            matched_labels.append(lbl)

    if not matched_labels:
        return False

    # Stage 2: after `LABEL_`, validate `<hex_nonce>_<digits>>?`
    for lbl in matched_labels:
        rest = scan_body[len(lbl) + 1 :]
        if not rest:
            return True
        if "_" not in rest:
            # Typing hex nonce (up to 16 hex chars)
            if len(rest) <= 16 and all(c in "0123456789abcdef" for c in rest):
                return True
            continue
        nonce_part, after_nonce = rest.split("_", 1)
        if not (6 <= len(nonce_part) <= 16 and all(c in "0123456789abcdef" for c in nonce_part)):
            continue
        if not after_nonce:
            return True
        if after_nonce.endswith(">"):
            digits = after_nonce[:-1]
            if digits and _DIGITS_ID_PREFIX_RE.fullmatch(digits):
                return True
        elif _DIGITS_ID_PREFIX_RE.fullmatch(after_nonce):
            return True
    return False


def _is_url_wrapped_incomplete_prefix(tail: str) -> bool:
    """Return True if `tail` is a valid incomplete prefix of `%3C%3CLABEL_nonce_id%3E%3E`."""
    if not tail or tail[0] != "%" or len(tail) > _MAX_URL_WRAPPED_TOKEN_CHARS:
        return False
    up = tail.upper()
    if len(up) < 6:
        return "%3C%3C".startswith(up)
    if not up.startswith("%3C%3C") or "%3E%3E" in up:
        return False
    body = tail[6:]
    if not body:
        return True

    matched_labels: list[str] = []
    for lbl in ENTITY_LABELS:
        if lbl.startswith(body):
            return True
        if body.startswith(lbl + "_"):
            matched_labels.append(lbl)

    if not matched_labels:
        return False

    for lbl in matched_labels:
        rest = body[len(lbl) + 1 :]
        if not rest:
            return True
        if "_" not in rest:
            if len(rest) <= 16 and all(c in "0123456789abcdef" for c in rest):
                return True
            continue
        nonce_part, after_nonce = rest.split("_", 1)
        if not (6 <= len(nonce_part) <= 16 and all(c in "0123456789abcdef" for c in nonce_part)):
            continue
        if not after_nonce:
            return True
        pct_pos = after_nonce.find("%")
        if pct_pos == -1:
            if _DIGITS_ID_PREFIX_RE.fullmatch(after_nonce):
                return True
        else:
            digits = after_nonce[:pct_pos]
            pct_tail = after_nonce[pct_pos:].upper()
            if digits and _DIGITS_ID_PREFIX_RE.fullmatch(digits) and "%3E%3E".startswith(pct_tail):
                return True
    return False


def _is_bare_token_prefix(tail: str, allowed_nonces: frozenset[str]) -> bool:
    """Return True if `tail` is a prefix of (or complete) `LABEL_<nonce>_<id>` for `allowed_nonces`."""
    if not tail or not allowed_nonces or len(tail) > _MAX_BARE_TOKEN_CHARS:
        return False
    if tail[0] not in _LABEL_FIRST_CHARS:
        return False
    matched_labels: list[str] = []
    for lbl in ENTITY_LABELS:
        if lbl.startswith(tail):
            return True
        if tail.startswith(lbl + "_"):
            matched_labels.append(lbl)
    if not matched_labels:
        return False
    for lbl in matched_labels:
        rest = tail[len(lbl) + 1 :]
        if not rest:
            return True
        for nonce in allowed_nonces:
            if nonce.startswith(rest):
                return True
            if rest.startswith(nonce + "_"):
                after = rest[len(nonce) + 1 :]
                if _DIGITS_ID_PREFIX_RE.fullmatch(after):
                    return True
    return False


class WireTokenRemapper:
    """Thread-safe, bijective per-session remapper between persistent disk tokens and wire tokens.

    Usage:
        remapper = WireTokenRemapper(disk_nonces=[store.session_nonce])
        wire_text = remapper.remap_outbound(disk_text)
        disk_text_again = remapper.remap_inbound(wire_text)
    """

    def __init__(
        self,
        *,
        avoid_nonces: Iterable[str] = (),
        disk_nonces: Iterable[str] = (),
        wire_nonce: str | None = None,
    ) -> None:
        avoid_set: set[str] = set()
        disk_set: set[str] = set()
        for raw in avoid_nonces:
            if isinstance(raw, str) and raw.strip():
                avoid_set.add(_normalize_nonce(raw, field_name="avoid_nonce"))
        for raw in disk_nonces:
            if isinstance(raw, str) and raw.strip():
                norm = _normalize_nonce(raw, field_name="disk_nonce")
                disk_set.add(norm)
                avoid_set.add(norm)

        if wire_nonce is None:
            resolved = secrets.token_hex(6)
            while resolved in avoid_set:
                resolved = secrets.token_hex(6)
        else:
            resolved = _normalize_nonce(wire_nonce, field_name="wire_nonce")
            if resolved in avoid_set:
                raise ValueError(
                    "wire_nonce must be distinct from all persistent disk/avoid nonces."
                )

        self._lock = threading.RLock()
        self._wire_nonce: str = resolved
        self._disk_nonces: set[str] = disk_set
        self._disk_bare_re: re.Pattern[str] | None = self._compile_bare_re(disk_set)
        self._wire_bare_re: re.Pattern[str] = self._compile_bare_re({resolved})  # type: ignore[assignment]

        # Canonical bijective tables keyed by wrapped token form (`<<LABEL_nonce_id>>`).
        self._disk_to_wire: dict[str, str] = {}
        self._wire_to_disk: dict[str, str] = {}
        self._used_wire_ids: dict[str, set[int]] = {}

    @staticmethod
    def _compile_bare_re(nonces: Iterable[str]) -> re.Pattern[str] | None:
        items = sorted(set(nonces), key=len, reverse=True)
        if not items:
            return None
        nonces_pat = "|".join(re.escape(n) for n in items)
        return re.compile(
            rf"(?:(?<![A-Za-z0-9<])|(?<=%[0-9A-Fa-f]{{2}}))"
            rf"({_ENTITY_LABELS_PAT})_({nonces_pat})_([1-9]\d{{0,4}})"
            rf"(?![A-Za-z0-9>])"
        )

    @property
    def wire_nonce(self) -> str:
        return self._wire_nonce

    @property
    def disk_nonces(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._disk_nonces)

    @property
    def mapping_count(self) -> int:
        with self._lock:
            return len(self._disk_to_wire)

    @property
    def disk_to_wire(self) -> dict[str, str]:
        with self._lock:
            return dict(self._disk_to_wire)

    @property
    def wire_to_disk(self) -> dict[str, str]:
        with self._lock:
            return dict(self._wire_to_disk)

    def register_disk_nonce(self, nonce: str) -> None:
        """Register a persistent mirror/session nonce for bare filename/wikilink remapping."""
        norm = _normalize_nonce(nonce, field_name="disk_nonce")
        with self._lock:
            if norm == self._wire_nonce:
                raise ValueError("disk_nonce cannot equal this remapper's wire_nonce.")
            if norm not in self._disk_nonces:
                self._disk_nonces.add(norm)
                self._disk_bare_re = self._compile_bare_re(self._disk_nonces)

    def _allocate_wire_id_locked(self, label: str, disk_id_int: int | None = None) -> int:
        used = self._used_wire_ids.setdefault(label, set())
        if len(used) >= WIRE_ID_SPAN:
            raise WireRemapError(
                f"WireTokenRemapper ID space exhausted for label {label!r}; start a new session."
            )
        if len(used) >= _WIRE_ID_SATURATION_THRESHOLD:
            remaining = [
                n for n in range(WIRE_ID_MIN, WIRE_ID_MAX + 1) if n not in used
            ]
            if not remaining:
                raise WireRemapError(
                    f"WireTokenRemapper ID space exhausted for label {label!r}; start a new session."
                )
            if disk_id_int is not None and len(remaining) > 1:
                non_matching = [n for n in remaining if n != disk_id_int]
                if non_matching:
                    remaining = non_matching
            cand = remaining[secrets.randbelow(len(remaining))]
            used.add(cand)
            return cand

        for _ in range(128):
            cand = secrets.randbelow(WIRE_ID_SPAN) + WIRE_ID_MIN
            if cand not in used and (disk_id_int is None or cand != disk_id_int):
                used.add(cand)
                return cand
        # Fallback to exact scan of remaining unused IDs
        remaining = [n for n in range(WIRE_ID_MIN, WIRE_ID_MAX + 1) if n not in used]
        if not remaining:
            raise WireRemapError(
                f"WireTokenRemapper ID space exhausted for label {label!r}; start a new session."
            )
        cand = remaining[secrets.randbelow(len(remaining))]
        used.add(cand)
        return cand

    def _get_or_create_wire_wrapped_locked(self, label: str, disk_nonce: str, disk_id: str) -> str:
        disk_wrapped = f"<<{label}_{disk_nonce}_{disk_id}>>"
        existing = self._disk_to_wire.get(disk_wrapped)
        if existing is not None:
            return existing
        disk_id_int = int(disk_id)
        wire_id = self._allocate_wire_id_locked(label, disk_id_int=disk_id_int)
        wire_wrapped = f"<<{label}_{self._wire_nonce}_{wire_id}>>"
        self._disk_to_wire[disk_wrapped] = wire_wrapped
        self._wire_to_disk[wire_wrapped] = disk_wrapped
        return wire_wrapped

    def _remap_outbound_internal(self, text: str, *, prev_tail: str = "") -> str:
        if not text:
            return text

        with self._lock:
            cur = text

            # 1. Canonical wrapped tokens: <<LABEL_<disk_nonce>_<id>>>
            if "<<" in cur:
                def _sub_wrapped(m: re.Match[str]) -> str:
                    label, nonce, num = m.group(1), m.group(2), m.group(3)
                    if nonce == self._wire_nonce:
                        return m.group(0)
                    return self._get_or_create_wire_wrapped_locked(label, nonce, num)

                cur = _WRAPPED_TOKEN_RE.sub(_sub_wrapped, cur)

            # 2. URL-encoded wrapped tokens: %3C%3CLABEL_<disk_nonce>_<id>%3E%3E
            if "%" in cur:
                def _sub_url_wrapped(m: re.Match[str]) -> str:
                    open_enc, label, nonce, num, close_enc = (
                        m.group(1),
                        m.group(2),
                        m.group(3),
                        m.group(4),
                        m.group(5),
                    )
                    if nonce == self._wire_nonce:
                        return m.group(0)
                    wire_wrapped = self._get_or_create_wire_wrapped_locked(label, nonce, num)
                    return f"{open_enc}{wire_wrapped[2:-2]}{close_enc}"

                cur = _URL_WRAPPED_TOKEN_RE.sub(_sub_url_wrapped, cur)

            # 3. Registered bare filename/wikilink tokens: LABEL_<disk_nonce>_<id>
            bare_re = self._disk_bare_re
            if bare_re is not None:
                prev_ch = prev_tail[-1] if prev_tail else ""
                prev_is_pct_byte = len(prev_tail) >= 3 and bool(_PCT_BYTE_RE.fullmatch(prev_tail[-3:]))
                prev_blocks_zero = bool(
                    prev_ch and (_is_ascii_alnum(prev_ch) or prev_ch == "<") and not prev_is_pct_byte
                )

                def _sub_bare(m: re.Match[str]) -> str:
                    if m.start() == 0 and prev_blocks_zero:
                        return m.group(0)
                    label, nonce, num = m.group(1), m.group(2), m.group(3)
                    if nonce == self._wire_nonce:
                        return m.group(0)
                    wire_wrapped = self._get_or_create_wire_wrapped_locked(label, nonce, num)
                    return wire_wrapped[2:-2]

                cur = bare_re.sub(_sub_bare, cur)

            return cur

    def _remap_inbound_internal(self, text: str, *, prev_tail: str = "") -> str:
        if not text:
            return text

        with self._lock:
            if not self._wire_to_disk or self._wire_nonce not in text:
                return text

            cur = text

            # 1. Markdown-escaped wrapped wire tokens: <<PERSON\_<wire_nonce>\_<id>>>
            if "\\_" in cur and "<<" in cur:
                def _sub_escaped(m: re.Match[str]) -> str:
                    raw_label = m.group(1).replace(r"\_", "_")
                    nonce, num = m.group(2), m.group(3)
                    if nonce != self._wire_nonce or raw_label not in _ENTITY_LABEL_SET:
                        return m.group(0)
                    wire_wrapped = f"<<{raw_label}_{nonce}_{num}>>"
                    disk_wrapped = self._wire_to_disk.get(wire_wrapped)
                    return disk_wrapped if disk_wrapped is not None else m.group(0)

                cur = _ESCAPED_WRAPPED_TOKEN_RE.sub(_sub_escaped, cur)

            # 2. Canonical wrapped wire tokens: <<LABEL_<wire_nonce>_<id>>>
            if "<<" in cur:
                def _sub_wrapped_in(m: re.Match[str]) -> str:
                    label, nonce, num = m.group(1), m.group(2), m.group(3)
                    if nonce != self._wire_nonce:
                        return m.group(0)
                    wire_wrapped = f"<<{label}_{nonce}_{num}>>"
                    disk_wrapped = self._wire_to_disk.get(wire_wrapped)
                    return disk_wrapped if disk_wrapped is not None else m.group(0)

                cur = _WRAPPED_TOKEN_RE.sub(_sub_wrapped_in, cur)

            # 3. URL-encoded wrapped wire tokens: %3C%3CLABEL_<wire_nonce>_<id>%3E%3E
            if "%" in cur:
                def _sub_url_in(m: re.Match[str]) -> str:
                    open_enc, label, nonce, num, close_enc = (
                        m.group(1),
                        m.group(2),
                        m.group(3),
                        m.group(4),
                        m.group(5),
                    )
                    if nonce != self._wire_nonce:
                        return m.group(0)
                    wire_wrapped = f"<<{label}_{nonce}_{num}>>"
                    disk_wrapped = self._wire_to_disk.get(wire_wrapped)
                    if disk_wrapped is None:
                        return m.group(0)
                    return f"{open_enc}{disk_wrapped[2:-2]}{close_enc}"

                cur = _URL_WRAPPED_TOKEN_RE.sub(_sub_url_in, cur)

            # 4. Bare filename/wikilink wire tokens: LABEL_<wire_nonce>_<id> (known mappings only)
            if self._wire_nonce in cur:
                prev_ch = prev_tail[-1] if prev_tail else ""
                prev_is_pct_byte = len(prev_tail) >= 3 and bool(_PCT_BYTE_RE.fullmatch(prev_tail[-3:]))
                prev_blocks_zero = bool(
                    prev_ch and (_is_ascii_alnum(prev_ch) or prev_ch == "<") and not prev_is_pct_byte
                )

                def _sub_bare_in(m: re.Match[str]) -> str:
                    if m.start() == 0 and prev_blocks_zero:
                        return m.group(0)
                    label, nonce, num = m.group(1), m.group(2), m.group(3)
                    if nonce != self._wire_nonce:
                        return m.group(0)
                    wire_wrapped = f"<<{label}_{nonce}_{num}>>"
                    disk_wrapped = self._wire_to_disk.get(wire_wrapped)
                    if disk_wrapped is None:
                        return m.group(0)
                    return disk_wrapped[2:-2]

                cur = self._wire_bare_re.sub(_sub_bare_in, cur)

            return cur

    def remap_outbound(self, text: str) -> str:
        """Translate persistent mirror/session tokens into per-session wire tokens."""
        return self._remap_outbound_internal(text)

    def remap_inbound(self, text: str) -> str:
        """Translate per-session wire tokens back to persistent mirror/session tokens.

        Unknown wire tokens are left completely untouched (never fabricated).
        """
        return self._remap_inbound_internal(text)

    def remap_outbound_value(self, value: Any, *, _depth: int = 0) -> Any:
        """Recursively remap outbound strings inside dicts, lists, and tuples."""
        if _depth > 12:
            return value
        if isinstance(value, str):
            return self.remap_outbound(value)
        if isinstance(value, Mapping):
            return {
                (self.remap_outbound(k) if isinstance(k, str) else k): self.remap_outbound_value(
                    v, _depth=_depth + 1
                )
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self.remap_outbound_value(item, _depth=_depth + 1) for item in value]
        if isinstance(value, tuple):
            return tuple(self.remap_outbound_value(item, _depth=_depth + 1) for item in value)
        return value

    def remap_inbound_value(self, value: Any, *, _depth: int = 0) -> Any:
        """Recursively remap inbound strings inside dicts, lists, and tuples."""
        if _depth > 12:
            return value
        if isinstance(value, str):
            return self.remap_inbound(value)
        if isinstance(value, Mapping):
            return {
                (self.remap_inbound(k) if isinstance(k, str) else k): self.remap_inbound_value(
                    v, _depth=_depth + 1
                )
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self.remap_inbound_value(item, _depth=_depth + 1) for item in value]
        if isinstance(value, tuple):
            return tuple(self.remap_inbound_value(item, _depth=_depth + 1) for item in value)
        return value

    def new_stream_remapper(
        self,
        direction: Literal["inbound", "outbound"] = "inbound",
        *,
        max_holdback_chars: int = DEFAULT_WIRE_HOLDBACK_CHARS,
    ) -> StreamingWireRemapper:
        """Create a chunk-boundary-safe streaming remapper backed by this remapper."""
        return StreamingWireRemapper(
            self,
            direction=direction,
            max_holdback_chars=max_holdback_chars,
        )


class StreamingWireRemapper:
    """Chunk-boundary-safe streaming token remapper with bounded holdback buffer.

    Safely buffers partial ``<<...``, ``%3C%3C...``, and bare ``LABEL_<nonce>_...``
    prefixes across arbitrary chunk splits (including 1-char streams) so partial
    tokens are never flushed mid-stream and ``pending_buffer_len`` stays bounded.
    """

    def __init__(
        self,
        remapper: WireTokenRemapper,
        *,
        direction: Literal["inbound", "outbound"] = "inbound",
        max_holdback_chars: int = DEFAULT_WIRE_HOLDBACK_CHARS,
    ) -> None:
        if not isinstance(remapper, WireTokenRemapper):
            raise ValueError("remapper must be a WireTokenRemapper instance.")
        if direction not in ("inbound", "outbound"):
            raise ValueError(f"Unsupported direction {direction!r}; expected 'inbound' or 'outbound'.")
        if isinstance(max_holdback_chars, bool) or not isinstance(max_holdback_chars, int) or max_holdback_chars < 1:
            raise ValueError("max_holdback_chars must be a positive integer.")

        self._remapper = remapper
        self._direction: Literal["inbound", "outbound"] = direction
        self.max_holdback_chars: int = max(max_holdback_chars, MIN_WIRE_HOLDBACK_CHARS)
        self._buf: str = ""
        self._prev_tail: str = ""
        self._finished: bool = False
        self._aborted: bool = False

    @property
    def direction(self) -> Literal["inbound", "outbound"]:
        return self._direction

    @property
    def finished(self) -> bool:
        return self._finished

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def pending_buffer_len(self) -> int:
        return len(self._buf)

    def _find_holdback_start(self, buf: str) -> int:
        n = len(buf)
        if n == 0:
            return 0
        start_scan = max(0, n - self.max_holdback_chars)
        is_inbound = self._direction == "inbound"
        bare_nonces: frozenset[str] = (
            frozenset({self._remapper.wire_nonce})
            if is_inbound
            else self._remapper.disk_nonces
        )
        check_bare = bool(bare_nonces)

        for pos in range(start_scan, n):
            ch = buf[pos]
            if ch == "<":
                if _is_wrapped_incomplete_prefix(buf[pos:], allow_escaped=is_inbound):
                    return pos
            elif ch == "%":
                tail = buf[pos:]
                if _is_url_wrapped_incomplete_prefix(tail):
                    return pos
                if check_bare and len(tail) <= 3:
                    # Hold trailing `%`, `%X`, or `%XX` so a percent-encoded byte preceding a bare token
                    # (e.g. `%20PERSON_...`) is never split across chunk boundaries.
                    if len(tail) == 1 or (
                        len(tail) == 2 and tail[1] in "0123456789abcdefABCDEF"
                    ) or _PCT_BYTE_RE.fullmatch(tail):
                        return pos
            elif check_bare and ch in _LABEL_FIRST_CHARS:
                left_ok = False
                if pos == 0:
                    prev_ch = self._prev_tail[-1] if self._prev_tail else ""
                    prev_is_pct = len(self._prev_tail) >= 3 and bool(_PCT_BYTE_RE.fullmatch(self._prev_tail[-3:]))
                    left_ok = (not prev_ch) or (not (_is_ascii_alnum(prev_ch) or prev_ch == "<")) or prev_is_pct
                else:
                    p_ch = buf[pos - 1]
                    if not (_is_ascii_alnum(p_ch) or p_ch == "<"):
                        left_ok = True
                    elif pos >= 3 and _PCT_BYTE_RE.fullmatch(buf[pos - 3 : pos]):
                        left_ok = True
                    elif pos < 3:
                        combined = self._prev_tail + buf[:pos]
                        if len(combined) >= 3 and _PCT_BYTE_RE.fullmatch(combined[-3:]):
                            left_ok = True
                if left_ok and _is_bare_token_prefix(buf[pos:], bare_nonces):
                    return pos

        return n

    def _remap_slice(self, text: str) -> str:
        if not text:
            return ""
        if self._direction == "outbound":
            return self._remapper._remap_outbound_internal(text, prev_tail=self._prev_tail)
        return self._remapper._remap_inbound_internal(text, prev_tail=self._prev_tail)

    def feed(self, chunk: str) -> str:
        """Consume the next stream chunk and emit all safely remapped text."""
        if self._aborted:
            raise WireRemapError("Cannot feed an aborted StreamingWireRemapper.")
        if self._finished:
            raise WireRemapError("Cannot feed a finished StreamingWireRemapper.")
        if not chunk:
            return ""

        self._buf += chunk
        hold_idx = self._find_holdback_start(self._buf)
        if len(self._buf) - hold_idx > self.max_holdback_chars:
            hold_idx = len(self._buf) - self.max_holdback_chars

        emit_raw = self._buf[:hold_idx]
        self._buf = self._buf[hold_idx:]
        if not emit_raw:
            return ""
        remapped = self._remap_slice(emit_raw)
        self._prev_tail = (self._prev_tail + emit_raw)[-3:]
        return remapped

    def finish(self) -> str:
        """Flush any remaining buffered tail cleanly at EOF."""
        if self._aborted or self._finished:
            return ""
        remaining = self._buf
        self._buf = ""
        self._finished = True
        if not remaining:
            return ""
        remapped = self._remap_slice(remaining)
        self._prev_tail = (self._prev_tail + remaining)[-3:]
        return remapped

    def finish_ok(self) -> str:
        """Alias for ``finish()`` matching ``StreamRehydrator``."""
        return self.finish()

    def abort(self) -> None:
        """Discard any buffered tail on stream error or disconnect."""
        self._buf = ""
        self._aborted = True
        self._finished = True


__all__ = [
    "DEFAULT_WIRE_HOLDBACK_CHARS",
    "ENTITY_LABELS",
    "MIN_WIRE_HOLDBACK_CHARS",
    "StreamingWireRemapper",
    "WIRE_ID_MAX",
    "WIRE_ID_MIN",
    "WIRE_ID_SPAN",
    "WireRemapError",
    "WireTokenRemapper",
]
