"""Lean, stdlib-only portable document & in-memory archive reader.

Supports Office/OpenDoc XML (``.docx``, ``.pptx``, ``.odt``, ``.odp``), PDFs
(``.pdf`` via bounded ``pdftotext``, stdlib fallback, and optional scanned-PDF
Vision/OCR callback), rich text & email (``.rtf``, ``.eml``), and strictly
in-memory archives (``.zip``, ``.tar``, ``.tar.gz``, ``.tgz`` — depth=1 only).
"""

from __future__ import annotations

import email
import email.policy
import errno
import html
import io
import os
import posixpath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from .contracts import ContractValidationError, CoreGatewayError
from .telemetry import open_parent_dir_nofollow, reject_symlinks, sanitize_audit_text

DEFAULT_MAX_CHARS = 12_000
HARD_MAX_CHARS = 40_000
MAX_OFFICE_ZIP_BYTES = 15 * 1024 * 1024
MAX_OFFICE_UNCOMPRESSED_BYTES = 30 * 1024 * 1024
MAX_OFFICE_ZIP_ENTRIES = 500
MAX_COMPRESSION_RATIO = 100.0
_RATIO_MIN_BYTES = 32 * 1024

MAX_PDF_BYTES = 25 * 1024 * 1024
MAX_PDF_STDLIB_STREAMS = 500
MAX_PDF_STDLIB_DECOMPRESSED_BYTES = 10 * 1024 * 1024
MAX_PDF_OCR_PAGES = 3
PDF_SCANNED_MIN_CHARS = 40
PDF_SUBPROCESS_TIMEOUT_S = 15.0

MAX_RTF_BYTES = 10 * 1024 * 1024
MAX_EML_BYTES = 15 * 1024 * 1024
MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 200
MAX_ARCHIVE_INSPECT_ENTRIES = 2000
MAX_ARCHIVE_MEMBER_BYTES = 10 * 1024 * 1024
MAX_ARCHIVE_TAR_DECOMPRESSED_BYTES = 30 * 1024 * 1024

OFFICE_EXTENSIONS: frozenset[str] = frozenset({".docx", ".pptx", ".odt", ".odp"})
ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".zip", ".tar", ".tar.gz", ".tgz"})
NESTED_ARCHIVE_EXTENSIONS: frozenset[str] = ARCHIVE_EXTENSIONS | frozenset({".gz", ".bz2", ".xz", ".7z", ".rar"})
SUPPORTED_DOCUMENT_EXTENSIONS: frozenset[str] = OFFICE_EXTENSIONS | ARCHIVE_EXTENSIONS | frozenset({".pdf", ".rtf", ".eml"})
BLOCKED_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({
    ".env", ".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".exe", ".dll",
    ".dmg", ".pkg", ".app", ".so", ".dylib", ".pyc", ".pyo", ".class", ".o", ".a", ".bin", ".iso", ".img",
})
BLOCKED_ARCHIVE_BASENAMES: frozenset[str] = frozenset({
    ".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".netrc", ".npmrc", ".pypirc",
})

_XML_FORBIDDEN_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_XML_ENCODING_ATTR_RE = re.compile(r"(<\?xml\b[^>]*?)\s+encoding\s*=\s*(['\"])[^'\"]*\2", re.IGNORECASE)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_PPTX_SLIDE_RE = re.compile(r"^ppt/slides/slide(\d+)\.xml$")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)
_PDF_BT_ET_RE = re.compile(rb"BT\b(.*?)\bET", re.DOTALL)
_PDF_HEX_STR_RE = re.compile(rb"<([0-9A-Fa-f\s]+)>")
_HTML_SKIP_RE = re.compile(r"<(?:script|style|head)\b[^>]*>[\s\S]*?</(?:script|style|head)\s*>", re.IGNORECASE)
_HTML_BREAK_RE = re.compile(r"</?(?:p|div|br|tr|li|h[1-6]|blockquote)\b[^>]*>", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_RTF_SKIP_DESTS: frozenset[str] = frozenset({
    "fonttbl", "colortbl", "stylesheet", "pict", "object", "header", "footer",
    "headerl", "headerr", "headerf", "footerl", "footerr", "footerf", "info",
    "themedata", "colorschememapping", "datastore", "xmlnstbl", "listtable",
    "listoverridetable", "rsidtbl", "mmathPr", "fldinst",
})
_RTF_WORD_MAP: dict[str, str] = {
    "par": "\n", "line": "\n", "tab": "\t", "emdash": "-", "endash": "-",
    "lquote": "'", "rquote": "'", "ldblquote": '"', "rdblquote": '"',
}
_RTF_TOKEN_RE = re.compile(r"\\(?:'([0-9a-fA-F]{2})|([a-zA-Z]+)(-?\d+)?[ ]?|([^\r\n]))|([{}])|[\r\n]+")
_EXT_SIZE_CAPS: dict[str, int] = {
    ".docx": MAX_OFFICE_ZIP_BYTES, ".pptx": MAX_OFFICE_ZIP_BYTES, ".odt": MAX_OFFICE_ZIP_BYTES,
    ".odp": MAX_OFFICE_ZIP_BYTES, ".pdf": MAX_PDF_BYTES, ".rtf": MAX_RTF_BYTES, ".eml": MAX_EML_BYTES,
    ".zip": MAX_ARCHIVE_BYTES, ".tar": MAX_ARCHIVE_BYTES, ".tar.gz": MAX_ARCHIVE_BYTES, ".tgz": MAX_ARCHIVE_BYTES,
}
VisionPageReaderFn = Callable[[Path, int], str]


class DocumentReaderError(CoreGatewayError):
    """Raised when document parsing or extraction fails."""


class DocumentSecurityError(CoreGatewayError):
    """Raised on symlink, XXE, zip-bomb, traversal, or blocked-file violations."""


@dataclass(frozen=True)
class DocumentReadResult:
    """Extracted UTF-8 document text or in-memory archive manifest."""

    format: str
    text: str
    truncated: bool = False
    page_count: int | None = None
    ocr_used: bool = False
    scanned_pdf: bool = False
    entries: tuple[dict[str, Any], ...] = ()
    attachments: tuple[dict[str, str], ...] = ()
    warnings: tuple[str, ...] = ()

    def to_audit_dict(self) -> dict[str, Any]:
        return {
            "format": sanitize_audit_text(self.format, max_length=32),
            "chars": len(self.text),
            "truncated": self.truncated,
            "page_count": self.page_count,
            "ocr_used": self.ocr_used,
            "scanned_pdf": self.scanned_pdf,
            "entry_count": len(self.entries),
            "attachment_count": len(self.attachments),
            "warnings": list(self.warnings),
        }


def detect_document_extension(filename: str) -> str:
    name = (filename or "").strip().lower()
    return ".tar.gz" if name.endswith(".tar.gz") else Path(name).suffix.lower()


def _cap_text(text: str, max_chars: int) -> tuple[str, bool]:
    cleaned = re.sub(r"\n{3,}", "\n\n", text.replace("\x00", "")).strip()
    if len(cleaned) <= max_chars:
        return cleaned, False
    return cleaned[:max_chars].rstrip() + "\n[truncated]", True


def _slice_pages(pages: Sequence[str], start: int | None, end: int | None) -> tuple[list[str], int]:
    total = len(pages)
    return list(pages[(start - 1 if start else 0) : (end if end else total)]), total


def _safe_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "LC_CTYPE") and v}
    env.setdefault("LC_ALL", "C.UTF-8")
    return env


def read_file_bytes_nofollow(path: Path | str, *, max_bytes: int, label: str = "document") -> bytes:
    """Safely read a bounded regular file with ``O_NOFOLLOW | O_NONBLOCK`` (no symlinks)."""
    if not isinstance(path, (Path, str)) or (isinstance(path, str) and not path.strip()):
        raise DocumentSecurityError(f"{label} path must be non-empty.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ContractValidationError("max_bytes must be a positive integer.")
    target = Path(path)
    reject_symlinks(target, error_cls=DocumentSecurityError, label=label)
    try:
        parent_fd, leaf = open_parent_dir_nofollow(target, create_missing=False, error_cls=DocumentSecurityError, label=label)
    except FileNotFoundError as exc:
        raise DocumentReaderError(f"{label} directory does not exist.") from exc
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf, flags, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise DocumentReaderError(f"{label} does not exist.") from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
                raise DocumentSecurityError(f"Refusing symlink or non-regular {label}.") from exc
            raise DocumentReaderError(f"Unable to open {label}: {type(exc).__name__}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise DocumentSecurityError(f"{label} is not a regular file.")
            if st.st_size > max_bytes:
                raise DocumentSecurityError(f"{label} exceeds max size ({max_bytes} bytes).")
            chunks, total, cap = [], 0, max_bytes + 1
            while total < cap and (piece := os.read(fd, min(65_536, cap - total))):
                chunks.append(piece)
                total += len(piece)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
    if total == 0:
        raise DocumentReaderError(f"{label} is empty.")
    if total > max_bytes:
        raise DocumentSecurityError(f"{label} exceeds max size ({max_bytes} bytes).")
    return b"".join(chunks)


def _xml_local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _xml_attr(elem: ET.Element, name: str, default: str = "") -> str:
    for k, v in elem.attrib.items():
        if k == name or k.endswith(f"}}{name}"):
            return v
    return default


def _validate_archive_entry_path(raw_name: str, *, allow_root_dot: bool = False) -> str:
    if not isinstance(raw_name, str) or not raw_name:
        raise DocumentSecurityError("Archive contains an empty entry path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name):
        raise DocumentSecurityError("Archive entry path contains control characters.")
    if "\\" in raw_name or raw_name.startswith("/") or _WIN_DRIVE_RE.match(raw_name):
        raise DocumentSecurityError("Archive entry path must be relative POSIX without backslashes.")
    parts = [p for p in raw_name.split("/") if p != ""]
    if any(p == ".." for p in parts):
        raise DocumentSecurityError("Archive entry path contains parent traversal ('..').")
    cleaned = [p for p in parts if p != "."]
    if not cleaned:
        if allow_root_dot:
            return ""
        raise DocumentSecurityError("Archive entry path is empty after normalization.")
    norm = posixpath.normpath("/".join(cleaned))
    if norm in ("", ".", "..") or norm.startswith(("../", "/")):
        raise DocumentSecurityError("Archive entry path failed normalization.")
    return norm


def _is_blocked_archive_path(entry_path: str) -> bool:
    parts = [p.lower() for p in entry_path.split("/") if p]
    if not parts:
        return True
    leaf = parts[-1]
    if leaf in BLOCKED_ARCHIVE_BASENAMES or leaf.startswith((".env.", "pseudonym_map.")):
        return True
    return any(p in (".git", "_live") for p in parts[:-1]) or Path(leaf).suffix.lower() in BLOCKED_ARCHIVE_EXTENSIONS


def _check_ratio(uncompressed: int, compressed: int, label: str) -> None:
    if uncompressed > _RATIO_MIN_BYTES and (compressed <= 0 or uncompressed / compressed > MAX_COMPRESSION_RATIO):
        raise DocumentSecurityError(f"{label} exceeded safe compression ratio guard (possible zip bomb).")


def _validate_zip_entries(
    zf: zipfile.ZipFile, *, max_entries: int, max_uncompressed: int, max_member_bytes: int, label: str, check_total: bool = True,
) -> list[tuple[str, zipfile.ZipInfo]]:
    infos = zf.infolist()
    if len(infos) > max_entries:
        raise DocumentSecurityError(f"{label} exceeds maximum entry count ({max_entries}).")
    declared_total, validated = 0, []
    for info in infos:
        mode = info.external_attr >> 16
        if mode and (stat.S_ISLNK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode)):
            raise DocumentSecurityError(f"{label} contains a symlink or special device entry.")
        is_dir = info.is_dir() or info.filename.endswith("/")
        norm = _validate_archive_entry_path(info.filename, allow_root_dot=is_dir)
        if is_dir or not norm:
            continue
        if info.file_size < 0 or info.file_size > max_member_bytes:
            raise DocumentSecurityError(f"{label} member exceeds max uncompressed bytes.")
        _check_ratio(info.file_size, info.compress_size, label)
        declared_total += info.file_size
        if check_total and declared_total > max_uncompressed:
            raise DocumentSecurityError(f"{label} exceeds max uncompressed bytes.")
        validated.append((norm, info))
    return validated


def _read_zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, *, max_member: int, budget: list[int], label: str) -> bytes:
    chunks, read_n = [], 0
    try:
        with zf.open(info, "r") as stream:
            while piece := stream.read(65_536):
                read_n += len(piece)
                budget[0] -= len(piece)
                if read_n > max_member or budget[0] < 0:
                    raise DocumentSecurityError(f"{label} exceeded decompressed byte cap.")
                _check_ratio(read_n, info.compress_size, label)
                chunks.append(piece)
    except DocumentSecurityError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, RuntimeError, OSError) as exc:
        raise DocumentReaderError(f"Failed to read {label} entry: {type(exc).__name__}") from exc
    return b"".join(chunks)


def _parse_safe_xml(xml_bytes: bytes, label: str) -> ET.Element:
    is_utf16 = xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff"))
    if not is_utf16 and b"\x00" in xml_bytes[:128]:
        raise DocumentSecurityError(f"Unexpected NUL bytes in {label} XML.")
    try:
        text = xml_bytes.decode("utf-16" if is_utf16 else "utf-8-sig")
    except UnicodeDecodeError as exc:
        raise DocumentReaderError(f"Invalid XML encoding in {label}.") from exc
    if _XML_FORBIDDEN_DECL_RE.search(text):
        raise DocumentSecurityError(f"Forbidden DOCTYPE/ENTITY declaration in {label} XML.")
    if is_utf16:
        text = _XML_ENCODING_ATTR_RE.sub(r"\1", text, count=1)
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise DocumentReaderError(f"Malformed XML in {label}.") from exc


def _open_office_zip(raw_bytes: bytes, label: str) -> tuple[zipfile.ZipFile, dict[str, zipfile.ZipInfo]]:
    if len(raw_bytes) > MAX_OFFICE_ZIP_BYTES:
        raise DocumentSecurityError(f"{label} exceeds 15 MiB limit.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, OSError) as exc:
        raise DocumentReaderError(f"Invalid {label} archive.") from exc
    try:
        entries = dict(_validate_zip_entries(
            zf, max_entries=MAX_OFFICE_ZIP_ENTRIES, max_uncompressed=MAX_OFFICE_UNCOMPRESSED_BYTES,
            max_member_bytes=MAX_OFFICE_UNCOMPRESSED_BYTES, label=label,
        ))
    except Exception:
        zf.close()
        raise
    return zf, entries


def _md_table(rows: Sequence[Sequence[str]]) -> str:
    non_empty = [r for r in rows if any(c.strip() for c in r)]
    if not non_empty:
        return ""
    width = max(len(r) for r in non_empty)
    norm = [[re.sub(r"\s+", " ", r[i] if i < len(r) else "").replace("|", "\\|").strip() for i in range(width)] for r in non_empty]
    return "\n".join(["| " + " | ".join(norm[0]) + " |", "| " + " | ".join(["---"] * width) + " |"] + ["| " + " | ".join(r) + " |" for r in norm[1:]])


def _extract_docx(raw_bytes: bytes, page_start: int | None, page_end: int | None, max_chars: int) -> DocumentReadResult:
    def _para(p_el: ET.Element) -> tuple[str, bool]:
        parts, pb = [], False
        for el in p_el.iter():
            loc = _xml_local(el.tag)
            if loc == "t" and el.text:
                parts.append(el.text)
            elif loc == "tab":
                parts.append("\t")
            elif loc in ("br", "cr"):
                if _xml_attr(el, "type").lower() == "page":
                    pb = True
                else:
                    parts.append("\n")
        txt = "".join(parts).strip()
        if txt and (p_pr := next((c for c in p_el if _xml_local(c.tag) == "pPr"), None)) is not None:
            if (ps := next((c for c in p_pr if _xml_local(c.tag) == "pStyle"), None)) is not None:
                sv = _xml_attr(ps, "val")
                if m := re.match(r"^(?:Heading|Titre|Kop)\s*([1-6])$", sv, re.IGNORECASE):
                    txt = f"{'#' * int(m.group(1))} {txt}"
                elif sv.lower() == "title":
                    txt = f"# {txt}"
        return txt, pb

    zf, entries = _open_office_zip(raw_bytes, "DOCX")
    with zf:
        if "word/document.xml" not in entries:
            raise DocumentReaderError("DOCX missing word/document.xml.")
        root = _parse_safe_xml(
            _read_zip_member(zf, entries["word/document.xml"], max_member=MAX_OFFICE_UNCOMPRESSED_BYTES, budget=[MAX_OFFICE_UNCOMPRESSED_BYTES], label="DOCX"),
            "word/document.xml",
        )
    pages: list[list[str]] = [[]]
    for ch in next((e for e in root if _xml_local(e.tag) == "body"), root):
        loc = _xml_local(ch.tag)
        if loc == "p":
            txt, has_pb = _para(ch)
            if txt:
                pages[-1].append(txt)
            if has_pb and pages[-1]:
                pages.append([])
        elif loc == "tbl":
            rows = [
                [" ".join(t for p in tc if _xml_local(p.tag) == "p" and (t := _para(p)[0])) for tc in tr if _xml_local(tc.tag) == "tc"]
                for tr in ch if _xml_local(tr.tag) == "tr"
            ]
            if md := _md_table(rows):
                pages[-1].append(md)
    selected, total = _slice_pages(["\n\n".join(p) for p in pages if p], page_start, page_end)
    text, trunc = _cap_text("\n\n".join(selected), max_chars)
    return DocumentReadResult(format="docx", text=text, truncated=trunc, page_count=max(1, total))


def _extract_pptx(raw_bytes: bytes, page_start: int | None, page_end: int | None, max_chars: int) -> DocumentReadResult:
    def _slide_text(root: ET.Element) -> str:
        blocks: list[str] = []
        for el in root.iter():
            loc = _xml_local(el.tag)
            if loc == "tbl":
                rows = [
                    ["".join(t.text or "" for t in tc.iter() if _xml_local(t.tag) == "t").strip() for tc in tr if _xml_local(tc.tag) == "tc"]
                    for tr in el if _xml_local(tr.tag) == "tr"
                ]
                if md := _md_table(rows):
                    blocks.append(md)
            elif loc == "txBody":
                for p in el:
                    if _xml_local(p.tag) == "p":
                        line = "".join("\n" if _xml_local(c.tag) == "br" else (c.text or "") for c in p.iter() if _xml_local(c.tag) in ("t", "br")).strip()
                        if line:
                            blocks.append(line)
        return "\n".join(blocks)

    zf, entries = _open_office_zip(raw_bytes, "PPTX")
    with zf:
        slides = sorted((int(m.group(1)), name) for name in entries if (m := _PPTX_SLIDE_RE.match(name)))
        if not slides:
            raise DocumentReaderError("PPTX contains no slides.")
        total, budget, sections = len(slides), [MAX_OFFICE_UNCOMPRESSED_BYTES], []
        for snum, spath in slides[(page_start - 1 if page_start else 0) : (page_end or total)]:
            body = _slide_text(_parse_safe_xml(_read_zip_member(zf, entries[spath], max_member=MAX_OFFICE_UNCOMPRESSED_BYTES, budget=budget, label="PPTX"), spath))
            npath = f"ppt/notesSlides/notesSlide{snum}.xml"
            notes = _slide_text(_parse_safe_xml(_read_zip_member(zf, entries[npath], max_member=MAX_OFFICE_UNCOMPRESSED_BYTES, budget=budget, label="PPTX"), npath))[:1500].strip() if npath in entries else ""
            sections.append(f"## Slide {snum}" + (f"\n{body}" if body else "") + (f"\nNotes: {notes}" if notes else ""))
    text, trunc = _cap_text("\n\n".join(sections), max_chars)
    return DocumentReadResult(format="pptx", text=text, truncated=trunc, page_count=total)


def _extract_odf(raw_bytes: bytes, *, is_odp: bool, page_start: int | None, page_end: int | None, max_chars: int) -> DocumentReadResult:
    def _inline(el: ET.Element) -> str:
        parts = [el.text] if el.text else []
        for ch in el:
            loc = _xml_local(ch.tag)
            if loc == "s":
                parts.append(" " * min(max(1, int(_xml_attr(ch, "c", "1") or 1)), 16))
            elif loc == "tab":
                parts.append("\t")
            elif loc == "line-break":
                parts.append("\n")
            else:
                parts.append(_inline(ch))
            if ch.tail:
                parts.append(ch.tail)
        return "".join(parts)

    def _blocks(container: ET.Element) -> list[str]:
        out: list[str] = []
        for ch in container:
            loc = _xml_local(ch.tag)
            if loc == "h" and (txt := _inline(ch).strip()):
                out.append(f"{'#' * min(max(1, int(_xml_attr(ch, 'outline-level', '1') or 1)), 6)} {txt}")
            elif loc == "p" and (txt := _inline(ch).strip()):
                out.append(txt)
            elif loc == "list":
                for item in ch:
                    if _xml_local(item.tag) == "list-item":
                        out.extend(f"- {s}" for s in _blocks(item))
            elif loc == "table":
                rows: list[list[str]] = []
                for row_el in ch:
                    if _xml_local(row_el.tag) != "table-row":
                        continue
                    cells: list[str] = []
                    for ce in row_el:
                        if _xml_local(ce.tag) not in ("table-cell", "covered-table-cell"):
                            continue
                        rep = max(1, int(_xml_attr(ce, "number-columns-repeated", "1") or 1))
                        txt = " ".join(_inline(p).strip() for p in ce if _xml_local(p.tag) in ("p", "h")).strip()
                        if txt or rep <= 32:
                            cells.extend([txt] * min(rep, 64))
                        if len(cells) >= 64:
                            break
                    if any(cells):
                        rows.append(cells)
                    if len(rows) >= 200:
                        break
                if md := _md_table(rows):
                    out.append(md)
            elif loc in ("frame", "text-box", "section", "g", "notes"):
                out.extend(_blocks(ch))
        return out

    fmt = "odp" if is_odp else "odt"
    zf, entries = _open_office_zip(raw_bytes, fmt.upper())
    with zf:
        if "content.xml" not in entries:
            raise DocumentReaderError(f"{fmt.upper()} missing content.xml.")
        root = _parse_safe_xml(
            _read_zip_member(zf, entries["content.xml"], max_member=MAX_OFFICE_UNCOMPRESSED_BYTES, budget=[MAX_OFFICE_UNCOMPRESSED_BYTES], label=fmt.upper()),
            "content.xml",
        )
    if is_odp:
        pages = [el for el in root.iter() if _xml_local(el.tag) == "page"]
        if not pages:
            raise DocumentReaderError("ODP contains no slides.")
        total, s_idx = len(pages), (page_start - 1) if page_start else 0
        sections = [
            f"## Slide {idx}" + ("\n" + "\n".join(b) if (b := _blocks(pe)) else "")
            for idx, pe in enumerate(pages[s_idx : (page_end or total)], start=s_idx + 1)
        ]
        text, trunc = _cap_text("\n\n".join(sections), max_chars)
        return DocumentReadResult(format="odp", text=text, truncated=trunc, page_count=total)
    joined = "\n\n".join(_blocks(next((el for el in root.iter() if _xml_local(el.tag) == "text"), root)))
    if page_start is not None or page_end is not None:
        chunks = [joined[i : i + 3000] for i in range(0, max(1, len(joined)), 3000)]
        selected, total = _slice_pages(chunks, page_start, page_end)
        text, trunc = _cap_text("\n".join(selected), max_chars)
        return DocumentReadResult(format="odt", text=text, truncated=trunc, page_count=total)
    text, trunc = _cap_text(joined, max_chars)
    return DocumentReadResult(format="odt", text=text, truncated=trunc, page_count=1)


def _extract_pdf_stdlib(raw_bytes: bytes, page_start: int | None, page_end: int | None) -> str:
    esc = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}

    def _lit(data: bytes, i: int) -> tuple[str, int]:
        out, depth, n = bytearray(), 1, len(data)
        while i < n and depth > 0:
            b = data[i]
            if b == 0x5C and i + 1 < n:
                nxt = data[i + 1]
                if nxt in esc:
                    out.append(esc[nxt])
                    i += 2
                elif nxt in (0x28, 0x29, 0x5C):
                    out.append(nxt)
                    i += 2
                elif nxt in (10, 13):
                    i += 3 if (nxt == 13 and i + 2 < n and data[i + 2] == 10) else 2
                elif 0x30 <= nxt <= 0x37 and (om := re.match(rb"[0-7]{1,3}", data[i + 1 : i + 4])):
                    out.append(int(om.group(0), 8) & 0xFF)
                    i += 1 + len(om.group(0))
                else:
                    out.append(nxt)
                    i += 2
            elif b == 0x28:
                depth += 1
                out.append(b)
                i += 1
            elif b == 0x29:
                depth -= 1
                if depth > 0:
                    out.append(b)
                i += 1
            else:
                out.append(b)
                i += 1
        return out.decode("latin-1", errors="replace"), i

    rem, stream_texts = MAX_PDF_STDLIB_DECOMPRESSED_BYTES, []
    for idx, m in enumerate(_PDF_STREAM_RE.finditer(raw_bytes)):
        if idx >= MAX_PDF_STDLIB_STREAMS or rem <= 0:
            break
        raw = m.group(1)
        data = raw
        if raw[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda", b"\x78\x5e"):
            try:
                data = zlib.decompressobj().decompress(raw, min(rem, 2 * 1024 * 1024))
                rem -= len(data)
            except zlib.error:
                data = raw
        else:
            rem -= min(len(raw), rem)
        if not (b"Tj" in data or b"TJ" in data or b"BT" in data):
            continue
        pieces: list[str] = []
        for blk in (_PDF_BT_ET_RE.findall(data) or [data]):
            i, n, cur = 0, len(blk), []
            while i < n:
                if blk[i] == 0x28:
                    txt, i = _lit(blk, i + 1)
                    if txt:
                        cur.append(txt)
                elif blk[i] == 0x3C and (i + 1 >= n or blk[i + 1] != 0x3C) and (hm := _PDF_HEX_STR_RE.match(blk, i)):
                    hx = re.sub(rb"\s+", b"", hm.group(1))
                    try:
                        rh = bytes.fromhex((hx + (b"0" if len(hx) % 2 else b"")).decode("ascii"))
                        cur.append(rh.decode("utf-16-be" if rh.startswith(b"\xfe\xff") else "latin-1", errors="replace"))
                    except ValueError:
                        pass
                    i = hm.end()
                else:
                    i += 1
            if cur:
                pieces.append("".join(cur))
        if pieces:
            stream_texts.append("\n".join(pieces).strip())
    if page_start is not None or page_end is not None:
        stream_texts, _ = _slice_pages(stream_texts, page_start, page_end)
    return "\n\n".join(t for t in stream_texts if t)


def _extract_pdf(
    raw_bytes: bytes, page_start: int | None, page_end: int | None, max_chars: int, vision_page_reader_fn: VisionPageReaderFn | None,
) -> DocumentReadResult:
    if len(raw_bytes) > MAX_PDF_BYTES:
        raise DocumentSecurityError("PDF exceeds 25 MiB limit.")
    if not raw_bytes.startswith(b"%PDF-"):
        raise DocumentSecurityError("Invalid PDF magic header (expected %PDF-).")
    extracted = ""
    if pdftotext_bin := shutil.which("pdftotext"):
        argv = [pdftotext_bin, "-layout", "-enc", "UTF-8"]
        if page_start is not None:
            argv += ["-f", str(page_start)]
        if page_end is not None:
            argv += ["-l", str(page_end)]
        argv += ["-", "-"]
        try:
            proc = subprocess.run(argv, input=raw_bytes, capture_output=True, timeout=PDF_SUBPROCESS_TIMEOUT_S, shell=False, env=_safe_env())
            if proc.returncode == 0 and proc.stdout:
                extracted = proc.stdout[: HARD_MAX_CHARS * 4].decode("utf-8", errors="replace")
        except (OSError, subprocess.SubprocessError):
            pass
    if len(re.sub(r"\s+", "", extracted)) < PDF_SCANNED_MIN_CHARS:
        fb = _extract_pdf_stdlib(raw_bytes, page_start, page_end)
        if len(re.sub(r"\s+", "", fb)) > len(re.sub(r"\s+", "", extracted)):
            extracted = fb
    if len(re.sub(r"\s+", "", extracted)) >= PDF_SCANNED_MIN_CHARS:
        text, trunc = _cap_text(extracted, max_chars)
        return DocumentReadResult(format="pdf", text=text, truncated=trunc)
    if vision_page_reader_fn is not None and (pdftoppm_bin := shutil.which("pdftoppm")):
        ocr_start = page_start or 1
        ocr_end = min(page_end, ocr_start + MAX_PDF_OCR_PAGES - 1) if page_end else (ocr_start + MAX_PDF_OCR_PAGES - 1)
        tmp_dir = Path(tempfile.mkdtemp(prefix="apk_pdf_"))
        try:
            proc = subprocess.run(
                [pdftoppm_bin, "-png", "-r", "150", "-f", str(ocr_start), "-l", str(ocr_end), "-", str(tmp_dir / "page")],
                input=raw_bytes, capture_output=True, timeout=PDF_SUBPROCESS_TIMEOUT_S, shell=False, env=_safe_env(),
            )
            if proc.returncode == 0:
                pngs = sorted(tmp_dir.glob("page-*.png"), key=lambda p: int(p.stem.rsplit("-", 1)[-1]) if p.stem.rsplit("-", 1)[-1].isdigit() else 0)[:MAX_PDF_OCR_PAGES]
                parts: list[str] = []
                for idx, png in enumerate(pngs, start=ocr_start):
                    suf = png.stem.rsplit("-", 1)[-1]
                    pnum = int(suf) if suf.isdigit() else idx
                    if pt := str(vision_page_reader_fn(png, pnum) or "").strip():
                        parts.append(f"## Page {pnum}\n{pt}")
                if parts:
                    text, trunc = _cap_text("\n\n".join(parts), max_chars)
                    return DocumentReadResult(format="pdf", text=text, truncated=trunc, page_count=len(pngs), ocr_used=True, scanned_pdf=True)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    return DocumentReadResult(
        format="pdf",
        text="[Scanned or image-only PDF: no selectable text was extracted. Configure local Vision/OCR support or inspect the file locally.]",
        scanned_pdf=True, warnings=("scanned_pdf_no_text",),
    )


def _extract_rtf(raw_bytes: bytes, max_chars: int) -> DocumentReadResult:
    if len(raw_bytes) > MAX_RTF_BYTES:
        raise DocumentSecurityError("RTF exceeds 10 MiB limit.")
    text = raw_bytes.decode("latin-1", errors="replace")
    if not text.lstrip().startswith("{\\rtf"):
        raise DocumentSecurityError("Invalid RTF header (expected {\\rtf).")
    stack: list[tuple[int, bool]] = []
    uc_skip, skip_group, ignorable, skip_chars, pos, out = 1, False, False, 0, 0, []
    for m in _RTF_TOKEN_RE.finditer(text):
        if m.start() > pos and not skip_group:
            seg = text[pos : m.start()]
            if skip_chars > 0:
                drop = min(skip_chars, len(seg))
                seg, skip_chars = seg[drop:], skip_chars - drop
            if seg:
                out.append(seg)
        pos = m.end()
        hex_b, word, param, special, brace = m.groups()
        if brace == "{":
            stack.append((uc_skip, skip_group))
            ignorable = False
        elif brace == "}":
            if stack:
                uc_skip, skip_group = stack.pop()
            ignorable = False
        elif special == "*":
            ignorable = True
        elif skip_group:
            continue
        elif word:
            wl = word.lower()
            if ignorable or wl in _RTF_SKIP_DESTS:
                skip_group = True
            elif wl == "uc" and param:
                uc_skip = max(0, min(8, int(param)))
            elif wl == "u" and param:
                code = int(param) + (65536 if int(param) < 0 else 0)
                if 0 <= code <= 0x10FFFF:
                    out.append(chr(code))
                skip_chars = uc_skip
            elif wl in _RTF_WORD_MAP:
                out.append(_RTF_WORD_MAP[wl])
            ignorable = False
        elif hex_b:
            if skip_chars > 0:
                skip_chars -= 1
            else:
                out.append(bytes([int(hex_b, 16)]).decode("cp1252", errors="replace"))
        elif special in ("\\", "{", "}"):
            out.append(special)
        elif special == "~":
            out.append(" ")
        elif special in ("-", "_"):
            out.append("-")
    if pos < len(text) and not skip_group:
        out.append(text[pos:])
    final_text, trunc = _cap_text("".join(out), max_chars)
    return DocumentReadResult(format="rtf", text=final_text, truncated=trunc)


def _extract_eml(raw_bytes: bytes, max_chars: int) -> DocumentReadResult:
    if len(raw_bytes) > MAX_EML_BYTES:
        raise DocumentSecurityError("EML exceeds 15 MiB limit.")
    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    headers = [
        f"{h}: {v}"
        for h in ("Subject", "From", "To", "Date")
        if (raw_v := msg.get(h)) and (v := re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw_v)).strip()[:300])
    ]
    plain, html_p, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = (part.get_content_type() or "application/octet-stream").lower()
        fname = part.get_filename()
        if (part.get_content_disposition() or "").lower() == "attachment" or (fname and ctype not in ("text/plain", "text/html")):
            leaf = re.sub(r"[\x00-\x1f\x7f]+", "", (fname or "unnamed").replace("\\", "/").rsplit("/", 1)[-1])[:120]
            atts.append({"filename": leaf or "unnamed", "content_type": ctype[:80]})
            continue
        try:
            payload = part.get_payload(decode=True)
            decoded = (payload or b"").decode(part.get_content_charset() or "utf-8", errors="replace") if isinstance(payload, bytes) else str(payload or "")
        except Exception:
            continue
        if ctype == "text/plain" and decoded.strip():
            plain.append(decoded.strip())
        elif ctype == "text/html" and decoded.strip():
            html_p.append(html.unescape(_HTML_TAG_RE.sub("", _HTML_BREAK_RE.sub("\n", _HTML_SKIP_RE.sub("", decoded)))).strip())
    sections = ["\n".join(headers)] if headers else []
    if body := "\n\n".join(plain or html_p):
        sections.append(body)
    if atts:
        sections.append("Attachments (not extracted):\n" + "\n".join(f"- {a['filename']} ({a['content_type']})" for a in atts[:50]))
    text, trunc = _cap_text("\n\n".join(sections), max_chars)
    return DocumentReadResult(format="eml", text=text, truncated=trunc, attachments=tuple(atts[:50]))


def _extract_archive(
    raw_bytes: bytes, ext: str, inner_path: str | None, page_start: int | None, page_end: int | None,
    max_chars: int, vision_page_reader_fn: VisionPageReaderFn | None, archive_depth: int,
) -> DocumentReadResult:
    if archive_depth >= 1:
        raise DocumentSecurityError("Nested archives inside archives are blocked (depth=1 limit).")
    if len(raw_bytes) > MAX_ARCHIVE_BYTES:
        raise DocumentSecurityError("Archive exceeds 25 MiB limit.")
    target_inner: str | None = None
    if inner_path is not None:
        target_inner = _validate_archive_entry_path(inner_path)
        if _is_blocked_archive_path(target_inner):
            raise DocumentSecurityError("Requested archive member has a blocked secret or binary extension.")
        if detect_document_extension(target_inner) in NESTED_ARCHIVE_EXTENSIONS:
            raise DocumentSecurityError("Nested archives inside archives are blocked (depth=1 limit).")

    listed: list[dict[str, Any]] = []
    skipped, trunc_entries, fmt_label = 0, False, ("zip" if ext == ".zip" else "tar")

    def _entry_kind(path_s: str) -> str:
        e_ext = detect_document_extension(path_s)
        return "archive_blocked" if e_ext in NESTED_ARCHIVE_EXTENSIONS else ("document" if e_ext in SUPPORTED_DOCUMENT_EXTENSIONS else "text")

    def _finish_manifest() -> DocumentReadResult:
        lines = [f"Archive manifest ({fmt_label}, {len(listed)} readable entries):"] + [f"- {e['path']} ({e['size']} bytes, {e['type']})" for e in listed]
        if skipped:
            lines.append(f"[{skipped} blocked secret/binary entries omitted]")
        if trunc_entries:
            lines.append(f"[listing capped at {MAX_ARCHIVE_ENTRIES} entries]")
        txt, tr = _cap_text("\n".join(lines), max_chars)
        return DocumentReadResult(format=fmt_label, text=txt, truncated=tr, entries=tuple(listed))

    def _finish_inner(member_bytes: bytes, norm: str) -> DocumentReadResult:
        m_ext = detect_document_extension(norm)
        if m_ext in NESTED_ARCHIVE_EXTENSIONS:
            raise DocumentSecurityError("Nested archives inside archives are blocked (depth=1 limit).")
        if m_ext in SUPPORTED_DOCUMENT_EXTENSIONS:
            return _dispatch_document_bytes(
                member_bytes, norm, inner_path=None, page_start=page_start, page_end=page_end,
                max_chars=max_chars, vision_page_reader_fn=vision_page_reader_fn, archive_depth=1,
            )
        if b"\x00" in member_bytes[:4096]:
            raise DocumentSecurityError("Archive member appears to be binary and cannot be read as text.")
        try:
            decoded = member_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise DocumentReaderError("Archive text member is not valid UTF-8.") from exc
        txt, tr = _cap_text(decoded, max_chars)
        return DocumentReadResult(format="text", text=txt, truncated=tr)

    if ext == ".zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
        except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, OSError) as exc:
            raise DocumentReaderError("Invalid ZIP archive.") from exc
        with zf:
            by_path: dict[str, zipfile.ZipInfo] = {}
            for norm, info in _validate_zip_entries(
                zf, max_entries=MAX_ARCHIVE_INSPECT_ENTRIES, max_uncompressed=MAX_ARCHIVE_TAR_DECOMPRESSED_BYTES,
                max_member_bytes=MAX_ARCHIVE_MEMBER_BYTES, label="ZIP archive", check_total=False,
            ):
                if _is_blocked_archive_path(norm):
                    skipped += 1
                    continue
                by_path[norm] = info
                if len(listed) < MAX_ARCHIVE_ENTRIES:
                    listed.append({"path": norm, "size": info.file_size, "type": _entry_kind(norm)})
                else:
                    trunc_entries = True
            if target_inner is None:
                return _finish_manifest()
            if target_inner not in by_path:
                raise DocumentReaderError(f"Archive entry not found: {target_inner!r}.")
            return _finish_inner(_read_zip_member(zf, by_path[target_inner], max_member=MAX_ARCHIVE_MEMBER_BYTES, budget=[MAX_ARCHIVE_MEMBER_BYTES], label="ZIP member"), target_inner)

    tar_bytes = raw_bytes
    if ext in (".tar.gz", ".tgz"):
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            tar_bytes = decomp.decompress(raw_bytes, MAX_ARCHIVE_TAR_DECOMPRESSED_BYTES + 1)
            if len(tar_bytes) > MAX_ARCHIVE_TAR_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                raise DocumentSecurityError("Compressed tar archive exceeds decompressed byte cap.")
            _check_ratio(len(tar_bytes), len(raw_bytes), "TAR.GZ archive")
        except DocumentSecurityError:
            raise
        except zlib.error as exc:
            raise DocumentReaderError("Invalid gzip-compressed tar archive.") from exc
    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except (tarfile.TarError, OSError) as exc:
        raise DocumentReaderError("Invalid TAR archive.") from exc
    with tf:
        members = tf.getmembers()
        if len(members) > MAX_ARCHIVE_INSPECT_ENTRIES:
            raise DocumentSecurityError(f"TAR archive exceeds maximum entry count ({MAX_ARCHIVE_INSPECT_ENTRIES}).")
        by_tar: dict[str, tarfile.TarInfo] = {}
        for m in members:
            if m.issym() or m.islnk() or m.isdev() or m.ischr() or m.isblk() or m.isfifo():
                raise DocumentSecurityError("TAR archive contains a symlink, hardlink, or device entry.")
            norm = _validate_archive_entry_path(m.name, allow_root_dot=m.isdir())
            if m.isdir() or not norm:
                continue
            if not m.isfile():
                raise DocumentSecurityError("TAR archive contains a non-regular entry.")
            if m.size < 0 or m.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise DocumentSecurityError("TAR archive member exceeds 10 MiB limit.")
            if _is_blocked_archive_path(norm):
                skipped += 1
                continue
            by_tar[norm] = m
            if len(listed) < MAX_ARCHIVE_ENTRIES:
                listed.append({"path": norm, "size": m.size, "type": _entry_kind(norm)})
            else:
                trunc_entries = True
        if target_inner is None:
            return _finish_manifest()
        if target_inner not in by_tar:
            raise DocumentReaderError(f"Archive entry not found: {target_inner!r}.")
        fh = tf.extractfile(by_tar[target_inner])
        if fh is None:
            raise DocumentReaderError("Unable to extract TAR member in memory.")
        with fh:
            data = fh.read(MAX_ARCHIVE_MEMBER_BYTES + 1)
        if len(data) > MAX_ARCHIVE_MEMBER_BYTES:
            raise DocumentSecurityError("TAR member exceeded 10 MiB limit.")
        return _finish_inner(data, target_inner)


def _dispatch_document_bytes(
    raw_bytes: bytes, filename: str, *, inner_path: str | None, page_start: int | None, page_end: int | None,
    max_chars: int, vision_page_reader_fn: VisionPageReaderFn | None, archive_depth: int,
) -> DocumentReadResult:
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ContractValidationError("max_chars must be a positive integer.")
    for label, val in (("page_start", page_start), ("page_end", page_end)):
        if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 1):
            raise ContractValidationError(f"{label} must be a positive 1-indexed integer.")
    if page_start is not None and page_end is not None and page_start > page_end:
        raise ContractValidationError("page_start must be <= page_end.")
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        raise DocumentReaderError("Document bytes must be non-empty.")
    data, ext, eff_max = bytes(raw_bytes), detect_document_extension(filename), min(max_chars, HARD_MAX_CHARS)
    if inner_path is not None and ext not in ARCHIVE_EXTENSIONS:
        raise ContractValidationError("inner_path is only supported for archive files (.zip, .tar, .tar.gz, .tgz).")
    if ext == ".docx":
        return _extract_docx(data, page_start, page_end, eff_max)
    if ext == ".pptx":
        return _extract_pptx(data, page_start, page_end, eff_max)
    if ext in (".odt", ".odp"):
        return _extract_odf(data, is_odp=(ext == ".odp"), page_start=page_start, page_end=page_end, max_chars=eff_max)
    if ext == ".pdf":
        return _extract_pdf(data, page_start, page_end, eff_max, vision_page_reader_fn)
    if ext == ".rtf":
        return _extract_rtf(data, eff_max)
    if ext == ".eml":
        return _extract_eml(data, eff_max)
    if ext in ARCHIVE_EXTENSIONS:
        return _extract_archive(data, ext, inner_path, page_start, page_end, eff_max, vision_page_reader_fn, archive_depth)
    raise ContractValidationError(f"Unsupported document extension {ext!r}.")


def read_document_bytes(
    raw_bytes: bytes, filename: str, *, inner_path: str | None = None, page_start: int | None = None,
    page_end: int | None = None, max_chars: int = DEFAULT_MAX_CHARS, vision_page_reader_fn: VisionPageReaderFn | None = None,
) -> DocumentReadResult:
    """Extract text (or an archive manifest) from in-memory document bytes."""
    return _dispatch_document_bytes(
        raw_bytes, filename, inner_path=inner_path, page_start=page_start, page_end=page_end,
        max_chars=max_chars, vision_page_reader_fn=vision_page_reader_fn, archive_depth=0,
    )


def read_document_file(
    path: Path | str, *, inner_path: str | None = None, page_start: int | None = None,
    page_end: int | None = None, max_chars: int = DEFAULT_MAX_CHARS, vision_page_reader_fn: VisionPageReaderFn | None = None,
) -> DocumentReadResult:
    """Read a regular non-symlink document file with strict size and security guards."""
    target = Path(path)
    ext = detect_document_extension(target.name)
    if ext not in SUPPORTED_DOCUMENT_EXTENSIONS:
        raise ContractValidationError(f"Unsupported document extension {ext!r}.")
    raw = read_file_bytes_nofollow(target, max_bytes=_EXT_SIZE_CAPS.get(ext, MAX_ARCHIVE_MEMBER_BYTES), label=f"{ext} document")
    return read_document_bytes(
        raw, target.name, inner_path=inner_path, page_start=page_start, page_end=page_end,
        max_chars=max_chars, vision_page_reader_fn=vision_page_reader_fn,
    )
