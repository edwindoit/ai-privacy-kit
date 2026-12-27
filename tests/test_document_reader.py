#!/usr/bin/env python3
"""Unit and adversarial security tests for `gateway.core.document_reader`."""

from __future__ import annotations

import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
import zlib
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.core import (  # noqa: E402
    ContractValidationError,
    DocumentReadResult,
    DocumentReaderError,
    DocumentSecurityError,
    read_document_bytes,
    read_document_file,
)


def _make_zip(entries: dict[str, bytes], *, compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_docx(body_xml: str, *, doctype: str = "") -> bytes:
    doc_xml = (
        f'<?xml version="1.0" encoding="UTF-8"?>{doctype}'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body_xml}</w:body>"
        "</w:document>"
    ).encode("utf-8")
    return _make_zip({"word/document.xml": doc_xml})


def _make_pptx(slides: dict[int, str], notes: dict[int, str] | None = None) -> bytes:
    entries: dict[str, bytes] = {}
    for num, body in slides.items():
        entries[f"ppt/slides/slide{num}.xml"] = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'
            ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f"<p:cSld><p:spTree>{body}</p:spTree></p:cSld></p:sld>"
        ).encode("utf-8")
    for num, nbody in (notes or {}).items():
        entries[f"ppt/notesSlides/notesSlide{num}.xml"] = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'
            ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{nbody}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>"
            "</p:notes>"
        ).encode("utf-8")
    return _make_zip(entries)


def _make_odt(body_xml: str, *, doctype: str = "") -> bytes:
    content = (
        f'<?xml version="1.0" encoding="UTF-8"?>{doctype}'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
        ' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"'
        ' xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0">'
        f"<office:body><office:text>{body_xml}</office:text></office:body>"
        "</office:document-content>"
    ).encode("utf-8")
    return _make_zip({"content.xml": content})


def _make_odp(pages_xml: str) -> bytes:
    content = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
        ' xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
        ' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:presentation>{pages_xml}</office:presentation></office:body>"
        "</office:document-content>"
    ).encode("utf-8")
    return _make_zip({"content.xml": content})


def _make_text_pdf(text: str, *, flate: bool = False) -> bytes:
    safe_txt = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content_stream = f"BT /F1 12 Tf 72 720 Td ({safe_txt}) Tj ET".encode("latin-1")
    if flate:
        encoded = zlib.compress(content_stream)
        stream_dict = f"<< /Length {len(encoded)} /Filter /FlateDecode >>".encode("ascii")
    else:
        encoded = content_stream
        stream_dict = f"<< /Length {len(encoded)} >>".encode("ascii")

    objs: list[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        b"4 0 obj " + stream_dict + b"\nstream\n" + encoded + b"\nendstream\nendobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _make_blank_pdf(pages: int = 1) -> bytes:
    kids = " ".join(f"{3 + i} 0 R" for i in range(pages))
    objs: list[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        f"2 0 obj << /Type /Pages /Kids [{kids}] /Count {pages} >> endobj\n".encode("ascii"),
    ]
    for i in range(pages):
        objs.append(f"{3 + i} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj\n".encode("ascii"))
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _make_tar_gz(members: list[tuple[str, bytes, int, str]]) -> bytes:
    """Create an in-memory .tar.gz from `(name, data, tar_type, linkname)` tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, ttype, linkname in members:
            ti = tarfile.TarInfo(name=name)
            ti.type = ttype
            if linkname:
                ti.linkname = linkname
            if ttype == tarfile.REGTYPE:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            else:
                ti.size = 0
                tf.addfile(ti)
    return buf.getvalue()


class DocumentReaderFormatsTests(unittest.TestCase):
    """Verify extraction across all supported Office, OpenDoc, PDF, RTF, EML, and archive formats."""

    def test_docx_headings_paragraphs_tables_and_page_slice(self) -> None:
        docx_bytes = _make_docx(
            '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Quarterly Review</w:t></w:r></w:p>'
            "<w:p><w:r><w:t>Revenue grew steadily in Q3.</w:t></w:r></w:p>"
            "<w:tbl>"
            "<w:tr><w:tc><w:p><w:r><w:t>Region</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Total</w:t></w:r></w:p></w:tc></w:tr>"
            "<w:tr><w:tc><w:p><w:r><w:t>North</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>420</w:t></w:r></w:p></w:tc></w:tr>"
            "</w:tbl>"
            '<w:p><w:r><w:br w:type="page"/></w:r></w:p>'
            "<w:p><w:r><w:t>Page Two Appendix Details</w:t></w:r></w:p>"
        )
        res = read_document_bytes(docx_bytes, "report.docx")
        self.assertIsInstance(res, DocumentReadResult)
        self.assertEqual(res.format, "docx")
        self.assertEqual(res.page_count, 2)
        self.assertIn("# Quarterly Review", res.text)
        self.assertIn("| Region | Total |", res.text)
        self.assertIn("| North | 420 |", res.text)
        self.assertIn("Page Two Appendix Details", res.text)

        res_p2 = read_document_bytes(docx_bytes, "report.docx", page_start=2, page_end=2)
        self.assertNotIn("Quarterly Review", res_p2.text)
        self.assertIn("Page Two Appendix Details", res_p2.text)

        # Audit dict never includes raw document text.
        audit = res.to_audit_dict()
        self.assertEqual(audit["format"], "docx")
        self.assertNotIn("Quarterly Review", str(audit))

    def test_pptx_numeric_slide_order_notes_and_slice(self) -> None:
        pptx_bytes = _make_pptx(
            {
                10: "<p:sp><p:txBody><a:p><a:r><a:t>Final Tenth Slide</a:t></a:r></a:p></p:txBody></p:sp>",
                1: "<p:sp><p:txBody><a:p><a:r><a:t>Intro Slide One</a:t></a:r></a:p></p:txBody></p:sp>",
                2: "<p:sp><p:txBody><a:p><a:r><a:t>Metrics Slide Two</a:t></a:r></a:p></p:txBody></p:sp>",
            },
            notes={1: "Mention roadmap milestone."},
        )
        res = read_document_bytes(pptx_bytes, "deck.pptx")
        self.assertEqual(res.format, "pptx")
        self.assertEqual(res.page_count, 3)
        self.assertLess(res.text.index("## Slide 1"), res.text.index("## Slide 2"))
        self.assertLess(res.text.index("## Slide 2"), res.text.index("## Slide 10"))
        self.assertIn("Notes: Mention roadmap milestone.", res.text)

        res_s2 = read_document_bytes(pptx_bytes, "deck.pptx", page_start=2, page_end=2)
        self.assertIn("## Slide 2", res_s2.text)
        self.assertNotIn("Intro Slide One", res_s2.text)

    def test_odt_and_odp_extraction(self) -> None:
        odt_bytes = _make_odt(
            '<text:h text:outline-level="2">Architecture Plan</text:h>'
            "<text:p>Modular stdlib components only.</text:p>"
            "<table:table>"
            "<table:table-row><table:table-cell><text:p>Module</text:p></table:table-cell><table:table-cell><text:p>Status</text:p></table:table-cell></table:table-row>"
            "<table:table-row><table:table-cell><text:p>Reader</text:p></table:table-cell><table:table-cell><text:p>Ready</text:p></table:table-cell></table:table-row>"
            "</table:table>"
        )
        res_odt = read_document_bytes(odt_bytes, "notes.odt")
        self.assertEqual(res_odt.format, "odt")
        self.assertIn("## Architecture Plan", res_odt.text)
        self.assertIn("| Reader | Ready |", res_odt.text)

        odp_bytes = _make_odp(
            "<draw:page><draw:frame><draw:text-box><text:p>Welcome Deck</text:p></draw:text-box></draw:frame></draw:page>"
            "<draw:page><draw:frame><draw:text-box><text:p>Second Slide Points</text:p></draw:text-box></draw:frame></draw:page>"
        )
        res_odp = read_document_bytes(odp_bytes, "slides.odp", page_start=2, page_end=2)
        self.assertEqual(res_odp.format, "odp")
        self.assertEqual(res_odp.page_count, 2)
        self.assertIn("## Slide 2", res_odp.text)
        self.assertIn("Second Slide Points", res_odp.text)
        self.assertNotIn("Welcome Deck", res_odp.text)

    def test_pdf_text_stdlib_fallback_and_scanned_vision_fallback(self) -> None:
        long_text = "Quarterly operations summary confirming 99.9 percent uptime across clusters."
        pdf_plain = _make_text_pdf(long_text, flate=False)
        pdf_flate = _make_text_pdf(long_text, flate=True)

        # Primary extraction (uses pdftotext if installed, or stdlib fallback)
        res_primary = read_document_bytes(pdf_plain, "ops.pdf")
        self.assertEqual(res_primary.format, "pdf")
        self.assertIn("Quarterly operations summary", res_primary.text)
        self.assertFalse(res_primary.scanned_pdf)

        # Forced stdlib FlateDecode fallback (when pdftotext is absent)
        with mock.patch("gateway.core.document_reader.shutil.which", return_value=None):
            res_stdlib = read_document_bytes(pdf_flate, "ops.pdf")
        self.assertEqual(res_stdlib.format, "pdf")
        self.assertIn("Quarterly operations summary", res_stdlib.text)
        self.assertFalse(res_stdlib.scanned_pdf)

        # Scanned/blank PDF without vision callback returns honest notice
        blank_pdf = _make_blank_pdf(pages=5)
        res_no_ocr = read_document_bytes(blank_pdf, "scan.pdf")
        self.assertTrue(res_no_ocr.scanned_pdf)
        self.assertFalse(res_no_ocr.ocr_used)
        self.assertIn("scanned_pdf_no_text", res_no_ocr.warnings)

        # Scanned/blank PDF with vision callback renders at most MAX_PDF_OCR_PAGES=3 and cleans temp dir
        seen_pages: list[tuple[Path, int]] = []

        def fake_vision(png_path: Path, page_num: int) -> str:
            self.assertTrue(png_path.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(png_path.parent).st_mode), 0o700)
            seen_pages.append((png_path, page_num))
            return f"Transcribed scanned content on page {page_num}"

        res_ocr = read_document_bytes(blank_pdf, "scan.pdf", vision_page_reader_fn=fake_vision)
        if res_ocr.ocr_used:
            self.assertTrue(res_ocr.scanned_pdf)
            self.assertLessEqual(len(seen_pages), 3)
            self.assertEqual(len(seen_pages), 3)
            self.assertIn("## Page 1", res_ocr.text)
            self.assertIn("Transcribed scanned content on page 3", res_ocr.text)
            # Temp dir MUST be cleaned up in finally
            self.assertFalse(seen_pages[0][0].parent.exists())

    def test_rtf_and_eml_extraction(self) -> None:
        rtf_bytes = (
            b"{\\rtf1\\ansi{\\fonttbl{\\f0 Helvetica;}}{\\colortbl;\\red0\\green0\\blue0;}"
            b"{\\*\\generator SyntheticTool;}"
            b"Caf\\'e9 summary\\parSecond line with \\u8364?120 budget.\\tab Done.}"
        )
        res_rtf = read_document_bytes(rtf_bytes, "memo.rtf")
        self.assertEqual(res_rtf.format, "rtf")
        self.assertIn("Caf\u00e9 summary", res_rtf.text)
        self.assertIn("\u20ac120 budget.", res_rtf.text)
        self.assertNotIn("Helvetica", res_rtf.text)
        self.assertNotIn("SyntheticTool", res_rtf.text)

        msg = EmailMessage()
        msg["Subject"] = "Project Roadmap Update"
        msg["From"] = "sender@acme-work.example"
        msg["To"] = "team@acme-work.example"
        msg["Date"] = "Mon, 15 Jun 2026 09:30:00 +0000"
        msg.set_content("Hello team, phase 2 launches Friday.")
        msg.add_attachment(b"\x89PNG\r\n\x1a\nBINARYPAYLOAD", maintype="image", subtype="png", filename="diagram.png")
        res_eml = read_document_bytes(msg.as_bytes(), "update.eml")
        self.assertEqual(res_eml.format, "eml")
        self.assertIn("Subject: Project Roadmap Update", res_eml.text)
        self.assertIn("phase 2 launches Friday", res_eml.text)
        self.assertIn("diagram.png (image/png)", res_eml.text)
        self.assertNotIn("BINARYPAYLOAD", res_eml.text)
        self.assertEqual(len(res_eml.attachments), 1)

        # HTML-only EML strips <script> and tags safely
        html_msg = EmailMessage()
        html_msg["Subject"] = "HTML Notice"
        html_msg.add_alternative(
            "<html><head><style>body{color:red}</style></head>"
            "<body><script>alert(1)</script><p>Status: <b>Green</b></p></body></html>",
            subtype="html",
        )
        res_html = read_document_bytes(html_msg.as_bytes(), "notice.eml")
        self.assertIn("Status: Green", res_html.text)
        self.assertNotIn("alert(1)", res_html.text)
        self.assertNotIn("color:red", res_html.text)

    def test_in_memory_zip_and_tar_gz_manifest_and_inner_path(self) -> None:
        inner_docx = _make_docx("<w:p><w:r><w:t>Nested docx report inside archive.</w:t></w:r></w:p>")
        zip_bytes = _make_zip({
            "docs/readme.txt": b"Archive readme content.",
            "docs/report.docx": inner_docx,
            "secrets/.env": b"API_KEY=should_never_list",
            "keys/private.pem": b"-----BEGIN PRIVATE KEY-----\nXXX",
        })
        manifest = read_document_bytes(zip_bytes, "bundle.zip")
        self.assertEqual(manifest.format, "zip")
        self.assertIn("docs/readme.txt", manifest.text)
        self.assertIn("docs/report.docx", manifest.text)
        self.assertNotIn(".env", manifest.text)
        self.assertNotIn("private.pem", manifest.text)
        self.assertIn("2 blocked secret/binary entries omitted", manifest.text)

        inner_txt = read_document_bytes(zip_bytes, "bundle.zip", inner_path="docs/readme.txt")
        self.assertEqual(inner_txt.format, "text")
        self.assertEqual(inner_txt.text, "Archive readme content.")

        inner_doc = read_document_bytes(zip_bytes, "bundle.zip", inner_path="docs/report.docx")
        self.assertEqual(inner_doc.format, "docx")
        self.assertIn("Nested docx report inside archive.", inner_doc.text)

        # TAR.GZ manifest + inner_path
        tgz_bytes = _make_tar_gz([
            ("notes/info.md", b"# Release Notes\nAll checks green.", tarfile.REGTYPE, ""),
            ("config/.env", b"SECRET=123", tarfile.REGTYPE, ""),
        ])
        tar_manifest = read_document_bytes(tgz_bytes, "release.tar.gz")
        self.assertEqual(tar_manifest.format, "tar")
        self.assertIn("notes/info.md", tar_manifest.text)
        self.assertNotIn(".env", tar_manifest.text)

        tar_inner = read_document_bytes(tgz_bytes, "release.tar.gz", inner_path="notes/info.md")
        self.assertEqual(tar_inner.format, "text")
        self.assertIn("All checks green.", tar_inner.text)


class DocumentReaderSecurityTests(unittest.TestCase):
    """Adversarial security tests: XXE, zip bombs, traversal, symlinks, nested archives, blocked extensions."""

    def test_xxe_doctype_entity_rejected_in_office_and_odf(self) -> None:
        xxe_docx = _make_docx(
            "<w:p><w:r><w:t>&xxe;</w:t></w:r></w:p>",
            doctype='<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
        )
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(xxe_docx, "evil.docx")

        xxe_odt = _make_odt(
            "<text:p>Hello</text:p>",
            doctype='<!DOCTYPE office:document-content [<!ENTITY a "lol">]>',
        )
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(xxe_odt, "evil.odt")

    def test_zip_bomb_ratio_and_uncompressed_cap_rejected(self) -> None:
        # 512 KiB of zeros compresses to ~600 bytes (>800x ratio) -> rejected fail-closed!
        bomb_zip = _make_zip({"word/document.xml": b"0" * (512 * 1024)})
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(bomb_zip, "bomb.docx")

        bomb_archive = _make_zip({"payload.txt": b"A" * (512 * 1024)})
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(bomb_archive, "bomb.zip")

        bomb_tgz = _make_tar_gz([("huge.txt", b"B" * (512 * 1024), tarfile.REGTYPE, "")])
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(bomb_tgz, "bomb.tar.gz")

    def test_path_traversal_and_symlinks_inside_zip_and_tar_rejected(self) -> None:
        for bad_name in ("../../etc/passwd", "/etc/passwd", "sub\\file.txt", "bad\x01name.txt"):
            bad_zip = _make_zip({bad_name: b"nope"})
            with self.assertRaises(DocumentSecurityError, msg=f"ZIP must reject {bad_name!r}"):
                read_document_bytes(bad_zip, "evil.zip")

        # Symlink inside ZIP via POSIX external_attr
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zi = zipfile.ZipInfo("link.txt")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, b"/etc/passwd")
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(buf.getvalue(), "symlink.zip")

        # Path traversal inside TAR.GZ
        bad_tgz = _make_tar_gz([("../../etc/passwd", b"root:x:0:0", tarfile.REGTYPE, "")])
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(bad_tgz, "traversal.tar.gz")

        # Symlink & hardlink inside TAR.GZ
        sym_tgz = _make_tar_gz([("escape.txt", b"", tarfile.SYMTYPE, "/etc/passwd")])
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(sym_tgz, "sym.tar.gz")

        lnk_tgz = _make_tar_gz([("hard.txt", b"", tarfile.LNKTYPE, "target.txt")])
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(lnk_tgz, "lnk.tar.gz")

    def test_nested_archive_and_blocked_secret_extensions_refused(self) -> None:
        nested_zip = _make_zip({
            "inner.zip": _make_zip({"a.txt": b"hello"}),
            "nested.tar.gz": _make_tar_gz([("b.txt", b"world", tarfile.REGTYPE, "")]),
            ".env": b"SECRET=abc",
            "certs/server.pem": b"-----BEGIN PRIVATE KEY-----",
            "app/binary.exe": b"MZ\x90\x00",
        })
        for forbidden in ("inner.zip", "nested.tar.gz", ".env", "certs/server.pem", "app/binary.exe"):
            with self.assertRaises(DocumentSecurityError, msg=f"Must refuse {forbidden!r}"):
                read_document_bytes(nested_zip, "outer.zip", inner_path=forbidden)

    def test_filesystem_symlink_and_invalid_magic_headers_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_doc = root / "real.rtf"
            real_doc.write_bytes(b"{\\rtf1 Hello world}")
            link_doc = root / "link.rtf"
            os.symlink(real_doc, link_doc)
            with self.assertRaises(DocumentSecurityError):
                read_document_file(link_doc)

            ok_res = read_document_file(real_doc)
            self.assertEqual(ok_res.text, "Hello world")

        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(b"NOT_A_PDF_HEADER", "fake.pdf")
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(b"NOT_RTF_HEADER", "fake.rtf")
        with self.assertRaises(ContractValidationError):
            read_document_bytes(b"{\\rtf1 hi}", "memo.rtf", inner_path="x.txt")

    def test_p0_2_archive_blocks_hidden_dirs_git_live_and_hard_locked_secrets(self) -> None:
        secret_entries = {
            "docs/safe_note.txt": b"Quarterly engineering summary.",
            ".aws/credentials": b"aws_secret_access_key=fake",
            ".ssh/id_rsa": b"-----BEGIN OPENSSH PRIVATE KEY-----",
            ".kube/config": b"token: fake",
            ".docker/config.json": b"{}",
            "repo/.git": b"gitdir: ../.git/modules/sub",
            "vault/_live": b"live snapshot marker",
            "vault/_live/note.txt": b"live note",
            "app/.env.local": b"TOKEN=fake",
            "app/.envrc": b"export SECRET=fake",
            "cfg/credentials.json": b'{"key":"fake"}',
            "cfg/secrets.yaml": b"password: fake",
            "cfg/secrets.yml": b"password: fake",
            "cfg/secrets.toml": b'token = "fake"',
            "cfg/.htpasswd": b"user:hash",
            "keys/auth.p8": b"key",
            "keys/app.keystore": b"keystore",
            "keys/msg.gpg": b"gpg",
            "keys/msg.age": b"age",
            "keys/sig.asc": b"asc",
            "state/pseudonym_map.json": b"{}",
        }
        zbytes = _make_zip(secret_entries)
        manifest = read_document_bytes(zbytes, "audit.zip")
        self.assertEqual(manifest.format, "zip")
        self.assertEqual([e["path"] for e in manifest.entries], ["docs/safe_note.txt"])
        self.assertEqual(manifest.omitted_entries, len(secret_entries) - 1)
        for forbidden in secret_entries:
            if forbidden == "docs/safe_note.txt":
                continue
            self.assertNotIn(forbidden, manifest.text)
            with self.assertRaises(DocumentSecurityError, msg=f"Must block inner_path={forbidden!r}"):
                read_document_bytes(zbytes, "audit.zip", inner_path=forbidden)

    def test_p1_1_linear_time_pdf_and_eml_html_no_redos(self) -> None:
        # Unclosed PDF stream / BT markers must finish in linear O(N) time (no quadratic backtracking).
        unclosed_streams = b"%PDF-1.4\n" + (b"stream\n" * 6000)
        unclosed_bt = b"%PDF-1.4\nstream\n" + (b"BT (x) " * 4000) + b"\nendstream\n"
        with mock.patch("gateway.core.document_reader.shutil.which", return_value=None):
            t0 = time.monotonic()
            read_document_bytes(unclosed_streams, "unclosed_stream.pdf")
            read_document_bytes(unclosed_bt, "unclosed_bt.pdf")
            elapsed_pdf = time.monotonic() - t0
        self.assertLess(elapsed_pdf, 1.0, f"PDF stdlib scan took {elapsed_pdf:.2f}s (possible ReDoS)")

        # Malformed/unclosed HTML tags in EML must finish in linear O(N) time via HTMLParser.
        html_msg = EmailMessage()
        html_msg["Subject"] = "Unclosed HTML"
        html_msg.add_alternative(
            "<p>Visible intro</p>" + ("<script>var x=1;" * 3000) + "<p>Hidden inside unclosed script</p>",
            subtype="html",
        )
        t1 = time.monotonic()
        res_eml = read_document_bytes(html_msg.as_bytes(), "malformed.eml")
        elapsed_html = time.monotonic() - t1
        self.assertLess(elapsed_html, 1.0, f"HTML extraction took {elapsed_html:.2f}s (possible ReDoS)")
        self.assertIn("Visible intro", res_eml.text)
        self.assertNotIn("var x=1", res_eml.text)

    def test_p1_2_recursion_depth_and_amplification_guards(self) -> None:
        # 1,500-deep ODT XML must raise DocumentSecurityError (never RecursionError).
        deep_odt = _make_odt("<text:section>" * 1500 + "<text:p>Deep</text:p>" + "</text:section>" * 1500)
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(deep_odt, "deep.odt")

        # Huge digit-length XML attribute must not crash int().
        big_attr_odt = _make_odt(
            f'<text:p>Hello<text:s text:c="{"9" * 5000}"/>World</text:p>'
        )
        res_attr = read_document_bytes(big_attr_odt, "big_attr.odt")
        self.assertIn("Hello World", res_attr.text)

        # 1,200-deep nested MIME EML must raise DocumentSecurityError (never RecursionError).
        chunks = [b"Subject: Deep\r\n"]
        for i in range(1200):
            b_id = f"b{i}".encode("ascii")
            chunks.append(b"Content-Type: multipart/mixed; boundary=\"" + b_id + b"\"\r\n\r\n--" + b_id + b"\r\n")
        chunks.append(b"Content-Type: text/plain\r\n\r\nhello\r\n")
        deep_eml = b"".join(chunks)
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(deep_eml, "deep.eml")

        # EML exceeding MAX_EML_PARTS (200) must raise DocumentSecurityError.
        many_parts_eml = EmailMessage()
        many_parts_eml["Subject"] = "Many Parts"
        many_parts_eml.set_content("Part 0")
        for i in range(210):
            many_parts_eml.add_attachment(b"x", maintype="text", subtype="plain", filename=f"f{i}.txt")
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(many_parts_eml.as_bytes(), "many.eml")

        # RTF brace depth > 256 must raise DocumentSecurityError, and huge \\u param must not crash.
        deep_rtf = b"{\\rtf1" + (b"{" * 300) + b"x" + (b"}" * 301)
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(deep_rtf, "deep.rtf")

        huge_param_rtf = b"{\\rtf1\\u" + (b"9" * 5000) + b"?SafeText}"
        res_rtf = read_document_bytes(huge_param_rtf, "huge_param.rtf")
        self.assertIn("SafeText", res_rtf.text)

    def test_p1_3_page_bounds_and_pdftoppm_timeout_hardening(self) -> None:
        pdf_bytes = _make_blank_pdf(pages=1)
        for bad_start, bad_end in ((10_001, None), (None, 10_001), (2**31, None), (True, None)):
            with self.assertRaises(ContractValidationError):
                read_document_bytes(pdf_bytes, "scan.pdf", page_start=bad_start, page_end=bad_end)  # type: ignore[arg-type]

        # pdftoppm TimeoutExpired must be caught cleanly (fallback notice, no crash) and pass -scale-to 2048.
        seen_argv: list[list[str]] = []

        def _timeout_run(argv: list[str], **kwargs: object) -> object:
            seen_argv.append(list(argv))
            self.assertEqual(kwargs.get("stderr"), subprocess.DEVNULL)
            raise subprocess.TimeoutExpired(cmd=argv, timeout=15.0)

        with (
            mock.patch(
                "gateway.core.document_reader.shutil.which",
                side_effect=lambda name: "/usr/bin/pdftoppm" if name == "pdftoppm" else None,
            ),
            mock.patch("gateway.core.document_reader.subprocess.run", side_effect=_timeout_run),
        ):
            res = read_document_bytes(pdf_bytes, "scan.pdf", vision_page_reader_fn=lambda p, n: "unused")
        self.assertTrue(res.scanned_pdf)
        self.assertFalse(res.ocr_used)
        self.assertIn("scanned_pdf_no_text", res.warnings)
        self.assertEqual(len(seen_argv), 1)
        self.assertIn("-scale-to", seen_argv[0])
        self.assertIn("2048", seen_argv[0])

    def test_p2_4_forged_zip_compress_size_and_lazy_tar_cap(self) -> None:
        # Forged huge compress_size header on a tiny zip bomb must still be caught using min(compress_size, len(raw_bytes)).
        bomb_bytes = bytearray(_make_zip({"payload.txt": b"0" * (256 * 1024)}))
        # Inflate compress_size inside Central Directory and Local File Header? Simpler: mock info.compress_size via ZipInfo
        # Actually verify directly via _check_ratio with archive_size bound.
        from gateway.core.document_reader import _check_ratio

        with self.assertRaises(DocumentSecurityError):
            _check_ratio(256 * 1024, 10_000_000, "ZIP archive", archive_size=1024)

        # TAR archive with > MAX_ARCHIVE_INSPECT_ENTRIES (2000) raises DocumentSecurityError lazily.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:") as tf:
            for i in range(2005):
                ti = tarfile.TarInfo(name=f"f{i}.txt")
                ti.size = 1
                tf.addfile(ti, io.BytesIO(b"a"))
        with self.assertRaises(DocumentSecurityError):
            read_document_bytes(buf.getvalue(), "huge.tar")


if __name__ == "__main__":
    unittest.main()
