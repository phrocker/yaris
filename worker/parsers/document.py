"""Word and PowerPoint extraction (.docx, .pptx).

Both formats are zip archives of XML, so they carry the same risks as a
workbook: decompression bombs, entity expansion, and documents that declare far
more content than they contain. The caps below bound the output; the child's
RLIMIT_AS and RLIMIT_CPU bound the work.

Legacy binary .doc and .ppt are not supported. They need a different parser
entirely, and adding one widens the attack surface inside the quarantine for
formats most users no longer produce.
"""

from __future__ import annotations

import io
import os
import zipfile

MAX_BLOCKS = int(os.environ.get("YARIS_DOC_MAX_BLOCKS", "20000"))
CHAR_CAP = int(os.environ.get("YARIS_DOC_CHAR_CAP", "1000000"))


def _detect(data: bytes) -> str:
    """Tell docx from pptx by what the archive contains, not by extension.

    A truncated or crafted archive raises BadZipFile from the stdlib. Convert
    it so every rejection from this module is the same ValueError, rather than
    leaking the implementation's exception type through the worker's response.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
    except zipfile.BadZipFile as exc:
        raise ValueError("not a readable archive") from exc
    if "word/document.xml" in names:
        return "docx"
    if any(n.startswith("ppt/slides/slide") for n in names):
        return "pptx"
    raise ValueError("not a recognized document")


def _parse_docx(data: bytes) -> tuple[list[str], list[dict], bool]:
    import docx

    truncated = False
    blocks: list[str] = []
    tables: list[dict] = []

    document = docx.Document(io.BytesIO(data))

    for paragraph in document.paragraphs:
        if len(blocks) >= MAX_BLOCKS:
            truncated = True
            break
        text = paragraph.text.strip()
        if text:
            blocks.append(text)

    for index, table in enumerate(document.tables):
        rows = []
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells]
            if any(cells):
                rows.append(cells)
        if rows:
            tables.append({"index": index, "rows": rows})

    return blocks, tables, truncated


def _parse_pptx(data: bytes) -> tuple[list[str], list[dict], bool]:
    import pptx

    truncated = False
    blocks: list[str] = []
    tables: list[dict] = []

    presentation = pptx.Presentation(io.BytesIO(data))

    for number, slide in enumerate(presentation.slides, start=1):
        for shape in slide.shapes:
            if len(blocks) >= MAX_BLOCKS:
                truncated = True
                break

            if shape.has_text_frame:
                text = shape.text_frame.text.strip()
                if text:
                    blocks.append(f"[slide {number}] {text}")

            if getattr(shape, "has_table", False):
                rows = []
                for row in shape.table.rows:
                    cells = [c.text.strip() for c in row.cells]
                    if any(cells):
                        rows.append(cells)
                if rows:
                    tables.append({"index": number, "rows": rows})

    return blocks, tables, truncated


def parse(data: bytes) -> dict:
    detected = _detect(data)

    if detected == "docx":
        blocks, tables, truncated = _parse_docx(data)
    else:
        blocks, tables, truncated = _parse_pptx(data)

    text = "\n".join(blocks)
    if len(text) > CHAR_CAP:
        text = text[:CHAR_CAP]
        truncated = True

    return {
        "text": text,
        "tables": tables,
        "format": detected,
        "block_count": len(blocks),
        "truncated": truncated,
    }
