"""docx, pptx and plaintext parsing."""

import io

import docx
import pptx
import pytest
from parsers import document, plaintext


def _docx(paragraphs, table=None):
    d = docx.Document()
    for p in paragraphs:
        d.add_paragraph(p)
    if table:
        t = d.add_table(rows=len(table), cols=len(table[0]))
        for r, row in enumerate(table):
            for c, cell in enumerate(row):
                t.cell(r, c).text = cell
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def test_docx_text_and_tables():
    data = _docx(["Statement of Account"], [["Date", "Amount"], ["2026-08-01", "-4.75"]])

    result = document.parse(data)

    assert result["format"] == "docx"
    assert "Statement of Account" in result["text"]
    assert result["tables"][0]["rows"][1] == ["2026-08-01", "-4.75"]


def test_pptx_text_is_labelled_by_slide():
    p = pptx.Presentation()
    p.slides.add_slide(p.slide_layouts[5]).shapes.title.text = "Q3 Review"
    buf = io.BytesIO()
    p.save(buf)

    result = document.parse(buf.getvalue())

    assert result["format"] == "pptx"
    assert "[slide 1] Q3 Review" in result["text"]


def test_format_is_detected_from_archive_contents():
    """Not from an extension or a caller-supplied content type."""
    with pytest.raises(ValueError):
        document.parse(b"PK\x03\x04 not really an office document")


def test_block_cap_truncates(monkeypatch):
    monkeypatch.setattr(document, "MAX_BLOCKS", 3)

    result = document.parse(_docx([f"para {i}" for i in range(50)]))

    assert result["truncated"] is True
    assert result["block_count"] == 3


def test_csv_is_parsed_into_rows():
    result = plaintext.parse(b"Date,Description,Amount\n2026-08-01,COFFEE,-4.75\n")

    assert result["is_tabular"] is True
    assert result["rows"][1] == ["2026-08-01", "COFFEE", "-4.75"]


def test_prose_is_not_forced_into_rows():
    result = plaintext.parse(b"This is a paragraph of ordinary prose with no structure.")

    assert result["is_tabular"] is False
    assert "ordinary prose" in result["text"]


def test_undecodable_bytes_do_not_raise():
    result = plaintext.parse(b"\xff\xfe\x00invalid utf-8 \xc3\x28")

    assert isinstance(result["text"], str)


def test_csv_row_cap(monkeypatch):
    monkeypatch.setattr(plaintext, "MAX_ROWS", 4)
    data = ("a,b\n" + "\n".join(f"{i},{i}" for i in range(500))).encode()

    result = plaintext.parse(data)

    assert result["truncated"] is True
    assert len(result["rows"]) <= 4
