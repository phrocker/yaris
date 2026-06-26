"""Spreadsheet parsing, including the caps that make untrusted workbooks safe."""

import io

import openpyxl
import pytest
from parsers import spreadsheet


def _book(rows, sheet_name="Sheet1", extra_sheets=0):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet_name
    for row in rows:
        ws.append(row)
    for i in range(extra_sheets):
        wb.create_sheet(f"extra{i}")
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_reads_rows_and_sheet_names():
    data = _book([["Date", "Amount"], ["2026-08-01", -4.75]], sheet_name="Txns")

    result = spreadsheet.parse(data)

    assert result["format"] == "xlsx"
    assert result["sheets"][0]["name"] == "Txns"
    assert result["sheets"][0]["rows"][1] == ["2026-08-01", "-4.75"]


def test_format_comes_from_magic_bytes_not_the_caller():
    """The worker must not trust a filename or a supplied content type. A
    caller claiming 'xlsx' for arbitrary bytes gets a refusal."""
    with pytest.raises(ValueError):
        spreadsheet.parse(b"%PDF-1.4 this is not a workbook")


def test_row_cap_truncates_rather_than_materializing_everything(monkeypatch):
    monkeypatch.setattr(spreadsheet, "MAX_ROWS", 5)
    data = _book([[i, f"row {i}"] for i in range(200)])

    result = spreadsheet.parse(data)

    assert result["truncated"] is True
    assert len(result["sheets"][0]["rows"]) == 5


def test_sheet_cap_applies(monkeypatch):
    monkeypatch.setattr(spreadsheet, "MAX_SHEETS", 2)
    data = _book([["a"]], extra_sheets=6)

    result = spreadsheet.parse(data)

    assert result["truncated"] is True
    assert result["sheet_count"] == 2


def test_empty_rows_are_dropped_from_the_text_rendering():
    data = _book([["a", "b"], [None, None], ["c", "d"]])

    text = spreadsheet.parse(data)["text"]

    assert "\n\n" not in text.split("# ")[-1].strip()
