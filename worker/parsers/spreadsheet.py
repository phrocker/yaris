"""Spreadsheet extraction for .xlsx and legacy .xls.

Spreadsheets are a strong case for running a parser in quarantine. An .xlsx is
a zip archive of XML, which brings decompression bombs and XML entity expansion
along with it, and a crafted workbook can declare a sheet with a very large
nominal dimension that a naive reader will try to materialize.

The caps below bound the output. The child's RLIMIT_AS and RLIMIT_CPU bound the
work, which is what makes reading an untrusted workbook acceptable at all.

Formulas are never evaluated. openpyxl is opened with data_only=True so cells
carry their last cached value, and a cell whose value is a formula string is
returned as text rather than computed.
"""

from __future__ import annotations

import io
import os

MAX_SHEETS = int(os.environ.get("YARIS_SHEET_MAX_SHEETS", "20"))
MAX_ROWS = int(os.environ.get("YARIS_SHEET_MAX_ROWS", "5000"))
MAX_COLS = int(os.environ.get("YARIS_SHEET_MAX_COLS", "64"))
CHAR_CAP = int(os.environ.get("YARIS_SHEET_CHAR_CAP", "1000000"))


def _cell(value) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _rows_to_text(rows: list[list[str]]) -> str:
    """Render a sheet as tab-separated lines, dropping fully empty rows."""
    lines = []
    for row in rows:
        if any(row):
            lines.append("\t".join(row))
    return "\n".join(lines)


def _parse_xlsx(data: bytes) -> tuple[list[dict], bool]:
    import openpyxl

    truncated = False
    sheets: list[dict] = []

    # read_only streams rows instead of building the whole worksheet in memory.
    # data_only returns cached values rather than formula text where available.
    book = openpyxl.load_workbook(
        io.BytesIO(data), read_only=True, data_only=True, keep_links=False
    )
    try:
        names = book.sheetnames
        if len(names) > MAX_SHEETS:
            truncated = True

        for name in names[:MAX_SHEETS]:
            ws = book[name]
            rows: list[list[str]] = []
            for index, row in enumerate(ws.iter_rows(values_only=True)):
                if index >= MAX_ROWS:
                    truncated = True
                    break
                if len(row) > MAX_COLS:
                    truncated = True
                rows.append([_cell(v) for v in row[:MAX_COLS]])
            sheets.append({"name": name, "rows": rows})
    finally:
        book.close()

    return sheets, truncated


def _parse_xls(data: bytes) -> tuple[list[dict], bool]:
    import xlrd

    truncated = False
    sheets: list[dict] = []

    book = xlrd.open_workbook(file_contents=data)
    if book.nsheets > MAX_SHEETS:
        truncated = True

    for ws in book.sheets()[:MAX_SHEETS]:
        rows: list[list[str]] = []
        row_count = min(ws.nrows, MAX_ROWS)
        if ws.nrows > MAX_ROWS:
            truncated = True
        if ws.ncols > MAX_COLS:
            truncated = True
        for r in range(row_count):
            rows.append([_cell(v) for v in ws.row_values(r)[:MAX_COLS]])
        sheets.append({"name": ws.name, "rows": rows})

    return sheets, truncated


def parse(data: bytes) -> dict:
    """Parse a workbook into per-sheet rows plus a flat text rendering.

    Format is detected from the magic bytes rather than a filename or a
    caller-supplied content type, neither of which the worker should trust.
    """
    if data[:2] == b"PK":
        sheets, truncated = _parse_xlsx(data)
        detected = "xlsx"
    elif data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        sheets, truncated = _parse_xls(data)
        detected = "xls"
    else:
        raise ValueError("not a recognized workbook")

    blocks = []
    for sheet in sheets:
        body = _rows_to_text(sheet["rows"])
        if body:
            blocks.append(f"# {sheet['name']}\n{body}")

    text = "\n\n".join(blocks)
    if len(text) > CHAR_CAP:
        text = text[:CHAR_CAP]
        truncated = True

    return {
        "text": text,
        "sheets": sheets,
        "sheet_count": len(sheets),
        "format": detected,
        "truncated": truncated,
    }
