"""Plain text and CSV.

No native parsing library is involved, so there is no memory-safety surface
here. It still runs in the worker for two reasons: the size and decode caps
belong in one place, and routing every upload through the same path means a
misrouted file is parsed in quarantine rather than in the application.
"""

from __future__ import annotations

import csv
import io
import os

CHAR_CAP = int(os.environ.get("YARIS_TEXT_CHAR_CAP", "1000000"))
MAX_ROWS = int(os.environ.get("YARIS_CSV_MAX_ROWS", "50000"))
MAX_COLS = int(os.environ.get("YARIS_CSV_MAX_COLS", "256"))


def _decode(data: bytes) -> str:
    """Decode as UTF-8, falling back to latin-1, which cannot fail.

    Replacement characters are preferable to rejecting a document over an
    encoding the uploader had no control of.
    """
    for encoding in ("utf-8-sig", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def parse(data: bytes) -> dict:
    text = _decode(data)
    truncated = False
    if len(text) > CHAR_CAP:
        text = text[:CHAR_CAP]
        truncated = True

    rows: list[list[str]] = []
    try:
        # Sniff on a bounded prefix; a crafted file should not drive an
        # unbounded dialect search.
        dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t|")
    except csv.Error:
        dialect = None

    if dialect is not None:
        for index, row in enumerate(csv.reader(io.StringIO(text), dialect)):
            if index >= MAX_ROWS:
                truncated = True
                break
            if len(row) > MAX_COLS:
                truncated = True
            cells = [c.strip() for c in row[:MAX_COLS]]
            if any(cells):
                rows.append(cells)

    return {
        "text": text,
        "rows": rows,
        "row_count": len(rows),
        "is_tabular": bool(rows),
        "truncated": truncated,
    }
