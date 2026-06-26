"""PDF text and table extraction.

Runs inside the resource-capped child, which is what makes the expensive
options here safe to enable. Layout-preserving extraction and table detection
both cost noticeably more CPU than a plain text dump, and on a hostile document
that cost is attacker-controlled. Bounded by RLIMIT_CPU and the parent's wall
clock, the worst case is an empty result rather than a pinned worker.

The caps below bound the *output*. The rlimits bound the work that produces it.
"""

from __future__ import annotations

import io
import os

MAX_PAGES = int(os.environ.get("YARIS_PDF_MAX_PAGES", "50"))
CHAR_CAP = int(os.environ.get("YARIS_PDF_CHAR_CAP", "1000000"))

# layout=True pads with spaces to hold column positions, which inflates the
# character count well past what the same page produces unpadded. Statements
# and paystubs are worth that cost: without it, a two-column statement comes
# back with the columns interleaved and the amounts attached to the wrong rows.
LAYOUT = os.environ.get("YARIS_PDF_LAYOUT", "1") == "1"

# Table detection is the expensive one. Capped rather than unbounded because a
# crafted PDF can present a very large number of candidate tables.
#
# Two strategies, in order. "lines" keys off ruled borders and is cheap, but
# most bank statements and paystubs draw no rules at all, so it finds nothing
# on exactly the documents this is for. "text" infers columns from character
# alignment: it works on unruled tables and costs more, which is affordable
# only because this runs under RLIMIT_CPU inside the child.
EXTRACT_TABLES = os.environ.get("YARIS_PDF_TABLES", "1") == "1"
MAX_TABLES = int(os.environ.get("YARIS_PDF_MAX_TABLES", "40"))
MAX_TABLE_ROWS = int(os.environ.get("YARIS_PDF_MAX_TABLE_ROWS", "500"))


def _page_text(page) -> str:
    """Extract text, preferring layout-preserving mode.

    Layout mode fails two different ways: it raises on some malformed pages,
    and on others it returns nothing but padding whitespace. Both need the
    unpadded extractor, so the blank result is checked as well as the
    exception -- returning a page of spaces looks like success and is not.
    """
    plain = ""
    if LAYOUT:
        try:
            padded = page.extract_text(layout=True) or ""
            if padded.strip():
                return padded
        except Exception:  # noqa: BLE001, S110 - fall back to the simpler extractor
            pass
    plain = page.extract_text() or ""
    return plain


def _clean_table(rows) -> list[list[str]]:
    """Normalize a pdfplumber table: drop empty rows, collapse None to ''."""
    cleaned = []
    for row in rows[:MAX_TABLE_ROWS]:
        cells = [(c or "").strip() for c in row]
        if any(cells):
            cleaned.append(cells)
    return cleaned


_TEXT_STRATEGY = {"vertical_strategy": "text", "horizontal_strategy": "text"}


def _page_tables(page) -> list[list[list[str]]]:
    """Find tables on a page, ruled first, then by text alignment."""
    for settings in (None, _TEXT_STRATEGY):
        try:
            raw = page.extract_tables(settings) if settings else page.extract_tables()
        except Exception:  # noqa: BLE001, S112 - tables are best-effort
            continue
        found = [c for c in (_clean_table(rows) for rows in raw) if c]
        if found:
            return found
    return []


def parse(data: bytes) -> dict:
    import pdfplumber

    parts: list[str] = []
    tables: list[dict] = []
    total = 0
    truncated = False

    with pdfplumber.open(io.BytesIO(data)) as pdf:
        page_count = len(pdf.pages)

        for index, page in enumerate(pdf.pages[:MAX_PAGES]):
            text = _page_text(page)
            if text:
                parts.append(text)
                total += len(text)

            if EXTRACT_TABLES and len(tables) < MAX_TABLES:
                for found in _page_tables(page):
                    if len(tables) >= MAX_TABLES:
                        truncated = True
                        break
                    tables.append({"page": index + 1, "rows": found})

            if total >= CHAR_CAP:
                truncated = True
                break

    out = "\n\n".join(parts)
    if len(out) > CHAR_CAP:
        out = out[:CHAR_CAP]
        truncated = True

    return {
        "text": out,
        "tables": tables,
        "page_count": page_count,
        "pages_read": min(page_count, MAX_PAGES),
        "truncated": truncated or page_count > MAX_PAGES,
    }
