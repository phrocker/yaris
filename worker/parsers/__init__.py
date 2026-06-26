"""Parser registry.

Each parser is a module exposing ``parse(data: bytes) -> dict``. Parsers run
inside the child process, so they may import heavy native libraries freely.
They must never import a host application.

The registry is an allowlist on purpose. The parser name arrives over HTTP, and
handing attacker-controlled strings to ``importlib.import_module`` would turn a
parser selector into arbitrary module loading.
"""

from __future__ import annotations

import importlib
from types import ModuleType

ALLOWED = {
    "pdf": "parsers.pdf",
    "image": "parsers.image",
    "spreadsheet": "parsers.spreadsheet",
    "document": "parsers.document",
    "plaintext": "parsers.plaintext",
}


def load_parser(name: str) -> ModuleType:
    """Import an allowlisted parser module by short name."""
    try:
        target = ALLOWED[name]
    except KeyError:
        raise ValueError(f"unknown parser: {name!r}") from None
    return importlib.import_module(target)
