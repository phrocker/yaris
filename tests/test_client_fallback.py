"""The local fallback gives up every isolation guarantee. It must be loud."""

import pytest

import yaris


def test_fallback_requires_explicit_opt_in(monkeypatch):
    monkeypatch.delenv("YARIS_WORKER_URL", raising=False)
    monkeypatch.delenv("YARIS_ALLOW_LOCAL_FALLBACK", raising=False)

    with pytest.raises(RuntimeError, match="YARIS_WORKER_URL"):
        yaris.parse(b"%PDF-1.4 fake")


def test_empty_input_returns_none(monkeypatch):
    monkeypatch.delenv("YARIS_WORKER_URL", raising=False)

    assert yaris.parse(b"") is None
