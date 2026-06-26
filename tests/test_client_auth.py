"""The token the client sends must be in the shape the worker checks.

There was no coverage of the authenticated path, so a header that did not start
with ``Bearer `` would fail only at runtime, as a 401 from the worker. These
tests pin the contract from both ends: the client emits ``Bearer <token>``, and
the worker's own ``_authorized`` accepts exactly what the client emits.
"""

import sys
import types

import yaris_worker

from yaris import client


class _Resp:
    def raise_for_status(self):
        pass

    def json(self):
        return {"ok": True, "result": {"text": "ok"}}


def _install_fake_httpx(monkeypatch, captured):
    """Swap in an httpx whose post() records the headers it was handed.

    The client imports httpx lazily inside _post, so replacing the module in
    sys.modules is enough and no real network client is needed.
    """
    module = types.ModuleType("httpx")

    def post(url, content=None, params=None, headers=None, timeout=None):
        captured["headers"] = dict(headers or {})
        return _Resp()

    module.post = post
    monkeypatch.setitem(sys.modules, "httpx", module)


def test_bearer_token_is_sent(monkeypatch):
    captured = {}
    _install_fake_httpx(monkeypatch, captured)
    monkeypatch.setenv("YARIS_AUTH_TOKEN", "s3cret")

    client._post("http://worker", b"data", "pdf", 5)

    assert captured["headers"].get("authorization") == "Bearer s3cret"


def test_no_authorization_header_without_a_token(monkeypatch):
    captured = {}
    _install_fake_httpx(monkeypatch, captured)
    monkeypatch.delenv("YARIS_AUTH_TOKEN", raising=False)

    client._post("http://worker", b"data", "pdf", 5)

    assert "authorization" not in captured["headers"]


def test_client_header_is_accepted_by_the_worker(monkeypatch):
    """End to end: what the client emits is what the worker admits."""
    captured = {}
    _install_fake_httpx(monkeypatch, captured)
    monkeypatch.setenv("YARIS_AUTH_TOKEN", "match-me")

    client._post("http://worker", b"data", "pdf", 5)
    header = captured["headers"]["authorization"]

    scope = {"headers": [(b"authorization", header.encode("latin-1"))]}
    assert yaris_worker._authorized(scope) is True


def test_worker_rejects_a_bare_token_without_the_prefix(monkeypatch):
    """The regression guard: a header missing the ``Bearer `` prefix is denied,
    which is exactly what a plain token assignment used to produce."""
    monkeypatch.setenv("YARIS_AUTH_TOKEN", "match-me")

    scope = {"headers": [(b"authorization", b"match-me")]}
    assert yaris_worker._authorized(scope) is False
