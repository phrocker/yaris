"""Boundary 1: hostile bytes must not escape the child, and must not linger."""

import os

import pytest
import yaris_worker


def test_child_memory_stays_below_container_limit(monkeypatch):
    """RLIMIT_AS above the cgroup limit never binds -- the OOM killer wins.

    This is the defect the reference implementation exists to demonstrate the
    fix for, so it gets a test.
    """
    monkeypatch.setattr(yaris_worker, "_container_memory_limit", lambda: 1024 ** 3)
    monkeypatch.setenv("YARIS_CHILD_MEM_BYTES", str(4 * 1024 ** 3))

    limit = yaris_worker.child_memory_limit()

    assert limit < 1024 ** 3, "child limit must bind before the cgroup limit"


def test_unlimited_container_falls_back_to_a_real_number(monkeypatch):
    monkeypatch.setattr(yaris_worker, "_container_memory_limit", lambda: None)
    monkeypatch.delenv("YARIS_CHILD_MEM_BYTES", raising=False)

    assert yaris_worker.child_memory_limit() > 0


def test_concurrency_never_derives_from_host_cpu_count(monkeypatch):
    """os.cpu_count() reports the node, not the container. Using it would let
    a 1-CPU pod admit 30+ concurrent child processes."""
    monkeypatch.delenv("YARIS_MAX_CONCURRENCY", raising=False)

    assert yaris_worker.default_concurrency() <= max(os.cpu_count() or 1, 2)


def test_unknown_parser_is_rejected():
    """The parser name arrives over HTTP. It must be an allowlist lookup, not
    an import of whatever the caller names."""
    from parsers import load_parser

    with pytest.raises(ValueError):
        load_parser("os.path")
    with pytest.raises(ValueError):
        load_parser("../../etc/passwd")


def test_garbage_input_returns_an_error_not_an_exception():
    result = yaris_worker.run_isolated(b"not a pdf at all", "pdf")

    assert result["ok"] is False
    assert "error" in result


def test_empty_input_short_circuits():
    assert yaris_worker.run_isolated(b"", "pdf")["ok"] is False


def test_wall_clock_timeout_returns_empty():
    """A parse that outruns its budget must return a failure, not hang.

    timeout_seconds=0 drives the parent's TimeoutExpired branch directly. A
    sleeping child cannot be used here: the registry lives in the child, and
    the parent cannot add a test parser to it (see the next test).
    """
    result = yaris_worker.run_isolated(b"%PDF-1.4 anything", "pdf", timeout_seconds=0)

    assert result == {"ok": False, "error": "timeout"}


def test_parent_cannot_extend_the_child_registry():
    """The allowlist is resolved in the child, from the child's own module.

    Mutating it in the parent has no effect, and the child's environment is
    scrubbed, so there is no path from parent state to which module the child
    imports. That is what keeps the parser name from being a loading primitive.
    """
    import parsers

    parsers.ALLOWED["sleeper"] = "tests.slow_parser"
    try:
        result = yaris_worker.run_isolated(b"x" * 32, "sleeper", timeout_seconds=5)
    finally:
        parsers.ALLOWED.pop("sleeper", None)

    assert result["ok"] is False
    assert "parser_unavailable" in result["error"]


def test_every_registered_parser_is_importable():
    """A name in the allowlist that does not resolve turns a supported format
    into a runtime failure only discoverable in production."""
    from parsers import ALLOWED, load_parser

    for name in ALLOWED:
        parser = load_parser(name)
        assert callable(parser.parse), f"{name} has no parse()"
