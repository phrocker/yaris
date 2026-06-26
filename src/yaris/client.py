"""Calling side of the quarantined parser.

Two jobs, corresponding to the two boundaries in THREAT_MODEL.md.

**Boundary 1** -- send bytes to the worker instead of parsing them here. This
module is a thin HTTP client; all the isolation lives in the worker.

**Boundary 2** -- keep the result tagged. Extracted text is returned wrapped in
:class:`Untrusted`, which is deliberately not a ``str``. You cannot drop it
into a prompt by accident; getting the text out means calling
:meth:`Untrusted.render_for` and naming the tools that will be bound to the
context it enters. If any of them can act, the call raises.

That is the whole idea. Sanitizing a string is best-effort and fails open.
Refusing to bind a capability fails closed.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from .provenance import Untrusted

logger = logging.getLogger("yaris.client")

DEFAULT_TIMEOUT_SECONDS = int(os.environ.get("YARIS_TIMEOUT_SECONDS", "20"))


# --------------------------------------------------------------------------- #
# Boundary 1: get the bytes parsed somewhere else
# --------------------------------------------------------------------------- #


def _worker_url() -> str | None:
    url = os.environ.get("YARIS_WORKER_URL", "").strip()
    return url.rstrip("/") or None


def _local_fallback_allowed() -> bool:
    """In-process parsing requires an explicit opt-in.

    The fallback keeps the resource limits, so it still bounds denial of
    service, but it shares the pod, the secrets and the egress policy of the
    caller. Every boundary-1 defense except the first collapses. It is for
    development. Reaching it in production should be an error, not a surprise.
    """
    return os.environ.get("YARIS_ALLOW_LOCAL_FALLBACK") == "1"


def _post(url: str, data: bytes, parser: str, timeout: int) -> dict[str, Any]:
    import httpx

    headers = {"content-type": "application/octet-stream"}
    token = os.environ.get("YARIS_AUTH_TOKEN")
    if token:
        headers["authorization"] = f"Bearer {token}"

    try:
        resp = httpx.post(
            f"{url}/parse",
            content=data,
            params={"parser": parser},
            headers=headers,
            timeout=timeout + 5,  # wait slightly past the worker's own budget
        )
        resp.raise_for_status()
        return resp.json()
    except Exception:
        logger.exception("worker request failed (url=%s)", url)
        return {"ok": False, "error": "worker_unreachable"}


def extract(
    data: bytes,
    parser: str = "pdf",
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    origin: str = "untrusted_document",
) -> Untrusted | None:
    """Parse ``data`` in isolation and return tagged text, or None on failure.

    Returns None for every failure mode -- timeout, crash, resource kill, parse
    error, worker unreachable. Callers already have to handle "no extractable
    text", so failures collapse into that rather than raising.
    """
    if not data:
        return None

    url = _worker_url()
    if url:
        payload = _post(url, data, parser, timeout_seconds)
    elif _local_fallback_allowed():
        logger.warning(
            "parsing in-process: no YARIS_WORKER_URL set. Secrets, egress and "
            "address space are shared with the parser. Development only."
        )
        import yaris_worker

        payload = yaris_worker.run_isolated(
            data, parser, timeout_seconds=timeout_seconds
        )
    else:
        raise RuntimeError(
            "YARIS_WORKER_URL is not set and the local fallback is not enabled. "
            "Set YARIS_WORKER_URL to the worker service, or set "
            "YARIS_ALLOW_LOCAL_FALLBACK=1 to parse in this process -- which "
            "gives up every isolation guarantee and is for development only."
        )

    if not payload.get("ok"):
        logger.warning("extraction failed: %s", payload.get("error"))
        return None

    result = payload.get("result") or {}
    text = result.get("text")
    if text is None:
        # Non-text parsers (image metadata, for example) have no prose to
        # taint, but the structured result is still attacker-influenced.
        text = ""

    return Untrusted(value=text, origin=origin, metadata=result)
