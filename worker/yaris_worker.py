"""Yaris: isolation harness for parsing untrusted input.

This module runs a hostile-input parser away from anything worth stealing. It
exists so that a malformed or malicious document -- handed to native parsing
code with a history of CPU/memory blowups and memory-safety bugs -- cannot pin,
crash, or compromise a process that holds credentials.

It is deliberately **dependency-free at module scope**: it imports only the
standard library. Parser libraries are imported lazily, inside the child
process, by the modules in ``parsers/``. Nothing here may import a host
application; doing so would pull the application (and its secrets) into the
address space that handles untrusted bytes, which is the opposite of the point.

Two ways to run:

* **As its own pod/container** (production) -- ``python3 -m yaris_worker``
  serves a small ASGI API: ``POST /parse?parser=pdf`` with raw bytes, returning
  the parser's JSON result. Deploy it with no secrets, no cloud identity, no
  mounted service-account token, and a deny-all-egress NetworkPolicy. See
  ``deploy/`` and THREAT_MODEL.md.

* **In-process subprocess** (development) -- :func:`run_isolated` spawns a
  one-shot child to parse. Same resource caps, but it shares the pod, the
  secrets, and the egress policy of its caller. Every defense except the
  resource limits collapses. It must never be reached in production; the
  client enforces that with an explicit opt-in.

In both modes the parse runs in a short-lived child process that caps its own
address space (RLIMIT_AS) and CPU (RLIMIT_CPU) before touching untrusted bytes,
with the parent enforcing a wall-clock timeout. Any failure returns an error
result rather than raising.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import os
import subprocess
import sys
from typing import Any

logger = logging.getLogger("yaris.worker")

# --------------------------------------------------------------------------- #
# Caps. Every one of these is a deliberate ceiling, not a tuning knob to raise
# casually -- see THREAT_MODEL.md section "Resource limits".
# --------------------------------------------------------------------------- #

DEFAULT_TIMEOUT_SECONDS = int(os.environ.get("YARIS_TIMEOUT_SECONDS", "20"))
DEFAULT_CPU_LIMIT_SECONDS = int(os.environ.get("YARIS_CPU_SECONDS", "25"))
MAX_REQUEST_BYTES = int(os.environ.get("YARIS_MAX_REQUEST_BYTES", str(32 * 1024 * 1024)))

# Fraction of the container's memory limit the child may claim. It MUST be
# below 1.0: an RLIMIT_AS at or above the cgroup limit never binds, and the
# cgroup OOM killer fires instead -- which is not guaranteed to pick the child
# over the server process. See THREAT_MODEL.md "Gap: rlimit above cgroup".
CHILD_MEM_FRACTION = float(os.environ.get("YARIS_CHILD_MEM_FRACTION", "0.6"))
FALLBACK_CHILD_MEM_BYTES = 512 * 1024 * 1024


def _container_memory_limit() -> int | None:
    """Read this container's memory ceiling from cgroup v2, then v1.

    Returns None when unlimited or unreadable (bare metal, unusual runtimes).
    """
    for path, parse in (
        ("/sys/fs/cgroup/memory.max", lambda s: None if s == "max" else int(s)),
        ("/sys/fs/cgroup/memory/memory.limit_in_bytes", int),
    ):
        try:
            with open(path) as fh:
                value = parse(fh.read().strip())
        except (OSError, ValueError):
            continue
        # cgroup v1 reports an absurd sentinel for "unlimited".
        if value and 0 < value < (1 << 62):
            return value
    return None


def child_memory_limit() -> int:
    """Address-space ceiling for the child, guaranteed below the container's.

    An explicit ``YARIS_CHILD_MEM_BYTES`` wins but is still clamped below the
    detected container limit -- a reference implementation should not let a
    copied-and-edited env var silently disable the layer.
    """
    container = _container_memory_limit()
    explicit = os.environ.get("YARIS_CHILD_MEM_BYTES")

    if explicit:
        try:
            requested = int(explicit)
        except ValueError:
            requested = FALLBACK_CHILD_MEM_BYTES
    elif container:
        requested = int(container * CHILD_MEM_FRACTION)
    else:
        requested = FALLBACK_CHILD_MEM_BYTES

    if container:
        ceiling = int(container * CHILD_MEM_FRACTION)
        if requested > ceiling:
            logger.warning(
                "YARIS_CHILD_MEM_BYTES=%s exceeds %.0f%% of the container limit "
                "(%s); clamping to %s so RLIMIT_AS binds before the cgroup OOM "
                "killer does",
                requested, CHILD_MEM_FRACTION * 100, container, ceiling,
            )
            requested = ceiling
    return max(requested, 64 * 1024 * 1024)


def default_concurrency() -> int:
    """Concurrent parses allowed, derived from the container's CPU quota.

    Each in-flight request holds a child process, so unbounded concurrency
    means unbounded memory. ``os.cpu_count()`` reports the *node's* CPUs, not
    the container's limit, so it must not be used here.
    """
    explicit = os.environ.get("YARIS_MAX_CONCURRENCY")
    if explicit:
        try:
            return max(1, int(explicit))
        except ValueError:
            pass
    try:
        with open("/sys/fs/cgroup/cpu.max") as fh:
            quota, period = fh.read().split()
        if quota != "max":
            return max(1, int(float(quota) / float(period)))
    except (OSError, ValueError):
        pass
    return 2


# --------------------------------------------------------------------------- #
# Child process. Runs the parse, then dies.
# --------------------------------------------------------------------------- #


def _child_main() -> None:
    """Entry point for the one-shot parsing child.

    Invoked as ``python3 -c "import yaris_worker; yaris_worker._child_main()"
    <parser> <mem> <cpu>``. Reads bytes from stdin, writes a JSON result to
    stdout. Never raises out; failures become an error result.

    The ordering below is load-bearing. Import the parser first, with no limits
    in force, because a large library import can itself exceed a tight
    RLIMIT_AS. Then clamp. Then read untrusted bytes. Limits set after the read
    would leave the read unbounded.
    """
    import resource

    def emit(payload: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(payload))
        sys.stdout.flush()

    try:
        parser_name = sys.argv[1]
        mem, cpu = int(sys.argv[2]), int(sys.argv[3])
    except (IndexError, ValueError):
        emit({"ok": False, "error": "bad_child_args"})
        return

    try:
        from parsers import load_parser

        parser = load_parser(parser_name)
    except Exception as exc:  # noqa: BLE001 - never raise out of the child
        emit({"ok": False, "error": f"parser_unavailable: {type(exc).__name__}"})
        return

    limits_applied = []
    for name, res, val in (
        ("RLIMIT_AS", resource.RLIMIT_AS, mem),
        ("RLIMIT_CPU", resource.RLIMIT_CPU, cpu),
    ):
        try:
            resource.setrlimit(res, (val, val))
            limits_applied.append(name)
        except (ValueError, OSError) as exc:
            # setrlimit can fail when the limit is unsupported or a lower hard
            # limit is already in force. The parent's wall clock and the pod's
            # cgroup remain as backstops, so continue -- but say so. A silently
            # absent limit is worse than a missing one.
            print(
                f"yaris: could not apply {name}={val}: {exc}",
                file=sys.stderr,
            )

    data = sys.stdin.buffer.read()

    try:
        result = parser.parse(data)
        if not isinstance(result, dict):
            raise TypeError(f"{parser_name}.parse returned {type(result).__name__}")
        emit({"ok": True, "result": result, "limits_applied": limits_applied})
    except MemoryError:
        emit({"ok": False, "error": "memory_limit"})
    except Exception as exc:  # noqa: BLE001 - any parser failure is an empty result
        emit({"ok": False, "error": f"parse_failed: {type(exc).__name__}"})


# --------------------------------------------------------------------------- #
# Parent side.
# --------------------------------------------------------------------------- #


def run_isolated(
    data: bytes,
    parser: str,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Parse in a short-lived, resource-capped child interpreter.

    Returns the parser's result dict on success. On timeout, crash, OOM kill or
    parse error, returns ``{"ok": False, "error": ...}``. Never raises.

    The child gets a minimal environment. It has no need for the parent's
    variables and should not inherit them, since in the local-fallback mode
    those variables are the caller's secrets.
    """
    if not data:
        return {"ok": False, "error": "empty_input"}

    child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for key in ("PYTHONPATH", "PYTHONHOME", "LD_LIBRARY_PATH"):
        if key in os.environ:
            child_env[key] = os.environ[key]

    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import yaris_worker; yaris_worker._child_main()",
                parser,
                str(child_memory_limit()),
                str(DEFAULT_CPU_LIMIT_SECONDS),
            ],
            input=data,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
            env=child_env,
        )
    except subprocess.TimeoutExpired:
        logger.warning("parse exceeded %ss wall clock; child killed", timeout_seconds)
        return {"ok": False, "error": "timeout"}
    except Exception:
        logger.exception("failed to spawn parse child")
        return {"ok": False, "error": "spawn_failed"}

    if proc.stderr:
        for line in proc.stderr.decode("utf-8", "replace").splitlines():
            if line.startswith("yaris:"):
                logger.warning("%s", line)

    if proc.returncode != 0 or not proc.stdout:
        logger.warning("parse child exited abnormally (rc=%s)", proc.returncode)
        return {"ok": False, "error": "child_died"}

    try:
        payload = json.loads(proc.stdout.decode("utf-8", "replace"))
    except ValueError:
        return {"ok": False, "error": "bad_child_output"}

    if not payload.get("ok"):
        return payload

    missing = {"RLIMIT_AS", "RLIMIT_CPU"} - set(payload.get("limits_applied") or [])
    if missing:
        logger.warning("parse ran without %s", ", ".join(sorted(missing)))

    return payload


# --------------------------------------------------------------------------- #
# ASGI server. Pure ASGI, no framework, so the worker image stays small and
# its dependency surface stays close to zero.
# --------------------------------------------------------------------------- #

_semaphore: asyncio.Semaphore | None = None
_ACQUIRE_TIMEOUT = 2.0


def _get_semaphore() -> asyncio.Semaphore:
    global _semaphore
    if _semaphore is None:
        _semaphore = asyncio.Semaphore(default_concurrency())
    return _semaphore


async def _read_body(receive) -> bytes:
    """Read the request body, refusing anything over the cap.

    The cap is checked as chunks arrive rather than after buffering, so an
    oversized upload is rejected without first being held in memory.
    """
    chunks, size = [], 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            break
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > MAX_REQUEST_BYTES:
            raise ValueError("body too large")
        chunks.append(chunk)
        if not message.get("more_body"):
            break
    return b"".join(chunks)


def _authorized(scope) -> bool:
    """Check the shared-secret bearer token, if one is configured.

    When YARIS_AUTH_TOKEN is unset the endpoint is unauthenticated and relies
    entirely on the NetworkPolicy to restrict callers. That is a defensible
    posture for in-cluster deployment, but it should be a choice you made
    rather than one you inherited -- startup logs a warning either way.
    """
    expected = os.environ.get("YARIS_AUTH_TOKEN")
    if not expected:
        return True

    import hmac

    for name, value in scope.get("headers") or []:
        if name == b"authorization":
            got = value.decode("latin-1", "replace")
            prefix = "Bearer "
            if got.startswith(prefix):
                return hmac.compare_digest(got[len(prefix):], expected)
    return False


async def _send_json(send, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
        ],
    })
    await send({"type": "http.response.body", "body": body})


def _query_param(scope, name: str, default: str) -> str:
    from urllib.parse import parse_qs

    qs = parse_qs((scope.get("query_string") or b"").decode("latin-1"))
    values = qs.get(name)
    return values[0] if values else default


async def app(scope, receive, send) -> None:
    """ASGI entry point. GET /health, POST /parse?parser=<name>."""
    if scope["type"] != "http":
        return

    path, method = scope.get("path", ""), scope.get("method", "")

    if path == "/health" and method == "GET":
        await _send_json(send, 200, {"status": "ok"})
        return

    if path != "/parse" or method != "POST":
        await _send_json(send, 404, {"ok": False, "error": "not_found"})
        return

    if not _authorized(scope):
        await _send_json(send, 401, {"ok": False, "error": "unauthorized"})
        return

    parser = _query_param(scope, "parser", "pdf")

    try:
        body = await _read_body(receive)
    except ValueError:
        await _send_json(send, 413, {"ok": False, "error": "too_large"})
        return

    # Bound concurrency. Each parse holds a child process, so without this an
    # attacker exhausts pod memory with concurrent uploads long before any
    # single request hits its own limits. Shed load rather than queue: a
    # request that waits past the acquire timeout is refused.
    sem = _get_semaphore()
    try:
        await asyncio.wait_for(sem.acquire(), timeout=_ACQUIRE_TIMEOUT)
    except asyncio.TimeoutError:
        await _send_json(send, 503, {"ok": False, "error": "busy"})
        return

    try:
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(
            None, functools.partial(run_isolated, body, parser)
        )
    finally:
        sem.release()

    # Provenance travels with the payload. The caller is expected to keep this
    # tag attached and let it decide which tools may bind to any context the
    # text enters. See THREAT_MODEL.md, "Boundary 2".
    if result.get("ok"):
        result["provenance"] = "untrusted_document"

    await _send_json(send, 200, result)


def main() -> None:  # pragma: no cover
    """Serve the worker. Binds to $PORT (default 8080)."""
    import uvicorn

    logging.basicConfig(
        level=os.environ.get("YARIS_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    try:
        port = int(os.environ.get("PORT") or "8080")
    except ValueError:
        port = 8080
    if not (1 <= port <= 65535):
        port = 8080

    if not os.environ.get("YARIS_AUTH_TOKEN"):
        logger.warning(
            "YARIS_AUTH_TOKEN is unset: /parse is unauthenticated and relies "
            "entirely on network policy to restrict callers"
        )
    logger.info(
        "yaris worker: concurrency=%d child_mem=%d timeout=%ds",
        default_concurrency(), child_memory_limit(), DEFAULT_TIMEOUT_SECONDS,
    )

    uvicorn.run(app, host="0.0.0.0", port=port, access_log=False)


if __name__ == "__main__":  # pragma: no cover
    main()
