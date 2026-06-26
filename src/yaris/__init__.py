"""yaris -- run untrusted file parsing somewhere it cannot hurt you.

Two boundaries, three calls.

    import yaris

    yaris.configure(
        worker_url=os.environ["YARIS_WORKER_URL"],
        safe_tools={"get_balance", "list_transactions"},
    )

    doc = yaris.parse(upload_bytes)                    # parsed in a pod with
                                                       # no secrets, no identity,
                                                       # no egress
    if doc:
        text = yaris.safe_text(doc, tools=agent.tools) # raises if the agent
                                                       # holds a tool that acts

If raising is too abrupt for an existing codebase, reduce instead of refuse:

    tools = yaris.safe_tools_for(doc, agent.tools)     # the read-only subset
    agent.run(yaris.text_of(doc), tools=tools)

Tools may be plain strings, objects with a ``.name``, or the OpenAI function
dict shape. Whatever your framework hands you, name extraction is handled.

See THREAT_MODEL.md for what each layer does and does not stop.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from typing import Any

from . import schema
from .client import extract
from .provenance import Constrained, ToolPolicy, UnsafeToolBinding, Untrusted

__all__ = [
    "Constrained",
    "ToolPolicy",
    "UnsafeToolBinding",
    "Untrusted",
    "configure",
    "is_safe",
    "parse",
    "policy",
    "safe_text",
    "safe_tools_for",
    "safe_value",
    "schema",
    "text_of",
    "untrusted",
]

__version__ = "0.1.0"

_policy = ToolPolicy()


def configure(
    *,
    worker_url: str | None = None,
    safe_tools: Iterable[str] | None = None,
    trusted_origins: Iterable[str] | None = None,
) -> None:
    """Set the worker endpoint and declare which tools are safe to bind.

    ``safe_tools`` is an allowlist. Anything not named is treated as capable of
    acting, so a tool someone adds next quarter is denied by default rather
    than admitted by default.
    """
    if worker_url:
        os.environ["YARIS_WORKER_URL"] = worker_url

    global _policy
    _policy = ToolPolicy(
        safe_tools=frozenset(safe_tools or ()),
        trusted_origins=frozenset(
            trusted_origins if trusted_origins is not None else _policy.trusted_origins
        ),
    )


def policy() -> ToolPolicy:
    """The policy currently in force."""
    return _policy


def parse(
    data: bytes,
    parser: str = "pdf",
    *,
    origin: str = "untrusted_document",
    timeout_seconds: int | None = None,
) -> Untrusted | None:
    """Parse ``data`` in the isolated worker. Returns None if parsing failed.

    Every failure -- timeout, crash, resource kill, malformed input, worker
    unreachable -- collapses to None, because callers already handle "no
    extractable text".
    """
    kwargs: dict = {"origin": origin}
    if timeout_seconds is not None:
        kwargs["timeout_seconds"] = timeout_seconds
    return extract(data, parser, **kwargs)


def untrusted(value: Any, *, origin: str = "untrusted_document", **metadata: Any):
    """Tag content that did not come through the worker.

    Some content is never parsed locally. An image sent straight to a vision
    model is read by the model itself, so there is no parse step to quarantine
    and no natural place for a tag to attach. The transcription that comes back
    is still whatever the uploaded image said, and it needs the same handling
    as parsed text.

        page = yaris.untrusted(vision_model.read(image_bytes))
        fields = page.derive(extractor.run(page.value))   # still untrusted
    """
    return Untrusted(value=value, origin=origin, metadata=metadata)


def _tool_name(tool: Any) -> str:
    """Pull a name out of whatever shape the caller's framework uses."""
    if isinstance(tool, str):
        return tool
    name = getattr(tool, "name", None)
    if isinstance(name, str):
        return name
    if isinstance(tool, dict):
        if isinstance(tool.get("name"), str):
            return tool["name"]
        fn = tool.get("function")
        if isinstance(fn, dict) and isinstance(fn.get("name"), str):
            return fn["name"]
    return repr(tool)


def safe_text(doc: Untrusted, *, tools: Iterable[Any]) -> str:
    """Unwrap the text, or raise if any bound tool can act.

    This is the strict form. It fails loudly at the point where untrusted text
    would meet a capability, which is where you want to find out.
    """
    return doc.render_for(tools=[_tool_name(t) for t in tools], policy=_policy)


def safe_value(doc: Untrusted, *, tools: Iterable[Any]) -> Any:
    """Unwrap a structured value, or raise if any bound tool can act.

    The counterpart to :func:`safe_text` for entity dicts and other structured
    results produced by :meth:`Untrusted.derive`.
    """
    return doc.render_for(tools=[_tool_name(t) for t in tools], policy=_policy)


def safe_tools_for(doc: Untrusted, tools: Iterable[Any]) -> list[Any]:
    """Return only the tools that may be bound alongside ``doc``.

    The incremental-adoption path. Nothing raises; the acting tools are simply
    not passed to the model, so an injection has nothing to trigger.
    """
    if doc.origin in _policy.trusted_origins:
        return list(tools)
    return [t for t in tools if _tool_name(t) in _policy.safe_tools]


def text_of(doc: Untrusted) -> str:
    """Unwrap without a policy check.

    Use only where no model or tool is downstream -- showing the text to the
    user who uploaded it, or running a regex over it. If a model sees the
    result, use :func:`safe_text` instead.

    Storing the value is the case to be careful with. Whatever is written to a
    data store keeps its origin in practice but loses it in the schema, and a
    later prompt reading that row has no way to know. Record the origin
    alongside the value; see THREAT_MODEL.md.
    """
    return doc.text


def is_safe(doc: Untrusted, tools: Iterable[Any]) -> bool:
    """Whether ``tools`` may be bound alongside ``doc``, without raising."""
    try:
        _policy.check(doc.origin, [_tool_name(t) for t in tools])
        return True
    except UnsafeToolBinding:
        return False
