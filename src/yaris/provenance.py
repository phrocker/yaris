"""Provenance: tracking what came from an untrusted source, through transforms.

Boundary 2 of the pattern. Extracted content is wrapped in :class:`Untrusted`,
which is deliberately not a ``str``. It cannot be dropped into a prompt by
accident; reading the value means naming the tools that will be bound to the
context it enters, and if any of them can act, the call raises.

The part that matters for pipelines that store what they extract: taint
survives transformation. An entity dict produced by asking a model to read an
untrusted document is still untrusted, because its field values are whatever
the document said. Use :meth:`Untrusted.derive` to carry the origin across
every step from bytes to database row.

Without that, the data store launders the taint. Content arrives untrusted, is
written to a column, and is read back later as ordinary application data by
some prompt that has no idea where it came from.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any


class UnsafeToolBinding(Exception):
    """Raised when untrusted content would enter a context holding acting tools."""


@dataclass(frozen=True)
class ToolPolicy:
    """Which tools may be bound alongside content of a given origin.

    Deny by default. A tool absent from ``safe_tools`` is treated as capable of
    acting, so a tool added later by someone who has not read this file is
    refused rather than admitted.
    """

    safe_tools: frozenset[str] = frozenset()
    trusted_origins: frozenset[str] = frozenset({"operator", "system"})

    def check(self, origin: str, tools: Iterable[str]) -> None:
        if origin in self.trusted_origins:
            return
        unsafe = sorted(set(tools) - self.safe_tools)
        if unsafe:
            raise UnsafeToolBinding(
                f"content with origin {origin!r} cannot enter a context binding "
                f"{unsafe}. Either drop these tools, or route the content through "
                f"a human confirmation step and let trusted code perform the "
                f"action."
            )


@dataclass(frozen=True)
class Untrusted:
    """A value that originated in something a user supplied.

    ``value`` is text after parsing and typically a dict after entity
    extraction. Not a ``str`` subclass, on purpose: formatting it into a prompt
    requires :meth:`render_for`, which is where the policy check happens.
    """

    value: Any
    origin: str = "untrusted_document"
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        """The value as text. Only meaningful when the value is a string."""
        if not isinstance(self.value, str):
            raise TypeError(
                f"value is {type(self.value).__name__}, not str. Use .value for "
                f"structured results."
            )
        return self.value

    def derive(self, value: Any, **metadata: Any) -> Untrusted:
        """Wrap something computed from this value, keeping the origin.

        Every step from uploaded bytes to stored row goes through here. A model
        summarizing the text, a regex pulling out an account number, a dict of
        extracted fields -- all of it is still attacker-influenced, and all of
        it keeps the same origin.
        """
        return Untrusted(
            value=value,
            origin=self.origin,
            metadata={**self.metadata, **metadata},
        )

    def constrain(
        self,
        schema: Mapping[str, Any],
        *,
        extract: Callable[[Any], Mapping[str, Any]],
    ) -> Constrained:
        """Run an extraction step and validate its answer against ``schema``.

        ``extract`` is whatever performs the extraction -- usually a model call
        -- taking this object's value and returning a mapping. yaris does not
        care which provider it is, and deliberately does not make the call
        itself.

        Two requirements on that callable, and neither can be enforced from
        here:

        * It must have no tools bound. It is reading an untrusted document, so
          it is the parser, and a parser should hold no capability.
        * It should see only this content, not the user's account data or
          anything else worth manipulating.

        What this method does enforce is the boundary afterwards. Every value
        the callable returns is validated, and the result carries no route back
        to the original text, so the stage that consumes it cannot accidentally
        be handed the document.
        """
        raw = extract(self.value) or {}
        if not isinstance(raw, Mapping):
            raise TypeError(
                f"extract returned {type(raw).__name__}, expected a mapping"
            )

        fields: dict[str, Any] = {}
        residual: set[str] = set()
        dropped: set[str] = set()

        for name, spec in schema.items():
            validated = spec.validate(raw.get(name))
            if validated is None:
                dropped.add(name)
                continue
            fields[name] = validated
            if spec.prose:
                residual.add(name)

        return Constrained(
            fields=fields,
            origin=self.origin,
            residual=frozenset(residual),
            dropped=frozenset(dropped),
        )

    def render_for(self, *, tools: Iterable[str], policy: ToolPolicy) -> Any:
        """Return the raw value, if the tools bound to this context are safe."""
        policy.check(self.origin, tools)
        return self.value

    def __str__(self) -> str:  # pragma: no cover - guard rail
        raise TypeError(
            "Untrusted content cannot be stringified implicitly. Call "
            "render_for(tools=..., policy=...) so the tool surface is checked."
        )

    def __len__(self) -> int:
        return len(self.value)


@dataclass(frozen=True)
class Constrained:
    """Typed fields extracted from untrusted content.

    Returned by :meth:`Untrusted.constrain`. There is deliberately no path from
    here back to the text the fields came from. That is the whole point of the
    two-stage split: the model that reads the document and the model that acts
    on the result do not share a context, and this object is the only thing
    that crosses between them.

    ``residual`` names the fields whose validator was declared as prose. Those
    are still a text channel, capped but not closed, and belong in display
    positions rather than instruction positions.
    """

    fields: dict[str, Any]
    origin: str
    residual: frozenset[str] = frozenset()
    dropped: frozenset[str] = frozenset()

    def for_generation(self) -> dict[str, Any]:
        """The typed fields, safe to render into a generation context.

        Excludes the prose fields. Everything returned here has survived a
        validator that a text payload cannot pass.
        """
        return {k: v for k, v in self.fields.items() if k not in self.residual}

    def display_fields(self) -> dict[str, Any]:
        """The prose fields, for showing to a person.

        Never put these where a model reads them as direction.
        """
        return {k: v for k, v in self.fields.items() if k in self.residual}
