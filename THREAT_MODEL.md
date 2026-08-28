# Threat model

This table exists so you can tell which layers carry the weight and which are
secondary. Two of the six do most of the work.

## Boundary 1 — hostile bytes

| Layer | Stops | Does not stop |
|---|---|---|
| **Resource limits**<br>`RLIMIT_AS`, `RLIMIT_CPU`, wall clock, page and byte caps | Denial of service: decompression bombs, runaway loops, parser hangs. Every failure path returns an empty result. | Code execution. An exploit runs normally within the limits. This layer addresses availability only. |
| **Separate pod**<br>no secrets mounted; worker never imports the application | Reading credentials out of process memory, environment variables, or `/proc`. They are not present in the worker. | Access to anything already in the worker image, including other uploads being processed on the same pod. |
| **Identity starvation**<br>no cloud identity binding, no service-account token | Cloud credential theft and the instance-metadata pivot, which is the usual next step after an RCE. There is no token to mint and no API to reach. | Code execution inside the pod. It removes what an attacker gains, not the initial access. |
| **Network policy**<br>ingress from the app only; egress DNS-only, pinned to the resolvers | Exfiltration and command-and-control. Data the attacker reads has no route out. | The response the worker returns to the application, which remains a channel back into the trusted zone. |
| **Container hardening**<br>seccomp, drop ALL, read-only rootfs, non-root | Straightforward privilege escalation and persistence, and it raises the cost of a kernel escape. | A determined kernel exploit. `RuntimeDefault` seccomp is a broad allowlist rather than a parser-specific one. |
| **Absent: syscall sandbox**<br>gVisor, Kata, Firecracker | — | Container escape via a kernel bug. This is the one gap in the model. Closing it means setting `runtimeClassName`; see [docs/PLATFORMS.md](docs/PLATFORMS.md). |

The design assumes the parser will eventually be compromised and limits what
that compromise yields. It does not prevent compromise, and nothing here should
be read as claiming otherwise.

Identity starvation and network policy account for most of the protection.
Neither requires additional infrastructure, so they are the two to implement
first if you are adopting this incrementally.

## Boundary 2 — hostile content

No layer in the table above affects this. A structurally valid document whose
text is written to instruct your model passes through every one of them intact.

The common mitigation is a scrubber that strips suspicious phrasing before the
text reaches the model. It raises the cost of an attack and is worth keeping.
It is also pattern-matching against an adversary writing natural language, and
when it misses, the text continues downstream with nothing else checking it.

`yaris` adds a second mitigation that fails closed. Extracted text carries its
origin, and the origin determines which tools may be bound to the context it
enters:

```python
# The injection reaches a model that holds write tools.
agent.run(scrub(text), tools=[get_balance, create_goal, transfer_funds])

# The write tools are not bound, so the injection has no
# capability available to it.
doc = yaris.parse(upload_bytes)
agent.run(yaris.safe_text(doc, tools=READ_ONLY), tools=READ_ONLY)
```

The allowlist denies by default, so a tool that has not been classified is
treated as capable of acting.

### The cost

This restricts what the agent can do. Parsing a bank statement is usually
worthwhile because you intend to act on the result, and under this rule the
agent cannot perform that action itself.

The workaround is a confirmation step: the model proposes an action, a person
approves it, and trusted application code performs the write with the model out
of the loop. That adds latency and a UI surface, and for some workflows it is
not a worthwhile trade.

### What it does not address

An injection whose objective is to change what the model *says* rather than
what it does. Removing tools has no effect on manipulated advice shown to the
user who uploaded the document.

The typed bottleneck in the next section covers most of this, and the rest
splits into two problems with different answers.

**The prose channel is closed by `constrain`.** Where the pipeline is
extraction followed by generation, the generating stage can be handed typed
fields only. A `Decimal` or a date cannot carry an instruction, so there is no
route for injected text to reach the context that writes the advice. Fields
declared with `schema.text` are the exception, stay in `residual`, and belong
in display positions rather than in a prompt.

**Value manipulation is not closed by anything here.** The attacker still
chooses the numbers, and a fabricated balance produces advice that is sincere
and wrong. Typing discharges the channel, not the influence. The answer is to
ground the output against data the application already trusts -- comparing an
uploaded statement's figures against a linked account's, for instance, and
surfacing the disagreement -- and that needs the application's own data, so it
cannot live in this library.

**Answering questions about the document cannot be closed at all.** If a user
asks what an uploaded file says, a truthful answer conveys attacker-chosen
content by construction. Suppressing it would be answering a different
question. The mitigation is provenance shown to the reader: make clear which
claims came from an upload and which came from a source you trust, so the
person weighing the advice knows which is which.

## Extracting entities and storing them

A pipeline that uses a model to pull fields out of a document and writes those
fields to a database has a problem the sections above do not cover. The stored
row loses the fact that its contents came from an upload. A later prompt reads
that row as ordinary application data and renders it into a context, and the
document's text executes there instead of at upload time.

This is the same shape as stored XSS. The payload is written once and fires
later, in a code path that has no visible connection to the upload.

Four things address it.

**The extraction model gets no tools.** A model reading an untrusted document
is performing the parse, and it should be as capability-free as the process
doing a parse. This is a pure text-to-JSON transform, so bind nothing to it and
assert that at the call site.

**Validate against a strict schema and reject rather than coerce.** The
extractor's output is attacker-influenced, so treat it the way you would treat
a form submission from the internet. Typed fields are largely self-sanitizing:
a date that must parse as a date, or an amount that must be a `Decimal` within
a plausible range, cannot carry an instruction. Free-text fields such as payee,
description, and memo carry the payload, so cap their length and know which
ones they are.

**Carry the origin through every transform.** `Untrusted.derive` exists for
this. Text extracted from a document, a dict of entities extracted from that
text, and a summary generated from those entities all share one origin:

```python
page   = yaris.parse(upload_bytes)
fields = page.derive(extractor.run(page.value))   # still untrusted
```

**Record the origin next to the value.** A column holding untrusted-derived
content needs a sibling column saying so, or a table-level convention that
makes it obvious. Reconstruct the `Untrusted` wrapper when the row is read
back, and the tool policy applies to the second prompt the same way it applied
to the first.

### When there is no parse step

Content sent directly to a vision model never passes through the worker. The
model reads the image itself, so there is no extraction step for a tag to
attach to, and the transcription that comes back is whatever the image said.

```python
page = yaris.untrusted(vision_model.read(image_bytes))
```

Uploaded images deserve attention here: they are the easiest input for an
attacker to control, and a pipeline that sanitizes extracted PDF text often has
no equivalent step on the vision path.

## Known weaknesses in this implementation

**The worker is unauthenticated by default.** Set `YARIS_AUTH_TOKEN` to require
a bearer token. Without it, any workload the NetworkPolicy admits can call
`/parse`. Startup logs the current state either way.

**NetworkPolicy requires an enforcing CNI.** Calico, Cilium, or a managed
equivalent. Without one, the object is accepted by the API server and never
enforced. Confirm that yours enforces it.

**`setrlimit` is best-effort.** Failures are logged rather than fatal, since an
unsupported limit should not break extraction. The consequence is that this
layer can be absent at runtime. `run_isolated` logs when a limit did not apply,
and that log line is worth alerting on.

**The local fallback collapses most of this threat model.** With no `YARIS_WORKER_URL`,
parsing runs in the caller's process. The resource limits still apply and every
other row of the table stops applying. It requires
`YARIS_ALLOW_LOCAL_FALLBACK=1` and raises otherwise, so production cannot reach
it without an explicit configuration change. `RLIMIT_AS`/`RLIMIT_CPU` and the
cgroup reads are Linux facilities, so on a macOS or Windows dev host even that
last row is best-effort: the fallback bounds little there and is for
convenience, not isolation.

**Scope.** The bundled PDF parser reads the text layer only, so scanned
documents return empty rather than triggering OCR. The page and character caps
are sized for documents of a few dozen pages, and raising them changes the
memory and CPU calculations described above.
