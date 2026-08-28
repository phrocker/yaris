# YARIS ( Yet Another Resource Isolation Service )

Parse untrusted files in an isolated worker, and control which tools are bound
when a model reads the result.

`yaris` is a worker pod that does the parsing, plus a client library that keeps
the result tagged with its origin so it can be routed away from tools that
write.

## The two problems

**Hostile bytes** target the parser. Decompression bombs, unbounded loops, and
memory-safety bugs in native parsing code. If the parser runs in the same
process as your credentials, a parser exploit reaches those credentials. Chrome
has rendered PDFs in a separate low-privilege process for over a decade for
this reason.

**Hostile content** targets the model. A structurally valid file whose text is
written to instruct your agent. There is no parser bug involved and nothing
malformed to detect, so a sandbox passes the content through unchanged. What an
attacker gains is the set of tools bound to the call.

## Install

Not published to PyPI yet. Install from source:

```bash
git clone https://github.com/phrocker/yaris && cd yaris
pip install -e ".[pdf]"
```

## Use

```python
import os
import yaris

yaris.configure(
    worker_url=os.environ["YARIS_WORKER_URL"],
    safe_tools={"get_balance", "list_transactions"},
)

doc = yaris.parse(upload_bytes)          # parsed in a pod with no secrets,
                                         # no cloud identity, no egress
if doc:
    text = yaris.safe_text(doc, tools=agent.tools)
    # raises UnsafeToolBinding if the agent holds a tool that can act
```

`safe_tools` is an allowlist, so a tool that nobody has classified is treated
as capable of acting. Adding `transfer_funds` later without updating the
allowlist produces a refusal rather than a silent pass.

Where raising is impractical in an existing codebase, reduce the tool set
instead:

```python
tools = yaris.safe_tools_for(doc, agent.tools)   # the read-only subset
agent.run(yaris.text_of(doc), tools=tools)
```

The extracted text still contains whatever the attacker wrote, but the tools it
tries to invoke are not bound to the call.

Tools may be plain strings, objects with a `.name`, or the OpenAI function
dict shape. All three are handled.

### Extracting fields: the typed bottleneck

Removing tools stops an injection acting. It does not stop one changing what
the model *says*, which matters when a model reads the document and something
downstream writes the result to a database or turns it into advice.

The answer is to keep the two apart. One stage reads the document and returns
typed fields; the next stage acts on those fields and never sees the text.

```python
from yaris import schema as s

STATEMENT = {
    "ending_balance": s.number(),
    "statement_date": s.date(),
    "account_type": s.one_of(("checking", "savings"), default="other"),
    "institution":   s.text(max_length=60),      # prose: display-only
}

doc    = yaris.parse(upload_bytes)
fields = doc.constrain(STATEMENT, extract=my_model_call)

fields.for_generation()   # typed values, safe to render downstream
fields.display_fields()   # the prose fields, for showing to a person
fields.dropped            # what failed validation
```

A typed field closes the prose channel: a value that must parse as a number or
a date cannot carry an instruction. The attacker still chooses the number -- a
type discharges the channel, not the influence. Validators reject rather than
coerce, so anything that does not fit becomes `None` and lands in `dropped`.

`s.text()` is the exception and is reported in `residual`. A length cap limits
a payload without removing one, since a short instruction is still an
instruction. Keep those values out of instruction positions.

`extract` is yours, so any provider works. Two things are required of it and
neither can be enforced from inside `yaris`: it must have **no tools bound**,
because it is reading an untrusted document and is therefore the parser; and it
should see **only the document**, not account data or anything else worth
manipulating.

What `constrain` does enforce is the boundary after it. `Constrained` has no
route back to the text, so stage 2 cannot be handed the document by accident.

`examples/two_stage_extraction.py` runs the whole path, with a stub extractor
by default and `--live` against a real model.

### Why `Untrusted` is not a string

```python
f"Summarize: {doc}"      # TypeError
```

A `str` subclass would end up inside an f-string prompt with no check applied.
Reading the text requires passing the tool list, which is what invokes the
policy check.

## Deploy

```bash
docker build -t yaris-worker:latest worker/
kubectl apply -k deploy/manifests/
# or:
helm install yaris-worker deploy/chart      # release name matching the chart
                                            # name keeps resources as
                                            # "yaris-worker" rather than
                                            # "<release>-yaris-worker"
```

The manifests are plain Kubernetes with no cloud-specific resources. The worker
runs with no secrets, no cloud identity binding, no service-account token, and
DNS-only egress. See [docs/PLATFORMS.md](docs/PLATFORMS.md) for the identity
annotations and sandbox runtimes on AKS, EKS, GKE, and self-managed clusters.

### Wiring the caller

Two things are required on the application side, and getting either wrong
produces a hang rather than an error.

**Point it at the worker Service.** With the kustomize manifests the Service is
`yaris-worker`, so within the same namespace:

```
YARIS_WORKER_URL=http://yaris-worker
```

Across namespaces, or under Helm where the name is release-dependent, use the
FQDN. `helm install` prints the exact value.

```
YARIS_WORKER_URL=http://yaris-worker.<namespace>.svc.cluster.local
```

**Label the calling pods.** The NetworkPolicy admits ingress only from pods
matching `app.kubernetes.io/name: yaris-app`. A denial is silent -- the
connection times out rather than being refused -- so this is the first thing to
check if calls hang. Either apply that label to your application, or set
`callerSelector` in the chart values (or the ingress `podSelector` in
`deploy/manifests/networkpolicy.yaml`) to labels your pods already carry.

`deploy/manifests/example-caller.yaml` shows both, and is a reference rather
than something the kustomization applies.

## Adding a parser

Parsers for PDF, images, spreadsheets (xlsx/xls), documents (docx/pptx), and
plain text and CSV ship with it. A parser is a module with one function:

```python
# worker/parsers/myformat.py
def parse(data: bytes) -> dict:
    import some_native_library
    ...
    return {"text": extracted}
```

Register it in `worker/parsers/__init__.py`. The registry is an allowlist
because the parser name arrives over HTTP, and passing attacker-controlled
strings to `import_module` would turn a parser selector into arbitrary module
loading.

The topology is not specific to PDFs. Image decoders, XML parsers, archive
extractors, font parsers, and office format readers present the same problem.

## What this does not do

It does not stop a container escape through a kernel bug. That is the one
structural gap in the threat model, and closing it means setting
`runtimeClassName` to a sandboxed runtime. Every major managed Kubernetes
offers one; see [docs/PLATFORMS.md](docs/PLATFORMS.md).

It does not stop an injection whose objective is to change what the model says
rather than what it does. Removing tools limits the agent's actions, not its
output, so manipulated advice shown to a user is still possible.

It is not a better text extractor. [Apache Tika](https://tika.apache.org/),
`docling-serve`, and `unstructured-api` all extract more accurately than the
bundled parsers. Run one of them inside the worker in place of the bundled ones.

[THREAT_MODEL.md](THREAT_MODEL.md) lists what each layer stops, what it does
not, and the known weaknesses in this implementation.

## Prior art

The isolation half of this is well established. Chrome sandboxes its PDF
process. Tika forks a child process that restarts on OOM or timeout. gVisor,
Kata, Firecracker, and nsjail are the standard tools for the boundary, and all
of them are stronger than a subprocess with rlimits.

[ARMO argues](https://www.armosec.io/blog/sandboxing-ai-agents-gke-workload-identity/)
that sandboxes and workload identity produce false confidence for AI agents,
because neither detects an agent misusing permissions it legitimately holds.
Their proposed answer is behavioral detection: monitor the agent at runtime and
flag anomalous tool use.

`yaris` reduces what there is to monitor by not binding the tool in the first
place. The two approaches operate at different points and can run together.

The content half has closer prior art, and `yaris` is a smaller take on it
rather than a new idea. Simon Willison's
[dual-LLM pattern](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)
separates the model that reads untrusted input from the one that holds tools,
and his
[lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)
names the combination -- untrusted content, private data, and the ability to
act -- that turns an injection into a breach. Google DeepMind's
[CaMeL](https://arxiv.org/abs/2503.18813) goes furthest: a capability tag rides
each value and an interpreter, not the model, decides whether a given piece of
data may reach a given tool.

`yaris` is deliberately less than CaMeL, in two ways worth stating plainly. The
origin is a single label rather than a per-value capability, so it cannot
express "send this to the address the user named, but not the one the document
named" -- that whole class is refused, and the escape is a human confirmation
step. And the tag is carried by convention: `Untrusted.derive` threads it
through a transform and `.constrain` discharges a field by typing it, but
nothing forces either call, where CaMeL's interpreter tracks the flow for you.
What `yaris` offers instead is a small surface -- no interpreter, no framework,
a wrapper that is deliberately *not* a `str` and one allowlist check at the
point content leaves it -- together with the boundary-1 sandbox that the
content-side work does not address. The escape hatches (`.value`, `text_of`)
are real: the guarantee holds at the checked boundary, not against a caller who
reaches around it.

## License

Apache 2.0.
