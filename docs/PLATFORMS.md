# Platform notes

The core manifests are plain Kubernetes. Nothing in `deploy/` requires a
specific cloud. These are the two places platforms differ.

## Identity: what NOT to attach

The worker is useful to an attacker only in proportion to what it holds. On
every managed platform, a single annotation is what binds a pod to a cloud
identity. Do not add it to the worker's ServiceAccount.

| Platform | The annotation to leave off |
|---|---|
| AKS | `azure.workload.identity/client-id` |
| EKS | `eks.amazonaws.com/role-arn` |
| GKE | `iam.gke.io/gcp-service-account` |
| Self-managed | Whatever your federation controller consumes |

`automountServiceAccountToken: false` removes the Kubernetes API credential
too. It is set on both the ServiceAccount and the pod spec, because either
alone can be overridden.

The instance metadata service sits at `169.254.169.254` on all three clouds and
is a common target after an RCE. The egress policy blocks it because the policy
allows only DNS, rather than because it denies that address specifically. An
allowlist covers endpoints you did not think to enumerate.

## Sandboxing: closing the last row

Set `runtimeClassName` on the worker Deployment, or `runtimeClassName` in the
chart values.

| Platform | Mechanism | What it costs |
|---|---|---|
| **AKS** | Pod Sandboxing — Kata Containers on Cloud Hypervisor | Azure Linux node pool, Gen2 VM sizes with nested virtualization |
| **EKS** | Fargate — a Firecracker microVM per pod | Nothing. It is the default isolation model on a Fargate profile |
| **GKE** | GKE Sandbox — gVisor | Per-Pod request on Autopilot; a dedicated node pool on Standard |
| **Self-managed** | Kata or gVisor as a RuntimeClass | Install the runtime on nodes, define the RuntimeClass |

If the worker is the only workload you sandbox, the cost is one node pool or
one Fargate profile. This is the only row in the threat model with an empty
"stops" column, which is why it is worth the configuration change.

Check the current RuntimeClass name for your platform before copying these.
The names have changed across releases on more than one cloud.

## DNS selector labels

The egress rule pins DNS to the resolver pods by label. Most distributions use
`k8s-app: kube-dns`; some use `coredns`. Both are matched by default. Confirm
with:

```bash
kubectl -n kube-system get pods --show-labels | grep -i dns
```

A rule permitting any destination on port 53 allows a compromised worker to
reach an attacker-controlled pod listening on that port, which defeats the
egress restriction entirely. Pin the selector.

Clusters running NodeLocal DNSCache also need its link-local address added as
an `ipBlock` in the egress rule.
