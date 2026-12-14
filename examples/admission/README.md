# Admission policies for Omega

Kyverno and Gatekeeper policies that close the gaps Omega leaves to admission control, and the Cedar policy that works next to them. [docs/admission.md](../../docs/admission.md) explains which decision belongs to which side.

| File | Engine | What it refuses |
| --- | --- | --- |
| `kyverno/omega-certificate-spiffe-id.yaml` | Kyverno 1.20 `ValidatingPolicy` | A cert-manager `Certificate` for an Omega issuer whose `spec.uris` names a SPIFFE ID outside `spiffe://omega.local/k8s/<its namespace>/` |
| `gatekeeper/template.yaml`, `gatekeeper/constraint.yaml` | Gatekeeper 3.19+ `ConstraintTemplate` (Rego v1) | A pod that mounts `csi.spiffe.io` outside `csiNamespaces`, or mounts the agent's socket directory (or a parent of it, or a path under it) as a hostPath |
| `policies/payments.cedar` | Omega (Cedar) | Not admission: lets identities in `Domain::"k8s.payments"` write `Ledger::"main"` |

## Run

```bash
make demo
```

The demo runs `kyverno test kyverno/` and `gator verify gatekeeper/...` from the upstream images (`ghcr.io/kyverno/kyverno-cli:v1.20.0`, `openpolicyagent/gator:v3.24.0`), so it needs Docker but no cluster. Each sample object is asserted to pass or fail. It then starts `omega server` with `policies/` and checks that the payments identity may write the ledger and a media identity may not. `omega` must be on `PATH` (`make build` at the repository root).

## Install in a cluster

```bash
# Kyverno
kubectl apply -f kyverno/omega-certificate-spiffe-id.yaml

# Gatekeeper: the template first, then the constraint once its CRD exists.
kubectl apply -f gatekeeper/template.yaml
kubectl wait --for=condition=established crd/omegaworkloadapiaccess.constraints.gatekeeper.sh
kubectl apply -f gatekeeper/constraint.yaml
```

Before applying, set your trust domain in the Kyverno policy (`omega.local`), and in the constraint the agent's namespace (`excludedNamespaces`), its `agent.hostSocketPath` (`socketHostPaths`) and the namespaces whose pods may mount `csi.spiffe.io` (`csiNamespaces`).
