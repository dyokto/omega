# Kyverno, Gatekeeper and Omega

Kyverno and Gatekeeper decide whether a Kubernetes object may be written. Omega decides whether an identity may perform an action, on every request. The two answer different questions at different times, and a cluster that runs Omega should still run one of them: some of Omega's guarantees depend on which pods and objects the API server lets in. This page says which decision belongs where. [`examples/admission`](../examples/admission/) runs every policy on it.

## Which decision belongs where

| Decision | When it is made | Who makes it | Why there |
| --- | --- | --- | --- |
| Which SPIFFE ID a cert-manager `Certificate` issued by `OmegaIssuer` or `OmegaClusterIssuer` may ask for | Object write | Kyverno or Gatekeeper | The issuer takes the SPIFFE ID from the CSR's first URI SAN and the control plane signs any ID that parses ([issuer README](../examples/operator/issuer/README.md#known-limitations)). Only admission sees the `Certificate` and its namespace together |
| Which pods may mount the Workload API through a `csi.spiffe.io` volume | Object write | Kyverno or Gatekeeper | Once the CSIDriver exists any pod in any namespace can mount it, and the agent attests the caller, not the mount ([threat model S4](threat-model.md#s4-obtaining-another-workloads-identity-through-the-spiffe-csi-driver)) |
| Which pods may mount the agent's socket directory as a hostPath | Object write | Kyverno or Gatekeeper | A pod that can write the directory can replace `agent.sock` and answer Workload API calls in the agent's place |
| Which pods may run as a UID listed in `agent.uidMap` | Object write | Kyverno or Gatekeeper (`securityContext.runAsUser`) | Without the Kubernetes workload attestor the agent attests by UID alone ([threat model S1](threat-model.md#s1-spoofing-a-workload-identity-to-the-agent)) |
| Who may create `OmegaDomain`, `OmegaIssuer` and `OmegaClusterIssuer` objects | Object write | Kubernetes RBAC | The operator creates the domain, with its `spec.admins`, under its own authority; anyone who may create the object acts with it |
| Who holds a pod identity under the Kubernetes attestors | Pod creation | Kubernetes RBAC on the namespace and service account | Both attestors name a pod by `{namespace}` and `{serviceaccount}` from the API server ([ADR 0020](adr/0020-agent-side-kubernetes-workload-attestor.md)). A template that uses `{podname}` also trusts whoever names the pod, which admission can restrict |
| Whether an identity may perform an action on a resource | Every request | Omega, AuthZEN `POST /access/v1/evaluation` with Cedar | The request carries the caller's SVID-derived identity and the resource, which no admission controller sees. The decision is recorded in Omega's audit chain |
| Whether an agent may call a tool for a person | Every request | Omega, the policy gate on token exchange and ID-JAG ([id-jag.md](id-jag.md)) | Delegation happens at runtime, outside the Kubernetes API |

The split follows from where each component sits. An admission controller runs once, when an object is created or changed, and sees the object and the user who wrote it. It never sees a call between two services. Omega's PDP runs on each call and sees the caller's identity, the action and the resource, but not how the caller came to hold that identity. So admission controls who can get an identity, and Omega controls what the identity may do.

Omega does not ship an admission webhook, and does not plan to: Kubernetes admission is an adjacent product in the sense of rule 4 of [design-philosophy.md](design-philosophy.md), so Omega supplies the policies as examples and leaves enforcement to Kyverno or Gatekeeper.

## Admission side: bind Certificate SPIFFE IDs to the namespace

This Kyverno `ValidatingPolicy` refuses a `Certificate` for an Omega issuer unless every entry in `spec.uris` is under `spiffe://omega.local/k8s/<its namespace>/`. That is the prefix both Kubernetes attestors use by default (`--k8s-svid-template` on the server, `--k8s-workload-svid-template` on the agent), so a `Certificate` cannot name a workload of another namespace, and the trailing `/` keeps namespace `pay` from claiming `payments`.

```yaml
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: omega-certificate-spiffe-id
spec:
  validationActions: [Deny]
  matchConstraints:
    resourceRules:
      - apiGroups: [cert-manager.io]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [certificates]
  matchConditions:
    - name: omega-issuer
      expression: object.spec.issuerRef.?group.orValue('') == 'omega.kanywst.github.io'
  variables:
    - name: prefix
      expression: "'spiffe://omega.local/k8s/' + object.metadata.namespace + '/'"
  validations:
    - expression: >-
        object.spec.?uris.orValue([]).size() > 0 &&
        object.spec.uris.all(u, u.startsWith(variables.prefix) && u.size() > variables.prefix.size())
      messageExpression: >-
        'spec.uris of a Certificate issued by Omega must be SPIFFE IDs under ' + variables.prefix
```

It is written for Kyverno 1.20, which no longer enforces `kyverno.io/v1` `ClusterPolicy` ([Upgrading to Kyverno v1.20](https://kyverno.io/docs/installation/upgrading/)). Change `omega.local` to your trust domain.

The policy covers `Certificate` objects. A user who may create `CertificateRequest` objects directly sends a CSR that the policy never reads, so grant `create` on `certificaterequests` only to cert-manager, or approve requests with cert-manager's [approver-policy](https://cert-manager.io/docs/policy/approval/approver-policy/) instead of its default approver.

## Admission side: who reaches the Workload API socket

This Gatekeeper `ConstraintTemplate` refuses a pod that mounts a `csi.spiffe.io` volume outside the listed namespaces, or mounts the agent's socket directory, a parent of it or a path under it as a hostPath. Rego v1 in a template needs Gatekeeper 3.19 or later ([ConstraintTemplates](https://open-policy-agent.github.io/gatekeeper/website/docs/constrainttemplates/)).

```rego
package omegaworkloadapiaccess

violation contains {"msg": msg} if {
  some vol in input.review.object.spec.volumes
  vol.csi.driver == "csi.spiffe.io"
  ns := input.review.object.metadata.namespace
  not ns in {n | some n in input.parameters.csiNamespaces}
  msg := sprintf("volume %q mounts the Omega Workload API through csi.spiffe.io; namespace %q is not in csiNamespaces", [vol.name, ns])
}

violation contains {"msg": msg} if {
  some vol in input.review.object.spec.volumes
  host := clean(vol.hostPath.path)
  some dir in input.parameters.socketHostPaths
  overlaps(host, clean(dir))
  msg := sprintf("volume %q mounts hostPath %q, which overlaps the Omega agent's socket directory %q; mount the Workload API with a csi.spiffe.io volume instead", [vol.name, vol.hostPath.path, dir])
}
```

`clean` and `overlaps` are in [`template.yaml`](../examples/admission/gatekeeper/template.yaml). The constraint sets the parameters and exempts the namespace the chart's agent and CSI driver run in, since both mount the directory:

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: OmegaWorkloadAPIAccess
metadata:
  name: omega-workload-api
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: [Pod]
    excludedNamespaces: [omega-system]
  parameters:
    socketHostPaths: [/run/omega, /var/run/omega]
    csiNamespaces: [payments]
```

`socketHostPaths` is the chart's `agent.hostSocketPath`. The check compares paths as written, so a node where another path leads to the same directory (a bind mount, a symlink other than `/var/run`) needs that path listed too.

## Runtime side: what an admitted identity may do

Admission has decided that only pods of `payments`, and `Certificate` objects in `payments`, can hold an identity under `spiffe://omega.local/k8s/payments/`. With the domains `k8s` and `k8s.payments` created (by `OmegaDomain` objects or `POST /v1/domains`), every such identity is in `Domain::"k8s.payments"` ([domains.md](domains.md)), and one Cedar policy covers them:

```cedar
@id("payments-may-write-ledger")
permit (
  principal in Domain::"k8s.payments",
  action == Action::"write",
  resource == Ledger::"main"
);
```

A service that holds the ledger asks Omega on each call, with the caller's SPIFFE ID from its mTLS peer certificate:

```bash
curl -sS -X POST http://127.0.0.1:8080/access/v1/evaluation \
  -H 'Content-Type: application/json' \
  -d '{"subject":{"type":"Spiffe","id":"spiffe://omega.local/k8s/payments/ledger"},
       "action":{"name":"write"},"resource":{"type":"Ledger","id":"main"}}'
# {"decision":true,...}
```

The same request for `spiffe://omega.local/k8s/media/web` is denied. That decision depends on the admission policies: Cedar trusts the SPIFFE ID's path, and the Kyverno policy is what stops a `Certificate` in another namespace from claiming a `payments` path.

## Run the examples

```bash
make -C examples/admission demo
```

It runs `kyverno test` and `gator verify` from the upstream release images (Docker, no cluster) against allowed and refused sample objects, then starts `omega server` with the Cedar policy above and checks both decisions. CI runs it on every pull request.
