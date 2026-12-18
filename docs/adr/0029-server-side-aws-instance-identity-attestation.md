# ADR 0029: Server-side attestation of EC2 instances by their instance identity document

## Status

Accepted.

## Context

Under `--require-auth` a caller needs an SVID to get an SVID, so the first one has to come from an enrollment path that carries its own proof. Omega has two: `POST /v1/attest/k8s` (a projected ServiceAccount token checked with `TokenReview`) and `POST /v1/oidc/exchange` (an ID token from a configured IdP). A virtual machine on EC2 has neither. What it has is the instance identity document: JSON naming the account, region, instance, AMI and launch time (`pendingTime`), signed by AWS and readable from the instance metadata service. SPIRE's `aws_iid` node attestor is built on the same document.

The document is not a short-lived token. It stays the same for the life of a launch and carries no audience and no nonce, so anything that reads it once can present it again. AWS publishes three signatures over it: a DSA PKCS #7 (`pkcs7`), a bare RSA signature (`signature`) and an RSA-2048 PKCS #7 with SHA-256 (`rsa2048`), each with its own per-region certificate.

## Decision

1. **The server attests, at `POST /v1/attest/aws-iid`, next to `POST /v1/attest/k8s`.** The request carries the `rsa2048` body and a CSR, and the response has the same shape as the Kubernetes path. The route is `issuingOnly(leaderOnly(...))` and not behind `requireSPIFFEAuth`, like the other enrollment paths. The SPIFFE ID comes from `--aws-iid-svid-template` over `{account_id}`, `{region}` and `{instance_id}`; each value must be a single path segment and the result must be in the trust domain.
2. **RSA-2048 only, with the certificate the operator configures.** DSA and SHA-1 are not accepted. `--aws-iid-cert region=path` loads AWS's RSA-2048 certificate per region; the region in the document picks it, any certificates inside the message are discarded, and the message must have exactly one signer with SHA-256 and RSA, which is what AWS documents for this signature. The parser accepts BER, whose nested indefinite lengths cost time quadratic in their size, so a signature over 8 KiB is refused before it is parsed. The certificates are not embedded in the binary: AWS adds regions and has rotated certificates before, and an embedded copy would make a release the unit of change for both. The map of configured regions is the region allowlist; `--aws-iid-account` is required.
3. **Each document enrolls once.** omega records each instance (account, region and instance ID) with the highest `pendingTime` it has accepted (`attested_nodes`, in the same database as everything else, so every replica and every restart sees it). A document is accepted only when its `pendingTime` is later than the record; the comparison and the write are one `INSERT ... ON CONFLICT DO UPDATE ... WHERE` statement, so two concurrent requests cannot both win. Stopping and starting the instance produces a later `pendingTime` and so a document that enrolls again; nothing else does. The record is written before the CSR is signed, so a replay costs no issuance, which matters with a CA that bills per certificate; if signing fails, or the enrollment's audit record cannot be written, the claim is put back (the previous `pendingTime` restored), so a CA or database outage does not spend the document and no SVID goes out unaudited.
4. **Renewal is not attestation.** An enrolled instance renews with `POST /v1/svid` over mutual TLS, which under `--require-auth` lets a caller obtain its own identity only. omega has no agent-eviction API, so there is no way for an operator to re-admit a document; stop and start is the recovery path.
5. **Documents are fresh by default.** `--aws-iid-max-age` (1h by default) refuses documents whose `pendingTime` is older than the limit. The document never expires and the one-time claim only stops a second use, so without the limit a document copied from a log, a snapshot or an instance that never enrolled would enroll whenever it turned up. An instance that enrolls later than the limit after starting, such as one running before omega was deployed, needs a stop and start or a larger limit; `0` turns the check off. A `pendingTime` more than a minute in the future is always refused.

## Consequences

Easier:

- An EC2 instance enrolls with nothing but IMDS access and no AWS API call on either side; omega does not need AWS credentials.
- Rejections are audited as `attest.aws_iid` `deny` rows with the reason, enrollments with the account, region, instance, AMI and `pendingTime`.

Harder:

- Operators copy a certificate per region from the AWS documentation and must add one when they expand to a new region.
- First use wins. A process on the instance, or a server-side request forgery that reaches IMDS, can enroll before the intended workload does, and the intended workload is then refused until the instance is stopped and started. Requiring IMDSv2 and enrolling at boot narrows this; it is the same trade SPIRE's `aws_iid` makes.
- The identity is the instance's. The document cannot tell processes on one instance apart.
- Whoever can write the database can delete a record and so re-enable a used document.
- No instance-profile or tag selectors: omega would have to call EC2 `DescribeInstances` with credentials, and the document's fields are what the template can use.

## Scope fit

Rule 3 in [design-philosophy.md](../design-philosophy.md): *"Is it an upstream system Omega depends on but does not own?"*

Yes. The workload attestor is a Plugin-layer seam that names EC2 among its implementations, and the fact it relies on, AWS's signature over the document, belongs to AWS. This is the EC2 implementation of that seam on the server, next to the Kubernetes one.
