# AWS instance identity attestation

`--aws-iid-attest` lets an EC2 instance get its first X.509-SVID from `POST /v1/attest/aws-iid` by presenting its signed [instance identity document](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-identity-documents.html). omega checks the signature against AWS's public certificate for the instance's region, checks the account against an allowlist, and derives the SPIFFE ID from the document, not from the request. It never calls AWS. Like `POST /v1/attest/k8s`, the route is an enrollment path: it stays open to callers without a client SVID under `--require-auth` when the listener runs with `--client-cert-optional`, and after enrolling the instance renews through `POST /v1/svid` with its SVID ([ADR 0029](adr/0029-server-side-aws-instance-identity-attestation.md)).

## Configuration

AWS publishes three signatures for the document. omega accepts the RSA-2048 one only (`/latest/dynamic/instance-identity/rsa2048`, PKCS #7 signed data with RSA and SHA-256). Copy the **RSA-2048** certificate for each region your instances run in from [AWS public certificates for instance identity document signatures](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/regions-certs.html) into a PEM file. The DSA and plain RSA certificates on the same page are for the other two signatures and are refused.

```bash
omega server \
  --trust-domain example.com \
  --tls-cert /etc/omega/tls.pem --tls-key /etc/omega/tls-key.pem \
  --require-auth --client-ca /etc/omega/client-ca.pem --client-cert-optional \
  --aws-iid-attest \
  --aws-iid-cert us-east-1=/etc/omega/aws-iid/us-east-1.pem \
  --aws-iid-cert eu-west-1=/etc/omega/aws-iid/eu-west-1.pem \
  --aws-iid-account 111122223333 \
  --aws-iid-svid-template 'spiffe://example.com/aws/{account_id}/{region}/{instance_id}'
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--aws-iid-attest` | `false` | Serve `POST /v1/attest/aws-iid` |
| `--aws-iid-cert` | required | `region=path` to that region's RSA-2048 certificate (a smaller RSA key or an expired certificate is refused at startup); repeat per region. A document from a region with no certificate is refused, so this is also the region allowlist |
| `--aws-iid-account` | required | Account IDs whose instances may enroll; repeat or comma-separate |
| `--aws-iid-max-age` | `1h` | Refuse a document whose `pendingTime` is older than this. Raise it if instances enroll later than an hour after starting; `0` turns the check off |
| `--aws-iid-svid-template` | `spiffe://omega.local/aws/{account_id}/{region}/{instance_id}` | SPIFFE ID template; placeholders `{account_id}`, `{region}`, `{instance_id}`. The result must be in `--trust-domain`, which is checked at startup. Without `{instance_id}` every instance in the account and region gets the same ID |

## Enrolling an instance

On the instance, with IMDSv2:

```bash
TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
RSA2048=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/dynamic/instance-identity/rsa2048)
openssl ecparam -name prime256v1 -genkey -noout -out svid.key
openssl req -new -key svid.key -subj /CN=instance -out svid.csr
jq -n --arg sig "$RSA2048" --rawfile csr svid.csr '{rsa2048: $sig, csr: $csr}' |
  curl -s https://omega.example.com/v1/attest/aws-iid \
    -H 'content-type: application/json' --data @-
```

The body is the base64 that IMDS returns; the `-----BEGIN PKCS7-----` armor from AWS's verification steps is accepted too. The document travels inside the PKCS #7 message, so it is not sent separately. The response carries `spiffe_id`, `svid`, `bundle` and `expires_at`, as `POST /v1/attest/k8s` does.

## Checks

1. The signature is at most 8 KiB (IMDS returns about 1.5 KiB). The PKCS #7 message has one signer, uses SHA-256 and RSA, and carries the document. Its `region` picks the certificate; certificates inside the message are ignored, and the signature must verify against the configured one, which must be within its validity period at the time of the request ([verify the instance identity document](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/verify-iid.html) describes the same check with `openssl smime -verify`).
2. `accountId` is on `--aws-iid-account`.
3. `pendingTime` is not more than a minute in the future, and not older than `--aws-iid-max-age`.
4. The rendered SPIFFE ID is in the trust domain and the CSR is well formed.
5. The instance (account, region and instance ID) and its `pendingTime` are recorded. A document is accepted only if its `pendingTime` is later than any recorded for the same instance, so each document enrolls once and an older one never does. The record is written before the SVID is signed, so a replay costs no issuance; if signing fails (`502`) or the enrollment cannot be written to the audit log (`500`), the record is put back and the same document can be tried again.

A rejection is answered with `401`. A document not shown to come from an allowed account (garbage, an unknown region, another signer, an account not on `--aws-iid-account`) is counted in `omega_attest_refusals_unaudited_total{kind="aws_iid"}` and not audited, since any AWS account can launch an instance and send one. A rejected document from an allowed account is audited as `attest.aws_iid` with `decision=deny`, and so is one that still cannot be issued for (the template renders outside `--trust-domain`, a bad CSR, the CA down; `400` or `502`, with the status). Each instance gets at most one deny row a minute; the rest are counted in the same metric, and the next row carries their number as `suppressed`. An enrollment is audited with the account, region, instance, AMI and `pendingTime`, and no SVID is returned unless that record is written.

## Enrolling again

The document stays the same until the instance is stopped and started (or relaunched), so an instance that lost its SVID and its key cannot enroll again with the document it already used. Stop and start it: that moves `pendingTime` forward and so produces a new document. An instance that keeps its key renews through `POST /v1/svid` before the SVID expires and never needs to enroll again.

## Limits

- The document is not bound to the CSR key, and the first presenter wins. Anything that can read the instance's metadata service before the agent enrolls, another process on the instance or a server-side request forgery that reaches IMDS, can enroll first with its own key; it gets the SVID and the agent is refused until the instance is stopped and started. Require IMDSv2 (`HttpTokens=required`) with a hop limit of 1 and enroll at boot. `--aws-iid-max-age` bounds how long an unused document stays good.
- The document says which instance asked, not which process on it. Every process that can reach IMDS can enroll as the instance, so the identity is the instance's, shared by whatever runs on it.
- omega trusts the certificate files it is given. Check them against the AWS page when you add a region.
- Whoever can write omega's database can delete the record of an enrollment and so make a used document usable again. Restoring the database from a backup does the same for every document used since the backup.

[`examples/aws-iid`](../examples/aws-iid/README.md) runs the flow against a mock metadata service, with no AWS account.
