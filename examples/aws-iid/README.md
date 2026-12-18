# examples/aws-iid

End-to-end demo of `omega server --aws-iid-attest`: an EC2 instance enrolls with its signed instance identity document, and the same document cannot enroll twice. It runs against a mock metadata service, so it needs no AWS account.

`make demo` builds and starts `mock-imds`, a Go binary that holds an RSA-2048 key playing AWS's regional certificate, writes that certificate to a file, and serves the document and its RSA-2048 PKCS #7 signature at the IMDS paths. It then starts `omega server` with `--aws-iid-cert us-east-1=<that file>` and checks four things:

| Check | Proves |
| --- | --- |
| `POST /v1/attest/aws-iid` returns `spiffe://omega.demo/aws/111122223333/us-east-1/i-0demo0000000000001` | the ID was rendered from the verified document |
| the leaf verifies against `/v1/bundle` and carries that ID as its URI SAN | omega issued it, with the ID from the document rather than the CSR |
| the same document again returns `401` | a document enrolls once |
| after `POST /stop-start` on the mock, the new document enrolls | a later `pendingTime` is a new document |

## Run

```bash
make demo
```

The script tears itself down on exit; force a manual cleanup:

```bash
make down
```

## Adapt to EC2

Copy the RSA-2048 certificate for each region from [AWS public certificates for instance identity document signatures](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/regions-certs.html), start omega with one `--aws-iid-cert region=path` per region and your account IDs in `--aws-iid-account`, and post the document from `http://169.254.169.254/latest/dynamic/instance-identity/rsa2048` on the instance. [docs/attest-aws-iid.md](../../docs/attest-aws-iid.md) has the flags, the checks and the limits.
