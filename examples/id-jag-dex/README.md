# ID-JAG with Dex as the IdP

The [id-jag](../id-jag/) demo with [Dex](https://dexidp.io/) in place of the stand-in IdP. Dex issues ID-JAGs since [dexidp/dex#4611](https://github.com/dexidp/dex/pull/4611) (draft -06), which is not in a release yet, so the demo builds Dex from a pinned commit (`DEX_REF` in `run-demo.sh`). It needs Go and network access to GitHub, not Docker.

## Run

```bash
make demo
```

| Process | Role |
| --- | --- |
| `dex serve dex.yaml` | The IdP. Signs alice in through its password grant and exchanges her ID token (RFC 8693) for an ID-JAG addressed to Omega. |
| `omega server --id-jag-idp name=dex,...` | Trusts Dex for ID-JAGs and gates the grant with [`../id-jag/policies/`](../id-jag/policies/). |
| `../mcp-a2a-delegation/tool-server` | Verifies the delegated token and echoes the delegation chain. |

The agent is [`../id-jag/client`](../id-jag/client/) with `--password` and `--connector-id`, so it runs the same steps and the same two negative cases as the stand-in demo.

Like the stand-in demo, this runs Omega with `--id-jag-insecure-client-binding` and gets the agent's JWT-SVID from the open `POST /v1/svid/jwt`, so it checks what Dex issues, not the production client binding. Don't copy the Omega flags from here; production needs `--require-auth` and `--client-ca`, as [Against a real IdP](../id-jag/README.md#against-a-real-idp) says.

## Dex configuration

[`dex.yaml`](dex.yaml) has what Dex needs to issue an ID-JAG Omega accepts:

| Setting | Why |
| --- | --- |
| `oauth2.tokenExchange.tokenTypes` lists `urn:ietf:params:oauth:token-type:id-jag` | Turns on ID-JAG issuance. |
| `idJAGPolicies.allowedAudiences` is Omega's `--issuer-url` | Omega requires the ID-JAG's `aud` to be exactly its issuer. |
| `idJAGPolicies.audienceClientIDs` maps that audience to the agent's SPIFFE ID | Omega requires the ID-JAG's `client_id` to be the authenticated client's SPIFFE ID. Without it Dex puts its own client ID there and Omega refuses the grant. |
| `idJAGPolicies.allowedScopes` | The scopes Dex may put in the ID-JAG. Omega lets the agent narrow them, not widen them. |

A second client, `ema-app`, has no SPIFFE identity and no `audienceClientIDs`, so Dex puts its own client ID, `ema-app`, in the ID-JAG. Omega knows it from `--id-jag-client client_id=ema-app,spiffe_id=spiffe://omega.local/agents/ema-app,jwks_file=...`, and the agent proves it with a `private_key_jwt` client assertion signed by a key the demo generates at start. The demo runs the same steps for it and expects the chain `[alice, agents/ema-app]`. See [Clients without a SPIFFE identity](../../docs/id-jag.md#clients-without-a-spiffe-identity).

Dex copies the agent's `resource` parameter into the ID-JAG's `resource` claim, which becomes the audience of the token Omega issues.

Dex's `sub` is its own encoding of the user ID and the connector ID (`CgVhbGljZRIFbG9jYWw` for `alice` on `local`), so the user's SPIFFE ID is `spiffe://omega.local/humans/dex/CgVhbGljZRIFbG9jYWw`.
