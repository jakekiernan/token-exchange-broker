# token-exchange-broker

RFC 8693 token exchange for workload identity. A caller presents a subject JWT it already has (GitHub Actions OIDC, a Kubernetes projected service-account token, a SPIFFE JWT-SVID, or a [token-mint](https://github.com/jakekiernan/token-mint) access token). If Cedar policy allows the request, the broker returns a short-lived JWT access token bound to one downstream audience.

Demo issuers, tokens, and policies are synthetic.

## What it does

- Token exchange with impersonation, or delegation when `actor_token` is present (`act` chain, max depth)
- Inbound JWT checks: pinned ES256/RS256, `iss`, `aud`, `exp`, `iat`, `jti`, `kid`; rejects `alg=none`, HMAC, `jku`/`x5u`
- Trusted issuers via JWKS or OIDC discovery (HTTPS, or HTTP on loopback)
- `jti` replay cache
- Cedar policies over verified claims (`repository`, `environment`, `namespace`, `serviceaccount`, SPIFFE ID, token-mint `client_id`)
- RFC 9068 access tokens, JWKS, key rotation, RFC 8414 metadata
- Decision audit logs with no raw tokens
- Client helper in `pkg/exchange`

Issued tokens are bearer tokens. Default lifetime is five minutes, capped by the remaining subject and actor token lifetimes. DPoP is deferred. Design notes are in [docs/plan.md](docs/plan.md).

## token-mint

[token-mint](https://github.com/jakekiernan/token-mint) issues RFC 9068 JWT access tokens.

Configure token-mint as a trusted issuer (`kind: token_mint`) to exchange one of its access tokens for a broker token with a different audience.

Broker tokens use `typ=at+jwt` and carry `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, and `scope`. A resource server can verify them with token-mint [`pkg/verify`](https://github.com/jakekiernan/token-mint/tree/main/pkg/verify) pointed at this broker’s issuer and `/jwks`.

`make demo` checks the outbound path offline. The inbound path uses a local issuer that mints the same RFC 9068 claims token-mint uses.

## Quickstart

Go 1.27.5+ and `make`.

```bash
make demo
```

This starts local fake issuers, the broker, and a sample API on loopback, then runs allow and deny cases. After modules are downloaded it stays offline.

## Example output

```
== github impersonation allow ==
issued scope=orders:read expires_in=119
api status=200 body={"orders":["synthetic-order-1"],"sub":"repo:example/payments:environment:production"}

== delegation allow ==
delegation act={"iss":"http://127.0.0.1:18085","sub":"spiffe://example.org/ns/edge/sa/gateway"} sub=repo:example/payments:environment:production

== negative: replay ==
invalid_grant: subject token replay
== negative: scope escalation ==
access_denied: policy denied the exchange
== negative: policy deny (wrong repo) ==
access_denied: policy denied the exchange
== negative: expired subject token ==
invalid_grant: subject token rejected
demo ok
```

## Architecture

```mermaid
flowchart LR
  subgraph inbound [Workload identity]
    GH[GitHub Actions OIDC]
    K8S[Kubernetes projected SA]
    SP[SPIFFE JWT-SVID]
    TM[token-mint access token]
  end
  GH --> BX
  K8S --> BX
  SP --> BX
  TM --> BX
  BX[token-exchange-broker]
  BX -->|JWKS or discovery| ISS[Trusted issuer JWKS]
  BX -->|Cedar| POL[policies/demo.cedar]
  BX -->|RFC 9068 JWT| API[Resource API]
  API -->|pkg/verify| BX
```

1. Verify the subject token, and the actor token when present.
2. Consume each `jti`.
3. Check audience and the scope catalog.
4. Evaluate Cedar (`impersonate` or `delegate`).
5. Sign a downstream access token.

## Run the broker

```bash
go run ./cmd/broker -config configs/demo.yaml
```

`make demo` is self-contained. It starts fake issuers, the broker, and a sample API on loopback ports 18082–18087, then exits.

`configs/demo.yaml` listens on `127.0.0.1:8082` and expects trusted issuers on loopback ports 8083–8086. Start matching issuers, or point `trusted_issuers` at real JWKS or discovery URLs. The curl examples need a subject JWT from one of those issuers.

```bash
curl -s http://127.0.0.1:8082/.well-known/oauth-authorization-server
curl -s http://127.0.0.1:8082/jwks

curl -s -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$SUBJECT_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  -d audience=api://orders \
  -d scope=orders:read \
  http://127.0.0.1:8082/token
```

Delegation adds `actor_token` and `actor_token_type`.

```go
c := &exchange.Client{TokenURL: "http://127.0.0.1:8082/token"}
out, err := c.Exchange(ctx, exchange.Request{
    SubjectToken: subject,
    Audience:     "api://orders",
    Scope:        "orders:read",
})
```

```go
v, err := verify.New(verify.Config{
    Issuer:      "http://127.0.0.1:8082",
    Audience:    "api://orders",
    JWKSURL:     "http://127.0.0.1:8082/jwks",
    AllowedAlgs: []string{"ES256"},
})
```

## Policy

[`policies/demo.cedar`](policies/demo.cedar) is default-deny. A permit must match the verified principal attributes and the requested scope set. `orders:write` is forbidden for the demo audience. Cedar evaluation errors deny the exchange.

## Security notes

- Subject and actor tokens must carry `jti`. A second use is rejected until `exp`.
- Keys are never fetched from `jku` or `x5u` in the token header.
- Scopes outside the audience catalog return `invalid_scope`. Catalog scopes that policy rejects return `access_denied`.
- Delegation deeper than `max_act_depth` is rejected.
- Demo HTTP is loopback-only. Terminate TLS before exposing the broker.
- Admin key rotation listens on loopback and requires `TOKEN_EXCHANGE_ADMIN_TOKEN`.

## Docker

```bash
docker build -t token-exchange-broker .
docker run --rm -p 8082:8082 token-exchange-broker -config /app/configs/docker.yaml
```

The image runs as non-root. `configs/docker.yaml` binds `0.0.0.0` so the published port works. Put TLS in front of any non-loopback deployment, and replace the trusted issuer URLs in that file before using it outside a local experiment.

## Tests

```bash
make test
make lint
make cover
```

Negative cases cover forged signatures, expired tokens, wrong audience, missing `iat`, `alg=none`, HMAC confusion, replay, `jku`, chain-depth abuse, scope escalation, and policy deny. CI reports statement coverage; the suite is about 58%.

## License

Apache License 2.0. See [LICENSE](LICENSE).
