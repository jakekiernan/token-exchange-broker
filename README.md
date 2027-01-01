# token-exchange-broker

OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) broker for workload identity. A workload presents a subject token it already holds — a GitHub Actions OIDC token, a Kubernetes projected service-account token, a SPIFFE JWT-SVID, or an access token from [token-mint](https://github.com/jakekiernan/token-mint) — and, if Cedar policy allows, receives a short-lived, audience-restricted JWT access token.

This repository is a portfolio project. Demo issuers, tokens, and policies are synthetic.

## What it does

- RFC 8693 token exchange with impersonation and delegation (`actor_token`, nested `act` claim, max chain depth)
- Strict inbound JWT checks: pinned asymmetric algorithms, `iss`, `aud`, `exp`, `jti`, `kid`; rejects `alg=none`, HMAC, `jku`/`x5u`
- Trusted issuers validated against JWKS or OIDC discovery (HTTPS, or HTTP on loopback)
- Replay protection with a `jti` cache
- Cedar policy-as-code over verified claims (`repository`, `environment`, `namespace`, `serviceaccount`, SPIFFE ID, token-mint `client_id`)
- Issued RFC 9068 JWT access tokens, JWKS publication, and key rotation
- RFC 8414 authorization server metadata
- Structured decision audit logs that never record raw tokens
- Go client helper in `pkg/exchange`

Issued tokens are bearer tokens. DPoP is deferred; lifetimes default to five minutes and cannot exceed the remaining subject-token lifetime. See [docs/plan.md](docs/plan.md).

## Pairing with token-mint

[token-mint](https://github.com/jakekiernan/token-mint) is a companion authorization server that issues RFC 9068 JWT access tokens.

- **Inbound:** configure token-mint as a trusted issuer (`kind: token_mint`). A workload that already holds a token-mint access token can exchange it for a broker token with a different audience, subject to Cedar policy.
- **Outbound:** broker tokens use `typ=at+jwt` and include `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, and `scope`. A resource server can verify them with token-mint’s [`pkg/verify`](https://github.com/jakekiernan/token-mint/tree/main/pkg/verify) middleware pointed at this broker’s issuer and `/jwks`.

`make demo` proves the outbound pairing offline with synthetic data. The inbound pairing is exercised with a local issuer that mints the same RFC 9068 claim shape token-mint uses.

## Quickstart

Requirements: Go 1.27.5+, `make`.

```bash
make demo
```

`make demo` starts local fake issuers, the broker, and a sample API on loopback, then runs allow and deny cases. After modules are downloaded it does not need network access.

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

Exchange path:

1. Verify the subject token, and the actor token when present.
2. Consume each `jti`.
3. Check audience and scope catalog.
4. Evaluate Cedar (`impersonate` or `delegate`).
5. Sign a downstream access token.

## Run the broker

```bash
go run ./cmd/broker -config configs/demo.yaml
```

The demo config expects fake issuers on loopback ports 8083–8086. `make demo` starts those issuers itself. To run the broker alone, point `trusted_issuers` at real JWKS or discovery URLs.

Token exchange:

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

Go client:

```go
c := &exchange.Client{TokenURL: "http://127.0.0.1:8082/token"}
out, err := c.Exchange(ctx, exchange.Request{
    SubjectToken: subject,
    Audience:     "api://orders",
    Scope:        "orders:read",
})
```

Verify an issued token with token-mint `pkg/verify`:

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
- The broker never fetches keys from `jku` or `x5u` in the token header.
- Requested scopes outside the audience catalog return `invalid_scope`. Scopes in the catalog that policy does not allow return `access_denied`. Neither path silently drops scopes.
- Delegation deeper than `max_act_depth` is rejected.
- Demo HTTP is loopback-only. Terminate TLS before exposing the broker.
- Admin key rotation listens on loopback and requires `TOKEN_EXCHANGE_ADMIN_TOKEN`.

## Docker

```bash
docker build -t token-exchange-broker .
docker run --rm -p 8082:8082 token-exchange-broker -config /app/configs/docker.yaml
```

The image runs as a non-root user. `configs/docker.yaml` binds `0.0.0.0` for container port publishing. Put TLS in front of any non-loopback deployment. Replace the trusted issuer URLs in that file before using it outside a local experiment.

## Tests

```bash
make test
make lint
make cover
```

Tests include negative cases for forged signatures, expired tokens, wrong audience, `alg=none`, HMAC confusion, replay, `jku`, chain-depth abuse, scope escalation, and policy deny. CI reports statement coverage (`go test -coverpkg=./...`); the current suite is about 58%.

## License

Apache License 2.0. See [LICENSE](LICENSE).
