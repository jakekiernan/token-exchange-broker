# token-exchange-broker plan

RFC 8693 token exchange for workload identity. A workload presents a subject JWT (GitHub Actions OIDC, Kubernetes projected SA, SPIFFE JWT-SVID, or a token-mint access token) and, if policy allows, receives a short-lived audience-restricted JWT.

This is the design contract for the first implementation. Later changes can refine details; they should keep the security controls listed here.

Demo issuers, tokens, policies, and identifiers are synthetic.

## Goals

- Validate inbound JWTs against a configured issuer JWKS or OpenID discovery document, with pinned algorithms and strict `iss` / `aud` / `exp` checks.
- Issue RFC 9068 JWT access tokens that a resource server can verify offline from this broker’s JWKS.
- Impersonation when `actor_token` is absent; delegation when it is present, with nested `act` and a hard max chain depth.
- Authorize each exchange with policy-as-code over verified claims (`repository`, `environment`, `namespace`, `serviceaccount`, SPIFFE ID).
- Keep the service small enough to audit: standard library HTTP, a small JWT stack, file-backed signing keys, in-memory replay cache.
- Accept token-mint access tokens as subject tokens, and issue tokens that token-mint `pkg/verify` can check.

## Non-goals

- End-user login, authorization code, refresh tokens, or a general-purpose authorization server.
- Token types other than JWT.
- DPoP or other proof-of-possession. Issued tokens are bearer tokens.
- A distributed replay cache. The `jti` cache is per process.
- HSMs. Private keys live on disk with restrictive permissions.
- Live GitHub, Kubernetes, or SPIFFE issuers in tests or `make demo`. Those paths use a local fake issuer.

## Scope

| Area | Decision |
| --- | --- |
| Grant | Token exchange only (`urn:ietf:params:oauth:grant-type:token-exchange`) |
| Subject tokens | JWT, validated per trusted issuer |
| Issued tokens | RFC 9068 JWT access tokens, default lifetime 5 minutes, hard cap 15 minutes |
| Signing | ES256 by default; RS256 optional |
| Discovery | RFC 8414 metadata; inbound issuers may use OIDC discovery |
| Keys | JWKS publication; rotation keeps retired public keys until outstanding tokens expire |
| Replay | Require `jti` on subject and actor tokens; cache until `exp` |
| Policy | Cedar via `cedar-go` |
| Delegation | Optional `actor_token`; nested `act`; configurable max depth (default 3) |
| Audit | Structured decision logs; never log raw tokens |
| Consumers | Go client helper in `pkg/exchange` |

## Policy engine: Cedar

Authorization here is: may this workload obtain a token for this audience with these scopes, possibly while acting for another identity? That maps to Cedar PARC: principal, action (`impersonate` or `delegate`), resource (audience), context (requested scopes, actor, chain depth).

Cedar fits this broker because:

- Default deny, and `forbid` overrides `permit`. A missing policy cannot allow an exchange.
- The language is built for RBAC/ABAC over entity attributes, which matches verified token claims.
- Policies sit outside Go code, so a reviewer can read `policies/demo.cedar` without tracing handler logic.
- `cedar-go` runs in process. No sidecar, no extra runtime.

OPA/Rego is stronger for Kubernetes admission and unstructured JSON. This broker’s inputs are already a typed, verified claim set.

Cedar skip-on-error is treated as deny: any policy evaluation error refuses the exchange.

## Architecture

```
  GitHub OIDC / K8s SA / SPIFFE / token-mint
                 |  subject_token (JWT)
                 v
        +---------------------------+
        | token-exchange-broker     |
        |  POST /token              |
        |  GET  /jwks               |
        |  RFC 8414 metadata        |
        |                           |
        |  1. verify subject (+act) |
        |  2. replay jti            |
        |  3. Cedar authorize       |
        |  4. sign downstream JWT   |
        +-------------+-------------+
                      | JWKS
                      v
        +---------------------------+
        | resource API              |
        |  token-mint pkg/verify    |
        |  or any RFC 9068 verifier |
        +---------------------------+
```

- `cmd/broker` loads config and Cedar policies, serves token exchange, JWKS, and metadata.
- `cmd/demo` starts local fake issuers, the broker, and a sample API on loopback.
- `pkg/exchange` posts an RFC 8693 request and returns the issued token.
- `internal/` holds config, issuer trust, JWT verification, replay cache, Cedar evaluation, keys, audit, HTTP handlers.

Trusted issuers are configured explicitly. The broker never fetches keys from a URL in the token header (`jku` / `x5u` are rejected). JWKS URLs must be HTTPS, or HTTP on loopback.

## Token exchange semantics

Request (`application/x-www-form-urlencoded`):

| Parameter | Rule |
| --- | --- |
| `grant_type` | Must be `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | Required JWT |
| `subject_token_type` | Required; `urn:ietf:params:oauth:token-type:jwt` or `...:access_token` |
| `actor_token` | Optional JWT; presence means delegation |
| `actor_token_type` | Required when `actor_token` is present |
| `audience` | Required; must be a configured downstream audience |
| `scope` | Optional space-delimited scopes; omitted means the audience default set |
| `requested_token_type` | Optional; if set, must be access token |

**Impersonation.** No `actor_token`. Issued `sub` is the subject token’s `sub`. No `act` claim.

**Delegation.** `actor_token` is verified independently. Issued `sub` remains the subject. `act.sub` is the actor. If the actor token already carries `act`, that chain nests under the new actor. Depth is the number of `act` nodes in the issued token. A request that would exceed `max_act_depth` is rejected with `invalid_request`.

Inbound `act` on the subject token is not copied into an impersonation exchange. Nested `act` is produced only on the delegation path, from the verified actor token.

## Inbound JWT validation

Each trusted issuer pins:

- exact `iss`
- expected audience
- allowed algorithms (ES256 and/or RS256)
- JWKS URL, or OIDC discovery URL whose `issuer` must match

Every subject and actor token must pass:

- compact JWT with three segments
- `alg` in the issuer allow-list; never `none` or HMAC
- `kid` present; key from that issuer’s JWKS; JWK `alg`/`kty` must match the header
- signature verifies
- `iss` exact match
- `aud` contains the configured expected audience
- `exp` required and not expired (clock skew default 60s)
- `iat` required
- `nbf` checked when present
- `jti` required
- header must not contain `jku` or `x5u`

Issuer-specific claims feed policy after verification:

| Issuer kind | Claims used |
| --- | --- |
| GitHub Actions OIDC | `repository`, `environment`, `ref`, `job_workflow_ref`, `sub` |
| Kubernetes projected SA | `kubernetes.io` namespace / serviceaccount, or equivalent |
| SPIFFE JWT-SVID | `sub` as SPIFFE ID |
| token-mint access token | `client_id`, `scope`, `sub` |

A verified token that lacks a claim a policy needs fails that policy. The broker does not invent claim values.

Broker-issued tokens presented back to the broker must have `aud` equal to the broker audience. Downstream tokens are not accepted as subject or actor tokens.

## Issued token format

Issued tokens are RFC 9068 JWTs so token-mint `pkg/verify` can accept them when configured with this broker’s issuer, audience, and JWKS URL.

JOSE header: `{ "alg": "ES256", "typ": "at+jwt", "kid": "<key-id>" }`

| Claim | Meaning |
| --- | --- |
| `iss` | Broker issuer URL |
| `sub` | Subject identity from the subject token |
| `aud` | Requested downstream audience |
| `exp` / `iat` / `nbf` | Lifetime; default 300 seconds |
| `jti` | Unique token ID |
| `client_id` | Stable broker client identifier (required by `pkg/verify`) |
| `scope` | Space-delimited granted scopes |
| `act` | Present only for delegation |

Lifetime is `min(configured TTL, remaining subject-token lifetime, remaining actor-token lifetime)`.

## Authorization

1. Verify subject (and actor, if present). Fail closed with `invalid_grant`.
2. Consume `jti` values. Replay yields `invalid_grant`.
3. Reject unknown audience or scopes outside the catalog with `invalid_target` / `invalid_scope`.
4. Build Cedar entities from verified claims. Evaluate `impersonate` or `delegate`.
5. On allow, mint the token. On deny, return `access_denied`.
6. Write an audit record: decision, issuer, subject, actor, audience, scopes, reason, issued `jti` if any. Never write the raw JWT.

If the client omits `scope`, the broker uses the audience default scopes and still requires Cedar to permit that set. If the client supplies `scope`, every requested scope must be in the catalog and Cedar must permit that exact set.

## Key management

- One signing key set for the broker issuer.
- ES256 default; RS256 optional.
- `kid` from the public JWK thumbprint (RFC 7638).
- JWKS publishes public keys only.
- On first start, generate an active key if none exists.
- Rotation: new active key, previous key retired, retired public key kept until `retired_at + max_ttl + clock_skew`.
- Private key files mode `0600`; data directory `0700`. Group- or world-readable key files are refused.
- Demo and tests generate keys locally. No committed private keys.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 metadata |
| GET | `/jwks` | Broker JWKS |
| POST | `/token` | RFC 8693 token exchange |
| GET | `/healthz` | Liveness |
| POST | `/admin/v1/keys/rotate` | Rotate signing key (localhost + bearer token) |

The admin listener is separate, defaults to loopback, and starts only when `TOKEN_EXCHANGE_ADMIN_TOKEN` is set.

## Threat model

Assets: broker signing keys, admin token, inbound subject/actor tokens, issued access tokens, Cedar policies, replay cache.

Trust boundaries: workload to broker; broker to issuer JWKS/discovery; broker to disk; resource API to broker JWKS; operator to admin API.

| Threat | Mitigation |
| --- | --- |
| Forged subject token | Signature check against the configured issuer JWKS; `alg` pinned; `none`/HMAC rejected |
| Algorithm confusion | Allow-list per issuer; JWK algorithm must match header |
| Token substitution across services | Inbound `aud` must match the broker; issued `aud` is the requested downstream audience |
| Cross-issuer key mixup | Keys come only from the JWKS of the configured issuer whose `iss` matched |
| JWKS spoofing / SSRF via `jku` | Ignore token-supplied key URLs; fetch only configured JWKS/discovery; HTTPS except loopback |
| Replay of a stolen subject token | Required `jti`; cache until `exp`; second use denied |
| Scope escalation | Catalog check plus Cedar |
| Audience escalation | Audience must be configured and permitted by Cedar |
| Delegation chain abuse | Max `act` depth; actor token verified independently; impersonation cannot smuggle `act` |
| Confused deputy via actor | Delegation requires a valid actor token from a trusted issuer; Cedar `delegate` policies name allowed actors |
| Stolen issued bearer token | Short TTL; TLS required off loopback; no refresh tokens |
| Policy evaluation error treated as allow | Any Cedar diagnostic error denies the exchange |
| Log leakage | Audit logs record identifiers and decisions, never raw tokens |
| Key file exposure | `0600`/`0700`; refuse overly permissive key files |
| Admin API exposure | Loopback bind; bearer token; omitted unless configured |
| Denial of service | Request body size limit; JWKS response size limit; bounded replay cache |

Residual risks for v1:

- Loopback HTTP in the demo. Production must terminate TLS.
- In-memory replay cache lost on restart; a subject token could be reused after restart until it expires.
- Single-process replay cache; multiple replicas need a shared store.
- Bearer issued tokens; DPoP deferred.
- File-system keys without envelope encryption.
- Discovery and JWKS fetches trust the configured issuer URL.

## token-mint pairing

[token-mint](https://github.com/jakekiernan/token-mint) issues RFC 9068 JWT access tokens.

1. **Inbound issuer.** Configure token-mint as a trusted issuer. A workload that already has a token-mint access token can exchange it for a broker token with a different audience, subject to Cedar policy.
2. **Outbound verification.** Issued tokens use `typ=at+jwt` and include `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, and `scope`. A resource server can point `pkg/verify` at this broker’s issuer and `/jwks`.

`make demo` checks pairing 2 locally. Pairing 1 uses a local fake issuer that mints the same RFC 9068 claim shape. A live token-mint process is optional.

## Testing

- Unit tests for JWT validation, replay, Cedar decisions, `act` nesting, and key rotation.
- HTTP tests for metadata, JWKS, and token exchange.
- Negative tests: forged signature, expired token, wrong audience, wrong issuer, `alg=none`, HMAC confusion, replay, chain-depth abuse, scope escalation, policy deny.
- `go vet`, `golangci-lint`, `govulncheck`.
- Coverage reported in CI.
- `make demo` runs offline on synthetic data after modules are downloaded.
- GitHub Actions pinned by full commit SHA, `permissions: contents: read`, dependency scan, Dependabot.

## Milestones

1. Plan and Apache-2.0 license.
2. Config, JWKS fetch, JWT validation, replay cache.
3. RFC 8693 handler, impersonation and delegation, issued tokens, JWKS, metadata, rotation.
4. Cedar evaluation and demo policies.
5. `pkg/exchange`, sample API using token-mint `pkg/verify`, offline demo.
6. Tests, README, SECURITY.md, CONTRIBUTING.md, Dockerfile, CI.

## Deferred

- DPoP for issued tokens.
- Shared replay cache for multi-replica deployments.
- Live federation with public GitHub OIDC or in-cluster Kubernetes JWKS.
- Token introspection and revocation of issued tokens.
- HSM or KMS-backed signing keys.
- Cedar schema validation in CI.
