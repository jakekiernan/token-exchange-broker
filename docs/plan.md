# token-exchange-broker plan

`token-exchange-broker` is a Go service that implements OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) for workload identity. A workload presents a subject token it already holds — a GitHub Actions OIDC token, a Kubernetes projected service-account token, a SPIFFE JWT-SVID, or an access token from [token-mint](https://github.com/jakekiernan/token-mint) — and, if policy allows, receives a short-lived, audience-restricted, narrowly scoped JWT access token.

This document is the design contract for the first implementation. Later changes may refine details; they should not silently drop a security control listed here.

All demo issuers, tokens, policies, and identifiers are synthetic.

## Goals

- Validate inbound JWTs against a configured issuer’s JWKS or OpenID discovery document, with pinned algorithms and strict `iss` / `aud` / `exp` checks.
- Issue RFC 9068 JWT access tokens that a resource server can verify offline from this broker’s JWKS.
- Distinguish impersonation (no `actor_token`) from delegation (`actor_token` present, nested `act` claim), with a hard maximum delegation-chain depth.
- Authorize each exchange with policy-as-code over verified claims (`repository`, `environment`, `namespace`, `serviceaccount`, SPIFFE ID, and similar).
- Keep the service small enough to audit: standard library HTTP, a small JWT stack, file-backed signing keys, in-memory replay cache, no external database.
- Interoperate with token-mint: accept token-mint access tokens as subject tokens, and issue tokens that token-mint’s `pkg/verify` middleware can check.

## Non-goals (first release)

- End-user login, authorization code, refresh tokens, or acting as a general-purpose authorization server.
- Token types other than JWT (`subject_token_type` other than JWT / access-token JWTs).
- DPoP (RFC 9449) or other proof-of-possession. Issued tokens are bearer tokens.
- A distributed replay cache or multi-instance consensus. The in-memory `jti` cache is per process.
- Hardware security modules. Private keys live on disk with restrictive permissions.
- Calling a live GitHub, Kubernetes, or SPIFFE issuer in tests or `make demo`. Those paths use a local fake issuer and offline fixtures.

## Scope

| Area | Decision |
| --- | --- |
| Grant | Token exchange only (`urn:ietf:params:oauth:grant-type:token-exchange`) |
| Subject tokens | JWT, validated per trusted issuer |
| Issued tokens | RFC 9068 JWT access tokens, default lifetime 5 minutes, hard cap 15 minutes |
| Signing | ES256 by default; RS256 optional |
| Discovery | RFC 8414 authorization server metadata; inbound issuers may use OIDC discovery |
| Keys | JWKS publication; rotation that retains retired public keys until outstanding tokens expire |
| Replay | Require `jti` on subject and actor tokens; cache until `exp` |
| Policy | Cedar via `cedar-go` |
| Delegation | Optional `actor_token`; nested `act`; configurable max depth (default 3) |
| Audit | Structured decision logs; never log raw tokens |
| Consumers | Go client helper in `pkg/exchange` |

## Policy engine: Cedar, not OPA

Authorization here is “may this workload obtain a token for this audience with these scopes, possibly while acting for another identity?” That is a PARC question: principal, action (`impersonate` or `delegate`), resource (audience), context (requested scopes, actor, chain depth).

Cedar is the better fit for this broker:

- Default deny, and `forbid` overrides `permit`. A missing policy cannot accidentally allow an exchange.
- The language is built for RBAC/ABAC over entity attributes, which matches verified token claims.
- Policies are analyzable and separate from Go code, so a reviewer can read `policies/demo.cedar` without tracing handler logic.
- `cedar-go` is an in-process library. There is no sidecar, no network hop, and no second runtime to patch.

OPA/Rego is stronger for Kubernetes admission and unstructured JSON documents. This broker’s inputs are already a typed, verified claim set. Rego’s flexibility is not needed, and a second policy dialect would make the audit story harder.

Cedar’s skip-on-error rule is treated as deny in this service: if any policy evaluation error is reported, the exchange is refused. A broken policy must not become an allow.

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

Process layout:

- `cmd/broker` — loads config and Cedar policies, serves token exchange, JWKS, and metadata.
- `cmd/demo` — starts a local fake issuer, the broker, and a sample API on loopback; runs allow/deny cases offline.
- `pkg/exchange` — client helper that posts an RFC 8693 request and returns the issued token.
- `internal/` — config, issuer trust, JWT verification, replay cache, Cedar evaluation, key manager, audit, HTTP handlers.

Trusted issuers are configured explicitly. The broker never takes `iss` from an unverified token and then fetches keys from a URL in the token header (`jku` / `x5u` are rejected). JWKS URLs must be HTTPS, or HTTP on loopback for local demos.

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

**Impersonation.** No `actor_token`. Issued `sub` is the subject token’s `sub`. No `act` claim. The caller is treated as the subject.

**Delegation.** `actor_token` is present and independently verified. Issued `sub` remains the subject. `act.sub` is the actor. If the actor token already carries `act`, that chain is nested under the new actor. Depth is the number of `act` nodes in the issued token. A request that would exceed `max_act_depth` is rejected with `invalid_request`.

The broker does not copy inbound `act` from the subject token into an impersonation exchange. Nested `act` is only produced on the delegation path, from the verified actor token.

## Inbound JWT validation

For each trusted issuer the broker pins:

- exact `iss`
- expected audience (the broker’s token endpoint or a configured audience value)
- allowed algorithms (asymmetric only: ES256 and/or RS256)
- JWKS URL, or OIDC discovery URL whose `issuer` must match and whose `jwks_uri` is then fetched

Every subject and actor token must pass:

- compact JWT with three segments
- `alg` in the issuer allow-list; never `none` or HMAC
- `kid` present; key resolved from that issuer’s JWKS; JWK `alg`/`kty` must match the header
- signature verifies
- `iss` exact match
- `aud` contains the configured expected audience
- `exp` required and not expired (clock skew default 60s)
- `iat` required and not too far in the future
- `nbf` checked when present
- `jti` required
- header must not contain `jku` or `x5u`

Issuer-specific claim extraction (after verification) feeds policy:

| Issuer kind | Claims used |
| --- | --- |
| GitHub Actions OIDC | `repository`, `environment`, `ref`, `job_workflow_ref`, `sub` |
| Kubernetes projected SA | `kubernetes.io` namespace / serviceaccount / pod, or equivalent nested claims |
| SPIFFE JWT-SVID | `sub` as SPIFFE ID |
| token-mint access token | `client_id`, `scope`, `sub` |

A token that verifies but lacks a claim a policy needs simply fails that policy (default deny). The broker does not invent claim values.

## Issued token format

Issued tokens are JWTs conforming to RFC 9068 so token-mint’s `pkg/verify` can accept them when configured with this broker’s issuer, audience, and JWKS URL.

JOSE header: `{ "alg": "ES256", "typ": "at+jwt", "kid": "<key-id>" }`

| Claim | Meaning |
| --- | --- |
| `iss` | Broker issuer URL |
| `sub` | Subject identity from the subject token |
| `aud` | Requested downstream audience |
| `exp` / `iat` / `nbf` | Lifetime; default 300 seconds |
| `jti` | Unique token ID |
| `client_id` | Stable broker client identifier for this exchange (required by `pkg/verify`) |
| `scope` | Space-delimited granted scopes |
| `act` | Present only for delegation |

Lifetime is `min(configured TTL, remaining subject-token lifetime)` so a downstream token does not outlive the assertion that authorized it by more than clock skew.

## Authorization

1. Verify subject (and actor, if present). Fail closed with `invalid_grant`.
2. Consume `jti` values. Replay yields `invalid_grant`.
3. Reject unknown audience or scopes outside the audience catalog with `invalid_target` / `invalid_scope`. Requested scopes that policy does not allow are not silently dropped.
4. Build Cedar entities from verified claims. Evaluate `impersonate` or `delegate` against the audience resource, with requested scopes in context.
5. On allow, mint the token. On deny, return `access_denied`.
6. Write an audit record: decision, issuer, subject, actor, audience, scopes, reason, token `jti` of the issued token if any. Never write the raw JWT.

Scope grant: if the client omits `scope`, the broker requests the audience default scopes and still requires Cedar to permit that set. If the client supplies `scope`, every requested scope must be in the catalog and Cedar must permit the request with that exact set.

## Key management

- One signing key set for the broker issuer.
- ES256 default; RS256 optional.
- `kid` derived from the public JWK thumbprint (RFC 7638).
- JWKS publishes public keys only (`kty`, `kid`, `use=sig`, `alg`, public parameters).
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

Admin listener is separate, defaults to loopback, and does not start unless `TOKEN_EXCHANGE_ADMIN_TOKEN` is set.

## Threat model summary

Assets: broker signing keys, admin token, inbound subject/actor tokens, issued access tokens, Cedar policies, replay cache.

Trust boundaries: workload → broker; broker → issuer JWKS/discovery; broker → disk; resource API → broker JWKS; operator → admin API.

| Threat | Mitigation |
| --- | --- |
| Forged subject token | Signature check against the configured issuer JWKS; `alg` pinned; `none`/HMAC rejected |
| Algorithm confusion | Allow-list per issuer; JWK algorithm must match header |
| Token substitution across services | Inbound `aud` must match the broker; issued `aud` is the requested downstream audience |
| Cross-issuer key mixup | Keys are looked up only in the JWKS of the configured issuer whose `iss` matched |
| JWKS spoofing / SSRF via `jku` | Ignore token-supplied key URLs; fetch only configured JWKS/discovery; HTTPS except loopback |
| Replay of a stolen subject token | Required `jti`; cache until `exp`; second use denied |
| Scope escalation | Catalog check plus Cedar; requested scopes not allowed yield `invalid_scope` |
| Audience escalation | Audience must be configured and permitted by Cedar |
| Delegation chain abuse | Max `act` depth; actor token verified independently; impersonation cannot smuggle `act` |
| Confused deputy via actor | Delegation requires a valid actor token from a trusted issuer; Cedar `delegate` policies name allowed actors |
| Stolen issued bearer token | Short TTL; TLS required off loopback; no refresh tokens |
| Policy evaluation error treated as allow | Any Cedar diagnostic error denies the exchange |
| Log leakage | Audit logs record identifiers and decisions, never raw tokens |
| Key file exposure | `0600`/`0700`; refuse overly permissive key files |
| Admin API exposure | Loopback bind; bearer token; omitted unless configured |
| Denial of service | Request body size limit; JWKS response size limit; bounded replay cache |

Residual risks accepted for v1:

- Loopback HTTP in the demo. Production must terminate TLS.
- In-memory replay cache lost on restart; a subject token could be reused after restart until it expires. Subject tokens are short-lived for that reason.
- Single-process replay cache; multiple replicas need a shared store (deferred).
- Bearer issued tokens; DPoP deferred.
- File-system keys without envelope encryption.
- Discovery and JWKS fetches trust the configured issuer URL; operators must configure the correct issuer.

## Pairing with token-mint

[token-mint](https://github.com/jakekiernan/token-mint) is a companion authorization server that issues RFC 9068 JWT access tokens.

Two pairings are in scope:

1. **token-mint as an inbound issuer.** Configure token-mint as a trusted issuer. A workload that already has a token-mint access token can exchange it for a differently audience-scoped broker token, subject to Cedar policy.
2. **Broker tokens verified by token-mint `pkg/verify`.** Issued tokens use `typ=at+jwt` and include `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, and `scope`. A resource server can point `pkg/verify` at this broker’s issuer and `/jwks`.

`make demo` proves pairing (2) locally with synthetic data. Pairing (1) is covered by treating a local fake issuer as an RFC 9068 token issuer with the same claim shape token-mint uses; a live token-mint process is optional and not required for the offline demo.

## Testing and quality

- Table-driven unit tests for JWT validation, replay, Cedar decisions, `act` nesting, and key rotation.
- HTTP tests for metadata, JWKS, and token exchange.
- Negative security tests: forged signature, expired token, wrong audience, wrong issuer, `alg=none`, HMAC confusion, replay, chain-depth abuse, scope escalation, policy deny.
- `go vet`, `golangci-lint` with warnings denied, `govulncheck`.
- Coverage reported in CI.
- `make demo` runs fully offline on synthetic data after modules are downloaded.
- GitHub Actions: actions pinned by full commit SHA, `permissions: contents: read`, dependency vulnerability scan, Dependabot.

## Milestones

1. **Plan** — this document and Apache-2.0 license.
2. **Trust and verify** — config, JWKS fetch, strict JWT validation, replay cache.
3. **Exchange** — RFC 8693 handler, impersonation and delegation, issued RFC 9068 tokens, JWKS, metadata, rotation.
4. **Policy** — Cedar evaluation, demo policies for GitHub / Kubernetes / SPIFFE / token-mint claim shapes.
5. **Consumers** — `pkg/exchange`, sample API using token-mint `pkg/verify`, offline demo.
6. **Ship** — tests, README, SECURITY.md, CONTRIBUTING.md, Dockerfile, CI.

## Deferred work

- DPoP / proof-of-possession for issued tokens.
- Shared replay cache for multi-replica deployments.
- Live federation with public GitHub OIDC or in-cluster Kubernetes JWKS (supported by configuration, not exercised in the offline demo).
- Token introspection and revocation of issued tokens.
- HSM or KMS-backed signing keys.
- Cedar schema validation in CI (experimental in `cedar-go`).
