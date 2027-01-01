// Demo Cedar policies for synthetic workload identities.
// Default deny: an exchange is allowed only when a permit matches.
// Requested scopes must be a subset of the scopes named in the matching policy.

@id("github-payments-prod-read")
permit (
  principal,
  action == Action::"impersonate",
  resource == Audience::"api://orders"
) when {
  principal.issuer_id == "github-actions" &&
  principal.repository == "example/payments" &&
  principal.environment == "production" &&
  ["orders:read"].containsAll(context.scopes)
};

@id("k8s-payments-api-read")
permit (
  principal,
  action == Action::"impersonate",
  resource == Audience::"api://orders"
) when {
  principal.issuer_id == "kubernetes" &&
  principal.namespace == "payments" &&
  principal.serviceaccount == "api" &&
  ["orders:read"].containsAll(context.scopes)
};

@id("spiffe-payments-api-read")
permit (
  principal,
  action == Action::"impersonate",
  resource == Audience::"api://orders"
) when {
  principal.issuer_id == "spiffe" &&
  principal.spiffe_id == "spiffe://example.org/ns/payments/sa/api" &&
  ["orders:read"].containsAll(context.scopes)
};

@id("token-mint-reader-exchange")
permit (
  principal,
  action == Action::"impersonate",
  resource == Audience::"api://orders"
) when {
  principal.issuer_id == "token-mint" &&
  principal.client_id == "orders-reader" &&
  ["orders:read"].containsAll(context.scopes)
};

@id("gateway-delegates-github-read")
permit (
  principal,
  action == Action::"delegate",
  resource == Audience::"api://orders"
) when {
  principal.issuer_id == "github-actions" &&
  principal.repository == "example/payments" &&
  principal.environment == "production" &&
  context.actor_issuer_id == "spiffe" &&
  context.actor_subject == "spiffe://example.org/ns/edge/sa/gateway" &&
  context.chain_depth <= 3 &&
  ["orders:read"].containsAll(context.scopes)
};

@id("deny-write-scope")
forbid (
  principal,
  action,
  resource == Audience::"api://orders"
) when {
  context.scopes.contains("orders:write")
};
