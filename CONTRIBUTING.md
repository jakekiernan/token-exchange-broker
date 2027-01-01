# Contributing

## Development

```bash
make test
make lint
make demo
```

Use Go 1.27.5 or later. Keep GitHub Actions pinned by full commit SHA.

## Security-sensitive changes

Do not weaken JWT validation, replay protection, Cedar default-deny, or audit redaction. Add a negative test for any new rejection path.

Do not commit private keys, real tokens, or non-synthetic data.

## Pull requests

Describe the security tradeoff when a change affects token validation, policy, key management, or logging.
