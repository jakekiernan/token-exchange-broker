# Security

## Reporting a vulnerability

Report suspected vulnerabilities privately to the repository owner. Do not open a public issue for an unfixed vulnerability.

Include the affected version or commit, a description of the impact, and steps to reproduce using synthetic data only.

## Scope

This project is a portfolio token-exchange broker. Demo keys, issuers, and tokens are synthetic and must not be reused.

## Operational notes

- Terminate TLS before exposing the broker off loopback.
- Protect signing keys on disk; this release stores them as PKCS#8 files with mode `0600`.
- The replay cache is in-memory and per process.
- Issued tokens are bearer tokens until DPoP or another proof-of-possession mechanism is added.
