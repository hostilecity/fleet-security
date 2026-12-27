# ACCESS-OIDC: sign in with any OpenID Connect provider

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** This replaces the Google-only sign-in of ADR 0006: a superseding ADR is approved by the owner before it merges.

## Scope

- Operators keyed by issuer and subject. Existing Google operators keep their identity through a migration.

## Rules and edge cases

- Email is never used to join accounts across issuers.
- SAML is left out until someone needs it; the docs name proxies that bridge it.

## Tests

- Token validation failures one by one: issuer, audience, nonce, expiry, algorithm, unverified email.

## Open questions

- Which provider you can test with.
