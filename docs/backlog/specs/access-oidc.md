# ACCESS-OIDC: sign in with any OpenID Connect provider

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Decisions and reasons: [ADR 0048](../../decisions/0048-operator-roles-and-sign-in.md), part B.

**Approval.** ADR 0048 is **proposed**. It would supersede the Google-only sign-in of ADR 0006. No slice starts before the owner accepts it.

## Slice B1: one generic client

- Settings, from the environment only: `FLEET_OIDC_ISSUER`, `FLEET_OIDC_CLIENT_ID`, `FLEET_OIDC_CLIENT_SECRET`, `FLEET_OIDC_NAME` (the button's text). `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` alone mean Google's issuer. Both sets at once stop the start with a clear message.
- An OmniAuth strategy, so CSRF protection and `state` stay as they are. Prefer a maintained gem if it passes every failure case below; otherwise a small strategy on `omniauth-oauth2`, which is already installed.
- Google's callback address stays, so existing Google clients need no change. Other providers get `/auth/oidc/callback`.
- `operators.google_uid` becomes `issuer` and `subject`, unique together. The migration fills in Google's issuer. It is done in two releases, so a rollback of the first works.
- The allowlist entry gains the operator who claimed it. The entry is then found by the operator, no longer by address. Existing entries are linked by today's address, all from Google.
- `operators:allow` also takes `SUBJECT`, for providers that do not verify addresses.
- Discovery and keys are read when needed and cached. An unknown key id reads the keys again, at most once a minute.
- A fresh sign-in for setting up an authenticator asks for `max_age=0`. If the provider returns `auth_time` it must be within the window; if not, today's rule holds (the token's own time).
- The content security policy allows forms to go to the provider's authorization address instead of always Google's.
- Words that name Google: the sign-in page, its errors, the second factor's set-up, the privacy page, `docs/operations/`.
- Signing out ends the session here, not at the provider.

## Slice B2: groups to roles

- `FLEET_OIDC_GROUPS_CLAIM` turns it on. The claim is a list of strings in the ID token. No call to the provider's own API is made for it.
- A table maps a group to a role and limit, changed on the operators page (new code) or with `operators:map_group`. Turning it on with an empty map is refused at sign-in for all, so the guide fills the map first.
- The role is written at each sign-in and audited when it changed. The page shows "from your provider" and no form.
- The last-administrator trigger leaves these roles alone: refusing would keep access that the organisation took away.
- A claim that is missing, not a list, or replaced by a pointer because it was too long is refused, each with its own reason in the server log.

## Slice B3: break glass

- `operators:break_glass EMAIL=...`, a table for the hashed code, a form on the sign-in page and one public POST route, added to the list of public actions.
- The session is marked, lasts 1 hour, and never counts as a fresh sign-in.
- Mockup first: the form and the mark on every page.
- `docs/operations/` says how to reach the server when Cloudflare Access depends on the same provider.

## Rules and edge cases

- Email is never used to join accounts across issuers. It claims an invitation once, when the provider states it is verified.
- SAML is left out until someone needs it; the docs name proxies that bridge it.
- The server starts, and signed-in people work on, while the provider is down.
- A changed address at the provider changes only the label.
- Tokens and codes never reach the logs. A refused sign-in logs the reason, the issuer and the subject.
- After a change of issuer nobody of the old one can sign in, and their live sessions end on the next request.

## Tests

- Each failure alone: issuer, audience, nonce, `state`, PKCE, expiry, algorithm (`none`, and a shared-secret one), unknown key, unverified address, an address someone else already claimed.
- Groups: none mapped, several mapped, missing claim, too many groups, a demotion of the last administrator.
- Break glass: used twice, expired, wrong, guessed often, for someone who is no administrator, with the provider down.
- The migration keeps an existing Google operator's id, history and authenticator.
- Keycloak runs in CI for one real round trip. Google, Entra ID, Okta and authentik are covered by recorded discovery documents and tokens, and by hand where an account exists.

## Open questions

- Questions 3, 4 and 5 of ADR 0048.
