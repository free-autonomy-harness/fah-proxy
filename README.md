# fah-proxy

Owner-only serverless proxy for org-level GitHub Actions variables and secrets:
`fah-console` (browser) authenticates the owner, the Worker talks to
`https://api.github.com` with a minimal GitHub App installation token. v1 is
read-only by default and never sees secret plaintext (sealed box in the browser).

This repository is the `fah-proxy` leaf (PROXY_V1). **PR1 is the Worker auth
shell**: fail-closed config, CORS, Durable Object rate limiting, Bearer
owner+org-admin authentication, and exactly two routes:

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/health` | no | no config, no CORS headers, no rate limit, no GitHub |
| GET | `/v1/whoami` | owner | `{id, login, org_admin: true}` after auth |

Everything else answers `404 not_found` (after the earlier phases), and every
route except `/health` answers `503 config_invalid` until the configuration is
complete. No upstream GitHub calls happen in PR1 except `GET /user` and the org
membership checks that authenticate the caller.

**PR2 adds the GitHub App credential layer** (stacked on PR1; no public route
changes): RS256 App JWT without `aud` (§7.1), server-side installation id
discovery with an account check (§7.2), and installation tokens minted with
least-privilege downscoped permissions, reused only inside one request while
valid, and revoked after use (§7.3-§7.4). Everything is covered by unit tests
with a mocked GitHub API.

## Layout

```
src/config.ts      fail-closed config validation (§4), PEM/DER key checks (§7.1)
src/auth.ts        Bearer parsing, GET /user owner check, org admin check (§5)
src/github-app.ts  App JWT, installation id, token mint/downscope/revoke (§7)
src/permissions.ts exact least-privilege permission object per route (§7.4)
src/cors.ts        exact-origin CORS and preflight decisions (§11.2)
src/rate-limit.ts  HMAC client key + Durable Object fixed-window limiter (§12)
src/router.ts      exact method+path routing (§10.1)
src/index.ts       Worker entry and processing order (§11.1)
test/              unit/contract tests (vitest)
wrangler.toml      non-secret vars with PLACEHOLDERS + DO binding/migration
```

## Local development

Requires Node >= 20.

```sh
npm ci
npm test          # vitest run
npm run typecheck # tsc --noEmit
npx wrangler dev  # local Worker on http://127.0.0.1:8787 (workerd)
```

No secrets are needed to run tests or the local server. With the committed
placeholder vars, `GET /health` answers `200 {"status":"ok"}` and every other
route answers `503 config_invalid` - that is the intended fail-closed behavior.

To exercise auth locally, provide local-only values (never production secrets):
`wrangler dev` reads `.dev.vars` (gitignored) for secret bindings and accepts
`--var` for plain vars:

```sh
# .dev.vars (gitignored, local throwaway values only)
GITHUB_APP_PRIVATE_KEY="$(openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt)"
DEPLOYMENT_SALT="$(openssl rand -hex 32)"

npx wrangler dev \
  --var OWNER_USER_ID:<your-numeric-github-id> \
  --var ALLOWED_ORIGIN:https://console.example.com \
  --var GITHUB_APP_ID:123456
```

`GET /user` is still a real GitHub call, so a real user token is needed for a
successful `/v1/whoami`; unit tests cover the same flow with a mocked upstream.

## Tests

`npm test` covers the PR1 contract: config fail-closed rules (missing/invalid
origin, owner id, salt, allowlist, visibility, cache seconds, PEM key), auth
(no/duplicate header, Basic/token/Bot, query token, cookie, `ghs_`/`ghr_`,
`/user` failures, string/foreign id, scope reject, members 302/404/204,
membership pending/member/admin), CORS (exact origin, `Vary`, no credentials,
preflight 204/403/404, `/health` without CORS), Durable Object rate limiting
(HMAC of `CF-Connecting-IP`, `X-Forwarded-For` ignored, two-phase buckets,
`/health` never touches the DO), routing, response headers and the absence of
token/salt leakage in logs.

The PR2 suite pins the App layer: JWT header/claims (no `aud`, `exp - iat =
600`), RS256 signature verification, PKCS#8 and GitHub PKCS#1 fixtures yielding
the same public key, JWT reuse capped at 8 minutes, installation account
checking and the 1-hour cache (cleared on 401/404), exact permission objects
per route (never `variables: write`), `expires_at` never sent on mint, one retry
for a nearly expired token, in-request reuse only while >60s remain, revoke on
dispose (idempotent) and revoke-failure reporting, fail-closed error mapping,
and the absence of JWT/token/upstream-body leakage in logs and errors.

## Owner-only steps (deploy)

Secrets, App permissions and deploys are done only by the owner:

1. Create a separate minimal GitHub App (not the main admin App) with org
   permissions Variables read, Secrets read/write, metadata read; install it.
2. Generate its private key (PKCS#8 preferred; PKCS#1 is accepted and wrapped)
   and put it into the Cloudflare secret binding:
   `npx wrangler secret put GITHUB_APP_PRIVATE_KEY`.
3. `npx wrangler secret put DEPLOYMENT_SALT` (at least 32 random bytes; rotate
   on suspicion - rotation resets rate-limit windows).
4. Fill the `[vars]` placeholders in `wrangler.toml` (`OWNER_USER_ID` is the
   numeric GitHub user id, not a login; `ALLOWED_ORIGIN` is the exact console
   origin; the allowlist is an explicit JSON array of canonical names).
5. First deploy creates the `RateLimiter` Durable Object namespace from the
   `v1` migration: `npx wrangler deploy`.
6. Measure CPU of the auth shell (HMAC + DO round) with Workers metrics or
   `npx wrangler tail`; the free Workers plan is limited to 10 ms CPU. Record
   the result - the Workers plan decision is made after the PR2 RS256
   measurement.

No secret is ever committed: `wrangler.toml` holds placeholders and non-secret
vars only, and `.dev.vars` is gitignored.
