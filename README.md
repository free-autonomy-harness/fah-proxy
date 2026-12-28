# fah-proxy

Owner-only serverless proxy for org-level GitHub Actions variables and secrets:
`fah-console` (browser) authenticates the owner, the Worker talks to
`https://api.github.com` with a minimal GitHub App installation token. v1 is
read-only by default and never sees secret plaintext (sealed box in the browser).

This repository is the `fah-proxy` leaf (PROXY_V1). **PR1 was the Worker auth
shell**: fail-closed config, CORS, Durable Object rate limiting and Bearer
owner+org-admin authentication. The route surface after PR3c is:

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/health` | no | no config, no CORS headers, no rate limit, no GitHub |
| GET | `/v1/whoami` | owner | `{id, login, org_admin: true}` after auth |
| GET | `/v1/actions/variables` | owner | allowlisted variables, metadata only (no values) |
| GET | `/v1/actions/variables/{name}` | owner | one variable including its value, `Cache-Control: no-store` |
| GET | `/v1/actions/secrets` | owner | allowlisted secret names and metadata only |
| GET | `/v1/actions/secrets/public-key` | owner | `{key_id, key}` for the browser sealed box |
| PUT | `/v1/actions/secrets/{name}` | owner | sealed ciphertext only; requires `PROXY_READ_ONLY=false` |
| DELETE | `/v1/actions/secrets/{name}` | owner | requires `PROXY_READ_ONLY=false`; pre-GET decides idempotency |

Everything else answers `404 not_found` (after the earlier phases), and every
route except `/health` answers `503 config_invalid` until the configuration is
complete. Upstream calls are limited to GitHub's own API origin: `GET /user`
and the org membership checks that authenticate the caller, plus the Actions
read and sealed-write endpoints above through a downscoped installation token.

**PR2 adds the GitHub App credential layer** (stacked on PR1; no public route
changes): RS256 App JWT without `aud` (§7.1), server-side installation id
discovery with an account check (§7.2), and installation tokens minted with
least-privilege downscoped permissions, reused only inside one request while
valid, and revoked after use (§7.3-§7.4). Everything is covered by unit tests
with a mocked GitHub API.

**PR3a adds the read routes** (stacked on PR2): `src/upstream.ts` (fixed
`https://api.github.com` origin, `redirect: "manual"`, 10 s timeout, 1 MiB
response cap enforced while streaming), `src/names.ts` (decode exactly once →
UPPERCASE → `^[A-Z][A-Z0-9_]{0,63}$` → exact allowlist) and the variables /
secrets read handlers.

**PR3b adds the sealed write routes** (stacked on PR3a): `PUT`/`DELETE
/v1/actions/secrets/{name}`, enabled only by the exact `PROXY_READ_ONLY=false`.
PUT accepts only `{encrypted_value, key_id}` (strict standard base64, duplicate
JSON keys rejected, 16 KiB body cap), reconciles the live secret visibility with
the configured policy (409 `policy_mismatch`) and forwards that policy
(`visibility`, plus `selected_repository_ids` for `selected`) on the upstream
PUT so it is applied and not just checked, always re-reads the public key
(409 `key_mismatch` with the current id) and never sees plaintext. The public
key is cached in memory for at most 120 s (`PUBLIC_KEY_CACHE_SECONDS`) on GET.
DELETE does a pre-GET so a 404 race becomes 502, never a fake 204.

**PR3c finishes the contract** (stacked on PR3b): `src/audit.ts` emits exactly
one structured §13.2 event per request (20 allowed fields, explicit nulls,
canonical names only, `policy_hash` = first 16 hex of SHA-256 over
`visibility\nsorted(ids)` with numeric sorting; a failed token revoke is a
separate `token_revoke_failed` event) and `src/errors.ts` is the single
§10.3/§13.2 table: every error code has its documented status and only
documented reasons, so no caller hardcodes a status.

## Layout

```
src/config.ts      fail-closed config validation (§4), PEM/DER key checks (§7.1)
src/auth.ts        Bearer parsing, GET /user owner check, org admin check (§5)
src/names.ts       decode once, uppercase, strict regex, exact allowlist (§6)
src/github-app.ts  App JWT, installation id, token mint/downscope/revoke (§7)
src/permissions.ts exact least-privilege permission object per route (§7.4)
src/upstream.ts    fixed-origin client: manual redirects, timeout, 1 MiB cap (§11.3)
src/sealed.ts      sealed payload validation, public-key cache (§9)
src/policy.ts      visibility / selected-repositories reconciliation (§8.3)
src/audit.ts       §13.2 structured audit event (allowed fields only)
src/errors.ts      single §10.3 status + §13.2 reason table
src/routes/        handlers for variables and secrets, read and write (§10)
src/cors.ts        exact-origin CORS and preflight decisions (§11.2)
src/rate-limit.ts  HMAC client key + Durable Object fixed-window limiter (§12)
src/router.ts      exact method+path routing (§10.1)
src/index.ts       Worker entry and processing order (§11.1)
test/              unit/contract tests (vitest)
wrangler.toml      non-secret vars with PLACEHOLDERS + DO binding/migration
```

## Local development

Requires Node >= 22.19 (matches vitest/wrangler engines in the lockfile).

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
dispose (idempotent, waits for in-flight mints, closes the holder) and
revoke-failure reporting, fail-closed error mapping,
and the absence of JWT/token/upstream-body leakage in logs and errors.

The PR3a suite pins the read surface: the §6.2 name pipeline (single decode,
double-encoding and alphabet rejection, uppercase, 64-char cap, exact allowlist
with no wildcard/prefix matching, filtered and deduplicated upstream lists),
the fixed upstream origin with manual redirects, the 10 s timeout, the 1 MiB
streaming cap, pagination up to 1000 items (`list_truncated` instead of a
partial list), variables/secrets filtering without values, public-key
validation (`key_id` numeric string, strict standard base64, 32 bytes), the
§11.4 error mapping for reads (3xx/401/403/5xx → 502, 422 → 400, 429 and 403
secondary → 503 with a capped `Retry-After`), per-route downscoped permissions,
revocation in `finally`, and no token leakage.

The PR3c suite pins the final contract: the §10.3→§13.2 table (every code,
every reason, no invented pair), the exact audit field set with its
nullability, `policy_hash` numeric sorting, one event per request,
`resource_existed` on DELETE, a separate `token_revoke_failed` event, and
that no log line ever carries a token, salt, value, ciphertext, public key or
raw name. The URL-safe base64 rejection in the sealed-box roundtrip is
deterministic (the previous random ciphertext could contain no `+`/`/` and
make the test flaky).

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
