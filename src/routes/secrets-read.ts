// Read routes for org-level Actions secrets (PROXY_V1 §9.2, §10.1, §10.2, §6.4).
//
//   GET /v1/actions/secrets           -> names and metadata only (never values)
//   GET /v1/actions/secrets/public-key -> {key_id, key} for the browser sealed box
//
// There is no client route to read a secret by name: GitHub never returns a
// secret value. The public key may be served from the in-memory cache for up
// to PUBLIC_KEY_CACHE_SECONDS (§9.3); PUT validation always forces a fresh
// read (src/routes/secrets-write.ts).

import {
  UPSTREAM_LIST_MAX_ITEMS,
  collectUpstreamList,
  filterResourceEntries,
  isRecord,
  jsonResult,
  lookupPublicKey,
  upstreamErrorResult,
  type RouteDeps,
  type RouteResult,
  type UpstreamListPage,
} from "./shared";

function secretsPath(org: string): string {
  return `/orgs/${encodeURIComponent(org)}/actions/secrets`;
}

function parseSecretsPage(body: unknown): UpstreamListPage | null {
  if (!isRecord(body)) return null;
  const total = body.total_count;
  if (typeof total !== "number" || !Number.isSafeInteger(total) || total < 0) return null;
  if (!Array.isArray(body.secrets)) return null;
  // Bound the page before collectUpstreamList spreads it into an array: a
  // single huge page (fits in 1 MiB) would hit the V8 argument limit with
  // RangeError -> 500 internal_error instead of the documented
  // 502 list_truncated. Keeping MAX+1 items is enough to trigger the cap.
  return { totalCount: total, items: body.secrets.slice(0, UPSTREAM_LIST_MAX_ITEMS + 1) };
}

export async function handleSecretsList(deps: RouteDeps): Promise<RouteResult> {
  const collected = await collectUpstreamList(deps, secretsPath(deps.org), parseSecretsPage);
  if (!collected.ok) return collected.result;
  const entries = filterResourceEntries(collected.items, deps.allowlist);
  if (entries === null) return upstreamErrorResult({ upstreamStatus: collected.upstreamStatus });
  return jsonResult(200, { secrets: entries, count: entries.length }, undefined, {
    resultCount: entries.length,
    upstreamStatus: collected.upstreamStatus,
  });
}

export async function handlePublicKey(deps: RouteDeps): Promise<RouteResult> {
  const lookup = await lookupPublicKey(deps, "cached");
  if (!lookup.ok) return lookup.result;
  return jsonResult(200, { key_id: lookup.key.keyId, key: lookup.key.key }, undefined, {
    keyId: lookup.key.keyId,
    upstreamStatus: lookup.upstreamStatus,
  });
}
