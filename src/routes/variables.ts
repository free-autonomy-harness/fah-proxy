// Read routes for org-level Actions variables (PROXY_V1 §10.1, §10.2, §6.4).
//
//   GET /v1/actions/variables        -> list without values
//   GET /v1/actions/variables/{name} -> one variable with its value
//
// Both are owner-only and read-only; there is no variables-write route in v1.

import { canonicalizeName, checkName } from "../names";
import {
  UPSTREAM_LIST_MAX_ITEMS,
  collectUpstreamList,
  decodeJson,
  errorResult,
  filterResourceEntries,
  isRecord,
  jsonResult,
  mapUpstreamFailure,
  requestUpstream,
  upstreamErrorResult,
  type RouteDeps,
  type RouteResult,
  type UpstreamListPage,
} from "./shared";

function variablesPath(org: string): string {
  return `/orgs/${encodeURIComponent(org)}/actions/variables`;
}

function parseVariablesPage(body: unknown): UpstreamListPage | null {
  if (!isRecord(body)) return null;
  const total = body.total_count;
  if (typeof total !== "number" || !Number.isSafeInteger(total) || total < 0) return null;
  if (!Array.isArray(body.variables)) return null;
  // Bound the page before collectUpstreamList spreads it into an array: a
  // single huge page (fits in 1 MiB) would hit the V8 argument limit with
  // RangeError -> 500 internal_error instead of the documented
  // 502 list_truncated. Keeping MAX+1 items is enough to trigger the cap.
  return { totalCount: total, items: body.variables.slice(0, UPSTREAM_LIST_MAX_ITEMS + 1) };
}

export async function handleVariablesList(deps: RouteDeps): Promise<RouteResult> {
  const collected = await collectUpstreamList(deps, variablesPath(deps.org), parseVariablesPage);
  if (!collected.ok) return collected.result;
  const entries = filterResourceEntries(collected.items, deps.allowlist);
  if (entries === null) return upstreamErrorResult({ upstreamStatus: collected.upstreamStatus });
  return jsonResult(200, { variables: entries, count: entries.length }, undefined, {
    resultCount: entries.length,
    upstreamStatus: collected.upstreamStatus,
  });
}

export async function handleVariableGet(deps: RouteDeps, rawName: string): Promise<RouteResult> {
  const checked = checkName(rawName, deps.allowlist);
  if (!checked.ok) return errorResult(checked.code, checked.reason);

  const call = await requestUpstream(deps, "GET", `${variablesPath(deps.org)}/${encodeURIComponent(checked.name)}`);
  if (!call.ok) return call.result;

  const failure = mapUpstreamFailure(call.response, "not_found");
  if (failure !== null) return failure;

  const decoded = decodeJson(call.response);
  if (!decoded.ok) return decoded.result;
  const body = decoded.value;
  if (!isRecord(body)) return upstreamErrorResult();
  // The upstream name must canonicalize to exactly the requested name; a raw
  // upstream name is never reflected to the client.
  const upstreamName = typeof body.name === "string" ? canonicalizeName(body.name) : null;
  if (upstreamName === null || !upstreamName.ok || upstreamName.name !== checked.name) {
    return upstreamErrorResult({ upstreamStatus: call.response.status });
  }
  if (typeof body.value !== "string" || typeof body.created_at !== "string" || typeof body.updated_at !== "string") {
    return upstreamErrorResult({ upstreamStatus: call.response.status });
  }
  // A variable value is sensitive data (§10.2): no-store is explicit here and
  // also part of the standard headers of every response.
  return jsonResult(
    200,
    { name: checked.name, value: body.value, created_at: body.created_at, updated_at: body.updated_at },
    { "Cache-Control": "no-store" },
    { upstreamStatus: call.response.status },
  );
}
