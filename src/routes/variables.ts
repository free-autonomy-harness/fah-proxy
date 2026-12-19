// Read routes for org-level Actions variables (PROXY_V1 §10.1, §10.2, §6.4).
//
//   GET /v1/actions/variables        -> list without values
//   GET /v1/actions/variables/{name} -> one variable with its value
//
// Both are owner-only and read-only; there is no variables-write route in v1.

import { canonicalizeName, checkName } from "../names";
import {
  collectUpstreamList,
  decodeJson,
  errorResult,
  filterResourceEntries,
  isRecord,
  jsonResult,
  mapUpstreamFailure,
  requestUpstream,
  upstreamErrorResult,
  type ReadRouteDeps,
  type ReadRouteResult,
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
  return { totalCount: total, items: body.variables };
}

export async function handleVariablesList(deps: ReadRouteDeps): Promise<ReadRouteResult> {
  const collected = await collectUpstreamList(deps, variablesPath(deps.org), parseVariablesPage);
  if (!collected.ok) return collected.result;
  const entries = filterResourceEntries(collected.items, deps.allowlist);
  if (entries === null) return upstreamErrorResult();
  return jsonResult(200, { variables: entries, count: entries.length });
}

export async function handleVariableGet(deps: ReadRouteDeps, rawName: string): Promise<ReadRouteResult> {
  const checked = checkName(rawName, deps.allowlist);
  if (!checked.ok) return errorResult(checked.status, checked.code, checked.reason);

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
    return upstreamErrorResult();
  }
  if (typeof body.value !== "string" || typeof body.created_at !== "string" || typeof body.updated_at !== "string") {
    return upstreamErrorResult();
  }
  // A variable value is sensitive data (§10.2): no-store is explicit here and
  // also part of the standard headers of every response.
  return jsonResult(
    200,
    { name: checked.name, value: body.value, created_at: body.created_at, updated_at: body.updated_at },
    { "Cache-Control": "no-store" },
  );
}
