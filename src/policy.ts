// Secret visibility policy reconciliation before PUT (PROXY_V1 §8.3).
//
// The client can never influence `visibility` / `selected_repository_ids`:
// the desired policy comes from Worker config only. Before mutating a secret
// the Worker reads the current GitHub policy and refuses with 409
// policy_mismatch unless it is identical (visibility string and, for
// `selected`, the exact set of repository ids). A policy that cannot be
// verified completely is never a pass.

import { decodeJson, isRecord, mapUpstreamFailure, requestUpstream, upstreamErrorResult, type RouteDeps, type RouteResult } from "./routes/shared";

export interface PolicyConfig {
  visibility: "all" | "private" | "selected";
  selectedRepositoryIds: readonly number[];
}

export type PolicyVerdict = { ok: true } | { ok: false; result: RouteResult };

const POLICY_PAGE_SIZE = 100;
const POLICY_MAX_REPOSITORIES = 1000;
const POLICY_MAX_PAGES = POLICY_MAX_REPOSITORIES / POLICY_PAGE_SIZE;

function policyMismatch(): RouteResult {
  return { kind: "error", status: 409, code: "policy_mismatch", reason: "policy_mismatch" };
}

function sameIdSet(actual: ReadonlySet<number>, expected: readonly number[]): boolean {
  const wanted = new Set(expected);
  if (actual.size !== wanted.size) return false;
  for (const id of actual) {
    if (!wanted.has(id)) return false;
  }
  return true;
}

function isVisibility(value: unknown): value is PolicyConfig["visibility"] {
  return value === "all" || value === "private" || value === "selected";
}

/**
 * Reads every page of `.../secrets/{name}/repositories` and returns the id set.
 * `total_count > 1000` is 409 policy_mismatch (policy cannot be checked in
 * full); an incomplete or inconsistent read is 502 upstream_error (§8.3).
 */
async function readSelectedRepositoryIds(
  deps: RouteDeps,
  secretPath: string,
): Promise<{ ok: true; ids: Set<number> } | { ok: false; result: RouteResult }> {
  const ids = new Set<number>();
  let totalCount: number | null = null;

  for (let page = 1; page <= POLICY_MAX_PAGES; page++) {
    const call = await requestUpstream(
      deps,
      "GET",
      `${secretPath}/repositories?per_page=${POLICY_PAGE_SIZE}&page=${page}`,
    );
    if (!call.ok) return { ok: false, result: call.result };
    const failure = mapUpstreamFailure(call.response);
    if (failure !== null) return { ok: false, result: failure };

    const decoded = decodeJson(call.response);
    if (!decoded.ok) return { ok: false, result: decoded.result };
    const body = decoded.value;
    if (
      !isRecord(body) ||
      typeof body.total_count !== "number" ||
      !Number.isSafeInteger(body.total_count) ||
      body.total_count < 0 ||
      !Array.isArray(body.repositories)
    ) {
      return { ok: false, result: upstreamErrorResult() };
    }
    if (totalCount === null) {
      totalCount = body.total_count;
      if (totalCount > POLICY_MAX_REPOSITORIES) return { ok: false, result: policyMismatch() };
    } else if (body.total_count !== totalCount) {
      return { ok: false, result: upstreamErrorResult() };
    }

    for (const repository of body.repositories) {
      if (
        !isRecord(repository) ||
        typeof repository.id !== "number" ||
        !Number.isSafeInteger(repository.id) ||
        repository.id <= 0
      ) {
        return { ok: false, result: upstreamErrorResult() };
      }
      ids.add(repository.id);
    }

    if (ids.size >= totalCount) break;
    if (body.repositories.length < POLICY_PAGE_SIZE) break;
  }

  // Duplicates or a short read mean the set is not provably complete.
  if (totalCount === null || ids.size !== totalCount) return { ok: false, result: upstreamErrorResult() };
  return { ok: true, ids };
}

/**
 * §8.3: compares the live policy of `name` with the configured one.
 * 404 means the secret does not exist yet, so PUT creates it with the
 * configured policy. Any mismatch is 409 before the mutation.
 */
export async function checkSecretPolicy(
  deps: RouteDeps,
  name: string,
  policy: PolicyConfig,
): Promise<PolicyVerdict> {
  const secretPath = `/orgs/${encodeURIComponent(deps.org)}/actions/secrets/${encodeURIComponent(name)}`;
  const call = await requestUpstream(deps, "GET", secretPath);
  if (!call.ok) return { ok: false, result: call.result };

  if (call.response.status === 404) return { ok: true }; // no secret yet: PUT creates

  const failure = mapUpstreamFailure(call.response);
  if (failure !== null) return { ok: false, result: failure };

  const decoded = decodeJson(call.response);
  if (!decoded.ok) return { ok: false, result: decoded.result };
  const body = decoded.value;
  if (!isRecord(body) || !isVisibility(body.visibility)) return { ok: false, result: upstreamErrorResult() };
  const liveVisibility = body.visibility;

  if (liveVisibility === "selected") {
    // A deterministic visibility mismatch is decided before the id pages are
    // read: an endpoint failure must not turn 409 into 502.
    if (policy.visibility !== "selected") return { ok: false, result: policyMismatch() };
    const repositories = await readSelectedRepositoryIds(deps, secretPath);
    if (!repositories.ok) return { ok: false, result: repositories.result };
    if (!sameIdSet(repositories.ids, policy.selectedRepositoryIds)) return { ok: false, result: policyMismatch() };
    return { ok: true };
  }

  if (liveVisibility !== policy.visibility) return { ok: false, result: policyMismatch() };
  return { ok: true };
}
