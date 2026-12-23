// Read routes for org-level Actions secrets (PROXY_V1 §9.2, §10.1, §10.2, §6.4).
//
//   GET /v1/actions/secrets           -> names and metadata only (never values)
//   GET /v1/actions/secrets/public-key -> {key_id, key} for the browser sealed box
//
// There is no client route to read a secret by name: GitHub never returns a
// secret value. Write routes (PUT/DELETE) arrive in PR3b.

import {
  collectUpstreamList,
  decodeJson,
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

const KEY_ID_RE = /^[0-9]{1,64}$/;
const SEALED_BOX_PUBLIC_KEY_BYTES = 32;

function secretsPath(org: string): string {
  return `/orgs/${encodeURIComponent(org)}/actions/secrets`;
}

function parseSecretsPage(body: unknown): UpstreamListPage | null {
  if (!isRecord(body)) return null;
  const total = body.total_count;
  if (typeof total !== "number" || !Number.isSafeInteger(total) || total < 0) return null;
  if (!Array.isArray(body.secrets)) return null;
  return { totalCount: total, items: body.secrets };
}

/**
 * Strict standard-base64 (PROXY_V1 §9.4 steps 1-4): alphabet, mandatory
 * padding, decodability and canonical round-trip. URL-safe input is rejected.
 */
export function strictBase64Bytes(value: unknown): Uint8Array | null {
  if (typeof value !== "string" || value.length === 0) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/u.test(value)) return null;
  if (value.length % 4 !== 0) return null;
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    return null;
  }
  if (btoa(binary) !== value) return null;
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function handleSecretsList(deps: ReadRouteDeps): Promise<ReadRouteResult> {
  const collected = await collectUpstreamList(deps, secretsPath(deps.org), parseSecretsPage);
  if (!collected.ok) return collected.result;
  const entries = filterResourceEntries(collected.items, deps.allowlist);
  if (entries === null) return upstreamErrorResult();
  return jsonResult(200, { secrets: entries, count: entries.length });
}

export async function handlePublicKey(deps: ReadRouteDeps): Promise<ReadRouteResult> {
  const call = await requestUpstream(deps, "GET", `${secretsPath(deps.org)}/public-key`);
  if (!call.ok) return call.result;

  // Upstream 404 here is a 502 (§11.4), never a client 404.
  const failure = mapUpstreamFailure(call.response);
  if (failure !== null) return failure;

  const decoded = decodeJson(call.response);
  if (!decoded.ok) return decoded.result;
  const body = decoded.value;
  if (!isRecord(body)) return upstreamErrorResult();
  // key_id stays a string: GitHub sends a numeric string (§9.2, §13.2).
  const keyId = body.key_id;
  if (typeof keyId !== "string" || !KEY_ID_RE.test(keyId)) return upstreamErrorResult();
  const key = strictBase64Bytes(body.key);
  if (key === null || key.length !== SEALED_BOX_PUBLIC_KEY_BYTES) return upstreamErrorResult();
  return jsonResult(200, { key_id: keyId, key: body.key });
}
