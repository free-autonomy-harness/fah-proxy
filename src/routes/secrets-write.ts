// Write routes for org-level Actions secrets (PROXY_V1 §8, §9, §10.2, §11.3).
//
//   PUT    /v1/actions/secrets/{name} -> sealed ciphertext only, policy-checked
//   DELETE /v1/actions/secrets/{name} -> pre-GET then DELETE (idempotent by fact)
//
// Both routes are owner-only and exist only when PROXY_READ_ONLY is exactly
// "false" (enforced in index.ts before any App token is minted, §10.4). The
// Worker never sees plaintext: PUT accepts only `encrypted_value` + `key_id`
// and validates them against a freshly fetched public key (§9.2).

import { checkName } from "../names";
import { checkSecretPolicy, type PolicyConfig } from "../policy";
import type { SealedPayload } from "../sealed";
import {
  emptyResult,
  errorResult,
  lookupPublicKey,
  mapUpstreamFailure,
  requestUpstream,
  upstreamErrorResult,
  type RouteDeps,
  type RouteResult,
} from "./shared";

/** §11.3: request body limit for PUT. */
export const MAX_REQUEST_BODY_BYTES = 16 * 1024;
/**
 * Same reasoning as the upstream reader: the byte cap does not stop a stream
 * of zero-length chunks, so empty reads have their own small budget and
 * exceeding it is a fail-closed 413, never an endless read.
 */
export const MAX_REQUEST_BODY_EMPTY_CHUNKS = 16;

function secretsPath(org: string): string {
  return `/orgs/${encodeURIComponent(org)}/actions/secrets`;
}

// ---------------------------------------------------------------------------
// Body limits and media type (§11.3).
// ---------------------------------------------------------------------------

/**
 * `application/json` with optional parameters; a `charset`, when present,
 * must be utf-8 (case-insensitive, optional quotes). Anything else -> 415.
 */
export function isJsonContentType(value: string | null): boolean {
  if (value === null) return false;
  const [mediaType, ...parameters] = value.split(";");
  if (mediaType?.trim().toLowerCase() !== "application/json") return false;
  for (const parameter of parameters) {
    const equals = parameter.indexOf("=");
    if (equals === -1) continue; // a bare parameter carries no charset
    const name = parameter.slice(0, equals).trim().toLowerCase();
    let parameterValue = parameter.slice(equals + 1).trim();
    if (parameterValue.length >= 2 && parameterValue.startsWith('"') && parameterValue.endsWith('"')) {
      parameterValue = parameterValue.slice(1, -1);
    }
    if (name === "charset" && parameterValue.toLowerCase() !== "utf-8") return false;
  }
  return true;
}

export type BodyReadResult = { ok: true; text: string } | { ok: false; result: RouteResult };

/**
 * Reads the request body with the 16 KiB cap, enforced both on the declared
 * Content-Length (before reading) and while streaming. The body is never
 * logged or stored.
 */
export async function readLimitedRequestBody(
  request: Request,
  maxBytes = MAX_REQUEST_BODY_BYTES,
): Promise<BodyReadResult> {
  const declared = request.headers.get("content-length");
  if (declared !== null && /^[0-9]+$/u.test(declared) && Number(declared) > maxBytes) {
    return { ok: false, result: errorResult("payload_too_large", "payload_too_large") };
  }
  if (request.body === null) return { ok: true, text: "" };

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let empty = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined || value.byteLength === 0) {
        if (++empty > MAX_REQUEST_BODY_EMPTY_CHUNKS) {
          await reader.cancel().catch(() => {});
          return { ok: false, result: errorResult("payload_too_large", "payload_too_large") };
        }
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, result: errorResult("payload_too_large", "payload_too_large") };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, result: errorResult("invalid_request", "invalid_request") };
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    return { ok: false, result: errorResult("invalid_request", "invalid_request") };
  }
}

// ---------------------------------------------------------------------------
// PUT
// ---------------------------------------------------------------------------

/**
 * §8.3: the upstream PUT carries the configured policy, not just the
 * ciphertext. Without `visibility` GitHub falls back to its default (`all`) on
 * create and may reset an existing secret, so the reconciled policy would be
 * checked but never applied. `selected_repository_ids` is sent only for
 * `selected` (the API rejects it otherwise).
 */
export function secretPutBody(sealed: SealedPayload, policy: PolicyConfig): Record<string, unknown> {
  return {
    encrypted_value: sealed.encryptedValue,
    key_id: sealed.keyId,
    visibility: policy.visibility,
    ...(policy.visibility === "selected"
      ? { selected_repository_ids: [...policy.selectedRepositoryIds] }
      : {}),
  };
}

/**
 * §9.2: policy check -> forced-fresh public key (cache ignored) -> key_id
 * compare (409 with the current id on mismatch) -> upstream PUT. 201 and 204
 * from GitHub both become the client's 204.
 *
 * `sealed` is already validated by the caller (before the token is minted,
 * §11.1 step 5).
 */
export async function handleSecretPut(
  deps: RouteDeps,
  rawName: string,
  sealed: SealedPayload,
  policy: PolicyConfig,
): Promise<RouteResult> {
  const checked = checkName(rawName, deps.allowlist);
  if (!checked.ok) return errorResult(checked.code, checked.reason);

  const policyVerdict = await checkSecretPolicy(deps, checked.name, policy);
  if (!policyVerdict.ok) return policyVerdict.result;

  const keyLookup = await lookupPublicKey(deps, "fresh");
  if (!keyLookup.ok) return keyLookup.result;
  if (keyLookup.key.keyId !== sealed.keyId) {
    return errorResult("key_mismatch", "key_mismatch", {
      extraBody: { key_id: keyLookup.key.keyId },
      audit: { upstreamStatus: keyLookup.upstreamStatus, keyId: keyLookup.key.keyId },
    });
  }

  const call = await requestUpstream(deps, "PUT", `${secretsPath(deps.org)}/${encodeURIComponent(checked.name)}`, {
    body: JSON.stringify(secretPutBody(sealed, policy)),
    contentType: "application/json",
  });
  if (!call.ok) return call.result;

  if (call.response.status === 201 || call.response.status === 204) {
    return emptyResult(204, { upstreamStatus: call.response.status, keyId: sealed.keyId });
  }
  const failure = mapUpstreamFailure(call.response);
  return failure ?? upstreamErrorResult({ upstreamStatus: call.response.status });
}

// ---------------------------------------------------------------------------
// DELETE
// ---------------------------------------------------------------------------

/**
 * §10.2: pre-GET decides `existed`; the DELETE answer is interpreted against
 * it. A 404 after a 200 is a race and becomes 502, never a fake 204.
 */
export async function handleSecretDelete(deps: RouteDeps, rawName: string): Promise<RouteResult> {
  const checked = checkName(rawName, deps.allowlist);
  if (!checked.ok) return errorResult(checked.code, checked.reason);
  const path = `${secretsPath(deps.org)}/${encodeURIComponent(checked.name)}`;

  const pre = await requestUpstream(deps, "GET", path);
  if (!pre.ok) return pre.result;
  let existed: boolean;
  if (pre.response.status === 404) {
    existed = false;
  } else {
    const failure = mapUpstreamFailure(pre.response);
    if (failure !== null) return failure;
    // A 200 body is not needed: only existence matters here.
    existed = true;
  }

  // Once the pre-GET decided existence, every DELETE outcome keeps that fact
  // in the audit event (§13.2: resource_existed is set for DELETE secret
  // from the pre-GET), including failures of the DELETE call itself.
  const withExisted = (result: RouteResult): RouteResult => {
    if (result.kind !== "error") return result;
    return { ...result, audit: { ...(result.audit ?? {}), resourceExisted: existed } };
  };

  const deleted = await requestUpstream(deps, "DELETE", path);
  if (!deleted.ok) return withExisted(deleted.result);

  if (deleted.response.status === 204) {
    return emptyResult(204, { upstreamStatus: deleted.response.status, resourceExisted: existed });
  }
  if (deleted.response.status === 404) {
    // The secret vanished between the pre-GET and the DELETE: report an
    // upstream error instead of pretending the operation was clean. The
    // audit keeps the fact that it existed (§10.2).
    if (existed) {
      return errorResult("upstream_error", "upstream_error", {
        audit: { upstreamStatus: deleted.response.status, resourceExisted: true },
      });
    }
    return emptyResult(204, { upstreamStatus: deleted.response.status, resourceExisted: false });
  }
  const failure = mapUpstreamFailure(deleted.response);
  return withExisted(failure ?? upstreamErrorResult({ upstreamStatus: deleted.response.status }));
}
