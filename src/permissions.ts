// Least-privilege installation-token permissions (PROXY_V1 §7.4).
//
// Every token carries `metadata: read` plus exactly one capability:
//   - variables read  -> `organization_actions_variables: read`
//   - secrets read    -> `organization_secrets: read`
//   - secrets write   -> `organization_secrets: write`
//
// JSON keys were verified against GitHub's documentation on PR2 (§18.8):
// the "Organization permissions for Variables/Secrets" sections of the
// GitHub App permissions reference and the REST OpenAPI `app-permissions`
// schema. `organization_actions_variables` is the ORGANIZATION "Variables"
// permission; `actions_variables` is the repository-level one and is never
// used here because the proxy only calls org endpoints (§10.1, §7.4, §15.1).
// Tests pin the exact objects, so a key change is a reviewable diff.
//
// `organization_actions_variables: write` is never requested in v1:
// variables-write routes do not exist (§2.2, §10.1). `secrets: write`
// covers read for the same resource, so a write route never adds
// `organization_secrets: read` (§7.4).

export interface InstallationPermissions {
  metadata: "read";
  organization_actions_variables?: "read";
  organization_secrets?: "read" | "write";
}

export type RouteCapability = "variables:read" | "secrets:read" | "secrets:write";

/** Exact permission object for each capability. Frozen: callers get copies. */
export const ROUTE_PERMISSIONS: Readonly<Record<RouteCapability, Readonly<InstallationPermissions>>> =
  Object.freeze({
    "variables:read": Object.freeze({ metadata: "read", organization_actions_variables: "read" }),
    "secrets:read": Object.freeze({ metadata: "read", organization_secrets: "read" }),
    "secrets:write": Object.freeze({ metadata: "read", organization_secrets: "write" }),
  });

/**
 * The widest permission set the proxy may ever request. The GitHub App itself
 * is configured with these org permissions (owner-only step, §15.1); a token
 * can never be granted more than its App has.
 */
export const APP_MAX_PERMISSIONS: Readonly<InstallationPermissions> = Object.freeze({
  metadata: "read",
  organization_actions_variables: "read",
  organization_secrets: "write",
});

export const ROUTE_CAPABILITIES: readonly RouteCapability[] = Object.freeze([
  "variables:read",
  "secrets:read",
  "secrets:write",
]);

/** A fresh copy, so callers can never mutate the frozen table. */
export function permissionsForCapability(capability: RouteCapability): InstallationPermissions {
  return { ...ROUTE_PERMISSIONS[capability] };
}

const ROUTE_TABLE: ReadonlyArray<readonly [method: string, pattern: RegExp, capability: RouteCapability]> = [
  ["GET", /^\/v1\/actions\/variables$/u, "variables:read"],
  ["GET", /^\/v1\/actions\/variables\/[^/]+$/u, "variables:read"],
  ["GET", /^\/v1\/actions\/secrets$/u, "secrets:read"],
  ["GET", /^\/v1\/actions\/secrets\/public-key$/u, "secrets:read"],
  ["PUT", /^\/v1\/actions\/secrets\/[^/]+$/u, "secrets:write"],
  ["DELETE", /^\/v1\/actions\/secrets\/[^/]+$/u, "secrets:write"],
];

/**
 * Capability needed by an exact v1 route (§7.4 table), or null when the route
 * does not exist / needs no App token. The router decides 404s; this mapping
 * only answers the downscope question for routes that were matched.
 */
export function capabilityForRoute(method: string, pathname: string): RouteCapability | null {
  const upper = method.toUpperCase();
  for (const [routeMethod, pattern, capability] of ROUTE_TABLE) {
    if (routeMethod === upper && pattern.test(pathname)) return capability;
  }
  return null;
}

/** Downscoped permissions for an exact v1 route, or null when there is none. */
export function permissionsForRoute(method: string, pathname: string): InstallationPermissions | null {
  const capability = capabilityForRoute(method, pathname);
  return capability === null ? null : permissionsForCapability(capability);
}

const PERMISSION_KEYS: ReadonlySet<string> = new Set([
  "metadata",
  "organization_actions_variables",
  "organization_secrets",
]);

/**
 * True only for an exact least-privilege object: `metadata: read` plus
 * exactly one capability, never `organization_actions_variables: write`,
 * never an extra key. Minting refuses anything else (fail-closed).
 */
export function isLeastPrivilegePermissions(value: unknown): value is InstallationPermissions {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!PERMISSION_KEYS.has(key)) return false;
  }
  if (record.metadata !== "read") return false;
  const hasVariables = record.organization_actions_variables !== undefined;
  const hasSecrets = record.organization_secrets !== undefined;
  if (hasVariables === hasSecrets) return false; // exactly one capability
  if (hasVariables && record.organization_actions_variables !== "read") return false; // never write
  if (hasSecrets && record.organization_secrets !== "read" && record.organization_secrets !== "write") {
    return false;
  }
  return true;
}
