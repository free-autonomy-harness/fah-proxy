import { describe, expect, it } from "vitest";
import {
  APP_MAX_PERMISSIONS,
  ROUTE_CAPABILITIES,
  ROUTE_PERMISSIONS,
  capabilityForRoute,
  isLeastPrivilegePermissions,
  permissionsForCapability,
  permissionsForRoute,
  type InstallationPermissions,
  type RouteCapability,
} from "../src/permissions";

describe("per-route downscope (§7.4)", () => {
  it("pins the exact permission object per capability", () => {
    expect(permissionsForCapability("variables:read")).toEqual({
      metadata: "read",
      organization_actions_variables: "read",
    });
    expect(permissionsForCapability("secrets:read")).toEqual({
      metadata: "read",
      organization_secrets: "read",
    });
    expect(permissionsForCapability("secrets:write")).toEqual({
      metadata: "read",
      organization_secrets: "write",
    });
  });

  it.each([
    ["GET", "/v1/actions/variables", "variables:read"],
    ["GET", "/v1/actions/variables/NVIDIA_API_KEY_1", "variables:read"],
    ["GET", "/v1/actions/secrets", "secrets:read"],
    ["GET", "/v1/actions/secrets/public-key", "secrets:read"],
    ["PUT", "/v1/actions/secrets/NVIDIA_API_KEY_1", "secrets:write"],
    ["DELETE", "/v1/actions/secrets/NVIDIA_API_KEY_1", "secrets:write"],
  ] as const)("maps %s %s to %s", (method, path, capability) => {
    expect(capabilityForRoute(method, path)).toBe(capability);
    expect(permissionsForRoute(method, path)).toEqual(permissionsForCapability(capability));
  });

  it.each([
    ["GET", "/v1/whoami"],
    ["GET", "/health"],
    ["POST", "/v1/actions/variables"],
    ["PATCH", "/v1/actions/variables/A"],
    ["DELETE", "/v1/actions/variables/A"],
    ["PUT", "/v1/actions/secrets"],
    ["GET", "/v1/actions/secrets/NAME"],
    ["GET", "/v1/actions/variables/"],
    ["GET", "/v1/actions/variables/A/B"],
    ["GET", "/v1/actions/secrets/public-key/extra"],
    ["GET", "/orgs/free-autonomy-harness/actions/secrets"],
  ] as const)("has no App-token capability for %s %s", (method, path) => {
    expect(capabilityForRoute(method, path)).toBeNull();
    expect(permissionsForRoute(method, path)).toBeNull();
  });

  it("never asks for variables write", () => {
    for (const capability of ROUTE_CAPABILITIES) {
      expect(permissionsForCapability(capability).organization_actions_variables).not.toBe("write");
    }
    expect(ROUTE_PERMISSIONS["variables:read"].organization_actions_variables).toBe("read");
  });

  it("keeps every route permission within the App's maximum", () => {
    const max = APP_MAX_PERMISSIONS as Record<string, string>;
    for (const capability of ROUTE_CAPABILITIES) {
      for (const [key, value] of Object.entries(ROUTE_PERMISSIONS[capability])) {
        if (value === undefined) continue;
        expect(max[key], `${capability}.${key}`).toBeDefined();
        if (key === "metadata") expect(value).toBe("read");
        else if (value === "write") expect(max[key]).toBe("write");
        else expect(["read", "write"]).toContain(max[key]);
      }
    }
  });

  it("hands out copies that cannot mutate the frozen table", () => {
    const first = permissionsForCapability("secrets:read");
    first.organization_secrets = "write";
    expect(ROUTE_PERMISSIONS["secrets:read"].organization_secrets).toBe("read");
    expect(permissionsForCapability("secrets:read").organization_secrets).toBe("read");
  });
});

describe("least-privilege validation (§7.4)", () => {
  it.each(ROUTE_CAPABILITIES)("accepts the exact %s object", (capability) => {
    expect(isLeastPrivilegePermissions(permissionsForCapability(capability))).toBe(true);
  });

  it.each([
    ["metadata only", { metadata: "read" }],
    ["metadata write", { metadata: "write", organization_secrets: "read" }],
    ["no metadata", { organization_secrets: "read" }],
    ["variables write", { metadata: "read", organization_actions_variables: "write" }],
    ["repository-level variables key", { metadata: "read", actions_variables: "read" }],
    ["variables + secrets", { metadata: "read", organization_actions_variables: "read", organization_secrets: "read" }],
    ["extra key", { metadata: "read", organization_secrets: "read", contents: "read" }],
    ["bad secrets level", { metadata: "read", organization_secrets: "admin" }],
    ["null", null],
    ["array", [{ metadata: "read", organization_secrets: "read" }]],
    ["string", "metadata=read"],
  ])("rejects %s", (_label, value) => {
    expect(isLeastPrivilegePermissions(value)).toBe(false);
  });

  it("rejects undefined-valued capability keys as absent", () => {
    expect(isLeastPrivilegePermissions({ metadata: "read", organization_secrets: undefined })).toBe(false);
  });

  it("exposes exactly three capabilities", () => {
    expect([...ROUTE_CAPABILITIES].sort()).toEqual(["secrets:read", "secrets:write", "variables:read"]);
    const typed: RouteCapability[] = [...ROUTE_CAPABILITIES];
    const permissions: InstallationPermissions[] = typed.map((capability) => permissionsForCapability(capability));
    expect(permissions).toHaveLength(3);
  });
});
