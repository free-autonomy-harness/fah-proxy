// Secret/variable name canonicalization and allowlist (PROXY_V1 §6).
//
// The exact same rule applies to secrets and variables (one allowlist):
// decode exactly once -> reject double encoding -> ASCII [A-Za-z0-9_] only ->
// UPPERCASE -> ^[A-Z][A-Z0-9_]{0,63}$ -> exact allowlist membership.
//
// `raw` is always the raw path segment from the original URL (still
// percent-encoded) or an upstream-provided name. The decoded/uppercased value
// is the only one that leaves this module; raw input is never echoed.

export const NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

const RAW_NAME_RE = /^[A-Za-z0-9_]*$/;

export type NameReason = "invalid_request" | "invalid_name" | "name_not_allowed";

export type CanonicalName = { ok: true; name: string } | { ok: false; reason: NameReason };

/**
 * §6.2 steps 1-6 (no allowlist): decode once, reject a remaining `%`, reject
 * every character outside [A-Za-z0-9_], uppercase, then the strict regex.
 * Empty input is rejected by the regex (HTTP empty segments are 404 earlier).
 */
export function canonicalizeName(raw: string): CanonicalName {
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return { ok: false, reason: "invalid_request" };
  }
  if (decoded.includes("%")) return { ok: false, reason: "invalid_name" };
  if (!RAW_NAME_RE.test(decoded)) return { ok: false, reason: "invalid_name" };
  const name = decoded.toUpperCase(); // ASCII-only after the check above.
  if (!NAME_RE.test(name)) return { ok: false, reason: "invalid_name" };
  return { ok: true, name };
}

export type CheckedName =
  | { ok: true; name: string }
  | { ok: false; status: 400 | 403; code: "invalid_request" | "name_not_allowed"; reason: NameReason };

/** §6.2 steps 1-8 for an incoming request name. */
export function checkName(raw: string, allowlist: ReadonlySet<string>): CheckedName {
  const canonical = canonicalizeName(raw);
  if (!canonical.ok) {
    return { ok: false, status: 400, code: "invalid_request", reason: canonical.reason };
  }
  if (!allowlist.has(canonical.name)) {
    return { ok: false, status: 403, code: "name_not_allowed", reason: "name_not_allowed" };
  }
  return { ok: true, name: canonical.name };
}
