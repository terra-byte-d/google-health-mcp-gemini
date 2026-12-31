import { GOOGLE_HEALTH_DATA_TYPES } from "../constants.js";

const READONLY_HEALTH_SCOPE_RE = /^https:\/\/www\.googleapis\.com\/auth\/googlehealth\.([a-z0-9_]+)(?:\.readonly)?$/;

export function extractReadOnlyScopeFamilies(scopes: Iterable<string>): Set<string> {
  const families = new Set<string>();
  for (const raw of scopes) {
    const scope = raw.trim();
    if (!scope || scope.endsWith(".writeonly")) continue;
    const match = READONLY_HEALTH_SCOPE_RE.exec(scope);
    if (match?.[1]) families.add(match[1]);
  }
  return families;
}

export function resolveRemoteActiveScopeFamilies(
  configScopes: readonly string[],
  tokenScopeString?: string
): Set<string> {
  const configured = extractReadOnlyScopeFamilies(configScopes);
  if (!tokenScopeString) return configured;
  const granted = extractReadOnlyScopeFamilies(tokenScopeString.split(/\s+/));
  if (granted.size === 0) return configured;
  const active = new Set<string>();
  for (const family of configured) {
    if (granted.has(family)) active.add(family);
  }
  return active;
}

export function scopeFamilyForDataType(dataType: string): string | undefined {
  const entry = GOOGLE_HEALTH_DATA_TYPES.find((item) => item.slug === dataType);
  return entry?.scope;
}

export function filterDataTypesByScopeFamilies(families: ReadonlySet<string>) {
  return GOOGLE_HEALTH_DATA_TYPES.filter((entry) => families.has(entry.scope));
}
