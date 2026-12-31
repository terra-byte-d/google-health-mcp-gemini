import { GOOGLE_HEALTH_DATA_TYPES } from "../constants.js";

const READONLY_HEALTH_SCOPE_RE = /^https:\/\/www\.googleapis\.com\/auth\/googlehealth\.([a-z0-9_]+)\.readonly$/;

function isGoogleHealthScopeToken(token: string): boolean {
  return token.startsWith("https://www.googleapis.com/auth/googlehealth.") || token.includes("googlehealth");
}

export function isStrictlyReadOnlyHealthGrant(scopeString: string | undefined): boolean {
  if (!scopeString || typeof scopeString !== "string") return false;
  const tokens = scopeString.trim().split(/\s+/).filter(Boolean);
  const healthTokens = tokens.filter(isGoogleHealthScopeToken);
  if (healthTokens.length === 0) return false;
  return healthTokens.every((token) => READONLY_HEALTH_SCOPE_RE.test(token));
}

export function extractReadOnlyScopeFamilies(scopes: Iterable<string>): Set<string> {
  const families = new Set<string>();
  for (const raw of scopes) {
    const scope = raw.trim();
    const match = READONLY_HEALTH_SCOPE_RE.exec(scope);
    if (match?.[1]) families.add(match[1]);
  }
  return families;
}

export function resolveRemoteActiveScopeFamilies(
  configScopes: readonly string[],
  tokenScopeString?: string
): Set<string> {
  if (!isStrictlyReadOnlyHealthGrant(tokenScopeString)) {
    return new Set<string>();
  }
  const configured = extractReadOnlyScopeFamilies(configScopes);
  const granted = extractReadOnlyScopeFamilies(tokenScopeString!.trim().split(/\s+/));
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
