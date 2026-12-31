const SENSITIVE_KEY_PATTERN = /^(access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|authorization|password|api[_-]?key)$/i;

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /Bearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /Basic\s+[A-Za-z0-9._~+/=-]+/gi,
  /(access_token["'=:\s]+)[A-Za-z0-9._~+/=-]+/gi,
  /(refresh_token["'=:\s]+)[A-Za-z0-9._~+/=-]+/gi,
  /(id_token["'=:\s]+)[A-Za-z0-9._~+/=-]+/gi,
  /(client_secret["'=:\s]+)[A-Za-z0-9._~+/=-]+/gi,
  /(code_verifier["'=:\s]+)[A-Za-z0-9._~+/=-]+/gi,
  /(mcp_token_secret["'=:\s]+)[A-Za-z0-9._~+/=-]+/gi,
  /\bya29\.[A-Za-z0-9._~+/=-]+/g,
  /\b1\/\/[A-Za-z0-9._~+/=-]+/g,
  /\bGOCSPX-[A-Za-z0-9._~+/=-]+/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  /\b(?:client|authz|code|access|refresh)\.[A-Za-z0-9_-]{16,}/g
];

const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const USER_RESOURCE_PATTERN = /\busers\/(?!me\b)[A-Za-z0-9._-]+/g;

export const REDACTED_KEY_PATTERNS = [
  "access_token",
  "refresh_token",
  "id_token",
  "client_secret",
  "authorization",
  "password",
  "api_key",
  "bearer values in text"
];

export function redactSensitive(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item));
  if (!value || typeof value !== "object") return typeof value === "string" ? redactSecretStrings(value) : value;

  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).map(([key, nestedValue]) => [
      key,
      SENSITIVE_KEY_PATTERN.test(key) ? "[REDACTED]" : redactSensitive(nestedValue)
    ])
  );
}

export function redactErrorMessage(message: string): string {
  return redactSecretStrings(message);
}

export function sanitizeServerLog(input: unknown): string {
  const raw = input instanceof Error ? input.message : String(input ?? "");
  const redacted = redactSecretStrings(raw)
    .replace(EMAIL_PATTERN, "[REDACTED_EMAIL]")
    .replace(USER_RESOURCE_PATTERN, "users/[REDACTED_USER]")
    .replace(/[\r\n\t]+/g, " ")
    .trim();
  return redacted.length > 240 ? `${redacted.slice(0, 240)}...` : redacted;
}

function redactSecretStrings(message: string): string {
  return SECRET_VALUE_PATTERNS.reduce((current, pattern) => current.replace(pattern, (...args: unknown[]) => {
    const prefix = typeof args[1] === "string" ? args[1] : "";
    return prefix ? `${prefix}[REDACTED]` : "[REDACTED]";
  }), message);
}
