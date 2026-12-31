const SENSITIVE_KEY_PATTERN = /^(access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|authorization|password|api[_-]?key)$/i;

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /Bearer\s+[A-Za-z0-9._~+/=%-]+/gi,
  /Basic\s+[A-Za-z0-9._~+/=%-]+/gi,
  /(access_token(?:["'=:\s]+|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /(refresh_token(?:["'=:\s]+|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /(id_token(?:["'=:\s]+|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /(client_secret(?:["'=:\s]+|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /(code_verifier(?:["'=:\s]+|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /(mcp_token_secret(?:["'=:\s]+|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /((?:^|[?&;\s"'])code(?:=|%3[Dd]))[A-Za-z0-9._~+/=%-]+/gi,
  /\b4(?:\/|%2[Ff])[0-9A-Za-z._~+/=%-]{16,}/g,
  /\bya29(?:\.|%2[Ee])[A-Za-z0-9._~+/=%-]+/gi,
  /\b1(?:\/\/|%2[Ff]%2[Ff])[A-Za-z0-9._~+/=%-]+/gi,
  /\bGOCSPX-[A-Za-z0-9._~+/=%-]+/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g,
  /\b(?:client|authz|code|access|refresh)\.[A-Za-z0-9_-]{16,}/g
];

const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gi;
const USER_RESOURCE_PATTERN = /\busers(?:\/|%2[Ff])(?!me\b)[A-Za-z0-9._-]+/gi;
const BIOMETRIC_KV_PATTERN = /\b(resting_heart_rate|heart_rate|beatsPerMinute|bpm|hrv(?:_rmssd)?|rmssd(?:Millis)?|sleep_minutes|minutesAsleep|spo2|oxygen_saturation(?:_pct)?|averagePercentage|relativeTemperature\w*|sleep_temperature\w*|weight(?:_kg|Grams\w*)?|blood_glucose\w*)(\s*(?:=|:|"[\s:]+)\s*)-?\d+(?:\.\d+)?/gi;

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
  let cleaned = scrubAll(raw);
  let decoded = cleaned;
  for (let i = 0; i < 2; i++) {
    const next = safePercentDecode(decoded);
    if (next === decoded) break;
    decoded = scrubAll(next);
  }
  cleaned = decoded
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length > 240 ? `${cleaned.slice(0, 240)}...` : cleaned;
}

function scrubAll(text: string): string {
  return redactSecretStrings(text)
    .replace(EMAIL_PATTERN, "[REDACTED_EMAIL]")
    .replace(USER_RESOURCE_PATTERN, "users/[REDACTED_USER]")
    .replace(BIOMETRIC_KV_PATTERN, "$1$2[REDACTED_METRIC]");
}

function safePercentDecode(text: string): string {
  return text.replace(/%[0-9A-Fa-f]{2}/g, (match) => {
    try {
      return decodeURIComponent(match);
    } catch {
      return match;
    }
  });
}

function redactSecretStrings(message: string): string {
  return SECRET_VALUE_PATTERNS.reduce((current, pattern) => current.replace(pattern, (...args: unknown[]) => {
    const prefix = typeof args[1] === "string" ? args[1] : "";
    return prefix ? `${prefix}[REDACTED]` : "[REDACTED]";
  }), message);
}
