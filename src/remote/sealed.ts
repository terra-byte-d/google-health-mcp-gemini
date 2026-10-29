import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

/**
 * Authenticated encryption (AES-256-GCM) for the stateless OAuth layer.
 *
 * Client registrations, authorization codes, access tokens and refresh tokens are all
 * "sealed" JSON blobs. Nothing is stored server-side, so the service can run on
 * Cloud Run with any number of instances (or scale to zero) without a database.
 * Every blob carries a `typ` so a token of one kind can never be used as another.
 */
export type SealedType = "client" | "authz" | "code" | "access" | "refresh";

export interface SealedPayload {
  typ: SealedType;
  /** Unix seconds; omitted = never expires. */
  exp?: number;
  [key: string]: unknown;
}

const VERSION = "v1";

export class Sealer {
  private readonly keys: Buffer[];

  /**
   * @param secrets First secret encrypts; all secrets are tried for decryption
   *                (lets you rotate MCP_TOKEN_SECRET without logging everyone out).
   */
  constructor(secrets: string[]) {
    const usable = secrets.map((s) => s.trim()).filter(Boolean);
    if (usable.length === 0) throw new Error("MCP_TOKEN_SECRET is required in remote mode.");
    for (const s of usable) {
      if (s.length < 32) throw new Error("MCP_TOKEN_SECRET must be at least 32 characters (use: openssl rand -base64 48).");
    }
    this.keys = usable.map((s) => createHash("sha256").update(`google-health-mcp:${s}`).digest());
  }

  seal(payload: SealedPayload): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.keys[0], iv);
    cipher.setAAD(Buffer.from(`${VERSION}:${payload.typ}`));
    const body = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${payload.typ}.${b64(Buffer.concat([iv, tag, body]))}`;
  }

  /** Returns the payload, or null if the blob is malformed, tampered, the wrong type or expired. */
  unseal<T extends SealedPayload = SealedPayload>(token: string | undefined, typ: SealedType): T | null {
    if (!token || typeof token !== "string") return null;
    const dot = token.indexOf(".");
    if (dot <= 0 || token.slice(0, dot) !== typ) return null;
    let raw: Buffer;
    try {
      raw = Buffer.from(token.slice(dot + 1), "base64url");
    } catch {
      return null;
    }
    if (raw.length < 12 + 16 + 2) return null;
    const iv = raw.subarray(0, 12);
    const tag = raw.subarray(12, 28);
    const body = raw.subarray(28);
    for (const key of this.keys) {
      try {
        const decipher = createDecipheriv("aes-256-gcm", key, iv);
        decipher.setAAD(Buffer.from(`${VERSION}:${typ}`));
        decipher.setAuthTag(tag);
        const text = Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8");
        const payload = JSON.parse(text) as T;
        if (payload.typ !== typ) return null;
        if (typeof payload.exp === "number" && payload.exp < nowSeconds()) return null;
        return payload;
      } catch {
        // Try the next key.
      }
    }
    return null;
  }
}

export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

export function b64(buf: Buffer): string {
  return buf.toString("base64url");
}

export function s256(verifier: string): string {
  return b64(createHash("sha256").update(verifier).digest());
}

export function randomToken(bytes = 32): string {
  return b64(randomBytes(bytes));
}
