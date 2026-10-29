import { AsyncLocalStorage } from "node:async_hooks";

/**
 * Per-request identity for the remote (multi-user) HTTP transport.
 *
 * In remote mode every MCP request carries its own bearer token. The bearer
 * middleware decrypts it, then runs the MCP request inside this context so
 * GoogleHealthClient uses *that user's* Google access token instead of the
 * single-user token file used by the local stdio server.
 */
export interface RemoteRequestContext {
  /** Google OAuth access token for the calling user. */
  googleAccessToken: string;
  /** Unix seconds when the Google access token expires. */
  expiresAt: number;
  /** Google account email (from the OpenID id_token), when available. */
  email?: string;
  /** Granted Google scopes (space separated). */
  scope?: string;
}

const storage = new AsyncLocalStorage<RemoteRequestContext>();

export function runWithRemoteContext<T>(context: RemoteRequestContext, fn: () => T): T {
  return storage.run(context, fn);
}

export function getRemoteContext(): RemoteRequestContext | undefined {
  return storage.getStore();
}

export function isRemoteMode(env: Record<string, string | undefined> = process.env): boolean {
  return (env.GOOGLE_HEALTH_MCP_TRANSPORT ?? "").toLowerCase() === "remote";
}
