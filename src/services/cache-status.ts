export interface CacheStatus extends Record<string, unknown> {
  enabled: boolean;
  path: string;
  /** Omitted when existing stored entries have not been inspected. */
  entries?: number;
  newest_cached_at?: string;
  http_cache?: {
    size: number;
    hit_count: number;
    miss_count: number;
    hit_rate: number;
    default_ttl_seconds: number;
    bypass_env_var: string;
  };
}

export function disabledCacheStatus(path: string): CacheStatus {
  return { enabled: false, path };
}
