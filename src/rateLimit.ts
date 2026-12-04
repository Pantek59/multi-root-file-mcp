/**
 * In-memory rate limiter for failed Bearer auth and failed public-key lookups
 * (brief section 10). Fixed-window counter keyed by client IP; successful
 * requests never count and clear the failure state.
 */
export interface RateLimiterOptions {
  enabled: boolean;
  windowMs: number;
  maxFailures: number;
}

export interface RateLimiter {
  /** True when the IP has exceeded maxFailures within the current window. */
  blocked(ip: string): boolean;
  /** Seconds until the current window closes (for Retry-After). */
  retryAfterSeconds(ip: string): number;
  /** Record one failed attempt; starts a new window on the first failure. */
  fail(ip: string): void;
  /** Successful request; clears the failure state. */
  success(ip: string): void;
  /** Test/ops helper: number of tracked IPs. */
  size(): number;
}

export function createRateLimiter(opts: RateLimiterOptions): RateLimiter {
  const entries = new Map<string, { windowStart: number; failures: number }>();

  if (!opts.enabled) {
    return {
      blocked: () => false,
      retryAfterSeconds: () => 0,
      fail: () => undefined,
      success: () => undefined,
      size: () => 0,
    };
  }

  return {
    blocked(ip) {
      const entry = entries.get(ip);
      if (entry === undefined) return false;
      const now = Date.now();
      if (now - entry.windowStart >= opts.windowMs) {
        entries.delete(ip);
        return false;
      }
      return entry.failures >= opts.maxFailures;
    },
    retryAfterSeconds(ip) {
      const entry = entries.get(ip);
      if (entry === undefined) return 0;
      const remaining = opts.windowMs - (Date.now() - entry.windowStart);
      return remaining > 0 ? Math.ceil(remaining / 1000) : 0;
    },
    fail(ip) {
      const now = Date.now();
      const entry = entries.get(ip);
      if (entry === undefined || now - entry.windowStart >= opts.windowMs) {
        entries.set(ip, { windowStart: now, failures: 1 });
      } else {
        entry.failures += 1;
      }
      // Opportunistic pruning to keep memory bounded.
      if (entries.size > 10_000) {
        for (const [k, v] of entries) {
          if (now - v.windowStart >= opts.windowMs) entries.delete(k);
        }
      }
    },
    success(ip) {
      entries.delete(ip);
    },
    size: () => entries.size,
  };
}
